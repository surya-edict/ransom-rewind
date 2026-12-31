import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from ransom_rewind import handler
from ransom_rewind.burst import BurstConfig, BurstDetector
from ransom_rewind.burst_store import BurstStateConflict, DynamoBurstStore
from ransom_rewind.detector import DetectorConfig
from ransom_rewind.events import EventError
from ransom_rewind.handler import ObjectMissing, Status, handle, read_head

DATA = Path(__file__).parent / "data"
BUCKET = "rr-test-bucket"
PDF = b"%PDF-1.7\n" + b"1 0 obj << /Type /Catalog >> endobj\n" * 40
NOTES = b"Meeting notes\n- ship the handler\n- review the burst rule\n" * 20


def random_bytes(n: int, seed: int = 7) -> bytes:
    return random.Random(seed).randbytes(n)


@pytest.fixture
def s3(monkeypatch):
    for name, value in {
        "AWS_ACCESS_KEY_ID": "test",
        "AWS_SECRET_ACCESS_KEY": "test",
        "AWS_DEFAULT_REGION": "us-east-1",
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("AWS_ENDPOINT_URL", raising=False)
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        client.create_bucket(Bucket=BUCKET)
        client.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
        yield client


@pytest.fixture
def get_calls(s3):
    """Record the parameters of every GetObject call made through the client."""
    calls: list[dict] = []

    def record(params, **kwargs):
        calls.append(dict(params))

    s3.meta.events.register("provide-client-params.s3.GetObject", record)
    return calls


def put(s3, key: str, body: bytes) -> str:
    return s3.put_object(Bucket=BUCKET, Key=key, Body=body)["VersionId"]


def make_event(key: str, version_id: str | None, size: int, *, raw_key: str | None = None):
    """An EventBridge event shaped like the sample captured on LocalStack."""
    event = json.loads((DATA / "object_created_put.json").read_text())
    event["detail"]["bucket"]["name"] = BUCKET
    obj = event["detail"]["object"]
    obj["key"] = raw_key or key
    obj["size"] = size
    if version_id is None:
        del obj["version-id"]
    else:
        obj["version-id"] = version_id
    return event


def event_for(s3, key: str, body: bytes):
    return make_event(key, put(s3, key, body), len(body))


# --- scoring real objects ---


def test_clean_text_object(s3):
    result = handle(event_for(s3, "notes/standup.txt", NOTES), s3)
    assert result.status is Status.SCORED
    assert result.suspicious is False
    assert result.score == 0.0
    assert result.detected_kind == "text"
    assert result.signature == "match"
    assert result.bytes_read == len(NOTES)


def test_clean_pdf(s3):
    result = handle(event_for(s3, "finance/report.pdf", PDF), s3)
    assert result.suspicious is False
    assert result.detected_kind == "pdf"


def test_encrypted_pdf_is_suspicious(s3):
    body = random_bytes(40_000)
    result = handle(event_for(s3, "finance/report.pdf", body), s3)
    assert result.status is Status.SCORED
    assert result.suspicious is True
    assert result.score == 1.0
    assert result.signature == "mismatch"
    assert result.entropy > 7.9
    assert any("extension says pdf" in reason for reason in result.reasons)


def test_renamed_encrypted_file_is_suspicious(s3):
    result = handle(event_for(s3, "finance/report.pdf.locked", random_bytes(40_000)), s3)
    assert result.suspicious is True
    assert result.score == 0.6
    assert result.signature == "unknown_extension"


def test_result_carries_event_details(s3):
    version = put(s3, "a/b.txt", NOTES)
    result = handle(make_event("a/b.txt", version, len(NOTES)), s3)
    assert result.bucket == BUCKET
    assert result.key == "a/b.txt"
    assert result.version_id == version
    assert result.requester == "074255357339"
    assert result.size == len(NOTES)


# --- the ranged GET ---


def test_reads_only_the_sample(s3, get_calls):
    body = random_bytes(200_000)
    result = handle(event_for(s3, "big.bin", body), s3)
    assert result.bytes_read == 64 * 1024
    assert get_calls[0]["Range"] == "bytes=0-65535"


def test_sample_size_follows_config(s3, get_calls):
    config = DetectorConfig(sample_size=1024)
    result = handle(event_for(s3, "notes.txt", NOTES), s3, config)
    assert result.bytes_read == 1024
    assert get_calls[0]["Range"] == "bytes=0-1023"


def test_object_smaller_than_range_is_read_whole(s3):
    result = handle(event_for(s3, "tiny.txt", b"hello\n"), s3)
    assert result.bytes_read == 6


def test_reads_the_version_named_in_the_event(s3, get_calls):
    # The clean write is scored as clean even after an encrypted overwrite.
    clean = put(s3, "doc.pdf", PDF)
    put(s3, "doc.pdf", random_bytes(40_000))
    result = handle(make_event("doc.pdf", clean, len(PDF)), s3)
    assert get_calls[0]["VersionId"] == clean
    assert result.suspicious is False
    assert result.version_id == clean


def test_event_without_version_reads_latest(s3, get_calls):
    put(s3, "doc.pdf", PDF)
    body = random_bytes(40_000)
    put(s3, "doc.pdf", body)
    result = handle(make_event("doc.pdf", None, len(body)), s3)
    assert "VersionId" not in get_calls[0]
    assert result.version_id is None
    assert result.suspicious is True


def test_empty_object_is_scored_without_a_get(s3, get_calls):
    result = handle(event_for(s3, "empty.pdf", b""), s3)
    assert get_calls == []
    assert result.status is Status.SCORED
    assert result.bytes_read == 0
    assert result.suspicious is False


def test_object_emptied_after_the_event(s3):
    # Unversioned read of a key that is now empty: S3 answers InvalidRange.
    put(s3, "later-empty.txt", b"")
    result = handle(make_event("later-empty.txt", None, 100), s3)
    assert result.status is Status.SCORED
    assert result.bytes_read == 0


# --- keys ---


def test_percent_encoded_key_is_decoded(s3):
    version = put(s3, "finance/q3 report.pdf", PDF)
    event = make_event(
        "finance/q3 report.pdf", version, len(PDF), raw_key="finance/q3%20report.pdf"
    )
    result = handle(event, s3)
    assert result.status is Status.SCORED
    assert result.key == "finance/q3 report.pdf"
    assert result.suspicious is False


def test_falls_back_to_key_as_sent(s3, get_calls):
    # An object whose real name contains "%20" must still be found.
    version = put(s3, "logs/a%20b.txt", NOTES)
    event = make_event("logs/a%20b.txt", version, len(NOTES), raw_key="logs/a%20b.txt")
    result = handle(event, s3)
    assert result.status is Status.SCORED
    assert result.key == "logs/a%20b.txt"
    assert [call["Key"] for call in get_calls] == ["logs/a b.txt", "logs/a%20b.txt"]


def test_unicode_key(s3):
    version = put(s3, "backups/día-1.txt", NOTES)
    result = handle(
        make_event("backups/día-1.txt", version, len(NOTES), raw_key="backups/d%C3%ADa-1.txt"), s3
    )
    assert result.status is Status.SCORED
    assert result.key == "backups/día-1.txt"


# --- skipped and ignored events ---


def test_deleted_object_is_skipped(s3):
    event = event_for(s3, "gone.txt", NOTES)
    s3.delete_object(Bucket=BUCKET, Key="gone.txt")
    # The version still exists behind the delete marker, so remove it as well.
    version = event["detail"]["object"]["version-id"]
    s3.delete_object(Bucket=BUCKET, Key="gone.txt", VersionId=version)
    result = handle(event, s3)
    assert result.status is Status.SKIPPED
    assert "no longer exists" in result.detail
    assert result.key == "gone.txt"
    assert result.score is None


def test_never_written_key_is_skipped(s3):
    result = handle(make_event("missing.txt", None, 10), s3)
    assert result.status is Status.SKIPPED


def test_delete_event_is_ignored(s3, get_calls):
    event = json.loads((DATA / "object_deleted.json").read_text())
    result = handle(event, s3)
    assert result.status is Status.IGNORED
    assert get_calls == []


def test_malformed_event_raises(s3):
    with pytest.raises(EventError):
        handle({"source": "aws.s3", "detail-type": "Object Created"}, s3)


def test_other_s3_errors_are_raised(s3):
    event = make_event("x.txt", None, 10)
    event["detail"]["bucket"]["name"] = "no-such-bucket-here"
    with pytest.raises(ClientError):
        handle(event, s3)


# --- read_head on its own ---


def test_read_head_rejects_zero_length(s3):
    with pytest.raises(ValueError):
        read_head(s3, BUCKET, "k", None, 0)


def test_read_head_raises_object_missing(s3):
    with pytest.raises(ObjectMissing):
        read_head(s3, BUCKET, "nothing-here", None, 10)


# --- Lambda entry point ---


def test_lambda_handler_returns_json(s3, monkeypatch):
    monkeypatch.setattr(handler, "_s3_client", s3)
    monkeypatch.setattr(handler, "_burst_store", BurstDetector())
    payload = handler.lambda_handler(event_for(s3, "finance/report.pdf", random_bytes(4096)))
    assert json.loads(json.dumps(payload)) == payload
    assert payload["status"] == "scored"
    assert payload["suspicious"] is True
    assert isinstance(payload["reasons"], list)


def test_lambda_handler_creates_client_once(s3, monkeypatch):
    monkeypatch.setattr(handler, "_s3_client", None)
    first = handler._client()
    assert handler._client() is first


def test_lambda_handler_logs_suspicious_as_warning(s3, monkeypatch, caplog):
    monkeypatch.setattr(handler, "_s3_client", s3)
    monkeypatch.setattr(handler, "_burst_store", BurstDetector())
    with caplog.at_level("INFO", logger="ransom_rewind.handler"):
        handler.lambda_handler(event_for(s3, "a.pdf", random_bytes(4096)))
        handler.lambda_handler(event_for(s3, "b.txt", NOTES))
    levels = [record.levelname for record in caplog.records]
    assert levels == ["WARNING", "INFO"]
    assert json.loads(caplog.records[0].getMessage())["key"] == "a.pdf"


# --- burst rule and incidents ---

BURST_TABLE = "rr-burst-state"


def suspicious_event(s3, key: str, requester: str, seconds: float, seed: int = 7):
    body = random_bytes(4096, seed)
    event = make_event(key, put(s3, key, body), len(body))
    event["detail"]["requester"] = requester
    event["time"] = f"2026-12-15T10:00:{seconds:02.0f}Z"
    event["id"] = f"event-{key}"
    return event


def clean_event(s3, key: str, requester: str):
    event = event_for(s3, key, NOTES)
    event["detail"]["requester"] = requester
    return event


def detector(threshold: int = 3) -> BurstDetector:
    return BurstDetector(BurstConfig(threshold=threshold, window=timedelta(seconds=60)))


def test_suspicious_write_is_counted(s3):
    burst = detector()
    result = handle(suspicious_event(s3, "a.pdf", "mallory", 0), s3, burst=burst)
    assert result.counted is True
    assert result.incident is None
    assert burst.pending("mallory") == 1


def test_clean_write_is_not_counted(s3):
    burst = detector()
    result = handle(clean_event(s3, "notes.txt", "mallory"), s3, burst=burst)
    assert result.counted is False
    assert burst.principals == ()


def test_skipped_and_ignored_events_are_not_counted(s3):
    burst = detector(threshold=1)
    assert handle(make_event("missing.pdf", None, 10), s3, burst=burst).counted is False
    deleted = json.loads((DATA / "object_deleted.json").read_text())
    assert handle(deleted, s3, burst=burst).counted is False
    assert burst.principals == ()


def test_without_burst_rule_nothing_is_counted(s3):
    result = handle(suspicious_event(s3, "a.pdf", "mallory", 0), s3)
    assert result.suspicious is True
    assert result.counted is False
    assert result.incident is None


def test_burst_state_conflict_is_raised_so_lambda_retries(s3):
    class Busy:
        def record(self, principal, key, at):
            raise BurstStateConflict("busy")

    with pytest.raises(BurstStateConflict):
        handle(suspicious_event(s3, "a.pdf", "mallory", 0), s3, burst=Busy())


def test_burst_raises_incident_with_principal_and_keys(s3):
    burst = detector(threshold=3)
    results = [
        handle(suspicious_event(s3, key, "mallory", i), s3, burst=burst)
        for i, key in enumerate(["finance/a.pdf", "finance/b.docx", "finance/c.xlsx"])
    ]
    assert [r.incident is None for r in results] == [True, True, False]
    incident = results[-1].incident
    assert incident.principal == "mallory"
    assert incident.buckets == (BUCKET,)
    assert incident.keys == ("finance/a.pdf", "finance/b.docx", "finance/c.xlsx")
    assert incident.started_at == datetime(2026, 12, 15, 10, 0, 0, tzinfo=UTC)
    assert incident.last_write_at == datetime(2026, 12, 15, 10, 0, 2, tzinfo=UTC)
    assert incident.trigger_event_id == "event-finance/c.xlsx"
    assert incident.account == "000000000000"
    assert incident.region == "us-east-1"


def test_principals_are_counted_apart(s3):
    burst = detector(threshold=2)
    assert handle(suspicious_event(s3, "a.pdf", "alice", 0), s3, burst=burst).incident is None
    assert handle(suspicious_event(s3, "b.pdf", "bob", 1), s3, burst=burst).incident is None
    incident = handle(suspicious_event(s3, "c.pdf", "alice", 2), s3, burst=burst).incident
    assert incident.principal == "alice"
    assert incident.keys == ("a.pdf", "c.pdf")


def test_rewriting_one_key_does_not_raise_an_incident(s3):
    burst = detector(threshold=2)
    for i in range(5):
        result = handle(suspicious_event(s3, "same.pdf", "sync", i, seed=i), s3, burst=burst)
        assert result.incident is None


def test_counted_key_is_the_decoded_key(s3):
    burst = detector(threshold=1)
    body = random_bytes(4096)
    version = put(s3, "finance/q3 report.pdf", body)
    event = make_event("x", version, len(body), raw_key="finance/q3%20report.pdf")
    incident = handle(event, s3, burst=burst).incident
    assert incident.keys == ("finance/q3 report.pdf",)


def test_result_dict_carries_the_incident(s3):
    burst = detector(threshold=1)
    payload = handle(suspicious_event(s3, "a.pdf", "mallory", 0), s3, burst=burst).to_dict()
    assert json.loads(json.dumps(payload)) == payload
    assert payload["counted"] is True
    assert payload["incident"]["principal"] == "mallory"
    assert payload["incident"]["objects"] == [
        {"bucket": BUCKET, "key": "a.pdf", "version_id": payload["version_id"]}
    ]


def test_result_dict_without_incident(s3):
    payload = handle(clean_event(s3, "notes.txt", "alice"), s3, burst=detector()).to_dict()
    assert payload["incident"] is None
    assert payload["counted"] is False


@pytest.fixture
def burst_table(s3):
    client = boto3.client("dynamodb", region_name="us-east-1")
    client.create_table(
        TableName=BURST_TABLE,
        KeySchema=[{"AttributeName": "principal", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "principal", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    return client


def test_incident_from_the_dynamodb_store(s3, burst_table):
    config = BurstConfig(threshold=3, window=timedelta(seconds=60))
    keys = ["a.pdf", "b.pdf", "c.pdf"]
    incidents = []
    for i, key in enumerate(keys):
        # A new store for each call, as if every event ran in a different environment.
        store = DynamoBurstStore(BURST_TABLE, client=burst_table, config=config)
        incidents.append(handle(suspicious_event(s3, key, "mallory", i), s3, burst=store).incident)
    assert incidents[:2] == [None, None]
    assert incidents[2].keys == tuple(keys)
    item = burst_table.get_item(TableName=BURST_TABLE, Key={"principal": {"S": "mallory"}})
    assert item["Item"]["writes"]["M"] == {}


def test_lambda_handler_raises_incident_with_burst_table(s3, burst_table, monkeypatch, caplog):
    monkeypatch.setattr(handler, "_s3_client", s3)
    monkeypatch.setattr(handler, "_burst_store", None)
    monkeypatch.setenv("BURST_TABLE", BURST_TABLE)
    monkeypatch.setenv("BURST_THRESHOLD", "2")
    with caplog.at_level("INFO", logger="ransom_rewind.handler"):
        first = handler.lambda_handler(suspicious_event(s3, "a.pdf", "mallory", 0))
        second = handler.lambda_handler(suspicious_event(s3, "b.pdf", "mallory", 1))
    assert first["incident"] is None
    assert second["incident"]["object_count"] == 2
    errors = [r for r in caplog.records if r.levelname == "ERROR"]
    assert len(errors) == 1
    logged = json.loads(errors[0].getMessage())["incident"]
    assert logged["incident_id"] == second["incident"]["incident_id"]


def test_lambda_handler_warns_when_burst_table_is_missing(s3, monkeypatch, caplog):
    monkeypatch.setattr(handler, "_s3_client", s3)
    monkeypatch.setattr(handler, "_burst_store", None)
    monkeypatch.delenv("BURST_TABLE", raising=False)
    with caplog.at_level("INFO", logger="ransom_rewind.handler"):
        payload = handler.lambda_handler(suspicious_event(s3, "a.pdf", "mallory", 0))
    assert payload["counted"] is False
    assert any("BURST_TABLE is not set" in r.getMessage() for r in caplog.records)


def test_burst_config_from_env_defaults(monkeypatch):
    monkeypatch.delenv("BURST_THRESHOLD", raising=False)
    monkeypatch.delenv("BURST_WINDOW_SECONDS", raising=False)
    assert handler.burst_config_from_env() == BurstConfig()


def test_burst_config_from_env_values(monkeypatch):
    monkeypatch.setenv("BURST_THRESHOLD", "25")
    monkeypatch.setenv("BURST_WINDOW_SECONDS", "90.5")
    config = handler.burst_config_from_env()
    assert config.threshold == 25
    assert config.window == timedelta(seconds=90.5)


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("BURST_THRESHOLD", "ten"),
        ("BURST_THRESHOLD", "0"),
        ("BURST_THRESHOLD", "2.5"),
        ("BURST_THRESHOLD", "inf"),
        ("BURST_WINDOW_SECONDS", "-1"),
        ("BURST_WINDOW_SECONDS", "nan"),
    ],
)
def test_burst_config_from_env_rejects_bad_values(monkeypatch, name, value):
    monkeypatch.delenv("BURST_THRESHOLD", raising=False)
    monkeypatch.delenv("BURST_WINDOW_SECONDS", raising=False)
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError, match=name):
        handler.burst_config_from_env()


def test_committed_incident_replays_after_source_removed(s3, burst_table, get_calls):
    config = BurstConfig(threshold=2)
    first = suspicious_event(s3, "a.pdf", "mallory", 0)
    second = suspicious_event(s3, "b.pdf", "mallory", 1)
    store = DynamoBurstStore(BURST_TABLE, client=burst_table, config=config)
    assert handle(first, s3, burst=store).incident is None
    result = handle(second, s3, burst=store)
    assert result.incident is not None
    s3.delete_object(Bucket=BUCKET, Key="b.pdf", VersionId=second["detail"]["object"]["version-id"])
    second["id"] = "different-envelope"
    before = len(get_calls)
    replay = handle(
        second, s3, burst=DynamoBurstStore(BURST_TABLE, client=burst_table, config=config)
    )
    assert replay.incident.to_dict() == result.incident.to_dict()
    assert replay.replayed and not replay.counted
    assert len(get_calls) == before
    assert store.pending("mallory") == 0
    assert [ref.version_id for ref in result.incident.objects] == [
        first["detail"]["object"]["version-id"],
        second["detail"]["object"]["version-id"],
    ]


def test_mutable_null_uses_sequencer_and_not_outer_delivery_id():
    from ransom_rewind.events import parse_object_created

    event = make_event("notes.txt", "null", 10)
    event["detail"]["object"]["sequencer"] = "01"
    first = handler._event_token(parse_object_created(event))
    event["id"] = "another-envelope"
    assert handler._event_token(parse_object_created(event)) == first
    event["detail"]["object"]["sequencer"] = "02"
    assert handler._event_token(parse_object_created(event)) != first
