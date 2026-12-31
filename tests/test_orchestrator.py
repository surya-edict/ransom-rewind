import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws
from moto.iam.access_control import PermissionResult
from moto.s3.models import FakeBucket

from ransom_rewind.burst import BurstConfig, BurstDetector
from ransom_rewind.burst_store import DynamoBurstStore
from ransom_rewind.containment import (
    ContainmentStatus,
    get_bucket_policy,
    list_deny_statements,
    statement_id_for_principal,
)
from ransom_rewind.events import EventError
from ransom_rewind.handler import Status
from ransom_rewind.orchestrator import (
    OrchestratorConfig,
    ResponseStatus,
    process_event,
    respond_to_incident,
)
from ransom_rewind.rollback import BatchKeyStatus, RestoreProgress, RetryPolicy

DATA = Path(__file__).parent / "data"
BUCKET = "rr-e2e-bucket"
SECOND_BUCKET = "rr-e2e-bucket-2"
BURST_TABLE = "rr-burst-state"
ATTACKER = "arn:aws:iam::111122223333:user/compromised-backup"
BENIGN_USER = "arn:aws:iam::111122223333:user/analyst"
RESPONDER = "arn:aws:iam::111122223333:role/ransom-rewind-responder"
T0 = datetime(2026, 12, 21, 10, 0, 0, tzinfo=UTC)

PDF = b"%PDF-1.7\n" + b"1 0 obj << /Type /Catalog >> endobj\n" * 40
NOTES = b"Quarterly finance notes\n- reconcile accounts\n- archive reports\n" * 20
JSON_DOC = json.dumps({"quarter": "Q4", "status": "approved", "items": list(range(50))}).encode()


def encrypted(n: int = 8192, seed: int = 7) -> bytes:
    return random.Random(seed).randbytes(n)


class Clock:
    """Controls the UTC timestamp moto stamps on new S3 versions and delete markers."""

    def __init__(self, start: datetime) -> None:
        self.now = start

    def at(self, seconds: float) -> datetime:
        self.now = T0 + timedelta(seconds=seconds)
        return self.now


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    c = Clock(T0)
    monkeypatch.setattr("moto.s3.models.utcnow", lambda: c.now.replace(tzinfo=None))
    return c


@pytest.fixture
def aws(monkeypatch: pytest.MonkeyPatch, clock: Clock):
    for name, value in {
        "AWS_ACCESS_KEY_ID": "test",
        "AWS_SECRET_ACCESS_KEY": "test",
        "AWS_DEFAULT_REGION": "us-east-1",
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("AWS_ENDPOINT_URL", raising=False)

    def _principal_aware_get_permission(self: FakeBucket, action: str, resource: str) -> Any:
        # moto's FakeBucket.get_permission ignores the Principal element and denies
        # every caller when any Deny statement matches the action. On AWS, a Deny
        # scoped to the attacker principal never blocks the Ransom-Rewind responder.
        if self.policy is None:
            return PermissionResult.NEUTRAL
        doc = json.loads(self.policy.decode())
        statements = doc.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        for stmt in statements:
            if stmt.get("Effect") != "Deny":
                continue
            principal = stmt.get("Principal")
            aws_principals = principal.get("AWS") if isinstance(principal, dict) else principal
            if isinstance(aws_principals, str):
                aws_principals = [aws_principals]
            if aws_principals and ("*" in aws_principals or RESPONDER in aws_principals):
                return PermissionResult.DENIED
        return PermissionResult.NEUTRAL

    monkeypatch.setattr(FakeBucket, "get_permission", _principal_aware_get_permission)

    with mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        for bucket in (BUCKET, SECOND_BUCKET):
            s3.create_bucket(Bucket=bucket)
            s3.put_bucket_versioning(
                Bucket=bucket,
                VersioningConfiguration={"Status": "Enabled"},
            )

        ddb = boto3.client("dynamodb", region_name="us-east-1")
        ddb.create_table(
            TableName=BURST_TABLE,
            KeySchema=[{"AttributeName": "principal", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "principal", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        yield s3, ddb


def put_object(
    s3: Any,
    clock: Clock,
    bucket: str,
    key: str,
    body: bytes,
    seconds: float,
    *,
    content_type: str | None = None,
    metadata: dict[str, str] | None = None,
) -> str:
    clock.at(seconds)
    params: dict[str, Any] = {"Bucket": bucket, "Key": key, "Body": body}
    if content_type is not None:
        params["ContentType"] = content_type
    if metadata is not None:
        params["Metadata"] = metadata
    return str(s3.put_object(**params)["VersionId"])


def read_current(s3: Any, bucket: str, key: str) -> tuple[bytes, dict[str, Any]]:
    response = s3.get_object(Bucket=bucket, Key=key)
    body = response["Body"].read()
    response["Body"].close()
    return body, response


def make_event(
    *,
    bucket: str,
    key: str,
    version_id: str,
    size: int,
    requester: str,
    at: datetime,
    event_id: str = "evt-1",
) -> dict[str, Any]:
    event = json.loads((DATA / "object_created_put.json").read_text())
    event["id"] = event_id
    event["time"] = at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    event["detail"]["bucket"]["name"] = bucket
    event["detail"]["requester"] = requester
    event["detail"]["object"]["key"] = key
    event["detail"]["object"]["size"] = size
    event["detail"]["object"]["version-id"] = version_id
    return event


def existing_allow_statement(bucket: str = BUCKET) -> dict[str, Any]:
    return {
        "Sid": "AllowAnalystReadOnly",
        "Effect": "Allow",
        "Principal": {"AWS": BENIGN_USER},
        "Action": ["s3:GetObject"],
        "Resource": f"arn:aws:s3:::{bucket}/*",
    }


def test_end_to_end_detect_contain_and_rollback_with_dynamo_burst_store(aws, clock: Clock):
    s3, ddb = aws
    burst = DynamoBurstStore(
        BURST_TABLE,
        client=ddb,
        config=BurstConfig(threshold=3, window=timedelta(seconds=60)),
    )

    # Seed clean versioned objects, an untouched control object, and an existing bucket policy.
    existing_stmt = existing_allow_statement(BUCKET)
    s3.put_bucket_policy(
        Bucket=BUCKET,
        Policy=json.dumps({"Version": "2012-10-17", "Statement": [existing_stmt]}),
    )

    clean_files = {
        "finance/report.pdf": (PDF, "application/pdf", {"owner": "finance"}),
        "finance/notes.txt": (NOTES, "text/plain", {"owner": "ops"}),
        "finance/summary.json": (JSON_DOC, "application/json", {"owner": "bi"}),
    }
    for index, (key, (body, content_type, metadata)) in enumerate(clean_files.items()):
        put_object(
            s3,
            clock,
            BUCKET,
            key,
            body,
            seconds=index * 10,
            content_type=content_type,
            metadata=metadata,
        )

    control_body = b"Untouched control document\n" * 10
    control_version = put_object(s3, clock, BUCKET, "control/keep.txt", control_body, seconds=30)

    # Attack starts at T0 + 300s: overwrite three keys with encrypted payloads.
    keys = list(clean_files.keys())
    results = []
    for index, key in enumerate(keys):
        at = clock.at(300 + index * 5)
        payload = encrypted(seed=100 + index)
        version_id = put_object(s3, clock, BUCKET, key, payload, seconds=300 + index * 5)
        event = make_event(
            bucket=BUCKET,
            key=key,
            version_id=version_id,
            size=len(payload),
            requester=ATTACKER,
            at=at,
            event_id=f"evt-attack-{index}",
        )
        results.append(process_event(event, s3, burst, sleep=lambda _: None))

    # First two overwrites are below threshold: scored and counted, no containment or rollback.
    for below in results[:2]:
        assert below.status is ResponseStatus.NO_INCIDENT
        assert below.incident_raised is False
        assert below.detection.status is Status.SCORED
        assert below.detection.suspicious is True
        assert below.detection.counted is True
        assert below.containment == ()
        assert below.rollback == ()

    # Third overwrite crosses the burst threshold: incident raised, contained, and rolled back.
    final = results[2]
    assert final.status is ResponseStatus.RESPONDED
    assert final.incident_raised is True
    assert final.incident is not None
    assert final.incident.principal == ATTACKER
    assert final.incident.buckets == (BUCKET,)
    assert final.incident.keys == tuple(keys)
    assert final.all_succeeded is True
    assert final.restored_count == 3
    assert final.failed_count == 0

    # Containment added the Deny statement while preserving the existing Allow statement.
    assert len(final.containment) == 1
    assert final.containment[0].status is ContainmentStatus.ADDED
    assert final.containment[0].bucket == BUCKET
    assert final.containment[0].principal == ATTACKER

    policy = get_bucket_policy(s3, BUCKET)
    assert policy is not None
    assert existing_stmt in policy["Statement"]
    deny_stmts = list_deny_statements(s3, BUCKET)
    assert len(deny_stmts) == 1
    assert deny_stmts[0]["Sid"] == statement_id_for_principal(ATTACKER)
    assert deny_stmts[0]["Principal"] == {"AWS": ATTACKER}

    # Rollback restored every affected key to its exact original bytes and metadata.
    assert len(final.rollback) == 1
    report = final.rollback[0]
    assert report.bucket == BUCKET
    assert report.total == 3
    assert report.restored == 3
    assert report.failed == 0

    for key, (expected_body, expected_ct, expected_meta) in clean_files.items():
        current_body, response = read_current(s3, BUCKET, key)
        assert current_body == expected_body
        assert response["ContentType"] == expected_ct
        assert response["Metadata"] == expected_meta

    # Control object was not touched.
    current_control, control_resp = read_current(s3, BUCKET, "control/keep.txt")
    assert current_control == control_body
    assert control_resp["VersionId"] == control_version

    # Serialised payload is JSON-ready and complete.
    serialized = json.loads(json.dumps(final.to_dict()))
    assert serialized["status"] == "responded"
    assert serialized["incident_raised"] is True
    assert serialized["restored_count"] == 3
    assert serialized["failed_count"] == 0
    assert serialized["all_succeeded"] is True
    assert serialized["incident"]["principal"] == ATTACKER
    assert len(serialized["containment"]) == 1
    assert len(serialized["rollback"]) == 1


def test_benign_writes_do_not_trigger_containment_or_rollback(aws, clock: Clock):
    s3, _ = aws
    burst = BurstDetector(BurstConfig(threshold=2, window=timedelta(seconds=60)))

    for index, (key, body) in enumerate(
        [("docs/a.txt", NOTES), ("docs/b.pdf", PDF), ("docs/c.json", JSON_DOC)]
    ):
        at = clock.at(10 + index)
        vid = put_object(s3, clock, BUCKET, key, body, seconds=10 + index)
        event = make_event(
            bucket=BUCKET,
            key=key,
            version_id=vid,
            size=len(body),
            requester=BENIGN_USER,
            at=at,
            event_id=f"evt-clean-{index}",
        )
        result = process_event(event, s3, burst)
        assert result.status is ResponseStatus.NO_INCIDENT
        assert result.incident_raised is False
        assert result.detection.suspicious is False
        assert result.detection.counted is False
        assert result.containment == ()
        assert result.rollback == ()

    assert get_bucket_policy(s3, BUCKET) is None


def test_ignored_skipped_and_malformed_events(aws, clock: Clock):
    s3, _ = aws
    burst = BurstDetector(BurstConfig(threshold=2, window=timedelta(seconds=60)))

    # Non-ObjectCreated event is ignored.
    deleted_event = json.loads((DATA / "object_deleted.json").read_text())
    ignored = process_event(deleted_event, s3, burst)
    assert ignored.status is ResponseStatus.NO_INCIDENT
    assert ignored.detection.status is Status.IGNORED

    # Missing object is skipped.
    missing_event = make_event(
        bucket=BUCKET,
        key="does-not-exist.pdf",
        version_id="v-missing",
        size=1024,
        requester=ATTACKER,
        at=clock.at(50),
    )
    skipped = process_event(missing_event, s3, burst)
    assert skipped.status is ResponseStatus.NO_INCIDENT
    assert skipped.detection.status is Status.SKIPPED

    # Malformed event still raises EventError.
    with pytest.raises(EventError):
        process_event({"detail-type": "Object Created"}, s3, burst)


def test_containment_without_existing_policy_and_idempotent_re_run(aws, clock: Clock):
    s3, _ = aws
    burst = BurstDetector(BurstConfig(threshold=2, window=timedelta(seconds=60)))

    put_object(s3, clock, BUCKET, "a.pdf", PDF, seconds=0)
    put_object(s3, clock, BUCKET, "b.txt", NOTES, seconds=5)

    for index, key in enumerate(("a.pdf", "b.txt")):
        at = clock.at(120 + index * 5)
        payload = encrypted(seed=20 + index)
        vid = put_object(s3, clock, BUCKET, key, payload, seconds=120 + index * 5)
        event = make_event(
            bucket=BUCKET,
            key=key,
            version_id=vid,
            size=len(payload),
            requester=ATTACKER,
            at=at,
            event_id=f"evt-{index}",
        )
        clock.at(120 + index * 5 + 1)
        result = process_event(event, s3, burst, sleep=lambda _: None)

    assert result.status is ResponseStatus.RESPONDED
    assert result.incident is not None
    assert result.containment[0].status is ContainmentStatus.ADDED
    assert len(list_deny_statements(s3, BUCKET)) == 1

    # Re-running respond_to_incident is safe and idempotent.
    second = respond_to_incident(result.incident, s3, sleep=lambda _: None)
    assert second.status is ResponseStatus.RESPONDED
    assert second.containment[0].status is ContainmentStatus.ALREADY_PRESENT
    assert second.restored_count == 0
    assert second.rollback[0].already_clean == 2
    assert second.all_succeeded is True
    assert json.loads(json.dumps(second.to_dict()))["status"] == "responded"


def test_edge_cases_no_clean_version_and_delete_marker(aws, clock: Clock):
    s3, _ = aws
    burst = BurstDetector(BurstConfig(threshold=2, window=timedelta(seconds=60)))

    # Key 1 has a clean version before the attack, then gets overwritten and deleted during it.
    put_object(s3, clock, BUCKET, "existing.pdf", PDF, seconds=0)

    # First suspicious write: overwrite existing.pdf, then place a delete marker on it.
    at1 = clock.at(200)
    bad1 = encrypted(seed=1)
    vid1 = put_object(s3, clock, BUCKET, "existing.pdf", bad1, seconds=200)
    clock.at(205)
    s3.delete_object(Bucket=BUCKET, Key="existing.pdf")

    first = process_event(
        make_event(
            bucket=BUCKET,
            key="existing.pdf",
            version_id=vid1,
            size=len(bad1),
            requester=ATTACKER,
            at=at1,
            event_id="evt-dm-1",
        ),
        s3,
        burst,
        sleep=lambda _: None,
    )
    assert first.status is ResponseStatus.NO_INCIDENT

    # Second suspicious write: brand-new encrypted file with no pre-incident clean version.
    at2 = clock.at(210)
    bad2 = encrypted(seed=2)
    vid2 = put_object(s3, clock, BUCKET, "ransom-drop.pdf", bad2, seconds=210)
    second = process_event(
        make_event(
            bucket=BUCKET,
            key="ransom-drop.pdf",
            version_id=vid2,
            size=len(bad2),
            requester=ATTACKER,
            at=at2,
            event_id="evt-dm-2",
        ),
        s3,
        burst,
        sleep=lambda _: None,
    )

    assert second.status is ResponseStatus.PARTIAL
    assert second.all_succeeded is False
    assert second.unresolved_count == 2
    report = second.rollback[0]
    assert report.restored == 0
    assert report.no_clean_version == 1

    # The later delete was not the Object Created version that raised the
    # incident. Its writer is unknown: preserve it rather than resurrecting.
    outcomes = {o.key: o for o in report.outcomes}
    assert outcomes["existing.pdf"].status is BatchKeyStatus.CONCURRENT_UPDATE
    assert outcomes["ransom-drop.pdf"].status is BatchKeyStatus.NO_CLEAN_VERSION
    versions = s3.list_object_versions(Bucket=BUCKET, Prefix="existing.pdf")
    assert any(marker["IsLatest"] for marker in versions["DeleteMarkers"])


def test_multi_bucket_incident_contains_and_rolls_back_both_buckets(aws, clock: Clock):
    s3, _ = aws
    burst = BurstDetector(BurstConfig(threshold=2, window=timedelta(seconds=60)))

    put_object(s3, clock, BUCKET, "one.pdf", PDF, seconds=0)
    put_object(s3, clock, SECOND_BUCKET, "two.txt", NOTES, seconds=5)

    at1 = clock.at(100)
    bad1 = encrypted(seed=31)
    vid1 = put_object(s3, clock, BUCKET, "one.pdf", bad1, seconds=100)
    r1 = process_event(
        make_event(
            bucket=BUCKET,
            key="one.pdf",
            version_id=vid1,
            size=len(bad1),
            requester=ATTACKER,
            at=at1,
            event_id="evt-mb-1",
        ),
        s3,
        burst,
        sleep=lambda _: None,
    )
    assert r1.status is ResponseStatus.NO_INCIDENT

    at2 = clock.at(105)
    bad2 = encrypted(seed=32)
    vid2 = put_object(s3, clock, SECOND_BUCKET, "two.txt", bad2, seconds=105)
    r2 = process_event(
        make_event(
            bucket=SECOND_BUCKET,
            key="two.txt",
            version_id=vid2,
            size=len(bad2),
            requester=ATTACKER,
            at=at2,
            event_id="evt-mb-2",
        ),
        s3,
        burst,
        sleep=lambda _: None,
    )

    assert r2.status is ResponseStatus.RESPONDED
    assert {c.bucket for c in r2.containment} == {BUCKET, SECOND_BUCKET}
    assert {rep.bucket for rep in r2.rollback} == {BUCKET, SECOND_BUCKET}
    assert r2.restored_count == 2

    assert len(list_deny_statements(s3, BUCKET)) == 1
    assert len(list_deny_statements(s3, SECOND_BUCKET)) == 1
    assert read_current(s3, BUCKET, "one.pdf")[0] == PDF
    assert read_current(s3, SECOND_BUCKET, "two.txt")[0] == NOTES


def test_containment_runs_before_rollback(aws, clock: Clock):
    s3, _ = aws
    burst = BurstDetector(BurstConfig(threshold=2, window=timedelta(seconds=60)))

    put_object(s3, clock, BUCKET, "first.pdf", PDF, seconds=0)
    put_object(s3, clock, BUCKET, "second.txt", NOTES, seconds=5)

    at1 = clock.at(100)
    bad1 = encrypted(seed=41)
    vid1 = put_object(s3, clock, BUCKET, "first.pdf", bad1, seconds=100)
    process_event(
        make_event(
            bucket=BUCKET,
            key="first.pdf",
            version_id=vid1,
            size=len(bad1),
            requester=ATTACKER,
            at=at1,
            event_id="evt-ord-1",
        ),
        s3,
        burst,
    )

    at2 = clock.at(105)
    bad2 = encrypted(seed=42)
    vid2 = put_object(s3, clock, BUCKET, "second.txt", bad2, seconds=105)

    calls: list[str] = []
    s3.meta.events.register(
        "provide-client-params.s3.PutBucketPolicy",
        lambda **_: calls.append("PutBucketPolicy"),
    )
    s3.meta.events.register(
        "provide-client-params.s3.ListObjectVersions",
        lambda **_: calls.append("ListObjectVersions"),
    )
    s3.meta.events.register(
        "provide-client-params.s3.PutObject",
        lambda **_: calls.append("PutObject"),
    )

    result = process_event(
        make_event(
            bucket=BUCKET,
            key="second.txt",
            version_id=vid2,
            size=len(bad2),
            requester=ATTACKER,
            at=at2,
            event_id="evt-ord-2",
        ),
        s3,
        burst,
        sleep=lambda _: None,
    )

    assert result.status is ResponseStatus.RESPONDED
    assert "PutBucketPolicy" in calls
    assert "ListObjectVersions" in calls
    assert "PutObject" in calls
    assert calls.index("PutBucketPolicy") < calls.index("ListObjectVersions")
    assert calls.index("PutBucketPolicy") < calls.index("PutObject")


def test_partial_status_when_a_key_fails_rollback_and_progress_callback(aws, clock: Clock):
    s3, _ = aws
    burst = BurstDetector(BurstConfig(threshold=2, window=timedelta(seconds=60)))

    put_object(s3, clock, BUCKET, "ok.pdf", PDF, seconds=0)
    put_object(s3, clock, BUCKET, "denied.txt", NOTES, seconds=5)

    at1 = clock.at(100)
    bad1 = encrypted(seed=51)
    vid1 = put_object(s3, clock, BUCKET, "ok.pdf", bad1, seconds=100)
    process_event(
        make_event(
            bucket=BUCKET,
            key="ok.pdf",
            version_id=vid1,
            size=len(bad1),
            requester=ATTACKER,
            at=at1,
            event_id="evt-part-1",
        ),
        s3,
        burst,
    )

    at2 = clock.at(105)
    bad2 = encrypted(seed=52)
    vid2 = put_object(s3, clock, BUCKET, "denied.txt", bad2, seconds=105)

    class FailingListClient:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def get_object(self, **kwargs: Any) -> dict[str, Any]:
            return self._inner.get_object(**kwargs)

        def put_object(self, **kwargs: Any) -> dict[str, Any]:
            return self._inner.put_object(**kwargs)

        def get_bucket_policy(self, **kwargs: Any) -> dict[str, Any]:
            return self._inner.get_bucket_policy(**kwargs)

        def put_bucket_policy(self, **kwargs: Any) -> dict[str, Any]:
            return self._inner.put_bucket_policy(**kwargs)

        def delete_bucket_policy(self, **kwargs: Any) -> dict[str, Any]:
            return self._inner.delete_bucket_policy(**kwargs)

        def list_object_versions(self, **kwargs: Any) -> dict[str, Any]:
            if kwargs.get("Prefix") == "denied.txt":
                raise ClientError(
                    {"Error": {"Code": "AccessDenied", "Message": "Access Denied"}},
                    "ListObjectVersions",
                )
            return self._inner.list_object_versions(**kwargs)

    progress_events: list[RestoreProgress] = []
    config = OrchestratorConfig(
        deny_actions=("s3:PutObject", "s3:DeleteObject"),
        retry=RetryPolicy(max_attempts=1),
    )

    result = process_event(
        make_event(
            bucket=BUCKET,
            key="denied.txt",
            version_id=vid2,
            size=len(bad2),
            requester=ATTACKER,
            at=at2,
            event_id="evt-part-2",
        ),
        FailingListClient(s3),
        burst,
        config=config,
        sleep=lambda _: None,
        on_progress=progress_events.append,
    )

    assert result.status is ResponseStatus.PARTIAL
    assert result.all_succeeded is False
    assert result.restored_count == 1
    assert result.failed_count == 1
    assert result.containment[0].status is ContainmentStatus.ADDED
    assert result.containment[0].actions == ("s3:PutObject", "s3:DeleteObject")
    assert result.rollback[0].failed_keys == ("denied.txt",)
    assert len(progress_events) == 2
    assert progress_events[-1].completed == 2
    assert read_current(s3, BUCKET, "ok.pdf")[0] == PDF
