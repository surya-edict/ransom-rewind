"""Tests for recording verification RTO and RPO in DynamoDB (moto, no network)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import boto3
import pytest
from moto import mock_aws

from ransom_rewind.verification_store import (
    VerificationConfigError,
    from_item,
    latest_verification,
    record_from_report,
    record_verification,
    recovery_point_seconds,
    recovery_time_seconds,
    run_sort_key,
    to_item,
    verify_handler,
)
from ransom_rewind.verifier import (
    KeyVerificationResult,
    KeyVerificationStatus,
    VerificationReport,
)

SOURCE_BUCKET = "watched-bucket"
SCRATCH_BUCKET = "scratch-bucket"
TABLE = "ransom-rewind-verification-results"
T0 = datetime(2026, 12, 27, 2, 0, 0, tzinfo=UTC)


def _result(
    key: str,
    status: KeyVerificationStatus = KeyVerificationStatus.VERIFIED,
    last_modified: datetime | None = None,
) -> KeyVerificationResult:
    return KeyVerificationResult(
        key=key,
        scratch_key=f"verify/run/{key}",
        status=status,
        version_id="v1",
        size_bytes=10,
        last_modified=last_modified,
    )


def _report(
    results: tuple[KeyVerificationResult, ...],
    *,
    started_at: datetime = T0,
    duration: float = 1.25,
    run_id: str = "abc123",
) -> VerificationReport:
    def count(status: KeyVerificationStatus) -> int:
        return sum(1 for r in results if r.status is status)

    return VerificationReport(
        run_id=run_id,
        source_bucket=SOURCE_BUCKET,
        scratch_bucket=SCRATCH_BUCKET,
        started_at=started_at,
        finished_at=started_at + timedelta(seconds=duration),
        duration_seconds=duration,
        total_objects=len(results),
        sample_size=len(results),
        verified_count=count(KeyVerificationStatus.VERIFIED),
        mismatch_count=count(KeyVerificationStatus.MISMATCH),
        missing_count=count(KeyVerificationStatus.MISSING),
        error_count=count(KeyVerificationStatus.ERROR),
        results=results,
    )


@pytest.fixture
def dynamodb() -> Any:
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[
                {"AttributeName": "bucket", "KeyType": "HASH"},
                {"AttributeName": "run_at", "KeyType": "RANGE"},
            ],
            AttributeDefinitions=[
                {"AttributeName": "bucket", "AttributeType": "S"},
                {"AttributeName": "run_at", "AttributeType": "S"},
            ],
        )
        yield client


def test_rto_is_the_run_duration() -> None:
    report = _report((_result("a.txt", last_modified=T0 - timedelta(hours=1)),), duration=2.5)
    assert recovery_time_seconds(report) == 2.5


def test_rpo_is_the_age_of_the_newest_verified_version() -> None:
    report = _report(
        (
            _result("old.txt", last_modified=T0 - timedelta(days=3)),
            _result("new.txt", last_modified=T0 - timedelta(minutes=30)),
            _result("bad.txt", KeyVerificationStatus.MISMATCH, T0 - timedelta(minutes=1)),
        )
    )
    assert recovery_point_seconds(report) == 1800.0


def test_rpo_is_unknown_when_nothing_verified() -> None:
    report = _report(
        (_result("bad.txt", KeyVerificationStatus.MISMATCH, T0 - timedelta(minutes=1)),)
    )
    assert recovery_point_seconds(report) is None
    assert record_from_report(report).rpo_seconds is None
    assert recovery_point_seconds(_report(())) is None


def test_rpo_never_negative_when_clocks_differ() -> None:
    report = _report((_result("a.txt", last_modified=T0 + timedelta(seconds=2)),))
    assert recovery_point_seconds(report) == 0.0


def test_sort_key_is_fixed_width_utc_and_orders_by_time() -> None:
    whole = run_sort_key(T0, "r1")
    later = run_sort_key(T0 + timedelta(microseconds=1), "r0")
    assert whole == "2026-12-27T02:00:00.000000Z#r1"
    assert whole < later

    ist = timezone(timedelta(hours=5, minutes=30))
    assert run_sort_key(T0.astimezone(ist), "r1") == whole

    with pytest.raises(ValueError, match="time zone"):
        run_sort_key(T0.replace(tzinfo=None), "r1")


def test_item_round_trip_keeps_every_field() -> None:
    report = _report(
        (
            _result("a.txt", last_modified=T0 - timedelta(hours=2)),
            _result("b.txt", last_modified=T0 - timedelta(hours=5)),
        ),
        duration=0.1234567,
    )
    record = record_from_report(report)
    item = to_item(record)
    assert item["rto_seconds"] == {"N": "0.123457"}
    assert from_item(item) == record


def test_large_seconds_are_stored_without_exponent() -> None:
    report = _report((_result("a.txt", last_modified=T0 - timedelta(days=10)),), duration=120.0)
    item = to_item(record_from_report(report))
    assert item["rto_seconds"] == {"N": "120.000000"}
    assert item["rpo_seconds"] == {"N": "864000.000000"}


def test_unknown_rpo_is_left_out_of_the_item() -> None:
    report = _report((_result("a.txt", KeyVerificationStatus.ERROR),))
    item = to_item(record_from_report(report))
    assert "rpo_seconds" not in item
    assert "newest_verified_at" not in item
    assert item["passed"] == {"BOOL": False}
    assert from_item(item).rpo_seconds is None


def test_record_verification_writes_one_item(dynamodb: Any) -> None:
    report = _report((_result("a.txt", last_modified=T0 - timedelta(hours=1)),))
    record = record_verification(dynamodb, TABLE, report)

    items = dynamodb.scan(TableName=TABLE)["Items"]
    assert len(items) == 1
    assert items[0]["bucket"] == {"S": SOURCE_BUCKET}
    assert items[0]["run_at"] == {"S": "2026-12-27T02:00:00.000000Z#abc123"}
    assert items[0]["rto_seconds"] == {"N": "1.250000"}
    assert items[0]["rpo_seconds"] == {"N": "3600.000000"}
    assert from_item(items[0]) == record

    # A retry of the same report overwrites the same item.
    record_verification(dynamodb, TABLE, report)
    assert dynamodb.scan(TableName=TABLE)["Count"] == 1


def test_record_verification_rejects_empty_table_name(dynamodb: Any) -> None:
    with pytest.raises(ValueError, match="table_name"):
        record_verification(dynamodb, "", _report(()))


def test_latest_verification_returns_newest_run_for_bucket(dynamodb: Any) -> None:
    assert latest_verification(dynamodb, TABLE, SOURCE_BUCKET) is None

    runs = [
        (T0 - timedelta(days=2), "old"),
        (T0, "new"),
        (T0 - timedelta(days=1), "mid"),
    ]
    for started, run_id in runs:
        record_verification(
            dynamodb,
            TABLE,
            _report(
                (_result("a.txt", last_modified=started - timedelta(minutes=5)),),
                started_at=started,
                run_id=run_id,
            ),
        )
    # A run for another bucket must not be returned.
    other = _report((_result("x"),), started_at=T0 + timedelta(days=1), run_id="other")
    other = VerificationReport(**{**other.__dict__, "source_bucket": "another-bucket"})
    record_verification(dynamodb, TABLE, other)

    latest = latest_verification(dynamodb, TABLE, SOURCE_BUCKET)
    assert latest is not None
    assert latest.run_id == "new"
    assert latest.rpo_seconds == 300.0


def _make_buckets(s3: Any, keys: dict[str, bytes]) -> None:
    s3.create_bucket(Bucket=SOURCE_BUCKET)
    s3.create_bucket(Bucket=SCRATCH_BUCKET)
    s3.put_bucket_versioning(Bucket=SOURCE_BUCKET, VersioningConfiguration={"Status": "Enabled"})
    for key, body in keys.items():
        s3.put_object(Bucket=SOURCE_BUCKET, Key=key, Body=body)


@pytest.fixture
def handler_env(monkeypatch: pytest.MonkeyPatch) -> Any:
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("SOURCE_BUCKET", SOURCE_BUCKET)
    monkeypatch.setenv("SCRATCH_BUCKET", SCRATCH_BUCKET)
    monkeypatch.setenv("VERIFICATION_TABLE", TABLE)
    monkeypatch.delenv("SAMPLE_SIZE", raising=False)
    monkeypatch.setattr("ransom_rewind.verification_store._clients", {})


def test_handler_verifies_and_records_the_run(dynamodb: Any, handler_env: None) -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    _make_buckets(s3, {f"docs/{i}.txt": f"report {i}\n".encode() * 50 for i in range(12)})

    payload = verify_handler({"source": "aws.events", "detail-type": "Scheduled Event"})

    assert payload["bucket"] == SOURCE_BUCKET
    assert payload["sample_size"] == 10
    assert payload["verified_count"] == 10
    assert payload["passed"] is True
    assert payload["rto_seconds"] >= 0
    assert payload["rpo_seconds"] is not None and payload["rpo_seconds"] >= 0
    json.dumps(payload)

    latest = latest_verification(dynamodb, TABLE, SOURCE_BUCKET)
    assert latest is not None
    assert latest.to_dict() == payload
    # Scratch copies were cleaned up.
    assert s3.list_objects_v2(Bucket=SCRATCH_BUCKET).get("KeyCount") == 0


def test_handler_respects_sample_size(
    dynamodb: Any, handler_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    _make_buckets(s3, {f"{i}.txt": b"hello world\n" * 10 for i in range(6)})
    monkeypatch.setenv("SAMPLE_SIZE", "3")

    payload = verify_handler({})
    assert payload["sample_size"] == 3


def test_handler_records_failed_run_when_object_is_corrupt(
    dynamodb: Any, handler_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    _make_buckets(s3, {"a.txt": b"clean text\n" * 10})

    real_put = s3.put_object

    def corrupt_put(**kwargs: Any) -> Any:
        kwargs["Body"] = b"corrupted"
        return real_put(**kwargs)

    monkeypatch.setattr(s3, "put_object", corrupt_put)
    monkeypatch.setattr(
        "ransom_rewind.verification_store._client",
        lambda service: s3 if service == "s3" else dynamodb,
    )

    payload = verify_handler({})
    assert payload["passed"] is False
    assert payload["mismatch_count"] == 1
    assert payload["rpo_seconds"] is None
    assert dynamodb.scan(TableName=TABLE)["Count"] == 1


@pytest.mark.parametrize("missing", ["SOURCE_BUCKET", "SCRATCH_BUCKET", "VERIFICATION_TABLE"])
def test_handler_requires_settings(
    handler_env: None, monkeypatch: pytest.MonkeyPatch, missing: str
) -> None:
    monkeypatch.delenv(missing)
    with pytest.raises(VerificationConfigError, match=missing):
        verify_handler({})


@pytest.mark.parametrize("value", ["zero", "0", "-2"])
def test_handler_rejects_bad_sample_size(
    handler_env: None, monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setenv("SAMPLE_SIZE", value)
    with pytest.raises(VerificationConfigError, match="SAMPLE_SIZE"):
        verify_handler({})


def test_empty_legacy_record_cannot_pass() -> None:
    record = record_from_report(_report(()))
    assert not record.passed
    item = to_item(record)
    assert item["passed"] == {"BOOL": False}
    item["passed"] = {"BOOL": True}
    assert not from_item(item).passed


def test_sample_metric_aliases_preserve_legacy_names() -> None:
    report = _report((_result("a", last_modified=T0 - timedelta(seconds=30)),))
    record = record_from_report(report)
    payload = record.to_dict()
    assert payload["sample_duration_seconds"] == payload["rto_seconds"] == 1.25
    assert payload["newest_verified_sample_age_seconds"] == payload["rpo_seconds"] == 30
    assert report.to_dict()["sample_duration_seconds"] == 1.25
    assert report.to_dict()["newest_verified_sample_age_seconds"] == 30
