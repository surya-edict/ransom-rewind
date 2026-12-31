"""Tests for the containment and rollback Lambda entry points (moto, no network)."""

from __future__ import annotations

import json
import random
from datetime import UTC, datetime, timedelta
from typing import Any

import boto3
import pytest
from moto import mock_aws

from ransom_rewind.containment import (
    UnresolvedPrincipalError,
    get_bucket_policy,
    list_deny_statements,
)
from ransom_rewind.lambda_tasks import (
    DEMO_WRITER_ARN,
    IncidentPayloadError,
    contain_handler,
    incident_from_dict,
    rollback_handler,
)

BUCKET = "rr-tasks-bucket"
ATTACKER = "arn:aws:iam::111122223333:user/compromised-backup"
T0 = datetime(2026, 12, 22, 9, 0, 0, tzinfo=UTC)
CLEAN = b"Quarterly finance notes\n- reconcile accounts\n- archive reports\n" * 20


class Clock:
    def __init__(self) -> None:
        self.now = T0


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    c = Clock()
    monkeypatch.setattr("moto.s3.models.utcnow", lambda: c.now.replace(tzinfo=None))
    return c


@pytest.fixture
def s3(monkeypatch: pytest.MonkeyPatch, clock: Clock) -> Any:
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


def _incident(keys: list[str], started_at: datetime) -> dict[str, Any]:
    def utc(value: datetime) -> str:
        return value.isoformat().replace("+00:00", "Z")

    return {
        "incident_id": "inc-test",
        "principal": ATTACKER,
        "account": "111122223333",
        "region": "us-east-1",
        "buckets": [BUCKET],
        "object_count": len(keys),
        "objects": [{"bucket": BUCKET, "key": key} for key in keys],
        "started_at": utc(started_at),
        "last_write_at": utc(started_at + timedelta(seconds=30)),
        "trigger_event_id": "evt-test",
    }


def test_incident_from_dict_round_trip() -> None:
    payload = _incident(["a.txt", "dir/b.txt"], T0)
    incident = incident_from_dict(payload)
    assert incident.principal == ATTACKER
    assert incident.keys == ("a.txt", "dir/b.txt")
    assert incident.started_at == T0
    assert incident.to_dict()["objects"] == payload["objects"]


_OBJ = [{"bucket": BUCKET, "key": "a"}]
_START = "2026-12-22T09:00:00Z"


@pytest.mark.parametrize(
    "payload",
    [
        None,
        [],
        {},
        {"principal": ATTACKER, "objects": [], "started_at": _START},
        {"principal": "", "objects": _OBJ, "started_at": _START},
        {"principal": ATTACKER, "objects": [{"bucket": BUCKET}], "started_at": _START},
        {"principal": ATTACKER, "objects": _OBJ, "started_at": "yesterday"},
        {"principal": ATTACKER, "objects": _OBJ, "started_at": "2026-12-22T09:00:00"},
    ],
)
def test_incident_from_dict_rejects_bad_payloads(payload: Any) -> None:
    with pytest.raises(IncidentPayloadError):
        incident_from_dict(payload)


def test_handlers_require_incident_field() -> None:
    with pytest.raises(IncidentPayloadError):
        contain_handler({})
    with pytest.raises(IncidentPayloadError):
        rollback_handler({"containment": {}})


def test_contain_handler_adds_deny_once(s3: Any) -> None:
    event = {"incident": _incident(["a.txt"], T0)}
    first = contain_handler(event)
    assert first["principal"] == ATTACKER
    assert first["buckets"] == [BUCKET]
    assert [r["status"] for r in first["results"]] == ["added"]

    second = contain_handler(event)
    assert [r["status"] for r in second["results"]] == ["already_present"]

    assert get_bucket_policy(s3, BUCKET) is not None
    denies = list_deny_statements(s3, BUCKET)
    assert len(denies) == 1
    assert denies[0]["Principal"] == {"AWS": ATTACKER}
    json.dumps(first)  # the result must be JSON serialisable for Step Functions


def test_rollback_handler_restores_clean_versions_and_reports_failed_count(
    s3: Any, clock: Clock
) -> None:
    keys = ["docs/a.txt", "docs/b.txt", "docs/c.txt"]
    for key in keys:
        s3.put_object(Bucket=BUCKET, Key=key, Body=CLEAN)
    incident_start = T0 + timedelta(minutes=5)
    clock.now = incident_start + timedelta(seconds=1)
    for i, key in enumerate(keys):
        s3.put_object(Bucket=BUCKET, Key=key, Body=random.Random(i).randbytes(8192))
    for key in keys:
        assert s3.get_object(Bucket=BUCKET, Key=key)["Body"].read() != CLEAN

    result = rollback_handler({"incident": _incident(keys, incident_start), "containment": {}})
    assert result["failed_count"] == 0
    assert result["restored_count"] == 3
    assert result["all_succeeded"] is True
    for key in keys:
        assert s3.get_object(Bucket=BUCKET, Key=key)["Body"].read() == CLEAN

    again = rollback_handler({"incident": _incident(keys, incident_start)})
    assert again["failed_count"] == 0
    json.dumps(again)


def test_containment_account_only_fails_closed(s3: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RANSOM_REWIND_LOCAL_DEMO", raising=False)
    raw = _incident(["a.txt"], T0)
    raw["principal"] = raw["account"]
    with pytest.raises(UnresolvedPrincipalError):
        contain_handler({"incident": raw})
    assert get_bucket_policy(s3, BUCKET) is None


def test_demo_uses_only_synthetic_role(s3: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RANSOM_REWIND_LOCAL_DEMO", "true")
    raw = _incident(["a.txt"], T0)
    # LocalStack event fixtures have a zero owner account and a nonzero requester.
    raw["principal"] = "074255357339"
    raw["account"] = "000000000000"
    result = contain_handler({"incident": raw})
    assert result["principal"] == DEMO_WRITER_ARN
    assert result["requester"] == "074255357339"
    assert list_deny_statements(s3, BUCKET)[0]["Principal"] == {"AWS": DEMO_WRITER_ARN}


def test_demo_mode_does_not_allow_real_account(s3: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RANSOM_REWIND_LOCAL_DEMO", "true")
    raw = _incident(["a.txt"], T0)
    raw["principal"] = raw["account"]
    with pytest.raises(UnresolvedPrincipalError):
        contain_handler({"incident": raw})
    assert get_bucket_policy(s3, BUCKET) is None


def test_rollback_handler_reports_unresolved_key_as_incomplete(s3: Any) -> None:
    result = rollback_handler({"incident": _incident(["missing.txt"], T0)})
    assert result["restored_count"] == 0
    assert result["failed_count"] == 0
    assert result["unresolved_count"] == 1
    assert result["all_succeeded"] is False
    assert result["reports"][0]["unresolved_keys"] == ["missing.txt"]


def test_incident_version_id_round_trip() -> None:
    payload = _incident(["notes.txt"], T0)
    payload["objects"][0]["version_id"] = "v-123"
    incident = incident_from_dict(payload)
    assert incident.objects[0].version_id == "v-123"
    assert incident.to_dict()["objects"] == payload["objects"]


def test_rollback_workflow_result_stays_bounded_with_long_histories(monkeypatch):
    class HistoryOnly:
        def list_object_versions(self, **kwargs):
            return {
                "Versions": [
                    {
                        "Key": kwargs["Prefix"],
                        "VersionId": f"{i:04d}-abcdefghijklmnopqrstuvwx",
                        "LastModified": T0 + timedelta(seconds=400 - i),
                        "IsLatest": i == 0,
                        "Size": 1,
                        "ETag": f"v{i}",
                    }
                    for i in range(300)
                ]
            }

    monkeypatch.setattr("ransom_rewind.lambda_tasks._s3_client", HistoryOnly())
    payload = _incident([f"file{i}.txt" for i in range(10)], T0)
    result = rollback_handler({"incident": payload})
    assert result["unresolved_count"] == 10
    assert not result["all_succeeded"]
    assert len(json.dumps(result).encode("utf-8")) < 48 * 1024
    assert all(outcome["version_checks"] == 300 for outcome in result["reports"][0]["outcomes"])


def test_rollback_compact_result_truncates_details_but_not_counts(monkeypatch):
    class NoHistory:
        def list_object_versions(self, **kwargs):
            return {}

    monkeypatch.setattr("ransom_rewind.lambda_tasks._s3_client", NoHistory())
    payload = _incident(["x" * 900 + str(i) for i in range(70)], T0)
    result = rollback_handler({"incident": payload})
    assert result["unresolved_count"] == 70
    assert not result["all_succeeded"]
    assert result["reports_truncated"]
    assert result["reports"] == []
    assert len(json.dumps(result).encode("utf-8")) < 48 * 1024
