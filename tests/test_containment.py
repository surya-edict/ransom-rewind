import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from ransom_rewind.containment import (
    DEFAULT_DENY_ACTIONS,
    POLICY_VERSION,
    STATEMENT_ID_PREFIX,
    ContainmentError,
    ContainmentStatus,
    UnresolvedPrincipalError,
    build_deny_statement,
    contain_incident,
    deny_writer,
    get_bucket_policy,
    list_deny_statements,
    remove_deny,
    statement_id_for_principal,
)
from ransom_rewind.incident import Incident, ObjectRef

BUCKET = "rr-contain-bucket"
SECOND_BUCKET = "rr-contain-bucket-2"
ATTACKER = "arn:aws:iam::111122223333:user/compromised-backup"
SECOND_ATTACKER = "arn:aws:iam::111122223333:role/ci-writer"
LOCALSTACK_REQUESTER = "000000000000"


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
        client.create_bucket(Bucket=SECOND_BUCKET)
        yield client


def existing_allow_statement(sid: str = "AllowReadOnly") -> dict:
    return {
        "Sid": sid,
        "Effect": "Allow",
        "Principal": {"AWS": "arn:aws:iam::111122223333:role/reader"},
        "Action": ["s3:GetObject"],
        "Resource": f"arn:aws:s3:::{BUCKET}/*",
    }


class TestStatementHelpers:
    def test_statement_id_is_deterministic_and_alphanumeric(self):
        sid1 = statement_id_for_principal(ATTACKER)
        sid2 = statement_id_for_principal(ATTACKER)
        assert sid1 == sid2
        assert sid1.startswith(STATEMENT_ID_PREFIX)
        assert sid1.isalnum()

    def test_distinct_principals_get_distinct_sids(self):
        assert statement_id_for_principal(ATTACKER) != statement_id_for_principal(SECOND_ATTACKER)

    def test_build_deny_statement_covers_bucket_and_objects(self):
        stmt = build_deny_statement(BUCKET, ATTACKER)
        assert stmt["Sid"] == statement_id_for_principal(ATTACKER)
        assert stmt["Effect"] == "Deny"
        assert stmt["Principal"] == {"AWS": ATTACKER}
        assert stmt["Action"] == list(DEFAULT_DENY_ACTIONS)
        assert stmt["Resource"] == [
            f"arn:aws:s3:::{BUCKET}",
            f"arn:aws:s3:::{BUCKET}/*",
        ]

    def test_build_deny_statement_supports_verified_role_and_custom_partition(self):
        role = "arn:aws-us-gov:iam::111122223333:role/writer"
        stmt = build_deny_statement(BUCKET, role, partition="aws-us-gov")
        assert stmt["Principal"] == {"AWS": role}
        assert stmt["Resource"] == [
            f"arn:aws-us-gov:s3:::{BUCKET}",
            f"arn:aws-us-gov:s3:::{BUCKET}/*",
        ]

    def test_build_deny_statement_deduplicates_actions(self):
        stmt = build_deny_statement(
            BUCKET,
            ATTACKER,
            actions=["s3:PutObject", "s3:DeleteObject", "s3:PutObject"],
        )
        assert stmt["Action"] == ["s3:PutObject", "s3:DeleteObject"]

    @pytest.mark.parametrize("bad_principal", ["", "   ", "*", "arn:aws:iam::1:user/a b", " a"])
    def test_rejects_bad_principal(self, bad_principal):
        with pytest.raises(ValueError):
            statement_id_for_principal(bad_principal)

    @pytest.mark.parametrize("bad_bucket", ["", "a/b", "bad bucket"])
    def test_rejects_bad_bucket(self, bad_bucket):
        with pytest.raises(ValueError):
            build_deny_statement(bad_bucket, ATTACKER)

    def test_rejects_empty_or_malformed_actions(self):
        with pytest.raises(ValueError):
            build_deny_statement(BUCKET, ATTACKER, actions=[])
        with pytest.raises(ValueError):
            build_deny_statement(BUCKET, ATTACKER, actions=["s3:PutObject", ""])


class TestDenyWriter:
    def test_adds_policy_when_bucket_has_none(self, s3):
        result = deny_writer(s3, BUCKET, ATTACKER)

        assert result.status is ContainmentStatus.ADDED
        assert result.changed is True
        assert result.policy_deleted is False
        assert result.statement_id == statement_id_for_principal(ATTACKER)
        assert result.actions == DEFAULT_DENY_ACTIONS

        policy = get_bucket_policy(s3, BUCKET)
        assert policy is not None
        assert policy["Version"] == POLICY_VERSION
        assert policy["Statement"] == [build_deny_statement(BUCKET, ATTACKER)]

    def test_running_twice_is_idempotent_and_does_not_rewrite_policy(self, s3):
        first = deny_writer(s3, BUCKET, ATTACKER)
        assert first.status is ContainmentStatus.ADDED

        puts: list[dict] = []
        s3.meta.events.register(
            "provide-client-params.s3.PutBucketPolicy",
            lambda params, **kwargs: puts.append(dict(params)),
        )

        second = deny_writer(s3, BUCKET, ATTACKER)
        assert second.status is ContainmentStatus.ALREADY_PRESENT
        assert second.changed is False
        assert puts == []

        policy = get_bucket_policy(s3, BUCKET)
        assert policy is not None
        assert len(policy["Statement"]) == 1

    def test_preserves_existing_statements_and_policy_metadata(self, s3):
        allow_stmt = existing_allow_statement()
        original = {
            "Version": POLICY_VERSION,
            "Id": "existing-policy-id",
            "Statement": [allow_stmt],
        }
        s3.put_bucket_policy(Bucket=BUCKET, Policy=json.dumps(original))

        result = deny_writer(s3, BUCKET, ATTACKER)
        assert result.status is ContainmentStatus.ADDED

        policy = get_bucket_policy(s3, BUCKET)
        assert policy is not None
        assert policy["Id"] == "existing-policy-id"
        assert policy["Statement"] == [allow_stmt, build_deny_statement(BUCKET, ATTACKER)]

    def test_handles_single_dict_statement_in_existing_policy(self, s3):
        allow_stmt = existing_allow_statement()
        s3.put_bucket_policy(
            Bucket=BUCKET,
            Policy=json.dumps({"Version": POLICY_VERSION, "Statement": allow_stmt}),
        )

        result = deny_writer(s3, BUCKET, ATTACKER)
        assert result.status is ContainmentStatus.ADDED

        policy = get_bucket_policy(s3, BUCKET)
        assert policy is not None
        assert policy["Statement"] == [allow_stmt, build_deny_statement(BUCKET, ATTACKER)]

    def test_updates_existing_statement_if_actions_changed(self, s3):
        first = deny_writer(s3, BUCKET, ATTACKER, actions=["s3:PutObject"])
        assert first.status is ContainmentStatus.ADDED

        second = deny_writer(s3, BUCKET, ATTACKER)
        assert second.status is ContainmentStatus.UPDATED
        assert second.changed is True

        policy = get_bucket_policy(s3, BUCKET)
        assert policy is not None
        assert len(policy["Statement"]) == 1
        assert policy["Statement"][0]["Action"] == list(DEFAULT_DENY_ACTIONS)

    def test_supports_multiple_principals_in_same_bucket(self, s3):
        r1 = deny_writer(s3, BUCKET, ATTACKER)
        r2 = deny_writer(s3, BUCKET, SECOND_ATTACKER)
        assert r1.status is ContainmentStatus.ADDED
        assert r2.status is ContainmentStatus.ADDED

        managed = list_deny_statements(s3, BUCKET)
        assert len(managed) == 2
        assert {stmt["Principal"]["AWS"] for stmt in managed} == {ATTACKER, SECOND_ATTACKER}

    def test_result_to_dict_is_json_serializable(self, s3):
        result = deny_writer(s3, BUCKET, ATTACKER)
        payload = result.to_dict()
        assert json.loads(json.dumps(payload)) == {
            "bucket": BUCKET,
            "principal": ATTACKER,
            "statement_id": statement_id_for_principal(ATTACKER),
            "status": "added",
            "changed": True,
            "policy_deleted": False,
            "actions": list(DEFAULT_DENY_ACTIONS),
        }


class TestRemoveDeny:
    def test_removes_only_statement_and_deletes_empty_policy(self, s3):
        deny_writer(s3, BUCKET, ATTACKER)

        result = remove_deny(s3, BUCKET, ATTACKER)
        assert result.status is ContainmentStatus.REMOVED
        assert result.changed is True
        assert result.policy_deleted is True
        assert get_bucket_policy(s3, BUCKET) is None

    def test_preserves_other_statements_when_removing(self, s3):
        allow_stmt = existing_allow_statement()
        s3.put_bucket_policy(
            Bucket=BUCKET,
            Policy=json.dumps({"Version": POLICY_VERSION, "Statement": [allow_stmt]}),
        )
        deny_writer(s3, BUCKET, ATTACKER)
        deny_writer(s3, BUCKET, SECOND_ATTACKER)

        result = remove_deny(s3, BUCKET, ATTACKER)
        assert result.status is ContainmentStatus.REMOVED
        assert result.policy_deleted is False

        policy = get_bucket_policy(s3, BUCKET)
        assert policy is not None
        assert policy["Statement"] == [
            allow_stmt,
            build_deny_statement(BUCKET, SECOND_ATTACKER),
        ]

    def test_removing_twice_or_when_no_policy_is_safe(self, s3):
        missing_no_policy = remove_deny(s3, BUCKET, ATTACKER)
        assert missing_no_policy.status is ContainmentStatus.NOT_PRESENT
        assert missing_no_policy.changed is False

        deny_writer(s3, BUCKET, ATTACKER)
        removed = remove_deny(s3, BUCKET, ATTACKER)
        assert removed.status is ContainmentStatus.REMOVED

        second = remove_deny(s3, BUCKET, ATTACKER)
        assert second.status is ContainmentStatus.NOT_PRESENT
        assert second.changed is False

    def test_removing_absent_principal_leaves_existing_policy_untouched(self, s3):
        allow_stmt = existing_allow_statement()
        s3.put_bucket_policy(
            Bucket=BUCKET,
            Policy=json.dumps({"Version": POLICY_VERSION, "Statement": [allow_stmt]}),
        )

        puts: list[dict] = []
        s3.meta.events.register(
            "provide-client-params.s3.PutBucketPolicy",
            lambda params, **kwargs: puts.append(dict(params)),
        )

        result = remove_deny(s3, BUCKET, ATTACKER)
        assert result.status is ContainmentStatus.NOT_PRESENT
        assert puts == []
        policy = get_bucket_policy(s3, BUCKET)
        assert policy is not None
        assert policy["Statement"] == [allow_stmt]


class TestInspectionAndIncident:
    def test_list_deny_statements_ignores_unrelated_statements(self, s3):
        assert list_deny_statements(s3, BUCKET) == []

        s3.put_bucket_policy(
            Bucket=BUCKET,
            Policy=json.dumps(
                {
                    "Version": POLICY_VERSION,
                    "Statement": [existing_allow_statement()],
                }
            ),
        )
        assert list_deny_statements(s3, BUCKET) == []

        deny_writer(s3, BUCKET, ATTACKER)
        managed = list_deny_statements(s3, BUCKET)
        assert managed == [build_deny_statement(BUCKET, ATTACKER)]

    def test_contain_incident_applies_to_all_buckets_in_incident(self, s3):
        t0 = datetime(2026, 12, 20, 10, 0, 0, tzinfo=UTC)
        incident = Incident(
            incident_id="inc-0123456789abcdef0123",
            principal=ATTACKER,
            objects=(
                ObjectRef(BUCKET, "docs/a.pdf"),
                ObjectRef(SECOND_BUCKET, "docs/b.pdf"),
                ObjectRef(BUCKET, "docs/c.pdf"),
            ),
            started_at=t0,
            last_write_at=t0,
            account="111122223333",
            region="us-east-1",
            trigger_event_id="evt-1",
        )

        first = contain_incident(s3, incident)
        assert len(first) == 2
        assert {r.bucket for r in first} == {BUCKET, SECOND_BUCKET}
        assert all(r.status is ContainmentStatus.ADDED for r in first)

        second = contain_incident(s3, incident)
        assert all(r.status is ContainmentStatus.ALREADY_PRESENT for r in second)

    def test_nonexistent_bucket_raises_client_error(self, s3):
        with pytest.raises(ClientError):
            deny_writer(s3, "does-not-exist-bucket", ATTACKER)

    def test_malformed_existing_policy_raises_containment_error(self):
        class BrokenS3:
            def get_bucket_policy(self, Bucket: str) -> dict:
                return {"Policy": "{not json"}

        with pytest.raises(ContainmentError):
            get_bucket_policy(BrokenS3(), BUCKET)

    def test_non_object_statement_entry_raises_containment_error(self):
        class BadStatementS3:
            def get_bucket_policy(self, Bucket: str) -> dict:
                return {"Policy": json.dumps({"Version": POLICY_VERSION, "Statement": ["bad"]})}

        with pytest.raises(ContainmentError):
            deny_writer(BadStatementS3(), BUCKET, ATTACKER)


@pytest.mark.parametrize(
    "principal",
    [
        LOCALSTACK_REQUESTER,
        "111122223333",
        "arn:aws:iam::111122223333:root",
        "s3.amazonaws.com",
        "arn:aws:iam::111122223333:role/*",
    ],
)
def test_unresolved_identity_cannot_change_bucket_policy(s3, principal):
    with pytest.raises(UnresolvedPrincipalError):
        deny_writer(s3, BUCKET, principal)
    assert get_bucket_policy(s3, BUCKET) is None


def test_concurrent_policy_updates_preserve_both_writers():
    class SlowPolicyStore:
        def __init__(self):
            self.policy = {"Version": "2012-10-17", "Statement": []}

        def get_bucket_policy(self, **kwargs):
            snapshot = json.dumps(self.policy)
            time.sleep(0.03)
            return {"Policy": snapshot}

        def put_bucket_policy(self, **kwargs):
            self.policy = json.loads(kwargs["Policy"])

    store = SlowPolicyStore()
    start = threading.Barrier(2)

    def contain(principal):
        start.wait(timeout=3)
        return deny_writer(store, BUCKET, principal)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(contain, [ATTACKER, SECOND_ATTACKER]))
    assert all(result.status is ContainmentStatus.ADDED for result in results)
    assert {s["Principal"]["AWS"] for s in store.policy["Statement"]} == {
        ATTACKER,
        SECOND_ATTACKER,
    }
