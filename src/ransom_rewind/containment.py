"""Contain a ransomware writer by adding a Deny statement to the bucket policy.

When an incident has a verified IAM user or role, containment blocks it from writing
more objects, deleting objects or versions, or changing the bucket's policy or
versioning settings. Existing statements in the bucket policy are left intact,
and each managed statement gets a deterministic ``Sid`` derived from the
principal so adding or removing it is idempotent. Account-only or service
requester identities are refused before a policy is read or changed. Policy
mutations are serialized within a process; the deployment also serializes the
containment Lambda.

LocalStack stores bucket policy Deny statements but does not enforce them on
subsequent requests, so verification checks the stored policy document rather
than expecting a write to fail.
"""

from __future__ import annotations

import hashlib
import json
import re
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from botocore.exceptions import ClientError

from ransom_rewind.incident import Incident

POLICY_VERSION = "2012-10-17"
STATEMENT_ID_PREFIX = "RansomRewindDeny"
_SID_HEX_LENGTH = 16
_POLICY_LOCK = threading.RLock()

DEFAULT_DENY_ACTIONS: tuple[str, ...] = (
    "s3:PutObject",
    "s3:PutObjectAcl",
    "s3:DeleteObject",
    "s3:DeleteObjectVersion",
    "s3:PutBucketPolicy",
    "s3:DeleteBucketPolicy",
    "s3:PutBucketVersioning",
)


class ContainmentError(Exception):
    """Raised when an existing bucket policy cannot be parsed safely."""


class UnresolvedPrincipalError(ContainmentError):
    """The event does not identify a specific IAM user or role."""


class ContainmentStatus(StrEnum):
    ADDED = "added"
    ALREADY_PRESENT = "already_present"
    UPDATED = "updated"
    REMOVED = "removed"
    NOT_PRESENT = "not_present"


@dataclass(frozen=True)
class ContainmentResult:
    """Outcome of adding or removing a writer Deny statement on one bucket."""

    bucket: str
    principal: str
    statement_id: str
    status: ContainmentStatus
    policy_deleted: bool = False
    actions: tuple[str, ...] = ()

    @property
    def changed(self) -> bool:
        return self.status in {
            ContainmentStatus.ADDED,
            ContainmentStatus.UPDATED,
            ContainmentStatus.REMOVED,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "bucket": self.bucket,
            "principal": self.principal,
            "statement_id": self.statement_id,
            "status": self.status.value,
            "changed": self.changed,
            "policy_deleted": self.policy_deleted,
            "actions": list(self.actions),
        }


def _validate_bucket(bucket: str) -> str:
    if not bucket or "/" in bucket or any(ch.isspace() for ch in bucket):
        raise ValueError(f"bad bucket name {bucket!r}")
    return bucket


def _validate_principal(principal: str) -> str:
    cleaned = principal.strip()
    if not cleaned or cleaned != principal or any(ch.isspace() for ch in cleaned):
        raise ValueError(f"bad principal {principal!r}")
    if cleaned == "*":
        raise ValueError("refusing to deny wildcard principal '*'")
    return cleaned


def _validate_actions(actions: Sequence[str]) -> tuple[str, ...]:
    if not actions:
        raise ValueError("actions must not be empty")
    deduped: list[str] = []
    seen: set[str] = set()
    for action in actions:
        if not action or any(ch.isspace() for ch in action):
            raise ValueError(f"bad S3 action {action!r}")
        if action not in seen:
            seen.add(action)
            deduped.append(action)
    return tuple(deduped)


def statement_id_for_principal(principal: str) -> str:
    """Return a deterministic, alphanumeric Sid for a principal's Deny statement."""
    cleaned = _validate_principal(principal)
    digest = hashlib.sha256(cleaned.encode()).hexdigest()[:_SID_HEX_LENGTH]
    return f"{STATEMENT_ID_PREFIX}{digest}"


def build_deny_statement(
    bucket: str,
    principal: str,
    *,
    actions: Sequence[str] = DEFAULT_DENY_ACTIONS,
    partition: str = "aws",
) -> dict[str, Any]:
    """Build the S3 bucket policy Deny statement for a single principal."""
    _validate_bucket(bucket)
    cleaned_principal = _validate_principal(principal)
    action_tuple = _validate_actions(actions)
    if not partition or any(ch.isspace() for ch in partition):
        raise ValueError(f"bad partition {partition!r}")

    # EventBridge's requester is generally an account ID, not a writer identity.
    # An account or root ARN would also deny unrelated users and the rollback role.
    if not re.fullmatch(
        rf"arn:{re.escape(partition)}:iam::[0-9]{{12}}:(?:user|role)/[^*?\s]+",
        cleaned_principal,
    ):
        raise UnresolvedPrincipalError(
            "Containment requires a verified IAM user or role ARN; "
            "account IDs, root ARNs and service principals are not safe writer identities"
        )

    return {
        "Sid": statement_id_for_principal(cleaned_principal),
        "Effect": "Deny",
        "Principal": {"AWS": cleaned_principal},
        "Action": list(action_tuple),
        "Resource": [
            f"arn:{partition}:s3:::{bucket}",
            f"arn:{partition}:s3:::{bucket}/*",
        ],
    }


def _error_code(exc: ClientError) -> str:
    error = exc.response.get("Error")
    if isinstance(error, dict):
        code = error.get("Code")
        if isinstance(code, str):
            return code
    return ""


def get_bucket_policy(s3_client: Any, bucket: str) -> dict[str, Any] | None:
    """Fetch and parse a bucket's policy, or return ``None`` if it has none."""
    _validate_bucket(bucket)
    try:
        response = s3_client.get_bucket_policy(Bucket=bucket)
    except ClientError as exc:
        if _error_code(exc) == "NoSuchBucketPolicy":
            return None
        raise

    raw = response.get("Policy")
    if not isinstance(raw, str):
        raise ContainmentError(f"bucket {bucket!r} returned a non-string Policy")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ContainmentError(f"bucket {bucket!r} policy is not valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ContainmentError(f"bucket {bucket!r} policy must be a JSON object")
    return parsed


def _extract_statements(policy: dict[str, Any], bucket: str) -> list[dict[str, Any]]:
    raw_statements = policy.get("Statement")
    if raw_statements is None:
        return []
    if isinstance(raw_statements, dict):
        return [dict(raw_statements)]
    if isinstance(raw_statements, list):
        statements: list[dict[str, Any]] = []
        for entry in raw_statements:
            if not isinstance(entry, dict):
                raise ContainmentError(f"bucket {bucket!r} policy has a non-object Statement entry")
            statements.append(dict(entry))
        return statements
    raise ContainmentError(f"bucket {bucket!r} policy Statement must be an object or list")


def _put_policy(s3_client: Any, bucket: str, policy: dict[str, Any]) -> None:
    s3_client.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))


def deny_writer(
    s3_client: Any,
    bucket: str,
    principal: str,
    *,
    actions: Sequence[str] = DEFAULT_DENY_ACTIONS,
    partition: str = "aws",
) -> ContainmentResult:
    """Add (or update) a Deny statement for ``principal`` in ``bucket``'s policy.

    Existing statements are preserved. Running this twice for the same principal
    and actions is a no-op and returns ``ContainmentStatus.ALREADY_PRESENT``.
    """
    with _POLICY_LOCK:
        statement = build_deny_statement(bucket, principal, actions=actions, partition=partition)
        sid = str(statement["Sid"])
        action_tuple = tuple(statement["Action"])

        existing_policy = get_bucket_policy(s3_client, bucket)
        if existing_policy is None:
            new_policy: dict[str, Any] = {
                "Version": POLICY_VERSION,
                "Statement": [statement],
            }
            _put_policy(s3_client, bucket, new_policy)
            return ContainmentResult(
                bucket=bucket,
                principal=principal,
                statement_id=sid,
                status=ContainmentStatus.ADDED,
                actions=action_tuple,
            )

        statements = _extract_statements(existing_policy, bucket)
        for index, existing in enumerate(statements):
            if existing.get("Sid") == sid:
                if existing == statement:
                    return ContainmentResult(
                        bucket=bucket,
                        principal=principal,
                        statement_id=sid,
                        status=ContainmentStatus.ALREADY_PRESENT,
                        actions=action_tuple,
                    )
                updated_statements = list(statements)
                updated_statements[index] = statement
                updated_policy = dict(existing_policy)
                updated_policy.setdefault("Version", POLICY_VERSION)
                updated_policy["Statement"] = updated_statements
                _put_policy(s3_client, bucket, updated_policy)
                return ContainmentResult(
                    bucket=bucket,
                    principal=principal,
                    statement_id=sid,
                    status=ContainmentStatus.UPDATED,
                    actions=action_tuple,
                )

        updated_policy = dict(existing_policy)
        updated_policy.setdefault("Version", POLICY_VERSION)
        updated_policy["Statement"] = [*statements, statement]
        _put_policy(s3_client, bucket, updated_policy)
        return ContainmentResult(
            bucket=bucket,
            principal=principal,
            statement_id=sid,
            status=ContainmentStatus.ADDED,
            actions=action_tuple,
        )


def remove_deny(
    s3_client: Any,
    bucket: str,
    principal: str,
) -> ContainmentResult:
    """Remove the Ransom-Rewind Deny statement for ``principal`` from ``bucket``.

    Unrelated statements are kept untouched. If removing the statement leaves
    no statements in the policy, the bucket policy is deleted. Safe to run when
    the statement or bucket policy does not exist.
    """
    with _POLICY_LOCK:
        _validate_bucket(bucket)
        sid = statement_id_for_principal(principal)

        existing_policy = get_bucket_policy(s3_client, bucket)
        if existing_policy is None:
            return ContainmentResult(
                bucket=bucket,
                principal=principal,
                statement_id=sid,
                status=ContainmentStatus.NOT_PRESENT,
            )

        statements = _extract_statements(existing_policy, bucket)
        remaining = [stmt for stmt in statements if stmt.get("Sid") != sid]
        if len(remaining) == len(statements):
            return ContainmentResult(
                bucket=bucket,
                principal=principal,
                statement_id=sid,
                status=ContainmentStatus.NOT_PRESENT,
            )

        if not remaining:
            s3_client.delete_bucket_policy(Bucket=bucket)
            return ContainmentResult(
                bucket=bucket,
                principal=principal,
                statement_id=sid,
                status=ContainmentStatus.REMOVED,
                policy_deleted=True,
            )

        updated_policy = dict(existing_policy)
        updated_policy.setdefault("Version", POLICY_VERSION)
        updated_policy["Statement"] = remaining
        _put_policy(s3_client, bucket, updated_policy)
        return ContainmentResult(
            bucket=bucket,
            principal=principal,
            statement_id=sid,
            status=ContainmentStatus.REMOVED,
            policy_deleted=False,
        )


def list_deny_statements(s3_client: Any, bucket: str) -> list[dict[str, Any]]:
    """Return all Ransom-Rewind Deny statements currently in ``bucket``'s policy."""
    policy = get_bucket_policy(s3_client, bucket)
    if policy is None:
        return []
    statements = _extract_statements(policy, bucket)
    return [
        stmt
        for stmt in statements
        if isinstance(stmt.get("Sid"), str) and stmt["Sid"].startswith(STATEMENT_ID_PREFIX)
    ]


def contain_incident(
    s3_client: Any,
    incident: Incident,
    *,
    actions: Sequence[str] = DEFAULT_DENY_ACTIONS,
    partition: str = "aws",
) -> tuple[ContainmentResult, ...]:
    """Apply ``deny_writer`` for an incident's principal across every affected bucket."""
    return tuple(
        deny_writer(
            s3_client,
            bucket,
            incident.principal,
            actions=actions,
            partition=partition,
        )
        for bucket in incident.buckets
    )
