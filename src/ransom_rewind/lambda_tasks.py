"""Lambda entry points for the containment and rollback steps of the state machine.

The Step Functions definition in `infra/state_machine.asl.json` calls these two
functions after detection:

* `contain_handler` receives `{"incident": {...}}` from `ContainWriter`. It
  adds the bucket policy Deny statement for the offending principal on every
  bucket named in the incident and returns one result per bucket.
* `rollback_handler` receives `{"incident": {...}, "containment": {...}}`
  from `RollbackObjects`. It restores every affected key in every affected
  bucket to its newest clean version written before `incident.started_at`.
  The return value includes failed and unresolved counts and an explicit
  all_succeeded flag, which CheckRollbackOutcome reads.

The detection step uses `ransom_rewind.handler.lambda_handler` directly.
"""

from __future__ import annotations

import json
import logging
import os
import re
from collections.abc import Mapping
from dataclasses import replace
from datetime import datetime
from typing import Any

import boto3

from ransom_rewind.containment import UnresolvedPrincipalError, contain_incident
from ransom_rewind.incident import Incident, ObjectRef
from ransom_rewind.rollback import BatchRestoreReport, KeyOutcome, restore_keys

logger = logging.getLogger(__name__)

_s3_client: Any = None
DEMO_ACCOUNT = "000000000000"
DEMO_WRITER_ARN = f"arn:aws:iam::{DEMO_ACCOUNT}:role/ransom-rewind-demo-writer"
# Below the 256 KiB States limit to leave room for other state data.
_MAX_ROLLBACK_RESULT_BYTES = 48 * 1024


class IncidentPayloadError(ValueError):
    """The Lambda event does not carry a usable incident."""


def _client() -> Any:
    # Created once per execution environment and reused across warm invocations.
    global _s3_client
    if _s3_client is None:
        _s3_client = boto3.client("s3")
    return _s3_client


def _parse_time(value: Any, field: str) -> datetime:
    if not isinstance(value, str):
        raise IncidentPayloadError(f"incident.{field} must be a timestamp string")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise IncidentPayloadError(f"incident.{field} is not an ISO 8601 time: {value!r}") from exc
    if parsed.tzinfo is None:
        raise IncidentPayloadError(f"incident.{field} must include a time zone")
    return parsed


def _text(payload: Mapping[str, Any], field: str) -> str:
    value = payload.get(field, "")
    if not isinstance(value, str):
        raise IncidentPayloadError(f"incident.{field} must be a string")
    return value


def incident_from_dict(payload: Any) -> Incident:
    """Rebuild an `Incident` from the JSON written by `Incident.to_dict`."""
    if not isinstance(payload, Mapping):
        raise IncidentPayloadError("incident must be a JSON object")

    principal = payload.get("principal")
    if not isinstance(principal, str) or not principal.strip():
        raise IncidentPayloadError("incident.principal must be a non-empty string")

    raw_objects = payload.get("objects")
    if not isinstance(raw_objects, list) or not raw_objects:
        raise IncidentPayloadError("incident.objects must be a non-empty list")
    objects: list[ObjectRef] = []
    for item in raw_objects:
        if not isinstance(item, Mapping):
            raise IncidentPayloadError("each entry in incident.objects must be an object")
        bucket, key = item.get("bucket"), item.get("key")
        if not isinstance(bucket, str) or not isinstance(key, str):
            raise IncidentPayloadError("each entry in incident.objects needs bucket and key")
        version_id = item.get("version_id")
        if version_id is not None and (not isinstance(version_id, str) or not version_id):
            raise IncidentPayloadError("object version_id must be a non-empty string")
        try:
            objects.append(ObjectRef(bucket, key, version_id))
        except ValueError as exc:
            raise IncidentPayloadError(str(exc)) from exc

    return Incident(
        incident_id=_text(payload, "incident_id"),
        principal=principal,
        objects=tuple(objects),
        started_at=_parse_time(payload.get("started_at"), "started_at"),
        last_write_at=_parse_time(
            payload.get("last_write_at", payload.get("started_at")), "last_write_at"
        ),
        account=_text(payload, "account"),
        region=_text(payload, "region"),
        trigger_event_id=_text(payload, "trigger_event_id"),
    )


def _incident_from_event(event: Any) -> Incident:
    if not isinstance(event, Mapping) or "incident" not in event:
        raise IncidentPayloadError("event must be an object with an 'incident' field")
    return incident_from_dict(event["incident"])


def contain_handler(event: Mapping[str, Any], context: object = None) -> dict[str, Any]:
    """Block the incident's principal on every affected bucket."""
    incident = _incident_from_event(event)
    # The emulator only reports its synthetic account. In an explicitly
    # isolated demo, demonstrate a scoped policy using a synthetic role ARN.
    # Never turn an actual account ID into an automatic production Deny.
    requester = incident.principal
    if os.environ.get("RANSOM_REWIND_LOCAL_DEMO") == "true":
        if incident.account != DEMO_ACCOUNT or not re.fullmatch(r"[0-9]{12}", requester):
            raise UnresolvedPrincipalError("Local demo mode requires the synthetic account")
        incident = replace(incident, principal=DEMO_WRITER_ARN)
    results = contain_incident(_client(), incident)
    payload = {
        "incident_id": incident.incident_id,
        "principal": incident.principal,
        "requester": requester,
        "buckets": list(incident.buckets),
        "results": [result.to_dict() for result in results],
    }
    logger.info(json.dumps(payload))
    return payload


def _compact_outcome(outcome: KeyOutcome) -> dict[str, Any]:
    result = outcome.result
    return {
        "key": outcome.key,
        "status": str(outcome.status),
        "attempts": outcome.attempts,
        "error_code": outcome.error_code,
        "error_message": outcome.error_message[:512] if outcome.error_message else None,
        "source_version_id": result.source_version_id if result else None,
        "new_version_id": result.new_version_id if result else None,
        "bytes_restored": result.bytes_restored if result else None,
        "version_checks": len(result.search.checks) if result and result.search else 0,
    }


def _compact_report(report: BatchRestoreReport, incident_id: str) -> dict[str, Any]:
    # Emit one bounded result per key to CloudWatch, rather than carrying full
    # version histories through Step Functions. Local BatchRestoreReport still
    # exposes complete version checks.
    outcomes = [_compact_outcome(outcome) for outcome in report.outcomes]
    for outcome in outcomes:
        logger.info(
            json.dumps(
                {"incident_id": incident_id, "bucket": report.bucket, "rollback_key": outcome}
            )
        )
    return {
        "bucket": report.bucket,
        "total": report.total,
        "restored": report.restored,
        "already_clean": report.already_clean,
        "stayed_deleted": report.stayed_deleted,
        "failed": report.failed,
        "unresolved": report.unresolved,
        "failed_keys": list(report.failed_keys),
        "unresolved_keys": list(report.unresolved_keys),
        "all_succeeded": report.all_succeeded,
        "outcomes": outcomes,
    }


def _result_size(payload: Mapping[str, Any]) -> int:
    return len(json.dumps(payload).encode("utf-8"))


def rollback_handler(event: Mapping[str, Any], context: object = None) -> dict[str, Any]:
    """Restore every affected key to its last clean version before the incident."""
    incident = _incident_from_event(event)
    s3 = _client()
    reports = [
        restore_keys(
            s3,
            bucket,
            [ref.key for ref in incident.objects if ref.bucket == bucket],
            incident.started_at,
            expected_versions={
                ref.key: ref.version_id
                for ref in incident.objects
                if ref.bucket == bucket and ref.version_id is not None
            },
        )
        for bucket in incident.buckets
    ]
    failed_count = sum(report.failed for report in reports)
    unresolved_count = sum(report.unresolved for report in reports)
    payload = {
        "incident_id": incident.incident_id,
        "buckets": list(incident.buckets),
        "restored_count": sum(report.restored for report in reports),
        "failed_count": failed_count,
        "unresolved_count": unresolved_count,
        "all_succeeded": failed_count == 0 and unresolved_count == 0,
        "reports": [_compact_report(report, incident.incident_id) for report in reports],
        "reports_truncated": False,
    }
    if _result_size(payload) > _MAX_ROLLBACK_RESULT_BYTES:
        # Retain authoritative totals and log key details separately.
        payload["reports"] = []
        payload["reports_truncated"] = True
        if _result_size(payload) > _MAX_ROLLBACK_RESULT_BYTES:
            payload["buckets"] = []
    if failed_count or unresolved_count:
        logger.warning(json.dumps({k: v for k, v in payload.items() if k != "reports"}))
    else:
        logger.info(json.dumps({k: v for k, v in payload.items() if k != "reports"}))
    return payload
