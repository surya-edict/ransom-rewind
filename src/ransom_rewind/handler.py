"""Lambda entry point: score each new S3 object as it is written.

EventBridge passes the S3 "Object Created" event to ``lambda_handler``. The
handler parses it, reads the start of the object with a ranged GET, and scores
those bytes with the detector. Only the first ``DetectorConfig.sample_size``
bytes are read, so a 5 GB upload costs the same as a 50 KB one.

Choices worth knowing about:

* The GET asks for the exact version named in the event. If the object has been
  overwritten since, the newer write gets its own event; reading the latest
  version here would score the wrong bytes.
* An empty object is scored without a GET. S3 answers a ranged GET on an empty
  object with ``InvalidRange``.
* If the object or version is gone by the time the handler runs, the result is
  ``skipped`` rather than an error. Retrying cannot bring it back.
* Keys arrive percent-encoded on LocalStack, and reports about real AWS differ.
  The decoded key is tried first; if no such object exists, the key as sent is
  tried before giving up.
* Other S3 event types are ``ignored``. A malformed event raises ``EventError``
  so that it shows up in the Lambda error metrics instead of passing silently.

Suspicious writes are passed to the burst rule as ``bucket/key`` references,
counted per requester. When the rule fires, the result carries an ``Incident``
(``incident.py``) with the principal and the affected objects. In Lambda the
rule keeps its state in the DynamoDB table named by ``BURST_TABLE``; see
``lambda_handler`` for the environment variables. Clean, skipped and ignored
events are never counted.
"""

from __future__ import annotations

import json
import logging
import math
import os
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any, Protocol, runtime_checkable

import boto3
from botocore.exceptions import ClientError

from ransom_rewind.burst import Burst, BurstConfig, EventReceipt, EventRecording
from ransom_rewind.burst_store import DynamoBurstStore
from ransom_rewind.detector import DetectorConfig, Score, score_object
from ransom_rewind.events import NotObjectCreated, ObjectCreated, parse_object_created
from ransom_rewind.incident import Incident, ObjectRef, incident_from_burst

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

# Error codes S3 uses when the key or the requested version does not exist.
_MISSING_CODES = frozenset({"NoSuchKey", "NoSuchVersion", "404"})


class S3Client(Protocol):
    """The one call the handler makes on a boto3 S3 client."""

    def get_object(self, **kwargs: Any) -> dict[str, Any]: ...


class BurstRecorder(Protocol):
    """Anything that applies the burst rule: ``BurstDetector`` or ``DynamoBurstStore``."""

    def record(self, principal: str, key: str, at: datetime) -> Burst | None: ...


@runtime_checkable
class EventBurstRecorder(BurstRecorder, Protocol):
    def lookup_event(self, principal: str, event_token: str) -> EventReceipt | None: ...

    def record_event(
        self,
        principal: str,
        key: str,
        at: datetime,
        event_token: str,
        event_id: str,
        *,
        version_id: str | None = None,
    ) -> EventRecording: ...


class Status(StrEnum):
    SCORED = "scored"
    SKIPPED = "skipped"
    IGNORED = "ignored"


@dataclass(frozen=True)
class ScoredObject:
    """What the handler found for one event. ``to_dict`` gives the Lambda response."""

    status: Status
    detail: str = ""
    bucket: str | None = None
    key: str | None = None
    version_id: str | None = None
    requester: str | None = None
    size: int | None = None
    bytes_read: int = 0
    score: float | None = None
    suspicious: bool = False
    entropy: float | None = None
    detected_kind: str | None = None
    signature: str | None = None
    reasons: tuple[str, ...] = field(default_factory=tuple)
    counted: bool = False
    replayed: bool = False
    incident: Incident | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = str(self.status)
        data["reasons"] = list(self.reasons)
        data["incident"] = self.incident.to_dict() if self.incident else None
        return data


class ObjectMissing(Exception):
    """The object, or the version named in the event, no longer exists."""


def read_head(s3: S3Client, bucket: str, key: str, version_id: str | None, length: int) -> bytes:
    """Return up to ``length`` bytes from the start of the object with a ranged GET."""
    if length < 1:
        raise ValueError("length must be at least 1")
    params: dict[str, Any] = {"Bucket": bucket, "Key": key, "Range": f"bytes=0-{length - 1}"}
    if version_id:
        params["VersionId"] = version_id
    try:
        response = s3.get_object(**params)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code in _MISSING_CODES:
            raise ObjectMissing(f"s3://{bucket}/{key} ({code})") from exc
        if code == "InvalidRange":
            # The object is empty: it was overwritten with zero bytes after the event.
            return b""
        raise
    body = response["Body"]
    try:
        # Read no more than asked for, even if a server ignores the Range header.
        data: bytes = body.read(length)
        return data
    finally:
        body.close()


def _candidate_keys(event: ObjectCreated) -> tuple[str, ...]:
    if event.raw_key != event.key:
        return (event.key, event.raw_key)
    return (event.key,)


def _fetch(s3: S3Client, event: ObjectCreated, length: int) -> tuple[str, bytes]:
    """Read the object, trying the decoded key first. Returns the key used and the bytes."""
    *first, last = _candidate_keys(event)
    for key in first:
        try:
            return key, read_head(s3, event.bucket, key, event.version_id, length)
        except ObjectMissing:
            continue
    return last, read_head(s3, event.bucket, last, event.version_id, length)


def _result(event: ObjectCreated, key: str, data: bytes, score: Score) -> ScoredObject:
    return ScoredObject(
        status=Status.SCORED,
        bucket=event.bucket,
        key=key,
        version_id=event.version_id,
        requester=event.requester,
        size=event.size,
        bytes_read=len(data),
        score=score.score,
        suspicious=score.suspicious,
        entropy=round(score.entropy, 4),
        detected_kind=score.detected_kind,
        signature=str(score.signature),
        reasons=score.reasons,
    )


def _count(created: ObjectCreated, key: str, burst: BurstRecorder) -> Incident | None:
    """Count one suspicious write. Returns an incident when the burst rule fires."""
    ref = str(ObjectRef(created.bucket, key))
    fired = burst.record(created.requester, ref, created.time)
    if fired is None:
        return None
    return incident_from_burst(
        fired,
        account=created.account,
        region=created.region,
        trigger_event_id=created.event_id,
    )


def _event_token(event: ObjectCreated) -> str:
    if event.version_id and event.version_id != "null":
        identity = ("version", event.version_id)
    elif event.sequencer:
        identity = ("sequencer", event.sequencer)
    else:
        identity = ("event", event.event_id)
    return json.dumps([event.account, event.region, event.bucket, event.raw_key, *identity])


def _receipt_incident(event: ObjectCreated, receipt: EventReceipt) -> Incident | None:
    if receipt.burst is None:
        return None
    return incident_from_burst(
        receipt.burst, account=event.account, region=event.region, trigger_event_id=receipt.event_id
    )


def handle(
    event: Mapping[str, Any],
    s3: S3Client,
    config: DetectorConfig | None = None,
    burst: BurstRecorder | None = None,
) -> ScoredObject:
    """Parse one EventBridge event, read the start of the object and score it.

    With ``burst`` given, a suspicious write is counted and the result carries
    an incident when the rule fires. Without it the object is only scored.
    """
    cfg = config or DetectorConfig()
    try:
        created = parse_object_created(event)
    except NotObjectCreated as exc:
        return ScoredObject(status=Status.IGNORED, detail=str(exc))

    token = _event_token(created)
    if isinstance(burst, EventBurstRecorder):
        receipt = burst.lookup_event(created.requester, token)
        if receipt is not None:
            return ScoredObject(
                status=Status.SCORED,
                bucket=created.bucket,
                key=receipt.key.partition("/")[2],
                version_id=created.version_id,
                requester=created.requester,
                size=created.size,
                suspicious=True,
                replayed=True,
                incident=_receipt_incident(created, receipt),
            )

    if created.size == 0:
        key, data = created.key, b""
    else:
        try:
            key, data = _fetch(s3, created, cfg.sample_size)
        except ObjectMissing as exc:
            return ScoredObject(
                status=Status.SKIPPED,
                detail=f"object no longer exists: {exc}",
                bucket=created.bucket,
                key=created.key,
                version_id=created.version_id,
                requester=created.requester,
                size=created.size,
            )

    result = _result(created, key, data, score_object(key, data, cfg))
    if not result.suspicious or burst is None:
        return result
    if isinstance(burst, EventBurstRecorder):
        recording = burst.record_event(
            created.requester,
            str(ObjectRef(created.bucket, key)),
            created.time,
            token,
            created.event_id,
            version_id=created.version_id,
        )
        return replace(
            result,
            counted=not recording.replayed,
            replayed=recording.replayed,
            incident=_receipt_incident(created, recording.receipt),
        )
    return replace(result, counted=True, incident=_count(created, key, burst))


_s3_client: S3Client | None = None
_burst_store: BurstRecorder | None = None


def _client() -> S3Client:
    # Created once per execution environment and reused across warm invocations.
    global _s3_client
    if _s3_client is None:
        _s3_client = boto3.client("s3")
    return _s3_client


def _positive_number(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a number, got {raw!r}") from exc
    if not (math.isfinite(value) and value > 0):
        raise ValueError(f"{name} must be a finite number above zero, got {raw!r}")
    return value


def burst_config_from_env() -> BurstConfig:
    """Read ``BURST_THRESHOLD`` and ``BURST_WINDOW_SECONDS``, falling back to the defaults."""
    defaults = BurstConfig()
    threshold = _positive_number("BURST_THRESHOLD", defaults.threshold)
    if threshold != int(threshold):
        raise ValueError(f"BURST_THRESHOLD must be a whole number, got {threshold}")
    window = _positive_number("BURST_WINDOW_SECONDS", defaults.window.total_seconds())
    return BurstConfig(threshold=int(threshold), window=timedelta(seconds=window))


def _burst() -> BurstRecorder | None:
    # Built once per execution environment, like the S3 client.
    global _burst_store
    if _burst_store is None:
        table = os.environ.get("BURST_TABLE", "").strip()
        if not table:
            return None
        _burst_store = DynamoBurstStore(table, config=burst_config_from_env())
    return _burst_store


def lambda_handler(event: Mapping[str, Any], context: object = None) -> dict[str, Any]:
    """Score the object and, if ``BURST_TABLE`` is set, apply the burst rule.

    Environment variables:

    * ``BURST_TABLE``: DynamoDB table for the burst state. Without it the
      handler only scores objects and never raises an incident, and every
      suspicious result says so in the log.
    * ``BURST_THRESHOLD`` and ``BURST_WINDOW_SECONDS``: the burst rule, 10
      writes in 60 seconds by default.
    """
    burst = _burst()
    result = handle(event, _client(), burst=burst)
    payload = result.to_dict()
    if result.suspicious:
        logger.warning(json.dumps(payload))
    else:
        logger.info(json.dumps(payload))
    if result.suspicious and burst is None:
        logger.warning("BURST_TABLE is not set; suspicious writes are not being counted")
    if result.incident is not None:
        logger.error(json.dumps({"incident": payload["incident"]}))
    return payload
