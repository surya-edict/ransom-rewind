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

The handler returns the result and does not act on it yet. Passing suspicious
writes to the burst store (``burst_store``) and raising incidents is the next
step on the roadmap.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any

import boto3
from botocore.exceptions import ClientError

from ransom_rewind.detector import DetectorConfig, Score, score_object
from ransom_rewind.events import NotObjectCreated, ObjectCreated, parse_object_created

logger = logging.getLogger(__name__)
logger.setLevel(logging.INFO)

# Error codes S3 uses when the key or the requested version does not exist.
_MISSING_CODES = frozenset({"NoSuchKey", "NoSuchVersion", "404"})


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

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = str(self.status)
        data["reasons"] = list(self.reasons)
        return data


class ObjectMissing(Exception):
    """The object, or the version named in the event, no longer exists."""


def read_head(s3: Any, bucket: str, key: str, version_id: str | None, length: int) -> bytes:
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
        return body.read(length)
    finally:
        body.close()


def _candidate_keys(event: ObjectCreated) -> tuple[str, ...]:
    if event.raw_key != event.key:
        return (event.key, event.raw_key)
    return (event.key,)


def _fetch(s3: Any, event: ObjectCreated, length: int) -> tuple[str, bytes]:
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


def handle(event: Mapping[str, Any], s3: Any, config: DetectorConfig | None = None) -> ScoredObject:
    """Parse one EventBridge event, read the start of the object and score it."""
    cfg = config or DetectorConfig()
    try:
        created = parse_object_created(event)
    except NotObjectCreated as exc:
        return ScoredObject(status=Status.IGNORED, detail=str(exc))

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

    return _result(created, key, data, score_object(key, data, cfg))


_s3_client: Any = None


def _client() -> Any:
    # Created once per execution environment and reused across warm invocations.
    global _s3_client
    if _s3_client is None:
        _s3_client = boto3.client("s3")
    return _s3_client


def lambda_handler(event: Mapping[str, Any], context: Any = None) -> dict[str, Any]:
    result = handle(event, _client())
    payload = result.to_dict()
    if result.suspicious:
        logger.warning(json.dumps(payload))
    else:
        logger.info(json.dumps(payload))
    return payload
