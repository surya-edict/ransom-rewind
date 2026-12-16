"""Turn an EventBridge "Object Created" event from S3 into a small dataclass.

The bucket sends its events to EventBridge (``EventBridgeConfiguration`` in the
bucket notification settings). A rule matches ``source: aws.s3`` and
``detail-type: Object Created`` and passes the whole event to the Lambda. Only
a few fields matter to the rest of the code: where the object is, which
version was written, how big it is, and who wrote it.

Two details seen on LocalStack 4.14.0 (the sample events in ``tests/data/``
were captured there):

* The object key is percent-encoded: ``finance/q3 report.pdf`` arrives as
  ``finance/q3%20report.pdf`` and ``+`` arrives as ``%2B``. ``key`` holds the
  decoded key and ``raw_key`` the key as sent. Reports about real AWS differ on
  whether EventBridge encodes keys, so decoding can be turned off with
  ``decode_key=False``.
* A multipart upload has the reason ``s3:ObjectCreated:CompleteMultipartUpload``
  where AWS documents ``CompleteMultipartUpload``. The prefix is removed.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from urllib.parse import unquote

S3_SOURCE = "aws.s3"
OBJECT_CREATED = "Object Created"
_REASON_PREFIX = "s3:ObjectCreated:"


class EventError(ValueError):
    """The event is not a usable S3 Object Created event."""


class NotObjectCreated(EventError):
    """A valid S3 event of another type, for example "Object Deleted".

    The handler can skip these quietly. Other ``EventError`` cases point at a
    wrong rule or a broken event and should be logged.
    """


@dataclass(frozen=True)
class ObjectCreated:
    event_id: str
    time: datetime
    region: str
    account: str
    bucket: str
    key: str
    raw_key: str
    version_id: str | None
    size: int
    etag: str | None
    sequencer: str | None
    requester: str
    source_ip: str | None
    reason: str

    @property
    def s3_uri(self) -> str:
        return f"s3://{self.bucket}/{self.key}"


def _section(data: Mapping[str, Any], name: str) -> Mapping[str, Any]:
    value = data.get(name)
    if not isinstance(value, Mapping):
        raise EventError(f"missing or invalid '{name}'")
    return value


def _text(data: Mapping[str, Any], name: str) -> str:
    value = data.get(name)
    if not isinstance(value, str) or not value:
        raise EventError(f"missing or empty '{name}'")
    return value


def _optional_text(data: Mapping[str, Any], name: str) -> str | None:
    value = data.get(name)
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise EventError(f"'{name}' must be a string")
    return value


def _parse_time(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise EventError(f"bad event time {value!r}") from exc
    if parsed.tzinfo is None:
        raise EventError(f"event time {value!r} has no time zone")
    return parsed


def _parse_size(value: object) -> int:
    # bool is a subclass of int, so rule it out explicitly.
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise EventError(f"bad object size {value!r}")
    return value


def _decode_key(raw_key: str) -> str:
    try:
        return unquote(raw_key, errors="strict")
    except UnicodeDecodeError as exc:
        raise EventError(f"object key {raw_key!r} is not valid percent-encoded UTF-8") from exc


def normalise_reason(reason: str) -> str:
    """``s3:ObjectCreated:CompleteMultipartUpload`` -> ``CompleteMultipartUpload``."""
    return reason.removeprefix(_REASON_PREFIX)


def parse_object_created(event: Mapping[str, Any], *, decode_key: bool = True) -> ObjectCreated:
    """Parse one EventBridge event. Raises ``EventError`` if it cannot be used."""
    if not isinstance(event, Mapping):
        raise EventError("event must be a JSON object")
    if event.get("source") != S3_SOURCE:
        raise EventError(f"not an S3 event (source is {event.get('source')!r})")
    detail_type = event.get("detail-type")
    if detail_type != OBJECT_CREATED:
        raise NotObjectCreated(f"ignoring S3 event of type {detail_type!r}")

    detail = _section(event, "detail")
    bucket = _text(_section(detail, "bucket"), "name")
    obj = _section(detail, "object")
    raw_key = _text(obj, "key")
    key = _decode_key(raw_key) if decode_key else raw_key

    return ObjectCreated(
        event_id=_text(event, "id"),
        time=_parse_time(_text(event, "time")),
        region=_text(event, "region"),
        account=_text(event, "account"),
        bucket=bucket,
        key=key,
        raw_key=raw_key,
        version_id=_optional_text(obj, "version-id"),
        size=_parse_size(obj.get("size")),
        etag=_optional_text(obj, "etag"),
        sequencer=_optional_text(obj, "sequencer"),
        requester=_text(detail, "requester"),
        source_ip=_optional_text(detail, "source-ip-address"),
        reason=normalise_reason(_text(detail, "reason")),
    )
