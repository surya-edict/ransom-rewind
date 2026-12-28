"""Record the RTO and RPO of each restore verification run in DynamoDB.

``verifier.verify_restore`` restores a random sample of
objects into a scratch bucket and compares SHA-256 hashes. This module turns
the resulting ``VerificationReport`` into one DynamoDB item with the recovery
time (RTO) and recovery point (RPO) measured by that run, and provides the
Lambda entry point that the nightly EventBridge schedule invokes.

Metrics
-------

* **RTO** is the wall-clock time of the whole verification run, in seconds:
  listing the bucket, sampling, restoring every sampled object into the
  scratch bucket, reading it back, and comparing hashes. It is the time it
  takes to recover the sample, so it stands in for the recovery time of the
  bucket.
* **RPO** is the age, at the start of the run, of the newest object version
  that was restored and verified, in seconds. It answers "how recent is the
  data we just proved we can recover". When no sampled object verified, the
  RPO is unknown and stored as absent.

Table layout
------------

The table ``<name_prefix>-verification-results`` (see ``infra/main.tf``) has
partition key ``bucket`` and sort key ``run_at``:

* ``bucket`` is the source bucket that was checked.
* ``run_at`` is the UTC start time in a fixed-width form
  (``YYYY-MM-DDTHH:MM:SS.ffffffZ``) followed by ``#`` and the run id. The
  fixed width keeps the sort order equal to time order, and the run id keeps
  two runs that start in the same microsecond apart. A query on ``bucket``
  with ``ScanIndexForward=False`` and ``Limit=1`` returns the latest run.

Numbers are stored as DynamoDB numbers with six decimal places. Optional
timestamps are left out of the item when they are unknown.
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, Protocol

import boto3

from ransom_rewind.burst import require_aware
from ransom_rewind.verifier import VerificationReport, VerifierConfig, verify_restore

logger = logging.getLogger(__name__)

DEFAULT_SAMPLE_SIZE = 10

_SECONDS_PLACES = Decimal("0.000001")


class DynamoDBClient(Protocol):
    """The DynamoDB calls this module makes on a boto3 DynamoDB client."""

    def put_item(self, **kwargs: Any) -> dict[str, Any]: ...

    def query(self, **kwargs: Any) -> dict[str, Any]: ...


class VerificationConfigError(ValueError):
    """The Lambda environment is missing a setting the nightly run needs."""


@dataclass(frozen=True)
class VerificationRecord:
    """One verification run as stored in the verification results table."""

    bucket: str
    run_at: str
    run_id: str
    scratch_bucket: str
    started_at: datetime
    finished_at: datetime
    rto_seconds: float
    rpo_seconds: float | None
    total_objects: int
    sample_size: int
    verified_count: int
    mismatch_count: int
    missing_count: int
    error_count: int
    passed: bool
    newest_verified_at: datetime | None
    oldest_verified_at: datetime | None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-ready dict representation of the record."""
        return {
            "bucket": self.bucket,
            "run_at": self.run_at,
            "run_id": self.run_id,
            "scratch_bucket": self.scratch_bucket,
            "started_at": _to_utc_text(self.started_at),
            "finished_at": _to_utc_text(self.finished_at),
            "rto_seconds": self.rto_seconds,
            "rpo_seconds": self.rpo_seconds,
            "total_objects": self.total_objects,
            "sample_size": self.sample_size,
            "verified_count": self.verified_count,
            "mismatch_count": self.mismatch_count,
            "missing_count": self.missing_count,
            "error_count": self.error_count,
            "passed": self.passed,
            "newest_verified_at": (
                _to_utc_text(self.newest_verified_at)
                if self.newest_verified_at is not None
                else None
            ),
            "oldest_verified_at": (
                _to_utc_text(self.oldest_verified_at)
                if self.oldest_verified_at is not None
                else None
            ),
        }


def _to_utc_text(value: datetime) -> str:
    require_aware(value)
    return value.astimezone(UTC).isoformat()


def run_sort_key(started_at: datetime, run_id: str) -> str:
    """Return the ``run_at`` sort key for a run that started at ``started_at``."""
    require_aware(started_at)
    stamp = started_at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return f"{stamp}#{run_id}"


def recovery_time_seconds(report: VerificationReport) -> float:
    """RTO: how long the verification run took, in seconds."""
    return max(0.0, report.duration_seconds)


def recovery_point_seconds(report: VerificationReport) -> float | None:
    """RPO: age of the newest verified version at the start of the run, in seconds.

    Returns ``None`` when no sampled object was verified.
    """
    newest = report.newest_verified_at
    if newest is None:
        return None
    require_aware(newest)
    require_aware(report.started_at)
    return max(0.0, (report.started_at - newest).total_seconds())


def record_from_report(report: VerificationReport) -> VerificationRecord:
    """Build the record for ``report`` without writing anything."""
    rpo = recovery_point_seconds(report)
    return VerificationRecord(
        bucket=report.source_bucket,
        run_at=run_sort_key(report.started_at, report.run_id),
        run_id=report.run_id,
        scratch_bucket=report.scratch_bucket,
        started_at=report.started_at,
        finished_at=report.finished_at,
        rto_seconds=round(recovery_time_seconds(report), 6),
        rpo_seconds=round(rpo, 6) if rpo is not None else None,
        total_objects=report.total_objects,
        sample_size=report.sample_size,
        verified_count=report.verified_count,
        mismatch_count=report.mismatch_count,
        missing_count=report.missing_count,
        error_count=report.error_count,
        passed=report.passed,
        newest_verified_at=report.newest_verified_at,
        oldest_verified_at=report.oldest_verified_at,
    )


def _number(value: float | int) -> dict[str, str]:
    # Plain decimal notation; normalize() would turn 100 into "1E+2".
    number = Decimal(str(value)).quantize(_SECONDS_PLACES)
    return {"N": format(number, "f")}


def _count(value: int) -> dict[str, str]:
    return {"N": str(int(value))}


def to_item(record: VerificationRecord) -> dict[str, dict[str, Any]]:
    """Return the DynamoDB item (low-level attribute format) for ``record``."""
    item: dict[str, dict[str, Any]] = {
        "bucket": {"S": record.bucket},
        "run_at": {"S": record.run_at},
        "run_id": {"S": record.run_id},
        "scratch_bucket": {"S": record.scratch_bucket},
        "started_at": {"S": _to_utc_text(record.started_at)},
        "finished_at": {"S": _to_utc_text(record.finished_at)},
        "rto_seconds": _number(record.rto_seconds),
        "total_objects": _count(record.total_objects),
        "sample_size": _count(record.sample_size),
        "verified_count": _count(record.verified_count),
        "mismatch_count": _count(record.mismatch_count),
        "missing_count": _count(record.missing_count),
        "error_count": _count(record.error_count),
        "passed": {"BOOL": record.passed},
    }
    if record.rpo_seconds is not None:
        item["rpo_seconds"] = _number(record.rpo_seconds)
    if record.newest_verified_at is not None:
        item["newest_verified_at"] = {"S": _to_utc_text(record.newest_verified_at)}
    if record.oldest_verified_at is not None:
        item["oldest_verified_at"] = {"S": _to_utc_text(record.oldest_verified_at)}
    return item


def from_item(item: Mapping[str, Mapping[str, Any]]) -> VerificationRecord:
    """Rebuild a record from a DynamoDB item in low-level attribute format."""

    def text(name: str) -> str:
        return str(item[name]["S"])

    def optional_text(name: str) -> str | None:
        value = item.get(name)
        return str(value["S"]) if value is not None else None

    def number(name: str) -> float:
        return float(item[name]["N"])

    def optional_number(name: str) -> float | None:
        value = item.get(name)
        return float(value["N"]) if value is not None else None

    def time(name: str) -> datetime:
        return datetime.fromisoformat(text(name))

    def optional_time(name: str) -> datetime | None:
        value = optional_text(name)
        return datetime.fromisoformat(value) if value is not None else None

    return VerificationRecord(
        bucket=text("bucket"),
        run_at=text("run_at"),
        run_id=text("run_id"),
        scratch_bucket=text("scratch_bucket"),
        started_at=time("started_at"),
        finished_at=time("finished_at"),
        rto_seconds=number("rto_seconds"),
        rpo_seconds=optional_number("rpo_seconds"),
        total_objects=int(number("total_objects")),
        sample_size=int(number("sample_size")),
        verified_count=int(number("verified_count")),
        mismatch_count=int(number("mismatch_count")),
        missing_count=int(number("missing_count")),
        error_count=int(number("error_count")),
        passed=bool(item["passed"]["BOOL"]),
        newest_verified_at=optional_time("newest_verified_at"),
        oldest_verified_at=optional_time("oldest_verified_at"),
    )


def record_verification(
    dynamodb_client: DynamoDBClient,
    table_name: str,
    report: VerificationReport,
) -> VerificationRecord:
    """Write the RTO, RPO, and counts of ``report`` to ``table_name`` and return the record.

    Writing the same report twice overwrites the same item, so a retry does
    not create a duplicate run.
    """
    if not table_name:
        raise ValueError("table_name must be non-empty")
    record = record_from_report(report)
    dynamodb_client.put_item(TableName=table_name, Item=to_item(record))
    return record


def latest_verification(
    dynamodb_client: DynamoDBClient,
    table_name: str,
    bucket: str,
) -> VerificationRecord | None:
    """Return the most recent recorded run for ``bucket``, or ``None`` if there is none."""
    if not table_name:
        raise ValueError("table_name must be non-empty")
    if not bucket:
        raise ValueError("bucket must be non-empty")
    response = dynamodb_client.query(
        TableName=table_name,
        KeyConditionExpression="#bucket = :bucket",
        ExpressionAttributeNames={"#bucket": "bucket"},
        ExpressionAttributeValues={":bucket": {"S": bucket}},
        ScanIndexForward=False,
        Limit=1,
        ConsistentRead=True,
    )
    items = response.get("Items", [])
    if not items:
        return None
    return from_item(items[0])


def _setting(name: str, environ: Mapping[str, str]) -> str:
    value = environ.get(name, "").strip()
    if not value:
        raise VerificationConfigError(f"{name} is not set")
    return value


def _sample_size(environ: Mapping[str, str]) -> int:
    raw = environ.get("SAMPLE_SIZE", "").strip()
    if not raw:
        return DEFAULT_SAMPLE_SIZE
    try:
        size = int(raw)
    except ValueError as exc:
        raise VerificationConfigError(f"SAMPLE_SIZE must be an integer, got {raw!r}") from exc
    if size < 1:
        raise VerificationConfigError("SAMPLE_SIZE must be at least 1")
    return size


_clients: dict[str, Any] = {}


def _client(service: str) -> Any:
    # Created once per execution environment and reused across warm invocations.
    if service not in _clients:
        _clients[service] = boto3.client(service)
    return _clients[service]


def verify_handler(event: Mapping[str, Any] | None, context: object = None) -> dict[str, Any]:
    """Run the restore verification and record its RTO and RPO.

    Invoked by the nightly EventBridge schedule. Settings come from the
    environment:

    * ``SOURCE_BUCKET``: the watched bucket to sample from.
    * ``SCRATCH_BUCKET``: the separate bucket that receives the restored copies.
    * ``VERIFICATION_TABLE``: the DynamoDB table that stores each run.
    * ``SAMPLE_SIZE``: optional number of objects to sample (default 10).

    The scheduled event itself is not read. The return value is the stored
    record, which is also written to the log.
    """
    environ = os.environ
    source_bucket = _setting("SOURCE_BUCKET", environ)
    scratch_bucket = _setting("SCRATCH_BUCKET", environ)
    table_name = _setting("VERIFICATION_TABLE", environ)
    config = VerifierConfig(sample_size=_sample_size(environ))

    report = verify_restore(_client("s3"), source_bucket, scratch_bucket, config=config)
    record = record_verification(_client("dynamodb"), table_name, report)
    payload = record.to_dict()
    if record.passed:
        logger.info(json.dumps(payload))
    else:
        logger.warning(json.dumps(payload))
    return payload
