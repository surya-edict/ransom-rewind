"""Find the clean version of a key and roll it back after an incident.

S3 versioning keeps every write, so the copy of a file from before the attack
is usually still in the version history. ``find_clean_version`` picks the version
to go back to, and ``restore_key`` reads that version and writes it back as the
newest version. ``restore_keys`` does the same for many keys, retrying transient
S3 errors and reporting progress.

A clean version is the newest version that was written before the incident
started and that the detector scores below its threshold. The search works
like this:

1. List the history of the key with ``ListObjectVersions``, following every
   page. S3 returns the versions of a key newest first, and that order is kept
   exactly as listed.
2. Check the history against ``IsLatest``: the current version must be the
   first one listed, unless the key currently ends in a delete marker.
3. Walk the versions in that order. A version whose ``LastModified`` is at or
   after ``started_at`` belongs to the incident and is skipped. The others are
   read with a ranged GET and scored, and the first one that is not suspicious
   is the answer, without crossing the last pre-incident deletion boundary.

Restoring a key works like this:

1. If the latest pre-incident state was deleted, do not resurrect older data.
   A currently deleted key stays deleted; a live re-created key is left
   untouched and reported unresolved for operator review.
2. Otherwise ``find_clean_version`` runs on the listing. If there is no clean
   version, nothing is written or deleted.
3. If the key is already at the clean version (either untouched, or already
   restored with the same content on an earlier run), nothing is written.
4. Otherwise the exact source is restored with a bounded small GetObject/PutObject
   or server-side multipart copy, preserving headers and metadata. A conditional
   destination write and recorded suspicious version guard protect later writes.
   Legacy manual deletion restoration remains conditional.

Choices worth knowing about:

* Versions are never sorted by time. ``LastModified`` has a resolution of one
  second in listings, so two writes in the same second tie, and only the
  listing order says which came first.
* A version written in the same second as the start of the incident counts as
  part of the incident. Losing a few seconds of legitimate work is better than
  restoring an encrypted file, and the score is checked as well.
* Versions before the start are scored too, because an attack can begin with
  writes too slow or too few to fire the burst rule.
* Small copies use GetObject followed by PutObject rather than CopyObject,
  because LocalStack rejects same-key CopyObject from an old version. Large
  copies use server-side multipart ranges. Existing versions and delete markers
  are never removed.
* Delete markers have no content, so they are never a clean version. They are
  returned with the search result, with a flag for a key whose current version
  is a delete marker.
* A version that disappears between the listing and the read is recorded as
  missing during the search (which moves on to the next older one), or reported
  as ``source_missing`` if it disappears before the full read.
* A bucket without versioning has a single version with the id ``null``; it is
  handled like any other.
* In a batch, a key is retried only after a transient error: throttling, a
  timeout, a server fault (HTTP 5xx) or a lost connection. Other errors are
  recorded as ``failed`` on that key, and the rest of the batch still runs.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Protocol

from botocore.exceptions import (
    ClientError,
    ConnectionClosedError,
    IncompleteReadError,
    ReadTimeoutError,
    ResponseStreamingError,
)
from botocore.exceptions import ConnectionError as BotoConnectionError

from ransom_rewind.burst import require_aware
from ransom_rewind.detector import DetectorConfig, score_object
from ransom_rewind.handler import ObjectMissing, read_head
from ransom_rewind.multipart import MultipartCopyClient, multipart_copy

# Error codes S3 uses when the key or the requested version does not exist.
_MISSING_CODES = frozenset({"NoSuchKey", "NoSuchVersion", "404"})
_CONFLICT_CODES = frozenset({"PreconditionFailed", "ConditionalRequestConflict", "409", "412"})
# Small-object GET/PUT remains compatible with LocalStack's same-key copy limitation;
# larger objects never enter Lambda memory.
_SMALL_RESTORE_LIMIT = 8 * 1024 * 1024

# Object headers copied from the clean version to the restored version.
_PRESERVED_HEADERS = (
    "CacheControl",
    "ContentDisposition",
    "ContentEncoding",
    "ContentLanguage",
    "ContentType",
    "Metadata",
)


class S3VersionsClient(Protocol):
    """The read calls the rollback search makes on a boto3 S3 client."""

    def list_object_versions(self, **kwargs: Any) -> dict[str, Any]: ...

    def get_object(self, **kwargs: Any) -> dict[str, Any]: ...


class S3RollbackClient(S3VersionsClient, MultipartCopyClient, Protocol):
    """The calls ``restore_key`` makes on a boto3 S3 client."""

    def put_object(self, **kwargs: Any) -> dict[str, Any]: ...

    def head_object(self, **kwargs: Any) -> dict[str, Any]: ...


class VersionHistoryError(Exception):
    """The version listing does not make sense, so no version can be trusted."""


@dataclass(frozen=True)
class ObjectVersion:
    """One version of a key that holds content."""

    version_id: str
    last_modified: datetime
    is_latest: bool
    size: int
    etag: str | None = None


@dataclass(frozen=True)
class DeleteMarker:
    """One delete marker in the history of a key."""

    version_id: str
    last_modified: datetime
    is_latest: bool


@dataclass(frozen=True)
class VersionHistory:
    """The versions and delete markers of one key, each newest first as S3 listed them."""

    bucket: str
    key: str
    versions: tuple[ObjectVersion, ...]
    delete_markers: tuple[DeleteMarker, ...]

    @property
    def latest_delete_marker(self) -> DeleteMarker | None:
        for marker in self.delete_markers:
            if marker.is_latest:
                return marker
        return None

    @property
    def latest_version(self) -> ObjectVersion | None:
        for version in self.versions:
            if version.is_latest:
                return version
        return None

    @property
    def latest_is_delete_marker(self) -> bool:
        return self.latest_delete_marker is not None

    @property
    def latest_version_id(self) -> str | None:
        """The id of the current version or delete marker, or None for an unknown key."""
        if self.latest_delete_marker is not None:
            return self.latest_delete_marker.version_id
        if self.latest_version is not None:
            return self.latest_version.version_id
        return None


class Outcome(StrEnum):
    """What the search decided about one version."""

    AFTER_START = "after_start"
    BEFORE_DELETE = "before_delete"
    SUSPICIOUS = "suspicious"
    CLEAN = "clean"
    MISSING = "missing"


@dataclass(frozen=True)
class VersionCheck:
    """One version the search looked at. ``score`` is None if it was not read."""

    version_id: str
    last_modified: datetime
    outcome: Outcome
    score: float | None = None
    reasons: tuple[str, ...] = field(default_factory=tuple)


class CleanVersionStatus(StrEnum):
    FOUND = "found"
    # There are versions from before the incident, but none of them scores clean.
    NO_CLEAN_VERSION = "no_clean_version"
    # Every version was written at or after the start of the incident.
    NONE_BEFORE_INCIDENT = "none_before_incident"
    # The key has no versions with content: it never existed or only delete markers are left.
    NO_VERSIONS = "no_versions"


@dataclass(frozen=True)
class CleanVersionResult:
    """The outcome of the search for one key. ``to_dict`` gives a JSON-ready form."""

    bucket: str
    key: str
    started_at: datetime
    status: CleanVersionStatus
    version: ObjectVersion | None
    checks: tuple[VersionCheck, ...]
    history: VersionHistory

    @property
    def version_id(self) -> str | None:
        return self.version.version_id if self.version else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "bucket": self.bucket,
            "key": self.key,
            "started_at": _utc_text(self.started_at),
            "status": str(self.status),
            "version_id": self.version_id,
            "version_last_modified": (
                _utc_text(self.version.last_modified) if self.version else None
            ),
            "latest_version_id": self.history.latest_version_id,
            "latest_is_delete_marker": self.history.latest_is_delete_marker,
            "version_count": len(self.history.versions),
            "delete_marker_count": len(self.history.delete_markers),
            "checks": [
                {
                    "version_id": check.version_id,
                    "last_modified": _utc_text(check.last_modified),
                    "outcome": str(check.outcome),
                    "score": check.score,
                    "reasons": list(check.reasons),
                }
                for check in self.checks
            ],
        }


class RestoreStatus(StrEnum):
    """What the restore step did for one key."""

    RESTORED = "restored"
    # The current version is already the clean version, or has the same content.
    ALREADY_CLEAN = "already_clean"
    # The key ended in a delete marker written before the incident started.
    ALREADY_DELETED = "already_deleted"
    PREVIOUSLY_DELETED = "previously_deleted"
    # No version before the incident scored clean, or the key has no content versions.
    NO_CLEAN_VERSION = "no_clean_version"
    # The chosen clean version disappeared before it could be read in full.
    SOURCE_MISSING = "source_missing"
    SOURCE_CHANGED = "source_changed"
    CONCURRENT_UPDATE = "concurrent_update"


@dataclass(frozen=True)
class RestoreResult:
    """The outcome of restoring one key. ``to_dict`` gives a JSON-ready form."""

    bucket: str
    key: str
    started_at: datetime
    status: RestoreStatus
    source_version_id: str | None
    new_version_id: str | None
    bytes_restored: int | None
    replaced_delete_marker: bool
    search: CleanVersionResult | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "bucket": self.bucket,
            "key": self.key,
            "started_at": _utc_text(self.started_at),
            "status": str(self.status),
            "source_version_id": self.source_version_id,
            "new_version_id": self.new_version_id,
            "bytes_restored": self.bytes_restored,
            "replaced_delete_marker": self.replaced_delete_marker,
            "search_status": str(self.search.status) if self.search else None,
            "search": self.search.to_dict() if self.search else None,
        }


def _utc_text(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _last_modified(item: Mapping[str, Any]) -> datetime:
    value = item["LastModified"]
    if not isinstance(value, datetime):
        raise VersionHistoryError(f"LastModified of version {item.get('VersionId')} is not a time")
    require_aware(value)
    return value


def list_versions(
    s3: S3VersionsClient, bucket: str, key: str, *, page_size: int | None = None
) -> VersionHistory:
    """Return the full history of ``key``, following every page of the listing.

    The listing uses ``key`` as the prefix, so it also returns longer keys such
    as ``report.pdf.bak``; those are dropped. They always sort after ``key``
    itself, so the listing stops at the first page that reaches one.
    """
    if not key:
        raise ValueError("key must not be empty")
    if page_size is not None and page_size < 1:
        raise ValueError("page_size must be at least 1")

    versions: list[ObjectVersion] = []
    markers: list[DeleteMarker] = []
    params: dict[str, Any] = {"Bucket": bucket, "Prefix": key}
    if page_size is not None:
        params["MaxKeys"] = page_size

    while True:
        page = s3.list_object_versions(**params)
        other_key_seen = False
        for item in page.get("Versions", []):
            if item["Key"] != key:
                other_key_seen = True
                continue
            versions.append(
                ObjectVersion(
                    version_id=item["VersionId"],
                    last_modified=_last_modified(item),
                    is_latest=bool(item["IsLatest"]),
                    size=int(item.get("Size", 0)),
                    etag=item.get("ETag"),
                )
            )
        for item in page.get("DeleteMarkers", []):
            if item["Key"] != key:
                other_key_seen = True
                continue
            markers.append(
                DeleteMarker(
                    version_id=item["VersionId"],
                    last_modified=_last_modified(item),
                    is_latest=bool(item["IsLatest"]),
                )
            )
        if other_key_seen or not page.get("IsTruncated"):
            break
        next_key = page.get("NextKeyMarker")
        if not next_key:
            raise VersionHistoryError(
                f"listing of s3://{bucket}/{key} is truncated without a marker"
            )
        params["KeyMarker"] = next_key
        if page.get("NextVersionIdMarker"):
            params["VersionIdMarker"] = page["NextVersionIdMarker"]
        else:
            params.pop("VersionIdMarker", None)

    history = VersionHistory(bucket, key, tuple(versions), tuple(markers))
    _check_latest(history)
    return history


def _check_latest(history: VersionHistory) -> None:
    """Exactly one entry is current, and a current version is the first one listed."""
    current = [v for v in history.versions if v.is_latest]
    current_markers = [m for m in history.delete_markers if m.is_latest]
    where = f"s3://{history.bucket}/{history.key}"
    if not history.versions and not history.delete_markers:
        return
    if len(current) + len(current_markers) != 1:
        raise VersionHistoryError(
            f"{where} has {len(current) + len(current_markers)} current versions, expected 1"
        )
    if current and current[0] is not history.versions[0]:
        raise VersionHistoryError(f"the current version of {where} is not listed first")


def _preincident_delete_boundary(history: VersionHistory, started_at: datetime) -> datetime | None:
    """Most recent delete marker before the incident, even if no longer current."""
    return max(
        (
            marker.last_modified
            for marker in history.delete_markers
            if marker.last_modified < started_at
        ),
        default=None,
    )


def _find_clean_in_history(
    s3: S3VersionsClient,
    history: VersionHistory,
    started_at: datetime,
    cfg: DetectorConfig,
) -> CleanVersionResult:
    checks: list[VersionCheck] = []
    found: ObjectVersion | None = None
    # Never cross a pre-incident deletion into an earlier incarnation of a key.
    boundary = _preincident_delete_boundary(history, started_at)
    for version in history.versions:
        if version.last_modified >= started_at:
            checks.append(
                VersionCheck(version.version_id, version.last_modified, Outcome.AFTER_START)
            )
            continue
        if boundary is not None and version.last_modified <= boundary:
            checks.append(
                VersionCheck(version.version_id, version.last_modified, Outcome.BEFORE_DELETE)
            )
            continue
        try:
            data = b""
            if version.size > 0:
                data = read_head(
                    s3, history.bucket, history.key, version.version_id, cfg.sample_size
                )
        except ObjectMissing:
            checks.append(VersionCheck(version.version_id, version.last_modified, Outcome.MISSING))
            continue
        score = score_object(history.key, data, cfg)
        outcome = Outcome.SUSPICIOUS if score.suspicious else Outcome.CLEAN
        checks.append(
            VersionCheck(
                version.version_id, version.last_modified, outcome, score.score, score.reasons
            )
        )
        if not score.suspicious:
            found = version
            break

    if found is not None:
        status = CleanVersionStatus.FOUND
    elif not history.versions:
        status = CleanVersionStatus.NO_VERSIONS
    elif all(check.outcome is Outcome.AFTER_START for check in checks):
        status = CleanVersionStatus.NONE_BEFORE_INCIDENT
    else:
        status = CleanVersionStatus.NO_CLEAN_VERSION

    return CleanVersionResult(
        bucket=history.bucket,
        key=history.key,
        started_at=started_at,
        status=status,
        version=found,
        checks=tuple(checks),
        history=history,
    )


def find_clean_version(
    s3: S3VersionsClient,
    bucket: str,
    key: str,
    started_at: datetime,
    *,
    config: DetectorConfig | None = None,
    page_size: int | None = None,
) -> CleanVersionResult:
    """Find the newest version of ``key`` written before ``started_at`` that scores clean.

    ``started_at`` is the start of the incident (``Incident.started_at``) and
    must carry a time zone. The versions are scored with the same detector and
    settings as new writes; pass ``config`` if the handler uses non-default ones.
    """
    require_aware(started_at)
    cfg = config or DetectorConfig()
    history = list_versions(s3, bucket, key, page_size=page_size)
    return _find_clean_in_history(s3, history, started_at, cfg)


def _same_single_part_content(latest: ObjectVersion, clean: ObjectVersion) -> bool:
    """True when two versions have the same size and non-multipart MD5 ETag."""
    if latest.size != clean.size:
        return False
    if not latest.etag or not clean.etag:
        return False
    # Multipart ETags carry a part count suffix (e.g. '"...-3"') and are not whole-object MD5s.
    if "-" in latest.etag or "-" in clean.etag:
        return False
    return latest.etag == clean.etag


class SourceChanged(Exception):
    """A mutable source version changed during the restore."""


class DestinationChanged(Exception):
    """The original rollback target is no longer the current version."""


@dataclass
class _TargetGuard:
    """Keep the first inspected destination version across local retries."""

    observed: bool = False
    version_id: str | None = None

    def accepts(self, version_id: str | None) -> bool:
        if not self.observed:
            self.observed = True
            self.version_id = version_id
        return self.version_id == version_id


def _source_params(bucket: str, key: str, version: ObjectVersion) -> dict[str, Any]:
    # Literal "null" is an actual S3 version ID, not an omitted version selector.
    params: dict[str, Any] = {"Bucket": bucket, "Key": key, "VersionId": version.version_id}
    if version.etag:
        params["IfMatch"] = version.etag
    elif version.version_id == "null":
        raise SourceChanged("mutable null version has no ETag")
    return params


def _check_source_error(exc: ClientError, bucket: str, key: str, version: ObjectVersion) -> None:
    code = str(exc.response.get("Error", {}).get("Code", ""))
    if code in _MISSING_CODES:
        raise ObjectMissing(
            f"s3://{bucket}/{key} (version {version.version_id}) not found"
        ) from exc
    if code in _CONFLICT_CODES:
        raise SourceChanged(f"source version {version.version_id} changed") from exc


def _preserved_headers(response: Mapping[str, Any]) -> dict[str, Any]:
    headers: dict[str, Any] = {}
    for name in _PRESERVED_HEADERS:
        value = response.get(name)
        if value:
            headers[name] = dict(value) if name == "Metadata" else value
    return headers


def _read_version(
    s3: S3VersionsClient, bucket: str, key: str, version: ObjectVersion
) -> tuple[bytes, dict[str, Any]]:
    """Read only a small, explicitly selected version and its preserved headers."""
    try:
        response = s3.get_object(**_source_params(bucket, key, version))
    except ClientError as exc:
        _check_source_error(exc, bucket, key, version)
        raise
    body_stream = response["Body"]
    try:
        data = bytes(body_stream.read(_SMALL_RESTORE_LIMIT + 1))
    finally:
        body_stream.close()
    if len(data) != version.size or len(data) > _SMALL_RESTORE_LIMIT:
        raise SourceChanged("source size changed or exceeded the small restore limit")
    return data, _preserved_headers(response)


def _large_source_headers(
    s3: S3RollbackClient, bucket: str, key: str, version: ObjectVersion
) -> dict[str, Any]:
    try:
        response = s3.head_object(**_source_params(bucket, key, version))
    except ClientError as exc:
        _check_source_error(exc, bucket, key, version)
        raise
    if response.get("ContentLength") != version.size:
        raise SourceChanged("large source size changed")
    return _preserved_headers(response)


def _current_matches_snapshot(
    s3: S3VersionsClient, bucket: str, key: str, snapshot: VersionHistory
) -> bool:
    # Recheck exact identity close to publication. The conditional write below
    # is atomic for content ETags/key existence, not for S3 version IDs.
    page = s3.list_object_versions(Bucket=bucket, Prefix=key, MaxKeys=1)
    matches = [
        item
        for collection in ("Versions", "DeleteMarkers")
        for item in page.get(collection, [])
        if item.get("Key") == key and item.get("IsLatest")
    ]
    return len(matches) == 1 and matches[0].get("VersionId") == snapshot.latest_version_id


def restore_key(
    s3: S3RollbackClient,
    bucket: str,
    key: str,
    started_at: datetime,
    *,
    config: DetectorConfig | None = None,
    page_size: int | None = None,
    expected_version_id: str | None = None,
    _guard: _TargetGuard | None = None,
) -> RestoreResult:
    """Restore ``key`` to its last clean version before ``started_at``.

    Restore small objects with conditional PutObject, larger objects with
    server-side multipart copy and conditional completion. Existing versions
    and delete markers are left in place; a changed destination is unresolved.
    """
    require_aware(started_at)
    cfg = config or DetectorConfig()
    history = list_versions(s3, bucket, key, page_size=page_size)
    guard = _guard or _TargetGuard()
    same_snapshot = guard.accepts(history.latest_version_id)

    # Recover the pre-incident state, not merely the currently latest marker.
    # A tie at S3's timestamp precision is ambiguous; do not resurrect older data.
    boundary = _preincident_delete_boundary(history, started_at)
    newest_before = max(
        (
            version.last_modified
            for version in history.versions
            if version.last_modified < started_at
        ),
        default=None,
    )
    if boundary is not None and (newest_before is None or boundary >= newest_before):
        # A live re-created key requires operator review. Do not delete a
        # possibly legitimate newer write or resurrect the pre-deletion data.
        status = (
            RestoreStatus.ALREADY_DELETED
            if history.latest_is_delete_marker
            else RestoreStatus.PREVIOUSLY_DELETED
        )
        return RestoreResult(
            bucket=bucket,
            key=key,
            started_at=started_at,
            status=status,
            source_version_id=None,
            new_version_id=None,
            bytes_restored=None,
            replaced_delete_marker=False,
            search=None,
        )

    search = _find_clean_in_history(s3, history, started_at, cfg)
    if search.status is not CleanVersionStatus.FOUND or search.version is None:
        return RestoreResult(
            bucket=bucket,
            key=key,
            started_at=started_at,
            status=RestoreStatus.NO_CLEAN_VERSION,
            source_version_id=None,
            new_version_id=None,
            bytes_restored=None,
            replaced_delete_marker=False,
            search=search,
        )

    clean = search.version
    latest = history.latest_version
    if clean.is_latest or (latest is not None and _same_single_part_content(latest, clean)):
        return RestoreResult(
            bucket=bucket,
            key=key,
            started_at=started_at,
            status=RestoreStatus.ALREADY_CLEAN,
            source_version_id=clean.version_id,
            new_version_id=None,
            bytes_restored=None,
            replaced_delete_marker=False,
            search=search,
        )

    def unresolved(status: RestoreStatus) -> RestoreResult:
        return RestoreResult(
            bucket=bucket,
            key=key,
            started_at=started_at,
            status=status,
            source_version_id=clean.version_id,
            new_version_id=None,
            bytes_restored=None,
            replaced_delete_marker=False,
            search=search,
        )

    # Event receipt pins the suspicious destination version; a mutable null
    # target cannot be safely identified by its ID. Do not overwrite later edits.
    if not same_snapshot or (
        expected_version_id is not None
        and (expected_version_id == "null" or history.latest_version_id != expected_version_id)
    ):
        return unresolved(RestoreStatus.CONCURRENT_UPDATE)

    if latest is not None and latest.etag:
        destination_condition = {"IfMatch": latest.etag}
    elif history.latest_is_delete_marker:
        destination_condition = {"IfNoneMatch": "*"}
    else:
        return unresolved(RestoreStatus.CONCURRENT_UPDATE)

    def ensure_snapshot() -> None:
        if not _current_matches_snapshot(s3, bucket, key, history):
            raise DestinationChanged("destination version changed")

    try:
        if clean.size <= _SMALL_RESTORE_LIMIT:
            body, headers = _read_version(s3, bucket, key, clean)
            ensure_snapshot()
            put_response = s3.put_object(
                Bucket=bucket, Key=key, Body=body, **headers, **destination_condition
            )
        else:
            headers = _large_source_headers(s3, bucket, key, clean)
            ensure_snapshot()
            put_response = multipart_copy(
                s3,
                source_bucket=bucket,
                source_key=key,
                source_version_id=clean.version_id,
                source_etag=clean.etag,
                destination_bucket=bucket,
                destination_key=key,
                size_bytes=clean.size,
                create_kwargs=headers,
                complete_kwargs=destination_condition,
                before_complete=ensure_snapshot,
            )
    except ObjectMissing:
        return unresolved(RestoreStatus.SOURCE_MISSING)
    except SourceChanged:
        return unresolved(RestoreStatus.SOURCE_CHANGED)
    except DestinationChanged:
        return unresolved(RestoreStatus.CONCURRENT_UPDATE)
    except ClientError as exc:
        code = str(exc.response.get("Error", {}).get("Code", ""))
        if exc.operation_name == "UploadPartCopy":
            if code in _MISSING_CODES:
                return unresolved(RestoreStatus.SOURCE_MISSING)
            if code in _CONFLICT_CODES:
                return unresolved(RestoreStatus.SOURCE_CHANGED)
        if (
            code in _CONFLICT_CODES
            or code in _MISSING_CODES
            and exc.operation_name in {"PutObject", "CompleteMultipartUpload"}
        ):
            return unresolved(RestoreStatus.CONCURRENT_UPDATE)
        raise

    raw_new_id = put_response.get("VersionId")
    new_version_id = str(raw_new_id) if raw_new_id is not None else None

    return RestoreResult(
        bucket=bucket,
        key=key,
        started_at=started_at,
        status=RestoreStatus.RESTORED,
        source_version_id=clean.version_id,
        new_version_id=new_version_id,
        bytes_restored=clean.size,
        replaced_delete_marker=history.latest_is_delete_marker,
        search=search,
    )


# --- restoring many keys ---

# S3 error codes that mean "try again later": throttling, timeouts and server faults.
TRANSIENT_ERROR_CODES = frozenset(
    {
        "SlowDown",
        "Throttling",
        "ThrottlingException",
        "RequestThrottled",
        "RequestThrottledException",
        "TooManyRequestsException",
        "RequestTimeout",
        "RequestTimeoutException",
        "InternalError",
        "ServiceUnavailable",
        "PriorRequestNotComplete",
        "OperationAborted",
        "500",
        "502",
        "503",
        "504",
    }
)

# Connection problems between the client and S3, which a later attempt may get past.
_TRANSIENT_CONNECTION_ERRORS = (
    BotoConnectionError,  # botocore: endpoint, connect timeout, proxy and SSL errors
    ReadTimeoutError,
    ConnectionClosedError,
    IncompleteReadError,
    ResponseStreamingError,
)


@dataclass(frozen=True)
class RetryPolicy:
    """How often and how long to retry one key after a transient S3 error.

    A key gets at most ``max_attempts`` tries. The wait before retry ``n``
    (counting from 1) is ``min(base_delay * backoff_factor ** (n - 1),
    max_delay)`` seconds. Errors that are not transient are never retried.
    """

    max_attempts: int = 4
    base_delay: float = 0.5
    backoff_factor: float = 2.0
    max_delay: float = 8.0

    def __post_init__(self) -> None:
        if self.max_attempts < 1:
            raise ValueError("max_attempts must be at least 1")
        if self.base_delay < 0 or self.max_delay < 0:
            raise ValueError("delays must not be negative")
        if self.backoff_factor < 1:
            raise ValueError("backoff_factor must be at least 1")

    def delay_before(self, retry: int) -> float:
        """Seconds to wait before retry number ``retry`` (1 is the first retry)."""
        return min(self.base_delay * self.backoff_factor ** (retry - 1), self.max_delay)


def is_transient_error(exc: BaseException) -> bool:
    """True when ``exc`` is an S3 error that is worth trying again."""
    if isinstance(exc, ClientError):
        error = exc.response.get("Error", {})
        if str(error.get("Code", "")) in TRANSIENT_ERROR_CODES:
            return True
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return isinstance(status, int) and status >= 500
    return isinstance(exc, _TRANSIENT_CONNECTION_ERRORS)


class BatchKeyStatus(StrEnum):
    """The outcome of one key in a batch: the restore statuses plus ``failed``."""

    RESTORED = "restored"
    ALREADY_CLEAN = "already_clean"
    ALREADY_DELETED = "already_deleted"
    PREVIOUSLY_DELETED = "previously_deleted"
    NO_CLEAN_VERSION = "no_clean_version"
    SOURCE_MISSING = "source_missing"
    SOURCE_CHANGED = "source_changed"
    CONCURRENT_UPDATE = "concurrent_update"
    # Every attempt raised an error, and the error is recorded on the outcome.
    FAILED = "failed"


@dataclass(frozen=True)
class KeyOutcome:
    """What happened to one key of a batch, with the number of attempts it took."""

    key: str
    status: BatchKeyStatus
    attempts: int
    result: RestoreResult | None = None
    error_type: str | None = None
    error_code: str | None = None
    error_message: str | None = None
    retryable: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "status": str(self.status),
            "attempts": self.attempts,
            "result": self.result.to_dict() if self.result else None,
            "error_type": self.error_type,
            "error_code": self.error_code,
            "error_message": self.error_message,
            "retryable": self.retryable,
        }


@dataclass(frozen=True)
class RestoreProgress:
    """Sent to ``on_progress`` after each key of a batch is finished."""

    bucket: str
    completed: int
    total: int
    outcome: KeyOutcome
    counts: Mapping[BatchKeyStatus, int]

    @property
    def key(self) -> str:
        return self.outcome.key


@dataclass(frozen=True)
class BatchRestoreReport:
    """The outcome of restoring many keys. ``to_dict`` gives a JSON-ready form."""

    bucket: str
    started_at: datetime
    outcomes: tuple[KeyOutcome, ...]
    duplicates_skipped: int
    duration_seconds: float

    @property
    def total(self) -> int:
        """The number of distinct keys in the batch."""
        return len(self.outcomes)

    def count(self, status: BatchKeyStatus) -> int:
        return sum(1 for outcome in self.outcomes if outcome.status is status)

    @property
    def restored(self) -> int:
        return self.count(BatchKeyStatus.RESTORED)

    @property
    def already_clean(self) -> int:
        return self.count(BatchKeyStatus.ALREADY_CLEAN)

    @property
    def stayed_deleted(self) -> int:
        return self.count(BatchKeyStatus.ALREADY_DELETED)

    @property
    def no_clean_version(self) -> int:
        return self.count(BatchKeyStatus.NO_CLEAN_VERSION)

    @property
    def source_missing(self) -> int:
        return self.count(BatchKeyStatus.SOURCE_MISSING)

    @property
    def failed(self) -> int:
        return self.count(BatchKeyStatus.FAILED)

    @property
    def unresolved(self) -> int:
        return len(self.unresolved_keys)

    @property
    def unresolved_keys(self) -> tuple[str, ...]:
        statuses = {
            BatchKeyStatus.NO_CLEAN_VERSION,
            BatchKeyStatus.SOURCE_MISSING,
            BatchKeyStatus.PREVIOUSLY_DELETED,
            BatchKeyStatus.CONCURRENT_UPDATE,
            BatchKeyStatus.SOURCE_CHANGED,
        }
        return tuple(outcome.key for outcome in self.outcomes if outcome.status in statuses)

    @property
    def failed_keys(self) -> tuple[str, ...]:
        """The keys that failed, in batch order, ready to pass to a new run."""
        return tuple(o.key for o in self.outcomes if o.status is BatchKeyStatus.FAILED)

    @property
    def attempts(self) -> int:
        """The total number of restore attempts across all keys."""
        return sum(o.attempts for o in self.outcomes)

    @property
    def retries(self) -> int:
        return self.attempts - self.total

    @property
    def all_succeeded(self) -> bool:
        return self.failed == 0 and self.unresolved == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "bucket": self.bucket,
            "started_at": _utc_text(self.started_at),
            "total": self.total,
            "restored": self.restored,
            "already_clean": self.already_clean,
            "stayed_deleted": self.stayed_deleted,
            "no_clean_version": self.no_clean_version,
            "source_missing": self.source_missing,
            "source_changed": self.count(BatchKeyStatus.SOURCE_CHANGED),
            "concurrent_update": self.count(BatchKeyStatus.CONCURRENT_UPDATE),
            "failed": self.failed,
            "failed_keys": list(self.failed_keys),
            "unresolved": self.unresolved,
            "unresolved_keys": list(self.unresolved_keys),
            "duplicates_skipped": self.duplicates_skipped,
            "attempts": self.attempts,
            "retries": self.retries,
            "duration_seconds": round(self.duration_seconds, 3),
            "all_succeeded": self.all_succeeded,
            "outcomes": [o.to_dict() for o in self.outcomes],
        }


def _error_code(exc: Exception) -> str | None:
    if isinstance(exc, ClientError):
        code = exc.response.get("Error", {}).get("Code")
        return str(code) if code else None
    return None


def _restore_with_retries(
    s3: S3RollbackClient,
    bucket: str,
    key: str,
    started_at: datetime,
    cfg: DetectorConfig,
    page_size: int | None,
    retry: RetryPolicy,
    sleep: Callable[[float], None],
    expected_version_id: str | None = None,
) -> KeyOutcome:
    attempts = 0
    guard = _TargetGuard()
    while True:
        attempts += 1
        try:
            result = restore_key(
                s3,
                bucket,
                key,
                started_at,
                config=cfg,
                page_size=page_size,
                expected_version_id=expected_version_id,
                _guard=guard,
            )
        except Exception as exc:
            transient = is_transient_error(exc)
            if transient and attempts < retry.max_attempts:
                sleep(retry.delay_before(attempts))
                continue
            return KeyOutcome(
                key=key,
                status=BatchKeyStatus.FAILED,
                attempts=attempts,
                error_type=type(exc).__name__,
                error_code=_error_code(exc),
                error_message=str(exc),
                retryable=transient,
            )
        return KeyOutcome(
            key=key,
            status=BatchKeyStatus(result.status.value),
            attempts=attempts,
            result=result,
        )


def restore_keys(
    s3: S3RollbackClient,
    bucket: str,
    keys: Iterable[str],
    started_at: datetime,
    *,
    config: DetectorConfig | None = None,
    page_size: int | None = None,
    retry: RetryPolicy | None = None,
    sleep: Callable[[float], None] = time.sleep,
    on_progress: Callable[[RestoreProgress], None] | None = None,
    expected_versions: Mapping[str, str] | None = None,
) -> BatchRestoreReport:
    """Restore every key in ``keys`` to its last clean version before ``started_at``.

    Keys are restored one after another with ``restore_key``, in the order
    given. Repeated keys are restored once, at their first position. A key that
    fails with a transient S3 error is tried again as ``retry`` allows, holding
    the first destination snapshot; later destination changes are unresolved. Any other
    error, or a transient error that keeps coming back, is recorded on that key
    as ``failed`` and the batch moves on to the next key. After each key,
    ``on_progress`` receives a ``RestoreProgress`` with the running counts.

    A single string is rejected, because it would be read as a list of
    one-character keys. Errors raised by ``on_progress`` itself are not caught.
    """
    require_aware(started_at)
    if isinstance(keys, str | bytes):
        raise TypeError("keys must be a collection of keys, not a single string")
    cfg = config or DetectorConfig()
    policy = retry or RetryPolicy()

    given = list(keys)
    unique = list(dict.fromkeys(given))
    total = len(unique)
    outcomes: list[KeyOutcome] = []
    counts: dict[BatchKeyStatus, int] = dict.fromkeys(BatchKeyStatus, 0)
    started = time.monotonic()

    for key in unique:
        outcome = _restore_with_retries(
            s3,
            bucket,
            key,
            started_at,
            cfg,
            page_size,
            policy,
            sleep,
            (expected_versions or {}).get(key),
        )
        outcomes.append(outcome)
        counts[outcome.status] += 1
        if on_progress is not None:
            on_progress(
                RestoreProgress(
                    bucket=bucket,
                    completed=len(outcomes),
                    total=total,
                    outcome=outcome,
                    counts=MappingProxyType(dict(counts)),
                )
            )

    return BatchRestoreReport(
        bucket=bucket,
        started_at=started_at,
        outcomes=tuple(outcomes),
        duplicates_skipped=len(given) - total,
        duration_seconds=time.monotonic() - started,
    )
