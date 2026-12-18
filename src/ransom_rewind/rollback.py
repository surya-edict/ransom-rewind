"""Find the clean version of a key and roll it back after an incident.

S3 versioning keeps every write, so the copy of a file from before the attack
is usually still in the version history. ``find_clean_version`` picks the version
to go back to, and ``restore_key`` reads that version and writes it back as the
newest version.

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
   is the answer.

Restoring a key works like this:

1. If the key currently ends in a delete marker that was written before
   ``started_at``, the file was already deleted before the incident. It is left
   deleted rather than brought back.
2. Otherwise ``find_clean_version`` runs on the listing. If there is no clean
   version, nothing is written or deleted.
3. If the key is already at the clean version (either untouched, or already
   restored with the same content on an earlier run), nothing is written.
4. Otherwise the clean version is read in full with ``GetObject`` and written
   back as the newest version with ``PutObject``, keeping its content type,
   HTTP headers and user metadata. Writing a new version on top of an incident
   delete marker makes the key live again while leaving the marker in the
   history as evidence.

Choices worth knowing about:

* Versions are never sorted by time. ``LastModified`` has a resolution of one
  second in listings, so two writes in the same second tie, and only the
  listing order says which came first.
* A version written in the same second as the start of the incident counts as
  part of the incident. Losing a few seconds of legitimate work is better than
  restoring an encrypted file, and the score is checked as well.
* Versions before the start are scored too, because an attack can begin with
  writes too slow or too few to fire the burst rule.
* Rollback uses ``GetObject`` followed by ``PutObject`` rather than
  ``CopyObject``, because LocalStack rejects a same-key ``CopyObject`` from an
  old version. Existing versions and delete markers are never removed.
* Delete markers have no content, so they are never a clean version. They are
  returned with the search result, with a flag for a key whose current version
  is a delete marker.
* A version that disappears between the listing and the read is recorded as
  missing during the search (which moves on to the next older one), or reported
  as ``source_missing`` if it disappears before the full read.
* A bucket without versioning has a single version with the id ``null``; it is
  handled like any other.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Protocol

from botocore.exceptions import ClientError

from ransom_rewind.burst import require_aware
from ransom_rewind.detector import DetectorConfig, score_object
from ransom_rewind.handler import ObjectMissing, read_head

# Error codes S3 uses when the key or the requested version does not exist.
_MISSING_CODES = frozenset({"NoSuchKey", "NoSuchVersion", "404"})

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


class S3RollbackClient(S3VersionsClient, Protocol):
    """The calls ``restore_key`` makes on a boto3 S3 client."""

    def put_object(self, **kwargs: Any) -> dict[str, Any]: ...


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
    # No version before the incident scored clean, or the key has no content versions.
    NO_CLEAN_VERSION = "no_clean_version"
    # The chosen clean version disappeared before it could be read in full.
    SOURCE_MISSING = "source_missing"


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


def _find_clean_in_history(
    s3: S3VersionsClient,
    history: VersionHistory,
    started_at: datetime,
    cfg: DetectorConfig,
) -> CleanVersionResult:
    checks: list[VersionCheck] = []
    found: ObjectVersion | None = None
    for version in history.versions:
        if version.last_modified >= started_at:
            checks.append(
                VersionCheck(version.version_id, version.last_modified, Outcome.AFTER_START)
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


def _read_version(
    s3: S3VersionsClient, bucket: str, key: str, version_id: str
) -> tuple[bytes, dict[str, Any]]:
    """Read the full body and preserved headers of one version."""
    params: dict[str, Any] = {"Bucket": bucket, "Key": key}
    if version_id and version_id != "null":
        params["VersionId"] = version_id
    try:
        response = s3.get_object(**params)
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code in _MISSING_CODES:
            raise ObjectMissing(f"s3://{bucket}/{key} (version {version_id}) not found") from exc
        raise
    body_stream = response["Body"]
    try:
        data = bytes(body_stream.read())
    finally:
        body_stream.close()

    headers: dict[str, Any] = {}
    for name in _PRESERVED_HEADERS:
        value = response.get(name)
        if not value:
            continue
        headers[name] = dict(value) if name == "Metadata" else value
    return data, headers


def restore_key(
    s3: S3RollbackClient,
    bucket: str,
    key: str,
    started_at: datetime,
    *,
    config: DetectorConfig | None = None,
    page_size: int | None = None,
) -> RestoreResult:
    """Restore ``key`` to its last clean version before ``started_at``.

    Reads the clean version in full with ``GetObject`` and writes it back as
    the newest version with ``PutObject`` (never ``CopyObject``, which
    LocalStack rejects for same-key copies from old versions). Existing
    versions and delete markers are left in place.
    """
    require_aware(started_at)
    cfg = config or DetectorConfig()
    history = list_versions(s3, bucket, key, page_size=page_size)

    # A key that was already deleted before the incident should stay deleted.
    latest_marker = history.latest_delete_marker
    if latest_marker is not None and latest_marker.last_modified < started_at:
        return RestoreResult(
            bucket=bucket,
            key=key,
            started_at=started_at,
            status=RestoreStatus.ALREADY_DELETED,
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

    try:
        body, headers = _read_version(s3, bucket, key, clean.version_id)
    except ObjectMissing:
        return RestoreResult(
            bucket=bucket,
            key=key,
            started_at=started_at,
            status=RestoreStatus.SOURCE_MISSING,
            source_version_id=clean.version_id,
            new_version_id=None,
            bytes_restored=None,
            replaced_delete_marker=False,
            search=search,
        )

    put_response = s3.put_object(Bucket=bucket, Key=key, Body=body, **headers)
    raw_new_id = put_response.get("VersionId")
    new_version_id = str(raw_new_id) if raw_new_id is not None else None

    return RestoreResult(
        bucket=bucket,
        key=key,
        started_at=started_at,
        status=RestoreStatus.RESTORED,
        source_version_id=clean.version_id,
        new_version_id=new_version_id,
        bytes_restored=len(body),
        replaced_delete_marker=history.latest_is_delete_marker,
        search=search,
    )
