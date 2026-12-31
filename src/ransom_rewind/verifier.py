"""Verify that S3 objects can be restored from versioning without corruption.

A backup or versioning setup is only trustworthy when restores are tested.
``verify_restore`` picks a random sample of objects from the watched bucket,
restores each one into a separate scratch bucket, reads the restored copy back,
and compares the SHA-256 hashes of the original and the restored bytes.

The verification flow for each sampled key is:

1. Read the current object from the source bucket and hash its bytes with
   SHA-256, recording its ``VersionId`` and ``LastModified`` timestamp.
2. If the source bucket is versioned, read that exact ``VersionId`` again to
   exercise the versioned restore path, and write the bytes into the scratch
   bucket under a run-scoped prefix.
3. Read the restored copy back from the scratch bucket, hash its bytes, and
   compare the two digests.
4. Remove the scratch object when ``cleanup`` is enabled so the scratch bucket
   does not accumulate old test copies.

The returned ``VerificationReport`` includes wall-clock duration, per-key
results, and the timestamps of the verified versions so later steps can record
sample duration and newest verified sample age.
"""

from __future__ import annotations

import contextlib
import hashlib
import random
import time
import uuid
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Protocol

from botocore.exceptions import ClientError

from ransom_rewind.burst import require_aware
from ransom_rewind.multipart import MultipartCopyClient, multipart_copy

# Error codes S3 uses when a key or version disappears before it can be read.
_MISSING_CODES = frozenset({"NoSuchKey", "NoSuchVersion", "404"})

# Default streaming chunk size (64 KiB) used when hashing S3 response bodies.
_DEFAULT_CHUNK_SIZE = 64 * 1024
_MAX_CHUNK_SIZE = 1024 * 1024
_SMALL_OBJECT_LIMIT = 8 * 1024 * 1024


class S3VerifierClient(MultipartCopyClient, Protocol):
    """The S3 calls ``verify_restore`` makes on a boto3 S3 client."""

    def list_objects_v2(self, **kwargs: Any) -> dict[str, Any]: ...

    def get_object(self, **kwargs: Any) -> dict[str, Any]: ...

    def put_object(self, **kwargs: Any) -> dict[str, Any]: ...

    def delete_object(self, **kwargs: Any) -> dict[str, Any]: ...


class KeyVerificationStatus(StrEnum):
    """Outcome of verifying a single sampled key."""

    VERIFIED = "verified"
    MISMATCH = "mismatch"
    MISSING = "missing"
    ERROR = "error"


@dataclass(frozen=True)
class VerifierConfig:
    """Settings that control a restore verification run."""

    sample_size: int = 10
    prefix: str = ""
    scratch_prefix: str = "verify/"
    cleanup: bool = True
    chunk_size: int = _DEFAULT_CHUNK_SIZE

    def __post_init__(self) -> None:
        if self.sample_size < 1:
            raise ValueError("sample_size must be at least 1")
        if self.chunk_size < 1:
            raise ValueError("chunk_size must be at least 1")


@dataclass(frozen=True)
class KeyVerificationResult:
    """Verification outcome for one key."""

    key: str
    scratch_key: str
    status: KeyVerificationStatus
    version_id: str | None = None
    size_bytes: int = 0
    original_sha256: str | None = None
    restored_sha256: str | None = None
    last_modified: datetime | None = None
    duration_ms: float = 0.0
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-ready dict representation of this key result."""
        return {
            "key": self.key,
            "scratch_key": self.scratch_key,
            "status": self.status.value,
            "version_id": self.version_id,
            "size_bytes": self.size_bytes,
            "original_sha256": self.original_sha256,
            "restored_sha256": self.restored_sha256,
            "last_modified": (
                self.last_modified.isoformat() if self.last_modified is not None else None
            ),
            "duration_ms": round(self.duration_ms, 3),
            "error": self.error,
        }


@dataclass(frozen=True)
class VerificationReport:
    """Summary of a full restore verification run."""

    run_id: str
    source_bucket: str
    scratch_bucket: str
    started_at: datetime
    finished_at: datetime
    duration_seconds: float
    total_objects: int
    sample_size: int
    verified_count: int
    mismatch_count: int
    missing_count: int
    error_count: int
    results: tuple[KeyVerificationResult, ...]

    @property
    def passed(self) -> bool:
        """True when every sampled key restored with a matching SHA-256 hash."""
        return (
            self.sample_size > 0
            and self.verified_count == self.sample_size
            and self.mismatch_count == 0
            and self.missing_count == 0
            and self.error_count == 0
        )

    @property
    def newest_verified_at(self) -> datetime | None:
        """Most recent ``LastModified`` timestamp among verified objects."""
        timestamps = [
            r.last_modified
            for r in self.results
            if r.status is KeyVerificationStatus.VERIFIED and r.last_modified is not None
        ]
        return max(timestamps) if timestamps else None

    @property
    def oldest_verified_at(self) -> datetime | None:
        """Oldest ``LastModified`` timestamp among verified objects."""
        timestamps = [
            r.last_modified
            for r in self.results
            if r.status is KeyVerificationStatus.VERIFIED and r.last_modified is not None
        ]
        return min(timestamps) if timestamps else None

    @property
    def sample_duration_seconds(self) -> float:
        """Elapsed sample verification time, not a production RTO."""
        return max(0.0, self.duration_seconds)

    @property
    def newest_verified_sample_age_seconds(self) -> float | None:
        """Age of the newest verified sample at run start, not a production RPO."""
        newest = self.newest_verified_at
        if newest is None:
            return None
        require_aware(newest)
        require_aware(self.started_at)
        return max(0.0, (self.started_at - newest).total_seconds())

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-ready dict representation of the report."""
        return {
            "run_id": self.run_id,
            "source_bucket": self.source_bucket,
            "scratch_bucket": self.scratch_bucket,
            "started_at": self.started_at.isoformat(),
            "finished_at": self.finished_at.isoformat(),
            "duration_seconds": round(self.duration_seconds, 6),
            "sample_duration_seconds": round(self.sample_duration_seconds, 6),
            "newest_verified_sample_age_seconds": self.newest_verified_sample_age_seconds,
            "total_objects": self.total_objects,
            "sample_size": self.sample_size,
            "verified_count": self.verified_count,
            "mismatch_count": self.mismatch_count,
            "missing_count": self.missing_count,
            "error_count": self.error_count,
            "passed": self.passed,
            "newest_verified_at": (
                self.newest_verified_at.isoformat() if self.newest_verified_at is not None else None
            ),
            "oldest_verified_at": (
                self.oldest_verified_at.isoformat() if self.oldest_verified_at is not None else None
            ),
            "results": [r.to_dict() for r in self.results],
        }


def sha256_bytes(data: bytes) -> str:
    """Return the lowercase hexadecimal SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def _read_and_hash(body: Any, chunk_size: int) -> tuple[bytes | None, str, int]:
    """Hash bounded reads, retaining bytes only for small objects."""
    hasher = hashlib.sha256()
    data: bytearray | None = bytearray()
    size = 0
    try:
        while True:
            chunk = body.read(min(chunk_size, _MAX_CHUNK_SIZE))
            if not chunk:
                break
            hasher.update(chunk)
            size += len(chunk)
            if data is not None:
                if size > _SMALL_OBJECT_LIMIT:
                    data = None
                else:
                    data.extend(chunk)
    finally:
        close = getattr(body, "close", None)
        if callable(close):
            close()
    return bytes(data) if data is not None else None, hasher.hexdigest(), size


def _hash_stream(body: Any, chunk_size: int) -> tuple[str, int]:
    """Hash a body without buffering its contents."""
    hasher = hashlib.sha256()
    size = 0
    try:
        while True:
            chunk = body.read(min(chunk_size, _MAX_CHUNK_SIZE))
            if not chunk:
                break
            hasher.update(chunk)
            size += len(chunk)
    finally:
        close = getattr(body, "close", None)
        if callable(close):
            close()
    return hasher.hexdigest(), size


def _is_missing_error(exc: ClientError) -> bool:
    code = str(exc.response.get("Error", {}).get("Code", ""))
    status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
    return code in _MISSING_CODES or status == 404


def _build_scratch_key(scratch_prefix: str, run_id: str, key: str) -> str:
    prefix = scratch_prefix.strip("/")
    clean_key = key.lstrip("/")
    if prefix:
        return f"{prefix}/{run_id}/{clean_key}"
    return f"{run_id}/{clean_key}"


def _iter_bucket_keys(
    s3_client: S3VerifierClient,
    bucket: str,
    *,
    prefix: str = "",
) -> Iterator[str]:
    """Yield live object keys, following all pages."""
    token: str | None = None
    while True:
        kwargs: dict[str, Any] = {"Bucket": bucket}
        if prefix:
            kwargs["Prefix"] = prefix
        if token is not None:
            kwargs["ContinuationToken"] = token
        response = s3_client.list_objects_v2(**kwargs)
        for item in response.get("Contents", []):
            key = item.get("Key")
            if isinstance(key, str):
                yield key
        if not response.get("IsTruncated"):
            break
        token = response.get("NextContinuationToken")
        if not token:
            break


def list_bucket_keys(s3_client: S3VerifierClient, bucket: str, *, prefix: str = "") -> list[str]:
    """Return all live object keys."""
    return list(_iter_bucket_keys(s3_client, bucket, prefix=prefix))


def _sample_bucket(
    s3_client: S3VerifierClient,
    bucket: str,
    config: VerifierConfig,
    rng: random.Random | None,
) -> tuple[list[str], int]:
    """Uniform reservoir sampling with memory proportional to sample size."""
    chooser = rng if rng is not None else random.Random()
    sample: list[str] = []
    total = 0
    for total, key in enumerate(_iter_bucket_keys(s3_client, bucket, prefix=config.prefix), 1):
        if len(sample) < config.sample_size:
            sample.append(key)
        else:
            index = chooser.randrange(total)
            if index < config.sample_size:
                sample[index] = key
    return sample, total


def select_sample(
    keys: Sequence[str],
    sample_size: int,
    *,
    rng: random.Random | None = None,
) -> list[str]:
    """Pick up to ``sample_size`` distinct keys uniformly at random."""
    if sample_size < 1:
        raise ValueError("sample_size must be at least 1")
    if len(keys) <= sample_size:
        return list(keys)
    chooser = rng if rng is not None else random.Random()
    return chooser.sample(list(keys), sample_size)


def verify_key(
    s3_client: S3VerifierClient,
    source_bucket: str,
    scratch_bucket: str,
    key: str,
    *,
    run_id: str,
    config: VerifierConfig | None = None,
    monotonic: Callable[[], float] | None = None,
) -> KeyVerificationResult:
    """Restore one key into ``scratch_bucket`` and compare its SHA-256 hash."""
    cfg = config or VerifierConfig()
    timer = monotonic or time.monotonic
    scratch_key = _build_scratch_key(cfg.scratch_prefix, run_id, key)
    start = timer()
    wrote_scratch = False
    version_id: str | None = None
    last_modified: datetime | None = None
    original_sha256: str | None = None
    size_bytes = 0

    try:
        orig_resp = s3_client.get_object(Bucket=source_bucket, Key=key)
        raw_version = orig_resp.get("VersionId")
        version_id = str(raw_version) if raw_version is not None else None
        raw_modified = orig_resp.get("LastModified")
        if isinstance(raw_modified, datetime):
            require_aware(raw_modified)
            last_modified = raw_modified

        orig_bytes, original_sha256, size_bytes = _read_and_hash(orig_resp["Body"], cfg.chunk_size)
        metadata: dict[str, Any] = {}
        content_type = orig_resp.get("ContentType")
        if isinstance(content_type, str) and content_type:
            metadata["ContentType"] = content_type
        etag = orig_resp.get("ETag")
        if not isinstance(etag, str):
            etag = None

        if orig_bytes is None:
            wrote_scratch = True
            multipart_copy(
                s3_client,
                source_bucket=source_bucket,
                source_key=key,
                source_version_id=version_id,
                source_etag=etag,
                destination_bucket=scratch_bucket,
                destination_key=scratch_key,
                size_bytes=size_bytes,
                create_kwargs=metadata,
            )
        else:
            restore_bytes = orig_bytes
            if version_id is not None:
                get_kwargs: dict[str, Any] = {
                    "Bucket": source_bucket,
                    "Key": key,
                    "VersionId": version_id,
                }
                if etag:
                    get_kwargs["IfMatch"] = etag
                ver_resp = s3_client.get_object(**get_kwargs)
                restored, _, _ = _read_and_hash(ver_resp["Body"], cfg.chunk_size)
                if restored is None:
                    raise ValueError("version changed size during bounded restore")
                restore_bytes = restored
                content_type = ver_resp.get("ContentType")
                if isinstance(content_type, str) and content_type:
                    metadata["ContentType"] = content_type
            wrote_scratch = True
            s3_client.put_object(
                Bucket=scratch_bucket, Key=scratch_key, Body=restore_bytes, **metadata
            )

        scratch_resp = s3_client.get_object(Bucket=scratch_bucket, Key=scratch_key)
        restored_sha256, _ = _hash_stream(scratch_resp["Body"], cfg.chunk_size)

        status = (
            KeyVerificationStatus.VERIFIED
            if restored_sha256 == original_sha256
            else KeyVerificationStatus.MISMATCH
        )
        return KeyVerificationResult(
            key=key,
            scratch_key=scratch_key,
            status=status,
            version_id=version_id,
            size_bytes=size_bytes,
            original_sha256=original_sha256,
            restored_sha256=restored_sha256,
            last_modified=last_modified,
            duration_ms=(timer() - start) * 1000.0,
            error=(
                None
                if status is KeyVerificationStatus.VERIFIED
                else f"SHA-256 mismatch: expected {original_sha256}, got {restored_sha256}"
            ),
        )
    except Exception as exc:
        elapsed_ms = (timer() - start) * 1000.0
        status = (
            KeyVerificationStatus.MISSING
            if isinstance(exc, ClientError) and _is_missing_error(exc)
            else KeyVerificationStatus.ERROR
        )
        return KeyVerificationResult(
            key=key,
            scratch_key=scratch_key,
            status=status,
            version_id=version_id,
            size_bytes=size_bytes,
            original_sha256=original_sha256,
            last_modified=last_modified,
            duration_ms=elapsed_ms,
            error=str(exc),
        )
    finally:
        if cfg.cleanup and wrote_scratch:
            with contextlib.suppress(ClientError):
                s3_client.delete_object(Bucket=scratch_bucket, Key=scratch_key)


def verify_restore(
    s3_client: S3VerifierClient,
    source_bucket: str,
    scratch_bucket: str,
    *,
    config: VerifierConfig | None = None,
    rng: random.Random | None = None,
    run_id: str | None = None,
    clock: Callable[[], datetime] | None = None,
    monotonic: Callable[[], float] | None = None,
) -> VerificationReport:
    """Restore a random sample from ``source_bucket`` into ``scratch_bucket`` and compare hashes."""
    if not source_bucket:
        raise ValueError("source_bucket must be non-empty")
    if not scratch_bucket:
        raise ValueError("scratch_bucket must be non-empty")
    if source_bucket == scratch_bucket:
        raise ValueError("source_bucket and scratch_bucket must be different")

    cfg = config or VerifierConfig()
    now_fn = clock or (lambda: datetime.now(UTC))
    timer = monotonic or time.monotonic
    effective_run_id = run_id if run_id is not None else uuid.uuid4().hex[:12]

    started_at = now_fn()
    require_aware(started_at)
    mono_start = timer()

    sampled_keys, total_objects = _sample_bucket(s3_client, source_bucket, cfg, rng)

    results = tuple(
        verify_key(
            s3_client,
            source_bucket,
            scratch_bucket,
            key,
            run_id=effective_run_id,
            config=cfg,
            monotonic=timer,
        )
        for key in sampled_keys
    )

    duration_seconds = max(0.0, timer() - mono_start)
    finished_at = now_fn()
    require_aware(finished_at)

    verified_count = sum(1 for r in results if r.status is KeyVerificationStatus.VERIFIED)
    mismatch_count = sum(1 for r in results if r.status is KeyVerificationStatus.MISMATCH)
    missing_count = sum(1 for r in results if r.status is KeyVerificationStatus.MISSING)
    error_count = sum(1 for r in results if r.status is KeyVerificationStatus.ERROR)

    return VerificationReport(
        run_id=effective_run_id,
        source_bucket=source_bucket,
        scratch_bucket=scratch_bucket,
        started_at=started_at,
        finished_at=finished_at,
        duration_seconds=duration_seconds,
        total_objects=total_objects,
        sample_size=len(results),
        verified_count=verified_count,
        mismatch_count=mismatch_count,
        missing_count=missing_count,
        error_count=error_count,
        results=results,
    )
