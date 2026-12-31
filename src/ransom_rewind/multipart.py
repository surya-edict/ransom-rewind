"""Copy S3 object versions using bounded server-side multipart ranges."""

from __future__ import annotations

import contextlib
from collections.abc import Callable
from typing import Any, Protocol

_MIB = 1024 * 1024
_MIN_PART_SIZE = 5 * _MIB
_MAX_PART_SIZE = 5 * 1024 * _MIB
_MAX_PARTS = 10_000


class MultipartCopyClient(Protocol):
    """S3 operations needed for multipart copy."""

    def create_multipart_upload(self, **kwargs: Any) -> dict[str, Any]: ...

    def upload_part_copy(self, **kwargs: Any) -> dict[str, Any]: ...

    def complete_multipart_upload(self, **kwargs: Any) -> dict[str, Any]: ...

    def abort_multipart_upload(self, **kwargs: Any) -> dict[str, Any]: ...


def multipart_copy(
    client: MultipartCopyClient,
    *,
    source_bucket: str,
    source_key: str,
    source_version_id: str | None,
    source_etag: str | None,
    destination_bucket: str,
    destination_key: str,
    size_bytes: int,
    create_kwargs: dict[str, Any] | None = None,
    complete_kwargs: dict[str, Any] | None = None,
    part_size: int = 64 * _MIB,
    before_complete: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Copy an exact version in multipart ranges, aborting incomplete uploads."""
    if size_bytes <= 0:
        raise ValueError("multipart copy requires a non-empty object")
    if source_version_id in (None, "null") and not source_etag:
        raise ValueError("mutable source requires an ETag")
    part_size = max(part_size, _MIN_PART_SIZE, (size_bytes + _MAX_PARTS - 1) // _MAX_PARTS)
    if part_size > _MAX_PART_SIZE:
        raise ValueError("object exceeds multipart copy range limits")

    copy_source = {"Bucket": source_bucket, "Key": source_key}
    if source_version_id is not None:
        copy_source["VersionId"] = source_version_id
    destination = {"Bucket": destination_bucket, "Key": destination_key}
    upload_id = client.create_multipart_upload(**destination, **(create_kwargs or {}))["UploadId"]
    upload = {**destination, "UploadId": upload_id}
    parts = []
    try:
        for part_number, start in enumerate(range(0, size_bytes, part_size), 1):
            end = min(start + part_size, size_bytes) - 1
            kwargs: dict[str, Any] = {
                **upload,
                "PartNumber": part_number,
                "CopySource": copy_source,
                "CopySourceRange": f"bytes={start}-{end}",
            }
            if source_etag:
                kwargs["CopySourceIfMatch"] = source_etag
            response = client.upload_part_copy(**kwargs)
            parts.append({"PartNumber": part_number, "ETag": response["CopyPartResult"]["ETag"]})
        if before_complete:
            before_complete()
        return client.complete_multipart_upload(
            **upload, MultipartUpload={"Parts": parts}, **(complete_kwargs or {})
        )
    except Exception:
        with contextlib.suppress(Exception):
            client.abort_multipart_upload(**upload)
        raise
