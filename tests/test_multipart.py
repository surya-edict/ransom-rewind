"""Regression tests for version-specific multipart copy."""

from typing import Any

import boto3
import pytest
from moto import mock_aws

from ransom_rewind.multipart import multipart_copy


@mock_aws
def test_copy_exact_old_version_in_multiple_ranges() -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    bucket = "watched-bucket"
    s3.create_bucket(Bucket=bucket)
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    data = b"abcdef" * (2 * 1024 * 1024)
    old = s3.put_object(Bucket=bucket, Key="key", Body=data)
    s3.put_object(Bucket=bucket, Key="key", Body=b"new")
    multipart_copy(
        s3,
        source_bucket=bucket,
        source_key="key",
        source_version_id=old["VersionId"],
        source_etag=old["ETag"],
        destination_bucket=bucket,
        destination_key="key",
        size_bytes=len(data),
        part_size=5 * 1024 * 1024,
    )
    assert s3.get_object(Bucket=bucket, Key="key")["Body"].read() == data


@pytest.mark.parametrize("fail_before_complete", [True, False])
def test_abort_after_failed_completion(fail_before_complete: bool) -> None:
    class Client:
        calls: list[str] = []

        def create_multipart_upload(self, **kwargs: Any) -> dict[str, Any]:
            return {"UploadId": "upload"}

        def upload_part_copy(self, **kwargs: Any) -> dict[str, Any]:
            assert kwargs["CopySource"]["VersionId"] == "null"
            assert kwargs["CopySourceIfMatch"] == '"etag"'
            self.calls.append("part")
            return {"CopyPartResult": {"ETag": "part-etag"}}

        def complete_multipart_upload(self, **kwargs: Any) -> dict[str, Any]:
            assert kwargs["IfMatch"] == '"latest"'
            self.calls.append("complete")
            raise RuntimeError("conflict")

        def abort_multipart_upload(self, **kwargs: Any) -> dict[str, Any]:
            self.calls.append("abort")
            return {}

    client = Client()

    def check() -> None:
        if fail_before_complete:
            raise RuntimeError("conflict")

    with pytest.raises(RuntimeError, match="conflict"):
        multipart_copy(
            client,
            source_bucket="source",
            source_key="key",
            source_version_id="null",
            source_etag='"etag"',
            destination_bucket="destination",
            destination_key="key",
            size_bytes=100,
            complete_kwargs={"IfMatch": '"latest"'},
            before_complete=check,
        )
    assert client.calls == (
        ["part", "abort"] if fail_before_complete else ["part", "complete", "abort"]
    )
