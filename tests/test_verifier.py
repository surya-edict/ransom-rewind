"""Tests for the restore verifier."""

from __future__ import annotations

import hashlib
import json
import random
from datetime import UTC, datetime, timedelta
from typing import Any

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from ransom_rewind.verifier import (
    KeyVerificationStatus,
    VerifierConfig,
    list_bucket_keys,
    select_sample,
    sha256_bytes,
    verify_restore,
)

SOURCE_BUCKET = "watched-bucket"
SCRATCH_BUCKET = "scratch-bucket"


def _make_buckets(s3: Any, *, versioned: bool = True) -> None:
    s3.create_bucket(Bucket=SOURCE_BUCKET)
    s3.create_bucket(Bucket=SCRATCH_BUCKET)
    if versioned:
        s3.put_bucket_versioning(
            Bucket=SOURCE_BUCKET,
            VersioningConfiguration={"Status": "Enabled"},
        )


def _client_error(code: str, status: int = 500) -> ClientError:
    return ClientError(
        {
            "Error": {"Code": code, "Message": f"Simulated {code}"},
            "ResponseMetadata": {"HTTPStatusCode": status},
        },
        "GetObject",
    )


def test_verifier_config_rejects_invalid_values() -> None:
    with pytest.raises(ValueError, match="sample_size"):
        VerifierConfig(sample_size=0)
    with pytest.raises(ValueError, match="chunk_size"):
        VerifierConfig(chunk_size=0)


def test_verify_restore_rejects_bad_bucket_names() -> None:
    with mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        with pytest.raises(ValueError, match="source_bucket"):
            verify_restore(s3, "", SCRATCH_BUCKET)
        with pytest.raises(ValueError, match="scratch_bucket"):
            verify_restore(s3, SOURCE_BUCKET, "")
        with pytest.raises(ValueError, match="different"):
            verify_restore(s3, SOURCE_BUCKET, SOURCE_BUCKET)


def test_sha256_bytes_matches_hashlib() -> None:
    assert sha256_bytes(b"") == hashlib.sha256(b"").hexdigest()
    payload = b"quarterly report\n" * 50
    assert sha256_bytes(payload) == hashlib.sha256(payload).hexdigest()


def test_select_sample_behaviour() -> None:
    assert select_sample([], 5) == []
    keys = ["a", "b", "c"]
    assert select_sample(keys, 10) == keys
    many = [f"file-{i:02d}.txt" for i in range(30)]
    original = list(many)
    sample_a = select_sample(many, 5, rng=random.Random(7))
    sample_b = select_sample(many, 5, rng=random.Random(7))
    assert sample_a == sample_b
    assert len(sample_a) == 5
    assert len(set(sample_a)) == 5
    assert many == original
    with pytest.raises(ValueError, match="sample_size"):
        select_sample(keys, 0)


def test_list_bucket_keys_follows_pagination() -> None:
    class PagedS3:
        def __init__(self) -> None:
            self.calls: list[dict[str, Any]] = []

        def list_objects_v2(self, **kwargs: Any) -> dict[str, Any]:
            self.calls.append(kwargs)
            token = kwargs.get("ContinuationToken")
            if token is None:
                return {
                    "Contents": [{"Key": "a.txt"}, {"Key": "b.txt"}],
                    "IsTruncated": True,
                    "NextContinuationToken": "page-2",
                }
            return {
                "Contents": [{"Key": "c.txt"}],
                "IsTruncated": False,
            }

        def get_object(self, **kwargs: Any) -> dict[str, Any]:
            raise NotImplementedError

        def put_object(self, **kwargs: Any) -> dict[str, Any]:
            raise NotImplementedError

        def delete_object(self, **kwargs: Any) -> dict[str, Any]:
            raise NotImplementedError

    client = PagedS3()
    keys = list_bucket_keys(client, SOURCE_BUCKET, prefix="docs/")
    assert keys == ["a.txt", "b.txt", "c.txt"]
    assert len(client.calls) == 2
    assert client.calls[0]["Prefix"] == "docs/"
    assert client.calls[1]["ContinuationToken"] == "page-2"


@mock_aws
def test_verify_restore_versioned_bucket_passes_and_cleans_up() -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    _make_buckets(s3, versioned=True)

    expected_hashes: dict[str, str] = {}
    for i in range(6):
        key = f"docs/report-{i}.txt"
        s3.put_object(Bucket=SOURCE_BUCKET, Key=key, Body=f"old-{i}".encode())
        current = f"current content for report {i}\n".encode() * 20
        s3.put_object(Bucket=SOURCE_BUCKET, Key=key, Body=current, ContentType="text/plain")
        expected_hashes[key] = sha256_bytes(current)

    report = verify_restore(
        s3,
        SOURCE_BUCKET,
        SCRATCH_BUCKET,
        config=VerifierConfig(sample_size=4, cleanup=True),
        rng=random.Random(42),
        run_id="run-001",
    )

    assert report.passed is True
    assert report.run_id == "run-001"
    assert report.total_objects == 6
    assert report.sample_size == 4
    assert report.verified_count == 4
    assert report.mismatch_count == 0
    assert report.missing_count == 0
    assert report.error_count == 0
    assert report.newest_verified_at is not None
    assert report.oldest_verified_at is not None

    for res in report.results:
        assert res.status is KeyVerificationStatus.VERIFIED
        assert res.version_id is not None
        assert res.version_id != "null"
        assert res.original_sha256 == expected_hashes[res.key]
        assert res.restored_sha256 == expected_hashes[res.key]
        assert res.scratch_key == f"verify/run-001/{res.key}"
        assert res.error is None

    # Scratch bucket should be empty after cleanup.
    assert list_bucket_keys(s3, SCRATCH_BUCKET) == []


@mock_aws
def test_verify_restore_unversioned_bucket_and_no_cleanup() -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    _make_buckets(s3, versioned=False)

    payload = bytes(range(256)) * 8
    s3.put_object(Bucket=SOURCE_BUCKET, Key="bin/data.bin", Body=payload)
    s3.put_object(Bucket=SOURCE_BUCKET, Key="empty.txt", Body=b"")

    report = verify_restore(
        s3,
        SOURCE_BUCKET,
        SCRATCH_BUCKET,
        config=VerifierConfig(sample_size=10, scratch_prefix="", cleanup=False, chunk_size=128),
        run_id="keep-run",
    )

    assert report.passed is True
    assert report.total_objects == 2
    assert report.sample_size == 2
    assert report.verified_count == 2

    scratch_keys = sorted(list_bucket_keys(s3, SCRATCH_BUCKET))
    assert scratch_keys == ["keep-run/bin/data.bin", "keep-run/empty.txt"]

    restored = s3.get_object(Bucket=SCRATCH_BUCKET, Key="keep-run/bin/data.bin")["Body"].read()
    assert restored == payload


@mock_aws
def test_verify_restore_empty_bucket() -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    _make_buckets(s3, versioned=True)

    report = verify_restore(s3, SOURCE_BUCKET, SCRATCH_BUCKET)

    assert report.passed is False
    assert report.total_objects == 0
    assert report.sample_size == 0
    assert report.results == ()
    assert report.newest_verified_at is None
    assert report.oldest_verified_at is None


@mock_aws
def test_verify_restore_respects_prefix_and_unicode_keys() -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    _make_buckets(s3, versioned=True)

    s3.put_object(Bucket=SOURCE_BUCKET, Key="finance/résumé-2026.txt", Body=b"invoice 1")
    s3.put_object(Bucket=SOURCE_BUCKET, Key="finance/ledger.csv", Body=b"a,b\n1,2\n")
    s3.put_object(Bucket=SOURCE_BUCKET, Key="other/ignore.txt", Body=b"ignored")

    report = verify_restore(
        s3,
        SOURCE_BUCKET,
        SCRATCH_BUCKET,
        config=VerifierConfig(sample_size=5, prefix="finance/"),
    )

    assert report.passed is True
    assert report.total_objects == 2
    assert report.sample_size == 2
    assert {r.key for r in report.results} == {"finance/résumé-2026.txt", "finance/ledger.csv"}


@mock_aws
def test_verify_restore_detects_sha256_mismatch() -> None:
    real_s3 = boto3.client("s3", region_name="us-east-1")
    _make_buckets(real_s3, versioned=True)
    real_s3.put_object(Bucket=SOURCE_BUCKET, Key="ok.txt", Body=b"clean bytes")
    real_s3.put_object(Bucket=SOURCE_BUCKET, Key="bad.txt", Body=b"original bytes")

    class CorruptingS3:
        def list_objects_v2(self, **kwargs: Any) -> dict[str, Any]:
            return real_s3.list_objects_v2(**kwargs)

        def get_object(self, **kwargs: Any) -> dict[str, Any]:
            return real_s3.get_object(**kwargs)

        def put_object(self, **kwargs: Any) -> dict[str, Any]:
            if kwargs["Bucket"] == SCRATCH_BUCKET and kwargs["Key"].endswith("/bad.txt"):
                kwargs = {**kwargs, "Body": b"corrupted bytes"}
            return real_s3.put_object(**kwargs)

        def delete_object(self, **kwargs: Any) -> dict[str, Any]:
            return real_s3.delete_object(**kwargs)

    report = verify_restore(
        CorruptingS3(),
        SOURCE_BUCKET,
        SCRATCH_BUCKET,
        config=VerifierConfig(sample_size=5, cleanup=True),
    )

    assert report.passed is False
    assert report.verified_count == 1
    assert report.mismatch_count == 1
    assert report.missing_count == 0
    assert report.error_count == 0

    by_key = {r.key: r for r in report.results}
    bad = by_key["bad.txt"]
    assert bad.status is KeyVerificationStatus.MISMATCH
    assert bad.original_sha256 == sha256_bytes(b"original bytes")
    assert bad.restored_sha256 == sha256_bytes(b"corrupted bytes")
    assert bad.error is not None and "SHA-256 mismatch" in bad.error
    # Scratch object is still cleaned up even when hashes mismatch.
    assert list_bucket_keys(real_s3, SCRATCH_BUCKET) == []


@mock_aws
def test_verify_restore_handles_missing_key_and_client_error() -> None:
    real_s3 = boto3.client("s3", region_name="us-east-1")
    _make_buckets(real_s3, versioned=True)
    real_s3.put_object(Bucket=SOURCE_BUCKET, Key="good.txt", Body=b"good")
    real_s3.put_object(Bucket=SOURCE_BUCKET, Key="vanished.txt", Body=b"gone")
    real_s3.put_object(Bucket=SOURCE_BUCKET, Key="denied.txt", Body=b"secret")

    class FaultyS3:
        def list_objects_v2(self, **kwargs: Any) -> dict[str, Any]:
            return real_s3.list_objects_v2(**kwargs)

        def get_object(self, **kwargs: Any) -> dict[str, Any]:
            if kwargs["Bucket"] == SOURCE_BUCKET:
                if kwargs["Key"] == "vanished.txt":
                    raise _client_error("NoSuchKey", status=404)
                if kwargs["Key"] == "denied.txt":
                    raise _client_error("AccessDenied", status=403)
            return real_s3.get_object(**kwargs)

        def put_object(self, **kwargs: Any) -> dict[str, Any]:
            return real_s3.put_object(**kwargs)

        def delete_object(self, **kwargs: Any) -> dict[str, Any]:
            raise _client_error("AccessDenied", status=403)

    report = verify_restore(
        FaultyS3(),
        SOURCE_BUCKET,
        SCRATCH_BUCKET,
        config=VerifierConfig(sample_size=5, cleanup=True),
    )

    assert report.passed is False
    assert report.verified_count == 1
    assert report.missing_count == 1
    assert report.error_count == 1
    assert report.mismatch_count == 0

    by_key = {r.key: r for r in report.results}
    assert by_key["good.txt"].status is KeyVerificationStatus.VERIFIED
    assert by_key["vanished.txt"].status is KeyVerificationStatus.MISSING
    assert by_key["denied.txt"].status is KeyVerificationStatus.ERROR


@mock_aws
def test_verify_restore_report_to_dict_is_json_serializable() -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    _make_buckets(s3, versioned=True)
    s3.put_object(Bucket=SOURCE_BUCKET, Key="a.txt", Body=b"hello")

    t0 = datetime(2026, 12, 26, 14, 0, 0, tzinfo=UTC)
    clock_values = iter([t0, t0 + timedelta(seconds=3)])
    mono_values = iter([100.0, 100.1, 100.6, 102.5])

    report = verify_restore(
        s3,
        SOURCE_BUCKET,
        SCRATCH_BUCKET,
        run_id="json-run",
        clock=lambda: next(clock_values),
        monotonic=lambda: next(mono_values),
    )

    assert report.duration_seconds == pytest.approx(2.5)
    payload = report.to_dict()
    encoded = json.dumps(payload)
    decoded = json.loads(encoded)
    assert decoded["run_id"] == "json-run"
    assert decoded["passed"] is True
    assert decoded["duration_seconds"] == pytest.approx(2.5)
    assert len(decoded["results"]) == 1
    assert decoded["results"][0]["status"] == "verified"
    assert decoded["results"][0]["duration_ms"] == pytest.approx(500.0)


@mock_aws
def test_large_object_uses_multipart_and_bounded_reads(monkeypatch: pytest.MonkeyPatch) -> None:
    from ransom_rewind import verifier

    s3 = boto3.client("s3", region_name="us-east-1")
    _make_buckets(s3)
    data = b"abcdefgh" * (1024 * 1024 + 1)
    source = s3.put_object(Bucket=SOURCE_BUCKET, Key="large.bin", Body=data)
    original_get = s3.get_object
    original_put = s3.put_object

    class BoundedBody:
        def __init__(self, body: Any) -> None:
            self.body = body

        def read(self, size: int) -> bytes:
            assert 0 < size <= 1024 * 1024
            return self.body.read(size)

        def close(self) -> None:
            self.body.close()

    def get(**kwargs: Any) -> dict[str, Any]:
        response = original_get(**kwargs)
        response["Body"] = BoundedBody(response["Body"])
        return response

    def put(**kwargs: Any) -> dict[str, Any]:
        assert kwargs["Bucket"] != SCRATCH_BUCKET
        return original_put(**kwargs)

    monkeypatch.setattr(s3, "get_object", get)
    monkeypatch.setattr(s3, "put_object", put)
    report = verify_restore(
        s3, SOURCE_BUCKET, SCRATCH_BUCKET, config=VerifierConfig(chunk_size=32 * 1024 * 1024)
    )
    assert report.passed
    assert report.results[0].version_id == source["VersionId"]
    assert report.results[0].original_sha256 == verifier.sha256_bytes(data)
    assert report.results[0].size_bytes == len(data)
    assert list_bucket_keys(s3, SCRATCH_BUCKET) == []


@mock_aws
def test_cleanup_after_ambiguous_put(monkeypatch: pytest.MonkeyPatch) -> None:
    s3 = boto3.client("s3", region_name="us-east-1")
    _make_buckets(s3)
    s3.put_object(Bucket=SOURCE_BUCKET, Key="a", Body=b"data")
    original = s3.put_object

    def put(**kwargs: Any) -> dict[str, Any]:
        original(**kwargs)
        raise _client_error("InternalError")

    monkeypatch.setattr(s3, "put_object", put)
    report = verify_restore(s3, SOURCE_BUCKET, SCRATCH_BUCKET)
    assert not report.passed
    assert report.error_count == 1
    assert list_bucket_keys(s3, SCRATCH_BUCKET) == []


def test_reservoir_sampling_across_pages() -> None:
    from ransom_rewind.verifier import _sample_bucket

    class Paged:
        def list_objects_v2(self, **kwargs: Any) -> dict[str, Any]:
            page = int(kwargs.get("ContinuationToken", "0"))
            assert kwargs["Prefix"] == "docs/"
            return {
                "Contents": [{"Key": f"docs/{i}"} for i in range(4 * page, 4 * page + 4)],
                "IsTruncated": page < 2,
                "NextContinuationToken": str(page + 1),
            }

    sample, total = _sample_bucket(
        Paged(), SOURCE_BUCKET, VerifierConfig(sample_size=3, prefix="docs/"), random.Random(2)
    )
    assert total == 12
    assert len(set(sample)) == 3
    assert (
        sample
        == _sample_bucket(
            Paged(), SOURCE_BUCKET, VerifierConfig(sample_size=3, prefix="docs/"), random.Random(2)
        )[0]
    )
    assert any(int(key.split("/")[-1]) >= 4 for key in sample)


@mock_aws
def test_null_version_is_reread_exactly(monkeypatch: pytest.MonkeyPatch) -> None:
    import io

    s3 = boto3.client("s3", region_name="us-east-1")
    _make_buckets(s3, versioned=False)
    s3.put_object(Bucket=SOURCE_BUCKET, Key="a", Body=b"data")
    real_get = s3.get_object
    calls: list[dict[str, Any]] = []

    def get(**kwargs: Any) -> dict[str, Any]:
        if kwargs["Bucket"] == SOURCE_BUCKET:
            calls.append(kwargs)
            return {"VersionId": "null", "ETag": '"tag"', "Body": io.BytesIO(b"data")}
        return real_get(**kwargs)

    monkeypatch.setattr(s3, "get_object", get)
    report = verify_restore(s3, SOURCE_BUCKET, SCRATCH_BUCKET)
    assert report.passed
    assert calls[1]["VersionId"] == "null"
    assert calls[1]["IfMatch"] == '"tag"'
