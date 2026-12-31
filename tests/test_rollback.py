import json
import random
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from botocore.exceptions import (
    ClientError,
    ConnectionClosedError,
    EndpointConnectionError,
    ReadTimeoutError,
)
from moto import mock_aws

from ransom_rewind.detector import DetectorConfig
from ransom_rewind.rollback import (
    BatchKeyStatus,
    CleanVersionStatus,
    Outcome,
    RestoreProgress,
    RestoreStatus,
    RetryPolicy,
    VersionHistoryError,
    find_clean_version,
    is_transient_error,
    list_versions,
    restore_key,
    restore_keys,
)

BUCKET = "rr-test-bucket"
T0 = datetime(2026, 12, 17, 9, 0, 0, tzinfo=UTC)
PDF = b"%PDF-1.7\n" + b"1 0 obj << /Type /Catalog >> endobj\n" * 40
NOTES = b"Quarterly notes\n- close the books\n- send the report\n" * 20


def encrypted(n: int = 4096, seed: int = 7) -> bytes:
    return random.Random(seed).randbytes(n)


class Clock:
    """The time moto stamps on new versions and delete markers."""

    def __init__(self, start: datetime) -> None:
        self.now = start

    def at(self, seconds: float) -> None:
        self.now = T0 + timedelta(seconds=seconds)


@pytest.fixture
def clock(monkeypatch):
    c = Clock(T0)
    # moto keeps naive UTC times internally.
    monkeypatch.setattr("moto.s3.models.utcnow", lambda: c.now.replace(tzinfo=None))
    return c


@pytest.fixture
def s3(monkeypatch, clock):
    for name, value in {
        "AWS_ACCESS_KEY_ID": "test",
        "AWS_SECRET_ACCESS_KEY": "test",
        "AWS_DEFAULT_REGION": "us-east-1",
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("AWS_ENDPOINT_URL", raising=False)
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        client.create_bucket(Bucket=BUCKET)
        client.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
        yield client


@pytest.fixture
def get_calls(s3):
    calls: list[dict] = []

    def record(params, **kwargs):
        calls.append(dict(params))

    s3.meta.events.register("provide-client-params.s3.GetObject", record)
    return calls


def put(s3, clock, key: str, body: bytes, seconds: float) -> str:
    clock.at(seconds)
    return s3.put_object(Bucket=BUCKET, Key=key, Body=body)["VersionId"]


def delete(s3, clock, key: str, seconds: float) -> str:
    clock.at(seconds)
    return s3.delete_object(Bucket=BUCKET, Key=key)["VersionId"]


START = T0 + timedelta(minutes=10)


# --- finding the clean version ---


def test_finds_the_version_written_just_before_the_attack(s3, clock):
    put(s3, clock, "report.pdf", PDF, 0)
    before = put(s3, clock, "report.pdf", PDF + b"% edited\n", 60)
    attacked = put(s3, clock, "report.pdf", encrypted(), 600)

    result = find_clean_version(s3, BUCKET, "report.pdf", START)

    assert result.status is CleanVersionStatus.FOUND
    assert result.version_id == before
    assert [c.version_id for c in result.checks] == [attacked, before]
    assert [c.outcome for c in result.checks] == [Outcome.AFTER_START, Outcome.CLEAN]
    assert result.checks[1].score == 0.0


def test_skips_suspicious_versions_written_before_the_start(s3, clock):
    clean = put(s3, clock, "notes.txt", NOTES, 0)
    early = put(s3, clock, "notes.txt", encrypted(seed=1), 300)
    put(s3, clock, "notes.txt", encrypted(seed=2), 600)

    result = find_clean_version(s3, BUCKET, "notes.txt", START)

    assert result.status is CleanVersionStatus.FOUND
    assert result.version_id == clean
    suspicious = result.checks[1]
    assert suspicious.version_id == early
    assert suspicious.outcome is Outcome.SUSPICIOUS
    assert suspicious.score == 1.0
    assert suspicious.reasons


def test_a_version_in_the_same_second_as_the_start_is_part_of_the_attack(s3, clock):
    clean = put(s3, clock, "notes.txt", NOTES, 0)
    put(s3, clock, "notes.txt", NOTES + b"same second\n", 600.2)

    result = find_clean_version(s3, BUCKET, "notes.txt", START)

    assert result.version_id == clean
    assert result.checks[0].outcome is Outcome.AFTER_START


def test_versions_in_the_same_second_follow_the_listing_order(s3, clock):
    # Listings show LastModified to the second, so these three tie. Only the
    # order of the listing says which one is newest.
    put(s3, clock, "notes.txt", NOTES, 0.1)
    middle = put(s3, clock, "notes.txt", NOTES + b"second edit\n", 0.4)
    newest = put(s3, clock, "notes.txt", encrypted(), 0.7)

    history = list_versions(s3, BUCKET, "notes.txt")
    assert len({v.last_modified for v in history.versions}) == 1
    assert history.versions[0].version_id == newest
    assert history.versions[0].is_latest

    result = find_clean_version(s3, BUCKET, "notes.txt", START)
    assert result.version_id == middle
    assert result.checks[0].outcome is Outcome.SUSPICIOUS


def test_no_clean_version_when_everything_before_the_start_is_suspicious(s3, clock):
    put(s3, clock, "data.bin", encrypted(seed=1), 0)
    put(s3, clock, "data.bin", encrypted(seed=2), 600)

    result = find_clean_version(s3, BUCKET, "data.bin", START)

    assert result.status is CleanVersionStatus.NO_CLEAN_VERSION
    assert result.version is None
    assert [c.outcome for c in result.checks] == [Outcome.AFTER_START, Outcome.SUSPICIOUS]


def test_none_before_incident_when_every_version_is_after_the_start(s3, clock, get_calls):
    put(s3, clock, "new.pdf", encrypted(seed=1), 600)
    put(s3, clock, "new.pdf", encrypted(seed=2), 620)

    result = find_clean_version(s3, BUCKET, "new.pdf", START)

    assert result.status is CleanVersionStatus.NONE_BEFORE_INCIDENT
    assert result.version is None
    assert all(c.outcome is Outcome.AFTER_START for c in result.checks)
    assert get_calls == []


def test_no_versions_for_a_key_that_never_existed(s3, clock):
    put(s3, clock, "other.txt", NOTES, 0)

    result = find_clean_version(s3, BUCKET, "missing.txt", START)

    assert result.status is CleanVersionStatus.NO_VERSIONS
    assert result.checks == ()
    assert result.history.latest_version_id is None


def test_only_reads_until_the_first_clean_version(s3, clock, get_calls):
    put(s3, clock, "report.pdf", PDF, 0)
    put(s3, clock, "report.pdf", PDF, 10)
    newest_clean = put(s3, clock, "report.pdf", PDF, 20)
    put(s3, clock, "report.pdf", encrypted(), 600)

    result = find_clean_version(s3, BUCKET, "report.pdf", START)

    assert result.version_id == newest_clean
    assert [call["VersionId"] for call in get_calls] == [newest_clean]
    assert get_calls[0]["Range"] == f"bytes=0-{DetectorConfig().sample_size - 1}"


def test_uses_the_detector_config(s3, clock):
    clean = put(s3, clock, "notes.txt", NOTES, 0)
    noisy = put(s3, clock, "notes.txt", encrypted(), 60)

    # With a lower mismatch weight the encrypted version scores 0.1 + 0.4 = 0.5,
    # which is below the default threshold of 0.6.
    lenient = DetectorConfig(mismatch_weight=0.1)
    assert find_clean_version(s3, BUCKET, "notes.txt", START, config=lenient).version_id == noisy
    assert find_clean_version(s3, BUCKET, "notes.txt", START).version_id == clean


def test_an_empty_version_is_clean_and_is_not_read(s3, clock, get_calls):
    empty = put(s3, clock, "notes.txt", b"", 0)
    put(s3, clock, "notes.txt", encrypted(), 600)

    result = find_clean_version(s3, BUCKET, "notes.txt", START)

    assert result.version_id == empty
    assert get_calls == []


def test_a_version_removed_after_the_listing_is_skipped(s3, clock):
    clean = put(s3, clock, "notes.txt", NOTES, 0)
    gone = put(s3, clock, "notes.txt", NOTES + b"later\n", 60)
    put(s3, clock, "notes.txt", encrypted(), 600)

    def drop_version(params, **kwargs):
        if params.get("VersionId") == gone:
            s3.delete_object(Bucket=BUCKET, Key="notes.txt", VersionId=gone)

    s3.meta.events.register("provide-client-params.s3.GetObject", drop_version)
    result = find_clean_version(s3, BUCKET, "notes.txt", START)

    assert result.version_id == clean
    assert result.checks[1].version_id == gone
    assert result.checks[1].outcome is Outcome.MISSING


def test_needs_a_start_time_with_a_time_zone(s3):
    with pytest.raises(ValueError, match="time zone"):
        find_clean_version(s3, BUCKET, "notes.txt", datetime(2026, 12, 17, 9, 10))


# --- delete markers ---


def test_delete_marker_after_the_attack_is_reported(s3, clock):
    clean = put(s3, clock, "report.pdf", PDF, 0)
    put(s3, clock, "report.pdf", encrypted(), 600)
    marker = delete(s3, clock, "report.pdf", 610)

    result = find_clean_version(s3, BUCKET, "report.pdf", START)

    assert result.status is CleanVersionStatus.FOUND
    assert result.version_id == clean
    assert result.history.latest_is_delete_marker
    assert result.history.latest_version_id == marker
    payload = result.to_dict()
    assert payload["latest_is_delete_marker"] is True
    assert payload["delete_marker_count"] == 1


def test_delete_markers_between_versions_are_never_chosen(s3, clock):
    first = put(s3, clock, "report.pdf", PDF, 0)
    delete(s3, clock, "report.pdf", 30)
    put(s3, clock, "report.pdf", encrypted(seed=1), 60)
    delete(s3, clock, "report.pdf", 90)
    put(s3, clock, "report.pdf", encrypted(seed=2), 600)

    result = find_clean_version(s3, BUCKET, "report.pdf", START)

    assert result.version_id is None
    assert result.status is CleanVersionStatus.NO_CLEAN_VERSION
    assert any(c.version_id == first and c.outcome is Outcome.BEFORE_DELETE for c in result.checks)
    assert len(result.history.delete_markers) == 2
    assert not result.history.latest_is_delete_marker
    assert all(
        c.version_id not in {m.version_id for m in result.history.delete_markers}
        for c in result.checks
    )


def test_only_delete_markers_left_means_no_versions(s3, clock):
    version = put(s3, clock, "gone.txt", NOTES, 0)
    delete(s3, clock, "gone.txt", 30)
    s3.delete_object(Bucket=BUCKET, Key="gone.txt", VersionId=version)

    result = find_clean_version(s3, BUCKET, "gone.txt", START)

    assert result.status is CleanVersionStatus.NO_VERSIONS
    assert result.history.latest_is_delete_marker


# --- listing ---


def test_longer_keys_with_the_same_prefix_are_ignored(s3, clock):
    put(s3, clock, "report.pdf.bak", PDF, 0)
    put(s3, clock, "report.pdf.locked", encrypted(), 600)
    clean = put(s3, clock, "report.pdf", PDF, 0)

    history = list_versions(s3, BUCKET, "report.pdf")

    assert [v.version_id for v in history.versions] == [clean]
    assert find_clean_version(s3, BUCKET, "report.pdf", START).version_id == clean


def test_follows_every_page_of_the_listing(s3, clock):
    ids = [put(s3, clock, "notes.txt", NOTES + f"edit {i}\n".encode(), i) for i in range(7)]
    markers = [delete(s3, clock, "notes.txt", 100 + i) for i in range(2)]
    clean = put(s3, clock, "notes.txt", NOTES, 200)
    attacked = [put(s3, clock, "notes.txt", encrypted(seed=i), 600 + i) for i in range(4)]
    put(s3, clock, "notes.txt.bak", NOTES, 0)

    pages: list[dict] = []
    s3.meta.events.register(
        "provide-client-params.s3.ListObjectVersions", lambda params, **kw: pages.append(params)
    )
    history = list_versions(s3, BUCKET, "notes.txt", page_size=2)

    assert [v.version_id for v in history.versions] == attacked[::-1] + [clean] + ids[::-1]
    assert [m.version_id for m in history.delete_markers] == markers[::-1]
    assert len(pages) >= 6
    assert all(page["MaxKeys"] == 2 for page in pages)

    result = find_clean_version(s3, BUCKET, "notes.txt", START, page_size=3)
    assert result.version_id == clean


def test_unversioned_bucket_has_one_null_version(s3, clock):
    s3.create_bucket(Bucket="rr-plain")
    clock.at(0)
    s3.put_object(Bucket="rr-plain", Key="notes.txt", Body=NOTES)

    result = find_clean_version(s3, "rr-plain", "notes.txt", START)

    assert result.status is CleanVersionStatus.FOUND
    assert result.version_id == "null"


def test_result_to_dict(s3, clock):
    clean = put(s3, clock, "report.pdf", PDF, 0)
    attacked = put(s3, clock, "report.pdf", encrypted(), 600)

    payload = find_clean_version(s3, BUCKET, "report.pdf", START).to_dict()

    assert payload["status"] == "found"
    assert payload["version_id"] == clean
    assert payload["version_last_modified"] == "2026-12-17T09:00:00Z"
    assert payload["started_at"] == "2026-12-17T09:10:00Z"
    assert payload["latest_version_id"] == attacked
    assert payload["version_count"] == 2
    assert payload["checks"][0] == {
        "version_id": attacked,
        "last_modified": "2026-12-17T09:10:00Z",
        "outcome": "after_start",
        "score": None,
        "reasons": [],
    }


# --- listings that cannot be trusted ---


class FakeS3:
    """Returns fixed listing pages, for cases moto cannot produce."""

    def __init__(self, pages: list[dict]) -> None:
        self.pages = pages
        self.calls: list[dict] = []

    def list_object_versions(self, **kwargs):
        self.calls.append(kwargs)
        return self.pages[len(self.calls) - 1]

    def get_object(self, **kwargs):
        raise AssertionError("no reads expected")


def version(version_id: str, latest: bool, key: str = "a.txt") -> dict:
    return {"Key": key, "VersionId": version_id, "IsLatest": latest, "LastModified": T0, "Size": 1}


def test_rejects_a_listing_whose_current_version_is_not_first():
    fake = FakeS3([{"Versions": [version("v1", False), version("v2", True)]}])
    with pytest.raises(VersionHistoryError, match="not listed first"):
        list_versions(fake, BUCKET, "a.txt")


@pytest.mark.parametrize("flags", [(False, False), (True, True)])
def test_rejects_a_listing_without_exactly_one_current_version(flags):
    fake = FakeS3([{"Versions": [version("v2", flags[0]), version("v1", flags[1])]}])
    with pytest.raises(VersionHistoryError, match="current versions"):
        list_versions(fake, BUCKET, "a.txt")


def test_rejects_a_truncated_page_without_a_marker():
    fake = FakeS3([{"Versions": [version("v1", True)], "IsTruncated": True}])
    with pytest.raises(VersionHistoryError, match="truncated"):
        list_versions(fake, BUCKET, "a.txt")


def test_stops_listing_at_the_first_page_with_another_key():
    fake = FakeS3(
        [
            {
                "Versions": [version("v1", True), version("x1", True, key="a.txt.bak")],
                "IsTruncated": True,
                "NextKeyMarker": "a.txt.bak",
                "NextVersionIdMarker": "x1",
            }
        ]
    )
    history = list_versions(fake, BUCKET, "a.txt")
    assert [v.version_id for v in history.versions] == ["v1"]
    assert len(fake.calls) == 1
    assert fake.calls[0] == {"Bucket": BUCKET, "Prefix": "a.txt"}


def test_rejects_bad_arguments():
    fake = FakeS3([])
    with pytest.raises(ValueError, match="key"):
        list_versions(fake, BUCKET, "")
    with pytest.raises(ValueError, match="page_size"):
        list_versions(fake, BUCKET, "a.txt", page_size=0)


# --- restoring a key ---


@pytest.fixture
def put_calls(s3):
    calls: list[dict] = []

    def record(params, **kwargs):
        calls.append(dict(params))

    s3.meta.events.register("provide-client-params.s3.PutObject", record)
    return calls


def test_restores_overwritten_key_as_newest_version_without_copy_object(s3, clock):
    clean_body = PDF + b"% final approved draft\n"
    clean_id = put(s3, clock, "report.pdf", clean_body, 60)
    attacked_id = put(s3, clock, "report.pdf", encrypted(), 600)

    copy_calls: list[dict] = []
    s3.meta.events.register(
        "provide-client-params.s3.CopyObject", lambda params, **kw: copy_calls.append(params)
    )

    clock.at(630)
    result = restore_key(s3, BUCKET, "report.pdf", START)

    assert result.status is RestoreStatus.RESTORED
    assert result.source_version_id == clean_id
    assert result.new_version_id is not None
    assert result.new_version_id not in {clean_id, attacked_id}
    assert result.bytes_restored == len(clean_body)
    assert not result.replaced_delete_marker
    assert result.search is not None
    assert result.search.status is CleanVersionStatus.FOUND
    assert copy_calls == []

    current = s3.get_object(Bucket=BUCKET, Key="report.pdf")
    assert current["VersionId"] == result.new_version_id
    assert current["Body"].read() == clean_body

    # The encrypted version stays in history for investigation.
    history = list_versions(s3, BUCKET, "report.pdf")
    assert [v.version_id for v in history.versions] == [
        result.new_version_id,
        attacked_id,
        clean_id,
    ]


def test_restore_preserves_content_type_headers_and_metadata(s3, clock):
    clock.at(0)
    clean_id = s3.put_object(
        Bucket=BUCKET,
        Key="report.pdf",
        Body=PDF,
        ContentType="application/pdf",
        CacheControl="no-cache",
        ContentDisposition='attachment; filename="report.pdf"',
        ContentEncoding="identity",
        ContentLanguage="en-US",
        Metadata={"owner": "finance", "quarter": "q4"},
    )["VersionId"]
    clock.at(600)
    s3.put_object(
        Bucket=BUCKET,
        Key="report.pdf",
        Body=encrypted(),
        ContentType="application/octet-stream",
        Metadata={"ransom": "yes"},
    )

    clock.at(630)
    result = restore_key(s3, BUCKET, "report.pdf", START)

    assert result.status is RestoreStatus.RESTORED
    assert result.source_version_id == clean_id
    restored = s3.get_object(Bucket=BUCKET, Key="report.pdf")
    assert restored["Body"].read() == PDF
    assert restored["ContentType"] == "application/pdf"
    assert restored["CacheControl"] == "no-cache"
    assert restored["ContentDisposition"] == 'attachment; filename="report.pdf"'
    assert restored["ContentEncoding"] == "identity"
    assert restored["ContentLanguage"] == "en-US"
    assert restored["Metadata"] == {"owner": "finance", "quarter": "q4"}


def test_restore_reads_full_object_beyond_sample_size(s3, clock):
    large_body = b"%PDF-1.7\n" + (b"0123456789abcdef\n" * 5000)
    assert len(large_body) > DetectorConfig().sample_size
    clean_id = put(s3, clock, "big.pdf", large_body, 0)
    put(s3, clock, "big.pdf", encrypted(), 600)

    clock.at(630)
    result = restore_key(s3, BUCKET, "big.pdf", START)

    assert result.status is RestoreStatus.RESTORED
    assert result.source_version_id == clean_id
    assert result.bytes_restored == len(large_body)
    assert s3.get_object(Bucket=BUCKET, Key="big.pdf")["Body"].read() == large_body


def test_restore_can_restore_an_empty_clean_version(s3, clock):
    empty_id = put(s3, clock, "notes.txt", b"", 0)
    put(s3, clock, "notes.txt", encrypted(), 600)

    clock.at(630)
    result = restore_key(s3, BUCKET, "notes.txt", START)

    assert result.status is RestoreStatus.RESTORED
    assert result.source_version_id == empty_id
    assert result.bytes_restored == 0
    assert s3.get_object(Bucket=BUCKET, Key="notes.txt")["Body"].read() == b""


def test_restore_recovers_a_key_deleted_during_the_incident(s3, clock):
    clean_id = put(s3, clock, "report.pdf", PDF, 0)
    put(s3, clock, "report.pdf", encrypted(), 600)
    marker_id = delete(s3, clock, "report.pdf", 610)

    clock.at(630)
    result = restore_key(s3, BUCKET, "report.pdf", START)

    assert result.status is RestoreStatus.RESTORED
    assert result.source_version_id == clean_id
    assert result.replaced_delete_marker is True
    assert result.bytes_restored == len(PDF)
    assert s3.get_object(Bucket=BUCKET, Key="report.pdf")["Body"].read() == PDF

    # The delete marker stays in history, no longer latest.
    history = list_versions(s3, BUCKET, "report.pdf")
    assert not history.latest_is_delete_marker
    assert [m.version_id for m in history.delete_markers] == [marker_id]


def test_restore_recovers_a_key_deleted_at_the_exact_incident_start(s3, clock):
    clean_id = put(s3, clock, "notes.txt", NOTES, 0)
    delete(s3, clock, "notes.txt", 600)

    clock.at(630)
    result = restore_key(s3, BUCKET, "notes.txt", START)

    assert result.status is RestoreStatus.RESTORED
    assert result.source_version_id == clean_id
    assert result.replaced_delete_marker is True
    assert s3.get_object(Bucket=BUCKET, Key="notes.txt")["Body"].read() == NOTES


def test_restore_does_not_resurrect_a_key_deleted_before_the_incident(
    s3, clock, get_calls, put_calls
):
    put(s3, clock, "old.pdf", PDF, 0)
    delete(s3, clock, "old.pdf", 60)
    put_calls.clear()

    result = restore_key(s3, BUCKET, "old.pdf", START)

    assert result.status is RestoreStatus.ALREADY_DELETED
    assert result.source_version_id is None
    assert result.new_version_id is None
    assert result.bytes_restored is None
    assert result.replaced_delete_marker is False
    assert result.search is None
    assert get_calls == []
    assert put_calls == []
    assert list_versions(s3, BUCKET, "old.pdf").latest_is_delete_marker


def test_restore_reports_no_clean_version_for_suspicious_only_history(s3, clock, put_calls):
    put(s3, clock, "data.bin", encrypted(seed=1), 0)
    attacked = put(s3, clock, "data.bin", encrypted(seed=2), 600)
    put_calls.clear()

    result = restore_key(s3, BUCKET, "data.bin", START)

    assert result.status is RestoreStatus.NO_CLEAN_VERSION
    assert result.source_version_id is None
    assert result.new_version_id is None
    assert result.search is not None
    assert result.search.status is CleanVersionStatus.NO_CLEAN_VERSION
    assert put_calls == []
    assert list_versions(s3, BUCKET, "data.bin").latest_version_id == attacked


def test_restore_leaves_files_created_during_the_incident_alone(s3, clock, put_calls):
    ransom_note = put(s3, clock, "README_DECRYPT.txt", NOTES, 600)
    put_calls.clear()

    result = restore_key(s3, BUCKET, "README_DECRYPT.txt", START)

    assert result.status is RestoreStatus.NO_CLEAN_VERSION
    assert result.search is not None
    assert result.search.status is CleanVersionStatus.NONE_BEFORE_INCIDENT
    assert put_calls == []
    assert list_versions(s3, BUCKET, "README_DECRYPT.txt").latest_version_id == ransom_note


def test_restore_reports_no_clean_version_for_unknown_key_or_incident_only_marker(
    s3, clock, put_calls
):
    put_calls.clear()
    missing = restore_key(s3, BUCKET, "missing.txt", START)
    assert missing.status is RestoreStatus.NO_CLEAN_VERSION
    assert missing.search is not None
    assert missing.search.status is CleanVersionStatus.NO_VERSIONS

    version_id = put(s3, clock, "ephemeral.txt", NOTES, 600)
    delete(s3, clock, "ephemeral.txt", 605)
    s3.delete_object(Bucket=BUCKET, Key="ephemeral.txt", VersionId=version_id)
    put_calls.clear()

    only_marker = restore_key(s3, BUCKET, "ephemeral.txt", START)
    assert only_marker.status is RestoreStatus.NO_CLEAN_VERSION
    assert only_marker.search is not None
    assert only_marker.search.status is CleanVersionStatus.NO_VERSIONS
    assert put_calls == []


def test_restore_is_a_noop_when_key_is_already_clean(s3, clock, put_calls):
    clean_id = put(s3, clock, "report.pdf", PDF, 0)
    put_calls.clear()

    result = restore_key(s3, BUCKET, "report.pdf", START)

    assert result.status is RestoreStatus.ALREADY_CLEAN
    assert result.source_version_id == clean_id
    assert result.new_version_id is None
    assert result.bytes_restored is None
    assert put_calls == []


def test_restore_retry_is_idempotent_and_does_not_write_a_duplicate_version(s3, clock, put_calls):
    clean_id = put(s3, clock, "report.pdf", PDF, 0)
    put(s3, clock, "report.pdf", encrypted(), 600)

    clock.at(630)
    first = restore_key(s3, BUCKET, "report.pdf", START)
    assert first.status is RestoreStatus.RESTORED

    put_calls.clear()
    clock.at(660)
    second = restore_key(s3, BUCKET, "report.pdf", START)

    assert second.status is RestoreStatus.ALREADY_CLEAN
    assert second.source_version_id == clean_id
    assert second.new_version_id is None
    assert put_calls == []
    assert len(list_versions(s3, BUCKET, "report.pdf").versions) == 3


@pytest.mark.parametrize("batch", [False, True])
def test_restore_reports_source_missing_if_clean_version_vanishes_before_full_read(
    s3, clock, put_calls, batch
):
    clean_id = put(s3, clock, "notes.txt", NOTES, 0)
    put(s3, clock, "notes.txt", encrypted(), 600)
    put_calls.clear()

    # Let the ranged GET during search succeed, then delete the version before the full GET.
    def drop_on_full_read(params, **kwargs):
        if params.get("VersionId") == clean_id and "Range" not in params:
            s3.delete_object(Bucket=BUCKET, Key="notes.txt", VersionId=clean_id)

    s3.meta.events.register("provide-client-params.s3.GetObject", drop_on_full_read)
    if batch:
        report = restore_keys(s3, BUCKET, ["notes.txt"], START)
        assert report.failed == 0
        assert report.unresolved_keys == ("notes.txt",)
        assert not report.all_succeeded
        result = report.outcomes[0].result
        assert result is not None
    else:
        result = restore_key(s3, BUCKET, "notes.txt", START)

    assert result.status is RestoreStatus.SOURCE_MISSING
    assert result.source_version_id == clean_id
    assert result.new_version_id is None
    assert put_calls == []


def test_restore_requires_timezone_and_uses_config_and_page_size(s3, clock):
    with pytest.raises(ValueError, match="time zone"):
        restore_key(s3, BUCKET, "notes.txt", datetime(2026, 12, 17, 9, 10))

    put(s3, clock, "notes.txt", NOTES, 0)
    noisy_id = put(s3, clock, "notes.txt", encrypted(seed=3), 60)
    put(s3, clock, "notes.txt", encrypted(seed=4), 600)

    lenient = DetectorConfig(mismatch_weight=0.1)
    clock.at(630)
    result = restore_key(s3, BUCKET, "notes.txt", START, config=lenient, page_size=1)

    assert result.status is RestoreStatus.RESTORED
    assert result.source_version_id == noisy_id


def test_restore_result_to_dict(s3, clock):
    clean_id = put(s3, clock, "report.pdf", PDF, 0)
    delete(s3, clock, "report.pdf", 600)
    clock.at(630)
    restored = restore_key(s3, BUCKET, "report.pdf", START).to_dict()

    assert json.loads(json.dumps(restored)) == restored
    assert restored["status"] == "restored"
    assert restored["source_version_id"] == clean_id
    assert restored["new_version_id"] is not None
    assert restored["bytes_restored"] == len(PDF)
    assert restored["replaced_delete_marker"] is True
    assert restored["search_status"] == "found"
    assert restored["search"]["version_id"] == clean_id

    put(s3, clock, "old.pdf", PDF, 0)
    delete(s3, clock, "old.pdf", 60)
    deleted = restore_key(s3, BUCKET, "old.pdf", START).to_dict()
    assert json.loads(json.dumps(deleted)) == deleted
    assert deleted["status"] == "already_deleted"
    assert deleted["search_status"] is None
    assert deleted["search"] is None


# --- restoring many keys ---


class FaultyS3:
    """Wraps an S3 client and fails chosen calls with chosen S3 errors.

    ``faults`` maps a key to a list of errors. While the list of a key is not
    empty, every call for that key pops and raises the next error, so an empty
    list means the fault has cleared. Calls for other keys pass through.
    """

    def __init__(self, client, faults: dict[str, list[Exception]]) -> None:
        self.client = client
        self.faults = faults

    def _check(self, kwargs: dict) -> None:
        key = kwargs.get("Key") or kwargs.get("Prefix")
        if key is None:
            return
        pending = self.faults.get(key)
        if pending:
            raise pending.pop(0)

    def list_object_versions(self, **kwargs):
        self._check(kwargs)
        return self.client.list_object_versions(**kwargs)

    def get_object(self, **kwargs):
        self._check(kwargs)
        return self.client.get_object(**kwargs)

    def put_object(self, **kwargs):
        self._check(kwargs)
        return self.client.put_object(**kwargs)


def s3_error(code: str, status: int, operation: str = "GetObject") -> ClientError:
    return ClientError(
        {"Error": {"Code": code, "Message": code}, "ResponseMetadata": {"HTTPStatusCode": status}},
        operation,
    )


class Sleeps:
    """Records the backoff waits instead of sleeping."""

    def __init__(self) -> None:
        self.waits: list[float] = []

    def __call__(self, seconds: float) -> None:
        self.waits.append(seconds)


def current_body(s3, key: str) -> bytes | None:
    """The body of the current version, or None if the key is deleted or missing."""
    try:
        return s3.get_object(Bucket=BUCKET, Key=key)["Body"].read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] in {"NoSuchKey", "404"}:
            return None
        raise


def version_count(s3, key: str) -> int:
    return len(list_versions(s3, BUCKET, key).versions)


def build_hundred_keys(
    s3, clock
) -> tuple[list[str], dict[str, tuple[BatchKeyStatus, bytes | None]]]:
    """Create 100 keys of five kinds and return them with their expected outcome."""
    keys: list[str] = []
    expected: dict[str, tuple[BatchKeyStatus, bytes | None]] = {}
    for i in range(40):  # overwritten with encrypted bytes during the incident
        key = f"docs/overwritten-{i:03d}.txt"
        body = NOTES + f"document {i}\n".encode()
        put(s3, clock, key, body, i)
        put(s3, clock, key, encrypted(seed=i), 600 + i % 10)
        keys.append(key)
        expected[key] = (BatchKeyStatus.RESTORED, body)
    for i in range(20):  # encrypted during the incident
        key = f"docs/encrypted-{i:03d}.pdf"
        body = PDF + f"% document {i}\n".encode()
        put(s3, clock, key, body, i)
        put(s3, clock, key, encrypted(seed=100 + i), 605)
        keys.append(key)
        expected[key] = (BatchKeyStatus.RESTORED, body)
    for i in range(15):  # deleted during the incident
        key = f"docs/deleted-{i:03d}.txt"
        body = NOTES + f"deleted {i}\n".encode()
        put(s3, clock, key, body, i)
        if i % 2:
            put(s3, clock, key, encrypted(seed=200 + i), 602)
        delete(s3, clock, key, 610)
        keys.append(key)
        expected[key] = (BatchKeyStatus.RESTORED, body)
    for i in range(15):  # never touched by the incident
        key = f"docs/untouched-{i:03d}.txt"
        body = NOTES + f"untouched {i}\n".encode()
        put(s3, clock, key, body, i)
        keys.append(key)
        expected[key] = (BatchKeyStatus.ALREADY_CLEAN, body)
    for i in range(5):  # deleted before the incident
        key = f"archive/old-{i:03d}.txt"
        put(s3, clock, key, NOTES, i)
        delete(s3, clock, key, 100)
        keys.append(key)
        expected[key] = (BatchKeyStatus.ALREADY_DELETED, None)
    for i in range(5):  # nothing clean to go back to
        key = f"notes/no-clean-{i:03d}.bin"
        if i < 3:
            put(s3, clock, key, encrypted(seed=300 + i), i)
            put(s3, clock, key, encrypted(seed=400 + i), 600)
        else:  # created during the incident, like a ransom note
            put(s3, clock, key, NOTES, 600)
        keys.append(key)
        expected[key] = (BatchKeyStatus.NO_CLEAN_VERSION, None)
    random.Random(11).shuffle(keys)
    return keys, expected


def test_batch_restores_a_hundred_keys(s3, clock, put_calls):
    keys, expected = build_hundred_keys(s3, clock)
    assert len(keys) == 100
    before = {key: version_count(s3, key) for key in keys}
    put_calls.clear()

    clock.at(700)
    report = restore_keys(s3, BUCKET, keys, START)

    assert report.total == 100
    assert report.restored == 75
    assert report.already_clean == 15
    assert report.stayed_deleted == 5
    assert report.no_clean_version == 5
    assert report.source_missing == 0
    assert report.failed == 0
    assert report.failed_keys == ()
    assert not report.all_succeeded
    assert report.unresolved == 5
    assert report.duplicates_skipped == 0
    assert report.attempts == 100
    assert report.retries == 0
    assert report.duration_seconds >= 0
    assert [o.key for o in report.outcomes] == keys

    for outcome in report.outcomes:
        status, body = expected[outcome.key]
        assert outcome.status is status, outcome.key
        assert outcome.attempts == 1
        assert outcome.result is not None
        assert outcome.result.status.value == status.value
        if status is BatchKeyStatus.RESTORED:
            assert current_body(s3, outcome.key) == body
            assert version_count(s3, outcome.key) == before[outcome.key] + 1
        else:
            assert version_count(s3, outcome.key) == before[outcome.key]
        if status is BatchKeyStatus.ALREADY_CLEAN:
            assert current_body(s3, outcome.key) == body
        if status is BatchKeyStatus.ALREADY_DELETED:
            assert list_versions(s3, BUCKET, outcome.key).latest_is_delete_marker
    assert len(put_calls) == 75

    # Running the same batch again changes nothing.
    put_calls.clear()
    clock.at(800)
    again = restore_keys(s3, BUCKET, keys, START)
    assert again.restored == 0
    assert again.already_clean == 90
    assert again.stayed_deleted == 5
    assert again.no_clean_version == 5
    assert put_calls == []
    for key in keys:
        if expected[key][0] is BatchKeyStatus.RESTORED:
            assert current_body(s3, key) == expected[key][1]


def test_progress_reports_every_key_in_order_with_running_counts(s3, clock):
    keys, expected = build_hundred_keys(s3, clock)
    updates: list[RestoreProgress] = []

    clock.at(700)
    report = restore_keys(s3, BUCKET, keys, START, on_progress=updates.append)

    assert [u.completed for u in updates] == list(range(1, 101))
    assert all(u.total == 100 for u in updates)
    assert [u.key for u in updates] == keys
    assert all(u.bucket == BUCKET for u in updates)
    running = dict.fromkeys(BatchKeyStatus, 0)
    for update, outcome in zip(updates, report.outcomes, strict=True):
        running[outcome.status] += 1
        assert update.outcome == outcome
        assert dict(update.counts) == running
        assert sum(update.counts.values()) == update.completed
        assert outcome.status is expected[outcome.key][0]
    assert updates[-1].counts[BatchKeyStatus.RESTORED] == 75


def test_progress_counts_cannot_be_changed_by_the_callback(s3, clock):
    put(s3, clock, "a.txt", NOTES, 0)
    updates: list[RestoreProgress] = []
    restore_keys(s3, BUCKET, ["a.txt"], START, on_progress=updates.append)
    with pytest.raises(TypeError):
        updates[0].counts[BatchKeyStatus.RESTORED] = 5  # type: ignore[index]


def test_transient_errors_are_retried_with_backoff(s3, clock, put_calls):
    clean = put(s3, clock, "a.txt", NOTES, 0)
    put(s3, clock, "a.txt", encrypted(), 600)
    put(s3, clock, "b.txt", NOTES + b"b\n", 0)
    put(s3, clock, "b.txt", encrypted(seed=3), 600)
    faulty = FaultyS3(
        s3,
        {
            "a.txt": [s3_error("SlowDown", 503), s3_error("InternalError", 500)],
            "b.txt": [s3_error("ServiceUnavailable", 503)],
        },
    )
    sleeps = Sleeps()
    put_calls.clear()

    clock.at(700)
    report = restore_keys(faulty, BUCKET, ["a.txt", "b.txt"], START, sleep=sleeps)

    outcomes = {o.key: o for o in report.outcomes}
    assert outcomes["a.txt"].status is BatchKeyStatus.RESTORED
    assert outcomes["a.txt"].attempts == 3
    assert outcomes["a.txt"].result is not None
    assert outcomes["a.txt"].result.source_version_id == clean
    assert outcomes["b.txt"].status is BatchKeyStatus.RESTORED
    assert outcomes["b.txt"].attempts == 2
    assert report.restored == 2
    assert report.attempts == 5
    assert report.retries == 3
    assert sleeps.waits == [0.5, 1.0, 0.5]
    assert len(put_calls) == 2
    assert current_body(s3, "a.txt") == NOTES
    assert current_body(s3, "b.txt") == NOTES + b"b\n"
    assert version_count(s3, "a.txt") == 3
    assert version_count(s3, "b.txt") == 3


def test_retry_after_a_lost_put_response_does_not_write_a_duplicate(s3, clock, put_calls):
    put(s3, clock, "a.txt", NOTES, 0)
    put(s3, clock, "a.txt", encrypted(), 600)

    # The write reaches S3, but the client sees a timeout instead of the response.
    lost = {"done": False}

    def after_put(parsed, **kwargs):
        if not lost["done"]:
            lost["done"] = True
            raise s3_error("RequestTimeout", 400, "PutObject")

    s3.meta.events.register("after-call.s3.PutObject", after_put)
    sleeps = Sleeps()
    put_calls.clear()

    clock.at(700)
    report = restore_keys(s3, BUCKET, ["a.txt"], START, sleep=sleeps)

    outcome = report.outcomes[0]
    assert lost["done"]
    assert outcome.status is BatchKeyStatus.ALREADY_CLEAN
    assert outcome.attempts == 2
    assert sleeps.waits == [0.5]
    assert len(put_calls) == 1
    assert version_count(s3, "a.txt") == 3
    assert current_body(s3, "a.txt") == NOTES


def test_connection_errors_are_retried(s3, clock):
    put(s3, clock, "a.txt", NOTES, 0)
    put(s3, clock, "a.txt", encrypted(), 600)
    faulty = FaultyS3(s3, {"a.txt": [EndpointConnectionError(endpoint_url="https://s3")]})
    sleeps = Sleeps()

    clock.at(700)
    report = restore_keys(faulty, BUCKET, ["a.txt"], START, sleep=sleeps)

    assert report.restored == 1
    assert report.outcomes[0].attempts == 2
    assert sleeps.waits == [0.5]


def test_exhausted_retries_are_recorded_and_the_batch_continues(s3, clock):
    for key in ("a.txt", "b.txt", "c.txt"):
        put(s3, clock, key, NOTES, 0)
        put(s3, clock, key, encrypted(), 600)
    faulty = FaultyS3(s3, {"b.txt": [s3_error("SlowDown", 503) for _ in range(10)]})
    sleeps = Sleeps()
    updates: list[RestoreProgress] = []

    clock.at(700)
    report = restore_keys(
        faulty,
        BUCKET,
        ["a.txt", "b.txt", "c.txt"],
        START,
        retry=RetryPolicy(max_attempts=3),
        sleep=sleeps,
        on_progress=updates.append,
    )

    assert [o.status for o in report.outcomes] == [
        BatchKeyStatus.RESTORED,
        BatchKeyStatus.FAILED,
        BatchKeyStatus.RESTORED,
    ]
    failed = report.outcomes[1]
    assert failed.attempts == 3
    assert failed.error_type == "ClientError"
    assert failed.error_code == "SlowDown"
    assert failed.error_message is not None and "SlowDown" in failed.error_message
    assert failed.retryable is True
    assert failed.result is None
    assert report.failed == 1
    assert report.failed_keys == ("b.txt",)
    assert not report.all_succeeded
    assert sleeps.waits == [0.5, 1.0]
    assert [u.counts[BatchKeyStatus.FAILED] for u in updates] == [0, 1, 1]
    assert current_body(s3, "b.txt") == encrypted()

    # Once the fault clears, re-running only the failed keys finishes the job.
    faulty.faults["b.txt"].clear()
    clock.at(800)
    retry_report = restore_keys(faulty, BUCKET, report.failed_keys, START, sleep=sleeps)
    assert retry_report.restored == 1
    assert retry_report.failed == 0
    assert current_body(s3, "b.txt") == NOTES
    for key in ("a.txt", "b.txt", "c.txt"):
        assert version_count(s3, key) == 3


def test_permanent_errors_are_not_retried_and_do_not_stop_the_batch(s3, clock):
    for key in ("a.txt", "b.txt", "c.txt", "d.txt"):
        put(s3, clock, key, NOTES, 0)
        put(s3, clock, key, encrypted(), 600)
    faulty = FaultyS3(
        s3,
        {
            "b.txt": [s3_error("AccessDenied", 403)],
            "c.txt": [VersionHistoryError("broken listing")],
        },
    )
    sleeps = Sleeps()

    clock.at(700)
    report = restore_keys(faulty, BUCKET, ["a.txt", "b.txt", "c.txt", "d.txt"], START, sleep=sleeps)

    assert [o.status for o in report.outcomes] == [
        BatchKeyStatus.RESTORED,
        BatchKeyStatus.FAILED,
        BatchKeyStatus.FAILED,
        BatchKeyStatus.RESTORED,
    ]
    denied, broken = report.outcomes[1], report.outcomes[2]
    assert denied.attempts == 1
    assert denied.error_code == "AccessDenied"
    assert denied.retryable is False
    assert broken.attempts == 1
    assert broken.error_type == "VersionHistoryError"
    assert broken.error_code is None
    assert broken.error_message == "broken listing"
    assert report.failed_keys == ("b.txt", "c.txt")
    assert sleeps.waits == []
    assert current_body(s3, "d.txt") == NOTES


def test_missing_bucket_fails_every_key_without_retries(s3, clock):
    sleeps = Sleeps()
    report = restore_keys(s3, "rr-no-such-bucket", ["a.txt", "b.txt"], START, sleep=sleeps)
    assert report.failed == 2
    assert all(o.attempts == 1 for o in report.outcomes)
    assert all(o.error_code == "NoSuchBucket" for o in report.outcomes)
    assert sleeps.waits == []


def test_duplicate_keys_are_restored_once_in_their_first_position(s3, clock, put_calls):
    for key in ("a.txt", "b.txt", "c.txt"):
        put(s3, clock, key, NOTES, 0)
        put(s3, clock, key, encrypted(), 600)
    put_calls.clear()
    updates: list[RestoreProgress] = []

    clock.at(700)
    report = restore_keys(
        s3,
        BUCKET,
        ["b.txt", "a.txt", "b.txt", "c.txt", "a.txt", "b.txt"],
        START,
        on_progress=updates.append,
    )

    assert [o.key for o in report.outcomes] == ["b.txt", "a.txt", "c.txt"]
    assert report.total == 3
    assert report.duplicates_skipped == 3
    assert report.restored == 3
    assert [u.total for u in updates] == [3, 3, 3]
    assert len(put_calls) == 3
    for key in ("a.txt", "b.txt", "c.txt"):
        assert version_count(s3, key) == 3
        assert current_body(s3, key) == NOTES


def test_empty_key_list_does_nothing(s3, put_calls):
    updates: list[RestoreProgress] = []
    report = restore_keys(s3, BUCKET, [], START, on_progress=updates.append)

    assert report.total == 0
    assert report.outcomes == ()
    assert report.restored == 0
    assert report.failed_keys == ()
    assert report.all_succeeded
    assert report.attempts == 0
    assert report.retries == 0
    assert updates == []
    assert put_calls == []
    payload = report.to_dict()
    assert json.loads(json.dumps(payload)) == payload
    assert payload["total"] == 0


def test_batch_rejects_bad_arguments(s3):
    with pytest.raises(ValueError, match="time zone"):
        restore_keys(s3, BUCKET, ["a.txt"], datetime(2026, 12, 17, 9, 10))
    with pytest.raises(TypeError, match="single string"):
        restore_keys(s3, BUCKET, "a.txt", START)
    with pytest.raises(ValueError, match="max_attempts"):
        RetryPolicy(max_attempts=0)
    with pytest.raises(ValueError, match="delays"):
        RetryPolicy(base_delay=-1)
    with pytest.raises(ValueError, match="backoff_factor"):
        RetryPolicy(backoff_factor=0.5)


def test_retry_policy_backoff_is_capped():
    policy = RetryPolicy(base_delay=0.5, backoff_factor=2, max_delay=3)
    assert [policy.delay_before(n) for n in range(1, 6)] == [0.5, 1.0, 2.0, 3, 3]
    assert RetryPolicy(max_attempts=1).max_attempts == 1


@pytest.mark.parametrize(
    ("code", "status", "transient"),
    [
        ("SlowDown", 503, True),
        ("InternalError", 500, True),
        ("ServiceUnavailable", 503, True),
        ("RequestTimeout", 400, True),
        ("Throttling", 400, True),
        ("SomethingNew", 502, True),
        ("AccessDenied", 403, False),
        ("NoSuchBucket", 404, False),
        ("InvalidArgument", 400, False),
    ],
)
def test_transient_error_classification(code, status, transient):
    assert is_transient_error(s3_error(code, status)) is transient


def test_transient_error_classification_for_other_errors():
    assert is_transient_error(ReadTimeoutError(endpoint_url="https://s3"))
    assert is_transient_error(ConnectionClosedError(endpoint_url="https://s3"))
    assert not is_transient_error(VersionHistoryError("x"))
    assert not is_transient_error(ValueError("x"))


def test_batch_report_to_dict(s3, clock):
    put(s3, clock, "a.txt", NOTES, 0)
    put(s3, clock, "a.txt", encrypted(), 600)
    put(s3, clock, "b.txt", NOTES, 0)
    faulty = FaultyS3(s3, {"c.txt": [s3_error("AccessDenied", 403)]})

    clock.at(700)
    payload = restore_keys(faulty, BUCKET, ["a.txt", "b.txt", "c.txt", "a.txt"], START).to_dict()

    assert json.loads(json.dumps(payload)) == payload
    assert payload["bucket"] == BUCKET
    assert payload["started_at"] == "2026-12-17T09:10:00Z"
    assert payload["total"] == 3
    assert payload["restored"] == 1
    assert payload["already_clean"] == 1
    assert payload["failed"] == 1
    assert payload["failed_keys"] == ["c.txt"]
    assert payload["duplicates_skipped"] == 1
    assert payload["all_succeeded"] is False
    assert [o["status"] for o in payload["outcomes"]] == ["restored", "already_clean", "failed"]
    assert payload["outcomes"][0]["result"]["status"] == "restored"
    assert payload["outcomes"][2]["result"] is None
    assert payload["outcomes"][2]["error_code"] == "AccessDenied"


def test_rollback_does_not_resurrect_a_preincident_deleted_key_recreated_later(
    s3, clock, put_calls
):
    put(s3, clock, "old.txt", NOTES, 0)
    delete(s3, clock, "old.txt", 60)
    put(s3, clock, "old.txt", b"new live content", 600)
    put_calls.clear()

    report = restore_keys(s3, BUCKET, ["old.txt"], START)
    assert report.outcomes[0].status is BatchKeyStatus.PREVIOUSLY_DELETED
    assert report.unresolved_keys == ("old.txt",)
    assert not report.all_succeeded
    assert put_calls == []
    assert current_body(s3, "old.txt") == b"new live content"


def test_rollback_does_not_cross_delete_marker_to_older_incarnation(s3, clock, put_calls):
    put(s3, clock, "old.txt", NOTES, 0)
    delete(s3, clock, "old.txt", 60)
    put(s3, clock, "old.txt", encrypted(), 120)
    put(s3, clock, "old.txt", encrypted(seed=2), 600)
    put_calls.clear()

    result = restore_key(s3, BUCKET, "old.txt", START)
    assert result.status is RestoreStatus.NO_CLEAN_VERSION
    assert put_calls == []


def test_restore_reads_exact_historical_null_version(s3, clock):
    s3.create_bucket(Bucket="rr-existing-before-versioning")
    clock.at(0)
    s3.put_object(Bucket="rr-existing-before-versioning", Key="notes.txt", Body=NOTES)
    s3.put_bucket_versioning(
        Bucket="rr-existing-before-versioning", VersioningConfiguration={"Status": "Enabled"}
    )
    clock.at(600)
    current_id = s3.put_object(
        Bucket="rr-existing-before-versioning", Key="notes.txt", Body=encrypted()
    )["VersionId"]
    result = restore_key(
        s3, "rr-existing-before-versioning", "notes.txt", START, expected_version_id=current_id
    )
    assert result.status is RestoreStatus.RESTORED
    assert result.source_version_id == "null"
    assert (
        s3.get_object(Bucket="rr-existing-before-versioning", Key="notes.txt")["Body"].read()
        == NOTES
    )


@pytest.mark.parametrize("deleted", [False, True])
def test_conditional_rollback_preserves_new_legitimate_update(s3, clock, deleted):
    key = "notes.txt"
    put(s3, clock, key, NOTES, 0)
    put(s3, clock, key, encrypted(), 600)
    if deleted:
        delete(s3, clock, key, 601)
    new_bytes = b"legitimate new document"

    class RacingS3(FaultyS3):
        def put_object(self, **kwargs):
            clock.at(700)
            self.client.put_object(Bucket=BUCKET, Key=key, Body=new_bytes)
            assert ("IfNoneMatch" if deleted else "IfMatch") in kwargs
            return self.client.put_object(**kwargs)

    report = restore_keys(RacingS3(s3, {}), BUCKET, [key], START)
    assert report.outcomes[0].status is BatchKeyStatus.CONCURRENT_UPDATE
    assert report.unresolved_keys == (key,)
    assert report.attempts == 1
    assert current_body(s3, key) == new_bytes


def test_replayed_incident_does_not_overwrite_newer_version(s3, clock, put_calls):
    key = "notes.txt"
    put(s3, clock, key, NOTES, 0)
    attacked = put(s3, clock, key, encrypted(), 600)
    new_bytes = b"legitimate new document"
    put(s3, clock, key, new_bytes, 700)
    put_calls.clear()
    report = restore_keys(s3, BUCKET, [key], START, expected_versions={key: attacked})
    assert report.outcomes[0].status is BatchKeyStatus.CONCURRENT_UPDATE
    assert not report.all_succeeded
    assert current_body(s3, key) == new_bytes
    assert put_calls == []


def test_lost_put_response_does_not_overwrite_a_later_edit_on_retry(s3, clock):
    key = "notes.txt"
    put(s3, clock, key, NOTES, 0)
    put(s3, clock, key, encrypted(), 600)
    new_bytes = b"legitimate new document"

    class LostResponseS3(FaultyS3):
        def put_object(self, **kwargs):
            self.client.put_object(**kwargs)
            clock.at(700)
            self.client.put_object(Bucket=BUCKET, Key=key, Body=new_bytes)
            raise s3_error("InternalError", 500, "PutObject")

    report = restore_keys(LostResponseS3(s3, {}), BUCKET, [key], START, sleep=lambda _: None)
    assert report.outcomes[0].status is BatchKeyStatus.CONCURRENT_UPDATE
    assert report.attempts == 2
    assert current_body(s3, key) == new_bytes


def test_large_rollback_uses_versioned_server_side_multipart_copy(s3, clock, get_calls):
    key = "large.pdf"
    clean_body = b"%PDF-1.7\n" + b"z" * (9 * 1024 * 1024)
    clean_id = put(s3, clock, key, clean_body, 0)
    attack_id = put(s3, clock, key, encrypted(), 600)
    parts = []
    completes = []
    s3.meta.events.register(
        "provide-client-params.s3.UploadPartCopy", lambda params, **kw: parts.append(dict(params))
    )
    s3.meta.events.register(
        "provide-client-params.s3.CompleteMultipartUpload",
        lambda params, **kw: completes.append(dict(params)),
    )
    get_calls.clear()
    result = restore_key(s3, BUCKET, key, START, expected_version_id=attack_id)
    assert result.status is RestoreStatus.RESTORED
    assert result.bytes_restored == len(clean_body)
    assert parts and parts[0]["CopySource"]["VersionId"] == clean_id
    assert completes[0]["IfMatch"]
    assert all("Range" in call for call in get_calls)
    assert current_body(s3, key) == clean_body


def test_automatic_rollback_does_not_treat_mutable_null_target_as_identity(s3, clock, put_calls):
    key = "notes.txt"
    put(s3, clock, key, NOTES, 0)
    put(s3, clock, key, encrypted(), 600)
    put_calls.clear()

    class MutableNullTarget(FaultyS3):
        def list_object_versions(self, **kwargs):
            page = self.client.list_object_versions(**kwargs)
            # Model an immutable historical version and mutable null target.
            for version in page["Versions"]:
                if version["IsLatest"]:
                    version["VersionId"] = "null"
            return page

    result = restore_key(MutableNullTarget(s3, {}), BUCKET, key, START, expected_version_id="null")
    assert result.status is RestoreStatus.CONCURRENT_UPDATE
    assert put_calls == []


@pytest.mark.parametrize("during_copy", [True, False])
def test_large_rollback_conflict_aborts_multipart_and_keeps_current_edit(s3, clock, during_copy):
    key = "large.pdf"
    put(s3, clock, key, b"%PDF-1.7\n" + b"z" * (9 * 1024 * 1024), 0)
    attacked = put(s3, clock, key, encrypted(), 600)
    new_bytes = b"genuine new edition"

    class RacingMultipart:
        def __getattr__(self, name):
            return getattr(s3, name)

        def upload_part_copy(self, **kwargs):
            part = s3.upload_part_copy(**kwargs)
            if during_copy:
                clock.at(700)
                s3.put_object(Bucket=BUCKET, Key=key, Body=new_bytes)
            return part

        def complete_multipart_upload(self, **kwargs):
            assert "IfMatch" in kwargs
            if not during_copy:
                clock.at(700)
                s3.put_object(Bucket=BUCKET, Key=key, Body=new_bytes)
                # Moto does not enforce conditional multipart completion.
                # Model the documented S3 atomic ETag precondition response.
                assert kwargs["IfMatch"] != s3.head_object(Bucket=BUCKET, Key=key)["ETag"]
                raise s3_error("PreconditionFailed", 412, "CompleteMultipartUpload")
            raise AssertionError("destination recheck should abort before completion")

    report = restore_keys(
        RacingMultipart(), BUCKET, [key], START, expected_versions={key: attacked}
    )
    assert report.outcomes[0].status is BatchKeyStatus.CONCURRENT_UPDATE
    assert report.unresolved_keys == (key,)
    assert current_body(s3, key) == new_bytes
    assert not s3.list_multipart_uploads(Bucket=BUCKET).get("Uploads")
