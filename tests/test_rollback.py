import random
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from moto import mock_aws

from ransom_rewind.detector import DetectorConfig
from ransom_rewind.rollback import (
    CleanVersionStatus,
    Outcome,
    VersionHistoryError,
    find_clean_version,
    list_versions,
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

    assert result.version_id == first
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
    attacked = [put(s3, clock, "notes.txt", encrypted(seed=i), 600 + i) for i in range(4)]
    put(s3, clock, "notes.txt.bak", NOTES, 0)

    pages: list[dict] = []
    s3.meta.events.register(
        "provide-client-params.s3.ListObjectVersions", lambda params, **kw: pages.append(params)
    )
    history = list_versions(s3, BUCKET, "notes.txt", page_size=2)

    assert [v.version_id for v in history.versions] == attacked[::-1] + ids[::-1]
    assert [m.version_id for m in history.delete_markers] == markers[::-1]
    assert len(pages) >= 6
    assert all(page["MaxKeys"] == 2 for page in pages)

    result = find_clean_version(s3, BUCKET, "notes.txt", START, page_size=3)
    assert result.version_id == ids[-1]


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
