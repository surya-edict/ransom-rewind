import importlib.util
import sys
from pathlib import Path
from typing import Any

import boto3
import pytest
from moto import mock_aws

from ransom_rewind.detector import score_object, shannon_entropy

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "simulate.py"
_spec = importlib.util.spec_from_file_location("simulate", SCRIPT)
assert _spec is not None and _spec.loader is not None
simulate = importlib.util.module_from_spec(_spec)
sys.modules["simulate"] = simulate
_spec.loader.exec_module(simulate)

BUCKET = "ransom-rewind-test"
REGION = "us-east-1"

NOTES = b"Quarterly notes\n- close the books\n- send the report\n" * 20
CSV = b"name,amount\nalice,10\nbob,20\n" * 30
PDF = b"%PDF-1.7\n" + b"1 0 obj << /Type /Catalog >> endobj\n" * 40


@pytest.fixture
def s3() -> Any:
    with mock_aws():
        client = boto3.client("s3", region_name=REGION)
        client.create_bucket(Bucket=BUCKET)
        client.put_bucket_versioning(Bucket=BUCKET, VersioningConfiguration={"Status": "Enabled"})
        yield client


def versions(s3: Any, key: str) -> list[dict[str, Any]]:
    return s3.list_object_versions(Bucket=BUCKET, Prefix=key).get("Versions", [])


def body(s3: Any, key: str, version_id: str | None = None) -> bytes:
    kwargs = {"VersionId": version_id} if version_id else {}
    return s3.get_object(Bucket=BUCKET, Key=key, **kwargs)["Body"].read()


# --- safety guard ---


@pytest.mark.parametrize(
    "bucket",
    [
        "",
        "prod-data",
        "ransom-rewind-watched-000000000000-us-east-1",
        "my-ransom-rewind-test",
        "Ransom-Rewind-Test",
        "RANSOM-REWIND-TEST",
        "ransom-rewind-tes",
    ],
)
def test_validate_refuses_buckets_without_the_test_prefix(bucket: str) -> None:
    with pytest.raises(ValueError, match="refusing to run"):
        simulate.validate_test_bucket(bucket)


@pytest.mark.parametrize("bucket", ["ransom-rewind-test", "ransom-rewind-test-demo"])
def test_validate_accepts_test_buckets(bucket: str) -> None:
    simulate.validate_test_bucket(bucket)


class NoCalls:
    """Stands in for an S3 client and fails the test if anything is called."""

    def __getattr__(self, name: str) -> Any:
        raise AssertionError(f"S3 client used before the bucket check: {name}")


def test_simulate_attack_checks_the_bucket_before_any_s3_call() -> None:
    with pytest.raises(ValueError):
        simulate.simulate_attack("prod-data", s3_client=NoCalls())


def test_simulate_attack_refuses_dry_run_on_other_buckets_too() -> None:
    with pytest.raises(ValueError):
        simulate.simulate_attack("prod-data", dry_run=True, s3_client=NoCalls())


# --- overwriting ---


def test_overwrite_keeps_clean_versions_and_writes_random_bytes(s3: Any) -> None:
    originals = {"notes.txt": NOTES, "data.csv": CSV, "report.pdf": PDF}
    for key, data in originals.items():
        s3.put_object(Bucket=BUCKET, Key=key, Body=data)

    results = simulate.simulate_attack(BUCKET, s3_client=s3)

    assert sorted(item.key for item in results) == sorted(originals)
    for key, original in originals.items():
        history = versions(s3, key)
        assert len(history) == 2
        latest = next(v for v in history if v["IsLatest"])
        older = next(v for v in history if not v["IsLatest"])
        assert body(s3, key, older["VersionId"]) == original

        new = body(s3, key, latest["VersionId"])
        assert new != original
        assert len(new) == max(len(original), simulate.MIN_OVERWRITE_SIZE)
        assert shannon_entropy(new) > 7.5
        assert score_object(key, new).suspicious


def test_small_objects_are_padded_and_large_ones_keep_their_size(s3: Any) -> None:
    s3.put_object(Bucket=BUCKET, Key="small.txt", Body=b"hi\n")
    s3.put_object(Bucket=BUCKET, Key="large.txt", Body=NOTES * 20)

    sizes = {item.key: item for item in simulate.simulate_attack(BUCKET, s3_client=s3)}

    assert sizes["small.txt"].original_size == 3
    assert sizes["small.txt"].new_size == simulate.MIN_OVERWRITE_SIZE
    assert sizes["large.txt"].new_size == len(NOTES * 20)
    assert len(body(s3, "large.txt")) == len(NOTES * 20)


def test_fixed_size_applies_to_every_object(s3: Any) -> None:
    s3.put_object(Bucket=BUCKET, Key="a.txt", Body=NOTES)
    s3.put_object(Bucket=BUCKET, Key="b.txt", Body=b"x")

    simulate.simulate_attack(BUCKET, size=6000, s3_client=s3)

    assert len(body(s3, "a.txt")) == 6000
    assert len(body(s3, "b.txt")) == 6000


def test_each_object_gets_different_bytes(s3: Any) -> None:
    for key in ("a.txt", "b.txt"):
        s3.put_object(Bucket=BUCKET, Key=key, Body=NOTES)

    simulate.simulate_attack(BUCKET, s3_client=s3)

    assert body(s3, "a.txt") != body(s3, "b.txt")


def test_key_prefix_limits_which_objects_are_overwritten(s3: Any) -> None:
    for key in ("docs/a.txt", "docs/b.txt", "images/c.txt"):
        s3.put_object(Bucket=BUCKET, Key=key, Body=NOTES)

    results = simulate.simulate_attack(BUCKET, key_prefix="docs/", s3_client=s3)

    assert sorted(item.key for item in results) == ["docs/a.txt", "docs/b.txt"]
    assert body(s3, "images/c.txt") == NOTES
    assert body(s3, "docs/a.txt") != NOTES


def test_limit_caps_the_number_of_overwritten_objects(s3: Any) -> None:
    keys = [f"file-{i}.txt" for i in range(6)]
    for key in keys:
        s3.put_object(Bucket=BUCKET, Key=key, Body=NOTES)

    results = simulate.simulate_attack(BUCKET, limit=2, s3_client=s3)

    assert len(results) == 2
    changed = [key for key in keys if body(s3, key) != NOTES]
    assert sorted(changed) == sorted(item.key for item in results)


def test_listing_goes_past_the_first_page(s3: Any) -> None:
    for i in range(1005):
        s3.put_object(Bucket=BUCKET, Key=f"many/{i:04d}.txt", Body=b"hello\n")

    results = simulate.simulate_attack(BUCKET, dry_run=True, s3_client=s3)

    assert len(results) == 1005


def test_empty_bucket_returns_nothing(s3: Any) -> None:
    assert simulate.simulate_attack(BUCKET, s3_client=s3) == []


def test_prefix_with_no_matches_changes_nothing(s3: Any) -> None:
    s3.put_object(Bucket=BUCKET, Key="docs/a.txt", Body=NOTES)

    assert simulate.simulate_attack(BUCKET, key_prefix="other/", s3_client=s3) == []
    assert body(s3, "docs/a.txt") == NOTES


def test_dry_run_lists_objects_without_writing(s3: Any) -> None:
    s3.put_object(Bucket=BUCKET, Key="notes.txt", Body=NOTES)

    results = simulate.simulate_attack(BUCKET, dry_run=True, s3_client=s3)

    assert [item.key for item in results] == ["notes.txt"]
    assert body(s3, "notes.txt") == NOTES
    assert len(versions(s3, "notes.txt")) == 1


@pytest.mark.parametrize(("limit", "size"), [(0, None), (-1, None), (None, 0)])
def test_invalid_limit_or_size_is_rejected(s3: Any, limit: int | None, size: int | None) -> None:
    s3.put_object(Bucket=BUCKET, Key="notes.txt", Body=NOTES)

    with pytest.raises(ValueError):
        simulate.simulate_attack(BUCKET, limit=limit, size=size, s3_client=s3)
    assert body(s3, "notes.txt") == NOTES


# --- command line ---


def test_cli_overwrites_objects(s3: Any, capsys: pytest.CaptureFixture[str]) -> None:
    s3.put_object(Bucket=BUCKET, Key="notes.txt", Body=NOTES)

    code = simulate.main(["--bucket", BUCKET, "--region", REGION])

    assert code == 0
    assert "overwrote 1 object(s)" in capsys.readouterr().out
    assert body(s3, "notes.txt") != NOTES


def test_cli_supports_prefix_count_and_dry_run(s3: Any, capsys: pytest.CaptureFixture[str]) -> None:
    for key in ("docs/a.txt", "docs/b.txt", "other.txt"):
        s3.put_object(Bucket=BUCKET, Key=key, Body=NOTES)

    code = simulate.main(["--bucket", BUCKET, "--key-prefix", "docs/", "--count", "1", "--dry-run"])

    assert code == 0
    assert "would overwrite 1 object(s)" in capsys.readouterr().out
    for key in ("docs/a.txt", "docs/b.txt", "other.txt"):
        assert body(s3, key) == NOTES


@pytest.mark.parametrize("bucket", ["prod-data", "my-ransom-rewind-test", "Ransom-Rewind-Test"])
def test_cli_refuses_non_test_buckets(bucket: str, capsys: pytest.CaptureFixture[str]) -> None:
    with mock_aws():
        code = simulate.main(["--bucket", bucket])

    assert code != 0
    assert "refusing to run" in capsys.readouterr().err


def test_cli_reports_an_empty_bucket(s3: Any, capsys: pytest.CaptureFixture[str]) -> None:
    assert simulate.main(["--bucket", BUCKET]) == 0
    assert "no objects matched" in capsys.readouterr().out


def test_cli_fails_cleanly_when_the_bucket_does_not_exist(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with mock_aws():
        code = simulate.main(["--bucket", "ransom-rewind-test-missing"])

    assert code == 1
    assert "error:" in capsys.readouterr().err


@pytest.mark.parametrize("flag", [["--limit", "0"], ["--size", "-5"], ["--limit", "abc"]])
def test_cli_rejects_bad_numbers(flag: list[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        simulate.main(["--bucket", BUCKET, *flag])
    assert exc.value.code == 2


def test_cli_requires_a_bucket() -> None:
    with pytest.raises(SystemExit) as exc:
        simulate.main([])
    assert exc.value.code == 2
