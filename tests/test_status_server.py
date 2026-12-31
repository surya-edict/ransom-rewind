"""Tests for the status page server (moto, local socket, no network)."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import boto3
import pytest
from moto import mock_aws

from ransom_rewind.status_server import STATUS_DIR, latest_payload, make_server
from ransom_rewind.verification_store import latest_verification, record_verification
from ransom_rewind.verifier import (
    KeyVerificationResult,
    KeyVerificationStatus,
    VerificationReport,
)

BUCKET = "watched-bucket"
TABLE = "ransom-rewind-verification-results"
T0 = datetime(2026, 12, 28, 2, 0, 0, tzinfo=UTC)


def _report(run_id: str, started_at: datetime, *, passed: bool = True) -> VerificationReport:
    status = KeyVerificationStatus.VERIFIED if passed else KeyVerificationStatus.MISMATCH
    result = KeyVerificationResult(
        key="a.txt",
        scratch_key=f"verify/{run_id}/a.txt",
        status=status,
        version_id="v1",
        size_bytes=10,
        last_modified=started_at - timedelta(minutes=30),
    )
    return VerificationReport(
        run_id=run_id,
        source_bucket=BUCKET,
        scratch_bucket="scratch-bucket",
        started_at=started_at,
        finished_at=started_at + timedelta(seconds=1.5),
        duration_seconds=1.5,
        total_objects=4,
        sample_size=1,
        verified_count=1 if passed else 0,
        mismatch_count=0 if passed else 1,
        missing_count=0,
        error_count=0,
        results=(result,),
    )


@pytest.fixture
def dynamodb() -> Iterator[Any]:
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[
                {"AttributeName": "bucket", "KeyType": "HASH"},
                {"AttributeName": "run_at", "KeyType": "RANGE"},
            ],
            AttributeDefinitions=[
                {"AttributeName": "bucket", "AttributeType": "S"},
                {"AttributeName": "run_at", "AttributeType": "S"},
            ],
        )
        yield client


def _serve(read_latest: Any, directory: Path = STATUS_DIR) -> Iterator[str]:
    server = make_server(read_latest, BUCKET, port=0, directory=directory)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def _get(url: str) -> tuple[int, str, str]:
    try:
        with urllib.request.urlopen(url, timeout=5) as response:
            return response.status, response.headers["Content-Type"], response.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.headers["Content-Type"], err.read().decode()


def test_status_files_exist_and_page_loads_script() -> None:
    html = (STATUS_DIR / "index.html").read_text(encoding="utf-8")
    assert '<script src="status.js"></script>' in html
    script = (STATUS_DIR / "status.js").read_text(encoding="utf-8")
    assert 'fetch("api/latest"' in script


def test_payload_without_runs_has_null_record(dynamodb: Any) -> None:
    body = latest_payload(lambda: latest_verification(dynamodb, TABLE, BUCKET), BUCKET)
    assert body == {"bucket": BUCKET, "record": None}


def test_api_returns_the_newest_run(dynamodb: Any) -> None:
    record_verification(dynamodb, TABLE, _report("old", T0 - timedelta(days=1), passed=False))
    record_verification(dynamodb, TABLE, _report("new", T0))

    for base in _serve(lambda: latest_verification(dynamodb, TABLE, BUCKET)):
        status, content_type, text = _get(base + "/api/latest")

    assert status == 200
    assert content_type == "application/json"
    body = json.loads(text)
    record = body["record"]
    assert body["bucket"] == BUCKET
    assert record["run_id"] == "new"
    assert record["passed"] is True
    assert record["rto_seconds"] == 1.5
    assert record["rpo_seconds"] == 1800.0
    assert record["sample_size"] == 1
    assert record["started_at"].startswith("2026-12-28T02:00:00")


def test_static_page_is_served() -> None:
    for base in _serve(lambda: None):
        status, content_type, text = _get(base + "/")
    assert status == 200
    assert content_type.startswith("text/html")
    assert "Latest restore verification" in text


def test_read_failure_returns_502_without_details() -> None:
    def broken() -> None:
        raise RuntimeError("secret endpoint detail")

    for base in _serve(broken):
        status, content_type, text = _get(base + "/api/latest")
    assert status == 502
    assert content_type == "application/json"
    assert "secret" not in text
    assert json.loads(text)["error"] == "could not read verification results"


def test_make_server_rejects_bad_settings(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        make_server(lambda: None, "", port=0)
    with pytest.raises(FileNotFoundError):
        make_server(lambda: None, BUCKET, port=0, directory=tmp_path / "missing")
