"""Static checks for the Terraform configuration under infra/."""

from __future__ import annotations

import re
from pathlib import Path

INFRA_DIR = Path(__file__).resolve().parent.parent / "infra"


def _read_tf_files() -> dict[str, str]:
    return {path.name: path.read_text(encoding="utf-8") for path in sorted(INFRA_DIR.glob("*.tf"))}


def _extract_block(text: str, header: str) -> str:
    start = text.index(header)
    brace = text.index("{", start)
    depth = 0
    for idx in range(brace, len(text)):
        if text[idx] == "{":
            depth += 1
        elif text[idx] == "}":
            depth -= 1
            if depth == 0:
                return text[brace : idx + 1]
    raise AssertionError(f"Unclosed block: {header}")


def test_required_infra_files_exist() -> None:
    expected = {
        "versions.tf",
        "variables.tf",
        "main.tf",
        "outputs.tf",
        "state_machine.asl.json",
    }
    present = {p.name for p in INFRA_DIR.iterdir() if p.is_file()}
    assert expected.issubset(present)


def test_provider_pinned_to_aws_5_and_stays_plain() -> None:
    tf = _read_tf_files()
    versions = tf["versions.tf"]
    assert 'source  = "hashicorp/aws"' in versions
    assert 'version = "~> 5.100"' in versions

    all_tf = "\n".join(tf.values()).lower()
    for forbidden in ("localhost:4566", "localstack", "s3_use_path_style", "skip_credentials"):
        assert forbidden not in all_tf, f"Found {forbidden!r} in Terraform files"
    assert not re.search(r"\bendpoints\s*\{", all_tf)


def test_bucket_enables_versioning_and_eventbridge() -> None:
    main = _read_tf_files()["main.tf"]
    versioning = _extract_block(main, 'resource "aws_s3_bucket_versioning" "watched"')
    assert 'status = "Enabled"' in versioning

    notification = _extract_block(main, 'resource "aws_s3_bucket_notification" "watched"')
    assert "eventbridge = true" in notification

    rule = _extract_block(main, 'resource "aws_cloudwatch_event_rule" "object_created"')
    assert '"aws.s3"' in rule
    assert '"Object Created"' in rule
    assert "aws_s3_bucket.watched.id" in rule


def test_dynamodb_tables_match_application_schemas() -> None:
    main = _read_tf_files()["main.tf"]
    burst = _extract_block(main, 'resource "aws_dynamodb_table" "burst_state"')
    assert 'billing_mode = "PAY_PER_REQUEST"' in burst
    assert 'hash_key     = "principal"' in burst
    assert 'name = "principal"' in burst
    assert 'type = "S"' in burst
    assert 'attribute_name = "expires_at"' in burst
    assert "enabled        = true" in burst

    verify = _extract_block(main, 'resource "aws_dynamodb_table" "verification_results"')
    assert 'billing_mode = "PAY_PER_REQUEST"' in verify
    assert 'hash_key     = "bucket"' in verify
    assert 'range_key    = "run_at"' in verify
    assert 'name = "bucket"' in verify
    assert 'name = "run_at"' in verify
