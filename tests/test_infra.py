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
    for forbidden in (
        "localhost:4566",
        "http://localstack",
        "localstack.cloud",
        "s3_use_path_style",
        "skip_credentials",
    ):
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


def _all_tf() -> str:
    return "\n".join(_read_tf_files().values())


def test_day16_files_exist_and_archive_provider_is_declared() -> None:
    present = {p.name for p in INFRA_DIR.iterdir() if p.is_file()}
    assert {"lambda.tf", "iam.tf", "step_functions.tf"}.issubset(present)
    versions = _read_tf_files()["versions.tf"]
    assert 'source  = "hashicorp/archive"' in versions


def test_lambda_package_is_built_from_source_at_plan_time() -> None:
    lam = _read_tf_files()["lambda.tf"]
    archive = _extract_block(lam, 'data "archive_file" "lambda"')
    assert 'source_dir = "${path.module}/../src"' in archive
    functions = _extract_block(lam, 'resource "aws_lambda_function" "response"')
    assert "filename         = data.archive_file.lambda.output_path" in functions
    assert "source_code_hash = data.archive_file.lambda.output_base64sha256" in functions
    for handler in (
        "ransom_rewind.handler.lambda_handler",
        "ransom_rewind.lambda_tasks.contain_handler",
        "ransom_rewind.lambda_tasks.rollback_handler",
    ):
        assert handler in lam
    assert "BURST_TABLE = aws_dynamodb_table.burst_state.name" in functions


def test_lambda_handlers_exist_in_package() -> None:
    src = INFRA_DIR.parent / "src" / "ransom_rewind"
    assert "def lambda_handler(" in (src / "handler.py").read_text(encoding="utf-8")
    tasks = (src / "lambda_tasks.py").read_text(encoding="utf-8")
    assert "def contain_handler(" in tasks
    assert "def rollback_handler(" in tasks


def test_eventbridge_rule_starts_the_state_machine() -> None:
    files = _read_tf_files()
    sfn = files["step_functions.tf"]
    target = _extract_block(sfn, 'resource "aws_cloudwatch_event_target" "state_machine"')
    assert "rule      = aws_cloudwatch_event_rule.object_created.name" in target
    assert "arn       = aws_sfn_state_machine.response.arn" in target
    assert "role_arn  = aws_iam_role.eventbridge.arn" in target

    # Detection runs only inside the state machine, so the rule must not also
    # invoke the detection Lambda directly.
    lam = files["lambda.tf"]
    assert "aws_cloudwatch_event_target" not in lam
    assert "aws_lambda_permission" not in lam


def test_eventbridge_role_can_only_start_the_state_machine() -> None:
    policy = _policy("eventbridge")
    assert 'actions   = ["states:StartExecution"]' in policy
    assert "resources = [aws_sfn_state_machine.response.arn]" in policy
    assume = _policy("events_assume")
    assert '"events.amazonaws.com"' in assume
    assert "aws:SourceAccount" in assume


def test_state_machine_uses_asl_template_with_all_lambda_arns() -> None:
    sfn = _extract_block(
        _read_tf_files()["step_functions.tf"], 'resource "aws_sfn_state_machine" "response"'
    )
    assert 'templatefile("${path.module}/state_machine.asl.json"' in sfn
    for placeholder, step in (
        ("detect_lambda_arn", "detect"),
        ("contain_lambda_arn", "contain"),
        ("rollback_lambda_arn", "rollback"),
    ):
        assert re.search(rf'{placeholder}\s+= aws_lambda_function\.response\["{step}"\]\.arn', sfn)
    assert "role_arn = aws_iam_role.state_machine.arn" in sfn

    asl = (INFRA_DIR / "state_machine.asl.json").read_text(encoding="utf-8")
    assert set(re.findall(r"\$\{[a-z_]+\}", asl)) == {
        "${detect_lambda_arn}",
        "${contain_lambda_arn}",
        "${rollback_lambda_arn}",
    }


def _policy(name: str) -> str:
    return _extract_block(_read_tf_files()["iam.tf"], f'data "aws_iam_policy_document" "{name}"')


def test_iam_policies_have_no_wildcard_resources_or_actions() -> None:
    tf = _read_tf_files()
    iam = tf["iam.tf"] + tf["verification.tf"]
    assert not re.search(r'resources\s*=\s*\[?\s*"\*"', iam)
    assert not re.search(r'"[a-z0-9]+:\*"', iam)
    assert '"*"' not in iam


def test_lambda_roles_are_scoped_to_their_own_resources() -> None:
    detect = _policy("detect")
    assert "aws_s3_bucket.watched.arn}/*" in detect
    assert "aws_dynamodb_table.burst_state.arn" in detect
    assert "s3:PutObject" not in detect
    assert "s3:PutBucketPolicy" not in detect

    contain = _policy("contain")
    assert '"s3:GetBucketPolicy", "s3:PutBucketPolicy"' in contain
    assert "resources = [aws_s3_bucket.watched.arn]" in contain
    assert "dynamodb:" not in contain

    rollback = _policy("rollback")
    assert '"s3:ListBucketVersions"' in rollback
    assert (
        '"s3:GetObject", "s3:GetObjectVersion", "s3:PutObject", "s3:AbortMultipartUpload"'
        in rollback
    )
    assert "s3:PutBucketPolicy" not in rollback

    for step in ("detect", "contain", "rollback"):
        policy = _policy(step)
        assert f"/aws/lambda/${{var.name_prefix}}-{step}:*" in policy
        assert '"logs:CreateLogGroup"' not in policy


def test_state_machine_role_only_invokes_the_response_functions() -> None:
    sfn = _policy("state_machine")
    assert 'actions = ["lambda:InvokeFunction"]' in sfn
    assert "for fn in aws_lambda_function.response : fn.arn" in sfn
    assert "s3:" not in sfn
    assert "dynamodb:" not in sfn

    assume = _policy("sfn_assume")
    assert '"states.amazonaws.com"' in assume
    assert "aws:SourceAccount" in assume
    assert 'identifiers = ["lambda.amazonaws.com"]' in _policy("lambda_assume")


def test_nightly_verification_has_scratch_bucket_lambda_and_schedule() -> None:
    tf = _read_tf_files()
    assert "verification.tf" in tf
    verify = tf["verification.tf"]

    scratch = _extract_block(verify, 'resource "aws_s3_bucket" "scratch"')
    assert "local.scratch_bucket_name" in scratch
    public = _extract_block(verify, 'resource "aws_s3_bucket_public_access_block" "scratch"')
    assert "restrict_public_buckets = true" in public

    function = _extract_block(verify, 'resource "aws_lambda_function" "verify"')
    assert 'handler       = "ransom_rewind.verification_store.verify_handler"' in function
    for setting in ("SOURCE_BUCKET", "SCRATCH_BUCKET", "VERIFICATION_TABLE", "SAMPLE_SIZE"):
        assert setting in function
    assert "aws_s3_bucket.scratch.id" in function
    assert "aws_dynamodb_table.verification_results.name" in function

    rule = _extract_block(verify, 'resource "aws_cloudwatch_event_rule" "nightly_verification"')
    assert "schedule_expression = var.verification_schedule" in rule
    target = _extract_block(verify, 'resource "aws_cloudwatch_event_target" "nightly_verification"')
    assert "arn       = aws_lambda_function.verify.arn" in target
    permission = _extract_block(verify, 'resource "aws_lambda_permission" "nightly_verification"')
    assert 'principal     = "events.amazonaws.com"' in permission
    assert "aws_cloudwatch_event_rule.nightly_verification.arn" in permission

    variables = tf["variables.tf"]
    schedule = _extract_block(variables, 'variable "verification_schedule"')
    assert 'default     = "cron(0 2 * * ? *)"' in schedule

    src = INFRA_DIR.parent / "src" / "ransom_rewind" / "verification_store.py"
    assert "def verify_handler(" in src.read_text(encoding="utf-8")


def test_verification_role_cannot_write_to_the_watched_bucket() -> None:
    verify = _extract_block(
        _read_tf_files()["verification.tf"], 'data "aws_iam_policy_document" "verify"'
    )
    assert '"s3:ListBucket"' in verify
    assert '"s3:PutObject", "s3:GetObject", "s3:DeleteObject", "s3:AbortMultipartUpload"' in verify
    assert "aws_s3_bucket.scratch.arn}/*" in verify
    assert 'actions   = ["dynamodb:PutItem"]' in verify
    assert "aws_dynamodb_table.verification_results.arn" in verify
    assert "s3:PutBucketPolicy" not in verify
    assert '"logs:CreateLogGroup"' not in verify

    # The watched bucket is only read: its objects are never written or deleted.
    assert verify.count("s3:PutObject") == 1
    assert verify.count("s3:DeleteObject") == 1
    scratch_writes = verify[verify.index('"ManageScratchCopies"') :]
    assert "s3:PutObject" in scratch_writes and "s3:DeleteObject" in scratch_writes


def test_containment_policy_writer_serialized_and_demo_opt_in() -> None:
    files = _read_tf_files()
    function = _extract_block(files["lambda.tf"], 'resource "aws_lambda_function" "response"')
    assert 'reserved_concurrent_executions = each.key == "contain" ? 1 : -1' in function
    assert 'RANSOM_REWIND_LOCAL_DEMO = "true"' in function
    assert 'data.aws_caller_identity.current.account_id == "000000000000"' in function
    demo = _extract_block(files["variables.tf"], 'variable "localstack_demo"')
    assert "default     = false" in demo


def test_multipart_cleanup_is_limited_to_incomplete_upload_parts() -> None:
    files = _read_tf_files()
    for filename, bucket in (("main.tf", "watched"), ("verification.tf", "scratch")):
        lifecycle = _extract_block(
            files[filename],
            f'resource "aws_s3_bucket_lifecycle_configuration" "{bucket}_multipart_cleanup"',
        )
        assert f"bucket = aws_s3_bucket.{bucket}.id" in lifecycle
        assert "abort_incomplete_multipart_upload" in lifecycle
        assert "days_after_initiation = 1" in lifecycle
        assert "noncurrent_version_expiration" not in lifecycle
