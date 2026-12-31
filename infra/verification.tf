# Nightly restore verification: a scratch bucket for the restored copies, the
# verification Lambda, and the EventBridge schedule that starts it once a day.

locals {
  scratch_bucket_name = "${var.name_prefix}-scratch-${data.aws_caller_identity.current.account_id}-${var.aws_region}"
}

# Scratch bucket that receives the restored copies during verification. The
# copies are deleted after each check, so versioning is not needed here.
resource "aws_s3_bucket" "scratch" {
  bucket        = local.scratch_bucket_name
  force_destroy = var.force_destroy
}

resource "aws_s3_bucket_public_access_block" "scratch" {
  bucket = aws_s3_bucket.scratch.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "scratch" {
  bucket = aws_s3_bucket.scratch.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_cloudwatch_log_group" "verify" {
  name              = "/aws/lambda/${var.name_prefix}-verify"
  retention_in_days = var.log_retention_days
}

resource "aws_lambda_function" "verify" {
  function_name = "${var.name_prefix}-verify"
  description   = "Restores a random sample into the scratch bucket, checks SHA-256 hashes, and records sample duration and age."
  role          = aws_iam_role.verify.arn
  runtime       = var.lambda_runtime
  handler       = "ransom_rewind.verification_store.verify_handler"
  timeout       = 300
  memory_size   = var.lambda_memory_mb

  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256

  environment {
    variables = {
      SOURCE_BUCKET      = aws_s3_bucket.watched.id
      SCRATCH_BUCKET     = aws_s3_bucket.scratch.id
      VERIFICATION_TABLE = aws_dynamodb_table.verification_results.name
      SAMPLE_SIZE        = tostring(var.verification_sample_size)
    }
  }

  depends_on = [
    aws_cloudwatch_log_group.verify,
    aws_iam_role_policy.verify,
  ]
}

# Verification: write to its own log group, list and read the watched bucket,
# write, read, and delete copies in the scratch bucket, and add results.
data "aws_iam_policy_document" "verify" {
  statement {
    sid       = "WriteLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${local.log_group_arn_prefix}:/aws/lambda/${var.name_prefix}-verify:*"]
  }

  statement {
    sid       = "ListWatchedBucket"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.watched.arn]
  }

  statement {
    sid       = "ReadWatchedObjects"
    actions   = ["s3:GetObject", "s3:GetObjectVersion"]
    resources = ["${aws_s3_bucket.watched.arn}/*"]
  }

  statement {
    sid       = "ManageScratchCopies"
    actions   = ["s3:PutObject", "s3:GetObject", "s3:DeleteObject", "s3:AbortMultipartUpload"]
    resources = ["${aws_s3_bucket.scratch.arn}/*"]
  }

  statement {
    sid       = "RecordVerificationResults"
    actions   = ["dynamodb:PutItem"]
    resources = [aws_dynamodb_table.verification_results.arn]
  }
}

resource "aws_iam_role" "verify" {
  name               = "${var.name_prefix}-verify-lambda"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

resource "aws_iam_role_policy" "verify" {
  name   = "${var.name_prefix}-verify"
  role   = aws_iam_role.verify.id
  policy = data.aws_iam_policy_document.verify.json
}

# Nightly schedule. EventBridge schedule expressions are in UTC.
resource "aws_cloudwatch_event_rule" "nightly_verification" {
  name                = "${var.name_prefix}-nightly-verification"
  description         = "Starts the restore verification once a day."
  schedule_expression = var.verification_schedule
}

resource "aws_cloudwatch_event_target" "nightly_verification" {
  rule      = aws_cloudwatch_event_rule.nightly_verification.name
  target_id = "verify"
  arn       = aws_lambda_function.verify.arn
}

resource "aws_lambda_permission" "nightly_verification" {
  statement_id  = "AllowEventBridgeNightlyVerification"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.verify.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.nightly_verification.arn
}

# A Lambda can time out before aborting its multipart copy. Expire only
# incomplete upload parts, not completed objects or historical versions.
resource "aws_s3_bucket_lifecycle_configuration" "scratch_multipart_cleanup" {
  bucket = aws_s3_bucket.scratch.id

  rule {
    id     = "abort-incomplete-multipart"
    status = "Enabled"

    filter {
      prefix = ""
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
}
