data "aws_caller_identity" "current" {}

locals {
  watched_bucket_name = (
    var.bucket_name != ""
    ? var.bucket_name
    : "${var.name_prefix}-watched-${data.aws_caller_identity.current.account_id}-${var.aws_region}"
  )
}

# Watched S3 bucket with versioning, SSE-S3, public access block, and EventBridge notifications.
resource "aws_s3_bucket" "watched" {
  bucket        = local.watched_bucket_name
  force_destroy = var.force_destroy
}

resource "aws_s3_bucket_versioning" "watched" {
  bucket = aws_s3_bucket.watched.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "watched" {
  bucket = aws_s3_bucket.watched.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "watched" {
  bucket = aws_s3_bucket.watched.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_notification" "watched" {
  bucket      = aws_s3_bucket.watched.id
  eventbridge = true
}

# EventBridge rule matching S3 Object Created events for the watched bucket.
# The state machine target is attached in step_functions.tf.
resource "aws_cloudwatch_event_rule" "object_created" {
  name        = "${var.name_prefix}-object-created"
  description = "Matches S3 Object Created events for the watched Ransom-Rewind bucket."

  event_pattern = jsonencode({
    source      = ["aws.s3"]
    detail-type = ["Object Created"]
    detail = {
      bucket = {
        name = [aws_s3_bucket.watched.id]
      }
    }
  })
}

# DynamoDB table storing per-principal burst detection state (matches burst_store.py).
resource "aws_dynamodb_table" "burst_state" {
  name         = "${var.name_prefix}-burst-state"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "principal"

  attribute {
    name = "principal"
    type = "S"
  }

  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }
}

# DynamoDB table recording nightly restore verification runs (RTO, RPO, sample size).
resource "aws_dynamodb_table" "verification_results" {
  name         = "${var.name_prefix}-verification-results"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "bucket"
  range_key    = "run_at"

  attribute {
    name = "bucket"
    type = "S"
  }

  attribute {
    name = "run_at"
    type = "S"
  }
}
