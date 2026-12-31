data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

data "aws_partition" "current" {}

locals {
  log_group_arn_prefix = "arn:${data.aws_partition.current.partition}:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group"
}

resource "aws_iam_role" "lambda" {
  for_each = local.lambda_functions

  name               = "${var.name_prefix}-${each.key}-lambda"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

# Detection: write to its own log group, read objects from the watched bucket,
# and read and update the burst state table.
data "aws_iam_policy_document" "detect" {
  statement {
    sid       = "WriteLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${local.log_group_arn_prefix}:/aws/lambda/${var.name_prefix}-detect:*"]
  }

  statement {
    sid       = "ReadWatchedObjects"
    actions   = ["s3:GetObject", "s3:GetObjectVersion"]
    resources = ["${aws_s3_bucket.watched.arn}/*"]
  }

  statement {
    sid       = "ReadWriteBurstState"
    actions   = ["dynamodb:GetItem", "dynamodb:PutItem"]
    resources = [aws_dynamodb_table.burst_state.arn]
  }
}

# Containment: write to its own log group, and read and replace the bucket
# policy of the watched bucket.
data "aws_iam_policy_document" "contain" {
  statement {
    sid       = "WriteLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${local.log_group_arn_prefix}:/aws/lambda/${var.name_prefix}-contain:*"]
  }

  statement {
    sid       = "ManageWatchedBucketPolicy"
    actions   = ["s3:GetBucketPolicy", "s3:PutBucketPolicy"]
    resources = [aws_s3_bucket.watched.arn]
  }
}

# Rollback: write to its own log group, list versions, read old versions, and
# write restored versions in the watched bucket.
data "aws_iam_policy_document" "rollback" {
  statement {
    sid       = "WriteLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${local.log_group_arn_prefix}:/aws/lambda/${var.name_prefix}-rollback:*"]
  }

  statement {
    sid       = "ListWatchedVersions"
    actions   = ["s3:ListBucketVersions"]
    resources = [aws_s3_bucket.watched.arn]
  }

  statement {
    sid       = "ReadAndRestoreWatchedObjects"
    actions   = ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject", "s3:AbortMultipartUpload"]
    resources = ["${aws_s3_bucket.watched.arn}/*"]
  }
}

resource "aws_iam_role_policy" "lambda" {
  for_each = local.lambda_functions

  name = "${var.name_prefix}-${each.key}"
  role = aws_iam_role.lambda[each.key].id
  policy = lookup({
    detect   = data.aws_iam_policy_document.detect.json
    contain  = data.aws_iam_policy_document.contain.json
    rollback = data.aws_iam_policy_document.rollback.json
  }, each.key)
}

# Step Functions: assume role and invoke only the three response functions.
data "aws_iam_policy_document" "sfn_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["states.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_iam_role" "state_machine" {
  name               = "${var.name_prefix}-state-machine"
  assume_role_policy = data.aws_iam_policy_document.sfn_assume.json
}

data "aws_iam_policy_document" "state_machine" {
  statement {
    sid     = "InvokeResponseFunctions"
    actions = ["lambda:InvokeFunction"]
    resources = concat(
      [for fn in aws_lambda_function.response : fn.arn],
      [for fn in aws_lambda_function.response : "${fn.arn}:*"],
    )
  }
}

resource "aws_iam_role_policy" "state_machine" {
  name   = "${var.name_prefix}-invoke-response-functions"
  role   = aws_iam_role.state_machine.id
  policy = data.aws_iam_policy_document.state_machine.json
}

data "aws_iam_policy_document" "events_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

resource "aws_iam_role" "eventbridge" {
  name               = "${var.name_prefix}-eventbridge"
  assume_role_policy = data.aws_iam_policy_document.events_assume.json
}

data "aws_iam_policy_document" "eventbridge" {
  statement {
    sid       = "StartResponseStateMachine"
    actions   = ["states:StartExecution"]
    resources = [aws_sfn_state_machine.response.arn]
  }
}

resource "aws_iam_role_policy" "eventbridge" {
  name   = "${var.name_prefix}-start-state-machine"
  role   = aws_iam_role.eventbridge.id
  policy = data.aws_iam_policy_document.eventbridge.json
}
