# Lambda functions for detection, containment, and rollback, plus the
# EventBridge target that sends S3 Object Created events to detection.

locals {
  lambda_functions = {
    detect = {
      handler     = "ransom_rewind.handler.lambda_handler"
      timeout     = 60
      description = "Scores each new object in the watched bucket and applies the burst rule."
    }
    contain = {
      handler     = "ransom_rewind.lambda_tasks.contain_handler"
      timeout     = 60
      description = "Adds a bucket policy Deny statement for the principal named in an incident."
    }
    rollback = {
      handler     = "ransom_rewind.lambda_tasks.rollback_handler"
      timeout     = 300
      description = "Restores affected objects to their last clean version before the incident."
    }
  }
}

# Package src/ransom_rewind into a zip at plan time, so no build step or
# pre-built artifact is needed before terraform validate or apply.
data "archive_file" "lambda" {
  type        = "zip"
  output_path = "${path.module}/.build/lambda.zip"

  source_dir = "${path.module}/../src"
  excludes = concat(
    ["ransom_rewind.egg-info"],
    [for f in fileset("${path.module}/../src", "ransom_rewind.egg-info/**") : f],
    [for f in fileset("${path.module}/../src", "**/__pycache__/**") : f],
    [for f in fileset("${path.module}/../src", "**/*.pyc") : f],
  )
}

# Log groups are created here, with a fixed retention, so the functions do not
# need permission to create their own log groups.
resource "aws_cloudwatch_log_group" "lambda" {
  for_each = local.lambda_functions

  name              = "/aws/lambda/${var.name_prefix}-${each.key}"
  retention_in_days = var.log_retention_days
}

resource "aws_lambda_function" "response" {
  for_each = local.lambda_functions

  function_name = "${var.name_prefix}-${each.key}"
  description   = each.value.description
  role          = aws_iam_role.lambda[each.key].arn
  runtime       = var.lambda_runtime
  handler       = each.value.handler
  timeout       = each.value.timeout
  memory_size   = var.lambda_memory_mb

  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256

  environment {
    variables = each.key == "detect" ? {
      BURST_TABLE = aws_dynamodb_table.burst_state.name
    } : {}
  }

  depends_on = [
    aws_cloudwatch_log_group.lambda,
    aws_iam_role_policy.lambda,
  ]
}

# Send S3 Object Created events for the watched bucket to the detection Lambda.
resource "aws_cloudwatch_event_target" "detect" {
  rule      = aws_cloudwatch_event_rule.object_created.name
  target_id = "detect"
  arn       = aws_lambda_function.response["detect"].arn
}

resource "aws_lambda_permission" "eventbridge_detect" {
  statement_id  = "AllowEventBridgeObjectCreated"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.response["detect"].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.object_created.arn
}
