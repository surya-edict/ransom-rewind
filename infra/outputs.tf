output "watched_bucket_name" {
  description = "Name of the watched S3 bucket."
  value       = aws_s3_bucket.watched.id
}

output "watched_bucket_arn" {
  description = "ARN of the watched S3 bucket."
  value       = aws_s3_bucket.watched.arn
}

output "object_created_rule_name" {
  description = "Name of the EventBridge rule matching S3 Object Created events."
  value       = aws_cloudwatch_event_rule.object_created.name
}

output "object_created_rule_arn" {
  description = "ARN of the EventBridge rule matching S3 Object Created events."
  value       = aws_cloudwatch_event_rule.object_created.arn
}

output "burst_state_table_name" {
  description = "Name of the DynamoDB table holding burst detection state."
  value       = aws_dynamodb_table.burst_state.name
}

output "burst_state_table_arn" {
  description = "ARN of the DynamoDB table holding burst detection state."
  value       = aws_dynamodb_table.burst_state.arn
}

output "verification_results_table_name" {
  description = "Name of the DynamoDB table storing restore verification results."
  value       = aws_dynamodb_table.verification_results.name
}

output "verification_results_table_arn" {
  description = "ARN of the DynamoDB table storing restore verification results."
  value       = aws_dynamodb_table.verification_results.arn
}

output "lambda_function_names" {
  description = "Names of the detection, containment, and rollback Lambda functions, keyed by step."
  value       = { for step, fn in aws_lambda_function.response : step => fn.function_name }
}

output "lambda_function_arns" {
  description = "ARNs of the detection, containment, and rollback Lambda functions, keyed by step."
  value       = { for step, fn in aws_lambda_function.response : step => fn.arn }
}

output "lambda_role_arns" {
  description = "ARNs of the IAM roles used by the Lambda functions, keyed by step."
  value       = { for step, role in aws_iam_role.lambda : step => role.arn }
}

output "lambda_log_group_names" {
  description = "Names of the CloudWatch log groups for the Lambda functions, keyed by step."
  value       = { for step, lg in aws_cloudwatch_log_group.lambda : step => lg.name }
}

output "state_machine_name" {
  description = "Name of the incident response Step Functions state machine."
  value       = aws_sfn_state_machine.response.name
}

output "state_machine_arn" {
  description = "ARN of the incident response Step Functions state machine."
  value       = aws_sfn_state_machine.response.arn
}

output "state_machine_role_arn" {
  description = "ARN of the IAM role used by the state machine."
  value       = aws_iam_role.state_machine.arn
}

output "scratch_bucket_name" {
  description = "Name of the scratch bucket that receives restored copies during verification."
  value       = aws_s3_bucket.scratch.id
}

output "verification_function_name" {
  description = "Name of the Lambda function that runs the nightly restore verification."
  value       = aws_lambda_function.verify.function_name
}

output "nightly_verification_rule_name" {
  description = "Name of the EventBridge rule that schedules the nightly restore verification."
  value       = aws_cloudwatch_event_rule.nightly_verification.name
}
