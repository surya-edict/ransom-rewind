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
