variable "aws_region" {
  description = "AWS region to deploy resources into."
  type        = string
  default     = "us-east-1"
}

variable "name_prefix" {
  description = "Prefix used when naming Ransom-Rewind resources."
  type        = string
  default     = "ransom-rewind"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,28}[a-z0-9]$", var.name_prefix))
    error_message = "name_prefix must be 3 to 30 lowercase letters, digits, or hyphens, starting and ending with a letter or digit."
  }
}

variable "bucket_name" {
  description = "Optional explicit name for the watched S3 bucket. Leave empty to generate one using name_prefix, account ID, and region."
  type        = string
  default     = ""
}

variable "force_destroy" {
  description = "Allow Terraform to destroy the watched bucket even when it contains objects. Keep false outside disposable test setups."
  type        = bool
  default     = false
}

variable "tags" {
  description = "Default tags applied to all resources."
  type        = map(string)
  default = {
    Project   = "ransom-rewind"
    ManagedBy = "terraform"
  }
}

variable "lambda_runtime" {
  description = "Python runtime for the detection, containment, and rollback Lambda functions."
  type        = string
  default     = "python3.12"
}

variable "lambda_memory_mb" {
  description = "Memory in MB allocated to each Lambda function."
  type        = number
  default     = 256
}

variable "log_retention_days" {
  description = "Number of days to keep Lambda logs in CloudWatch Logs."
  type        = number
  default     = 14
}

variable "verification_schedule" {
  description = "EventBridge schedule expression (UTC) for the nightly restore verification."
  type        = string
  default     = "cron(0 2 * * ? *)"
}

variable "verification_sample_size" {
  description = "Number of objects the nightly restore verification samples from the watched bucket."
  type        = number
  default     = 10

  validation {
    condition     = var.verification_sample_size >= 1 && floor(var.verification_sample_size) == var.verification_sample_size
    error_message = "verification_sample_size must be a whole number of at least 1."
  }
}

variable "localstack_demo" {
  description = "Allow only the isolated synthetic LocalStack account to demonstrate a scoped synthetic writer Deny. Never enable for AWS."
  type        = bool
  default     = false
}
