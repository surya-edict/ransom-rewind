# Incident response state machine. The definition keeps the Lambda ARN
# placeholders from Day 14; they are filled in here with the real ARNs.
resource "aws_sfn_state_machine" "response" {
  name     = "${var.name_prefix}-response"
  role_arn = aws_iam_role.state_machine.arn
  type     = "STANDARD"

  definition = templatefile("${path.module}/state_machine.asl.json", {
    detect_lambda_arn   = aws_lambda_function.response["detect"].arn
    contain_lambda_arn  = aws_lambda_function.response["contain"].arn
    rollback_lambda_arn = aws_lambda_function.response["rollback"].arn
  })

  depends_on = [aws_iam_role_policy.state_machine]
}
