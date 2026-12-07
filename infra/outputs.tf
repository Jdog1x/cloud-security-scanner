output "scanner_function" {
  value = aws_lambda_function.scanner.function_name
}

output "remediator_function" {
  value = aws_lambda_function.remediator.function_name
}

output "findings_table" {
  value = aws_dynamodb_table.findings.name
}

output "alerts_topic_arn" {
  value = aws_sns_topic.alerts.arn
}

output "dry_run" {
  value = var.dry_run
}

output "demo_resources" {
  value = var.create_demo_resources ? {
    open_bucket    = aws_s3_bucket.demo_open[0].bucket
    ignored_bucket = aws_s3_bucket.demo_ignored[0].bucket
    open_ssh_sg    = aws_security_group.demo_open_ssh[0].id
  } : null
}

output "run_scan_now" {
  description = "Trigger a scan without waiting for the schedule."
  value       = "aws lambda invoke --function-name ${aws_lambda_function.scanner.function_name} --region ${var.aws_region} --cli-read-timeout 310 scan-result.json"
}

# Set these as GitHub repository variables (Settings -> Secrets and variables -> Variables)
output "github_actions_variables" {
  value = {
    AWS_REGION               = var.aws_region
    AWS_DEPLOY_ROLE_ARN      = aws_iam_role.github_deploy.arn
    SCANNER_FUNCTION_NAME    = aws_lambda_function.scanner.function_name
    REMEDIATOR_FUNCTION_NAME = aws_lambda_function.remediator.function_name
  }
}
