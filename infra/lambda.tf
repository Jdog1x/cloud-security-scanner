# Both functions ship the same small package (src/secscan, standard library + the boto3
# already in the runtime). What each one may *do* is decided by its own IAM role.

data "archive_file" "lambda" {
  type        = "zip"
  source_dir  = "${path.module}/../src"
  output_path = "${path.module}/build/lambda.zip"
  excludes    = ["**/__pycache__/**", "**/*.pyc"]
}

locals {
  scanner_name    = "${local.name}-scanner"
  remediator_name = "${local.name}-remediator"

  common_env = {
    FINDINGS_TABLE          = aws_dynamodb_table.findings.name
    DRY_RUN                 = tostring(var.dry_run)
    FINDINGS_RETENTION_DAYS = tostring(var.findings_retention_days)
  }
}

resource "aws_cloudwatch_log_group" "scanner" {
  name              = "/aws/lambda/${local.scanner_name}"
  retention_in_days = var.log_retention_days
}

resource "aws_cloudwatch_log_group" "remediator" {
  name              = "/aws/lambda/${local.remediator_name}"
  retention_in_days = var.log_retention_days
}

resource "aws_lambda_function" "scanner" {
  function_name    = local.scanner_name
  description      = "Runs the security checks, stores findings, emails a summary"
  role             = aws_iam_role.scanner.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "secscan.scanner.handler"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  timeout          = 300
  memory_size      = 256

  environment {
    variables = merge(local.common_env, {
      ALERT_TOPIC_ARN     = aws_sns_topic.alerts.arn
      REMEDIATOR_FUNCTION = aws_lambda_function.remediator.function_name
      SCAN_REGIONS        = join(",", var.scan_regions)
    })
  }

  depends_on = [aws_cloudwatch_log_group.scanner, aws_iam_role_policy.scanner]
}

resource "aws_lambda_function" "remediator" {
  function_name    = local.remediator_name
  description      = "Applies allow-listed auto-fixes (S3 Block Public Access) and logs each change"
  role             = aws_iam_role.remediator.arn
  runtime          = "python3.13"
  architectures    = ["arm64"]
  handler          = "secscan.remediator.handler"
  filename         = data.archive_file.lambda.output_path
  source_code_hash = data.archive_file.lambda.output_base64sha256
  timeout          = 30
  memory_size      = 128

  environment {
    variables = local.common_env
  }

  depends_on = [aws_cloudwatch_log_group.remediator, aws_iam_role_policy.remediator]
}

# The scanner invokes the remediator asynchronously: retry a failed fix once, then drop it
# (the failure is still in the logs and trips the error alarm).
resource "aws_lambda_function_event_invoke_config" "remediator" {
  function_name                = aws_lambda_function.remediator.function_name
  maximum_retry_attempts       = 1
  maximum_event_age_in_seconds = 3600
}
