# ---- Findings history ----

resource "aws_dynamodb_table" "findings" {
  name         = "${local.name}-findings"
  billing_mode = "PAY_PER_REQUEST" # pennies at this volume, nothing when idle
  hash_key     = "pk"
  range_key    = "sk"

  attribute {
    name = "pk"
    type = "S"
  }
  attribute {
    name = "sk"
    type = "S"
  }
  attribute {
    name = "scan_id"
    type = "S"
  }

  # Everything one scan found
  global_secondary_index {
    name            = "by-scan"
    projection_type = "ALL"

    key_schema {
      attribute_name = "scan_id"
      key_type       = "HASH"
    }
    key_schema {
      attribute_name = "pk"
      key_type       = "RANGE"
    }
  }

  ttl {
    attribute_name = "expires_at"
    enabled        = true
  }

  server_side_encryption {
    enabled = true # AWS-managed KMS key, no extra cost
  }
}

# ---- Email alerts ----

# Not KMS-encrypted on purpose: CloudWatch alarms can't publish to a topic encrypted with
# the AWS-managed SNS key, and a customer-managed key costs $1/month. The messages carry
# resource IDs and titles only, never secrets.
resource "aws_sns_topic" "alerts" {
  name = "${local.name}-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# ---- Alarms: tell me if the scanner itself breaks ----

resource "aws_cloudwatch_metric_alarm" "lambda_errors" {
  for_each = {
    scanner    = aws_lambda_function.scanner.function_name
    remediator = aws_lambda_function.remediator.function_name
  }

  alarm_name          = "${each.value}-errors"
  alarm_description   = "The ${each.key} Lambda failed. Check its CloudWatch logs."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = each.value }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

# ---- Schedule ----

resource "aws_cloudwatch_event_rule" "daily_scan" {
  name                = "${local.name}-daily"
  description         = "Runs the security scan"
  schedule_expression = var.schedule_expression
}

resource "aws_cloudwatch_event_target" "scanner" {
  rule = aws_cloudwatch_event_rule.daily_scan.name
  arn  = aws_lambda_function.scanner.arn
}

resource "aws_lambda_permission" "eventbridge" {
  statement_id  = "AllowEventBridgeSchedule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.scanner.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.daily_scan.arn
}
