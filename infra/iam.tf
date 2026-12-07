# Least privilege, one role per function.
#   scanner    - read-only on the account's configuration; writes only to its own
#                table/topic and may invoke the remediator
#   remediator - may change exactly one thing: S3 Block Public Access settings

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

# ---- Scanner ----

resource "aws_iam_role" "scanner" {
  name               = "${local.name}-scanner"
  description        = "Scanner Lambda: read-only security checks"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "scanner" {
  statement {
    sid = "ReadS3Config"
    actions = [
      "s3:GetBucketAcl",
      "s3:GetBucketPolicyStatus",
      "s3:GetBucketPublicAccessBlock",
      "s3:GetBucketTagging",
    ]
    resources = ["arn:${local.partition}:s3:::*"]
  }

  statement {
    sid = "ReadAccountLevelConfig" # these actions don't support resource-level scoping
    actions = [
      "s3:ListAllMyBuckets",
      "s3:GetAccountPublicAccessBlock",
      "ec2:DescribeSecurityGroups",
      "ec2:DescribeVolumes",
    ]
    resources = ["*"]
  }

  statement {
    sid = "ReadIamUsers"
    actions = [
      "iam:ListUsers",
      "iam:GenerateCredentialReport", # builds the account's credential report (read-level)
      "iam:GetCredentialReport",      # which user has a console password
    ]
    resources = ["*"]
  }

  statement {
    sid = "ReadIamUserMfa"
    actions = [
      "iam:GetLoginProfile",
      "iam:ListMFADevices",
      "iam:ListUserTags",
    ]
    resources = ["arn:${local.partition}:iam::${local.account_id}:user/*"]
  }

  statement {
    sid       = "WriteFindings"
    actions   = ["dynamodb:PutItem", "dynamodb:BatchWriteItem"]
    resources = [aws_dynamodb_table.findings.arn]
  }

  statement {
    sid       = "SendSummary"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }

  statement {
    sid       = "HandOffToRemediator"
    actions   = ["lambda:InvokeFunction"]
    resources = [aws_lambda_function.remediator.arn]
  }

  statement {
    sid       = "OwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.scanner.arn}:*"]
  }
}

resource "aws_iam_role_policy" "scanner" {
  name   = "${local.name}-scanner"
  role   = aws_iam_role.scanner.id
  policy = data.aws_iam_policy_document.scanner.json
}

# ---- Remediator ----

resource "aws_iam_role" "remediator" {
  name               = "${local.name}-remediator"
  description        = "Remediator Lambda: can only change S3 Block Public Access"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "remediator" {
  statement {
    sid = "FixS3PublicAccessOnly"
    actions = [
      "s3:GetBucketTagging",           # re-check scanner:ignore right before changing anything
      "s3:GetBucketPublicAccessBlock", # record the before-state for undo
      "s3:PutBucketPublicAccessBlock", # the one permitted change
    ]
    resources = ["arn:${local.partition}:s3:::*"]
  }

  statement {
    sid       = "RecordWhatChanged"
    actions   = ["dynamodb:UpdateItem"]
    resources = [aws_dynamodb_table.findings.arn]
  }

  statement {
    sid       = "OwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.remediator.arn}:*"]
  }
}

resource "aws_iam_role_policy" "remediator" {
  name   = "${local.name}-remediator"
  role   = aws_iam_role.remediator.id
  policy = data.aws_iam_policy_document.remediator.json
}
