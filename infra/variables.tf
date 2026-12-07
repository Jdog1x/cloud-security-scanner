variable "aws_region" {
  description = "Region the scanner is deployed to (and scans by default)."
  type        = string
  default     = "us-east-2"
}

variable "project_name" {
  description = "Prefix for every resource name."
  type        = string
  default     = "cloud-security-scanner"
}

variable "environment" {
  type    = string
  default = "dev"
}

variable "alert_email" {
  description = "Where the scan summary and error alarms are emailed. AWS sends a confirmation link first."
  type        = string

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alert_email))
    error_message = "alert_email must be an email address."
  }
}

variable "schedule_expression" {
  description = "When the scan runs (EventBridge syntax). Default: daily at 13:00 UTC."
  type        = string
  default     = "cron(0 13 * * ? *)"
}

variable "dry_run" {
  description = "Safety switch. true = the remediator only reports what it would change."
  type        = bool
  default     = true
}

variable "scan_regions" {
  description = "Regions for the security group and EBS checks. Empty = the deployment region."
  type        = list(string)
  default     = []
}

variable "findings_retention_days" {
  description = "Findings expire from DynamoDB (TTL) after this many days."
  type        = number
  default     = 90
}

variable "log_retention_days" {
  type    = number
  default = 30
}

variable "create_demo_resources" {
  description = "Create the deliberately misconfigured bucket and security group used to demo the scanner."
  type        = bool
  default     = true
}

# ---- GitHub Actions OIDC ----

variable "github_repo" {
  description = "owner/repo allowed to deploy via OIDC (main branch only)."
  type        = string
  default     = "Jdog1x/cloud-security-scanner"

  validation {
    condition     = can(regex("^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$", var.github_repo))
    error_message = "github_repo must look like owner/repo."
  }
}

variable "github_repo_immutable" {
  description = <<-EOT
    The repo as GitHub's newer OIDC subject claim names it: owner@owner_id/repo@repo_id.
    The numeric IDs mean a deleted-and-recreated repo with the same name can't match.
    Set to "" to trust only the plain owner/repo form.
  EOT
  type        = string
  default     = "Jdog1x@219741014/cloud-security-scanner@1487722716"
}

variable "create_github_oidc_provider" {
  description = <<-EOT
    An AWS account can hold only one OIDC provider for token.actions.githubusercontent.com.
    Set to false if another stack in this account already created it; it is then looked up.
  EOT
  type        = bool
  default     = true
}
