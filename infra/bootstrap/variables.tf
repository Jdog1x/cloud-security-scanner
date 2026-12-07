variable "aws_region" {
  description = "Region for the state bucket (same region as the main stack)."
  type        = string
  default     = "us-east-2"
}

variable "project_name" {
  description = "Prefix for the bucket name."
  type        = string
  default     = "cloud-security-scanner"
}
