terraform {
  required_version = ">= 1.10" # 1.10+: S3-native state locking, no DynamoDB lock table

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.7"
    }
  }
}
