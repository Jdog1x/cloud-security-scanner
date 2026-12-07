output "state_bucket_name" {
  description = "Put this in ../backend.tf as the bucket name."
  value       = aws_s3_bucket.tfstate.bucket
}

output "state_bucket_region" {
  value = var.aws_region
}
