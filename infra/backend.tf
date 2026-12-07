# Remote state in the bucket created by ./bootstrap. Backend blocks can't use variables,
# so these values are literal. None of them are secrets. If you fork this repo, run
# ./bootstrap in your own account and put your bucket name here.
terraform {
  backend "s3" {
    bucket       = "cloud-security-scanner-tfstate-839601440527"
    key          = "cloud-security-scanner/dev/terraform.tfstate"
    region       = "us-east-2"
    encrypt      = true
    use_lockfile = true
  }
}
