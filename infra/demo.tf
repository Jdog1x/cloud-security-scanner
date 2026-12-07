# Deliberately misconfigured resources so the scanner has something real to catch.
# Safe by design:
#   - the "open" bucket has Block Public Access turned OFF but no public policy or ACL,
#     so nothing in it is reachable; it's flagged MEDIUM and auto-fixed
#   - the security group allows SSH from 0.0.0.0/0 but is attached to nothing
# After the remediator fixes the bucket, `terraform apply` turns it back off: that re-arms
# the demo. Set create_demo_resources = false to remove all of this.

data "aws_vpc" "default" {
  count   = var.create_demo_resources ? 1 : 0
  default = true
}

# ---- Caught and auto-fixed ----

resource "aws_s3_bucket" "demo_open" {
  count         = var.create_demo_resources ? 1 : 0
  bucket        = "${local.name}-demo-open-${local.account_id}"
  force_destroy = true
  tags          = { Purpose = "scanner-demo: misconfigured on purpose" }
}

resource "aws_s3_bucket_public_access_block" "demo_open" {
  count  = var.create_demo_resources ? 1 : 0
  bucket = aws_s3_bucket.demo_open[0].id

  block_public_acls       = false
  ignore_public_acls      = false
  block_public_policy     = false
  restrict_public_buckets = false
}

# ---- Same misconfiguration, but excluded with the scanner:ignore tag ----

resource "aws_s3_bucket" "demo_ignored" {
  count         = var.create_demo_resources ? 1 : 0
  bucket        = "${local.name}-demo-ignored-${local.account_id}"
  force_destroy = true
  tags = {
    Purpose          = "scanner-demo: excluded via tag"
    "scanner:ignore" = "true"
  }
}

resource "aws_s3_bucket_public_access_block" "demo_ignored" {
  count  = var.create_demo_resources ? 1 : 0
  bucket = aws_s3_bucket.demo_ignored[0].id

  block_public_acls       = false
  ignore_public_acls      = false
  block_public_policy     = false
  restrict_public_buckets = false
}

# ---- Caught, alert only ----

resource "aws_security_group" "demo_open_ssh" {
  count       = var.create_demo_resources ? 1 : 0
  name        = "${local.name}-demo-open-ssh"
  description = "Scanner demo: SSH open to the internet on purpose. Attached to nothing."
  vpc_id      = data.aws_vpc.default[0].id
  tags        = { Purpose = "scanner-demo: misconfigured on purpose" }
}

resource "aws_vpc_security_group_ingress_rule" "demo_open_ssh" {
  count             = var.create_demo_resources ? 1 : 0
  security_group_id = aws_security_group.demo_open_ssh[0].id
  description       = "Deliberately insecure (scanner demo)"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_ipv4         = "0.0.0.0/0"
}
