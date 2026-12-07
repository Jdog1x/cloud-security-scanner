"""Each check module exposes CHECK_ID and run(session, cfg) -> CheckResult."""

from . import ebs_encryption, iam_mfa, s3_public_access, security_groups

ALL_CHECKS = (s3_public_access, security_groups, iam_mfa, ebs_encryption)
