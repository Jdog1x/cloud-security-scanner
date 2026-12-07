"""S3 buckets that don't fully block public access. Auto-fix: enable Block Public Access.

A bucket is flagged when any of the four Block Public Access settings is off at both the
bucket and the account level. Severity:
  HIGH   - the bucket is public right now (public bucket policy or public ACL grant)
  MEDIUM - nothing is public yet, but nothing stops it from becoming public
"""

from __future__ import annotations

from botocore.exceptions import ClientError

from ..config import is_ignored
from ..models import HIGH, MEDIUM, CheckResult, Finding

CHECK_ID = "S3_PUBLIC_ACCESS"
BPA_SETTINGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
PUBLIC_GRANTEES = {
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}


def _code(err: ClientError) -> str:
    return err.response.get("Error", {}).get("Code", "")


def account_bpa(session, account_id: str) -> dict:
    try:
        resp = session.client("s3control").get_public_access_block(AccountId=account_id)
    except ClientError as err:
        if _code(err) == "NoSuchPublicAccessBlockConfiguration":
            return {}
        raise
    return resp["PublicAccessBlockConfiguration"]


def bucket_bpa(s3, bucket: str) -> dict[str, bool]:
    """The bucket's four settings as booleans (all False when none are configured)."""
    try:
        cfg = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
    except ClientError as err:
        if _code(err) == "NoSuchPublicAccessBlockConfiguration":
            cfg = {}
        else:
            raise
    return {k: bool(cfg.get(k, False)) for k in BPA_SETTINGS}


def bucket_tags(s3, bucket: str) -> list[dict]:
    try:
        return s3.get_bucket_tagging(Bucket=bucket).get("TagSet", [])
    except ClientError as err:
        if _code(err) in ("NoSuchTagSet", "NoSuchTagSetError"):
            return []
        raise


def _policy_is_public(s3, bucket: str) -> bool:
    try:
        return bool(s3.get_bucket_policy_status(Bucket=bucket)["PolicyStatus"]["IsPublic"])
    except ClientError as err:
        if _code(err) in ("NoSuchBucketPolicy", "NoSuchPolicy"):
            return False
        raise


def _acl_is_public(s3, bucket: str) -> bool:
    grants = s3.get_bucket_acl(Bucket=bucket).get("Grants", [])
    return any(g.get("Grantee", {}).get("URI") in PUBLIC_GRANTEES for g in grants)


def _list_buckets(s3) -> list[dict]:
    buckets, token = [], None
    while True:
        resp = s3.list_buckets(**({"ContinuationToken": token} if token else {}))
        buckets.extend(resp.get("Buckets", []))
        token = resp.get("ContinuationToken")
        if not token:
            return buckets


def run(session, cfg) -> CheckResult:
    result = CheckResult()
    account_id = session.client("sts").get_caller_identity()["Account"]
    account = account_bpa(session, account_id)
    if all(account.get(k) for k in BPA_SETTINGS):
        return result  # account-level Block Public Access covers every bucket

    s3 = session.client("s3")
    for bucket in _list_buckets(s3):
        name = bucket["Name"]
        try:
            if is_ignored(bucket_tags(s3, name), cfg.ignore_tag_key):
                result.suppressed.append(name)
                continue

            current = bucket_bpa(s3, name)
            missing = [k for k in BPA_SETTINGS if not (current[k] or account.get(k))]
            if not missing:
                continue

            public = _policy_is_public(s3, name) or _acl_is_public(s3, name)
            result.findings.append(
                Finding(
                    check_id=CHECK_ID,
                    resource_type="AWS::S3::Bucket",
                    resource_id=name,
                    region=bucket.get("BucketRegion") or "global",
                    severity=HIGH if public else MEDIUM,
                    title=(
                        f"S3 bucket {name} is publicly accessible"
                        if public
                        else f"S3 bucket {name} does not block public access"
                    ),
                    details={
                        "publicly_accessible": public,
                        "settings_off": missing,
                        "current_bucket_config": current,
                    },
                    auto_fixable=True,
                )
            )
        except ClientError as err:
            result.errors.append(f"{CHECK_ID} {name}: {_code(err) or err}")
    return result
