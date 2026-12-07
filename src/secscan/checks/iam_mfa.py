"""IAM users without an MFA device. Alert only.

  HIGH   - the user can sign in to the console with a password and has no MFA
  MEDIUM - no MFA, and console access couldn't be determined (permissions blocked)
  LOW    - API-only user (no console password) with no MFA; worth knowing, less urgent

Console access comes from the IAM credential report (one call for every user; the
CIS-benchmark source). If the report is unavailable it falls back to GetLoginProfile per
user. Some organizations block GetLoginProfile with an SCP, which is why it isn't first.
"""

from __future__ import annotations

import csv
import io
import time

from botocore.exceptions import ClientError

from ..config import is_ignored
from ..models import HIGH, LOW, MEDIUM, CheckResult, Finding

CHECK_ID = "IAM_USER_NO_MFA"


def _code(err: ClientError) -> str:
    return err.response.get("Error", {}).get("Code", "")


def credential_report(iam, attempts: int = 10, delay: float = 2.0, sleep=time.sleep) -> dict[str, dict] | None:
    """{user name: report row}, or None if the report can't be produced."""
    try:
        for _ in range(attempts):
            if iam.generate_credential_report()["State"] == "COMPLETE":
                break
            sleep(delay)
        content = iam.get_credential_report()["Content"]
    except ClientError:
        return None
    if isinstance(content, bytes):
        content = content.decode("utf-8")
    return {row["user"]: row for row in csv.DictReader(io.StringIO(content))}


def _console_access(iam, user_name: str, report: dict[str, dict] | None) -> bool | None:
    """True/False, or None when neither source is readable."""
    if report is not None and user_name in report:
        return report[user_name].get("password_enabled", "").lower() == "true"
    try:
        iam.get_login_profile(UserName=user_name)
        return True
    except ClientError as err:
        if _code(err) == "NoSuchEntity":
            return False
        if _code(err) in ("AccessDenied", "AccessDeniedException"):
            return None
        raise


def run(session, cfg, sleep=time.sleep) -> CheckResult:
    result = CheckResult()
    iam = session.client("iam")
    report = None  # fetched lazily: only needed if some user lacks MFA

    for page in iam.get_paginator("list_users").paginate():
        for user in page["Users"]:
            name = user["UserName"]
            try:
                if iam.list_mfa_devices(UserName=name)["MFADevices"]:
                    continue
                if is_ignored(iam.list_user_tags(UserName=name)["Tags"], cfg.ignore_tag_key):
                    result.suppressed.append(user["Arn"])
                    continue
                if report is None:
                    report = credential_report(iam, sleep=sleep) or {}
                console = _console_access(iam, name, report)

                if console is True:
                    severity, title = HIGH, f"IAM user {name} can sign in to the console without MFA"
                elif console is False:
                    severity, title = LOW, f"IAM user {name} (API only) has no MFA device"
                else:
                    severity, title = MEDIUM, f"IAM user {name} has no MFA device (console access unknown)"

                result.findings.append(
                    Finding(
                        check_id=CHECK_ID,
                        resource_type="AWS::IAM::User",
                        resource_id=user["Arn"],
                        region="global",
                        severity=severity,
                        title=title,
                        details={"user_name": name, "console_access": console},
                    )
                )
            except ClientError as err:
                result.errors.append(f"{CHECK_ID} {name}: {_code(err) or err}")
    return result
