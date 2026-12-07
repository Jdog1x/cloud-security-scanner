"""The plain-text email summary sent through SNS after every scan."""

from __future__ import annotations

from collections import Counter

from .models import HIGH, LOW, MEDIUM, Finding

MAX_LISTED = 50  # keep the email readable; everything is in DynamoDB anyway


def build_summary(
    *,
    scan_id: str,
    account_id: str,
    regions: tuple[str, ...],
    findings: list[Finding],
    suppressed: int,
    autofix_queued: int,
    dry_run: bool,
    errors: list[str],
) -> tuple[str, str]:
    counts = Counter(f.severity for f in findings)
    subject = (
        f"[Security Scan] {counts[HIGH]} high, {counts[MEDIUM]} medium, {counts[LOW]} low"
        if findings
        else "[Security Scan] No findings"
    )
    if errors:
        subject += f" ({len(errors)} errors)"

    mode = "DRY RUN: auto-fix reports what it would change, changes nothing" if dry_run else "LIVE: auto-fix is on"
    lines = [
        "Cloud Security & Compliance Scan",
        f"Scan:     {scan_id}",
        f"Account:  {account_id}",
        f"Regions:  {', '.join(regions)}",
        f"Mode:     {mode}",
        "",
        f"Findings: {len(findings)}  (HIGH {counts[HIGH]} / MEDIUM {counts[MEDIUM]} / LOW {counts[LOW]})",
        f"Skipped by scanner:ignore tag: {suppressed}",
        f"Sent to auto-fix: {autofix_queued}",
        "",
    ]
    for f in findings[:MAX_LISTED]:
        fix = "  [auto-fix]" if f.auto_fixable else ""
        lines.append(f"[{f.severity}] {f.title}{fix}")
        lines.append(f"    {f.check_id} | {f.resource_id} | {f.region}")
    if len(findings) > MAX_LISTED:
        lines.append(f"... and {len(findings) - MAX_LISTED} more (see the DynamoDB findings table)")
    if errors:
        lines += ["", "Errors (these checks may be incomplete):"] + [f"  - {e}" for e in errors]
    return subject[:100], "\n".join(lines)
