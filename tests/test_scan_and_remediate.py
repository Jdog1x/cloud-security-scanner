import json
from dataclasses import replace
from datetime import UTC, datetime

from secscan.checks import s3_public_access
from secscan.models import CheckResult, Finding
from secscan.notify import build_summary
from secscan.remediator import remediate
from secscan.scanner import run_scan

NOW = datetime(2026, 12, 7, 13, 0, tzinfo=UTC)
ALL_OFF = {k: False for k in s3_public_access.BPA_SETTINGS}
ALL_ON = {k: True for k in s3_public_access.BPA_SETTINGS}


def _misconfigure(aws):
    s3 = aws.client("s3")
    s3.create_bucket(Bucket="demo-open")
    s3.put_public_access_block(Bucket="demo-open", PublicAccessBlockConfiguration=ALL_OFF)
    ec2 = aws.client("ec2")
    sg = ec2.create_security_group(GroupName="demo-ssh", Description="demo")["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
    )
    return sg


def test_full_scan_stores_alerts_and_queues_s3_fix(aws, cfg, store):
    sg = _misconfigure(aws)
    queued, emails = [], []

    summary = run_scan(aws, cfg, store, queued.append, lambda s, b: emails.append((s, b)), now=NOW)

    assert summary["total"] == 2
    assert summary["by_severity"] == {"HIGH": 1, "MEDIUM": 1, "LOW": 0}
    assert summary["autofix_queued"] == 1

    # Only the S3 finding goes to the remediator
    assert [e["resource_id"] for e in queued] == ["demo-open"]

    # History is stored with severity and timestamps
    item = store.table.get_item(Key={"pk": f"SG_OPEN_ADMIN_PORTS#{sg}", "sk": "2026-12-07T13:00:00+00:00"})["Item"]
    assert item["severity"] == "HIGH" and item["status"] == "OPEN"
    assert item["detected_at"] == "2026-12-07T13:00:00+00:00"
    assert store.table.get_item(Key={"pk": "SCAN", "sk": "2026-12-07T13:00:00+00:00"})["Item"]

    ((subject, body),) = emails
    assert subject == "[Security Scan] 1 high, 1 medium, 0 low"
    assert "demo-open" in body and sg in body


def test_one_failing_check_does_not_stop_the_scan(aws, cfg, store):
    class Broken:
        CHECK_ID = "BROKEN"

        @staticmethod
        def run(session, cfg):
            raise RuntimeError("boom")

    class Good:
        CHECK_ID = "GOOD"

        @staticmethod
        def run(session, cfg):
            return CheckResult(findings=[Finding("GOOD", "T", "r1", "us-east-1", "LOW", "t")])

    emails = []
    summary = run_scan(aws, cfg, store, lambda e: None, lambda s, b: emails.append(s), checks=(Broken, Good), now=NOW)

    assert summary["total"] == 1
    assert summary["errors"] == ["BROKEN: RuntimeError: boom"]
    assert "(1 errors)" in emails[0]


def _scan_and_get_event(aws, cfg, store):
    queued = []
    run_scan(aws, cfg, store, queued.append, lambda s, b: None, now=NOW)
    return queued[0]


def _bucket_config(aws):
    return aws.client("s3").get_public_access_block(Bucket="demo-open")["PublicAccessBlockConfiguration"]


def test_remediator_enables_block_public_access(aws, cfg, store):
    _misconfigure(aws)
    event = _scan_and_get_event(aws, cfg, store)

    record = remediate(aws, cfg, event, store, now=NOW)

    assert record["status"] == "REMEDIATED"
    assert record["before"] == ALL_OFF
    assert "put-public-access-block --bucket demo-open" in record["undo_command"]
    assert _bucket_config(aws) == ALL_ON

    item = store.table.get_item(Key={"pk": event["pk"], "sk": event["sk"]})["Item"]
    assert item["status"] == "REMEDIATED"
    assert json.loads(item["remediation"])["after"] == ALL_ON

    # A re-scan now finds the bucket compliant
    assert s3_public_access.run(aws, cfg).findings == []


def test_remediator_dry_run_changes_nothing(aws, cfg, store):
    _misconfigure(aws)
    dry = replace(cfg, dry_run=True)
    event = _scan_and_get_event(aws, dry, store)

    record = remediate(aws, dry, event, store, now=NOW)

    assert record["status"] == "DRY_RUN"
    assert _bucket_config(aws) == ALL_OFF


def test_remediator_respects_tag_added_after_scan(aws, cfg, store):
    _misconfigure(aws)
    event = _scan_and_get_event(aws, cfg, store)
    aws.client("s3").put_bucket_tagging(
        Bucket="demo-open", Tagging={"TagSet": [{"Key": "scanner:ignore", "Value": "true"}]}
    )

    assert remediate(aws, cfg, event, store, now=NOW)["status"] == "SKIPPED_IGNORED"
    assert _bucket_config(aws) == ALL_OFF


def test_remediator_refuses_checks_without_an_auto_fix(aws, cfg, store):
    sg = _misconfigure(aws)
    run_scan(aws, cfg, store, lambda e: None, lambda s, b: None, now=NOW)
    event = {
        "pk": f"SG_OPEN_ADMIN_PORTS#{sg}",
        "sk": "2026-12-07T13:00:00+00:00",
        "check_id": "SG_OPEN_ADMIN_PORTS",
        "resource_id": sg,
    }

    assert remediate(aws, cfg, event, store, now=NOW)["status"] == "NOT_ALLOWED"


def test_remediator_rejects_incomplete_event(aws, cfg, store):
    assert remediate(aws, cfg, {"check_id": "S3_PUBLIC_ACCESS"}, store)["status"] == "INVALID_EVENT"


def test_summary_without_findings():
    subject, body = build_summary(
        scan_id="s",
        account_id="1",
        regions=("us-east-2",),
        findings=[],
        suppressed=2,
        autofix_queued=0,
        dry_run=True,
        errors=[],
    )
    assert subject == "[Security Scan] No findings"
    assert "DRY RUN" in body and "scanner:ignore tag: 2" in body
