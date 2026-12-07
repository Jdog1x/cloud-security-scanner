"""Scanner Lambda: runs every check, stores findings, emails a summary, and hands
auto-fixable findings to the remediator.

The scanner's IAM role can only *read* account configuration. Its only writes are to its
own findings table, its own SNS topic, and invoking the remediator.
"""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Callable
from datetime import UTC, datetime

import boto3

from .checks import ALL_CHECKS
from .config import Config
from .models import sort_findings
from .notify import build_summary
from .store import FindingStore

logger = logging.getLogger()
logger.setLevel(logging.INFO)


def run_scan(
    session,
    cfg: Config,
    store: FindingStore,
    invoke_remediator: Callable[[dict], None],
    publish: Callable[[str, str], None],
    checks=ALL_CHECKS,
    now: datetime | None = None,
) -> dict:
    now = now or datetime.now(UTC)
    scan_id = f"scan-{now:%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:6]}"
    account_id = session.client("sts").get_caller_identity()["Account"]

    findings, suppressed, errors = [], [], []
    for check in checks:
        try:
            result = check.run(session, cfg)
        except Exception as err:  # one broken check must not stop the others
            logger.exception("check %s failed", check.CHECK_ID)
            errors.append(f"{check.CHECK_ID}: {type(err).__name__}: {err}")
            continue
        findings += result.findings
        suppressed += result.suppressed
        errors += result.errors

    findings = sort_findings(findings)
    items = store.save_findings(scan_id, now, findings, cfg.retention_days)

    queued = 0
    for finding, item in zip(findings, items, strict=True):
        if not finding.auto_fixable:
            continue
        try:
            invoke_remediator(
                {
                    "pk": item["pk"],
                    "sk": item["sk"],
                    "scan_id": scan_id,
                    "check_id": finding.check_id,
                    "resource_id": finding.resource_id,
                }
            )
            queued += 1
        except Exception as err:
            logger.exception("could not invoke remediator for %s", finding.resource_id)
            errors.append(f"remediator invoke {finding.resource_id}: {err}")

    summary = {
        "scan_id": scan_id,
        "account_id": account_id,
        "regions": list(cfg.regions),
        "dry_run": cfg.dry_run,
        "total": len(findings),
        "by_severity": {s: sum(f.severity == s for f in findings) for s in ("HIGH", "MEDIUM", "LOW")},
        "by_check": {c.CHECK_ID: sum(f.check_id == c.CHECK_ID for f in findings) for c in checks},
        "suppressed": suppressed,
        "autofix_queued": queued,
        "errors": errors,
    }
    store.save_summary(scan_id, now, summary, cfg.retention_days)

    subject, body = build_summary(
        scan_id=scan_id,
        account_id=account_id,
        regions=cfg.regions,
        findings=findings,
        suppressed=len(suppressed),
        autofix_queued=queued,
        dry_run=cfg.dry_run,
        errors=errors,
    )
    publish(subject, body)
    logger.info(json.dumps({"event": "scan_complete", **summary}))
    return summary


def handler(event, context):
    cfg = Config.from_env()
    session = boto3.Session()
    lambda_client = session.client("lambda")
    sns = session.client("sns")

    def invoke_remediator(payload: dict) -> None:
        # Async: the scan doesn't wait for fixes; each fix is logged by the remediator
        lambda_client.invoke(
            FunctionName=cfg.remediator_function,
            InvocationType="Event",
            Payload=json.dumps(payload).encode(),
        )

    def publish(subject: str, body: str) -> None:
        if cfg.topic_arn:
            sns.publish(TopicArn=cfg.topic_arn, Subject=subject, Message=body)

    store = FindingStore(session.resource("dynamodb").Table(cfg.table_name))
    return run_scan(session, cfg, store, invoke_remediator, publish)
