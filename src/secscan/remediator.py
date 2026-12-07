"""Remediator Lambda: applies the few fixes that are safe to automate.

Guardrails, in order:
  1. Allow-list: only checks listed in FIXES can be fixed. Anything else is refused.
  2. Exclude tag: the resource's tags are re-read right before the change; scanner:ignore wins.
  3. Dry run: when DRY_RUN is on (the default), it records what it *would* change and stops.
  4. Every action is logged (CloudWatch) and written back to the finding in DynamoDB,
     including the previous settings and the command to undo it.

The remediator's IAM role can only read bucket tags and read/write Block Public Access
settings, plus update finding items. It cannot touch anything else.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime

import boto3

from .checks import s3_public_access
from .config import Config, is_ignored
from .store import FindingStore

logger = logging.getLogger()
logger.setLevel(logging.INFO)

REQUIRED_FIELDS = ("pk", "sk", "check_id", "resource_id")


def fix_s3_public_access(session, bucket: str, cfg: Config) -> dict:
    s3 = session.client("s3")
    if is_ignored(s3_public_access.bucket_tags(s3, bucket), cfg.ignore_tag_key):
        return {"status": "SKIPPED_IGNORED", "message": f"{bucket} has {cfg.ignore_tag_key}=true"}

    before = s3_public_access.bucket_bpa(s3, bucket)
    after = {k: True for k in s3_public_access.BPA_SETTINGS}
    if before == after:
        return {"status": "ALREADY_COMPLIANT", "before": before}

    undo = f"aws s3api put-public-access-block --bucket {bucket} --public-access-block-configuration " + ",".join(
        f"{k}={str(v).lower()}" for k, v in before.items()
    )
    if cfg.dry_run:
        return {
            "status": "DRY_RUN",
            "message": f"would enable all four Block Public Access settings on {bucket}",
            "before": before,
            "after": after,
        }

    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=after)
    return {
        "status": "REMEDIATED",
        "action": "s3:PutPublicAccessBlock",
        "message": f"enabled all four Block Public Access settings on {bucket}",
        "before": before,
        "after": after,
        "undo_command": undo,
    }


# The allow-list. Adding an auto-fix is a deliberate code change, reviewed in a PR.
FIXES = {s3_public_access.CHECK_ID: fix_s3_public_access}


def remediate(session, cfg: Config, event: dict, store: FindingStore, now: datetime | None = None) -> dict:
    now = now or datetime.now(UTC)
    missing = [f for f in REQUIRED_FIELDS if not event.get(f)]
    if missing:
        result = {"status": "INVALID_EVENT", "message": f"missing fields: {missing}"}
        logger.error(json.dumps({"event": "remediation", **result}))
        return result

    fix = FIXES.get(event["check_id"])
    if fix is None:
        result = {"status": "NOT_ALLOWED", "message": f"no auto-fix exists for {event['check_id']}"}
    else:
        try:
            result = fix(session, event["resource_id"], cfg)
        except Exception as err:
            logger.exception("remediation failed for %s", event["resource_id"])
            result = {"status": "FAILED", "message": f"{type(err).__name__}: {err}"}

    record = {
        "event": "remediation",
        "scan_id": event.get("scan_id"),
        "check_id": event["check_id"],
        "resource_id": event["resource_id"],
        "dry_run": cfg.dry_run,
        **result,
    }
    logger.info(json.dumps(record, default=str))
    store.record_remediation(event["pk"], event["sk"], result["status"], result, now)
    return record


def handler(event, context):
    cfg = Config.from_env()
    session = boto3.Session()
    store = FindingStore(session.resource("dynamodb").Table(cfg.table_name))
    return remediate(session, cfg, event, store)
