"""Findings history in DynamoDB.

Table keys:
  pk = "<CHECK_ID>#<resource id>"   (one partition per resource+check: its full history)
  sk = ISO-8601 scan time           (newest last)
GSI "by-scan" (scan_id) lists everything one scan found.
Scan summaries are stored with pk = "SCAN". Items expire via TTL (expires_at).
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta

from .models import Finding

SCAN_PK = "SCAN"


class FindingStore:
    def __init__(self, table):
        self.table = table  # boto3 dynamodb Table resource

    def save_findings(
        self, scan_id: str, scanned_at: datetime, findings: list[Finding], retention_days: int
    ) -> list[dict]:
        ts = scanned_at.isoformat(timespec="seconds")
        expires = int((scanned_at + timedelta(days=retention_days)).timestamp())
        items = [
            {
                "pk": f.key,
                "sk": ts,
                "scan_id": scan_id,
                "check_id": f.check_id,
                "resource_type": f.resource_type,
                "resource_id": f.resource_id,
                "region": f.region,
                "severity": f.severity,
                "title": f.title,
                "details": json.dumps(f.details, sort_keys=True, default=str),
                "auto_fixable": f.auto_fixable,
                "status": "OPEN",
                "detected_at": ts,
                "expires_at": expires,
            }
            for f in findings
        ]
        with self.table.batch_writer() as batch:
            for item in items:
                batch.put_item(Item=item)
        return items

    def save_summary(self, scan_id: str, scanned_at: datetime, summary: dict, retention_days: int) -> None:
        self.table.put_item(
            Item={
                "pk": SCAN_PK,
                "sk": scanned_at.isoformat(timespec="seconds"),
                "scan_id": scan_id,
                "summary": json.dumps(summary, sort_keys=True, default=str),
                "expires_at": int((scanned_at + timedelta(days=retention_days)).timestamp()),
            }
        )

    def record_remediation(self, pk: str, sk: str, status: str, remediation: dict, at: datetime) -> None:
        """Attach what the remediator did (or would have done) to the finding."""
        self.table.update_item(
            Key={"pk": pk, "sk": sk},
            UpdateExpression="SET #s = :s, remediation = :r, remediation_at = :t",
            ConditionExpression="attribute_exists(pk)",  # never create orphan items
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={
                ":s": status,
                ":r": json.dumps(remediation, sort_keys=True, default=str),
                ":t": at.isoformat(timespec="seconds"),
            },
        )
