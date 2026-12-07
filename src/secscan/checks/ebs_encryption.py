"""Unencrypted EBS volumes. Alert only.

A volume can't be encrypted in place: the fix is snapshot -> encrypted copy -> new volume
-> swap, with downtime. That is a planned change, not something to automate blindly.
"""

from __future__ import annotations

from botocore.exceptions import ClientError

from ..config import is_ignored
from ..models import MEDIUM, CheckResult, Finding

CHECK_ID = "EBS_UNENCRYPTED"


def run(session, cfg) -> CheckResult:
    result = CheckResult()
    for region in cfg.regions:
        try:
            ec2 = session.client("ec2", region_name=region)
            pages = ec2.get_paginator("describe_volumes").paginate(Filters=[{"Name": "encrypted", "Values": ["false"]}])
            for page in pages:
                for volume in page["Volumes"]:
                    if volume.get("Encrypted"):
                        continue
                    volume_id = volume["VolumeId"]
                    if is_ignored(volume.get("Tags"), cfg.ignore_tag_key):
                        result.suppressed.append(volume_id)
                        continue
                    attached = [a["InstanceId"] for a in volume.get("Attachments", []) if "InstanceId" in a]
                    result.findings.append(
                        Finding(
                            check_id=CHECK_ID,
                            resource_type="AWS::EC2::Volume",
                            resource_id=volume_id,
                            region=region,
                            severity=MEDIUM,
                            title=f"EBS volume {volume_id} ({volume.get('Size')} GiB) is not encrypted",
                            details={
                                "size_gib": volume.get("Size"),
                                "volume_type": volume.get("VolumeType"),
                                "state": volume.get("State"),
                                "attached_to": attached,
                            },
                        )
                    )
        except ClientError as err:
            result.errors.append(f"{CHECK_ID} {region}: {err.response.get('Error', {}).get('Code', err)}")
    return result
