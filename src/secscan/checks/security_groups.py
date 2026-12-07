"""Security groups that allow SSH (22) or RDP (3389) from anywhere. Alert only.

Not auto-fixed on purpose: removing a rule can lock people out of a server, and the right
replacement CIDR (office IP, VPN range) is a human decision.
"""

from __future__ import annotations

from botocore.exceptions import ClientError

from ..config import is_ignored
from ..models import HIGH, CheckResult, Finding

CHECK_ID = "SG_OPEN_ADMIN_PORTS"
RISKY_PORTS = {22: "SSH", 3389: "RDP"}


def exposed_ports(permission: dict) -> list[int]:
    """Risky ports this one ingress rule opens to 0.0.0.0/0 or ::/0."""
    open_to_world = any(r.get("CidrIp") == "0.0.0.0/0" for r in permission.get("IpRanges", [])) or any(
        r.get("CidrIpv6") == "::/0" for r in permission.get("Ipv6Ranges", [])
    )
    if not open_to_world:
        return []

    protocol = str(permission.get("IpProtocol", ""))
    if protocol == "-1":  # all traffic
        return sorted(RISKY_PORTS)
    if protocol not in ("tcp", "6"):
        return []

    low, high = permission.get("FromPort", 0), permission.get("ToPort", 65535)
    return [p for p in sorted(RISKY_PORTS) if low <= p <= high]


def run(session, cfg) -> CheckResult:
    result = CheckResult()
    for region in cfg.regions:
        try:
            ec2 = session.client("ec2", region_name=region)
            for page in ec2.get_paginator("describe_security_groups").paginate():
                for group in page["SecurityGroups"]:
                    group_id = group["GroupId"]
                    ports = sorted({p for perm in group.get("IpPermissions", []) for p in exposed_ports(perm)})
                    if not ports:
                        continue
                    if is_ignored(group.get("Tags"), cfg.ignore_tag_key):
                        result.suppressed.append(group_id)
                        continue
                    names = ", ".join(f"{RISKY_PORTS[p]} ({p})" for p in ports)
                    result.findings.append(
                        Finding(
                            check_id=CHECK_ID,
                            resource_type="AWS::EC2::SecurityGroup",
                            resource_id=group_id,
                            region=region,
                            severity=HIGH,
                            title=f"Security group {group_id} ({group.get('GroupName')}) allows {names} from anywhere",
                            details={
                                "group_name": group.get("GroupName"),
                                "vpc_id": group.get("VpcId"),
                                "open_ports": ports,
                            },
                        )
                    )
        except ClientError as err:
            result.errors.append(f"{CHECK_ID} {region}: {err.response.get('Error', {}).get('Code', err)}")
    return result
