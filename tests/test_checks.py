import pytest
from botocore.exceptions import ClientError

from secscan.checks import ebs_encryption, iam_mfa, s3_public_access, security_groups
from secscan.checks.security_groups import exposed_ports
from secscan.config import is_ignored

IGNORE = [{"Key": "scanner:ignore", "Value": "true"}]
ALL_ON = {k: True for k in s3_public_access.BPA_SETTINGS}


# ---- exclude tag ----


@pytest.mark.parametrize(
    "tags, expected",
    [
        (IGNORE, True),
        ([{"Key": "scanner:ignore", "Value": "TRUE"}], True),
        ({"scanner:ignore": "yes"}, True),
        ([{"Key": "scanner:ignore", "Value": "false"}], False),
        ([{"Key": "Name", "Value": "x"}], False),
        (None, False),
    ],
)
def test_is_ignored(tags, expected):
    assert is_ignored(tags) is expected


# ---- S3 ----


def test_s3_flags_bucket_without_block_public_access(aws, cfg):
    s3 = aws.client("s3")
    s3.create_bucket(Bucket="open-bucket")
    s3.put_public_access_block(
        Bucket="open-bucket",
        PublicAccessBlockConfiguration={k: False for k in s3_public_access.BPA_SETTINGS},
    )
    s3.create_bucket(Bucket="locked-bucket")
    s3.put_public_access_block(Bucket="locked-bucket", PublicAccessBlockConfiguration=ALL_ON)

    result = s3_public_access.run(aws, cfg)

    assert [f.resource_id for f in result.findings] == ["open-bucket"]
    finding = result.findings[0]
    assert finding.severity == "MEDIUM"
    assert finding.auto_fixable is True
    assert set(finding.details["settings_off"]) == set(s3_public_access.BPA_SETTINGS)


def test_s3_public_acl_is_high(aws, cfg):
    s3 = aws.client("s3")
    s3.create_bucket(Bucket="public-acl")
    s3.put_public_access_block(
        Bucket="public-acl", PublicAccessBlockConfiguration={k: False for k in s3_public_access.BPA_SETTINGS}
    )
    s3.put_bucket_acl(Bucket="public-acl", ACL="public-read")

    (finding,) = s3_public_access.run(aws, cfg).findings
    assert finding.severity == "HIGH"
    assert finding.details["publicly_accessible"] is True


def test_s3_ignore_tag_suppresses(aws, cfg):
    s3 = aws.client("s3")
    s3.create_bucket(Bucket="meant-to-be-open")
    s3.put_bucket_tagging(Bucket="meant-to-be-open", Tagging={"TagSet": IGNORE})

    result = s3_public_access.run(aws, cfg)
    assert result.findings == []
    assert result.suppressed == ["meant-to-be-open"]


def test_s3_account_level_block_covers_all_buckets(aws, cfg):
    aws.client("s3").create_bucket(Bucket="any-bucket")
    account = aws.client("sts").get_caller_identity()["Account"]
    aws.client("s3control").put_public_access_block(AccountId=account, PublicAccessBlockConfiguration=ALL_ON)

    assert s3_public_access.run(aws, cfg).findings == []


# ---- Security groups ----


@pytest.mark.parametrize(
    "perm, expected",
    [
        ({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}, [22]),
        ({"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}, [3389]),
        ({"IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}, [22, 3389]),
        ({"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}, [22, 3389]),
        ({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}, []),
        ({"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}, []),
        ({"IpProtocol": "udp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}, []),
    ],
)
def test_exposed_ports(perm, expected):
    assert exposed_ports(perm) == expected


def _open_group(ec2, name, port, tags=None):
    kwargs = {"GroupName": name, "Description": name}
    if tags:
        kwargs["TagSpecifications"] = [{"ResourceType": "security-group", "Tags": tags}]
    group_id = ec2.create_security_group(**kwargs)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=group_id,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
    )
    return group_id


def test_security_group_check(aws, cfg):
    ec2 = aws.client("ec2")
    ssh = _open_group(ec2, "ssh-open", 22)
    _open_group(ec2, "https-open", 443)
    ignored = _open_group(ec2, "bastion", 22, tags=IGNORE)

    result = security_groups.run(aws, cfg)

    assert [f.resource_id for f in result.findings] == [ssh]
    assert result.findings[0].severity == "HIGH"
    assert result.findings[0].auto_fixable is False
    assert result.suppressed == [ignored]


# ---- IAM ----


def test_iam_mfa_check(aws, cfg):
    iam = aws.client("iam")
    iam.create_user(UserName="console-no-mfa")
    iam.create_login_profile(UserName="console-no-mfa", Password="Sup3r-secret-pass!")
    iam.create_user(UserName="api-only")
    iam.create_user(UserName="has-mfa")
    serial = iam.create_virtual_mfa_device(VirtualMFADeviceName="has-mfa")["VirtualMFADevice"]["SerialNumber"]
    iam.enable_mfa_device(
        UserName="has-mfa", SerialNumber=serial, AuthenticationCode1="123456", AuthenticationCode2="654321"
    )
    iam.create_user(UserName="break-glass", Tags=IGNORE)

    result = iam_mfa.run(aws, cfg, sleep=lambda s: None)
    by_user = {f.details["user_name"]: f.severity for f in result.findings}

    assert by_user == {"console-no-mfa": "HIGH", "api-only": "LOW"}
    assert len(result.suppressed) == 1 and result.suppressed[0].endswith("user/break-glass")


class _BlockedIam:
    """Wraps a real IAM client and denies the given calls, like an SCP would."""

    def __init__(self, client, denied):
        self._client, self._denied = client, denied

    def __getattr__(self, name):
        if name in self._denied:

            def deny(*args, **kwargs):
                raise ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, name)

            return deny
        return getattr(self._client, name)


def _session_with_blocked_iam(aws, denied):
    class Session:
        def client(self, service, **kwargs):
            real = aws.client(service, **kwargs)
            return _BlockedIam(real, denied) if service == "iam" else real

    return Session()


def test_iam_falls_back_to_login_profile_without_credential_report(aws, cfg):
    iam = aws.client("iam")
    iam.create_user(UserName="console-no-mfa")
    iam.create_login_profile(UserName="console-no-mfa", Password="Sup3r-secret-pass!")

    session = _session_with_blocked_iam(aws, {"generate_credential_report", "get_credential_report"})
    (finding,) = iam_mfa.run(session, cfg, sleep=lambda s: None).findings
    assert finding.severity == "HIGH"


def test_iam_console_unknown_when_everything_is_blocked(aws, cfg):
    aws.client("iam").create_user(UserName="mystery")

    session = _session_with_blocked_iam(
        aws, {"generate_credential_report", "get_credential_report", "get_login_profile"}
    )
    result = iam_mfa.run(session, cfg, sleep=lambda s: None)
    assert [f.severity for f in result.findings] == ["MEDIUM"]
    assert result.errors == []


# ---- EBS ----


def test_ebs_encryption_check(aws, cfg):
    ec2 = aws.client("ec2")
    plain = ec2.create_volume(AvailabilityZone="us-east-1a", Size=1, Encrypted=False)["VolumeId"]
    ec2.create_volume(AvailabilityZone="us-east-1a", Size=1, Encrypted=True)
    ec2.create_volume(
        AvailabilityZone="us-east-1a",
        Size=1,
        Encrypted=False,
        TagSpecifications=[{"ResourceType": "volume", "Tags": IGNORE}],
    )

    result = ebs_encryption.run(aws, cfg)

    assert [f.resource_id for f in result.findings] == [plain]
    assert result.findings[0].severity == "MEDIUM"
    assert len(result.suppressed) == 1
