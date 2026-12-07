import os

import boto3
import pytest
from moto import mock_aws

from secscan.config import Config
from secscan.store import FindingStore

REGION = "us-east-1"


@pytest.fixture(autouse=True)
def fake_aws_credentials(monkeypatch):
    # Tests must never reach a real account
    for key, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_SESSION_TOKEN": "testing",
        "AWS_DEFAULT_REGION": REGION,
        "AWS_REGION": REGION,
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("AWS_PROFILE", raising=False)


@pytest.fixture
def aws():
    with mock_aws():
        yield boto3.Session(region_name=REGION)


@pytest.fixture
def cfg():
    return Config(
        table_name="findings",
        topic_arn="",
        remediator_function="remediator",
        dry_run=False,
        regions=(REGION,),
    )


@pytest.fixture
def store(aws):
    table = aws.resource("dynamodb").create_table(
        TableName="findings",
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
        AttributeDefinitions=[
            {"AttributeName": "pk", "AttributeType": "S"},
            {"AttributeName": "sk", "AttributeType": "S"},
        ],
        BillingMode="PAY_PER_REQUEST",
    )
    return FindingStore(table)


def pytest_configure():
    os.environ.setdefault("AWS_DEFAULT_REGION", REGION)
