import os

import boto3
import pytest

from inspectorboard.aws import SERVICES, api_limit, make_clients, make_session
from inspectorboard.errors import NoCredentialsError, RegionUnsetError


def test_session_forces_imdsv2_and_uses_the_default_chain(monkeypatch):
    monkeypatch.delenv("AWS_EC2_METADATA_V1_DISABLED", raising=False)

    session = make_session(region="us-east-1")

    assert os.environ["AWS_EC2_METADATA_V1_DISABLED"] == "true"
    assert session.region_name == "us-east-1"


def test_missing_region_is_exit_2(monkeypatch):
    for name in ("AWS_REGION", "AWS_DEFAULT_REGION"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", "/nonexistent/config")  # ignore the operator's ~/.aws

    with pytest.raises(RegionUnsetError) as excinfo:
        make_session(region=None)

    assert excinfo.value.exit_code == 2


def test_missing_credentials_is_exit_3(monkeypatch):
    monkeypatch.delenv("AWS_ACCESS_KEY_ID")
    monkeypatch.delenv("AWS_SECRET_ACCESS_KEY")
    monkeypatch.setattr(boto3.Session, "get_credentials", lambda self: None)

    with pytest.raises(NoCredentialsError) as excinfo:
        make_session(profile=None, region="us-east-1")

    assert excinfo.value.exit_code == 3
    assert "aws sso login" in str(excinfo.value)


def test_clients_use_adaptive_retries():
    clients = make_clients(boto3.Session(region_name="us-east-1"))

    assert set(clients) == set(SERVICES)
    for client in clients.values():
        retries = client.meta.config.retries
        assert retries["mode"] == "adaptive"
        assert retries["total_max_attempts"] == 11  # max_attempts=10 retries + the first call


def test_api_limits_come_from_the_botocore_model():
    assert api_limit("inspector2", "ListFindings", "maxResults", "max", 1) == 100
    assert api_limit("inspector2", "BatchGetFindingDetails", "findingArns", "max", 1) == 10
