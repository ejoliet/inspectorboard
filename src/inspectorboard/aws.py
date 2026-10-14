"""Session and client factory. See .claude/skills/inspector-collector/SKILL.md."""

import os

import boto3
from botocore.config import Config

from .errors import NoCredentialsError, RegionUnsetError

SERVICES = ("sts", "inspector2", "ec2", "ssm")

# AIDEV-NOTE: collection is network-bound (measured 2026-10-13: 49k findings, real 10m51s,
# user 0m51s). BatchGetFindingDetails takes 10 ARNs per call, so throughput is call concurrency.
# Tune with INSPECTORBOARD_WORKERS; adaptive retries absorb the throttling that follows.
WORKERS = int(os.environ.get("INSPECTORBOARD_WORKERS", "32"))

CONFIG = Config(
    retries={"mode": "adaptive", "max_attempts": 10}, max_pool_connections=WORKERS * 2
)


def make_session(profile: str | None = None, region: str | None = None) -> boto3.Session:
    # AIDEV-NOTE: invariant 1 — default chain only, IMDSv2 only. Must be set before Session().
    os.environ.setdefault("AWS_EC2_METADATA_V1_DISABLED", "true")
    session = boto3.Session(profile_name=profile, region_name=region)
    if session.region_name is None:
        raise RegionUnsetError
    if session.get_credentials() is None:
        raise NoCredentialsError(profile)
    return session


def make_clients(session: boto3.Session) -> dict:
    """Clients are thread-safe, sessions are not: build them all here, share with workers."""
    return {name: session.client(name, config=CONFIG) for name in SERVICES}


def api_limit(service: str, operation: str, member: str, key: str, default: int) -> int:
    """Read a shape limit from the local botocore model instead of hardcoding an API maximum."""
    import botocore.session

    model = botocore.session.get_session().get_service_model(service)
    meta = model.operation_model(operation).input_shape.members[member].metadata
    value = meta.get(key)
    return int(value) if value else default
