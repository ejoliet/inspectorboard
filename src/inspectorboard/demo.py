"""Synthetic report for layout and budget checks. No AWS, deterministic seed."""

import random
from datetime import UTC, datetime, timedelta

from .model import build_report

PLATFORMS = [
    ("AMAZON_LINUX_2023", 60),
    ("AMAZON_LINUX_2", 20),
    ("UBUNTU_20_04", 15),
    ("WINDOWS_SERVER_2019", 5),
]
PACKAGES = [
    ("openssl-libs", "1:3.0.8-1", "1:3.0.8-2"),
    ("glibc", "2.34-100", "2.34-117"),
    ("kernel", "6.1.66-91", "6.1.72-96"),
    ("curl", "8.3.0-1", "8.5.0-1"),
    ("python3", "3.9.16-1", "3.9.18-1"),
    ("sudo", "1.9.5-1", "1.9.15-1"),
    ("libxml2", "2.9.13-1", "2.9.14-1"),
]
# mirrors the collector default: a real report holds CRITICAL/HIGH only
SEVERITIES = ["CRITICAL", "HIGH"]
ROLES = ["web", "api", "worker", "db", "jenkins", "bastion"]


def _stamp(now, hours):
    return (now - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


def build(instances: int = 50, seed: int = 7) -> dict:
    rng = random.Random(seed)
    now = datetime.now(UTC)
    platforms = [p for p, weight in PLATFORMS for _ in range(weight)]
    amis = [f"ami-{i:017x}" for i in range(4)]

    findings, ec2, coverage = [], [], []
    for index in range(instances):
        instance_id = f"i-{index:017x}"
        platform = rng.choice(platforms)
        ec2.append({
            "InstanceId": instance_id,
            "ImageId": rng.choice(amis),
            "State": {"Name": rng.choice(["running"] * 9 + ["stopped"])},
            "Tags": [{"Key": "Name", "Value": f"{rng.choice(ROLES)}-{index:02d}"}],
        })
        # a few instances have no coverage row at all (F4 unscanned strip)
        if index % 17 != 5:
            coverage.append({
                "resourceId": instance_id,
                "scanStatus": {
                    "statusCode": "ACTIVE" if index % 23 else "INACTIVE",
                    "reason": None if index % 23 else "EC2_INSTANCE_STOPPED",
                },
                "scanMode": "EC2_SSM_AGENT_BASED",
                "lastScannedAt": _stamp(now, rng.randint(1, 60)),
            })
        for count in range(rng.randint(3, 30)):
            name, installed, fixed = rng.choice(PACKAGES)
            severity = rng.choices(SEVERITIES, weights=[20, 80])[0]
            has_fix = rng.random() > 0.08
            findings.append({
                "findingArn": (
                    f"arn:aws:inspector2:us-east-1:123456789012:finding/{index:04d}{count:04d}"
                ),
                "severity": severity,
                "title": f"{name} vulnerability",
                "inspectorScore": round(rng.uniform(3, 9.8), 1),
                "fixAvailable": "YES" if has_fix else "NO",
                "exploitAvailable": "YES" if rng.random() < 0.1 else "NO",
                "firstObservedAt": _stamp(now, rng.randint(100, 4000)),
                "lastObservedAt": _stamp(now, rng.randint(1, 60)),
                "remediation": {"recommendation": {"text": f"Update {name} to a fixed version."}},
                "resources": [{
                    "type": "AWS_EC2_INSTANCE",
                    "id": instance_id,
                    "details": {
                        "awsEc2Instance": {"platform": platform, "imageId": ec2[-1]["ImageId"]}
                    },
                }],
                "packageVulnerabilityDetails": {
                    "vulnerabilityId": f"CVE-2026-{rng.randint(1000, 9999)}",
                    "sourceUrl": "https://example.com/advisory",
                    "vulnerablePackages": [{
                        "name": name,
                        "version": installed.split("-")[0],
                        "release": installed.split("-")[-1],
                        "fixedInVersion": fixed if has_fix else None,
                        "packageManager": "OS",
                        "arch": "x86_64",
                    }],
                },
            })

    collected = {
        "account": "123456789012",
        "region": "us-east-1",
        "generatedAt": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "status": {
            "ec2Scanning": "ENABLED",
            "partial": [],
            "severities": SEVERITIES,
            "sampleLimit": None,
        },
        "raw": {
            "findings": findings,
            "findingDetails": [],
            "coverage": coverage,
            "instances": ec2,
            "associationId": "demo-association-id",
            "closedFindings": [],
        },
    }
    report = build_report(collected)

    # one instance per mark status, so every lifecycle label is visible (F6)
    statuses = [
        "verified",
        "awaiting_rescan",
        "still_open_reboot",
        "still_open_not_upgraded",
        "working",
    ]
    for instance, status in zip(report["instances"], statuses, strict=False):
        value = "working" if status == "working" else "remediated"
        instance["mark"] = {"value": value, "markedAt": _stamp(now, 12), "status": status}
    report["resolvedSinceLastRun"] = {"since": _stamp(now, 24), "count": 7, "items": []}
    return report
