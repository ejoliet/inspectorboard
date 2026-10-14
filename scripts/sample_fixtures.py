#!/usr/bin/env python3
"""Shrink a scrubbed fixture dump to a committable sample.

Usage: uv run python scripts/sample_fixtures.py SCRUBBED_DIR OUT_DIR [--findings N]

A full dump is ~100 MB; the committed fixtures must stay small while keeping every
join the model relies on. Keeps N findings, their details, and the coverage and
instance rows they reference, plus the edge cases the model has to handle:
INACTIVE coverage rows and instances missing from coverage entirely.
"""

import argparse
import json
import sys
from pathlib import Path

EXTRA_UNCOVERED_INSTANCES = 2


def _load(directory: Path, name: str, default):
    path = directory / f"{name}.json"
    return json.loads(path.read_text()) if path.exists() else default


def _instance_id(finding: dict) -> str | None:
    for resource in finding.get("resources", []):
        if resource.get("type") == "AWS_EC2_INSTANCE":
            return resource.get("id")
    return None


def _platform(finding: dict) -> str:
    for resource in finding.get("resources", []):
        details = resource.get("details", {}).get("awsEc2Instance", {})
        if details.get("platform"):
            return details["platform"]
    return "UNKNOWN"


def _stratified(findings: list, limit: int) -> list:
    """Round-robin by (platform, severity).

    AMAZON_LINUX_2 and UBUNTU_20_04 are <2% of the fleet's findings, so a head slice
    would leave family detection and the per-family scripts untested.
    """
    buckets: dict[tuple[str, str], list] = {}
    for finding in findings:
        buckets.setdefault((_platform(finding), finding.get("severity", "")), []).append(finding)

    picked, queues = [], [iter(group) for _, group in sorted(buckets.items())]
    while queues and len(picked) < limit:
        for queue in list(queues):
            finding = next(queue, None)
            if finding is None:
                queues.remove(queue)
                continue
            picked.append(finding)
            if len(picked) >= limit:
                break
    return picked


def sample(source: Path, limit: int) -> dict:
    findings = _stratified(_load(source, "findings", []), limit)
    arns = {f["findingArn"] for f in findings}
    instance_ids = {_instance_id(f) for f in findings} - {None}

    coverage = _load(source, "coverage", [])
    covered_ids = {row.get("resourceId") for row in coverage}
    # Keep every non-ACTIVE row: the unscanned lane (F4) has no other source of truth.
    kept_coverage = [
        row
        for row in coverage
        if row.get("resourceId") in instance_ids
        or row.get("scanStatus", {}).get("statusCode") != "ACTIVE"
    ]
    kept_coverage_ids = {row.get("resourceId") for row in kept_coverage}

    instances = _load(source, "instances", [])
    uncovered = [i for i in instances if i.get("InstanceId") not in covered_ids]
    kept_instances = [
        i
        for i in instances
        if i.get("InstanceId") in instance_ids or i.get("InstanceId") in kept_coverage_ids
    ]
    # NOT_IN_COVERAGE is only reachable when an instance has no coverage row at all.
    for instance in uncovered[:EXTRA_UNCOVERED_INSTANCES]:
        if instance not in kept_instances:
            kept_instances.append(instance)

    return {
        "findings": findings,
        "findingDetails": [
            d for d in _load(source, "findingDetails", []) if d["findingArn"] in arns
        ],
        "coverage": kept_coverage,
        "instances": kept_instances,
        "closedFindings": _load(source, "closedFindings", [])[:limit],
        "associationId": _load(source, "associationId", None),
        "meta": _load(source, "meta", {}),
    }


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--findings", type=int, default=200)
    args = parser.parse_args(argv)

    args.out.mkdir(parents=True, exist_ok=True)
    for name, payload in sample(args.source, args.findings).items():
        path = args.out / f"{name}.json"
        path.write_text(json.dumps(payload, indent=2, sort_keys=True))
        print(f"{path}: {path.stat().st_size // 1024} KB")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
