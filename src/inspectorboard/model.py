"""Raw AWS payloads -> report.json. All grouping and ranking lives here, never in JS."""

from .collect import SEVERITY_ORDER
from .remediation.families import family
from .remediation.script import build_script, reboot_likely, rescan_commands

SCHEMA = 1

_RANK = {severity: index for index, severity in enumerate(SEVERITY_ORDER)}


def _worst(severities) -> str | None:
    known = [s for s in severities if s in _RANK]
    return min(known, key=lambda s: _RANK[s]) if known else None


def _ec2_resource(finding: dict) -> dict:
    for resource in finding.get("resources", []):
        if resource.get("type") == "AWS_EC2_INSTANCE":
            return resource
    return {}


def _installed_version(package: dict) -> str:
    epoch, version, release = package.get("epoch"), package.get("version"), package.get("release")
    base = f"{version}-{release}" if release else str(version)
    return f"{epoch}:{base}" if epoch else base


def _cvss(finding: dict) -> dict | None:
    scores = finding.get("packageVulnerabilityDetails", {}).get("cvss") or []
    if not scores:
        return None
    chosen = next((s for s in scores if s.get("source") == "NVD"), scores[0])
    return {
        "score": chosen.get("baseScore"),
        "vector": chosen.get("scoringVector"),
        "source": chosen.get("source"),
        "version": chosen.get("version"),
    }


def finding_rows(findings: list, details_by_arn: dict) -> list[dict]:
    """One row per instance + vulnerability + package (AGENTS invariant 9)."""
    rows = []
    for finding in findings:
        resource = _ec2_resource(finding)
        instance_id = resource.get("id")
        if not instance_id:
            continue
        vulnerability = finding.get("packageVulnerabilityDetails", {})
        vuln_id = vulnerability.get("vulnerabilityId")
        detail = details_by_arn.get(finding.get("findingArn"), {})
        for package in vulnerability.get("vulnerablePackages", []) or [{}]:
            name = package.get("name")
            rows.append(
                {
                    "key": f"{instance_id}|{vuln_id}|{name}",
                    "arn": finding.get("findingArn"),
                    "instanceId": instance_id,
                    "vulnId": vuln_id,
                    "title": finding.get("title"),
                    "severity": finding.get("severity"),
                    "inspectorScore": finding.get("inspectorScore"),
                    "cvss": _cvss(finding),
                    "epss": detail.get("epssScore"),
                    "kev": "cisaData" in detail,
                    "exploitAvailable": finding.get("exploitAvailable"),
                    "fixAvailable": finding.get("fixAvailable"),
                    "firstObservedAt": finding.get("firstObservedAt"),
                    "lastObservedAt": finding.get("lastObservedAt"),
                    "packages": [
                        {
                            "name": name,
                            "installed": _installed_version(package),
                            "fixedIn": package.get("fixedInVersion"),
                            "manager": package.get("packageManager"),
                            "arch": package.get("arch"),
                        }
                    ],
                    "remediationText": (finding.get("remediation") or {})
                    .get("recommendation", {})
                    .get("text"),
                    "sourceUrl": vulnerability.get("sourceUrl"),
                    "refs": detail.get("referenceUrls") or vulnerability.get("referenceUrls") or [],
                    "accepted": None,
                }
            )
    return rows


def _instance_metadata(findings: list, ec2_instances: list) -> dict:
    """Name, state and AMI come from describe_instances; platform only from findings."""
    metadata = {}
    for instance in ec2_instances:
        instance_id = instance.get("InstanceId")
        tags = {t.get("Key"): t.get("Value") for t in instance.get("Tags", [])}
        metadata[instance_id] = {
            "id": instance_id,
            "name": tags.get("Name"),
            "state": instance.get("State", {}).get("Name"),
            "amiId": instance.get("ImageId"),
            "platform": None,
        }
    for finding in findings:
        resource = _ec2_resource(finding)
        instance_id = resource.get("id")
        if not instance_id:
            continue
        entry = metadata.setdefault(
            instance_id, {"id": instance_id, "name": None, "state": None, "amiId": None}
        )
        ec2 = resource.get("details", {}).get("awsEc2Instance", {})
        entry["platform"] = entry.get("platform") or ec2.get("platform")
        entry["amiId"] = entry.get("amiId") or ec2.get("imageId")
    return metadata


def _coverage_by_id(coverage: list) -> dict:
    return {row.get("resourceId"): row for row in coverage or []}


def build_instances(
    rows: list, metadata: dict, coverage: dict, generated_at: str, association_id: str | None = None
) -> list[dict]:
    by_instance: dict[str, list] = {}
    for row in rows:
        by_instance.setdefault(row["instanceId"], []).append(row)

    instances = []
    for instance_id, instance_rows in by_instance.items():
        reboot, reboot_packages = reboot_likely(
            package["name"] for row in instance_rows for package in row["packages"]
        )
        meta = metadata.get(instance_id, {"id": instance_id, "name": None, "state": None})
        scan = coverage.get(instance_id, {})
        counts: dict[str, int] = {}
        for row in instance_rows:
            counts[row["severity"]] = counts.get(row["severity"], 0) + 1
        fixable = sum(1 for row in instance_rows if row["fixAvailable"] == "YES")
        instances.append(
            {
                "id": instance_id,
                "name": meta.get("name"),
                "state": meta.get("state"),
                "platform": meta.get("platform"),
                "family": family(meta.get("platform")),
                "amiId": meta.get("amiId"),
                "scan": {
                    "status": scan.get("scanStatus", {}).get("statusCode"),
                    "reason": scan.get("scanStatus", {}).get("reason"),
                    "mode": scan.get("scanMode"),
                    "lastScannedAt": scan.get("lastScannedAt"),
                },
                "maxSeverity": _worst(counts),
                "counts": {s: counts[s] for s in SEVERITY_ORDER if s in counts},
                "kev": any(row["kev"] for row in instance_rows),
                "fixPct": round(fixable / len(instance_rows), 4),
                "rebootLikely": reboot,
                "rebootPackages": reboot_packages,
                "findingKeys": [row["key"] for row in instance_rows],
                "script": None,  # filled below: build_script needs the finished instance
                "rescanCommands": rescan_commands(instance_id, association_id),
            }
        )
        instances[-1]["script"] = build_script(instances[-1], instance_rows, generated_at)
    return sorted(instances, key=_instance_sort_key)


def _instance_sort_key(instance: dict):
    """F1: severity group, then critical count, high count, KEV, name."""
    counts = instance["counts"]
    return (
        _RANK.get(instance["maxSeverity"], len(SEVERITY_ORDER)),
        -counts.get("CRITICAL", 0),
        -counts.get("HIGH", 0),
        not instance["kev"],
        instance["name"] or instance["id"],
    )


def package_ranking(rows: list, instances: list) -> list[dict]:
    """F5: fix one package, close N findings — per family, since the command differs."""
    family_by_id = {instance["id"]: instance["family"] for instance in instances}
    groups: dict[tuple[str, str], dict] = {}
    for row in rows:
        name = row["packages"][0]["name"]
        key = (name, family_by_id.get(row["instanceId"], "other"))
        group = groups.setdefault(
            key, {"package": name, "family": key[1], "findings": 0, "instances": set(), "sev": []}
        )
        group["findings"] += 1
        group["instances"].add(row["instanceId"])
        group["sev"].append(row["severity"])

    ranked = [
        {
            "package": group["package"],
            "family": group["family"],
            "findings": group["findings"],
            "instances": len(group["instances"]),
            "maxSeverity": _worst(group["sev"]),
        }
        for group in groups.values()
    ]
    ranked.sort(key=lambda g: (-g["findings"], _RANK.get(g["maxSeverity"], 99), g["package"]))
    return ranked


def ami_groups(rows: list, instances: list) -> list[dict]:
    """F11: same AMI and same vulnerable package set collapse into one group."""
    packages_by_instance: dict[str, set] = {}
    for row in rows:
        packages_by_instance.setdefault(row["instanceId"], set()).add(row["packages"][0]["name"])

    groups: dict[tuple, list] = {}
    for instance in instances:
        signature = (instance["amiId"], frozenset(packages_by_instance.get(instance["id"], ())))
        groups.setdefault(signature, []).append(instance["id"])

    return [
        {
            "id": f"g{index}",
            "amiId": ami_id,
            "instances": sorted(members),
            "packages": sorted(packages),
        }
        for index, ((ami_id, packages), members) in enumerate(sorted(groups.items(), key=str), 1)
        if len(members) > 1
    ]


def unscanned(metadata: dict, coverage: dict, instance_ids: set) -> list[dict]:
    """F4: in describe_instances but missing from coverage, or coverage is not ACTIVE."""
    out = []
    for instance_id, meta in metadata.items():
        if meta.get("state") == "terminated":
            continue
        row = coverage.get(instance_id)
        if row is None:
            if meta.get("state") is None:
                continue  # known only from a finding; describe_instances never saw it
            out.append({"id": instance_id, "name": meta.get("name"), "reason": "NOT_IN_COVERAGE"})
        elif row.get("scanStatus", {}).get("statusCode") != "ACTIVE":
            out.append(
                {
                    "id": instance_id,
                    "name": meta.get("name"),
                    "reason": row.get("scanStatus", {}).get("reason") or "INACTIVE",
                }
            )
    return sorted(out, key=lambda row: row["name"] or row["id"])


def build_report(collected: dict) -> dict:
    """Assemble report.json from a collect() result. State is merged by state.apply()."""
    raw = collected["raw"]
    details_by_arn = {d["findingArn"]: d for d in raw.get("findingDetails") or []}
    coverage = _coverage_by_id(raw.get("coverage"))
    metadata = _instance_metadata(raw["findings"], raw.get("instances") or [])

    rows = finding_rows(raw["findings"], details_by_arn)
    instances = build_instances(
        rows, metadata, coverage, collected["generatedAt"], raw.get("associationId")
    )
    instance_ids = {instance["id"] for instance in instances}

    return {
        "schema": SCHEMA,
        "generatedAt": collected["generatedAt"],
        "account": collected["account"],
        "region": collected["region"],
        "status": collected["status"],
        "severityOrder": SEVERITY_ORDER,
        "instances": instances,
        "findings": rows,
        "packageRanking": package_ranking(rows, instances),
        "amiGroups": ami_groups(rows, instances),
        "unscanned": unscanned(metadata, coverage, instance_ids),
        "resolvedSinceLastRun": {"since": None, "count": 0, "items": []},
        "rescan": {
            "associationId": raw.get("associationId"),
            "agentBasedEta": "PT30M",
            "agentlessEta": "P1D",
        },
    }
