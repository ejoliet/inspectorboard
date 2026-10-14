"""AWS collection. See .claude/skills/inspector-collector/SKILL.md for the call sequence."""

import itertools
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from botocore.exceptions import ClientError

from .aws import WORKERS, api_limit
from .errors import AccessDeniedError, InspectorNotEnabledError

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "UNTRIAGED"]

# Emmanuel patches CRITICAL/HIGH only; MEDIUM and below are noise he does not action.
DEFAULT_SEVERITIES = ["CRITICAL", "HIGH"]

INVENTORY_ASSOCIATION_PREFIX = "InspectorInventoryCollection"

MAX_WORKERS = WORKERS

_DENIED = {"AccessDeniedException", "AccessDenied", "UnauthorizedException"}


def _log(message: str) -> None:
    """Progress to stderr: collection is minutes long and otherwise looks hung."""
    print(message, file=sys.stderr, flush=True)


def _eq(value: str) -> dict:
    return {"comparison": "EQUALS", "value": value}


def _ec2_filter(status: str, severity: str | None = None) -> dict:
    # AIDEV-NOTE: invariant 2 — EC2 package vulnerabilities only, filtered server-side.
    criteria = {
        "resourceType": [_eq("AWS_EC2_INSTANCE")],
        "findingStatus": [_eq(status)],
        "findingType": [_eq("PACKAGE_VULNERABILITY")],
    }
    if severity is not None:
        criteria["severity"] = [_eq(severity)]
    return criteria


def _is_denied(exc: ClientError) -> bool:
    return exc.response.get("Error", {}).get("Code") in _DENIED


def _pages(client, operation: str, key: str, limit: int | None = None, **kwargs) -> list:
    if limit is not None:
        kwargs["PaginationConfig"] = {"MaxItems": limit}
    out = []
    for page in client.get_paginator(operation).paginate(**kwargs):
        out.extend(page.get(key, []))
    return out


def _chunks(items: list, size: int):
    for i in range(0, len(items), size):
        yield items[i : i + size]


def account_id(clients) -> str:
    return clients["sts"].get_caller_identity()["Account"]


def check_scanning_enabled(clients, account: str) -> str:
    """Raise InspectorNotEnabledError (exit 4) unless EC2 scanning is ENABLED."""
    try:
        resp = clients["inspector2"].batch_get_account_status(accountIds=[account])
    except ClientError as exc:
        if _is_denied(exc):
            raise AccessDeniedError("inspector2:BatchGetAccountStatus") from exc
        raise
    accounts = resp.get("accounts", [])
    status = "UNKNOWN"
    if accounts:
        status = accounts[0].get("resourceState", {}).get("ec2", {}).get("status", "UNKNOWN")
    if status != "ENABLED":
        raise InspectorNotEnabledError(status)
    return status


def _active_findings(clients, severities: list[str], limit: int | None = None) -> list:
    """One paginator per severity so pages fetch in parallel."""
    page_size = api_limit("inspector2", "ListFindings", "maxResults", "max", 100)

    def one(severity: str) -> list:
        return _pages(
            clients["inspector2"],
            "list_findings",
            "findings",
            limit=limit,
            filterCriteria=_ec2_filter("ACTIVE", severity),
            maxResults=page_size,
        )

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        findings = [f for batch in pool.map(one, severities) for f in batch]
    return findings[:limit] if limit is not None else findings


def _closed_findings(clients, since: datetime) -> list:
    criteria = _ec2_filter("CLOSED")
    criteria["updatedAt"] = [{"startInclusive": since, "endInclusive": datetime.now(UTC)}]
    return _pages(
        clients["inspector2"],
        "list_findings",
        "findings",
        filterCriteria=criteria,
        maxResults=api_limit("inspector2", "ListFindings", "maxResults", "max", 100),
    )


def _suppressed_count(clients, limit: int | None = None) -> int:
    return len(
        _pages(
            clients["inspector2"],
            "list_findings",
            "findings",
            limit=limit,
            filterCriteria=_ec2_filter("SUPPRESSED"),
            maxResults=api_limit("inspector2", "ListFindings", "maxResults", "max", 100),
        )
    )


def _coverage(clients) -> list:
    return _pages(
        clients["inspector2"],
        "list_coverage",
        "coveredResources",
        filterCriteria={"resourceType": [{"comparison": "EQUALS", "value": "AWS_EC2_INSTANCE"}]},
        maxResults=api_limit("inspector2", "ListCoverage", "maxResults", "max", 200),
    )


def _instances(clients) -> list:
    out = []
    for reservation in _pages(clients["ec2"], "describe_instances", "Reservations"):
        for instance in reservation.get("Instances", []):
            if instance.get("State", {}).get("Name") != "terminated":
                out.append(instance)
    return out


def _inventory_association_id(clients) -> str | None:
    for assoc in _pages(clients["ssm"], "list_associations", "Associations"):
        if (assoc.get("AssociationName") or "").startswith(INVENTORY_ASSOCIATION_PREFIX):
            return assoc.get("AssociationId")
    return None


def _finding_details(clients, arns: list[str]) -> list:
    size = api_limit("inspector2", "BatchGetFindingDetails", "findingArns", "max", 10)
    _log(f"batch_get_finding_details: {len(arns)} findings in chunks of {size}")

    total = -(-len(arns) // size)  # ceil
    done = itertools.count(1)

    def one(chunk: list[str]) -> list:
        details = clients["inspector2"].batch_get_finding_details(findingArns=chunk)
        number = next(done)
        if number % 100 == 0 or number == total:
            _log(f"  details {number}/{total} chunks")
        return details.get("findingDetails", [])

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        return [d for batch in pool.map(one, _chunks(arns, size)) for d in batch]


def collect(
    clients,
    since: datetime | None = None,
    limit: int | None = None,
    severities: list[str] | None = None,
) -> dict:
    """Collect raw AWS responses for one account and region.

    `severities` defaults to DEFAULT_SEVERITIES; `limit` caps the ACTIVE findings
    fetched — both narrow the data, so both are recorded in `status`.
    Phase 0 returns raw payloads; joins and the model land in Phase 1.
    """
    severities = list(severities or DEFAULT_SEVERITIES)
    account = account_id(clients)
    region = clients["inspector2"].meta.region_name
    _log(f"account {account} region {region}")
    scanning = check_scanning_enabled(clients, account)
    _log(f"inspector ec2 scanning: {scanning}")

    partial: list[str] = []

    def optional(name: str, fn, *args):
        """Optional calls degrade to a banner (exit 6); they never fail the run."""
        try:
            return fn(*args)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "ClientError")
            partial.append(f"{name}: {code}")
            return None

    _log(f"list_findings: ACTIVE, one paginator per severity ({', '.join(severities)})")
    try:
        findings = _active_findings(clients, severities, limit)
    except ClientError as exc:
        if _is_denied(exc):
            raise AccessDeniedError("inspector2:ListFindings") from exc
        raise
    _log(f"{len(findings)} active EC2 package-vulnerability findings")

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        jobs = {
            "coverage": pool.submit(optional, "inspector2:ListCoverage", _coverage, clients),
            "instances": pool.submit(optional, "ec2:DescribeInstances", _instances, clients),
            "associationId": pool.submit(
                optional, "ssm:ListAssociations", _inventory_association_id, clients
            ),
            "suppressedCount": pool.submit(
                optional, "inspector2:ListFindings(SUPPRESSED)", _suppressed_count, clients, limit
            ),
            "findingDetails": pool.submit(
                optional,
                "inspector2:BatchGetFindingDetails",
                _finding_details,
                clients,
                [f["findingArn"] for f in findings],
            ),
        }
        if since is not None:
            jobs["closedFindings"] = pool.submit(
                optional, "inspector2:ListFindings(CLOSED)", _closed_findings, clients, since
            )
        raw = {name: job.result() for name, job in jobs.items()}

    raw["findings"] = findings
    raw.setdefault("closedFindings", [])

    return {
        "account": account,
        "region": region,
        "generatedAt": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "status": {
            "ec2Scanning": scanning,
            "partial": partial,
            "suppressedCount": raw.pop("suppressedCount") or 0,
            # AIDEV-NOTE: invariant 4 — a narrowed run must never be read as a complete picture.
            "sampleLimit": limit,
            "severities": severities,
        },
        "raw": raw,
    }


def dump_fixtures(result: dict, directory: str | Path) -> list[Path]:
    """Write raw responses as JSON. Output is unscrubbed: never commit it."""
    out_dir = Path(directory)
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    payloads = dict(result["raw"])
    payloads["meta"] = {k: v for k, v in result.items() if k != "raw"}
    for name, payload in payloads.items():
        path = out_dir / f"{name}.json"
        path.write_text(json.dumps(payload, indent=2, default=str))
        path.chmod(0o600)
        written.append(path)
    return written
