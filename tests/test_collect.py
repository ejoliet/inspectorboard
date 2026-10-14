from datetime import UTC, datetime

import pytest

from inspectorboard.collect import (
    DEFAULT_SEVERITIES,
    SEVERITY_ORDER,
    _ec2_filter,
    collect,
    dump_fixtures,
)
from inspectorboard.errors import AccessDeniedError, InspectorNotEnabledError

ACCOUNT = "123456789012"
NOW = datetime(2026, 10, 13, 12, 0, 0, tzinfo=UTC)


def finding(index: int, severity: str = "CRITICAL") -> dict:
    return {
        "awsAccountId": ACCOUNT,
        "findingArn": f"arn:aws:inspector2:us-east-1:{ACCOUNT}:finding/{index:032d}",
        "description": "openssl flaw",
        "firstObservedAt": NOW,
        "lastObservedAt": NOW,
        "remediation": {"recommendation": {"text": "dnf update openssl"}},
        "severity": severity,
        "status": "ACTIVE",
        "type": "PACKAGE_VULNERABILITY",
        "resources": [{"id": f"i-{index:017d}", "type": "AWS_EC2_INSTANCE"}],
    }


def queue_account_status(stubs, status="ENABLED"):
    stubs["inspector2"].add_response(
        "batch_get_account_status",
        {
            "accounts": [
                {
                    "accountId": ACCOUNT,
                    "state": {"status": "ENABLED", "errorCode": "NONE", "errorMessage": "n/a"},
                    "resourceState": {
                        "ec2": {"status": status, "errorCode": "NONE", "errorMessage": "n/a"},
                        "ecr": {"status": "DISABLED", "errorCode": "NONE", "errorMessage": "n/a"},
                    },
                }
            ]
        },
        {"accountIds": [ACCOUNT]},
    )


def queue_identity(stubs):
    stubs["sts"].add_response(
        "get_caller_identity",
        {"Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:role/ops", "UserId": "AIDA"},
        {},
    )


def queue_active_findings(stubs, per_severity=None, severities=DEFAULT_SEVERITIES):
    per_severity = per_severity or {}
    for severity in severities:
        stubs["inspector2"].add_response(
            "list_findings",
            {"findings": per_severity.get(severity, [])},
            {"filterCriteria": _ec2_filter("ACTIVE", severity), "maxResults": 100},
        )


def queue_optional_calls(stubs, finding_arns=(), suppressed=0):
    stubs["inspector2"].add_response(
        "list_coverage",
        {"coveredResources": []},
        {
            "filterCriteria": {
                "resourceType": [{"comparison": "EQUALS", "value": "AWS_EC2_INSTANCE"}]
            },
            "maxResults": 200,
        },
    )
    stubs["ec2"].add_response("describe_instances", {"Reservations": []}, {})
    stubs["ssm"].add_response(
        "list_associations",
        {
            "Associations": [
                {"AssociationName": "InspectorInventoryCollection-abc", "AssociationId": "a-1"}
            ]
        },
        {},
    )
    stubs["inspector2"].add_response(
        "list_findings",
        {"findings": [finding(900)] * suppressed},
        {"filterCriteria": _ec2_filter("SUPPRESSED"), "maxResults": 100},
    )
    arns = list(finding_arns)
    for start in range(0, len(arns), 10):
        chunk = arns[start : start + 10]
        stubs["inspector2"].add_response(
            "batch_get_finding_details", {"findingDetails": []}, {"findingArns": chunk}
        )


def test_filters_are_sent_server_side_per_severity(stubs, clients):
    """Invariant 2: EC2 + ACTIVE + PACKAGE_VULNERABILITY, one paginator per severity."""
    queue_identity(stubs)
    queue_account_status(stubs)
    queue_active_findings(stubs, {"CRITICAL": [finding(1)]})
    queue_optional_calls(stubs, finding_arns=[finding(1)["findingArn"]])

    result = collect(clients)

    assert len(result["raw"]["findings"]) == 1
    assert result["status"]["ec2Scanning"] == "ENABLED"
    assert result["status"]["partial"] == []
    assert result["raw"]["associationId"] == "a-1"


def test_pagination_across_three_pages(stubs, clients):
    queue_identity(stubs)
    queue_account_status(stubs)
    criteria = _ec2_filter("ACTIVE", "CRITICAL")
    stubs["inspector2"].add_response(
        "list_findings",
        {"findings": [finding(1)], "nextToken": "t1"},
        {"filterCriteria": criteria, "maxResults": 100},
    )
    stubs["inspector2"].add_response(
        "list_findings",
        {"findings": [finding(2)], "nextToken": "t2"},
        {"filterCriteria": criteria, "maxResults": 100, "nextToken": "t1"},
    )
    stubs["inspector2"].add_response(
        "list_findings",
        {"findings": [finding(3)]},
        {"filterCriteria": criteria, "maxResults": 100, "nextToken": "t2"},
    )
    for severity in DEFAULT_SEVERITIES[1:]:
        stubs["inspector2"].add_response(
            "list_findings",
            {"findings": []},
            {"filterCriteria": _ec2_filter("ACTIVE", severity), "maxResults": 100},
        )
    arns = [finding(i)["findingArn"] for i in (1, 2, 3)]
    queue_optional_calls(stubs, finding_arns=arns)

    result = collect(clients)

    assert [f["findingArn"] for f in result["raw"]["findings"]] == arns


def test_coverage_access_denied_becomes_a_banner(stubs, clients):
    """Invariant 4: optional failures are visible, never a silent clean report."""
    queue_identity(stubs)
    queue_account_status(stubs)
    queue_active_findings(stubs)
    stubs["inspector2"].add_client_error(
        "list_coverage", service_error_code="AccessDeniedException", http_status_code=403
    )
    stubs["ec2"].add_response("describe_instances", {"Reservations": []}, {})
    stubs["ssm"].add_response("list_associations", {"Associations": []}, {})
    stubs["inspector2"].add_response(
        "list_findings",
        {"findings": []},
        {"filterCriteria": _ec2_filter("SUPPRESSED"), "maxResults": 100},
    )

    result = collect(clients)

    assert result["status"]["partial"] == ["inspector2:ListCoverage: AccessDeniedException"]
    assert result["raw"]["coverage"] is None
    assert result["raw"]["associationId"] is None


def test_findings_access_denied_is_fatal(stubs, clients):
    queue_identity(stubs)
    queue_account_status(stubs)
    stubs["inspector2"].add_client_error(
        "list_findings", service_error_code="AccessDeniedException", http_status_code=403
    )

    with pytest.raises(AccessDeniedError) as excinfo:
        collect(clients)

    assert excinfo.value.exit_code == 5
    assert excinfo.value.action == "inspector2:ListFindings"


def test_scanning_disabled_stops_before_findings(stubs, clients):
    queue_identity(stubs)
    queue_account_status(stubs, status="DISABLED")

    with pytest.raises(InspectorNotEnabledError) as excinfo:
        collect(clients)

    assert excinfo.value.exit_code == 4


def test_zero_findings_with_scanning_enabled_is_a_valid_result(stubs, clients):
    queue_identity(stubs)
    queue_account_status(stubs)
    queue_active_findings(stubs)
    queue_optional_calls(stubs)

    result = collect(clients)

    assert result["raw"]["findings"] == []
    assert result["status"] == {
        "ec2Scanning": "ENABLED",
        "partial": [],
        "suppressedCount": 0,
        "sampleLimit": None,
        "severities": ["CRITICAL", "HIGH"],
    }


def test_dump_fixtures_writes_private_files(stubs, clients, tmp_path):
    queue_identity(stubs)
    queue_account_status(stubs)
    queue_active_findings(stubs, {"HIGH": [finding(7, "HIGH")]})
    queue_optional_calls(stubs, finding_arns=[finding(7)["findingArn"]])

    written = dump_fixtures(collect(clients), tmp_path)

    names = {path.name for path in written}
    assert {"findings.json", "coverage.json", "meta.json"} <= names
    assert all(path.stat().st_mode & 0o777 == 0o600 for path in written)


def test_limit_caps_the_findings_fetched(stubs, clients):
    """--limit N is a sample: fewer findings, fewer detail calls, flagged in status."""
    queue_identity(stubs)
    queue_account_status(stubs)
    stubs["inspector2"].add_response(
        "list_findings",
        {"findings": [finding(1), finding(2), finding(3)]},
        {"filterCriteria": _ec2_filter("ACTIVE", "CRITICAL"), "maxResults": 100},
    )
    for severity in DEFAULT_SEVERITIES[1:]:
        stubs["inspector2"].add_response(
            "list_findings",
            {"findings": []},
            {"filterCriteria": _ec2_filter("ACTIVE", severity), "maxResults": 100},
        )
    queue_optional_calls(
        stubs, finding_arns=[finding(i)["findingArn"] for i in (1, 2)]
    )

    result = collect(clients, limit=2)

    assert len(result["raw"]["findings"]) == 2
    assert result["status"]["sampleLimit"] == 2


def test_medium_and_below_are_not_collected_by_default(stubs, clients):
    """Emmanuel does not action MEDIUM/LOW: no paginator is opened for them."""
    queue_identity(stubs)
    queue_account_status(stubs)
    queue_active_findings(stubs, {"CRITICAL": [finding(1)]})
    queue_optional_calls(stubs, finding_arns=[finding(1)["findingArn"]])

    result = collect(clients)

    assert result["status"]["severities"] == ["CRITICAL", "HIGH"]
    # Stubber would raise on an unexpected MEDIUM/LOW/INFORMATIONAL/UNTRIAGED call.
    assert len(result["raw"]["findings"]) == 1


def test_severities_can_be_widened(stubs, clients):
    queue_identity(stubs)
    queue_account_status(stubs)
    queue_active_findings(stubs, {"MEDIUM": [finding(5, "MEDIUM")]}, severities=SEVERITY_ORDER)
    queue_optional_calls(stubs, finding_arns=[finding(5)["findingArn"]])

    result = collect(clients, severities=SEVERITY_ORDER)

    assert result["status"]["severities"] == SEVERITY_ORDER
    assert len(result["raw"]["findings"]) == 1
