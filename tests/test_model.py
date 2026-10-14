import pytest

from inspectorboard.model import ami_groups, finding_rows, unscanned
from inspectorboard.remediation.families import family


def test_one_row_per_instance_vulnerability_package(collected):
    rows = finding_rows(collected["raw"]["findings"], {})
    expected = sum(
        max(len(f["packageVulnerabilityDetails"]["vulnerablePackages"]), 1)
        for f in collected["raw"]["findings"]
    )

    assert len(rows) == expected
    assert all(row["key"].count("|") == 2 for row in rows)
    assert len({row["key"] for row in rows}) == len(rows)


def test_details_supply_epss_and_kev(collected):
    details = {d["findingArn"]: d for d in collected["raw"]["findingDetails"]}
    rows = finding_rows(collected["raw"]["findings"], details)
    with_details = [r for r in rows if r["arn"] in details]

    assert with_details
    assert all(row["epss"] is not None for row in with_details)
    assert all(isinstance(row["kev"], bool) for row in rows)


def test_report_shape(report):
    assert report["schema"] == 1
    assert report["severityOrder"][0] == "CRITICAL"
    assert report["status"]["severities"] == ["CRITICAL", "HIGH"]
    assert report["instances"] and report["findings"]
    assert report["rescan"]["agentBasedEta"] == "PT30M"


def test_instances_sort_critical_first_then_by_count(report):
    severities = [i["maxSeverity"] for i in report["instances"]]
    order = {"CRITICAL": 0, "HIGH": 1}

    assert severities == sorted(severities, key=lambda s: order[s])
    criticals = [i for i in report["instances"] if i["maxSeverity"] == "CRITICAL"]
    counts = [i["counts"].get("CRITICAL", 0) for i in criticals]
    assert counts == sorted(counts, reverse=True)


def test_families_come_from_finding_platform_not_coverage(report):
    families = {i["family"] for i in report["instances"]}

    assert families <= {"al2023", "al2", "ubuntu", "other"}
    assert "other" not in families  # every sampled platform string must be recognised


@pytest.mark.parametrize(
    ("platform", "expected"),
    [
        ("AMAZON_LINUX_2023", "al2023"),
        ("AMAZON_LINUX_2", "al2"),  # longest prefix wins over AMAZON_LINUX
        ("UBUNTU_20_04", "ubuntu"),
        ("WINDOWS_SERVER_2019", "windows"),
        ("SOMETHING_NEW", "other"),
        (None, "other"),
    ],
)
def test_family_detection(platform, expected):
    assert family(platform) == expected


def test_counts_and_fix_percentage(report):
    for instance in report["instances"]:
        assert sum(instance["counts"].values()) == len(instance["findingKeys"])
        assert 0.0 <= instance["fixPct"] <= 1.0
        assert instance["rebootLikely"] == bool(instance["rebootPackages"])


def test_package_ranking_is_sorted_and_per_family(report):
    ranking = report["packageRanking"]

    assert ranking
    assert [g["findings"] for g in ranking] == sorted(
        (g["findings"] for g in ranking), reverse=True
    )
    assert all(g["instances"] >= 1 for g in ranking)
    assert all(g["family"] in {"al2023", "al2", "ubuntu", "other"} for g in ranking)


def test_ami_groups_only_collapse_identical_package_sets():
    rows = [
        {"instanceId": "i-1", "packages": [{"name": "openssl"}]},
        {"instanceId": "i-2", "packages": [{"name": "openssl"}]},
        {"instanceId": "i-3", "packages": [{"name": "bash"}]},
    ]
    instances = [
        {"id": "i-1", "amiId": "ami-1"},
        {"id": "i-2", "amiId": "ami-1"},
        {"id": "i-3", "amiId": "ami-1"},  # same AMI, different packages
    ]

    groups = ami_groups(rows, instances)

    assert len(groups) == 1
    assert groups[0]["instances"] == ["i-1", "i-2"]
    assert groups[0]["packages"] == ["openssl"]


def test_unscanned_covers_inactive_and_missing_coverage():
    metadata = {
        "i-ok": {"id": "i-ok", "name": "ok", "state": "running"},
        "i-inactive": {"id": "i-inactive", "name": "inactive", "state": "running"},
        "i-missing": {"id": "i-missing", "name": "missing", "state": "running"},
        "i-dead": {"id": "i-dead", "name": "dead", "state": "terminated"},
    }
    coverage = {
        "i-ok": {"scanStatus": {"statusCode": "ACTIVE"}},
        "i-inactive": {"scanStatus": {"statusCode": "INACTIVE", "reason": "NO_INVENTORY"}},
    }

    rows = unscanned(metadata, coverage, {"i-ok"})

    assert [(r["id"], r["reason"]) for r in rows] == [
        ("i-inactive", "NO_INVENTORY"),
        ("i-missing", "NOT_IN_COVERAGE"),
    ]


def test_real_fixture_has_unscanned_instances(report):
    """Invariant 4: the unscanned lane must never silently disappear."""
    assert report["unscanned"]
    assert all(row["reason"] for row in report["unscanned"])
