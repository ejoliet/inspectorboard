"""Script generation: golden scripts per family plus the rules that must never regress."""

import pytest

from inspectorboard.remediation.script import (
    build_script,
    packages,
    reboot_likely,
    rescan_commands,
)

GENERATED_AT = "2026-10-13T17:00:00Z"

PLATFORMS = {
    "al2023": "AMAZON_LINUX_2023",
    "al2": "AMAZON_LINUX_2",
    "rhel": "RHEL_9",
    "ubuntu": "UBUNTU_20_04",
}


def _package(name, installed, fixed, manager="OS", **extra):
    return {"name": name, "installed": installed, "fixedIn": fixed, "manager": manager, **extra}


def _row(vuln_id, severity, package):
    return {
        "key": f"i-0abc|{vuln_id}|{package['name']}",
        "instanceId": "i-0abc",
        "vulnId": vuln_id,
        "severity": severity,
        "packages": [package],
    }


def _instance(family):
    return {
        "id": "i-0abc",
        "name": "host-01",
        "family": family,
        "platform": PLATFORMS[family],
    }


ROWS = [
    _row("CVE-2026-0001", "CRITICAL", _package("openssl-libs", "1:3.0.8-1", "1:3.0.8-2")),
    _row("CVE-2026-0002", "HIGH", _package("kernel", "6.1.0-1", "6.1.0-2")),
    _row("CVE-2026-0003", "HIGH", _package("glibc", "2.34-1", "2.34-117")),
    # same package, two findings, two fixed versions: one PKGS entry, both shown
    _row("CVE-2026-0004", "HIGH", _package("openssl-libs", "1:3.0.8-1", "1:3.0.8-3")),
    # no fixed version: nothing to upgrade to, so it stays out of PKGS
    _row("CVE-2026-0005", "HIGH", _package("expat", "2.5.0-1", None)),
    # not an OS package: never mixed into the OS command
    _row(
        "CVE-2026-0006",
        "CRITICAL",
        _package("requests", "2.31.0", "2.32.4", manager="PYTHONPKG", filePath="/opt/app/venv"),
    ),
    # advisory data that must not reach the shell
    _row("CVE-2026-0007", "HIGH", _package("evil; rm -rf /", "1", "2")),
]


@pytest.mark.parametrize("family", sorted(PLATFORMS))
def test_golden_script(golden, family):
    golden(family, build_script(_instance(family), ROWS, GENERATED_AT))


@pytest.mark.parametrize("family", sorted(PLATFORMS))
def test_script_never_contains_unsafe_names(family):
    assert "rm -rf" not in build_script(_instance(family), ROWS, GENERATED_AT).replace(
        "#   'evil; rm -rf /'", ""
    )


@pytest.mark.parametrize("family", sorted(PLATFORMS))
def test_app_dependencies_stay_out_of_the_os_command(family):
    script = build_script(_instance(family), ROWS, GENERATED_AT)
    pkgs_line = next(line for line in script.splitlines() if line.startswith("PKGS="))
    assert "requests" not in pkgs_line
    assert "expat" not in pkgs_line  # no fixedIn
    assert "requests 2.31.0 -> 2.32.4" in script


def test_kernel_cleanup_is_only_ever_a_comment():
    for family in PLATFORMS:
        for line in build_script(_instance(family), ROWS, GENERATED_AT).splitlines():
            if "oldinstallonly" in line or "oldkernels" in line or "autoremove" in line:
                assert line.startswith("#")


def test_release_update_hint_is_al2023_only():
    for family in PLATFORMS:
        script = build_script(_instance(family), ROWS, GENERATED_AT)
        assert ("check-release-update" in script) == (family == "al2023")


def test_rhel7_uses_yum_and_rhel9_uses_dnf():
    instance = _instance("rhel") | {"platform": "RHEL_7"}
    assert "yum update -y" in build_script(instance, ROWS, GENERATED_AT)
    assert "dnf upgrade -y" in build_script(_instance("rhel"), ROWS, GENERATED_AT)


@pytest.mark.parametrize("family", ["windows", "other", "al1"])
def test_text_only_families_get_no_script(family):
    instance = {"id": "i-0abc", "name": "host-01", "family": family, "platform": "WINDOWS"}
    assert build_script(instance, ROWS, GENERATED_AT) is None


def test_no_os_packages_means_no_script():
    rows = [ROWS[5]]  # the pip package only
    assert build_script(_instance("al2023"), rows, GENERATED_AT) is None


def test_packages_split():
    os_packages, app, rejected = packages(ROWS)
    assert os_packages == {
        "glibc": ["2.34-117"],
        "kernel": ["6.1.0-2"],
        "openssl-libs": ["1:3.0.8-2", "1:3.0.8-3"],
    }
    assert [p["name"] for p in app] == ["requests"]
    assert rejected == ["evil; rm -rf /"]


@pytest.mark.parametrize(
    "names,expected",
    [
        (["kernel-devel", "bash"], ["kernel-devel"]),
        (["glibc", "libc6", "openssl-libs"], ["glibc", "libc6", "openssl-libs"]),
        (["linux-image-5.4.0-generic"], ["linux-image-5.4.0-generic"]),
        (["bash", "curl"], []),
        ([None], []),
    ],
)
def test_reboot_likely(names, expected):
    likely, matched = reboot_likely(names)
    assert matched == expected
    assert likely is bool(expected)


def test_rescan_commands_are_inventory_only():
    text = rescan_commands("i-0abc", "assoc-123")
    assert "start-associations-once --association-ids assoc-123" in text
    assert "describe-instance-associations-status --instance-id i-0abc" in text
    for forbidden in ("upgrade", "install", "reboot", "remove"):
        assert forbidden not in text


def test_rescan_never_sends_the_policy_document_through_send_command():
    """AWS-GatherSoftwareInventory is a Policy document; send-command rejects it."""
    for association in ("assoc-123", None):
        assert "send-command" not in rescan_commands("i-0abc", association)


def test_rescan_commands_without_association_shows_how_to_find_one():
    text = rescan_commands("i-0abc", None)
    assert "No Inspector inventory association found" in text
    assert "aws ssm list-associations" in text


def test_real_fixture_instances_get_scripts(report):
    scripted = [i for i in report["instances"] if i["script"]]
    assert scripted, "no fixture instance produced a script"
    for instance in scripted:
        assert instance["script"].startswith("#!/usr/bin/env bash\n")
        assert instance["id"] in instance["script"]
