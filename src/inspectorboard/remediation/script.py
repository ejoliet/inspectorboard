"""Fix scripts and rescan commands — printed text, never executed by the tool.

Pure functions over a model instance plus its finding rows.
See .claude/skills/remediation-engine/SKILL.md.
"""

import re

from .families import TEXT_ONLY

# AIDEV-NOTE: names reach the shell, so anything outside this set goes to a comment.
SAFE_NAME = re.compile(r"^[A-Za-z0-9._+:-]+$")

# Upgrading any of these usually needs a reboot before the finding closes.
REBOOT_PATTERNS = (
    "kernel",
    "glibc",
    "openssl-libs",
    "systemd",
    "dbus",
    "linux-image-",
    "linux-modules-",
    "libc6",
    "libssl3",
)

# Inspector's packageManager for OS packages; everything else is an app dependency.
OS_MANAGER = "OS"

RPM_QUERY = "rpm -q --qf '%{EPOCH}:%{VERSION}-%{RELEASE}' {name} 2>/dev/null | sed 's/^(none)://'"
DPKG_QUERY = "dpkg-query -W -f='${Version}' {name} 2>/dev/null"

DNF = {
    "preview": "sudo dnf upgrade --assumeno",
    "upgrade": "sudo dnf upgrade -y",
    "query": RPM_QUERY,
    "reboot": 'if ! sudo dnf needs-restarting -r; then echo ">>> REBOOT REQUIRED"; fi',
    "cleanup": "sudo dnf remove --oldinstallonly -y",
}
YUM = {
    "preview": "sudo yum update --assumeno",
    "upgrade": "sudo yum update -y",
    "query": RPM_QUERY,
    # needs-restarting ships in yum-utils, which is not always installed.
    "reboot": 'if ! sudo needs-restarting -r; then echo ">>> REBOOT REQUIRED"; fi',
    "cleanup": "sudo package-cleanup --oldkernels --count=1 -y",
}
APT = {
    "preview": "sudo apt-get install --only-upgrade --simulate",
    "upgrade": "sudo apt-get update && sudo apt-get install --only-upgrade -y",
    "query": DPKG_QUERY,
    "reboot": 'if [ -f /var/run/reboot-required ]; then echo ">>> REBOOT REQUIRED"; fi',
    "cleanup": "sudo apt-get autoremove --purge -y",
}

COMMANDS = {"al2023": DNF, "al2": YUM, "rhel": DNF, "ubuntu": APT, "debian": APT}

# RHEL 7 and older predate dnf.
RHEL_YUM_MAJORS = ("RHEL_7", "RHEL_6", "CENTOS_7", "CENTOS_6")


def reboot_likely(names) -> tuple[bool, list[str]]:
    matched = sorted({n for n in names if n and any(n.startswith(p) for p in REBOOT_PATTERNS)})
    return bool(matched), matched


def _commands(family: str, platform: str | None) -> dict | None:
    if family == "rhel" and (platform or "").upper().startswith(RHEL_YUM_MAJORS):
        return YUM
    return COMMANDS.get(family)


def packages(rows: list) -> tuple[dict, list, list]:
    """Split finding rows into OS packages {name: {fixedIn}}, app deps, and rejected names."""
    os_packages: dict[str, set] = {}
    app: dict[tuple, dict] = {}
    rejected: set[str] = set()
    for row in rows:
        for package in row["packages"]:
            name = package.get("name")
            if not name:
                continue
            if not SAFE_NAME.match(name):
                rejected.add(name)
                continue
            if package.get("manager") != OS_MANAGER:
                entry = {**package, "vulnId": row["vulnId"]}
                app.setdefault((name, package.get("installed")), entry)
                continue
            if package.get("fixedIn"):
                os_packages.setdefault(name, set()).add(package["fixedIn"])
    return (
        {name: sorted(fixed) for name, fixed in sorted(os_packages.items())},
        sorted(app.values(), key=lambda p: (p["name"], p.get("installed") or "")),
        sorted(rejected),
    )


def _header(instance: dict, rows: list, matched: list[str], generated_at: str) -> list[str]:
    critical = sum(1 for row in rows if row["severity"] == "CRITICAL")
    reboot = f"yes ({', '.join(matched)})" if matched else "no"
    name = instance.get("name") or "unnamed"
    return [
        "#!/usr/bin/env bash",
        f"# inspectorboard fix script — {instance['id']} ({name}) — generated {generated_at}",
        f"# Findings: {len(rows)} ({critical} critical). Reboot likely: {reboot}."
        " REVIEW BEFORE RUNNING.",
        "set -euo pipefail",
    ]


def build_script(instance: dict, rows: list, generated_at: str) -> str | None:
    """None when the family has no supported package manager (viewer shows Inspector text)."""
    family = instance.get("family")
    commands = None if family in TEXT_ONLY else _commands(family, instance.get("platform"))
    if commands is None:
        return None
    os_packages, app, rejected = packages(rows)
    if not os_packages:
        return None

    names = list(os_packages)
    _, matched = reboot_likely(names)
    lines = _header(instance, rows, matched, generated_at)
    lines += [f"PKGS=({' '.join(names)})", "", 'echo "== Preview"']
    lines += [
        f'{commands["preview"]} "${{PKGS[@]}}" || true',
        'read -rp "Apply upgrade? [y/N] " ans; [[ "${ans:-n}" == [yY] ]] || exit 0',
        "",
        f'{commands["upgrade"]} "${{PKGS[@]}}"',
        "",
        'echo "== Installed vs fixed"',
        "printf '%-32s %-32s %s\\n' PACKAGE INSTALLED FIXED_IN",
    ]
    for name, fixed in os_packages.items():
        # .replace, not .format: the rpm query string is full of `%{…}` braces.
        query = commands["query"].replace("{name}", name)
        lines.append(f"printf '%-32s %-32s %s\\n' {name} \"$({query})\" \"{','.join(fixed)}\"")

    if family == "al2023":
        lines += [
            'echo "If INSTALLED is older than FIXED_IN, the fix may be in a newer AL2023 release:"',
            'echo "  sudo dnf check-release-update"',
            'echo "  sudo dnf upgrade --releasever=latest ${PKGS[*]}"',
        ]

    lines += ["", 'echo "== Reboot check"', commands["reboot"]]

    if app:
        lines += [
            "",
            "# App dependencies (not managed by the OS) — update in the app, then redeploy:",
        ]
        for package in app:
            where = f"  path: {package['filePath']}" if package.get("filePath") else ""
            fixed = package.get("fixedIn") or "no fix listed"
            manager = (package.get("manager") or "?").lower()
            lines.append(
                f"#   {package['name']} {package.get('installed')} -> {fixed}"
                f"  ({manager}){where}"
            )
    if rejected:
        lines += ["", "# Package names Inspector reported that are unsafe to pass to a shell:"]
        lines += [f"#   {name!r}" for name in rejected]

    lines += [
        "",
        "# After rebooting into the new kernel, remove the old ones so their findings close:",
        f'#   {commands["cleanup"]}',
        f"# Then trigger a rescan:  inspectorboard rescan-cmd {instance['id']}",
    ]
    return "\n".join(lines) + "\n"


def rescan_commands(instance_id: str, association_id: str | None) -> str:
    """Printed for the user to run; inspectorboard never calls ssm itself (invariant 3).

    AIDEV-NOTE: AWS-GatherSoftwareInventory is a *Policy* document, usable only through a
    State Manager association. `ssm send-command` rejects it with InvalidDocument (measured
    2026-10-13), so the only supported nudge is re-running the association itself.
    """
    lines = [
        "# Inspector agent-based scanning refreshes after SSM inventory runs again.",
        "# 1. Re-run Inspector's inventory association now (covers all of its targets):",
    ]
    if association_id:
        lines.append(f"aws ssm start-associations-once --association-ids {association_id}")
    else:
        lines += [
            "#    No Inspector inventory association found in this account. List candidates:",
            "aws ssm list-associations --query \"Associations"
            "[?Name=='AWS-GatherSoftwareInventory'].[AssociationId,AssociationName]\"",
        ]
    lines += [
        "# 2. Watch inventory land on this instance:",
        f"aws ssm describe-instance-associations-status --instance-id {instance_id}",
        "# 3. Confirm Inspector rescanned (lastScannedAt moves):",
        "aws inspector2 list-coverage --filter-criteria"
        f" '{{\"resourceId\":[{{\"comparison\":\"EQUALS\",\"value\":\"{instance_id}\"}}]}}'"
        " --query 'coveredResources[].lastScannedAt'",
        "# Agent-based findings typically refresh within ~30 min of inventory landing.",
    ]
    return "\n".join(lines) + "\n"
