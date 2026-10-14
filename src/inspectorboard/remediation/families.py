"""Platform string -> remediation family. See .claude/skills/remediation-engine/SKILL.md.

Inspector reports the platform on the finding resource, not on coverage: every
coverage row in a real account says `LINUX` (measured 2026-10-13, 76/76 rows).
"""

# AIDEV-NOTE: RDD Q3 — strings observed in the real fleet on 2026-10-13:
# AMAZON_LINUX_2023 (25486), AMAZON_LINUX_2 (378), UBUNTU_20_04 (8).
# Longest prefix wins, so AMAZON_LINUX_2023 is never read as AMAZON_LINUX_2.
PREFIXES = {
    "AMAZON_LINUX_2023": "al2023",
    "AMAZON_LINUX_2": "al2",
    "AMAZON_LINUX": "al1",
    "RHEL": "rhel",
    "RED_HAT": "rhel",
    "CENTOS": "rhel",
    "FEDORA": "rhel",
    "UBUNTU": "ubuntu",
    "DEBIAN": "debian",
    "WINDOWS": "windows",
}

# Families with no generated script: Inspector's remediation text only.
TEXT_ONLY = {"windows", "other", "al1"}


def family(platform: str | None) -> str:
    if not platform:
        return "other"
    name = platform.upper()
    for prefix in sorted(PREFIXES, key=len, reverse=True):
        if name.startswith(prefix):
            return PREFIXES[prefix]
    return "other"
