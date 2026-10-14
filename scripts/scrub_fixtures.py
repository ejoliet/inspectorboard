#!/usr/bin/env python3
"""Scrub raw fixture dumps so they can be committed.

Usage: uv run python scripts/scrub_fixtures.py RAW_DIR OUT_DIR

Replaces account ids, resource ids, IPs and tag values; keeps CVE ids, package
names, versions, platforms and severities. Idempotent: scrubbing twice is a no-op.
"""

import json
import re
import sys
from ipaddress import AddressValueError, IPv4Address
from pathlib import Path

ACCOUNT_ID = "123456789012"

ID_PREFIXES = ("i", "ami", "snap", "vol", "subnet", "vpc", "sg", "eni")

# Letters must not neighbour either: 12 digits inside a git hash in a referenceUrl
# (…/c/10dc123456789012e495…) are not an account id and rewriting them breaks the link.
_ACCOUNT_RE = re.compile(r"(?<![0-9A-Za-z])\d{12}(?![0-9A-Za-z])")
_ID_RE = re.compile(rf"\b({'|'.join(ID_PREFIXES)})-([0-9a-f]+)\b")
_HOST_RE = re.compile(r"^host-\d+$")

IP_KEY_HINTS = ("ip", "dnsname")


class Scrubber:
    def __init__(self) -> None:
        self.ids: dict[str, str] = {}
        self.ips: dict[str, str] = {}
        self.names: dict[str, str] = {}

    def _id(self, match: re.Match) -> str:
        prefix, suffix = match.group(1), match.group(2)
        original = match.group(0)
        if set(suffix) <= {"0", "1", "2", "3", "4", "5", "6", "7", "8", "9"}:
            return original  # already scrubbed
        if original not in self.ids:
            number = sum(1 for key in self.ids if key.startswith(f"{prefix}-")) + 1
            self.ids[original] = f"{prefix}-{str(number).zfill(len(suffix))}"
        return self.ids[original]

    def text(self, value: str) -> str:
        return _ID_RE.sub(self._id, _ACCOUNT_RE.sub(ACCOUNT_ID, value))

    def ip(self, value: str) -> str:
        try:
            address = IPv4Address(value)
        except (AddressValueError, ValueError):
            return self.text(value)
        if value.startswith(("192.0.2.", "198.51.100.")):
            return value
        if value not in self.ips:
            block = "192.0.2." if address.is_private else "198.51.100."
            number = sum(1 for v in self.ips.values() if v.startswith(block)) + 1
            self.ips[value] = f"{block}{number % 254 + 1}"
        return self.ips[value]

    def name(self, value: str) -> str:
        if _HOST_RE.match(value):
            return value
        if value not in self.names:
            self.names[value] = f"host-{len(self.names) + 1:02d}"
        return self.names[value]

    def tags(self, value):
        """EC2 `Tags` list-of-dicts or Inspector `tags` mapping."""
        if isinstance(value, list):
            return [
                {**tag, "Value": self._tag_value(tag.get("Key"), tag.get("Value"))}
                if isinstance(tag, dict)
                else tag
                for tag in value
            ]
        if isinstance(value, dict):
            return {key: self._tag_value(key, val) for key, val in value.items()}
        return value

    def _tag_value(self, key, value):
        if not isinstance(value, str):
            return value
        return self.name(value) if key == "Name" else "redacted"

    def walk(self, node, key: str | None = None):
        if isinstance(node, dict):
            return {
                k: self.tags(v) if k in ("Tags", "tags") else self.walk(v, k)
                for k, v in node.items()
            }
        if isinstance(node, list):
            return [self.walk(item, key) for item in node]
        if isinstance(node, str):
            hint = (key or "").lower()
            if any(h in hint for h in IP_KEY_HINTS):
                return self.ip(node)
            return self.text(node)
        return node


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    raw_dir, out_dir = Path(argv[0]), Path(argv[1])
    out_dir.mkdir(parents=True, exist_ok=True)
    scrubber = Scrubber()
    for path in sorted(raw_dir.glob("*.json")):
        data = scrubber.walk(json.loads(path.read_text()))
        target = out_dir / path.name
        target.write_text(json.dumps(data, indent=2, sort_keys=True))
        print(f"scrubbed {path} -> {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
