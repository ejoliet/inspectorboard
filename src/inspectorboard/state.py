"""state.json: marks, acceptances and the resolved-since-last-run diff.

Mark key is `instanceId|vulnerabilityId|packageName`, not the finding ARN
(AGENTS invariant 9, RDD Q1).
"""

import json
import os
from datetime import UTC, date, datetime
from pathlib import Path

SCHEMA = 1

MARK_VALUES = ("working", "remediated")


def home() -> Path:
    return Path(os.environ.get("INSPECTORBOARD_HOME", Path.home() / ".inspectorboard"))


def state_path() -> Path:
    return home() / "state.json"


def empty(account: str | None = None, region: str | None = None) -> dict:
    return {
        "schema": SCHEMA,
        "account": account,
        "region": region,
        "lastRunAt": None,
        "lastSeenKeys": [],
        "marks": {},
        "accepted": {},
        "verified": {},
    }


def load(path: Path | None = None) -> dict:
    path = path or state_path()
    if not path.exists():
        return empty()
    return {**empty(), **json.loads(path.read_text())}


def save(state: dict, path: Path | None = None) -> Path:
    path = path or state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2, sort_keys=True))
    path.chmod(0o600)  # contains account id and instance ids
    return path


def _moment(value) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return None


def _newer(left: dict, right: dict, field: str) -> dict:
    """Merge rule: per key, newest timestamp wins."""
    left_at, right_at = _moment(left.get(field)), _moment(right.get(field))
    if left_at is None:
        return right
    if right_at is None:
        return left
    return right if right_at > left_at else left


def merge(base: dict, imported: dict) -> dict:
    """Merge a browser-exported state. Keys absent from the import are never deleted."""
    out = {**empty(), **base}
    for section, stamp in (("marks", "markedAt"), ("accepted", "at"), ("verified", "at")):
        merged = dict(out.get(section) or {})
        for key, incoming in (imported.get(section) or {}).items():
            existing = merged.get(key)
            merged[key] = incoming if existing is None else _newer(existing, incoming, stamp)
        out[section] = merged
    return out


def mark_status(mark: dict, instance: dict, open_keys: set) -> str:
    """The README mark lifecycle table, in one place."""
    if mark.get("value") == "working":
        return "working"
    if mark.get("value") != "remediated":
        return "none"

    remaining = [key for key in mark.get("keysAtMark", []) if key in open_keys]
    if not remaining:
        return "verified"

    marked_at = _moment(mark.get("markedAt"))
    last_scanned = _moment(instance.get("scan", {}).get("lastScannedAt"))
    if marked_at is None or last_scanned is None or last_scanned <= marked_at:
        return "awaiting_rescan"

    reboot_likely = instance.get("rebootLikely")
    if reboot_likely is None:
        return "still_open"  # pre-phase-2 report: neither branch can be claimed
    return "still_open_reboot" if reboot_likely else "still_open_not_upgraded"


def _expired(acceptance: dict, today: date) -> bool:
    until = acceptance.get("until")
    try:
        return date.fromisoformat(until) < today if until else False
    except ValueError:
        return False


def apply(report: dict, state: dict, today: date | None = None) -> dict:
    """Attach marks, acceptances and the resolved-since-last-run strip to a report."""
    today = today or datetime.now(UTC).date()
    open_keys = {row["key"] for row in report["findings"]}

    for instance in report["instances"]:
        mark = (state.get("marks") or {}).get(instance["id"])
        instance["mark"] = (
            None
            if not mark
            else {
                "value": mark.get("value"),
                "markedAt": mark.get("markedAt"),
                "status": mark_status(mark, instance, open_keys),
            }
        )

    for row in report["findings"]:
        acceptance = (state.get("accepted") or {}).get(row["key"])
        if acceptance:
            row["accepted"] = {**acceptance, "expired": _expired(acceptance, today)}
        row["verified"] = (state.get("verified") or {}).get(row["key"])

    # F13 via the lastSeenKeys diff, which also covers runs far enough apart that
    # CLOSED findings are no longer listable (RDD Q4).
    gone = [key for key in state.get("lastSeenKeys") or [] if key not in open_keys]
    report["resolvedSinceLastRun"] = {
        "since": state.get("lastRunAt"),
        "count": len(gone),
        "items": [
            {"instanceId": key.split("|")[0], "vulnId": key.split("|")[1]}
            for key in sorted(gone)
            if "|" in key
        ],
    }
    return report


def record_run(state: dict, report: dict) -> dict:
    """Persist what this run saw, so the next one can diff against it."""
    return {
        **state,
        "schema": SCHEMA,
        "account": report["account"],
        "region": report["region"],
        "lastRunAt": report["generatedAt"],
        "lastSeenKeys": sorted(row["key"] for row in report["findings"]),
    }


def set_mark(state: dict, instance_id: str, value: str, report: dict | None = None) -> dict:
    """`inspectorboard state mark <id> <working|remediated|clear>`."""
    marks = dict(state.get("marks") or {})
    if value == "clear":
        marks.pop(instance_id, None)
    else:
        if value not in MARK_VALUES:
            raise ValueError(f"unknown mark {value!r}; use {', '.join(MARK_VALUES)} or clear")
        keys = []
        if report:
            keys = next(
                (i["findingKeys"] for i in report["instances"] if i["id"] == instance_id), []
            )
        marks[instance_id] = {
            "value": value,
            "markedAt": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "keysAtMark": keys,
            "note": "",
        }
    return {**state, "marks": marks}
