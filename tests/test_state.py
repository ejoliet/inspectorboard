import json
from datetime import date

import pytest

from inspectorboard import state

MARKED = "2026-10-10T12:00:00Z"
BEFORE = "2026-10-10T09:00:00Z"
AFTER = "2026-10-11T09:00:00Z"
KEY = "i-1|CVE-2026-1|openssl"


def instance(last_scanned=None, reboot=None, **extra):
    return {
        "id": "i-1",
        "scan": {"lastScannedAt": last_scanned},
        "rebootLikely": reboot,
        **extra,
    }


def mark(value="remediated", keys=(KEY,)):
    return {"value": value, "markedAt": MARKED, "keysAtMark": list(keys), "note": ""}


@pytest.mark.parametrize(
    ("mark_value", "keys_at_mark", "open_keys", "last_scanned", "reboot", "expected"),
    [
        ("remediated", [KEY], set(), AFTER, None, "verified"),
        ("remediated", [KEY], {KEY}, BEFORE, None, "awaiting_rescan"),
        ("remediated", [KEY], {KEY}, None, None, "awaiting_rescan"),
        ("remediated", [KEY], {KEY}, AFTER, True, "still_open_reboot"),
        ("remediated", [KEY], {KEY}, AFTER, False, "still_open_not_upgraded"),
        ("remediated", [KEY], {KEY}, AFTER, None, "still_open"),
        ("working", [KEY], {KEY}, AFTER, True, "working"),
    ],
)
def test_mark_lifecycle_table(mark_value, keys_at_mark, open_keys, last_scanned, reboot, expected):
    status = state.mark_status(
        mark(mark_value, keys_at_mark), instance(last_scanned, reboot), open_keys
    )

    assert status == expected


def test_merge_keeps_the_newest_and_never_deletes():
    base = state.empty("123456789012", "us-east-1")
    base["marks"] = {
        "i-1": {"value": "working", "markedAt": BEFORE},
        "i-2": {"value": "remediated", "markedAt": AFTER},
    }
    imported = {
        "marks": {
            "i-1": {"value": "remediated", "markedAt": AFTER},  # newer, wins
            "i-2": {"value": "working", "markedAt": BEFORE},  # older, loses
            "i-3": {"value": "working", "markedAt": MARKED},  # new key, added
        }
    }

    merged = state.merge(base, imported)

    assert merged["marks"]["i-1"]["value"] == "remediated"
    assert merged["marks"]["i-2"]["value"] == "remediated"
    assert merged["marks"]["i-3"]["value"] == "working"


def test_accepted_expiry_reappears():
    report = {
        "instances": [instance()],
        "findings": [{"key": KEY}, {"key": "i-1|CVE-2026-2|bash"}],
    }
    saved = state.empty()
    saved["accepted"] = {
        KEY: {"until": "2026-12-31", "reason": "no vendor fix", "at": MARKED},
        "i-1|CVE-2026-2|bash": {"until": "2026-01-01", "reason": "deferred", "at": MARKED},
    }

    applied = state.apply(report, saved, today=date(2026, 10, 13))
    by_key = {row["key"]: row for row in applied["findings"]}

    assert by_key[KEY]["accepted"]["expired"] is False
    assert by_key["i-1|CVE-2026-2|bash"]["accepted"]["expired"] is True


def test_resolved_since_last_run_uses_the_key_diff():
    report = {"instances": [], "findings": [{"key": KEY}]}
    saved = {**state.empty(), "lastRunAt": BEFORE, "lastSeenKeys": [KEY, "i-1|CVE-2026-9|curl"]}

    applied = state.apply(report, saved)

    assert applied["resolvedSinceLastRun"]["count"] == 1
    assert applied["resolvedSinceLastRun"]["items"] == [
        {"instanceId": "i-1", "vulnId": "CVE-2026-9"}
    ]
    assert applied["resolvedSinceLastRun"]["since"] == BEFORE


def test_save_is_owner_only(tmp_path):
    path = state.save(state.empty("123456789012", "us-east-1"), tmp_path / "state.json")

    assert path.stat().st_mode & 0o777 == 0o600
    assert json.loads(path.read_text())["schema"] == 1


def test_load_missing_file_returns_empty_state(tmp_path):
    loaded = state.load(tmp_path / "absent.json")

    assert loaded["marks"] == {}
    assert loaded["lastSeenKeys"] == []


def test_set_mark_records_the_keys_at_mark_time():
    report = {"instances": [{"id": "i-1", "findingKeys": [KEY]}]}

    marked = state.set_mark(state.empty(), "i-1", "remediated", report)
    assert marked["marks"]["i-1"]["keysAtMark"] == [KEY]

    cleared = state.set_mark(marked, "i-1", "clear")
    assert "i-1" not in cleared["marks"]

    with pytest.raises(ValueError):
        state.set_mark(marked, "i-1", "bogus")


def test_record_run_stores_keys_for_the_next_diff():
    report = {
        "account": "123456789012",
        "region": "us-east-1",
        "generatedAt": AFTER,
        "findings": [{"key": KEY}],
    }

    recorded = state.record_run(state.empty(), report)

    assert recorded["lastRunAt"] == AFTER
    assert recorded["lastSeenKeys"] == [KEY]
