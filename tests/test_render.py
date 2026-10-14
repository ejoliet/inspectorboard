"""The viewer must stay self-contained and offline (invariant 6)."""

import base64
import gzip
import json
import re

import pytest

from inspectorboard import demo
from inspectorboard.render import render, write_html

EXTERNAL = re.compile(r"""(src|href)\s*=\s*["']\s*(https?:)?//""", re.I)


@pytest.fixture(scope="module")
def demo_report():
    return demo.build(50)


@pytest.fixture(scope="module")
def page(demo_report):
    return render(demo_report)


def test_no_external_resources_and_no_network_calls(page):
    assert not EXTERNAL.search(page), "viewer must not load anything over the network"
    for forbidden in ("fetch(", "XMLHttpRequest", "importScripts", "cdn."):
        assert forbidden not in page


def test_links_are_built_only_through_the_safe_helper(page):
    assert "target: '_blank', rel: 'noopener noreferrer'" in page
    assert page.count("createElement('a'") == 0  # anchors come from el('a', …) only


def test_hidden_attribute_is_never_beaten_by_a_display_rule(page):
    """#panel sets display: grid; without this rule the detail panel cannot close."""
    assert "[hidden] { display: none !important; }" in page


def test_no_placeholders_left(page):
    assert "{{" not in page.split("<script type=\"application/octet-stream\"")[0]


def test_data_round_trips(page, demo_report):
    blob = page.split('id="data">')[1].split("</script>")[0]
    decoded = json.loads(gzip.decompress(base64.b64decode(blob)))
    assert decoded["account"] == demo_report["account"]
    assert len(decoded["instances"]) == len(demo_report["instances"])
    assert decoded["severityOrder"] == demo_report["severityOrder"]


def test_report_text_is_never_interpolated_into_html(demo_report):
    """Finding text reaches the page only inside the base64 blob, never as markup."""
    poisoned = json.loads(json.dumps(demo_report))
    poisoned["instances"][0]["name"] = "<script>alert(1)</script>"
    assert "<script>alert(1)</script>" not in render(poisoned)


def test_write_html_is_private_and_next_to_the_json(demo_report, tmp_path):
    json_path = tmp_path / "report.json"
    json_path.write_text("{}")
    html_path = write_html(demo_report, json_path)
    assert html_path == tmp_path / "report.html"
    assert html_path.stat().st_mode & 0o777 == 0o600


@pytest.mark.slow
def test_budget_10k_findings_under_3mb():
    report = demo.build(500)
    assert len(report["findings"]) > 8000
    assert len(render(report).encode()) < 3 * 1024 * 1024
