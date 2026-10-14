"""report.json -> one self-contained report.html (invariant 6: no network, no build step)."""

import base64
import gzip
import html
import json
from pathlib import Path

VIEWER = Path(__file__).parent / "viewer"


def _payload(report: dict) -> str:
    data = json.dumps(report, separators=(",", ":"), default=str).encode()
    return base64.b64encode(gzip.compress(data, 9)).decode()


def render(report: dict) -> str:
    template = (VIEWER / "index.html").read_text()
    title = f"inspectorboard — {report['account']} {report['region']}"
    # Order matters: data last, so a `{{JS}}` sequence inside the payload is never substituted.
    for placeholder, value in (
        ("{{TITLE}}", html.escape(title)),
        ("{{CSS}}", (VIEWER / "app.css").read_text()),
        ("{{JS}}", (VIEWER / "app.js").read_text()),
        ("{{DATA}}", _payload(report)),
    ):
        template = template.replace(placeholder, value)
    return template


def write_html(report: dict, json_path: Path) -> Path:
    """Sits next to report.json, same 0600: it embeds the same account data."""
    path = json_path.with_suffix(".html")
    path.write_text(render(report))
    path.chmod(0o600)
    return path
