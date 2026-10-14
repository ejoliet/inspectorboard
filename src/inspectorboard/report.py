"""Write report.json under $INSPECTORBOARD_HOME. Never the repo or cwd (invariant 8)."""

import json
from pathlib import Path

from .state import home


def reports_dir(out: str | Path | None = None) -> Path:
    return Path(out) if out else home() / "reports"


def latest(out: str | Path | None = None) -> tuple[Path, dict] | None:
    """Newest written report. Filenames end in a sortable UTC stamp, so name order is time order."""
    found = sorted(reports_dir(out).glob("*.json"))
    if not found:
        return None
    return found[-1], json.loads(found[-1].read_text())


def write_report(report: dict, out: str | Path | None = None) -> Path:
    directory = reports_dir(out)
    directory.mkdir(parents=True, exist_ok=True)
    stamp = report["generatedAt"].replace(":", "").replace("-", "")
    path = directory / f"{report['account']}-{report['region']}-{stamp}.json"
    path.write_text(json.dumps(report, indent=2, default=str))
    path.chmod(0o600)  # account id, instance ids, IPs
    return path
