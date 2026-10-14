import json
from pathlib import Path

import boto3
import pytest
from botocore.stub import Stubber

from inspectorboard import collect as collect_mod
from inspectorboard.aws import make_clients
from inspectorboard.model import build_report

FIXTURES = Path(__file__).parent / "fixtures"


def load(name):
    return json.loads((FIXTURES / f"{name}.json").read_text())


@pytest.fixture(scope="module")
def collected():
    raw = {name: load(name) for name in ("findings", "findingDetails", "coverage", "instances")}
    raw["associationId"] = load("associationId")
    raw["closedFindings"] = []
    return {**load("meta"), "raw": raw}


@pytest.fixture(scope="module")
def report(collected):
    return build_report(collected)


@pytest.fixture(autouse=True)
def single_threaded(monkeypatch):
    """One worker keeps Stubber's per-client FIFO queues deterministic."""
    monkeypatch.setattr(collect_mod, "MAX_WORKERS", 1)


@pytest.fixture(autouse=True)
def fake_credentials(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.delenv("AWS_PROFILE", raising=False)


@pytest.fixture
def clients():
    return make_clients(boto3.Session(region_name="us-east-1"))


@pytest.fixture
def stubs(clients):
    stubbers = {name: Stubber(client) for name, client in clients.items()}
    for stubber in stubbers.values():
        stubber.activate()
    yield stubbers
    for stubber in stubbers.values():
        stubber.assert_no_pending_responses()
        stubber.deactivate()


def pytest_addoption(parser):
    parser.addoption(
        "--update-golden", action="store_true", help="rewrite tests/golden/*.sh from the generator"
    )


@pytest.fixture
def golden(request):
    """Compare text against tests/golden/<name>.sh; --update-golden rewrites it for review."""
    directory = Path(__file__).parent / "golden"

    def check(name: str, text: str) -> None:
        path = directory / f"{name}.sh"
        if request.config.getoption("--update-golden"):
            directory.mkdir(exist_ok=True)
            path.write_text(text)
            pytest.skip(f"updated {path}")
        assert path.exists(), f"{path} missing — run: uv run pytest --update-golden"
        assert text == path.read_text()

    return check
