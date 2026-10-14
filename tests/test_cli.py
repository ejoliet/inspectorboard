import pytest
from botocore.exceptions import ClientError

from inspectorboard import cli


@pytest.fixture
def captured(monkeypatch):
    seen = {}
    monkeypatch.setattr(cli, "make_session", lambda profile, region: seen.update(
        profile=profile, region=region
    ))
    monkeypatch.setattr(cli, "make_clients", lambda session: {})
    monkeypatch.setattr(
        cli,
        "collect",
        lambda clients, limit=None, severities=None: {
            "account": "123456789012",
            "region": "us-east-1",
            "status": {"partial": []},
            "raw": {"findings": []},
        },
    )
    monkeypatch.setattr(cli, "dump_fixtures", lambda result, directory: [])
    return seen


@pytest.mark.parametrize(
    "argv",
    [
        ["collect", "--dump-fixtures", "out"],
        ["--profile", "ops", "collect", "--dump-fixtures", "out"],
        ["collect", "--dump-fixtures", "out", "--profile", "ops"],
    ],
)
def test_credential_flags_are_optional_and_work_on_either_side(argv, captured):
    assert cli.main(argv) == 0
    assert captured["profile"] == ("ops" if "ops" in argv else None)
    assert captured["region"] is None  # left to the AWS_* environment


def test_invalid_token_is_exit_3_not_a_traceback(monkeypatch, capsys):
    monkeypatch.setattr(cli, "make_session", lambda profile, region: None)
    monkeypatch.setattr(cli, "make_clients", lambda session: {})

    def boom(clients, limit=None, severities=None):
        raise ClientError(
            {"Error": {"Code": "InvalidClientTokenId", "Message": "token invalid"}},
            "GetCallerIdentity",
        )

    monkeypatch.setattr(cli, "collect", boom)

    assert cli.main(["collect", "--dump-fixtures", "out"]) == 3
    assert "aws sso login" in capsys.readouterr().err


def test_bare_command_runs_report(monkeypatch, tmp_path, capsys):
    """`inspectorboard` with no subcommand is `inspectorboard report`."""
    monkeypatch.setenv("INSPECTORBOARD_HOME", str(tmp_path))
    monkeypatch.setattr(cli, "make_session", lambda profile, region: None)
    monkeypatch.setattr(cli, "make_clients", lambda session: {})
    monkeypatch.setattr(
        cli,
        "collect",
        lambda clients, severities=None: {
            "account": "123456789012",
            "region": "us-east-1",
            "generatedAt": "2026-10-13T00:00:00Z",
            "status": {"partial": [], "severities": severities},
            "raw": {"findings": [], "findingDetails": [], "coverage": [], "instances": []},
        },
    )

    assert cli.main([]) == 0
    out = capsys.readouterr().out
    assert "0 instances, 0 findings" in out
    assert (tmp_path / "state.json").exists()


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("CRITICAL,HIGH", ["CRITICAL", "HIGH"]),
        ("high,critical", ["CRITICAL", "HIGH"]),  # normalized to SEVERITY_ORDER order
        ("all", ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "UNTRIAGED"]),
    ],
)
def test_parse_severities(value, expected):
    assert cli.parse_severities(value) == expected


def test_parse_severities_rejects_unknown_values():
    with pytest.raises(cli.UsageError):
        cli.parse_severities("CRITICAL,SEVERE")


def test_severity_default_is_critical_high(captured, capsys):
    assert cli.main(["collect", "--dump-fixtures", "out"]) == 0
    assert "NOT COLLECTED: MEDIUM, LOW, INFORMATIONAL, UNTRIAGED" in capsys.readouterr().out


@pytest.fixture
def written_report(monkeypatch, tmp_path):
    """A report on disk, so `script` and `rescan-cmd` have something to read."""
    monkeypatch.setenv("INSPECTORBOARD_HOME", str(tmp_path))
    report = {
        "account": "123456789012",
        "region": "us-east-1",
        "generatedAt": "2026-10-13T00:00:00Z",
        "instances": [
            {"id": "i-0abc", "family": "al2023", "script": "#!/usr/bin/env bash\necho hi\n"},
            {"id": "i-0def", "family": "windows", "script": None},
        ],
        "rescan": {"associationId": "assoc-123"},
    }
    from inspectorboard.report import write_report

    write_report(report)
    return report


def test_script_prints_the_stored_script(written_report, capsys):
    assert cli.main(["script", "i-0abc"]) == 0
    assert capsys.readouterr().out == "#!/usr/bin/env bash\necho hi\n"


def test_script_without_one_explains_instead_of_printing_nothing(written_report, capsys):
    assert cli.main(["script", "i-0def"]) == 0
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "no script for i-0def" in captured.err


def test_script_for_unknown_instance_is_exit_2(written_report, capsys):
    assert cli.main(["script", "i-0nope"]) == 2
    assert "not in the report" in capsys.readouterr().err


def test_script_without_any_report_is_exit_2(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("INSPECTORBOARD_HOME", str(tmp_path))
    assert cli.main(["script", "i-0abc"]) == 2
    assert "no report found" in capsys.readouterr().err


def test_rescan_cmd_prints_the_association_and_the_checks(written_report, capsys):
    assert cli.main(["rescan-cmd", "i-0abc"]) == 0
    out = capsys.readouterr().out
    assert "start-associations-once --association-ids assoc-123" in out
    assert "describe-instance-associations-status --instance-id i-0abc" in out
    assert "send-command" not in out
