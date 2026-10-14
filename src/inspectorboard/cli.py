"""argparse entry point. Phase 0 wires `collect` only."""

import argparse
import json
import sys
import webbrowser
from pathlib import Path

from botocore.exceptions import ClientError

from . import demo, state
from .aws import make_clients, make_session
from .collect import DEFAULT_SEVERITIES, SEVERITY_ORDER, collect, dump_fixtures
from .errors import AccessDeniedError, InspectorboardError, NoCredentialsError, UsageError
from .model import build_report
from .remediation.script import rescan_commands
from .render import write_html
from .report import latest as report_latest
from .report import write_report

# Credential problems the API reports as a ClientError rather than an empty chain.
BAD_CREDENTIAL_CODES = {
    "InvalidClientTokenId",
    "UnrecognizedClientException",
    "ExpiredToken",
    "ExpiredTokenException",
    "AuthFailure",
    "SignatureDoesNotMatch",
    "RequestExpired",
}

DENIED_CODES = {"AccessDeniedException", "AccessDenied", "UnauthorizedException"}


def _credentials_parser() -> argparse.ArgumentParser:
    """Shared so --profile/--region work before or after the subcommand.

    SUPPRESS keeps the subparser from overwriting a value given before the subcommand.
    """
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument(
        "--profile", default=argparse.SUPPRESS, help="AWS profile (default: credential chain)"
    )
    parser.add_argument(
        "--region",
        default=argparse.SUPPRESS,
        help="AWS region (default: AWS_REGION / profile; required if neither resolves)",
    )
    return parser


def _report_parser() -> argparse.ArgumentParser:
    """Report options, shared so they work on bare `inspectorboard` too.

    SUPPRESS keeps the subparser from overwriting a value given before the subcommand;
    build_parser's set_defaults supplies the fallbacks.
    """
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--out", metavar="DIR", default=argparse.SUPPRESS,
                        help="report directory")
    parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                        help="print the report.json path")
    parser.add_argument("--no-open", action="store_true", default=argparse.SUPPRESS,
                        help="write report.html but do not open it in a browser")
    parser.add_argument("--state-import", metavar="FILE", default=argparse.SUPPRESS,
                        help="merge browser-exported marks before rendering")
    parser.add_argument(
        "--severity",
        metavar="LIST",
        default=argparse.SUPPRESS,
        help=(
            "comma-separated severities to collect, or `all` "
            f"(default: {','.join(DEFAULT_SEVERITIES)})"
        ),
    )
    return parser


def build_parser() -> argparse.ArgumentParser:
    common = _credentials_parser()
    report_opts = _report_parser()
    parser = argparse.ArgumentParser(prog="inspectorboard", parents=[common, report_opts])

    sub = parser.add_subparsers(dest="command")
    collect_parser = sub.add_parser("collect", parents=[common], help="collect raw AWS responses")
    collect_parser.add_argument(
        "--dump-fixtures",
        metavar="DIR",
        required=True,
        help="write raw API responses to DIR (unscrubbed: scrub before commit)",
    )
    collect_parser.add_argument(
        "--limit",
        metavar="N",
        type=int,
        help="stop after N active findings — a fast fixture sample, not a full collection",
    )
    _add_severity(collect_parser)

    sub.add_parser(
        "report",
        parents=[common, report_opts],
        help="collect and write report.json (default command)",
    )

    demo_parser = sub.add_parser("demo", help="synthetic report, no AWS")
    demo_parser.add_argument("--instances", metavar="N", type=int, default=50)
    demo_parser.add_argument("--out", metavar="DIR", help="report directory")
    demo_parser.add_argument("--json", action="store_true", help="print the report.json path")
    demo_parser.add_argument("--no-open", action="store_true", help="do not open the report")

    render_parser = sub.add_parser(
        "render", help="rebuild report.html from an existing report.json (no AWS)"
    )
    render_parser.add_argument("report_json", nargs="?", help="default: the latest report")
    render_parser.add_argument("--out", metavar="DIR", help="report directory")
    render_parser.add_argument("--no-open", action="store_true", help="do not open the report")

    script_parser = sub.add_parser(
        "script", parents=[common], help="print the fix script for one instance"
    )
    script_parser.add_argument("instance_id")
    script_parser.add_argument("--out", metavar="DIR", help="report directory")
    script_parser.add_argument(
        "--fresh", action="store_true", help="collect now instead of reading the latest report"
    )
    _add_severity(script_parser)

    rescan_parser = sub.add_parser(
        "rescan-cmd", parents=[common], help="print commands that trigger an inventory collection"
    )
    rescan_parser.add_argument("instance_id")
    rescan_parser.add_argument("--out", metavar="DIR", help="report directory")

    # Bare `inspectorboard` runs `report`, so it needs that subparser's defaults.
    parser.set_defaults(
        severity=",".join(DEFAULT_SEVERITIES),
        out=None,
        json=False,
        no_open=False,
        state_import=None,
    )
    return parser


def _add_severity(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--severity",
        metavar="LIST",
        default=",".join(DEFAULT_SEVERITIES),
        help=(
            "comma-separated severities to collect, or `all` "
            f"(default: {','.join(DEFAULT_SEVERITIES)})"
        ),
    )


def parse_severities(value: str) -> list[str]:
    if value.strip().lower() == "all":
        return list(SEVERITY_ORDER)
    wanted = [item.strip().upper() for item in value.split(",") if item.strip()]
    unknown = [item for item in wanted if item not in SEVERITY_ORDER]
    if unknown or not wanted:
        raise UsageError(
            f"--severity: unknown value {', '.join(unknown) or '(empty)'}. "
            f"Valid: {', '.join(SEVERITY_ORDER)}, all"
        )
    return [severity for severity in SEVERITY_ORDER if severity in wanted]


def cmd_collect(args) -> int:
    session = make_session(getattr(args, "profile", None), getattr(args, "region", None))
    severities = parse_severities(args.severity)
    result = collect(make_clients(session), limit=args.limit, severities=severities)
    written = dump_fixtures(result, args.dump_fixtures)
    print(f"account {result['account']} region {result['region']}")
    print(f"{len(result['raw']['findings'])} active findings ({', '.join(severities)})")
    if severities != SEVERITY_ORDER:
        skipped = [s for s in SEVERITY_ORDER if s not in severities]
        print(f"NOT COLLECTED: {', '.join(skipped)}")
    if args.limit is not None:
        print(f"SAMPLE ONLY: capped at {args.limit} findings, not the full account")
    for path in written:
        print(f"wrote {path}")
    if result["status"]["partial"]:
        for item in result["status"]["partial"]:
            print(f"partial data: {item}", file=sys.stderr)
        return 6
    return 0


def cmd_report(args) -> int:
    session = make_session(getattr(args, "profile", None), getattr(args, "region", None))
    severities = parse_severities(args.severity)
    collected = collect(make_clients(session), severities=severities)

    saved = state.load()
    if args.state_import:
        saved = state.merge(saved, json.loads(Path(args.state_import).read_text()))

    report = state.apply(build_report(collected), saved)
    path = write_report(report, args.out)
    state.save(state.record_run(saved, report))

    print(f"{len(report['instances'])} instances, {len(report['findings'])} findings")
    if report["unscanned"]:
        print(f"UNSCANNED: {len(report['unscanned'])} instances with no active coverage")
    if severities != SEVERITY_ORDER:
        skipped = [s for s in SEVERITY_ORDER if s not in severities]
        print(f"NOT COLLECTED: {', '.join(skipped)}")
    _emit(report, path, args)
    return 6 if report["status"]["partial"] else 0


def _emit(report: dict, path: Path, args) -> None:
    """Write report.html next to report.json, print one path, open it unless told not to."""
    html_path = write_html(report, path)
    print(path if args.json else f"wrote {path}\nwrote {html_path}")
    if not args.no_open:
        webbrowser.open(html_path.as_uri())


def cmd_render(args) -> int:
    """Viewer-only loop: no collection, no state write, just report.json -> report.html."""
    if args.report_json:
        path = Path(args.report_json)
        report = json.loads(path.read_text())
    else:
        found = report_latest(args.out)
        if found is None:
            raise UsageError("no report found — run `inspectorboard` first")
        path, report = found
    html_path = write_html(report, path)
    print(f"wrote {html_path}")
    if not args.no_open:
        webbrowser.open(html_path.as_uri())
    return 0


def cmd_demo(args) -> int:
    report = demo.build(args.instances)
    path = write_report(report, args.out)
    print(f"{len(report['instances'])} instances, {len(report['findings'])} findings (synthetic)")
    _emit(report, path, args)
    return 0


def _load_report(args) -> dict:
    """Latest written report, or a fresh collection with --fresh."""
    if getattr(args, "fresh", False):
        session = make_session(getattr(args, "profile", None), getattr(args, "region", None))
        severities = parse_severities(args.severity)
        return build_report(collect(make_clients(session), severities=severities))
    found = report_latest(args.out)
    if found is None:
        raise UsageError("no report found — run `inspectorboard` first, or pass --fresh")
    path, report = found
    print(f"# from {path}", file=sys.stderr)
    return report


def _find_instance(report: dict, instance_id: str) -> dict:
    for instance in report["instances"]:
        if instance["id"] == instance_id:
            return instance
    raise UsageError(f"{instance_id} is not in the report (no active findings, or not scanned)")


def cmd_script(args) -> int:
    instance = _find_instance(_load_report(args), args.instance_id)
    if not instance.get("script"):
        print(
            f"no script for {instance['id']}: family {instance.get('family')!r} has no supported "
            "package manager, or no finding lists a fixed version. See the report's "
            "remediationText.",
            file=sys.stderr,
        )
        return 0
    print(instance["script"], end="")
    return 0


def cmd_rescan(args) -> int:
    report = _load_report(args)
    _find_instance(report, args.instance_id)  # fail loudly on a typo'd id
    print(rescan_commands(args.instance_id, report.get("rescan", {}).get("associationId")), end="")
    return 0


def _translate(exc: ClientError, profile: str | None) -> InspectorboardError:
    code = exc.response.get("Error", {}).get("Code", "")
    operation = exc.operation_name
    if code in BAD_CREDENTIAL_CODES:
        error = NoCredentialsError(profile)
        error.args = (f"{error.args[0]} ({operation} failed: {code})",)
        return error
    if code in DENIED_CODES:
        return AccessDeniedError(operation)
    message = exc.response["Error"].get("Message")
    return InspectorboardError(f"{operation} failed: {code}: {message}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        try:
            if args.command == "collect":
                return cmd_collect(args)
            if args.command in (None, "report"):
                return cmd_report(args)
            if args.command == "render":
                return cmd_render(args)
            if args.command == "demo":
                return cmd_demo(args)
            if args.command == "script":
                return cmd_script(args)
            if args.command == "rescan-cmd":
                return cmd_rescan(args)
        except ClientError as exc:
            raise _translate(exc, getattr(args, "profile", None)) from exc
        raise UsageError(f"unknown command {args.command!r}")
    except InspectorboardError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    sys.exit(main())
