# inspectorboard

Turn Amazon Inspector EC2 findings into one self-contained HTML dashboard, with a ready-to-review
fix script per instance. One account, one region, your existing role credentials, no server.

**Status:** phases 0–3 shipped — collection, `report.json`, fix scripts, and the HTML viewer all
work end to end. `verify`, state import/export round-trip, and packaging are next
(see [Roadmap](#roadmap)).

## Why

The Inspector console is organized by finding, not by host. You cannot see "patch this box, close
these 40 findings", the remediation text is generic, and after patching you wait an unknown time
for a rescan — sometimes only to learn a reboot was needed. inspectorboard answers the operator's
question instead: *which machine do I touch next, and what exactly do I run on it?*

## Install and run

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/). No AWS keys are ever asked for; the
tool uses your default credential chain (SSO profile, assume-role profile, or instance role).

```bash
# collect and open the dashboard for the current profile and region
uvx --from git+https://github.com/ejoliet/inspectorboard inspectorboard

# explicit profile and region
uvx --from git+https://github.com/ejoliet/inspectorboard inspectorboard --profile ops --region us-east-1

# no AWS at all: synthetic data, to see what the dashboard looks like
uvx --from git+https://github.com/ejoliet/inspectorboard inspectorboard demo
```

A run prints where it wrote, then opens the HTML:

```
account 123456789012 region us-east-1
inspector ec2 scanning: ENABLED
list_findings: ACTIVE, one paginator per severity (CRITICAL, HIGH)
14971 active EC2 package-vulnerability findings
65 instances, 21783 findings
UNSCANNED: 7 instances with no active coverage
NOT COLLECTED: MEDIUM, LOW, INFORMATIONAL, UNTRIAGED
wrote ~/.inspectorboard/reports/123456789012-us-east-1-20261013T230457Z.json
wrote ~/.inspectorboard/reports/123456789012-us-east-1-20261013T230457Z.html
```

By default only **CRITICAL and HIGH** findings are collected; the dashboard always says what was
skipped, so a narrow run can never be mistaken for a clean one. Use `--severity all` for everything.

## Commands

| Command | What it does |
|---------|--------------|
| `inspectorboard` | Collect, write `report.json` + `report.html`, open it. Same as `inspectorboard report`. |
| `inspectorboard report [--json] [--no-open] [--out DIR] [--severity LIST] [--state-import FILE]` | The default command, spelled out. |
| `inspectorboard render [report.json] [--no-open]` | Rebuild the HTML from a report already on disk. No AWS call. Defaults to the latest report. |
| `inspectorboard script <instance-id> [--fresh]` | Print the fix script for one instance. |
| `inspectorboard rescan-cmd <instance-id>` | Print the AWS CLI commands that trigger an inventory collection now. Prints only; runs nothing. |
| `inspectorboard collect --dump-fixtures DIR [--limit N]` | Raw API responses, for test fixtures. Scrub before sharing. |
| `inspectorboard demo [--instances N]` | Synthetic dashboard, no AWS. |

Common flags: `--profile`, `--region` (both work before or after the subcommand), `--out DIR`,
`--severity CRITICAL,HIGH` or `--severity all`, `--json`, `--no-open`.

Exit codes: `0` ok · `2` usage · `3` no credentials · `4` Inspector EC2 scanning not enabled ·
`5` access denied (the message names the missing action) · `6` partial data (report written, with a
banner on the page).

## In the dashboard

- **Instance cards** grouped by severity, sorted by critical count, then high count, then KEV, then name.
- **Filters** that stack: search (name, instance id, CVE, package), severity chips, *fix available*,
  *exploit / KEV*, *running only*. The bar shows "N of M instances" so a filter is never ambiguous.
- **Fix one package, close N findings** — the ten packages that retire the most findings; click one
  to see only the hosts carrying it.
- **Detail panel** per instance: platform, scan mode and age, reboot-likely packages, console and
  Session Manager links, the full generated script (copy or download `.sh`), the rescan commands, and
  a CVE tab with CVSS, EPSS, KEV, advisory links, and installed → fixed versions.
- **Unscanned instances**, grouped by reason — hosts Inspector never covered or that are stopped.
- **AMI view** collapses instances that share an AMI and the same vulnerable package set.
- **Work marks** (*working*, *remediated*) stored in the browser; **Export state** writes a JSON file
  the CLI merges back, after which the next run says *verified*, *awaiting rescan*, or *still open*.
- Keyboard: `/` search · `j`/`k` move · `Enter` open · `Esc` close · `c` copy script · `?` help.
  View state lives in the URL hash, so a reload — or a shared link — restores it.

## The fix scripts

Every Linux instance with a fixable finding gets a script, generated in Python and reviewed by you:

```bash
#!/usr/bin/env bash
# inspectorboard fix script — i-0abc (web-01) — generated 2026-10-13T17:00:00Z
# Findings: 14 (2 critical). Reboot likely: yes (glibc, kernel). REVIEW BEFORE RUNNING.
set -euo pipefail
PKGS=(glibc kernel openssl-libs)

echo "== Preview"
sudo dnf upgrade --assumeno "${PKGS[@]}" || true
read -rp "Apply upgrade? [y/N] " ans; [[ "${ans:-n}" == [yY] ]] || exit 0
...
```

It previews, asks once, upgrades by package **name** (never a pinned build), prints installed vs
fixed, checks whether a reboot is needed, and leaves old-kernel cleanup as a comment. Package names
from advisory data are validated before they reach the shell; pip/npm/jar dependencies are listed
separately as comments, never mixed into the OS command. Supported: Amazon Linux 2023, Amazon
Linux 2, RHEL/CentOS, Ubuntu/Debian. Windows shows Inspector's own text and no script.

**inspectorboard never runs these for you.** Read the script, run it yourself, start with a non-prod host.

## Where files go

Everything lands under `$INSPECTORBOARD_HOME` (default `~/.inspectorboard`), mode `0600`, never in
your working directory:

```
~/.inspectorboard/
├── reports/<account>-<region>-<UTC>.json   # every run, machine-readable
├── reports/<account>-<region>-<UTC>.html   # the dashboard, self-contained
└── state.json                              # marks, acceptances, last-seen keys
```

## Security

- **Credentials:** default boto3 chain only — no key flags, no prompts, nothing written to `~/.aws`.
  IMDSv1 is disabled before the session is created.
- **Read-only:** the only AWS write in the whole tool is the opt-in `verify` subcommand, which sends
  a fixed `rpm -q` / `dpkg-query -W` query over SSM. Nothing installs, upgrades, or reboots.
- **The HTML is offline:** no CDN, no fonts, no `fetch`, no analytics. It works from `file://`, and
  all finding text is escaped, with links restricted to `http(s)` and `rel="noopener noreferrer"`.
- Reports contain account id, instance ids and IPs. They stay on your machine at `0600`.

Read-only IAM for a normal run: `sts:GetCallerIdentity`, `inspector2:BatchGetAccountStatus`,
`inspector2:ListFindings`, `inspector2:BatchGetFindingDetails`, `inspector2:ListCoverage`,
`ec2:DescribeInstances`, `ssm:ListAssociations`. `verify` additionally needs `ssm:SendCommand` and
`ssm:GetCommandInvocation`.

## Configuration

| Flag / env | Default | Notes |
|------------|---------|-------|
| `--profile` / `AWS_PROFILE` | chain default | |
| `--region` / `AWS_REGION` | session region | Required if none resolves; never silently defaulted |
| `--severity LIST` | `CRITICAL,HIGH` | `all` for every severity. What was skipped is shown in the report |
| `--out DIR` | `$INSPECTORBOARD_HOME/reports` | |
| `INSPECTORBOARD_HOME` | `~/.inspectorboard` | Reports and state |
| `INSPECTORBOARD_WORKERS` | `32` | Thread pool size. Collection is network-bound; raise to go faster, lower if Inspector throttles |

## Roadmap

| Phase | Scope | Status |
|-------|-------|--------|
| 0 | Collector, fixtures, scrubber | done |
| 1 | Model, state, `report.json` | done |
| 2 | Fix scripts, `script`, `rescan-cmd` | done |
| 3 | Single-file viewer, `render`, `demo` | done |
| 4 | `verify` over SSM, `state` subcommand, accept-with-expiry, `--parquet` | next |
| 5 | Packaging and `uvx` install polish | planned |

Not planned for v1: multi-account or multi-region reports, a server mode, history and trends, ECR or
Lambda findings, and Windows remediation scripts.

## Development

```bash
uv sync --extra dev
uv run pytest -q
uv run ruff check .
uv run inspectorboard demo --instances 500 --no-open   # performance budget check
```

Runtime dependencies are `boto3` only; `pyarrow` arrives solely through the `[parquet]` extra.

- [`RDD.md`](RDD.md) — the full spec this was built from: feature list, interface contract,
  `report.json` and `state.json` schemas, remediation rules, error table, open questions, build order.
- [`AGENTS.md`](AGENTS.md) — invariants and working rules for coding agents.
- `.claude/skills/` — domain detail for the collector, remediation engine, and viewer.
