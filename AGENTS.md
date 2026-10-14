<!-- AGENTS.md — agent guidance for inspectorboard
     Last reviewed: 2026-10-13  Owner: Emmanuel (ejoliet)
     AIDEV-NOTE: keep ≤ 200 lines; spec lives in RDD.md, user docs in README.md, domain detail in .claude/skills/ -->

# inspectorboard

CLI that turns Amazon Inspector EC2 findings (one account, one region) into a self-contained HTML dashboard with fix scripts and rescan tracking. Spec: `RDD.md`. User docs: `README.md`.

## Project Invariants (DO NOT VIOLATE)

1. **Credentials come only from the boto3 default chain; IMDSv2 only.** No key flags, prompts, env-var writes, or edits to `~/.aws`. Set `AWS_EC2_METADATA_V1_DISABLED=true` before creating the session.
   Blast: leaked keys or IMDSv1 exposure; violates the tool's core promise.
2. **EC2 only, filtered server-side** (`resourceType=AWS_EC2_INSTANCE`, `findingStatus=ACTIVE`, `findingType=PACKAGE_VULNERABILITY`).
   Blast: ECR/Lambda noise and wrong counts in the dashboard.
3. **Read-only by default. The single AWS write is `verify`**: `ssm:SendCommand` of a fixed `rpm -q` / `dpkg-query -W` script, behind an explicit subcommand and confirmation. Never send install, upgrade, or reboot commands.
   Blast: unplanned changes or reboots on production instances.
4. **Never render a "clean" report when data is missing.** Scanning disabled, region unset, or a failed coverage/findings call must produce an exit code or a visible banner.
   Blast: false sense of security; vulnerable hosts look patched.
5. **All logic lives in Python** (grouping, ranking, scripts, reboot flag, mark lifecycle). The viewer only filters and renders precomputed data. Severity order comes from `report.json.severityOrder`, not a JS constant.
   Blast: CLI and HTML disagree on what to run or what is critical.
6. **Viewer is one self-contained HTML file**: no network requests, no CDN, no build step, works from `file://`. Escape all finding text; links only `http(s)` with `rel="noopener noreferrer"`.
   Blast: account data leaves the machine; XSS from vendor advisory text.
7. **Runtime dependencies = `boto3` only.** `pyarrow` only through the `[parquet]` extra. CLI uses `argparse`.
   Blast: slow `uvx` cold start; the frictionless install is the product.
8. **Reports and state never land in the repo or cwd.** Write under `$INSPECTORBOARD_HOME` (default `~/.inspectorboard`), mode `0600`. Committed fixtures are scrubbed (account `123456789012`, RFC 5737 IPs, fake instance ids) via `scripts/scrub_fixtures.py` only.
   Blast: account ids, instance ids, and IPs published on GitHub.
9. **State key = `instanceId|vulnerabilityId|packageName`**, not the finding ARN, until RDD Q1 is resolved.
   Blast: marks lost or applied to the wrong finding after a rescan.

> If an instruction below conflicts with an invariant, the invariant wins.

## Recently Burned

- **2026-10-13**: generated rescan help suggested `ssm send-command --document-name AWS-GatherSoftwareInventory`, which always fails — it is a Policy document, not a Command document → emit only `start-associations-once` on Inspector's association; there is no per-instance inventory trigger.

<!-- AIDEV-BURN: last 3–5 mistakes. Date each. Prune quarterly. -->

- **2026-10-13**: condensed `uv run pytest -q` output reported "53 passed" while hiding 6 collection errors → read the pass count against the previous run, and confirm a green suite with `rtk proxy uv run pytest -q`.

## Workflow

- Follow RDD "Build order" one phase at a time; confirm a short plan before any change touching more than one file.
- Load the matching skill before working in its area:
  - `.claude/skills/inspector-collector/SKILL.md` — `aws.py`, `collect.py`, fixtures
  - `.claude/skills/remediation-engine/SKILL.md` — `remediation/`, `verify.py`
  - `.claude/skills/viewer-single-file/SKILL.md` — `viewer/`, `render.py`, `demo.py`
- Done = `uv run pytest -q` and `uv run ruff check .` pass.
- Do not spend tokens on checks Emmanuel runs himself: no real AWS calls, no browser or visual checks, no `git push`/PRs, no installing heavy deps. End each phase with a **Run these** block of exact commands for him.
- Changes to CLI flags, `report.json`, or `state.json` → update the matching `RDD.md` section (and `README.md` if user-facing) in the same change; bump `schema` on breaking changes.
- New gotcha found → add a dated line to Recently Burned.

## Conventions

- Anchors: `AIDEV-NOTE`, `AIDEV-TODO`, `AIDEV-QUESTION` (links to RDD Open Questions). Preserve them when refactoring.
- Timestamps: UTC ISO 8601 with `Z`, everywhere (JSON, state, filenames).
- AWS clients: one `boto3.Session`; clients created from it; `Config(retries={"mode": "adaptive", "max_attempts": 10})`.
- Generated shell scripts: `#!/usr/bin/env bash`, `set -euo pipefail`, preview before apply.

## Stack

- Lang: Python 3.11+ · Pkg: uv (hatchling) · Test: pytest + botocore Stubber · Lint: ruff
- Viewer: vanilla JS/CSS inlined, data gzip+base64 decoded with `DecompressionStream`
- Run: `uvx --from git+https://github.com/ejoliet/inspectorboard inspectorboard`

## Out of Scope for the Agent

- Multi-account, multi-region, server mode, database, history, React or any frontend build.
- Windows remediation scripts (Inspector text only).
- Editing `tests/fixtures/` by hand; regenerate through the scrub script.
