# inspectorboard — RDD (spec)

> One command → a local, single-file dashboard of Amazon Inspector findings for your EC2 instances, with per-instance fix scripts and rescan tracking. Role credentials only.

This is the design document the tool is built from. User-facing docs live in
[`README.md`](README.md); agent rules in [`AGENTS.md`](AGENTS.md).

Status (2026-10-13): **phases 0–3 implemented and running against a real account**
(65 instances, 14,971 CRITICAL/HIGH findings). Phase 4 (`verify`, `state`, `--parquet`) and
phase 5 (packaging) are open. Sections below are the spec as written; the
"Build order" and "Features" tables carry the current status, and deviations taken during
implementation are logged in `implementation-notes.md`.

## Purpose

**Problem.** The Inspector console is organized by finding, not by instance. Remediation text is generic. After patching, you wait an unknown time for a rescan, and sometimes discover a reboot was needed.

**Solution.** A CLI that collects EC2 findings with your existing role credentials and writes one self-contained HTML report: instances grouped by severity, filters, a detail panel per instance and CVE, a generated fix script per instance, and local work marks that verify themselves on the next run.

**Who.** One operator patching EC2 (AL2023, AL2, RHEL-family, Ubuntu) in a single AWS account and region.

## Quick start

```bash
# current profile/region, opens the report in your browser
uvx --from git+https://github.com/ejoliet/inspectorboard inspectorboard

# explicit profile and region
uvx --from git+https://github.com/ejoliet/inspectorboard inspectorboard --profile ops --region us-east-1

# no AWS needed: synthetic data, for UI review
uvx --from git+https://github.com/ejoliet/inspectorboard inspectorboard demo
```

## Architecture

```
default credential chain (env / SSO profile / assume-role / IMDSv2 role)
        │
        ▼
collector (boto3, threads)          remediation engine (pure Python)
  inspector2.batch_get_account_status      platform family → script
  inspector2.list_findings  (EC2, ACTIVE)  reboot-likely flag
  inspector2.list_findings  (CLOSED, since last run)
  inspector2.batch_get_finding_details (EPSS, CISA KEV)
  inspector2.list_coverage   (scan mode, lastScannedAt, unscanned)
  ec2.describe_instances     (Name, state, AMI)
  ssm.list_associations      (Inspector inventory association id)
        │                               │
        └──────────► model + joins ◄────┘
                         │   + state.json (marks)
                         ▼
          report.json (always) ─► report.html (data gzipped+base64 inline)
                         ▼
          $INSPECTORBOARD_HOME/reports/<account>-<region>-<UTC>.html → browser
```

> 💡 All logic (grouping, ranking, scripts, mark verification) runs in Python. The viewer only filters and renders precomputed data, so the CLI and the HTML can never disagree.

## Features (v1)

| ID | Feature | Done when | Status |
|----|---------|-----------|--------|
| F1 | Instance cards grouped by max severity (Critical → Untriaged); inside a group sort by critical count, high count, KEV, name | Demo data renders in correct order | done (phase 3) |
| F2 | Filters: one search box (name, instance ID, CVE, package), severity chips, toggles *fix available*, *exploit/KEV*, *running only*, *mark* | All combinations update in < 16 ms on 10k findings | done (phase 3) |
| F3 | Detail panel (slide-over; full-screen sheet on narrow screens). Instance tab: metadata, scan mode, last scanned, console + Session Manager links, CVE list. CVE tab: CVSS score + vector, EPSS, KEV, links (source, NVD, vendor), packages installed → fixed, Inspector remediation text | Panel opens from card click, URL hash, keyboard | done (phase 3) |
| F4 | Unscanned instances row: in `describe_instances` but coverage missing or `INACTIVE`, with reason | Shown above groups, never hidden | done (phase 3) |
| F5 | "Fix one package, close N findings" ranking per platform family | Top 10 shown; click filters cards | done (phase 3) |
| F6 | Work marks: *working*, *remediated*, *accepted until date* (per finding), auto-verified on next run (see Mark lifecycle) | Lifecycle tests pass | partial — browser marks + export done; `state import`/`mark` CLI is phase 4 |
| F7 | Per-instance fix script (copy, download `.sh`, or `inspectorboard script i-…`) | Golden tests per platform family | done (phase 2) |
| F8 | Reboot-likely flag on cards, computed before patching | Flag matches reboot package set | done (phase 2) |
| F9 | Rescan helper: shows scan mode, last scanned, expected wait, and prints the commands to trigger inventory now | Commands use real association id | done (phase 2) |
| F10 | `inspectorboard verify i-…` (opt-in): runs a read-only package query via SSM and marks findings *locally verified* | Only write path; confirmation required | phase 4 |
| F11 | AMI grouping view: instances with same AMI and same vulnerable package set collapse into one group | Toggle switches views | done (phase 3) |
| F12 | No-fix lane: `fixAvailable=NO` findings leave the work queue; accept with reason + expiry; export Markdown for tickets | Expired acceptances reappear | partial — `no fix` badge only; accept-with-expiry and Markdown export are phase 4 |
| F13 | "Resolved since last run" strip | Count matches CLOSED findings since previous run | partial — `lastSeenKeys` diff (Q4 fallback); CLOSED join is phase 4 |
| F14 | Keyboard (`/` search, `j`/`k` move, `Enter` open, `Esc` close, `?` help), dark/light auto, URL-hash state, copy link to instance or CVE | Reload restores view from hash | done (phase 3) |
| F15 | Optional `--parquet` writes `findings.parquet` (requires `[parquet]` extra) | File readable by DuckDB/pandas | phase 4 |

## Mark lifecycle (F6, F13)

Marks live in `$INSPECTORBOARD_HOME/state.json`. The HTML cannot write files, so marks set in the browser go to `localStorage` and an **Export state** button downloads a JSON file; the CLI merges it with `inspectorboard state import <file>` (or `--state-import <file>` on the next run).

| Mark at last run | Condition on this run | Status shown |
|------------------|-----------------------|--------------|
| remediated | all marked findings gone (CLOSED or absent) | **verified** (green), stays until cleared |
| remediated | `lastScannedAt <= markedAt` | **awaiting rescan**, ETA: agent-based ~30 min, agentless ~24 h |
| remediated | `lastScannedAt > markedAt`, findings remain, reboot-likely | **still open: reboot likely needed** |
| remediated | `lastScannedAt > markedAt`, findings remain, not reboot-likely | **still open: package not upgraded or repo lacks fix** (AL2023: check release version) |
| working | any | **working** (no automation) |
| accepted (finding) | `until` in future / past | hidden from queue / reappears with "acceptance expired" |

Mark key: `instanceId|vulnerabilityId|packageName` (not finding ARN; see Open Questions).

`instance.mark.status` values written by `state.apply()`: `verified`, `awaiting_rescan`,
`still_open_reboot`, `still_open_not_upgraded`, `working`, and `still_open` — the last one
only while `rebootLikely` is `null` (phase 1), since neither "still open" branch can be
claimed without the reboot package set.

## Recommended stack

Decisions locked in planning; stack is stdlib + boto3, so popularity research was skipped.

| Layer | Chosen | Why | Rejected |
|-------|--------|-----|----------|
| CLI | `argparse` | Zero deps, fast `uvx` install | typer, click |
| AWS | `boto3` (adaptive retries, thread pool) | Default credential chain, paginators | aioboto3 (extra deps, little gain) |
| Viewer | Vanilla JS + inline CSS, `DecompressionStream('gzip')` | No build, works from `file://`, offline | React/Vite, DuckDB-WASM (startup cost, no gain at this size) |
| Packaging | `uv`, hatchling, `[project.scripts]` | `uvx --from git+…` one-liner | pipx-only |
| Tests | pytest + `botocore.stub.Stubber` | No network, no moto coverage gaps | moto |
| Lint | ruff | Fast, single tool | black + flake8 |
| Parquet | pyarrow via `[parquet]` extra only | Keeps default install light | always-on pyarrow |

## Repository layout

```
inspectorboard/
├── pyproject.toml
├── README.md  RDD.md  AGENTS.md  CLAUDE.md
├── .claude/skills/              # agent skills (collector, remediation, viewer)
├── src/inspectorboard/
│   ├── cli.py                   # argparse entry; subcommands
│   ├── aws.py                   # session factory (IMDSv2-only), clients, retry config
│   ├── collect.py               # Inspector/EC2/SSM calls, pagination, threads
│   ├── model.py                 # dataclasses, SEVERITY_ORDER, joins, grouping, ranking
│   ├── state.py                 # state.json load/merge/import, mark lifecycle
│   ├── remediation/
│   │   ├── families.py          # platform → family (al2023, al2, rhel, ubuntu, windows, other)
│   │   ├── scripts.py           # script generation per family
│   │   ├── reboot.py            # reboot-likely package set
│   │   └── versions.py          # rpmvercmp + dpkg compare
│   ├── verify.py                # opt-in SSM package query (F10)
│   ├── render.py                # report.json → report.html (inline gzip+base64)
│   ├── demo.py                  # synthetic dataset generator
│   └── viewer/                  # index.html template, app.js, app.css (inlined at render)
└── tests/
    ├── fixtures/                # scrubbed real API responses (committed)
    ├── golden/                  # expected fix scripts per family
    └── test_*.py
```

## Prerequisites

| Requirement | Notes |
|-------------|-------|
| Python 3.11+, `uv` | `curl -LsSf https://astral.sh/uv/install.sh \| sh` |
| Role-based AWS credentials | SSO profile, assume-role profile, or instance/container role. Static keys are not supported by design. |
| Inspector EC2 scanning enabled | Tool exits with a clear message otherwise |

Read-only IAM policy (default run):

| Action | Used for |
|--------|----------|
| `sts:GetCallerIdentity` | Account id in report |
| `inspector2:BatchGetAccountStatus` | Detect EC2 scanning disabled |
| `inspector2:ListFindings` | Findings |
| `inspector2:BatchGetFindingDetails` | EPSS, CISA KEV, exploit evidence |
| `inspector2:ListCoverage` | Scan mode, last scanned, unscanned |
| `ec2:DescribeInstances` | Name tag, state, AMI |
| `ssm:ListAssociations` | Inspector inventory association id for F9 |

Opt-in for `verify` only: `ssm:SendCommand` (document `AWS-RunShellScript`, scoped to target instances), `ssm:GetCommandInvocation`.

## Configuration reference

| Flag / env | Type | Default | Notes |
|------------|------|---------|-------|
| `--profile` / `AWS_PROFILE` | str | chain default | |
| `--region` / `AWS_REGION` | str | session region | **Required** if none resolves; never silently defaulted |
| `--out DIR` | path | `$INSPECTORBOARD_HOME/reports` | |
| `--no-open` | flag | off | Don't open browser |
| `--json` | flag | off | Also print report path of `report.json` |
| `--parquet` | flag | off | Needs `inspectorboard[parquet]` |
| `--state-import FILE` | path | — | Merge browser-exported marks before rendering |
| `--include-suppressed` | flag | off | Default shows only ACTIVE, with suppressed count |
| `--severity LIST` | str | `CRITICAL,HIGH` | Severities to collect; `all` for every severity. Anything omitted is never fetched; what was collected is recorded in `status.severities` and must be shown as a banner |
| `INSPECTORBOARD_HOME` | path | `~/.inspectorboard` | State, reports |
| `INSPECTORBOARD_WORKERS` | int | `32` | Thread pool size and (×2) connection pool. Collection is network-bound; raise to go faster, lower if Inspector throttles hard |
| `AWS_EC2_METADATA_V1_DISABLED` | — | set to `true` by the tool | Forces IMDSv2 |

## Interface contract

### CLI

```
inspectorboard [report] [flags]            collect + render + open (default)
inspectorboard demo [--instances N] [--out DIR] [--json] [--no-open]
                                           synthetic report, no AWS
inspectorboard render [report.json] [--out DIR] [--no-open]
                                           rebuild report.html from an existing report.json (no AWS)
inspectorboard collect --dump-fixtures DIR [--limit N] [--severity LIST]
                                           raw API responses for test fixtures (scrub before commit);
                                           --limit N stops after N active findings (sample, not a full run);
                                           --severity LIST overrides the CRITICAL,HIGH default (`all` for every severity)
inspectorboard script <instance-id> [--fresh] [--out DIR]
                                           print fix script (from the latest report, or --fresh to collect)
inspectorboard rescan-cmd <instance-id> [--out DIR]
                                           print commands to trigger inventory collection now
inspectorboard verify <instance-id> [--yes] read-only package query via SSM (opt-in write path)
inspectorboard state show|import <file>|mark <instance-id> <working|remediated|clear>
```

Exit codes: `0` ok, `2` usage, `3` no credentials, `4` Inspector EC2 scanning not enabled, `5` access denied (message names the missing action), `6` partial data (report written with banner).

### report.json (schema 1, abbreviated)

```json
{
  "schema": 1, "generatedAt": "2026-10-13T17:00:00Z",
  "account": "123456789012", "region": "us-east-1",
  "status": {"ec2Scanning": "ENABLED", "partial": [], "suppressedCount": 3,
             "severities": ["CRITICAL","HIGH"], "sampleLimit": null},
  "severityOrder": ["CRITICAL","HIGH","MEDIUM","LOW","INFORMATIONAL","UNTRIAGED"],
  "instances": [{
    "id": "i-0abc", "name": "jenkins-master", "state": "running",
    "family": "al2023", "platform": "AMAZON_LINUX_2023", "amiId": "ami-…",
    "scan": {"status": "ACTIVE", "reason": null, "mode": "EC2_SSM_AGENT_BASED", "lastScannedAt": "…"},
    "maxSeverity": "CRITICAL", "counts": {"CRITICAL": 2, "HIGH": 5},
    "kev": true, "fixPct": 0.86, "rebootLikely": true, "rebootPackages": ["glibc","kernel"], "amiGroup": "g3",
    "mark": {"value": "remediated", "markedAt": "…", "status": "awaiting_rescan"},
    "findingKeys": ["i-0abc|CVE-2026-1234|openssl-libs"],
    "script": "#!/usr/bin/env bash\n…"
  }],
  "findings": [{
    "key": "i-0abc|CVE-2026-1234|openssl-libs", "arn": "arn:aws:inspector2:…",
    "instanceId": "i-0abc", "vulnId": "CVE-2026-1234", "title": "…",
    "severity": "CRITICAL", "inspectorScore": 9.8,
    "cvss": {"score": 9.8, "vector": "CVSS:3.1/…", "source": "NVD"},
    "epss": 0.42, "kev": true, "exploitAvailable": "YES", "fixAvailable": "YES",
    "firstObservedAt": "…", "lastObservedAt": "…",
    "packages": [{"name": "openssl-libs", "installed": "1:3.0.8-1.amzn2023", "fixedIn": "1:3.0.8-2.amzn2023", "manager": "OS", "arch": "x86_64"}],
    "remediationText": "…", "sourceUrl": "…", "refs": ["…"],
    "accepted": null
  }],
  "packageRanking": [{"package": "openssl-libs", "family": "al2023", "findings": 40, "instances": 12, "maxSeverity": "CRITICAL"}],
  "amiGroups": [{"id": "g3", "amiId": "ami-…", "instances": ["i-0abc","i-0def"], "packages": ["openssl-libs"]}],
  "unscanned": [{"id": "i-0xyz", "name": "…", "reason": "NOT_IN_COVERAGE"}],
  "resolvedSinceLastRun": {"since": "…", "count": 7, "items": [{"instanceId": "i-0abc", "vulnId": "CVE-…"}]},
  "rescan": {"associationId": "…", "agentBasedEta": "PT30M", "agentlessEta": "P1D"}
}
```

### state.json (schema 1)

```json
{
  "schema": 1, "account": "123456789012", "region": "us-east-1",
  "lastRunAt": "…", "lastSeenKeys": ["i-0abc|CVE-…|pkg"],
  "marks": {"i-0abc": {"value": "remediated", "markedAt": "…", "keysAtMark": ["…"], "note": ""}},
  "accepted": {"i-0abc|CVE-…|pkg": {"until": "2026-12-31", "reason": "no vendor fix", "at": "…"}},
  "verified": {"i-0abc|CVE-…|pkg": {"at": "…", "installed": "…"}}
}
```

Merge rule on import: per key, newest timestamp wins; never delete keys absent from the import.

## Remediation rules (summary)

Full rules in `.claude/skills/remediation-engine/SKILL.md`.

- Families: `al2023` (dnf), `al2` (yum), `rhel` (dnf/yum by major version), `ubuntu`/`debian` (apt), `windows` and `other` → Inspector text only, no script.
- Script = preview → confirm → upgrade named packages → verify installed vs fixed → reboot check → commented kernel cleanup to run after reboot.
- Reboot-likely set: kernel*, glibc*, openssl-libs, systemd*, dbus*, linux-image-*, libc6.
- Non-OS package managers (pip, npm, jar…) → listed separately as app dependencies with a manager-specific hint, never mixed into the OS command.
- AL2023: if verify shows installed < fixed after upgrade, the fix may be in a newer release version; script prints `dnf check-release-update` guidance.

## Error handling

| Error | Cause | Behavior |
|-------|-------|----------|
| `NoCredentialsError` | Chain empty | Exit 3; print `aws sso login --profile …` hint |
| `RegionUnsetError` | No region resolved | Exit 2; ask for `--region` |
| `InspectorNotEnabledError` | EC2 scanning off | Exit 4; never renders an empty "clean" report |
| `AccessDeniedError(action)` | Missing IAM | Exit 5 for findings; for coverage/details/SSM: render with banner, exit 6 |
| Throttling | API limits | botocore `adaptive` retry mode, `max_attempts=10` |
| `PartialDataError` | Any optional call failed | Report banner lists what is missing |

## Security

- No static keys: no key flags, no prompts, no writes to `~/.aws`.
- IMDSv2 only (`AWS_EC2_METADATA_V1_DISABLED=true` before session creation).
- Reports contain account id, instance ids, IPs: written under `$INSPECTORBOARD_HOME`, mode `0600`, never into the current directory.
- Viewer makes no network requests; all finding text is escaped; links limited to `http(s)` with `rel="noopener noreferrer"`.
- `verify` sends only a fixed query script (`rpm -q` / `dpkg-query -W`) built from package names validated against `^[A-Za-z0-9._+:-]+$`.

## Performance budgets

| Metric | Budget (10k findings, 500 instances) |
|--------|--------------------------------------|
| Collection | < 30 s |
| Default install (`uvx` cold) | < 10 s |
| HTML size | < 3 MB |
| Time to first cards | < 300 ms |
| Filter update | < 16 ms |

## Testing

| Suite | Covers |
|-------|--------|
| `test_collect.py` | Pagination, filters sent, threads, retries, partial data (Stubber) |
| `test_model.py` | Grouping order, ranking, AMI groups, unscanned detection |
| `test_state.py` | Mark lifecycle table, import merge, accepted expiry |
| `test_remediation.py` | Family detection, golden scripts, reboot flag, version compare |
| `test_render.py` | HTML is self-contained (no `src=http`, no `fetch(`), data round-trips |
| `test_verify.py` | Command content, package name validation, confirmation |

## Non-goals (v1)

- Multi-account / delegated admin, multi-region in one report.
- Server mode, live refresh, database, history/trends.
- Running upgrades or reboots from the tool.
- ECR, Lambda, code-repository findings.
- Windows remediation scripts.
- Network reachability findings.

## Open questions

| # | Question | How to settle (Gate 0) |
|---|----------|------------------------|
| Q1 | Is a finding ARN stable across rescans for the same instance + CVE + package? | Capture findings before/after a rescan; if stable, add ARN as secondary key |
| ~~Q2~~ | **Half resolved 2026-10-13.** `AWS-GatherSoftwareInventory` is a Policy document; `ssm send-command` rejects it (`InvalidDocument: … Only type: 'Command' is supported`), so there is no per-instance trigger. `start-associations-once` on Inspector's association is the only supported nudge | Remaining: time how long `lastScannedAt` takes to move after the association runs |
| ~~Q3~~ | **Resolved 2026-10-13.** Finding `resources[].details.awsEc2Instance.platform`: `AMAZON_LINUX_2023`, `AMAZON_LINUX_2`, `UBUNTU_20_04`. Coverage `resourceMetadata.ec2.platform` is `LINUX` for every row, so family detection must read findings, never coverage | Done |
| Q4 | How long CLOSED findings stay listable (affects F13 when runs are far apart) | Fall back to `lastSeenKeys` diff when CLOSED list is empty |
| Q5 | Final name | `inspectorboard` unless taken on GitHub/PyPI |

## Agent build instructions

> Implement from this RDD and the skills in `.claude/skills/`. Do not call real AWS; do not open browsers; do not push. End every phase with a "Run these" block of commands for Emmanuel.

### Build order

| Phase | Deliverable | Done when (agent) | Emmanuel runs | Status | Status |
|-------|-------------|-------------------|---------------|--------|--------|
| 0 Gate | `collect.py`, `aws.py`, `inspectorboard collect --dump-fixtures DIR` + `scripts/scrub_fixtures.py` | Stubber tests pass | Dump + scrub on real account; time collection; answer Q1–Q3 | done 2026-10-13 |
| 1 | `model.py`, `state.py`, report.json | Model + state tests pass on scrubbed fixtures | `inspectorboard --json --no-open` on real account | done 2026-10-13 |
| 2 | `remediation/`, `script`, `rescan-cmd` | Golden tests pass for al2023, al2, rhel, ubuntu | Run one generated script on a non-prod instance | done 2026-10-13, script not yet run on a host |
| 3 | `viewer/`, `render.py`, `demo.py` | Render tests pass; HTML < 3 MB for 10k-finding demo | `uv run inspectorboard demo --instances 500`; review on desktop + phone width | done 2026-10-13 |
| 4 | `verify`, `--state-import`, `--parquet` | Verify tests pass | `verify` on one non-prod instance | next |
| 5 | Packaging | `uv build` succeeds; entry point works | `uvx --from git+https://github.com/ejoliet/inspectorboard inspectorboard demo` | planned |

### Acceptance criteria

- [x] `uv run pytest -q` and `uv run ruff check .` pass (100 tests, 2026-10-13)
- [x] Runtime dependency list is exactly `boto3`
- [x] Generated HTML contains no external URLs in `src`/`href` of scripts or styles and no `fetch(`
      (`test_render.py`)
- [ ] Empty findings + scanning disabled → exit 4, no HTML (collector raises; no end-to-end test yet)
- [ ] Mark lifecycle table fully covered by tests
- [ ] RDD and README CLI, config, and schema sections match the code

### Measured against the spec

| Budget | Target | Measured |
|--------|--------|----------|
| Collection | < 30 s per 10k findings | ~133 s per 10k at `INSPECTORBOARD_WORKERS=8`; 14,971 CRITICAL/HIGH findings in ~11 min. **Missed** — see `implementation-notes.md` |
| HTML size | < 3 MB at 10k findings | 0.43 MB at 8,423 findings |
| Time to first cards / filter update | < 300 ms / < 16 ms | not yet measured in DevTools |

## Next steps

1. Run a generated fix script on a non-prod instance (the one phase 2 step still open).
2. Phase 4: `verify` over SSM, `state show|import|mark`, accept-with-expiry (F12), `--parquet` (F15),
   and `remediation/versions.py` (rpmvercmp / dpkg compare) that `verify` needs.
3. Settle Q1 (ARN stability across rescans), Q2 (fastest inventory trigger) and Q4 (CLOSED listing
   window) from a real rescan; they shape the state key and F13.
4. Phase 5: packaging, then the `uvx --from git+…` install check.
5. Collection is over the <30 s/10k budget (~133 s/10k). Decide whether to tune or to move the
   budget; `INSPECTORBOARD_WORKERS` is the current lever.
