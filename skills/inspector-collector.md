---
name: inspector-collector
description: How inspectorboard talks to AWS — session setup (default chain, IMDSv2 only), Amazon Inspector v2 list_findings/list_coverage/batch_get_finding_details/batch_get_account_status, ec2.describe_instances and ssm.list_associations calls, filters, pagination, threading, retries, field paths, and fixture capture/scrubbing. Use when editing src/inspectorboard/aws.py, collect.py, scripts/scrub_fixtures.py, or tests that stub AWS.
---

# Inspector collector

## Session

```python
# AIDEV-NOTE: invariant 1 — default chain only, IMDSv2 only
os.environ.setdefault("AWS_EC2_METADATA_V1_DISABLED", "true")
session = boto3.Session(profile_name=profile, region_name=region)  # both may be None
if session.region_name is None: raise RegionUnsetError
if session.get_credentials() is None: raise NoCredentialsError
cfg = Config(retries={"mode": "adaptive", "max_attempts": 10}, max_pool_connections=16)
```

Clients are thread-safe; sessions are not. Create all clients in the main thread, share them with workers.

## Call sequence

1. `sts.get_caller_identity` → account id.
2. `inspector2.batch_get_account_status(accountIds=[acct])` → if EC2 status is not `ENABLED`, raise `InspectorNotEnabledError` (exit 4). Do not continue.
3. In parallel (`ThreadPoolExecutor`, ≤ 8 workers):
   - `list_findings` ACTIVE — **one paginator per severity** so pages fetch in parallel. Filters:
     ```python
     eq = lambda v: {"comparison": "EQUALS", "value": v}
     {"resourceType": [eq("AWS_EC2_INSTANCE")],
      "findingStatus": [eq("ACTIVE")],
      "findingType":   [eq("PACKAGE_VULNERABILITY")],
      "severity":      [eq(sev)]}
     ```
   - `list_findings` CLOSED with `updatedAt` ≥ `state.lastRunAt` (for F13). Skip on first run.
   - Suppressed count: same filter with `findingStatus=SUPPRESSED`, count only.
   - `list_coverage` with `resourceType=AWS_EC2_INSTANCE`.
   - `ec2.describe_instances` paginator (exclude `terminated`).
   - `ssm.list_associations` → find the Inspector inventory association (name prefix `InspectorInventoryCollection`); record id or `null`. AccessDenied here is a banner, not a failure.
4. `batch_get_finding_details` for ACTIVE finding ARNs, chunked to the API maximum. Read limits from the local botocore model instead of guessing:
   ```bash
   uv run python -c "import botocore.session as s; m=s.get_session().get_service_model('inspector2'); print(m.operation_model('BatchGetFindingDetails').input_shape.members['findingArns'].metadata); print(m.operation_model('ListFindings').input_shape.members['maxResults'].metadata)"
   ```
   Use the max `maxResults` for `list_findings`.

Optional calls (coverage, details, SSM, CLOSED) failing → append to `status.partial` and continue (exit 6). Findings or account-status failing → hard error.

## Field paths (finding → model)

| Model field | Source |
|-------------|--------|
| `arn` | `findingArn` |
| `instanceId` | `resources[0].id` where `resources[0].type == "AWS_EC2_INSTANCE"` |
| instance metadata | `resources[0].details.awsEc2Instance` (`imageId`, `platform`, `type`, `ipV4Addresses`, `launchedAt`) |
| `vulnId` | `packageVulnerabilityDetails.vulnerabilityId` |
| `severity`, `title`, `description` | same names |
| `inspectorScore` | `inspectorScore`; adjusted vector in `inspectorScoreDetails.adjustedCvss` |
| `cvss` | from `packageVulnerabilityDetails.cvss[]`, prefer `source == "NVD"` |
| `packages[]` | `packageVulnerabilityDetails.vulnerablePackages[]`: `name`, `epoch`, `version`, `release`, `arch`, `fixedInVersion`, `packageManager`, `remediation`, `filePath` |
| `fixAvailable`, `exploitAvailable` | same names (`YES`/`NO`/`PARTIAL`) |
| `remediationText` | `remediation.recommendation.text` |
| `sourceUrl`, `refs` | `packageVulnerabilityDetails.sourceUrl`, `referenceUrls` |
| `epss` | `epss.score` (finding) or details `epssScore` |
| `kev` | details `cisaData` present |

Verify every path against captured fixtures in Phase 0; fix this table if anything differs.

One finding can list several vulnerable packages: emit one model row **per package** with key `instanceId|vulnId|packageName` (AGENTS invariant 9).

Installed version string: `f"{epoch}:{version}-{release}"` when epoch is non-zero, else `f"{version}-{release}"`; keep the raw parts for comparison.

## Coverage

- `scanStatus.statusCode` `ACTIVE`/`INACTIVE` + `scanStatus.reason` → unscanned row when not ACTIVE.
- `scanMode` → ETA in report: agent-based ~30 min (SSM inventory cycle), agentless ~24 h.
- `lastScannedAt` → mark lifecycle.
- Instance in `describe_instances` but absent from coverage → unscanned, reason `NOT_IN_COVERAGE`.
- Platform family: map from coverage `resourceMetadata.ec2.platform` and finding `awsEc2Instance.platform`. Exact strings are README Q3: map by prefix in `remediation/families.py`, unknown → `other`, and add a test for every string seen in fixtures.

## Fixtures

- `inspectorboard collect --dump-fixtures DIR` writes raw JSON responses per call into `tests/fixtures/raw/` (gitignored).
- `scripts/scrub_fixtures.py raw/ fixtures/` replaces: account ids → `123456789012`; instance ids → deterministic `i-0000000000000NNNN`; AMI, subnet, VPC ids and ARNs accordingly; IPv4 → `192.0.2.x` / `198.51.100.x`; tag values except `Name` → `redacted`; `Name` → `host-NN`. Keep CVE ids, packages, versions, platforms, severities unchanged.
- Scrubber is idempotent; a test asserts no 12-digit number other than `123456789012` remains.

## Testing

- `botocore.stub.Stubber` per client; assert the exact `filterCriteria` sent (AGENTS invariant 2).
- Cover: pagination across ≥ 3 pages, throttling retry, coverage AccessDenied → banner, account status disabled → exit 4, zero findings with scanning enabled → valid empty report.
