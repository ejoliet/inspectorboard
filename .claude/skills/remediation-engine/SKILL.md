---
name: remediation-engine
description: Rules for inspectorboard's remediation engine — platform family detection, per-instance fix script generation (dnf/yum/apt), reboot-likely detection, AL2023 release-version gotcha, old-kernel cleanup, non-OS package handling, rpm/dpkg version comparison, package ranking, AMI grouping, and the read-only SSM verify command. Use when editing src/inspectorboard/remediation/, verify.py, or golden script tests.
---

# Remediation engine

Pure functions, no AWS calls. Input: model instance + its findings. Output: script text, `rebootLikely`, ranking rows, AMI groups.

## Families

| Family | Manager | Upgrade | Reboot check |
|--------|---------|---------|--------------|
| `al2023` | dnf | `sudo dnf upgrade -y PKGS` | `sudo dnf needs-restarting -r` (exit 1 = reboot needed) |
| `al2` | yum | `sudo yum update -y PKGS` | `sudo needs-restarting -r` (needs `yum-utils`) |
| `rhel` | dnf (8+) / yum (7) | as above by major version | as above |
| `ubuntu`, `debian` | apt | `sudo apt-get update && sudo apt-get install --only-upgrade -y PKGS` | `[ -f /var/run/reboot-required ]` |
| `windows`, `other` | — | no script; show Inspector `remediationText` | — |

Use package **names**, not pinned versions: exact fixed builds are often superseded and pinning fails. Verify against `fixedIn` afterward.

## Script template (al2023)

```bash
#!/usr/bin/env bash
# inspectorboard fix script — i-0abc (host-01) — generated 2026-10-13T17:00:00Z
# Findings: 14 (2 critical). Reboot likely: yes (kernel, glibc). REVIEW BEFORE RUNNING.
set -euo pipefail
PKGS=(glibc kernel openssl-libs)

echo "== Preview"
sudo dnf upgrade --assumeno "${PKGS[@]}" || true
read -rp "Apply upgrade? [y/N] " ans; [[ "${ans:-n}" == [yY] ]] || exit 0

sudo dnf upgrade -y "${PKGS[@]}"

echo "== Installed vs fixed"
printf '%-20s %-35s %s\n' PACKAGE INSTALLED FIXED_IN
printf '%-20s %-35s %s\n' glibc "$(rpm -q --qf '%{EPOCH}:%{VERSION}-%{RELEASE}' glibc | sed 's/^(none)://')" "2.34-117.amzn2023"
# ... one line per package
echo "If INSTALLED is older than FIXED_IN, the fix may be in a newer AL2023 release:"
echo "  sudo dnf check-release-update"
echo "  sudo dnf upgrade --releasever=latest ${PKGS[*]}"

echo "== Reboot check"
if ! sudo dnf needs-restarting -r; then echo ">>> REBOOT REQUIRED"; fi

# After reboot into the new kernel, remove old kernels so findings on them close:
#   sudo dnf remove --oldinstallonly -y
# Then trigger a rescan:  inspectorboard rescan-cmd i-0abc
```

Rules:
- Deduplicate and sort package names; one array per script.
- Kernel cleanup is always a **comment**, never executed (the running kernel must be the new one first).
- The AL2023 release-version hint appears only for `al2023`.
- apt variant uses `dpkg-query -W -f='${Version}' PKG` for the table.
- Validate every package name against `^[A-Za-z0-9._+:-]+$`; anything else goes to a "manual" comment list (prevents shell injection from advisory data).

## Non-OS packages

`packageManager` other than the OS manager (e.g. `PYTHONPKG`, `NODEPKG`, `JAR`, `GOBINARY`, `GEMSPEC`): never in the OS command. Emit a separate commented section:

```bash
# App dependencies (not managed by dnf) — update in the application, then redeploy:
#   requests 2.31.0 → 2.32.4   (pip)  path: /opt/app/venv/...
```

Use `filePath` when present. Confirm enum values against fixtures.

## Reboot-likely

`rebootLikely = any(name matches REBOOT_PATTERNS)` with
`kernel*`, `glibc*`, `openssl-libs`, `systemd*`, `dbus*`, `linux-image-*`, `linux-modules-*`, `libc6`, `libssl3`.
Store the matched names; the card tooltip shows them. Old kernel packages left installed also keep findings open — mention in the "still open" diagnostic.

## Version comparison

- `versions.rpmvercmp(a, b)`: rpm segment algorithm (epoch, then version, then release; alnum segments; `~` sorts before anything, `^` after). Tests: `1.0~rc1 < 1.0`, `1.0 < 1.0^post`, `2:1.0 > 1:9.9`, `1.0a < 1.0.1`.
- `versions.dpkg_compare(a, b)`: Debian policy algorithm.
- Used by `verify` and the "still open" diagnostics. Never shell out to `rpm` locally.

## Ranking and grouping

- `packageRanking`: group findings by `(family, package)`; rank by max severity, then findings closed, then instances touched. Exclude `fixAvailable == NO`.
- `amiGroups`: key = `(amiId, frozenset(vulnerable package names))`; only groups with ≥ 2 instances.

## Verify (the opt-in write path, AGENTS invariant 3)

- Document `AWS-RunShellScript`; command built only from validated names:
  `rpm -q --qf '%{NAME} %{EPOCH}:%{VERSION}-%{RELEASE}\n' PKGS 2>&1 || true`
  (apt: `dpkg-query -W -f='${Package} ${Version}\n' PKGS 2>&1 || true`).
- Require `--yes` or interactive confirmation that shows the exact command and instance.
- Poll `get_command_invocation` until terminal; parse; compare with `fixedIn`; write `state.verified[key]` for satisfied ones.
- Test asserts the command contains none of `upgrade`, `install`, `update`, `reboot`, `remove`.

## Rescan commands (printed, never executed)

```bash
# Re-run Inspector's inventory association now (all of its targets)
aws ssm start-associations-once --association-ids <associationId>
# Watch inventory land, then watch Inspector pick it up
aws ssm describe-instance-associations-status --instance-id i-0abc
aws inspector2 list-coverage --filter-criteria '{"resourceId":[{"comparison":"EQUALS","value":"i-0abc"}]}'
```

`AWS-GatherSoftwareInventory` is a **Policy** document: it only runs through a State Manager
association. `ssm send-command` rejects it with
`InvalidDocument: Document type provided is not supported. Only type: 'Command' is supported`
(measured 2026-10-13). Never emit a `send-command` form of it — that settles RDD Q2's
"per-instance" half: there is no per-instance trigger.

The text is generated in `remediation/script.py:rescan_commands` and stored on each instance as
`rescanCommands`; the viewer prints that string and never builds AWS commands itself (invariant 5).

## Golden tests

`tests/golden/<family>.sh` per family from a scrubbed fixture instance. Regenerate with `uv run pytest --update-golden` (implement the flag in `conftest.py`); Emmanuel reviews the diff.
