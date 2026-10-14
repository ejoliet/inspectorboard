#!/usr/bin/env bash
# inspectorboard fix script — i-0abc (host-01) — generated 2026-10-13T17:00:00Z
# Findings: 7 (2 critical). Reboot likely: yes (glibc, kernel, openssl-libs). REVIEW BEFORE RUNNING.
set -euo pipefail
PKGS=(glibc kernel openssl-libs)

echo "== Preview"
sudo dnf upgrade --assumeno "${PKGS[@]}" || true
read -rp "Apply upgrade? [y/N] " ans; [[ "${ans:-n}" == [yY] ]] || exit 0

sudo dnf upgrade -y "${PKGS[@]}"

echo "== Installed vs fixed"
printf '%-32s %-32s %s\n' PACKAGE INSTALLED FIXED_IN
printf '%-32s %-32s %s\n' glibc "$(rpm -q --qf '%{EPOCH}:%{VERSION}-%{RELEASE}' glibc 2>/dev/null | sed 's/^(none)://')" "2.34-117"
printf '%-32s %-32s %s\n' kernel "$(rpm -q --qf '%{EPOCH}:%{VERSION}-%{RELEASE}' kernel 2>/dev/null | sed 's/^(none)://')" "6.1.0-2"
printf '%-32s %-32s %s\n' openssl-libs "$(rpm -q --qf '%{EPOCH}:%{VERSION}-%{RELEASE}' openssl-libs 2>/dev/null | sed 's/^(none)://')" "1:3.0.8-2,1:3.0.8-3"
echo "If INSTALLED is older than FIXED_IN, the fix may be in a newer AL2023 release:"
echo "  sudo dnf check-release-update"
echo "  sudo dnf upgrade --releasever=latest ${PKGS[*]}"

echo "== Reboot check"
if ! sudo dnf needs-restarting -r; then echo ">>> REBOOT REQUIRED"; fi

# App dependencies (not managed by the OS) — update in the app, then redeploy:
#   requests 2.31.0 -> 2.32.4  (pythonpkg)  path: /opt/app/venv

# Package names Inspector reported that are unsafe to pass to a shell:
#   'evil; rm -rf /'

# After rebooting into the new kernel, remove the old ones so their findings close:
#   sudo dnf remove --oldinstallonly -y
# Then trigger a rescan:  inspectorboard rescan-cmd i-0abc
