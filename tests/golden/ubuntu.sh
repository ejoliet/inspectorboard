#!/usr/bin/env bash
# inspectorboard fix script — i-0abc (host-01) — generated 2026-10-13T17:00:00Z
# Findings: 7 (2 critical). Reboot likely: yes (glibc, kernel, openssl-libs). REVIEW BEFORE RUNNING.
set -euo pipefail
PKGS=(glibc kernel openssl-libs)

echo "== Preview"
sudo apt-get install --only-upgrade --simulate "${PKGS[@]}" || true
read -rp "Apply upgrade? [y/N] " ans; [[ "${ans:-n}" == [yY] ]] || exit 0

sudo apt-get update && sudo apt-get install --only-upgrade -y "${PKGS[@]}"

echo "== Installed vs fixed"
printf '%-32s %-32s %s\n' PACKAGE INSTALLED FIXED_IN
printf '%-32s %-32s %s\n' glibc "$(dpkg-query -W -f='${Version}' glibc 2>/dev/null)" "2.34-117"
printf '%-32s %-32s %s\n' kernel "$(dpkg-query -W -f='${Version}' kernel 2>/dev/null)" "6.1.0-2"
printf '%-32s %-32s %s\n' openssl-libs "$(dpkg-query -W -f='${Version}' openssl-libs 2>/dev/null)" "1:3.0.8-2,1:3.0.8-3"

echo "== Reboot check"
if [ -f /var/run/reboot-required ]; then echo ">>> REBOOT REQUIRED"; fi

# App dependencies (not managed by the OS) — update in the app, then redeploy:
#   requests 2.31.0 -> 2.32.4  (pythonpkg)  path: /opt/app/venv

# Package names Inspector reported that are unsafe to pass to a shell:
#   'evil; rm -rf /'

# After rebooting into the new kernel, remove the old ones so their findings close:
#   sudo apt-get autoremove --purge -y
# Then trigger a rescan:  inspectorboard rescan-cmd i-0abc
