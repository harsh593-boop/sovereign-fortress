#!/usr/bin/env bash
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
# Install and cryptographically verify upstream Sovereign Fortress server binaries
# onto disk (/opt/fortress/bin) so they consume zero RAM in tmpfs.
set -euo pipefail

BIN_DIR="/opt/fortress/bin"
PIN_DIR="${BIN_DIR}/.pins"   # "<version> <sha256>" per installed binary
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# P3: amd64 and arm64 (Oracle's Always Free Ampere VMs); anything else stops here.
case "$(uname -m)" in
  x86_64) ARCH=amd64 ;;
  aarch64|arm64) ARCH=arm64 ;;
  *) echo "ERROR: unsupported CPU architecture $(uname -m) (amd64 and arm64 only)" >&2; exit 1 ;;
esac
ARCH_UC="${ARCH^^}"

# P11: versions and SHA-256 + SHA-512 checksums for every platform live in binaries.lock (written
# by tools/bump_versions.py after checking GitHub's digest and the signed build provenance). Both
# must match: a forged download would have to collide in two different hashes at once.
# Parsed, never sourced.
LOCK_FILE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/binaries.lock"
[[ -f "$LOCK_FILE" ]] || { echo "ERROR: $LOCK_FILE is missing" >&2; exit 1; }
declare -A PIN
while IFS='=' read -r key value; do
  [[ "$key" =~ ^[A-Z0-9_]+$ ]] && PIN["$key"]="$value"
done < <(grep -v '^[[:space:]]*#' "$LOCK_FILE")
pin() {  # pin KEY -> value, or stop if it is missing
  local v="${PIN[$1]:-}"
  [[ -n "$v" ]] || { echo "ERROR: binaries.lock has no $1 (run tools/bump_versions.py)" >&2; exit 1; }
  printf '%s' "$v"
}
SINGBOX_VER="$(pin SINGBOX_VER)"
SINGBOX_URL="https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VER}/sing-box-${SINGBOX_VER}-linux-${ARCH}.tar.gz"
SINGBOX_SHA256="$(pin "SINGBOX_LINUX_${ARCH_UC}_SHA256")"
SINGBOX_SHA512="$(pin "SINGBOX_LINUX_${ARCH_UC}_SHA512")"
LEGO_VER="$(pin LEGO_VER)"
LEGO_URL="https://github.com/go-acme/lego/releases/download/v${LEGO_VER}/lego_v${LEGO_VER}_linux_${ARCH}.tar.gz"
LEGO_SHA256="$(pin "LEGO_LINUX_${ARCH_UC}_SHA256")"
LEGO_SHA512="$(pin "LEGO_LINUX_${ARCH_UC}_SHA512")"
WSTUNNEL_VER="$(pin WSTUNNEL_VER)"
WSTUNNEL_URL="https://github.com/erebe/wstunnel/releases/download/v${WSTUNNEL_VER}/wstunnel_${WSTUNNEL_VER}_linux_${ARCH}.tar.gz"
WSTUNNEL_SHA256="$(pin "WSTUNNEL_LINUX_${ARCH_UC}_SHA256")"
WSTUNNEL_SHA512="$(pin "WSTUNNEL_LINUX_${ARCH_UC}_SHA512")"
ADGUARD_VER="$(pin ADGUARD_VER)"
ADGUARD_URL="https://github.com/AdguardTeam/AdGuardHome/releases/download/v${ADGUARD_VER}/AdGuardHome_linux_${ARCH}.tar.gz"
ADGUARD_SHA256="$(pin "ADGUARD_LINUX_${ARCH_UC}_SHA256")"
ADGUARD_SHA512="$(pin "ADGUARD_LINUX_${ARCH_UC}_SHA512")"

mkdir -p "$BIN_DIR" "$PIN_DIR"
chmod 0755 /opt/fortress "$BIN_DIR"

wait_for_apt() {
  # Ubuntu's unattended-upgrades often holds the package locks for a few minutes (seen live:
  # a deploy failed with "Could not get lock /var/lib/dpkg/lock-frontend"). Wait, then give up.
  local i
  for i in $(seq 1 120); do
    if ! fuser /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock >/dev/null 2>&1; then
      return 0
    fi
    (( i == 1 )) && echo "  Waiting for another package manager (e.g. unattended-upgrades) to finish..."
    sleep 5
  done
  echo "ERROR: the package manager stayed busy for 10 minutes; nothing was changed. Retry later." >&2
  return 1
}
APT_WAIT=(-o DPkg::Lock::Timeout=600)

echo "[1/4] Ensuring OS prerequisites (wireguard-tools, iptables-persistent, curl, python3, python3-cryptography, python3-qrcode, python3-yaml, openssl)..."
export DEBIAN_FRONTEND=noninteractive
wait_for_apt
apt-get "${APT_WAIT[@]}" update -qq
apt-get "${APT_WAIT[@]}" install -y -qq wireguard-tools iptables-persistent netfilter-persistent curl tar ca-certificates python3 python3-cryptography python3-qrcode python3-bcrypt python3-yaml openssl cryptsetup psmisc >/dev/null
# WireGuard needs the kernel module. Some cloud kernels (and new releases after an in-place
# upgrade) ship it in the separate linux-modules-extra package.
if ! modprobe wireguard 2>/dev/null; then
  echo "  -> WireGuard kernel module missing for $(uname -r); installing linux-modules-extra-$(uname -r)"
  apt-get "${APT_WAIT[@]}" install -y -qq "linux-modules-extra-$(uname -r)" >/dev/null 2>&1 || true
  modprobe wireguard 2>/dev/null \
    || echo "WARNING: no WireGuard kernel module for $(uname -r); the WireGuard protocols will not start" >&2
fi
# B12: zram swap (compressed RAM). Optional: not every image enables the repository it is in.
apt-get "${APT_WAIT[@]}" install -y -qq systemd-zram-generator >/dev/null 2>&1 \
  || echo "WARNING: systemd-zram-generator not available; no zram swap" >&2

download_verify() {
  local name="$1" url="$2" expected_sha="$3" expected_sha512="$4" out="$5"
  echo "  -> Fetching $name..."
  curl -fsSL --retry 3 --connect-timeout 15 -o "$out" "$url"
  local actual_sha actual_sha512
  actual_sha="$(sha256sum "$out" | awk '{print $1}')"
  actual_sha512="$(sha512sum "$out" | awk '{print $1}')"
  if [[ "$actual_sha" != "$expected_sha" ]]; then
    echo "ERROR: SHA-256 mismatch for $name! expected=$expected_sha actual=$actual_sha" >&2
    exit 1
  fi
  if [[ "$actual_sha512" != "$expected_sha512" ]]; then
    echo "ERROR: SHA-512 mismatch for $name! expected=$expected_sha512 actual=$actual_sha512" >&2
    exit 1
  fi
}

install_pinned() {  # install_pinned <name> <version> <url> <sha256> <sha512> <path inside the archive>
  local name="$1" ver="$2" url="$3" sha="$4" sha512="$5" member="$6" stamp="${PIN_DIR}/$1"
  if [[ -x "${BIN_DIR}/${name}" && -f "$stamp" && "$(cat "$stamp")" == "${ver} ${sha}" ]]; then
    echo "  -> ${name} ${ver} (${ARCH}) already installed and verified"
    return 0
  fi
  download_verify "${name} ${ver} (${ARCH})" "$url" "$sha" "$sha512" "${TMP_DIR}/${name}.tar.gz"
  mkdir -p "${TMP_DIR}/${name}"
  tar -xzf "${TMP_DIR}/${name}.tar.gz" -C "${TMP_DIR}/${name}"
  # Write beside the target, then rename: a running service keeps its old binary until restart.
  install -m 0755 "${TMP_DIR}/${name}/${member}" "${BIN_DIR}/${name}.new"
  mv -f "${BIN_DIR}/${name}.new" "${BIN_DIR}/${name}"
  printf '%s %s' "$ver" "$sha" >"$stamp"
}

echo "[2/4] Installing sing-box v${SINGBOX_VER}..."
install_pinned sing-box "$SINGBOX_VER" "$SINGBOX_URL" "$SINGBOX_SHA256" "$SINGBOX_SHA512" "sing-box-${SINGBOX_VER}-linux-${ARCH}/sing-box"
setcap 'cap_net_bind_service=+ep' "${BIN_DIR}/sing-box" || true

echo "[3/4] Installing AdGuardHome v${ADGUARD_VER}..."
# fortress-agh-update.py may have installed a newer release of the same major version (checked
# against GitHub and AdGuard's site); a deploy keeps it instead of going back to the pin.
AGH_HAVE="$(cut -d' ' -f1 "${PIN_DIR}/AdGuardHome" 2>/dev/null || true)"
if [[ -x "${BIN_DIR}/AdGuardHome" && -n "$AGH_HAVE" && "$AGH_HAVE" != "$ADGUARD_VER" \
      && "${AGH_HAVE%%.*}" == "${ADGUARD_VER%%.*}" \
      && "$(printf '%s\n%s\n' "$ADGUARD_VER" "$AGH_HAVE" | sort -V | tail -n1)" == "$AGH_HAVE" ]]; then
  echo "  -> AdGuardHome ${AGH_HAVE} (updated automatically, newer than the pinned ${ADGUARD_VER}) kept"
else
  install_pinned AdGuardHome "$ADGUARD_VER" "$ADGUARD_URL" "$ADGUARD_SHA256" "$ADGUARD_SHA512" "AdGuardHome/AdGuardHome"
fi
setcap 'cap_net_bind_service=+ep' "${BIN_DIR}/AdGuardHome" || true

echo "[4/4] Installing lego v${LEGO_VER} (ACME) & wstunnel v${WSTUNNEL_VER}..."
install_pinned lego "$LEGO_VER" "$LEGO_URL" "$LEGO_SHA256" "$LEGO_SHA512" "lego"
install_pinned wstunnel "$WSTUNNEL_VER" "$WSTUNNEL_URL" "$WSTUNNEL_SHA256" "$WSTUNNEL_SHA512" "wstunnel"

echo "Verified binaries in ${BIN_DIR}:"
ls -lh "${BIN_DIR}"
