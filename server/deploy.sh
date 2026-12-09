#!/usr/bin/env bash
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
# Deploy or update the Sovereign Fortress server stack on a Linux VPS.
#
# Safe to re-run (B3): an existing deployment keeps every key, so current clients keep working.
# Keys change only through `fortressctl rotate`. The vault is always sealed (B2).
#
# Usage: sudo ./deploy.sh <domain> <duckdns_token|-> <server_ipv4> <reality_sni> [nextdns_id]
#   Pass - as the token to be asked for it (P7: keeps it out of ps and shell history).
# Environment:
#   FORTRESS_DUCKDNS_TOKEN     DuckDNS token when the argument is -
#   FORTRESS_VAULT_PASS        vault passphrase (otherwise prompted once, twice for a new vault)
#   FORTRESS_UNLOCK_MODE       manual (default) | tpm | keyfile   (unlock after reboot, B2)
#   FORTRESS_APPLY_SETTINGS=1  allow changing domain/IP/SNI/profile of an existing deployment
#   FORTRESS_SSH_USER          account allowed to run fortressctl via sudo (default: $SUDO_USER)
#   FORTRESS_ACME_SERVER       letsencrypt (default) or letsencrypt-staging for tests
#   FORTRESS_DNS_VIP           DNS address every tunnel uses (F1; default 10.255.255.53)
#   FORTRESS_DNS_UPSTREAMS     comma-separated upstreams for AdGuard: presets (cloudflare,
#                              adguard, nextdns, google: post-quantum only) or encrypted
#                              DNS addresses (B17; empty = keep)
#   FORTRESS_DNS_RESOLVER      spread (default): each lookup to ONE of the upstreams | recursive:
#                              Unbound on this server, no DNS service at all (empty = keep)
#   F3 public Fortress DNS (each empty = keep the stored value):
#   FORTRESS_DNS_DOMAIN        second DuckDNS name for AdGuard (DoH/DoT/DoQ + login); off = disable
#   FORTRESS_DOH_ON_443        true (default) | false: DoH also on TCP 443 via an nginx SNI router
#   FORTRESS_ADMIN_ACCESS      public (default) | vpn-only: who can reach the AdGuard login page
#   FORTRESS_REALITY_TARGET    external (default; self is not built yet)
#   FORTRESS_DNSCRYPT          false (default; true is not built yet)
#   FORTRESS_DEVICES           comma-separated device names to register (default pc,phone)
#   FORTRESS_ACME_EMAIL        Let's Encrypt contact (P14); empty keeps the stored one, none = no email
#   FORTRESS_DNS_PROVIDER      lego DNS provider code (P5; default duckdns), e.g. cloudflare. Give it
#                              on every deploy; pass - as the token argument. Point the names (and
#                              *.<dns name> for DoT ClientIDs) at this VPS yourself.
#   FORTRESS_DNS_PROVIDER_ENV  root-only (chmod 600) file of KEY=VALUE lines with that provider's
#                              lego credentials, e.g. CF_DNS_API_TOKEN=...; copied into the vault
#   FORTRESS_DUCKDNS_FOLLOW_IP true (default) | false: the DuckDNS names follow the address DuckDNS
#                              sees from this VPS (B11); false pins them to <server_ipv4>
#   FORTRESS_CDN_HOST          F6 backup route for a blocked server address: the CDN name clients
#                              dial (a CloudFront distribution's <id>.cloudfront.net, see README);
#                              empty keeps the stored one, off disables
#   FORTRESS_IPV6              auto (default): IPv6 sites through every tunnel when this VPS has a
#                              public IPv6 address | off (empty = keep)
#   FORTRESS_PQ_TCP            true (default) | false: the post-quantum route over TCP 443 (AnyTLS,
#                              through the nginx SNI router) for networks that block UDP (empty = keep)
#   FORTRESS_PQ_QUIC_ONLY      true (default) | false: TUIC refuses clients without the post-quantum
#                              X25519MLKEM768 key exchange; Hysteria 2 and Salamander prefer it (empty = keep)
#   FORTRESS_SSH_PQ_ONLY       false (default) | true: SSH accepts only post-quantum key exchange
#                              (mlkem768x25519, sntrup761x25519). Clients without it, such as Windows'
#                              built-in ssh 9.5, can then no longer log in (empty = keep). Needs an
#                              OpenSSH with mlkem768x25519-sha256 (9.9+; Ubuntu 26.04), else skipped.
#   FORTRESS_PORTAL_PQ_ONLY    true (default) | false: the portal (it hands out every key) accepts only
#                              X25519MLKEM768. Needs OpenSSL 3.5 on the server (Ubuntu 26.04), else
#                              skipped; checked with a real handshake after the start, undone if it fails.
#                              Python with OpenSSL 3.0 (Windows Python before 3.14.6) can then no longer
#                              fetch from the portal (empty = keep).
#   FORTRESS_KEY_ROTATION_DAYS 0 (default, off) | 30-365: every N days each device gets a new UUID
#                              (VLESS, TUIC, the backup route's VMess) and new WireGuard keys; the
#                              old ones work 14 more days while clients refresh (empty = keep)
#   FORTRESS_SKIP_REALITY_CHECK=1
set -euo pipefail

DOMAIN="${1:?Usage: deploy.sh <domain> <duckdns_token|-> <server_ipv4> <reality_sni> [nextdns_id]}"
DUCKDNS_TOKEN_ARG="${2:?Missing DuckDNS token (pass - to be asked for it)}"
SERVER_IPV4="${3:?Missing public IPv4}"
# S14: no default Reality target. Pick a TLS 1.3 + HTTP/2 site near this VPS (see README);
# F3 adds a self-hosted target as the default.
REALITY_SNI="${4:?Missing Reality target (TLS 1.3 + h2 site near this VPS; see README)}"
# Optional, empty by default: only your own NextDNS profile, never someone else's. Unused since
# Traffic mode leaves DNS to each device; "none" forgets a stored one (with FORTRESS_APPLY_SETTINGS=1).
NEXTDNS_ID="${5:-}"
UNLOCK_MODE="${FORTRESS_UNLOCK_MODE:-manual}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="/opt/fortress/server"
BIN_DIR="/opt/fortress/bin"
RAM_DIR="/mnt/fortress-ram"
VAULT_FILE="/var/lib/fortress/vault.enc"
SERVICES=(adguardhome sing-box fortress-wg wstunnel fortress-portal)

case "$UNLOCK_MODE" in manual|tpm|keyfile) ;; *) echo "ERROR: FORTRESS_UNLOCK_MODE must be manual, tpm or keyfile" >&2; exit 1 ;; esac
[[ ${EUID} -eq 0 ]] || { echo "ERROR: run deploy.sh as root (sudo)" >&2; exit 1; }

# P4: the systems this is built and tested on (apt, systemd, iptables-persistent). /etc/os-release
# is parsed, never sourced. FORTRESS_ALLOW_UNSUPPORTED_OS=1 continues anyway, at your own risk.
OS_ID="$(sed -n 's/^ID=//p' /etc/os-release | tr -d '"')"
OS_VER="$(sed -n 's/^VERSION_ID=//p' /etc/os-release | tr -d '"')"
case "${OS_ID}:${OS_VER}" in
  ubuntu:22.04|ubuntu:24.04|ubuntu:26.04|debian:12) ;;
  *)
    if [[ "${FORTRESS_ALLOW_UNSUPPORTED_OS:-0}" != "1" ]]; then
      echo "ERROR: ${OS_ID} ${OS_VER} is not supported. Use Ubuntu 22.04, 24.04 or 26.04, or Debian 12" >&2
      echo "       (set FORTRESS_ALLOW_UNSUPPORTED_OS=1 to try anyway)." >&2
      exit 1
    fi
    echo "WARNING: ${OS_ID} ${OS_VER} is not supported; continuing because FORTRESS_ALLOW_UNSUPPORTED_OS=1." >&2
    ;;
esac

# B2: sealing is mandatory, so get the passphrase before doing any work.
if [[ -z "${FORTRESS_VAULT_PASS:-}" ]]; then
  [[ -t 0 ]] || { echo "ERROR: no terminal to ask for the vault passphrase; set FORTRESS_VAULT_PASS" >&2; exit 1; }
  read -rsp "Vault passphrase: " FORTRESS_VAULT_PASS; echo
  if [[ ! -f "$VAULT_FILE" ]]; then
    read -rsp "New vault - repeat passphrase: " _pass_again; echo
    [[ "$_pass_again" == "$FORTRESS_VAULT_PASS" ]] || { echo "ERROR: passphrases differ" >&2; exit 1; }
    unset _pass_again
  fi
fi
[[ -n "$FORTRESS_VAULT_PASS" ]] || { echo "ERROR: empty vault passphrase" >&2; exit 1; }
export FORTRESS_VAULT_PASS

# P5: the DNS provider lego proves the names with (always give it when it is not DuckDNS).
DNS_PROVIDER="${FORTRESS_DNS_PROVIDER:-duckdns}"
[[ "$DNS_PROVIDER" =~ ^[a-z0-9][a-z0-9.-]{1,40}$ ]] || { echo "ERROR: FORTRESS_DNS_PROVIDER '${DNS_PROVIDER}' is not a lego provider code" >&2; exit 1; }
PROVIDER_ENV="${FORTRESS_DNS_PROVIDER_ENV:-}"
if [[ -n "$PROVIDER_ENV" ]]; then
  [[ -f "$PROVIDER_ENV" ]] || { echo "ERROR: FORTRESS_DNS_PROVIDER_ENV: ${PROVIDER_ENV} does not exist" >&2; exit 1; }
  [[ "$(stat -c %a "$PROVIDER_ENV")" =~ ^[0-7]00$ ]] || { echo "ERROR: ${PROVIDER_ENV} is readable by others; chmod 600 it" >&2; exit 1; }
fi

if [[ "$DNS_PROVIDER" != duckdns ]]; then
  DUCKDNS_TOKEN=""   # P5: no DuckDNS; the provider's credentials come from FORTRESS_DNS_PROVIDER_ENV
  [[ "$DUCKDNS_TOKEN_ARG" == "-" ]] || echo "WARNING: the token argument is ignored with FORTRESS_DNS_PROVIDER=${DNS_PROVIDER}" >&2
elif [[ "$DUCKDNS_TOKEN_ARG" == "-" ]]; then
  DUCKDNS_TOKEN="${FORTRESS_DUCKDNS_TOKEN:-}"
  if [[ -z "$DUCKDNS_TOKEN" ]]; then
    [[ -t 0 ]] || { echo "ERROR: no terminal to ask for the DuckDNS token; set FORTRESS_DUCKDNS_TOKEN" >&2; exit 1; }
    read -rsp "DuckDNS token: " DUCKDNS_TOKEN; echo
  fi
else
  DUCKDNS_TOKEN="$DUCKDNS_TOKEN_ARG"
  echo "WARNING: a token on the command line is visible in ps and shell history; pass - instead." >&2
fi
unset DUCKDNS_TOKEN_ARG
if [[ "$DNS_PROVIDER" == duckdns && ! "$DUCKDNS_TOKEN" =~ ^[A-Za-z0-9-]{8,}$ ]]; then
  echo "ERROR: DuckDNS token looks wrong" >&2; exit 1
fi

APPLY_FLAG=()
[[ "${FORTRESS_APPLY_SETTINGS:-0}" == "1" ]] && APPLY_FLAG=(--apply-settings)

# F1: the DNS VIP must not collide with this VPS's own subnet (checked by the vault tool).
DNS_VIP="${FORTRESS_DNS_VIP:-10.255.255.53}"
# The readers below take the first line but read to the end: one that stops early (awk exit,
# head, grep -q) can kill the writer with SIGPIPE, and pipefail then ends the script with 141.
# Live on Ubuntu 24.04, whose `ip` writes each route separately: deploy died here, silently.
WAN_IF="$(ip -4 route show default | awk 'NR == 1 {print $5}')"
WAN_CIDR="$(ip -4 -o addr show dev "$WAN_IF" 2>/dev/null | awk 'NR == 1 {print $4}')"
SETTING_ARGS=(--domain "$DOMAIN" --ipv4 "$SERVER_IPV4" --sni "$REALITY_SNI" --nextdns-id "$NEXTDNS_ID"
              --dns-vip "$DNS_VIP" --wan-cidr "$WAN_CIDR" --upstreams "${FORTRESS_DNS_UPSTREAMS:-}"
              --dns-domain "${FORTRESS_DNS_DOMAIN:-}" --doh-on-443 "${FORTRESS_DOH_ON_443:-}"
              --admin-access "${FORTRESS_ADMIN_ACCESS:-}" --reality-target "${FORTRESS_REALITY_TARGET:-}"
              --dnscrypt "${FORTRESS_DNSCRYPT:-}" --devices "${FORTRESS_DEVICES:-}"
              --duckdns-follow-ip "${FORTRESS_DUCKDNS_FOLLOW_IP:-}" --dns-provider "$DNS_PROVIDER"
              --dns-resolver "${FORTRESS_DNS_RESOLVER:-}" --ipv6 "${FORTRESS_IPV6:-}" --pq-tcp "${FORTRESS_PQ_TCP:-}"
              --pq-quic-only "${FORTRESS_PQ_QUIC_ONLY:-}" --ssh-pq-only "${FORTRESS_SSH_PQ_ONLY:-}"
              --portal-pq-only "${FORTRESS_PORTAL_PQ_ONLY:-}" --key-rotation-days "${FORTRESS_KEY_ROTATION_DAYS:-}"
              --acme-email "${FORTRESS_ACME_EMAIL:-}" --cdn-host "${FORTRESS_CDN_HOST:-}" "${APPLY_FLAG[@]}")

# B3: on an existing deployment, prove the passphrase opens the vault and the settings match
# before anything on the host changes (a typo then costs nothing).
if [[ -f "$VAULT_FILE" || -f "${RAM_DIR}/secrets.json" || -f "${RAM_DIR}/portal.json" ]]; then
  echo "[pre] Checking the passphrase and settings against the existing deployment..."
  python3 "${SCRIPT_DIR}/fortress-vault.py" preflight "${SETTING_ARGS[@]}"
fi

# S14: Reality dials its target from this server, so check it from here, before anything on
# the host changes (a failed check leaves a running deployment untouched).
echo "[0/7] Checking Reality target ${REALITY_SNI} from this server..."
if [[ "${FORTRESS_SKIP_REALITY_CHECK:-0}" == "1" ]]; then
  echo "  -> skipped (FORTRESS_SKIP_REALITY_CHECK=1)"
else
  command -v openssl >/dev/null || { apt-get -o DPkg::Lock::Timeout=600 update -qq &&
    apt-get -o DPkg::Lock::Timeout=600 install -y -qq openssl >/dev/null; }
  "${SCRIPT_DIR}/check-reality-target.sh" "$REALITY_SNI"
fi

echo "[1/7] Staging server scripts into ${APP_DIR}..."
mkdir -p "$APP_DIR"
for f in install-binaries.sh ram-runtime.sh acme-duckdns.sh configure-firewall.sh check-reality-target.sh \
         fortress-vault.py fortress-portal.py fortress-agh-update.py; do
  install -m 0755 "${SCRIPT_DIR}/${f}" "${APP_DIR}/"
done
install -m 0644 "${SCRIPT_DIR}/AdGuardHome.template.yaml" "${SCRIPT_DIR}/sing-box.server.template.json" \
  "${SCRIPT_DIR}/binaries.lock" "${APP_DIR}/"
# F2: DoH resolvers that Full-mode profiles refuse (from an upload or a git checkout).
DOH_SRC="${SCRIPT_DIR}/doh-providers.json"
[[ -f "$DOH_SRC" ]] || DOH_SRC="${SCRIPT_DIR}/../client/common/doh-providers.json"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["domains"] and d["ipv4"]' "$DOH_SRC" \
  || { echo "ERROR: ${DOH_SRC} is missing or malformed" >&2; exit 1; }
install -m 0644 "$DOH_SRC" "${APP_DIR}/doh-providers.json"
# Which source this server runs, for audits: a REVISION file put next to deploy.sh by an uploader,
# else the commit of the git checkout deploy runs from ("-modified" if server/ has local changes).
REV=""
if [[ -f "${SCRIPT_DIR}/REVISION" ]]; then
  IFS= read -r REV <"${SCRIPT_DIR}/REVISION" || true
  REV="${REV//[^0-9a-z-]/}"; REV="${REV:0:80}"
elif command -v git >/dev/null 2>&1 && REV="$(git -c safe.directory='*' -C "$SCRIPT_DIR" rev-parse HEAD 2>/dev/null)"; then
  git -c safe.directory='*' -C "$SCRIPT_DIR" diff --quiet HEAD -- . 2>/dev/null || REV="${REV}-modified"
fi
printf '%s\n' "${REV:-unknown}" >"${APP_DIR}/REVISION"
chmod 0644 "${APP_DIR}/REVISION"

echo "[2/7] Provisioning RAM tmpfs, accounts and verified binaries..."
"${APP_DIR}/ram-runtime.sh"
"${APP_DIR}/install-binaries.sh"

# S5: narrow root entry point for remote management; the SSH user may run only this
# without a password (TOTP-protected SSH login still required).
SSH_USER="${FORTRESS_SSH_USER:-${SUDO_USER:-ubuntu}}"
if [[ ! "$SSH_USER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then
  echo "ERROR: invalid FORTRESS_SSH_USER '${SSH_USER}'" >&2
  exit 1
fi
install -o root -g root -m 0755 "${SCRIPT_DIR}/fortressctl" "${BIN_DIR}/fortressctl"
install -o root -g root -m 0755 "${SCRIPT_DIR}/fortress-cert-deployed" "${BIN_DIR}/fortress-cert-deployed"
SUDOERS_TMP="$(mktemp)"
sed "s/__SSH_USER__/${SSH_USER}/" "${SCRIPT_DIR}/sudoers.fortress" >"$SUDOERS_TMP"
visudo -cf "$SUDOERS_TMP" >/dev/null
install -o root -g root -m 0440 "$SUDOERS_TMP" /etc/sudoers.d/fortress
rm -f "$SUDOERS_TMP"

# B3: after a reboot RAM is empty; restore the sealed state first so lego reuses its account
# and current certificate instead of ordering a new one. A running state in RAM is what the
# clients use right now, so it always wins over the vault (--if-locked never overwrites it).
if [[ -f "$VAULT_FILE" ]]; then
  FORTRESS_TEMPLATE_DIR="$APP_DIR" python3 "${APP_DIR}/fortress-vault.py" unlock --if-locked
fi

# F3: the DNS name to certify: the one given now, else the stored one (validated by preflight
# or when it was first stored); "off" means public DNS is being switched off.
DNS_DOMAIN="${FORTRESS_DNS_DOMAIN:-}"
if [[ -z "$DNS_DOMAIN" && -f "${RAM_DIR}/secrets.json" ]]; then
  DNS_DOMAIN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("dns_domain") or "")' "${RAM_DIR}/secrets.json")"
fi
[[ "$DNS_DOMAIN" == "off" ]] && DNS_DOMAIN=""
# A second DuckDNS name, or one label under the main name (the vault tool checks which); with
# another DNS provider (P5) any name (acme-duckdns.sh checks it).
if [[ "$DNS_PROVIDER" == duckdns && -n "$DNS_DOMAIN" && ! "$DNS_DOMAIN" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)?[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.duckdns\.org$ ]]; then
  echo "ERROR: DNS domain '${DNS_DOMAIN}' is not a DuckDNS name" >&2
  exit 1
fi

echo "[3/7] Let's Encrypt certificates for ${DOMAIN}${DNS_DOMAIN:+ and ${DNS_DOMAIN} + *.${DNS_DOMAIN}} (DNS-01, renew only when due)..."
# P14: the contact given now, else the stored one, else none (never an invented address).
ACME_CONTACT="${FORTRESS_ACME_EMAIL:-}"
if [[ -z "$ACME_CONTACT" && -f "${RAM_DIR}/secrets.json" ]]; then
  ACME_CONTACT="$(python3 -c 'import json,sys; s=json.load(open(sys.argv[1])); e=s.get("acme_email") or ""; print("" if e == "admin@" + s.get("domain", "") else e)' "${RAM_DIR}/secrets.json")"
fi
[[ "$ACME_CONTACT" == "none" ]] && ACME_CONTACT=""
FORTRESS_DOMAIN="$DOMAIN" FORTRESS_DNS_DOMAIN="$DNS_DOMAIN" DUCKDNS_TOKEN="$DUCKDNS_TOKEN" ACME_EMAIL="$ACME_CONTACT" \
  FORTRESS_SERVER_IPV4="$SERVER_IPV4" FORTRESS_DNS_PROVIDER="$DNS_PROVIDER" \
  FORTRESS_DNS_PROVIDER_ENV_FILE="${PROVIDER_ENV:-${RAM_DIR}/dns-provider.env}" "${APP_DIR}/acme-duckdns.sh"

echo "[4/7] Secrets and configs (existing keys reused, vault sealed)..."
DUCKDNS_TOKEN="$DUCKDNS_TOKEN" FORTRESS_DNS_PROVIDER_ENV="$PROVIDER_ENV" FORTRESS_TEMPLATE_DIR="$APP_DIR" \
  python3 "${APP_DIR}/fortress-vault.py" init "${SETTING_ARGS[@]}"
[[ -n "$PROVIDER_ENV" ]] && echo "  ${PROVIDER_ENV} is now in the vault; you can delete it (shred -u ${PROVIDER_ENV})."

# F3: which optional listeners the rendered state wants (one source of truth: the vault tool).
FEATURES="$(python3 "${APP_DIR}/fortress-vault.py" features)"
feature() { grep -qx "$1=1" <<<"$FEATURES"; }
PUBLIC_DNS=0; PUBLIC_DOH=0; DOH_443=0; NGINX_WANTED=0; CDN_ON=0; UNBOUND_WANTED=0
feature public_dns && PUBLIC_DNS=1
feature public_doh && PUBLIC_DOH=1
feature doh_on_443 && DOH_443=1
# The SNI router owns TCP 443 for DoH on 443 (F3), the backup route (F6) and AnyTLS.
feature nginx && NGINX_WANTED=1
feature cdn && CDN_ON=1
feature dns_recursive && UNBOUND_WANTED=1
IPV6_ON=0; feature ipv6 && IPV6_ON=1
SSH_PQ=0; feature ssh_pq_only && SSH_PQ=1
PORTAL_PQ=0; feature portal_pq_only && PORTAL_PQ=1
UNBOUND_CONF="${RAM_DIR}/unbound/unbound.conf"
NGINX_CONF="${RAM_DIR}/nginx/nginx.conf"
NGINX_PID_ARG="pid /run/fortress-nginx/nginx.pid;"

if (( NGINX_WANTED )) && [[ ! -x /usr/sbin/nginx || ! -f /usr/lib/nginx/modules/ngx_stream_module.so ]]; then
  echo "  Installing nginx (distro package + stream module) for the SNI router on port 443..."
  # The distro unit must never run: it would serve the default site. policy-rc.d stops the
  # package scripts from starting it during the install.
  systemctl mask nginx.service >/dev/null 2>&1 || true
  POLICY=/usr/sbin/policy-rc.d; POLICY_CREATED=0
  if [[ ! -e "$POLICY" ]]; then printf '#!/bin/sh\nexit 101\n' >"$POLICY"; chmod 0755 "$POLICY"; POLICY_CREATED=1; fi
  NGINX_PKG=nginx-core; apt-cache show nginx-core >/dev/null 2>&1 || NGINX_PKG=nginx
  NGINX_RC=0
  # Waits up to 10 minutes if unattended-upgrades holds the package lock.
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 install -y -qq --no-install-recommends \
    "$NGINX_PKG" libnginx-mod-stream >/dev/null || NGINX_RC=$?
  (( POLICY_CREATED )) && rm -f "$POLICY"
  (( NGINX_RC == 0 )) || { echo "ERROR: installing nginx failed; nothing was restarted." >&2; exit 1; }
fi

if (( UNBOUND_WANTED )) && [[ ! -x /usr/sbin/unbound ]]; then
  echo "  Installing Unbound (distro package) for dns_resolver = recursive..."
  # The distro units must never run: unbound.service would take 127.0.0.1:53 from AdGuard and
  # unbound-resolvconf would rewrite this host's resolver. Ours is fortress-unbound.service.
  systemctl mask unbound.service unbound-resolvconf.service >/dev/null 2>&1 || true
  POLICY=/usr/sbin/policy-rc.d; POLICY_CREATED=0
  if [[ ! -e "$POLICY" ]]; then printf '#!/bin/sh\nexit 101\n' >"$POLICY"; chmod 0755 "$POLICY"; POLICY_CREATED=1; fi
  UNBOUND_RC=0
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 install -y -qq --no-install-recommends \
    unbound unbound-anchor >/dev/null || UNBOUND_RC=$?
  (( POLICY_CREATED )) && rm -f "$POLICY"
  (( UNBOUND_RC == 0 )) || { echo "ERROR: installing Unbound failed; nothing was restarted." >&2; exit 1; }
fi

echo "[5/7] Checking sing-box, AdGuardHome$( (( NGINX_WANTED )) && echo ' and nginx') configs..."
"${BIN_DIR}/sing-box" check -c "${RAM_DIR}/sing-box.json"
if (( NGINX_WANTED )); then
  # Root-run check with a throwaway pid file, so no root-owned pid is left for the service.
  NGINX_TEST_DIR="$(mktemp -d)"
  if ! /usr/sbin/nginx -t -q -c "$NGINX_CONF" -g "pid ${NGINX_TEST_DIR}/nginx.pid;"; then
    rm -rf "$NGINX_TEST_DIR"
    echo "ERROR: nginx rejected the rendered SNI router config; nothing was restarted." >&2
    exit 1
  fi
  rm -rf "$NGINX_TEST_DIR"
fi
if (( UNBOUND_WANTED )); then
  # The DNSSEC root key (the masked distro unit would normally create and refresh it).
  install -d -o unbound -g unbound -m 0755 /var/lib/unbound
  # env -u: the vault passphrase never reaches another account's environment (/proc/<pid>/environ).
  env -u FORTRESS_VAULT_PASS runuser -u unbound -- /usr/sbin/unbound-anchor -a /var/lib/unbound/root.key >/dev/null 2>&1 || true
  /usr/sbin/unbound-checkconf "$UNBOUND_CONF" >/dev/null \
    || { echo "ERROR: Unbound rejected the rendered config; nothing was restarted." >&2; exit 1; }
fi
# B15: a broken AdGuard config stops the deploy instead of being started anyway. Checked as
# AdGuard's own account: its work folder belongs to that account, so root never writes there.
if ! AGH_CHECK="$(env -u FORTRESS_VAULT_PASS runuser -u fortress-dns -- "${BIN_DIR}/AdGuardHome" --no-check-update --check-config -c "${RAM_DIR}/adguard/AdGuardHome.yaml" -w "${RAM_DIR}/adguard" 2>&1)"; then
  echo "$AGH_CHECK" >&2
  echo "ERROR: AdGuardHome rejected the rendered config; nothing was restarted." >&2
  exit 1
fi
echo "$AGH_CHECK" | tail -n 3
# S10: anything the root-run check created in the work dir must stay AdGuard's own.
chown -R fortress-dns:fortress-dns "${RAM_DIR}/adguard"

echo "[6/7] Installing hardened systemd services..."
MOUNT_UNIT="$(systemd-escape -p --suffix=mount "$RAM_DIR")"
# B2: every service waits for an unlocked vault instead of restart-looping on empty RAM.
UNLOCK_COND="ConditionPathExists=${RAM_DIR}/.unlocked"

# F1: the DNS VIP lives on a dummy interface, so it exists before any tunnel comes up and
# needs no secret (no unlock condition). Re-created with exactly one address on each start.
cat >/etc/systemd/system/fortress-dns-vip.service <<EOF
[Unit]
Description=Sovereign Fortress DNS address ${DNS_VIP} (dummy interface fortress-dns)
After=network-pre.target
Before=network.target adguardhome.service sing-box.service fortress-wg.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'ip link show fortress-dns >/dev/null 2>&1 || ip link add fortress-dns type dummy; ip addr flush dev fortress-dns; ip addr add ${DNS_VIP}/32 dev fortress-dns; ip link set fortress-dns up'
ExecStop=/bin/sh -c 'ip link del fortress-dns 2>/dev/null || true'

[Install]
WantedBy=multi-user.target
EOF

cat >/etc/systemd/system/adguardhome.service <<EOF
[Unit]
Description=Sovereign Fortress Zero-Log AdGuard Home (RAM)
After=network-online.target fortress-dns-vip.service ${MOUNT_UNIT}
Requires=fortress-dns-vip.service ${MOUNT_UNIT}
${UNLOCK_COND}

[Service]
Type=simple
User=fortress-dns
Group=fortress-dns
SupplementaryGroups=fortress fortress-tls
ExecStart=${BIN_DIR}/AdGuardHome --no-check-update -w ${RAM_DIR}/adguard -c ${RAM_DIR}/adguard/AdGuardHome.yaml
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ReadWritePaths=${RAM_DIR}/adguard
ReadOnlyPaths=${RAM_DIR}/tls
LimitCORE=0
# B12: block lists grow with time; a cap keeps one service from starving the others.
MemoryMax=256M
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

cat >/etc/systemd/system/sing-box.service <<EOF
[Unit]
Description=Sovereign Fortress Multi-Protocol sing-box Core
After=network-online.target adguardhome.service ${MOUNT_UNIT}
Requires=adguardhome.service ${MOUNT_UNIT}
${UNLOCK_COND}

[Service]
Type=simple
User=fortress-sb
Group=fortress-sb
SupplementaryGroups=fortress fortress-tls
Environment=GOMEMLIMIT=180MiB
Environment=GOGC=50
ExecStart=${BIN_DIR}/sing-box run -c ${RAM_DIR}/sing-box.json
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ReadOnlyPaths=${RAM_DIR}
LimitCORE=0
MemoryMax=280M
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

cat >/etc/systemd/system/fortress-wg.service <<EOF
[Unit]
Description=Sovereign Fortress WireGuard Tunnel (RAM)
After=network-online.target ${MOUNT_UNIT}
Requires=${MOUNT_UNIT}
${UNLOCK_COND}

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/wg-quick up ${RAM_DIR}/wg/wg0.conf
ExecStop=/usr/bin/wg-quick down ${RAM_DIR}/wg/wg0.conf

[Install]
WantedBy=multi-user.target
EOF

# Ubuntu 25.04+ confines wg and wg-quick with AppArmor to /etc/wireguard; the config here is kept
# in RAM, so each profile gets a local rule that also allows reading it (and nothing else).
for prof in wg wg-quick; do
  [[ -f "/etc/apparmor.d/${prof}" ]] || continue
  local_rule="/etc/apparmor.d/local/${prof}"
  install -d -m 0755 /etc/apparmor.d/local
  if ! grep -qsF "${RAM_DIR}/wg/" "$local_rule"; then
    printf '# Sovereign Fortress: the WireGuard config is kept in RAM, not in /etc/wireguard.\n%s/wg/ r,\n%s/wg/** r,\n' \
      "$RAM_DIR" "$RAM_DIR" >>"$local_rule"
  fi
  if command -v apparmor_parser >/dev/null 2>&1 && [[ -d /sys/kernel/security/apparmor ]]; then
    apparmor_parser -r "/etc/apparmor.d/${prof}" \
      || echo "WARNING: could not reload the AppArmor profile ${prof}; WireGuard may not start" >&2
  fi
done

cat >/etc/systemd/system/wstunnel.service <<EOF
[Unit]
Description=Sovereign Fortress WSTunnel WebSocket-TLS->WireGuard Bridge
After=network-online.target fortress-wg.service ${MOUNT_UNIT}
Requires=fortress-wg.service ${MOUNT_UNIT}
${UNLOCK_COND}

[Service]
Type=simple
User=fortress-ws
Group=fortress-ws
SupplementaryGroups=fortress fortress-tls
# S12: WSTUNNEL_RESTRICT_HTTP_UPGRADE_PATH_PREFIX (secret path) comes from RAM, not this file
EnvironmentFile=${RAM_DIR}/wstunnel.env
ExecStart=${BIN_DIR}/wstunnel server --tls-certificate ${RAM_DIR}/tls/fullchain.pem --tls-private-key ${RAM_DIR}/tls/privkey.pem --restrict-to 127.0.0.1:51820 wss://0.0.0.0:8080
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ReadOnlyPaths=${RAM_DIR}/tls
LimitCORE=0
MemoryMax=96M
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

cat >/etc/systemd/system/fortress-portal.service <<EOF
[Unit]
Description=Sovereign Fortress HTTPS Portal (:8443)
After=network-online.target adguardhome.service ${MOUNT_UNIT}
Requires=${MOUNT_UNIT}
${UNLOCK_COND}

[Service]
Type=simple
User=fortress-portal
Group=fortress-portal
SupplementaryGroups=fortress fortress-tls
ExecStart=/usr/bin/python3 ${APP_DIR}/fortress-portal.py
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ReadOnlyPaths=${RAM_DIR} ${APP_DIR}
LimitCORE=0
MemoryMax=96M
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

# F3/F6: nginx `stream` owns TCP 443 while DoH on 443 or the backup route is on, routing on the
# TLS SNI only (no keys, no decryption). Its config exists only while wanted, so the unit stays
# stopped otherwise and sing-box keeps port 443.
cat >/etc/systemd/system/fortress-nginx.service <<EOF
[Unit]
Description=Sovereign Fortress SNI router for TCP 443 (nginx stream, F3)
After=network-online.target sing-box.service ${MOUNT_UNIT}
Requires=${MOUNT_UNIT}
${UNLOCK_COND}
ConditionPathExists=${NGINX_CONF}

[Service]
Type=simple
User=fortress-ngx
Group=fortress-ngx
SupplementaryGroups=fortress
RuntimeDirectory=fortress-nginx
RuntimeDirectoryMode=0700
ExecStartPre=/usr/sbin/nginx -t -q -c ${NGINX_CONF} -g '${NGINX_PID_ARG}'
ExecStart=/usr/sbin/nginx -c ${NGINX_CONF} -g '${NGINX_PID_ARG}'
ExecReload=/bin/kill -HUP \$MAINPID
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadOnlyPaths=${RAM_DIR}/nginx
LimitCORE=0
LimitNOFILE=65536
MemoryMax=64M
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

# F3/B11: keep the DuckDNS A records on this server's public address (followed when it changes,
# with a warning that clients still dial the old one).
cat >/etc/systemd/system/fortress-duckdns.service <<EOF
[Unit]
Description=Sovereign Fortress DuckDNS A records (follow this server's public address)
After=network-online.target ${MOUNT_UNIT}
Wants=network-online.target
${UNLOCK_COND}
ConditionPathExists=${RAM_DIR}/acme.env

[Service]
Type=oneshot
ExecStart=${APP_DIR}/acme-duckdns.sh --env-file ${RAM_DIR}/acme.env --update-only
LimitCORE=0
PrivateTmp=yes
EOF

cat >/etc/systemd/system/fortress-duckdns.timer <<EOF
[Unit]
Description=Sovereign Fortress DuckDNS record check, every 5 minutes

[Timer]
OnBootSec=2min
OnUnitActiveSec=5min

[Install]
WantedBy=timers.target
EOF

# B1: renewal twice a day with a random delay; lego renews only when < 30 days remain, and
# the deploy hook installs the new cert, restarts AdGuard/portal/wstunnel and re-seals.
cat >/etc/systemd/system/fortress-renew.service <<EOF
[Unit]
Description=Sovereign Fortress certificate renewal (lego DNS-01)
After=network-online.target ${MOUNT_UNIT}
Wants=network-online.target
${UNLOCK_COND}
ConditionPathExists=${RAM_DIR}/acme.env

[Service]
Type=oneshot
ExecStart=${APP_DIR}/acme-duckdns.sh --env-file ${RAM_DIR}/acme.env
LimitCORE=0
PrivateTmp=yes
EOF

cat >/etc/systemd/system/fortress-renew.timer <<EOF
[Unit]
Description=Sovereign Fortress certificate renewal, twice daily

[Timer]
OnCalendar=*-*-* 00,12:00:00
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF

# AdGuard keeps itself up to date: daily, only a release GitHub and AdGuard's site agree on
# (same version, same checksum), only within the installed major version, with the config
# checked first and DNS + DNSSEC checked after; anything wrong puts the previous one back.
cat >/etc/systemd/system/fortress-agh-update.service <<EOF
[Unit]
Description=Sovereign Fortress AdGuard Home update (verified, with rollback)
After=network-online.target adguardhome.service ${MOUNT_UNIT}
Wants=network-online.target
${UNLOCK_COND}

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 ${APP_DIR}/fortress-agh-update.py
LimitCORE=0
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths=${BIN_DIR} /var/lib/fortress ${RAM_DIR}
EOF

cat >/etc/systemd/system/fortress-agh-update.timer <<EOF
[Unit]
Description=Sovereign Fortress AdGuard Home update check, daily

[Timer]
OnCalendar=*-*-* 04:00:00
RandomizedDelaySec=2h
Persistent=true

[Install]
WantedBy=timers.target
EOF

# Scheduled key rotation (key_rotation_days; 0 = off): daily check. New device UUIDs and
# WireGuard keys when due, the previous ones kept for a grace period while clients refresh from
# the portal, then dropped. Re-seals with the in-RAM key; does nothing while the vault is locked.
cat >/etc/systemd/system/fortress-rotate.service <<EOF
[Unit]
Description=Sovereign Fortress scheduled key rotation (with a grace period)
After=sing-box.service fortress-wg.service ${MOUNT_UNIT}
${UNLOCK_COND}

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I ${APP_DIR}/fortress-vault.py auto-rotate
LimitCORE=0
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/fortress ${RAM_DIR}
EOF

cat >/etc/systemd/system/fortress-rotate.timer <<EOF
[Unit]
Description=Sovereign Fortress scheduled key rotation check, daily

[Timer]
OnCalendar=*-*-* 03:30:00
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF

# B2: unlock after reboot. manual = SSH in and run `sudo fortressctl unlock` (or
# `fortress_sync.py unlock-vps`); tpm/keyfile = automatic at boot.
# systemd-creds/LoadCredentialEncrypted need systemd 250+, LoadCredential 247+.
SYSTEMD_VER="$(systemctl --version | awk 'NR==1 {print $2}')"
[[ "$SYSTEMD_VER" =~ ^[0-9]+$ ]] || SYSTEMD_VER=0
CRED_LINE=""
# $$ is systemd's escape for a literal $, so sh receives "$CREDENTIALS_DIRECTORY/...".
PASS_FILE_ARG='"$$CREDENTIALS_DIRECTORY/fortress-vault-pass"'
case "$UNLOCK_MODE" in
  tpm)
    if (( SYSTEMD_VER < 250 )); then
      echo "ERROR: FORTRESS_UNLOCK_MODE=tpm needs systemd 250+ (this host has ${SYSTEMD_VER}); use manual or keyfile" >&2
      exit 1
    fi
    if ! systemd-creds has-tpm2 >/dev/null 2>&1; then
      echo "ERROR: FORTRESS_UNLOCK_MODE=tpm but this VM has no usable TPM2 (systemd-creds has-tpm2)" >&2
      exit 1
    fi
    printf '%s' "$FORTRESS_VAULT_PASS" | systemd-creds encrypt --with-key=tpm2 --name=fortress-vault-pass - /etc/fortress/vault-pass.cred
    chmod 0600 /etc/fortress/vault-pass.cred
    rm -f /etc/fortress/vault.key
    CRED_LINE="LoadCredentialEncrypted=fortress-vault-pass:/etc/fortress/vault-pass.cred"
    ;;
  keyfile)
    echo "WARNING: keyfile mode stores the vault passphrase on disk (root-only). Anyone with a" >&2
    echo "         disk snapshot can unlock the vault; this defeats the RAM-only design." >&2
    install -d -m 0700 /etc/fortress
    (umask 077; printf '%s' "$FORTRESS_VAULT_PASS" >/etc/fortress/vault.key)
    chmod 0400 /etc/fortress/vault.key
    rm -f /etc/fortress/vault-pass.cred
    if (( SYSTEMD_VER >= 247 )); then
      CRED_LINE="LoadCredential=fortress-vault-pass:/etc/fortress/vault.key"
    else
      # Older systemd (e.g. Ubuntu 20.04): the root-only unit reads the file directly.
      CRED_LINE="# systemd ${SYSTEMD_VER}: no LoadCredential=, the root-only unit reads the key file"
      PASS_FILE_ARG="/etc/fortress/vault.key"
    fi
    ;;
  manual)
    rm -f /etc/fortress/vault.key /etc/fortress/vault-pass.cred
    ;;
esac

if [[ -n "$CRED_LINE" ]]; then
  cat >/etc/systemd/system/fortress-unlock.service <<EOF
[Unit]
Description=Sovereign Fortress vault unlock at boot (${UNLOCK_MODE} mode)
After=network-online.target ${MOUNT_UNIT}
Wants=network-online.target
Requires=${MOUNT_UNIT}
ConditionPathExists=!${RAM_DIR}/.unlocked

[Service]
Type=oneshot
RemainAfterExit=yes
${CRED_LINE}
Environment=FORTRESS_UNLOCK_FROM_SYSTEMD=1
ExecStart=/bin/sh -c 'exec /usr/bin/python3 -I ${APP_DIR}/fortress-vault.py unlock --pass-file ${PASS_FILE_ARG} --start'
LimitCORE=0

[Install]
WantedBy=multi-user.target
EOF
else
  systemctl disable fortress-unlock.service >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/fortress-unlock.service
fi

# dns_resolver = recursive: Unbound on 127.0.0.1:5335 as AdGuard's only upstream. Runs only
# while its RAM config exists; the distro unbound.service stays masked.
cat >/etc/systemd/system/fortress-unbound.service <<EOF
[Unit]
Description=Sovereign Fortress recursive DNS resolver (Unbound, no logs, RAM config)
After=network-online.target ${MOUNT_UNIT}
Before=adguardhome.service
Requires=${MOUNT_UNIT}
${UNLOCK_COND}
ConditionPathExists=${UNBOUND_CONF}

[Service]
Type=simple
ExecStartPre=-/usr/bin/runuser -u unbound -- /usr/sbin/unbound-anchor -a /var/lib/unbound/root.key
ExecStart=/usr/sbin/unbound -d -p -c ${UNBOUND_CONF}
Restart=on-failure
RestartSec=3
LimitCORE=0

[Install]
WantedBy=multi-user.target
EOF

# AdGuard dashboard changes (block lists, custom rules...) are saved into the vault within
# seconds, so a reboot keeps them; render_configs lays them over the template.
cat >/etc/systemd/system/fortress-agh-capture.path <<EOF
[Unit]
Description=Sovereign Fortress: watch AdGuard's settings for dashboard changes

[Path]
PathChanged=${RAM_DIR}/adguard/AdGuardHome.yaml
Unit=fortress-agh-capture.service

[Install]
WantedBy=multi-user.target
EOF
cat >/etc/systemd/system/fortress-agh-capture.service <<EOF
[Unit]
Description=Sovereign Fortress: keep AdGuard dashboard changes in the vault
${UNLOCK_COND}

[Service]
Type=oneshot
ExecStartPre=/bin/sleep 2
ExecStart=/usr/bin/python3 -I ${APP_DIR}/fortress-vault.py adguard-capture
LimitCORE=0
EOF

echo "[7/7] Configuring firewall and starting all Sovereign Fortress services..."
# This server's own lookups (updates, certificates, block lists' hosts) go encrypted too: DNS
# over TLS with certificate checks to services that validate DNSSEC, never the cloud's plain
# resolver (the firewall refuses plain DNS from systemd-resolved). Kept only if it works here.
SYSTEM_DOT=0
RESOLVED_DROPIN=/etc/systemd/resolved.conf.d/90-fortress-dot.conf
if systemctl is-active --quiet systemd-resolved && [[ "${FORTRESS_SYSTEM_DOT:-1}" == "1" ]]; then
  mkdir -p /etc/systemd/resolved.conf.d
  cat >"$RESOLVED_DROPIN" <<'EOF'
# Sovereign Fortress: this server's own lookups, encrypted (DNS over TLS, certificate checked)
# to services that validate DNSSEC; no plain fallback.
[Resolve]
DNS=1.1.1.1#cloudflare-dns.com 1.0.0.1#cloudflare-dns.com 94.140.14.140#unfiltered.adguard-dns.com 94.140.14.141#unfiltered.adguard-dns.com
DNSOverTLS=yes
Domains=~.
FallbackDNS=
EOF
  systemctl restart systemd-resolved
  SYSTEM_DOT=1
fi
fw_apply() {
  FORTRESS_DNS_VIP="$DNS_VIP" FORTRESS_PUBLIC_DNS="$PUBLIC_DNS" FORTRESS_PUBLIC_DOH="$PUBLIC_DOH" FORTRESS_IPV6="$IPV6_ON" \
    FORTRESS_SYSTEM_DOT="$SYSTEM_DOT" "${APP_DIR}/configure-firewall.sh"
}
# B13: own chains, applied before any service starts listening.
fw_apply
if (( SYSTEM_DOT )); then
  # Tested with plain DNS already refused, so only DNS over TLS can answer. The global settings
  # must really show it: a drop-in sorting after ours can switch it off again.
  RESOLVED_GLOBAL="$(resolvectl status --no-pager 2>/dev/null | sed -n '/^Global/,/^Link/p' || true)"
  if [[ "$RESOLVED_GLOBAL" == *"+DNSOverTLS"* ]] \
     && resolvectl query --cache=no api.github.com >/dev/null 2>&1 \
     && resolvectl query --cache=no acme-v02.api.letsencrypt.org >/dev/null 2>&1; then
    echo "  this server's own DNS: DNS over TLS only (Cloudflare, AdGuard DNS)"
  else
    echo "WARNING: DNS over TLS for this server's own lookups does not work here; put back as it was." >&2
    OVERRIDES="$(grep -lE '^[[:space:]]*(DNS|DNSOverTLS)=' /etc/systemd/resolved.conf /etc/systemd/resolved.conf.d/*.conf \
                 /run/systemd/resolved.conf.d/*.conf 2>/dev/null | grep -vF "$RESOLVED_DROPIN" || true)"
    [[ -n "$OVERRIDES" ]] && echo "         Other files that set DNS= or DNSOverTLS=: ${OVERRIDES//$'\n'/ }" >&2
    SYSTEM_DOT=0
    rm -f "$RESOLVED_DROPIN"
    systemctl restart systemd-resolved
    fw_apply
  fi
fi
# The portal hands out every key; with portal_pq_only it accepts only X25519MLKEM768. Its own
# OPENSSL_CONF sets the groups for the portal alone (Python's ssl has no setting for them before
# 3.15). Only where this OpenSSL has ML-KEM (3.5+); a real handshake after the start confirms it.
PORTAL_PQ_DROPIN=/etc/systemd/system/fortress-portal.service.d/10-fortress-pq.conf
PORTAL_PQ_CNF=/etc/fortress-portal-openssl.cnf
if (( PORTAL_PQ )) && python3 -c 'import ssl, sys; sys.exit(ssl.OPENSSL_VERSION_INFO < (3, 5))'; then
  cat >"$PORTAL_PQ_CNF" <<'EOF'
# Sovereign Fortress (portal_pq_only): the portal accepts only post-quantum key exchange.
openssl_conf = fortress_portal_init
[fortress_portal_init]
ssl_conf = fortress_portal_ssl
[fortress_portal_ssl]
system_default = fortress_portal_tls
[fortress_portal_tls]
Groups = X25519MLKEM768
EOF
  chmod 0644 "$PORTAL_PQ_CNF"
  install -d -m 0755 "${PORTAL_PQ_DROPIN%/*}"
  printf '[Service]\nEnvironment=OPENSSL_CONF=%s\n' "$PORTAL_PQ_CNF" >"$PORTAL_PQ_DROPIN"
else
  (( PORTAL_PQ )) && echo "WARNING: portal_pq_only is on, but this server's OpenSSL has no ML-KEM (needs 3.5+, Ubuntu 26.04); the portal also accepts classical X25519." >&2
  rm -f "$PORTAL_PQ_DROPIN"
fi
systemctl daemon-reload
systemctl enable fortress-dns-vip.service
systemctl restart fortress-dns-vip.service
if (( ! NGINX_WANTED )); then
  # No SNI router wanted (DoH on 443 and the backup route off): nginx releases port 443 before
  # sing-box is restarted onto it.
  systemctl disable --now fortress-nginx.service >/dev/null 2>&1 || true
fi
# F3: a portal from before F3 still holds port 8445 (its DoH); free it before AdGuard binds it.
systemctl stop fortress-portal.service >/dev/null 2>&1 || true
CHECK_SERVICES=()
if (( UNBOUND_WANTED )); then
  # Before AdGuard: it is AdGuard's upstream.
  systemctl enable fortress-unbound.service
  systemctl restart fortress-unbound.service
  CHECK_SERVICES+=(fortress-unbound)
else
  systemctl disable --now fortress-unbound.service >/dev/null 2>&1 || true
fi
for u in "${SERVICES[@]}"; do
  systemctl enable "$u"
  if ! systemctl restart "$u"; then
    # Show why, then stop as before (no half-started deployment is reported as done).
    echo "=== $u failed to start; its last log lines: ===" >&2
    journalctl -u "$u" -n 25 --no-pager -o cat >&2 || true
    exit 1
  fi
done
CHECK_SERVICES+=("${SERVICES[@]}")
if (( NGINX_WANTED )); then
  # After sing-box: it has moved VLESS-Reality to 127.0.0.1:4443, so port 443 is free.
  systemctl enable fortress-nginx.service
  systemctl restart fortress-nginx.service
  CHECK_SERVICES+=(fortress-nginx)
fi
systemctl enable --now fortress-renew.timer
systemctl enable --now fortress-duckdns.timer
systemctl enable --now fortress-agh-capture.path
systemctl enable --now fortress-agh-update.timer
systemctl enable --now fortress-rotate.timer
[[ -n "$CRED_LINE" ]] && systemctl enable fortress-unlock.service

sleep 2
echo "=== SERVICE CHECK ==="
for u in "${CHECK_SERVICES[@]}"; do
  systemctl is-active --quiet "$u" || { echo "ERROR: $u failed to stay active!" >&2; journalctl -u "$u" -n 20 --no-pager >&2; exit 1; }
  echo "  OK: $u"
done
# "active" is not "answering": with big block lists AdGuard loads them before it serves DNS, and
# every tunnel's DNS waits for that. Report when it really answers on the DNS VIP.
for i in $(seq 1 60); do
  if ss -lun | grep -F "${DNS_VIP}:53 " >/dev/null; then echo "  DNS answering on ${DNS_VIP} after $((i * 2)) s"; break; fi
  if (( i == 60 )); then
    echo "WARNING: AdGuard is running but not answering DNS after 120 s (block lists too big for memory?)." >&2
    echo "         Check: sudo journalctl -u adguardhome -n 30; systemctl show adguardhome -p MemoryCurrent" >&2
  fi
  sleep 2
done
echo "  Renewal: $(systemctl list-timers fortress-renew.timer --no-legend | awk '{print $1, $2, $3}')"
echo "  Unlock after reboot: ${UNLOCK_MODE}"
if (( PUBLIC_DNS )); then
  echo "  Fortress DNS: ${DNS_DOMAIN} (DoT/DoQ 853$( (( PUBLIC_DOH )) && echo ', DoH + login 8445')$( (( DOH_443 )) && echo ', DoH 443'))"
  echo "  Device addresses: sudo fortressctl device list"
fi
if (( CDN_ON )); then
  echo "  Backup route (F6): clients dial $(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["cdn_host"])' "${RAM_DIR}/secrets.json"),"
  echo "    which must forward to https://${DOMAIN}/ (README: Backup route through a CDN). Re-sync clients."
fi
# Fail-safe for portal_pq_only: a post-quantum handshake must work, or the setting is undone.
portal_hs() { timeout 10 openssl s_client -connect 127.0.0.1:8443 -servername "$DOMAIN" -groups "$1" -brief </dev/null >/dev/null 2>&1; }
if [[ -f "$PORTAL_PQ_DROPIN" ]]; then
  PORTAL_PQ_OK=0
  for i in 1 2 3 4 5; do portal_hs X25519MLKEM768 && { PORTAL_PQ_OK=1; break; }; sleep 1; done
  if (( ! PORTAL_PQ_OK )); then
    rm -f "$PORTAL_PQ_DROPIN"
    systemctl daemon-reload
    systemctl restart fortress-portal.service
    echo "WARNING: the portal did not answer a post-quantum handshake with portal_pq_only; undone, it accepts X25519 too." >&2
  elif portal_hs X25519; then
    echo "WARNING: portal_pq_only is set, but the portal still accepted classical X25519." >&2
  else
    echo "  Portal: post-quantum key exchange only (X25519MLKEM768)."
  fi
fi

# SSH key exchange: post-quantum only when asked for (ssh_pq_only) and this OpenSSH has
# mlkem768x25519. A drop-in early in sshd_config.d wins (sshd keeps the first value it reads).
# Fail-safe: the config is tested before sshd reloads, a bad one is removed, and a reload never
# ends open sessions, so this login stays usable to undo it.
SSH_PQ_DROPIN=/etc/ssh/sshd_config.d/05-fortress-pq-kex.conf
SSH_PQ_KEX="mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com"
ssh_reload() { systemctl try-reload-or-restart ssh.service >/dev/null 2>&1 || systemctl try-reload-or-restart sshd.service >/dev/null 2>&1 || true; }
if (( SSH_PQ )); then
  if ! ssh -Q kex 2>/dev/null | grep -x mlkem768x25519-sha256 >/dev/null; then   # not -q: see SIGPIPE above
    echo "WARNING: ssh_pq_only is on, but this OpenSSH has no mlkem768x25519-sha256 (needs 9.9+, Ubuntu 26.04); SSH left as it is." >&2
  elif ! grep -qsx "KexAlgorithms ${SSH_PQ_KEX}" "$SSH_PQ_DROPIN"; then
    install -d -m 0755 /etc/ssh/sshd_config.d
    printf '# Sovereign Fortress (ssh_pq_only): post-quantum key exchange only.\nKexAlgorithms %s\n' "$SSH_PQ_KEX" > "$SSH_PQ_DROPIN"
    chmod 0644 "$SSH_PQ_DROPIN"
    if sshd -t 2>/dev/null; then
      ssh_reload
      echo "  SSH: post-quantum key exchange only (${SSH_PQ_DROPIN}); open sessions stay connected."
    else
      rm -f "$SSH_PQ_DROPIN"
      echo "WARNING: sshd refused the post-quantum-only setting; removed it, SSH unchanged." >&2
    fi
  else
    echo "  SSH: post-quantum key exchange only (unchanged)."
  fi
elif [[ -f "$SSH_PQ_DROPIN" ]]; then
  rm -f "$SSH_PQ_DROPIN"
  sshd -t 2>/dev/null && ssh_reload
  echo "  SSH: post-quantum-only setting removed (ssh_pq_only off)."
fi

# Strict logless (owner 2026-12-08): sshd logs no connections, logins or addresses. Same
# fail-safe as above: tested first, removed if sshd refuses it, open sessions stay.
SSH_QUIET_DROPIN=/etc/ssh/sshd_config.d/06-fortress-no-logs.conf
if ! grep -qsx "LogLevel QUIET" "$SSH_QUIET_DROPIN"; then
  install -d -m 0755 /etc/ssh/sshd_config.d
  printf '# Sovereign Fortress (strict logless): sshd writes no log lines.\nLogLevel QUIET\n' > "$SSH_QUIET_DROPIN"
  chmod 0644 "$SSH_QUIET_DROPIN"
  if sshd -t 2>/dev/null; then
    ssh_reload
    echo "  SSH: no log lines (${SSH_QUIET_DROPIN}); open sessions stay connected."
  else
    rm -f "$SSH_QUIET_DROPIN"
    echo "WARNING: sshd refused LogLevel QUIET; removed it, SSH logging unchanged." >&2
  fi
fi

# The server has no display: SSH needs no X11 forwarding (Ubuntu's default turns it on).
# Same fail-safe: tested first, removed if sshd refuses it.
SSH_HARDEN_DROPIN=/etc/ssh/sshd_config.d/07-fortress-hardening.conf
if ! grep -qsx "X11Forwarding no" "$SSH_HARDEN_DROPIN"; then
  install -d -m 0755 /etc/ssh/sshd_config.d
  printf '# Sovereign Fortress: no X11 forwarding on a server without a display.\nX11Forwarding no\n' > "$SSH_HARDEN_DROPIN"
  chmod 0644 "$SSH_HARDEN_DROPIN"
  if sshd -t 2>/dev/null; then
    ssh_reload
    echo "  SSH: X11 forwarding off (${SSH_HARDEN_DROPIN})."
  else
    rm -f "$SSH_HARDEN_DROPIN"
    echo "WARNING: sshd refused X11Forwarding no; removed it." >&2
  fi
fi

# Strict logless: Ubuntu's crash reporter (apport) writes crash dumps with process memory to
# /var/crash on disk. The Fortress services already run with LimitCORE=0; turn apport off too.
for u in apport.service apport-autoreport.path apport-autoreport.timer apport-forward.socket whoopsie.service; do
  systemctl disable --now "$u" >/dev/null 2>&1 || true
done
rm -f /var/crash/*.crash 2>/dev/null || true

echo "=== DEPLOY COMPLETE ==="
ss -tulnp
free -m
