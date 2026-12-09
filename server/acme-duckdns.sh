#!/usr/bin/env bash
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
# Issue or renew the Let's Encrypt certificates for the DuckDNS names via DNS-01 with lego,
# directly into /mnt/fortress-ram (private keys never touch the root disk).
#
#   main name + wildcard (VPN, portal, Hysteria 2/TUIC TLS,
#   wstunnel, the AnyTLS name under it)                     -> tls/fullchain.pem, tls/privkey.pem
#   DNS name, apex + wildcard (F3 AdGuard; the wildcard
#   covers DoT/DoQ ClientIDs in the SNI)                    -> tls/dns/fullchain.pem, privkey.pem
#
# Used by deploy.sh, fortress-renew.timer (B1) and fortress-duckdns.timer (--update-only).
# Settings come from the environment or from --env-file (KEY=VALUE lines, parsed, never sourced):
#   FORTRESS_DOMAIN       main certificate name (required)
#   FORTRESS_DNS_DOMAIN   F3 DNS name (optional; empty = no second certificate)
#   FORTRESS_DNS_PROVIDER lego DNS provider code (P5); default duckdns. Any other provider:
#                         no DuckDNS updates, credentials from FORTRESS_DNS_PROVIDER_ENV_FILE
#                         (default /mnt/fortress-ram/dns-provider.env, KEY=VALUE as lego names them)
#   DUCKDNS_TOKEN         DuckDNS API token (DuckDNS only; never on a command line or in a URL)
#   ACME_EMAIL            registration contact (optional)
#   FORTRESS_SERVER_IPV4  if set, the DuckDNS A records are pointed at it first
#   FORTRESS_DUCKDNS_FOLLOW_IP  1 (default): --update-only lets DuckDNS use the address it sees
#                         and warns when that differs from FORTRESS_SERVER_IPV4 (B11);
#                         0: --update-only pins the records to FORTRESS_SERVER_IPV4
#   FORTRESS_ACME_SERVER  lego CA shortcode or URL; default letsencrypt.
#                         Use letsencrypt-staging for every test.
#   FORTRESS_LEGO_PATH    lego state directory; default /mnt/fortress-ram/lego. Give staging
#                         tests their own directory so they never touch the production cert.
#
# Usage: acme-duckdns.sh [--env-file FILE] [--force] [--only main|dns] [--no-install] [--update-only]
#   --no-install   order only: no deploy hook, nothing copied into tls/ (staging dry runs)
#   --update-only  only keep the DuckDNS A records current (see FORTRESS_DUCKDNS_FOLLOW_IP)
set -euo pipefail

ENV_FILE=""
FORCE=0
ONLY=""
NO_INSTALL=0
UPDATE_ONLY=0
usage() { echo "Usage: acme-duckdns.sh [--env-file FILE] [--force] [--only main|dns] [--no-install] [--update-only]" >&2; exit 2; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --env-file) ENV_FILE="${2:?--env-file needs a path}"; shift 2 ;;
    --force) FORCE=1; shift ;;
    --only) ONLY="${2:-}"; [[ "$ONLY" == main || "$ONLY" == dns ]] || usage; shift 2 ;;
    --no-install) NO_INSTALL=1; shift ;;
    --update-only) UPDATE_ONLY=1; shift ;;
    *) usage ;;
  esac
done

if [[ -n "$ENV_FILE" ]]; then
  while IFS='=' read -r key value; do
    case "$key" in
      FORTRESS_DOMAIN|FORTRESS_DNS_DOMAIN|DUCKDNS_TOKEN|ACME_EMAIL|FORTRESS_SERVER_IPV4|FORTRESS_ACME_SERVER|FORTRESS_LEGO_PATH|FORTRESS_DUCKDNS_FOLLOW_IP|FORTRESS_DNS_PROVIDER)
        # A value already in the environment wins (staging tests set the CA, the lego path
        # and, before the first deploy stores it, the DNS name). Timers run with a clean one.
        [[ -n "${!key:-}" ]] && continue
        printf -v "$key" '%s' "$value"; export "${key?}" ;;
      ""|\#*) ;;
      *) echo "WARNING: ignoring unknown key '${key}' in ${ENV_FILE}" >&2 ;;
    esac
  done <"$ENV_FILE"
fi

DOMAIN="${FORTRESS_DOMAIN:?FORTRESS_DOMAIN missing}"
DNS_DOMAIN="${FORTRESS_DNS_DOMAIN:-}"
PROVIDER="${FORTRESS_DNS_PROVIDER:-duckdns}"
ACME_EMAIL="${ACME_EMAIL:-}"
SERVER_IPV4="${FORTRESS_SERVER_IPV4:-}"
FOLLOW_IP="${FORTRESS_DUCKDNS_FOLLOW_IP:-1}"
ACME_SERVER="${FORTRESS_ACME_SERVER:-letsencrypt}"
RAM_DIR="/mnt/fortress-ram"
LABEL='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
[[ "$PROVIDER" =~ ^[a-z0-9][a-z0-9.-]{1,40}$ ]] || { echo "ERROR: '${PROVIDER}' is not a lego DNS provider code" >&2; exit 1; }
if [[ "$PROVIDER" == duckdns ]]; then
  : "${DUCKDNS_TOKEN:?DUCKDNS_TOKEN missing}"
  export DUCKDNS_TOKEN
  [[ "$DOMAIN" =~ ^${LABEL}\.duckdns\.org$ ]] || { echo "ERROR: '${DOMAIN}' is not a DuckDNS name" >&2; exit 1; }
  # The DNS name is a second DuckDNS name, or one label under the main one (dns.<main>).
  if [[ -n "$DNS_DOMAIN" ]] && ! [[ "$DNS_DOMAIN" =~ ^${LABEL}\.duckdns\.org$ || "$DNS_DOMAIN" =~ ^${LABEL}\.${DOMAIN//./\\.}$ ]]; then
    echo "ERROR: '${DNS_DOMAIN}' is neither a DuckDNS name nor a name under ${DOMAIN}" >&2; exit 1
  fi
else
  # P5: any lego provider. Its credentials come from a root-only KEY=VALUE file (rendered from
  # the vault into RAM), parsed here and exported to lego only; it is never sourced.
  for n in "$DOMAIN" ${DNS_DOMAIN:+"$DNS_DOMAIN"}; do
    [[ "$n" =~ ^(${LABEL}\.)+[a-z]{2,63}$ ]] || { echo "ERROR: '${n}' is not a valid DNS name" >&2; exit 1; }
  done
  PROVIDER_ENV="${FORTRESS_DNS_PROVIDER_ENV_FILE:-${RAM_DIR}/dns-provider.env}"
  if [[ -f "$PROVIDER_ENV" ]]; then
    while IFS='=' read -r key value; do
      [[ -z "$key" || "$key" == \#* ]] && continue
      [[ "$key" =~ ^[A-Z][A-Z0-9_]{1,63}$ ]] || { echo "ERROR: bad key '${key}' in ${PROVIDER_ENV}" >&2; exit 1; }
      printf -v "$key" '%s' "$value"; export "${key?}"
    done <"$PROVIDER_ENV"
  else
    echo "WARNING: no ${PROVIDER_ENV}; lego gets no ${PROVIDER} credentials from Fortress" >&2
  fi
fi
[[ "$ONLY" == dns && -z "$DNS_DOMAIN" ]] && { echo "ERROR: --only dns needs FORTRESS_DNS_DOMAIN" >&2; exit 1; }

LEGO="/opt/fortress/bin/lego"
HOOK="/opt/fortress/bin/fortress-cert-deployed"
LEGO="${FORTRESS_LEGO_BIN:-$LEGO}"   # tests point this at a stand-in
LEGO_PATH="${FORTRESS_LEGO_PATH:-${RAM_DIR}/lego}"
TLS_DIR="${RAM_DIR}/tls"
IP_STATUS="${FORTRESS_IP_STATUS_FILE:-${RAM_DIR}/public-ip-changed}"  # shown by fortressctl status
export FORTRESS_LEGO_PATH="$LEGO_PATH"  # read by the deploy hook

duckdns_call() {  # $1 = comma-separated account names, $2 = address ("" = the one DuckDNS sees)
  # P7: the token goes to curl on stdin (--config -), never in argv where ps would show it.
  printf 'url = "https://www.duckdns.org/update?domains=%s&token=%s&ip=%s&verbose=true"\n' \
    "$1" "$DUCKDNS_TOKEN" "$2" | curl -fsS --connect-timeout 10 --max-time 30 --config - || echo "curl failed"
}

duckdns_update() {  # $1 = comma-separated DuckDNS account names
  local resp
  resp="$(duckdns_call "$1" "$SERVER_IPV4" | sed -n 1p)"   # sed reads to the end: no SIGPIPE (pipefail)
  [[ "$resp" == "OK" ]] || echo "WARNING: DuckDNS update for ${1} returned '${resp}' (continuing)" >&2
}

# DuckDNS keeps one record per account name; dns.<main> follows <main>'s record by itself.
account_names() {  # names... -> unique comma-separated account labels
  local n s out=()
  for n in "$@"; do
    s="${n%.duckdns.org}"; s="${s##*.}"
    [[ " ${out[*]} " == *" ${s} "* ]] || out+=("$s")
  done
  (IFS=,; echo "${out[*]}")
}

SUBS="$(account_names "$DOMAIN" ${DNS_DOMAIN:+"$DNS_DOMAIN"})"

if (( UPDATE_ONLY )); then
  [[ "$PROVIDER" == duckdns ]] || exit 0   # P5: other providers' A records are kept by their owner
  [[ -n "$SERVER_IPV4" ]] || { echo "ERROR: --update-only needs FORTRESS_SERVER_IPV4" >&2; exit 1; }
  if [[ "$FOLLOW_IP" == "1" ]]; then
    # B11: with an empty ip= DuckDNS points the records at the address it sees this request
    # come from, and verbose=true reports it, so a changed public address (Oracle hands out a
    # new one after a stop/start unless it is reserved) is followed and noticed.
    mapfile -t resp < <(duckdns_call "$SUBS" "")
    seen="${resp[1]:-}"
    if [[ "${resp[0]:-}" != "OK" || ! "$seen" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
      echo "WARNING: DuckDNS update for ${SUBS} returned '${resp[0]:-nothing}' (continuing)" >&2
      exit 0
    fi
    if [[ "$seen" != "$SERVER_IPV4" ]]; then
      msg="this server's public address is now ${seen}, but the VPN profiles use ${SERVER_IPV4}: run FORTRESS_APPLY_SETTINGS=1 deploy.sh again with ${seen}, then re-sync every client"
      echo "WARNING: ${msg}" >&2
      printf '%s\n' "$msg" >"$IP_STATUS"
    else
      rm -f "$IP_STATUS"
    fi
    exit 0
  fi
  stale=()
  for name in "$DOMAIN" ${DNS_DOMAIN:+"$DNS_DOMAIN"}; do
    current="$(getent ahostsv4 "$name" 2>/dev/null | awk 'NR==1 {print $1}')"
    [[ "$current" == "$SERVER_IPV4" ]] || stale+=("$name")
  done
  if (( ${#stale[@]} )); then
    accounts="$(account_names "${stale[@]}")"
    echo "DuckDNS: ${accounts} not on ${SERVER_IPV4}; updating."
    duckdns_update "$accounts"
  fi
  exit 0
fi

# S10: the ACME account key stays root-only; services read the cert via the fortress-tls group.
install -d -o root -g root -m 0700 "$LEGO_PATH"
(( NO_INSTALL )) || install -d -o root -g fortress-tls -m 0750 "$TLS_DIR"

if [[ -n "$SERVER_IPV4" && "$PROVIDER" == duckdns ]]; then
  echo "[1/3] Updating DuckDNS A records (${SUBS} -> ${SERVER_IPV4})..."
  duckdns_update "$SUBS"
fi

lacks_names() {  # lacks_names <certificate file> <name>...: true if it misses one of the names
  local crt="$1" sans n; shift
  [[ -f "$crt" ]] || return 1   # no certificate yet: lego orders one anyway
  sans="$(openssl x509 -in "$crt" -noout -ext subjectAltName 2>/dev/null | tr -d ' \n' || true)"
  sans=",${sans#*Name:},"
  for n in "$@"; do
    [[ "$sans" == *",DNS:${n},"* ]] || return 0
  done
  return 1
}

order() {  # order <cert name> <tls subdir or ""> <domain>...
  local name="$1" sub="$2"; shift 2
  local dest="${TLS_DIR}${sub:+/${sub}}"
  local args=(run --accept-tos --server "$ACME_SERVER" --path "$LEGO_PATH" --dns "$PROVIDER"
              --dns.resolvers 1.1.1.1:53 --renew-days 30
              --key-type ec256)   # lego 5.9 made P-384 the default; P-256 keeps handshakes small
  local d force="$FORCE"
  for d in "$@"; do args+=(--domains "$d"); done
  (( NO_INSTALL )) || args+=(--deploy-hook "$HOOK")
  [[ -n "$ACME_EMAIL" ]] && args+=(--email "$ACME_EMAIL")
  # A certificate that is not due yet but lacks a name now wanted (the main name's wildcard,
  # added for the post-quantum TCP route) is ordered again at once, not in two months.
  if (( ! force )) && lacks_names "${LEGO_PATH}/certificates/${name}.crt" "$@"; then
    echo "  The certificate for ${name} lacks one of: $*; ordering a new one now."
    force=1
  fi
  (( force )) && args+=(--renew-force)
  [[ -t 1 ]] && args+=(--no-random-sleep)  # interactive runs; the timers keep lego's random sleep

  echo "[2/3] lego ${ACME_SERVER}: obtain or renew $* (renews when < 30 days left)..."
  # The hook learns which certificate it installs, and where, from these two variables.
  FORTRESS_DOMAIN="$name" FORTRESS_TLS_SUBDIR="$sub" "$LEGO" "${args[@]}"
  (( NO_INSTALL )) && { echo "  (--no-install: ordered only, nothing installed)"; return 0; }

  echo "[3/3] Staging certificate & key into RAM (${dest})..."
  install -d -o root -g fortress-tls -m 0750 "$dest"
  install -m 0640 -o root -g fortress-tls "${LEGO_PATH}/certificates/${name}.crt" "${dest}/fullchain.pem"
  install -m 0640 -o root -g fortress-tls "${LEGO_PATH}/certificates/${name}.key" "${dest}/privkey.pem"
  openssl x509 -in "${dest}/fullchain.pem" -noout -subject -enddate
}

# The main name with its wildcard: the post-quantum TCP route (AnyTLS) uses a random name under
# it, which the wildcard covers without ever being listed in Certificate Transparency logs.
# lego's DuckDNS provider solves one challenge at a time (DuckDNS holds one TXT value per
# name), so each apex and its wildcard share one order (F3).
[[ "$ONLY" == dns ]] || order "$DOMAIN" "" "$DOMAIN" "*.${DOMAIN}"
if [[ -n "$DNS_DOMAIN" && "$ONLY" != main ]]; then
  order "$DNS_DOMAIN" dns "$DNS_DOMAIN" "*.${DNS_DOMAIN}"
fi
