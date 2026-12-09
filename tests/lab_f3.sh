#!/usr/bin/env bash
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
# F3 lab: run the REAL rendered AdGuard + nginx configs in a throwaway network namespace and
# check what they do: ClientID enforcement on DoT and DoH (8445 and 443), forged
# X-Forwarded-For through the 443 router, SNI routing to Reality, TLS 1.2+/forward secrecy,
# and the admin login lockout. Linux, as root (network namespaces). Nothing on the host's own
# network changes; everything is removed at the end.
#
# Usage: sudo tests/lab_f3.sh [public|off|xff]
#   public  F3 on (default)
#   off     public DNS off: Phase 3 behaviour, nothing on the VPS address
#   xff     public, but without `trusted_proxies: []`; it must FAIL (forged header accepted),
#           which shows why the template sets it
# Environment:
#   FORTRESS_ADGUARDHOME          AdGuardHome v1.0.0 binary (required)
#   FORTRESS_NGINX                nginx binary (default /usr/sbin/nginx)
#   FORTRESS_NGINX_STREAM_MODULE  ngx_stream_module.so (default: Debian/Ubuntu path)
set -uo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VARIANT="${1:-public}"
AGH="${FORTRESS_ADGUARDHOME:?set FORTRESS_ADGUARDHOME to an AdGuardHome v1.0.0 binary}"
NGINX="${FORTRESS_NGINX:-/usr/sbin/nginx}"
STREAM="${FORTRESS_NGINX_STREAM_MODULE:-/usr/lib/nginx/modules/ngx_stream_module.so}"
NS="fortress-lab-$$"
[[ ${EUID} -eq 0 ]] || { echo "run as root (network namespaces)" >&2; exit 2; }
LAB="$(mktemp -d /srv/fortress-lab.XXXXXX 2>/dev/null || mktemp -d)"
chmod 0755 "$LAB"

cleanup() {
  ip netns pids "$NS" 2>/dev/null | xargs -r kill 2>/dev/null; sleep 1
  ip netns pids "$NS" 2>/dev/null | xargs -r kill -9 2>/dev/null
  ip netns del "$NS" 2>/dev/null
  rm -rf "$LAB"
}
trap cleanup EXIT

render_variant="$VARIANT"; [[ "$VARIANT" == xff ]] && render_variant=public
python3 "$REPO/tests/lab_f3_probe.py" render "$REPO" "$LAB/ram" "$render_variant" || exit 1
CONF="$LAB/ram/adguard/AdGuardHome.yaml"
# No internet in the namespace: answer one test name locally, skip the block-list downloads.
python3 - "$CONF" <<'PY'
import re, sys
p = sys.argv[1]; t = open(p).read()
t = t.replace("user_rules:\n", "user_rules:\n  - '||allowed.test^$dnsrewrite=NOERROR;A;198.51.100.7'\n", 1)
t = re.sub(r"(?ms)^filters:\n.*?(?=^whitelist_filters:)", "filters: []\n", t)
open(p, "w").write(t)
PY
if [[ "$VARIANT" == xff ]]; then
  sed -i '/^  trusted_proxies: \[\]$/d' "$CONF"
  echo "(xff: AdGuard's default trusted_proxies; the forged-header checks are expected to FAIL)"
fi

ip netns add "$NS"
ip -n "$NS" link set lo up
ip -n "$NS" link add fortress-dns type dummy
ip -n "$NS" addr add 10.255.255.53/32 dev fortress-dns
ip -n "$NS" link set fortress-dns up
ip -n "$NS" link add vnic type dummy          # stands in for the VPS's own address
ip -n "$NS" addr add 192.0.2.10/24 dev vnic
ip -n "$NS" link set vnic up

echo "--- AdGuard --check-config"
ip netns exec "$NS" "$AGH" --no-check-update --check-config -c "$CONF" -w "$LAB/ram/adguard" 2>&1 | tail -n 2
[[ ${PIPESTATUS[0]} -eq 0 ]] || exit 1
ip netns exec "$NS" "$AGH" --no-check-update -c "$CONF" -w "$LAB/ram/adguard" >"$LAB/agh.log" 2>&1 &

if [[ -f "$LAB/ram/nginx/nginx.conf" ]]; then
  sed -i "s#^load_module .*#load_module ${STREAM};#" "$LAB/ram/nginx/nginx.conf"
  echo "--- nginx -t (root, throwaway pid file, as deploy.sh does)"
  TD="$(mktemp -d)"
  ip netns exec "$NS" "$NGINX" -t -q -c "$LAB/ram/nginx/nginx.conf" -g "pid $TD/nginx.pid;" || exit 1
  rm -rf "$TD"
  # Reality stand-in on 127.0.0.1:4443 (presents the main-name test certificate).
  ip netns exec "$NS" openssl s_server -quiet -accept 127.0.0.1:4443 -cert "$LAB/ram/tls/fullchain.pem" \
    -key "$LAB/ram/tls/privkey.pem" >/dev/null 2>&1 &
  # nginx as an unprivileged user with only CAP_NET_BIND_SERVICE, like fortress-nginx.service.
  mkdir -p "$LAB/run"; chown nobody "$LAB/run"
  chmod 0755 "$LAB/ram" "$LAB/ram/nginx"; chmod 0644 "$LAB/ram/nginx/nginx.conf"
  ip netns exec "$NS" setpriv --reuid=nobody --regid=nogroup --clear-groups --inh-caps=+net_bind_service \
    --ambient-caps=+net_bind_service "$NGINX" -c "$LAB/ram/nginx/nginx.conf" -g "pid $LAB/run/nginx.pid;" \
    >"$LAB/nginx.log" 2>&1 &
fi
for _ in $(seq 1 30); do
  ip netns exec "$NS" ss -ltn | grep -q '127.0.0.1:53 ' && break
  sleep 1
done
sleep 2
echo "--- probes ($VARIANT)"
ip netns exec "$NS" python3 "$REPO/tests/lab_f3_probe.py" probe "$LAB/ram/tls/dns/fullchain.pem" "$render_variant"
rc=$?
[[ -s "$LAB/nginx.log" ]] && { echo "--- nginx log"; cat "$LAB/nginx.log"; }
if [[ "$VARIANT" == xff ]]; then
  (( rc != 0 )) && { echo "xff: the forged header was accepted without trusted_proxies: [] (as expected)"; exit 0; }
  echo "xff: expected a failure without trusted_proxies: []"; exit 1
fi
exit $rc
