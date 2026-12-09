#!/usr/bin/env bash
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
# Live check on the VPS (run as root): a throwaway WireGuard client in its own network
# namespace must resolve through Fortress AdGuard at the DNS VIP (B4), both directly and over
# wstunnel (B6). Uses the deployment's own client key from RAM; removes everything it creates.
#
# Usage: sudo tests/live_wg_dns_check.sh
# Exit 0 only if every check passes.
set -euo pipefail

RAM=/mnt/fortress-ram
NS=fortress-wgtest
VETH_H=fwgt-h
VETH_N=fwgt-n
HOST_IP=10.200.53.1
NS_IP=10.200.53.2
WS_PORT=51821
WS_PID=""

[[ ${EUID} -eq 0 ]] || { echo "run as root" >&2; exit 2; }
[[ -f "${RAM}/secrets.json" ]] || { echo "vault locked (no ${RAM}/secrets.json)" >&2; exit 2; }

field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "${RAM}/secrets.json" "$1"; }
# P8: the WireGuard peers are the devices' own keys; use device pc's (the shared key from before
# P8 only matches until the first rotation).
pc() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])).get("device_logins",{}).get("pc"); print(d[sys.argv[2]] if d else "")' "${RAM}/secrets.json" "$1"; }
VIP="$(field dns_vip)"
SERVER_PUB="$(field wg_server_public_key)"
PREFIX="$(field wstunnel_path_prefix)"
CLIENT_IP="$(field wg_client_ip)"
if [[ -n "$(pc wg_ip)" ]]; then CLIENT_IP="$(pc wg_ip)/32"; fi
client_key() { if [[ -n "$(pc wg_private_key)" ]]; then pc wg_private_key; else field wg_client_private_key; fi; }

cleanup() {
  [[ -n "$WS_PID" ]] && kill "$WS_PID" 2>/dev/null || true
  ip netns del "$NS" 2>/dev/null || true
  ip link del "$VETH_H" 2>/dev/null || true
  iptables -D INPUT -i "$VETH_H" -j ACCEPT 2>/dev/null || true
}
trap cleanup EXIT
cleanup

# Namespace joined to the host by a veth pair; the host is the WireGuard "internet".
ip netns add "$NS"
ip link add "$VETH_H" type veth peer name "$VETH_N"
ip link set "$VETH_N" netns "$NS"
ip addr add "${HOST_IP}/30" dev "$VETH_H"
ip link set "$VETH_H" up
iptables -I INPUT 1 -i "$VETH_H" -j ACCEPT
ip -n "$NS" link set lo up
ip -n "$NS" addr add "${NS_IP}/30" dev "$VETH_N"
ip -n "$NS" link set "$VETH_N" up

ip -n "$NS" link add wgt type wireguard
ip netns exec "$NS" wg set wgt private-key <(client_key) \
  peer "$SERVER_PUB" endpoint "${HOST_IP}:51820" allowed-ips 0.0.0.0/0 persistent-keepalive 5
ip -n "$NS" addr add "$CLIENT_IP" dev wgt
ip -n "$NS" link set wgt up
ip -n "$NS" route add default dev wgt

query() {  # $1 name -> first IPv4 in the answer, via the DNS VIP, from inside the namespace
  ip netns exec "$NS" python3 - "$VIP" "$1" <<'PY'
import os, socket, struct, sys
vip, name = sys.argv[1], sys.argv[2]
q = os.urandom(2) + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0)
q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00" + struct.pack("!HH", 1, 1)
def first_a(m):  # first IPv4 in the answers (records such as EDNS may follow them)
    def skip(i):
        while m[i] and m[i] & 0xC0 != 0xC0: i += m[i] + 1
        return i + (2 if m[i] else 1)
    try:
        i = 12
        for _ in range(struct.unpack("!H", m[4:6])[0]): i = skip(i) + 4
        for _ in range(struct.unpack("!H", m[6:8])[0]):
            i = skip(i); t, _, _, n = struct.unpack("!HHIH", m[i:i + 10]); i += 10
            if t == 1 and n == 4: return socket.inet_ntoa(m[i:i + 4])
            i += n
    except (IndexError, struct.error): pass
    return ""
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5)
s.sendto(q, (vip, 53)); a, _ = s.recvfrom(4096)
print(first_a(a))
PY
}

fails=0
check() {  # $1 label
  local good blocked
  good="$(query example.com 2>/dev/null || true)"
  blocked="$(query doubleclick.net 2>/dev/null || true)"
  if [[ -n "$good" && "$good" != "0.0.0.0" ]]; then echo "  [PASS] $1: example.com -> $good via ${VIP}"; else echo "  [FAIL] $1: example.com did not resolve via ${VIP}"; fails=1; fi
  if [[ "$blocked" == "0.0.0.0" ]]; then echo "  [PASS] $1: doubleclick.net blocked by AdGuard"; else echo "  [FAIL] $1: doubleclick.net -> '${blocked}' (expected 0.0.0.0)"; fails=1; fi
}

sleep 2
check "WireGuard direct"

# Same client, now through wstunnel (secret path prefix) to the server's WireGuard port.
/opt/fortress/bin/wstunnel client -L "udp://${HOST_IP}:${WS_PORT}:127.0.0.1:51820?timeout_sec=0" \
  -P "$PREFIX" "wss://127.0.0.1:8080" >/dev/null 2>&1 &
WS_PID=$!
sleep 2
ip netns exec "$NS" wg set wgt peer "$SERVER_PUB" endpoint "${HOST_IP}:${WS_PORT}"
sleep 3
check "WireGuard over wstunnel"

exit "$fails"
