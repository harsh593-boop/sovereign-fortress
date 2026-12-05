#!/usr/bin/env bash
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
# Live check on the VPS (run as root), P8 / Phase 7 checklist "Multi-device":
#   1. two devices use WireGuard at the same time (each in its own network namespace, with its
#      own key and address), and both resolve through Fortress AdGuard at the DNS VIP;
#   2. with --remove-b, `fortressctl device remove <B>` cuts B off within one reload while A
#      keeps working.
# Usage: sudo tests/live_multidevice_check.sh <device A> <device B> [--remove-b]
# Removes every namespace and rule it creates. Exit 0 only if every check passes.
set -euo pipefail

RAM=/mnt/fortress-ram
A="${1:?device A}"
B="${2:?device B}"
REMOVE_B=0
[[ "${3:-}" == "--remove-b" ]] && REMOVE_B=1
[[ ${EUID} -eq 0 ]] || { echo "run as root" >&2; exit 2; }
[[ -f "${RAM}/secrets.json" ]] || { echo "vault locked (no ${RAM}/secrets.json)" >&2; exit 2; }

sec() { python3 - "$RAM/secrets.json" "$@" <<'PY'
import json, sys
s = json.load(open(sys.argv[1]))
keys = sys.argv[2:]
v = s
for k in keys:
    v = v[k]
print(v)
PY
}
VIP="$(sec dns_vip)"
SERVER_PUB="$(sec wg_server_public_key)"

declare -A NS HOST_IP NS_IP VETH
NS[a]=fortress-md-a; HOST_IP[a]=10.200.54.1; NS_IP[a]=10.200.54.2; VETH[a]=fmda
NS[b]=fortress-md-b; HOST_IP[b]=10.200.55.1; NS_IP[b]=10.200.55.2; VETH[b]=fmdb

cleanup() {
  for x in a b; do
    ip netns del "${NS[$x]}" 2>/dev/null || true
    ip link del "${VETH[$x]}-h" 2>/dev/null || true
    iptables -D INPUT -i "${VETH[$x]}-h" -j ACCEPT 2>/dev/null || true
  done
}
trap cleanup EXIT
cleanup

up() {  # up <a|b> <device>
  local x="$1" dev="$2"
  ip netns add "${NS[$x]}"
  ip link add "${VETH[$x]}-h" type veth peer name "${VETH[$x]}-n"
  ip link set "${VETH[$x]}-n" netns "${NS[$x]}"
  ip addr add "${HOST_IP[$x]}/30" dev "${VETH[$x]}-h"
  ip link set "${VETH[$x]}-h" up
  iptables -I INPUT 1 -i "${VETH[$x]}-h" -j ACCEPT
  ip -n "${NS[$x]}" link set lo up
  ip -n "${NS[$x]}" addr add "${NS_IP[$x]}/30" dev "${VETH[$x]}-n"
  ip -n "${NS[$x]}" link set "${VETH[$x]}-n" up
  ip -n "${NS[$x]}" link add wgt type wireguard
  ip netns exec "${NS[$x]}" wg set wgt private-key <(sec device_logins "$dev" wg_private_key) \
    peer "$SERVER_PUB" endpoint "${HOST_IP[$x]}:51820" allowed-ips 0.0.0.0/0 persistent-keepalive 3
  ip -n "${NS[$x]}" addr add "$(sec device_logins "$dev" wg_ip)/32" dev wgt
  ip -n "${NS[$x]}" link set wgt up
  ip -n "${NS[$x]}" route add default dev wgt
}

query() {  # query <a|b> -> first IPv4 for example.com via the DNS VIP, or "" on timeout
  ip netns exec "${NS[$1]}" python3 - "$VIP" <<'PY' 2>/dev/null || true
import os, socket, struct, sys
q = os.urandom(2) + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0)
q += b"".join(bytes([len(p)]) + p.encode() for p in "example.com".split(".")) + b"\x00" + struct.pack("!HH", 1, 1)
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
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(4)
for _ in range(3):
    try:
        s.sendto(q, (sys.argv[1], 53)); a, _ = s.recvfrom(4096)
        print(first_a(a)); break
    except OSError:
        pass
PY
}

fails=0
expect() {  # expect <label> <a|b> <works|fails>
  local got; got="$(query "$2")"
  if [[ "$3" == works && -n "$got" && "$got" != "0.0.0.0" ]] || [[ "$3" == fails && -z "$got" ]]; then
    echo "  [PASS] $1${got:+: example.com -> $got}"
  else
    echo "  [FAIL] $1: got '${got}'"; fails=1
  fi
}

up a "$A"
up b "$B"
sleep 3
expect "device ${A} on WireGuard resolves through AdGuard" a works
expect "device ${B} on WireGuard at the same time resolves too" b works
peers="$(wg show wg0 latest-handshakes | awk '$2 > 0' | wc -l)"
if (( peers >= 2 )); then echo "  [PASS] two WireGuard peers with a handshake at once (${peers})"; else echo "  [FAIL] only ${peers} peer(s) with a handshake"; fails=1; fi

if (( REMOVE_B )); then
  ifindex_before="$(cat /sys/class/net/wg0/ifindex)"
  /opt/fortress/bin/fortressctl device remove "$B" >/dev/null
  # sing-box and AdGuard restart; give AdGuard up to 30 s to answer again before judging A.
  for _ in $(seq 1 15); do
    systemctl is-active --quiet adguardhome && [[ -n "$(query a)" ]] && break
    sleep 2
  done
  expect "after 'device remove ${B}': ${A} still works" a works
  expect "after 'device remove ${B}': ${B} is cut off" b fails
  if [[ "$(cat /sys/class/net/wg0/ifindex)" == "$ifindex_before" ]]; then
    echo "  [PASS] WireGuard peers were updated in place (wg0 was not restarted)"
  else
    echo "  [FAIL] wg0 was restarted, so every WireGuard device lost its session"; fails=1
  fi
fi
exit "$fails"
