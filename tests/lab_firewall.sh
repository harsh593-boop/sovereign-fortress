#!/usr/bin/env bash
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
# B13 lab: server/configure-firewall.sh in a throwaway network namespace (Linux, root, iptables).
# Starts from the pre-B13 layout (our rules written straight into INPUT/FORWARD/POSTROUTING),
# then checks the migration to own chains, that other people's rules survive a re-run, and
# that nothing is duplicated. The host's own firewall is never touched.
set -uo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NS="fortress-fwlab-$$"
[[ ${EUID} -eq 0 ]] || { echo "run as root (network namespaces)" >&2; exit 2; }
command -v iptables >/dev/null || { echo "iptables is not installed" >&2; exit 2; }
trap 'ip netns del "$NS" 2>/dev/null' EXIT
ip netns add "$NS"
run() { ip netns exec "$NS" "$@"; }
run ip link set lo up
run ip link add ens3 type dummy
run ip addr add 10.0.0.175/24 dev ens3
run ip link set ens3 up
run ip route add default via 10.0.0.1 dev ens3 onlink

# The old layout, as the pre-B13 script left it.
run iptables -P INPUT DROP
run iptables -A INPUT -i lo -j ACCEPT
run iptables -A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
run iptables -A INPUT -p tcp --dport 22 -j ACCEPT
run iptables -A INPUT -p tcp --dport 443 -j ACCEPT
run iptables -A FORWARD -i wg0 -o ens3 -s 10.8.0.0/24 -j ACCEPT
run iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -o ens3 -j MASQUERADE

ok=1
expect() { if [[ "$2" == "$3" ]]; then echo "  [PASS] $1"; else echo "  [FAIL] $1: got '$2' want '$3'"; ok=0; fi; }
fw() { run env FORTRESS_FW_NO_SAVE=1 "$@" bash "$REPO/server/configure-firewall.sh" >/dev/null; }

fw FORTRESS_PUBLIC_DNS=1 FORTRESS_PUBLIC_DOH=1 || { echo "first run failed"; exit 1; }
expect "INPUT holds only the jump" "$(run iptables -S INPUT | grep '^-A' | tr '\n' '|')" "-A INPUT -j FORTRESS-IN|"
expect "FORWARD holds only the jump" "$(run iptables -S FORWARD | grep '^-A' | tr '\n' '|')" "-A FORWARD -j FORTRESS-FWD|"
expect "POSTROUTING holds only the jump" "$(run iptables -t nat -S POSTROUTING | grep '^-A' | tr '\n' '|')" "-A POSTROUTING -j FORTRESS-NAT|"
expect "INPUT policy DROP" "$(run iptables -S INPUT | head -n1)" "-P INPUT DROP"
expect "SSH open" "$(run iptables -S FORTRESS-IN | grep -c -- '--dport 22 -j ACCEPT')" "1"
expect "public DNS ports open" "$(run iptables -S FORTRESS-IN | grep -c -- '--dport 853 -j ACCEPT')" "2"
expect "plain DNS never open from the WAN" "$(run iptables -S FORTRESS-IN | grep -v wg0 | grep -- '--dport 53 ' | grep -c -- '-j ACCEPT')" "0"
expect "plain DNS dropped even if another tool opens it" "$(run iptables -S FORTRESS-IN | grep -c -- '! -i lo -p udp -m udp --dport 53 -j DROP')" "1"
expect "WireGuard peers reach nothing over IPv6" "$(run ip6tables -S FORTRESS-IN6 | grep -c -- '-i wg0 -j DROP')" "1"

run iptables -A INPUT -p tcp --dport 9999 -j ACCEPT
run iptables -t nat -A POSTROUTING -s 172.17.0.0/16 -j MASQUERADE
fw || { echo "second run failed"; exit 1; }
expect "someone else's INPUT rule survives" "$(run iptables -S INPUT | grep -c -- '--dport 9999')" "1"
expect "someone else's NAT rule survives" "$(run iptables -t nat -S POSTROUTING | grep -c 172.17.0.0/16)" "1"
expect "the jump stays first" "$(run iptables -S INPUT | grep '^-A' | head -n1)" "-A INPUT -j FORTRESS-IN"
expect "no duplicate jump" "$(run iptables -S INPUT | grep -c -- '-j FORTRESS-IN')" "1"
expect "public DNS ports closed again" "$(run iptables -S FORTRESS-IN | grep -c -- '--dport 853 -j ACCEPT')" "0"
expect "IPv6 INPUT holds only the jump" "$(run ip6tables -S INPUT | grep '^-A' | tr '\n' '|')" "-A INPUT -j FORTRESS-IN6|"
(( ok )) && { echo "FIREWALL LAB: ALL PASS"; exit 0; }
echo "FIREWALL LAB: SOME FAILED"; exit 1
