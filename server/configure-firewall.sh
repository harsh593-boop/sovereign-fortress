#!/usr/bin/env bash
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
# Sovereign Fortress firewall (B13): everything lives in its own chains, jumped to from the
# built-in ones, so rules added by Docker or by hand survive a re-run. Idempotent; deploy.sh
# runs it before the services start.
#   filter: FORTRESS-IN (from INPUT), FORTRESS-FWD (from FORWARD); nat: FORTRESS-NAT (from
#   POSTROUTING); IPv6: FORTRESS-IN6, FORTRESS-FWD6.
# The INPUT/FORWARD policy is DROP: anything no rule accepts never reaches this host.
#
#   FORTRESS_DNS_VIP=10.255.255.53  DNS address of every tunnel (F1)
#   FORTRESS_PUBLIC_DNS=1           DoT (TCP 853) and DoQ (UDP 853) on the VPS address (F3)
#   FORTRESS_PUBLIC_DOH=1           AdGuard HTTPS: DoH over HTTP/2 + HTTP/3, login page (8445)
#   FORTRESS_IPV6=1                 IPv6 through WireGuard: forwarding + translation (NAT)
#   FORTRESS_SYSTEM_DOT=1           this server's own lookups use DNS over TLS only: plain DNS
#                                   from its resolver (systemd-resolved) is refused (FORTRESS-OUT)
#   FORTRESS_FW_NO_SAVE=1           do not persist (tests)
# Plain DNS (53) and AdGuard's plain HTTP port (3001) are never opened.
set -euo pipefail

# Read to the end (no awk exit): an early-exiting reader can SIGPIPE `ip` under pipefail (141).
WAN_IF="$(ip -4 route show default | awk 'NR == 1 {print $5}')"
if [[ -z "$WAN_IF" ]]; then
  echo "ERROR: Cannot detect default IPv4 WAN interface" >&2
  exit 1
fi
DNS_VIP="${FORTRESS_DNS_VIP:-10.255.255.53}"
if [[ ! "$DNS_VIP" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
  echo "ERROR: FORTRESS_DNS_VIP '${DNS_VIP}' is not an IPv4 address" >&2
  exit 1
fi
PUBLIC_DNS="${FORTRESS_PUBLIC_DNS:-0}"
PUBLIC_DOH="${FORTRESS_PUBLIC_DOH:-0}"
IPV6="${FORTRESS_IPV6:-0}"
SYSTEM_DOT="${FORTRESS_SYSTEM_DOT:-0}"
RESOLVE_UID="$(id -u systemd-resolve 2>/dev/null || true)"
WG6="fdfe:dcba:9876:8::/64"   # WireGuard peers' IPv6 (fortress-vault.py WG_SUBNET6)
# Never a tunnel destination: this-network, private, carrier-grade NAT, loopback, link-local
# (cloud metadata), multicast and reserved ranges (the same list as the sing-box route rules).
PRIVATE4="0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.168.0.0/16,224.0.0.0/4,240.0.0.0/4"
PRIVATE6="::1/128,fc00::/7,fe80::/10,ff00::/8,::ffff:0:0/96,64:ff9b::/96"
SB_UID="$(id -u fortress-sb 2>/dev/null || true)"   # sing-box's own account (ram-runtime.sh)
# This server's own IPv6 /64 (other hosts in its cloud network): never a WireGuard destination.
OWN6_NET=""
if [[ "$IPV6" == "1" ]]; then
  OWN6_NET="$(ip -6 -o addr show dev "$WAN_IF" scope global 2>/dev/null | awk '{print $4}' | sed -n 1p)"
  if [[ -n "$OWN6_NET" ]]; then
    OWN6_NET="$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_interface(sys.argv[1].split("/")[0] + "/64").network)' "$OWN6_NET")"
  fi
fi
# TCP 443 also carries the F6 backup route (the CDN relay arrives there through the SNI router),
# so it needs no port of its own.
TCP_PORTS=(443 8443 8080 10443)            # VLESS-Reality / SNI router, portal, wstunnel, SS2022
UDP_PORTS=(443 8443 9444 10443 51820)      # TUIC, Hysteria2, Salamander, SS2022, WireGuard
[[ "$PUBLIC_DNS" == "1" ]] && { TCP_PORTS+=(853); UDP_PORTS+=(853); }
[[ "$PUBLIC_DOH" == "1" ]] && { TCP_PORTS+=(8445); UDP_PORTS+=(8445); }

# own_chain <iptables cmd> <table> <chain> <parent> : create or empty our chain, jump to it first.
own_chain() {
  local ipt="$1" table="$2" chain="$3" parent="$4"
  "$ipt" -t "$table" -N "$chain" 2>/dev/null || "$ipt" -t "$table" -F "$chain"
  # -C prints the matched rule with iptables-nft (Ubuntu 22.04+), so its output is discarded.
  "$ipt" -t "$table" -C "$parent" -j "$chain" >/dev/null 2>&1 || "$ipt" -t "$table" -I "$parent" 1 -j "$chain"
  # Older releases could leave the jump there several times; keep exactly one.
  local n
  n="$("$ipt" -t "$table" -S "$parent" | grep -cx -- "-A ${parent} -j ${chain}" || true)"
  while (( n > 1 )); do "$ipt" -t "$table" -D "$parent" -j "$chain"; n=$((n - 1)); done
}

# Before B13 this script owned INPUT, FORWARD and nat POSTROUTING outright (it flushed them on
# every run), so on a host it ran on, every rule left there is an old copy of ours.
# They are deleted one by one AFTER the jump to the new chain is in place: no gap for SSH.
migrate_builtin() {
  local ipt="$1" table="$2" parent="$3" chain="$4" spec rules
  rules="$("$ipt" -t "$table" -S "$parent" | grep '^-A ' | grep -v -- "-j ${chain}\$" || true)"
  while read -r spec; do
    [[ -n "$spec" ]] || continue
    # shellcheck disable=SC2086  # the rule spec is word-split on purpose, as iptables printed it
    "$ipt" -t "$table" ${spec/-A /-D } || true
  done <<<"$rules"
}
FIRST_RUN=0
iptables -n -L FORTRESS-IN >/dev/null 2>&1 || FIRST_RUN=1
# Only a host that ran the old script has old copies of our rules: they name the WireGuard
# subnet. On a fresh host the built-in chains hold someone else's rules, which are left alone.
OLD_FORTRESS=0
if (( FIRST_RUN )); then
  # Read whole first: grep -q ending a pipe early can SIGPIPE iptables under pipefail.
  builtin_rules="$( { iptables -S INPUT; iptables -S FORWARD; iptables -t nat -S POSTROUTING; } 2>/dev/null || true)"
  if [[ "$builtin_rules" == *"10.8.0.0/24"* ]]; then OLD_FORTRESS=1; fi
fi
FIRST_RUN="$OLD_FORTRESS"

echo "[1/3] IPv4 rules in FORTRESS-IN / FORTRESS-FWD / FORTRESS-NAT (WAN ${WAN_IF})..."
own_chain iptables filter FORTRESS-IN INPUT
iptables -A FORTRESS-IN -i lo -j ACCEPT
iptables -A FORTRESS-IN -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -A FORTRESS-IN -m conntrack --ctstate INVALID -j DROP
iptables -A FORTRESS-IN -p udp --sport 67 --dport 68 -j ACCEPT
# F1/B4: WireGuard peers (wg0) reach only DNS/DoT/DoQ and AdGuard HTTPS (8445) on the DNS VIP,
# ping, and the same server ports the sing-box tunnels may use (443/853/8443/8445: the portal,
# DoH, DoT); never SSH or anything else on this host.
for proto in udp tcp; do
  iptables -A FORTRESS-IN -i wg0 -s 10.8.0.0/24 -d "$DNS_VIP" -p "$proto" -m multiport --dports 53,853,8445 -j ACCEPT
done
iptables -A FORTRESS-IN -i wg0 -s 10.8.0.0/24 -p icmp -j ACCEPT
iptables -A FORTRESS-IN -i wg0 -s 10.8.0.0/24 -p tcp -m multiport --dports 443,853,8443,8445 -j ACCEPT
iptables -A FORTRESS-IN -i wg0 -s 10.8.0.0/24 -p udp -m multiport --dports 853,8445 -j ACCEPT
iptables -A FORTRESS-IN -i wg0 -j DROP
# Plain DNS (53) and AdGuard's plain HTTP (3001) from outside, even if another tool adds an ACCEPT.
iptables -A FORTRESS-IN ! -i lo -p tcp -m multiport --dports 53,3001 -j DROP
iptables -A FORTRESS-IN ! -i lo -p udp --dport 53 -j DROP
# SSH, rate-limited against brute force (the open session and 2FA are unaffected).
iptables -A FORTRESS-IN -p tcp --dport 22 -m conntrack --ctstate NEW -m recent --set --name ssh --mask 255.255.255.255 --rsource
iptables -A FORTRESS-IN -p tcp --dport 22 -m conntrack --ctstate NEW -m recent --update --seconds 60 --hitcount 12 --name ssh --mask 255.255.255.255 --rsource -j DROP
iptables -A FORTRESS-IN -p tcp --dport 22 -j ACCEPT
for p in "${TCP_PORTS[@]}"; do iptables -A FORTRESS-IN -p tcp --dport "$p" -j ACCEPT; done
for p in "${UDP_PORTS[@]}"; do iptables -A FORTRESS-IN -p udp --dport "$p" -j ACCEPT; done
iptables -A FORTRESS-IN -j RETURN   # anything else: other chains, then the DROP policy
echo "  open TCP: ${TCP_PORTS[*]}   UDP: ${UDP_PORTS[*]}"

# Restricted forwarding: peers reach the internet, never the VCN, metadata or private ranges.
own_chain iptables filter FORTRESS-FWD FORWARD
iptables -A FORTRESS-FWD -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
iptables -A FORTRESS-FWD -i wg0 -o "$WAN_IF" -s 10.8.0.0/24 -d "$PRIVATE4" -j REJECT
iptables -A FORTRESS-FWD -i wg0 -o "$WAN_IF" -s 10.8.0.0/24 -j ACCEPT
iptables -A FORTRESS-FWD -j RETURN
own_chain iptables nat FORTRESS-NAT POSTROUTING
iptables -t nat -A FORTRESS-NAT -s 10.8.0.0/24 -o "$WAN_IF" -j MASQUERADE

if (( FIRST_RUN )); then
  echo "  (first run with own chains: removing the old copies of our rules from the built-in chains)"
  migrate_builtin iptables filter INPUT FORTRESS-IN
  migrate_builtin iptables filter FORWARD FORTRESS-FWD
  migrate_builtin iptables nat POSTROUTING FORTRESS-NAT
fi
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT
# This server's own lookups (updates, certificates): with FORTRESS_SYSTEM_DOT=1 its resolver may
# use only DNS over TLS; a plain query to the cloud's resolver is refused before it leaves.
own_chain iptables filter FORTRESS-OUT OUTPUT
if [[ "$SYSTEM_DOT" == "1" && -n "$RESOLVE_UID" ]]; then
  for proto in udp tcp; do
    iptables -A FORTRESS-OUT -m owner --uid-owner "$RESOLVE_UID" -p "$proto" --dport 53 ! -d 127.0.0.0/8 -j REJECT
  done
  echo "  this server's own DNS: DNS over TLS only (plain DNS from systemd-resolved refused)"
fi
# S11, enforced by the kernel too: new connections that sing-box opens for tunnel clients never
# reach this host's own services or private ranges, however the client named the destination
# (a domain that resolves to 127.0.0.1 or to the cloud's metadata address included). Allowed:
# DNS on the DNS VIP, and on loopback only the ports the route rules send there (443, 853,
# 8443, 8445: SNI router, DoT/DoQ, portal, DoH).
iptables -N FORTRESS-SB 2>/dev/null || iptables -F FORTRESS-SB   # jumped to by owner only
if [[ -n "$SB_UID" ]]; then
  iptables -A FORTRESS-OUT -m owner --uid-owner "$SB_UID" -m conntrack --ctstate NEW -j FORTRESS-SB
  for proto in udp tcp; do
    iptables -A FORTRESS-SB -d "$DNS_VIP" -p "$proto" -m multiport --dports 53,853,8445 -j RETURN
  done
  iptables -A FORTRESS-SB -d 127.0.0.0/8 -p tcp -m multiport --dports 443,853,8443,8445 -j RETURN
  iptables -A FORTRESS-SB -d 127.0.0.0/8 -p udp -m multiport --dports 853,8445 -j RETURN
  iptables -A FORTRESS-SB -d "$PRIVATE4" -j REJECT
  echo "  tunnels (sing-box): never this host's other services or private ranges"
fi
iptables -A FORTRESS-SB -j RETURN
iptables -A FORTRESS-OUT -j RETURN

# S8: never accept packets for 127.0.0.0/8 from non-loopback interfaces (wg0 included).
sysctl -w net.ipv4.conf.all.route_localnet=0 >/dev/null
sysctl -w net.ipv4.conf.default.route_localnet=0 >/dev/null

echo "[2/3] IPv6: drop all unsolicited WAN IPv6 (FORTRESS-IN6 / FORTRESS-FWD6)..."
FIRST_RUN6=0
# The old script's IPv6 rules (its DHCPv6 rule is the mark) are migrated; anyone else's are kept.
if ! ip6tables -n -L FORTRESS-IN6 >/dev/null 2>&1; then
  builtin6="$(ip6tables -S INPUT 2>/dev/null || true)"
  if (( OLD_FORTRESS )) || [[ "$builtin6" == *"--sport 547 --dport 546"* ]]; then
    FIRST_RUN6=1
  fi
fi
own_chain ip6tables filter FORTRESS-IN6 INPUT
ip6tables -A FORTRESS-IN6 -i lo -j ACCEPT
ip6tables -A FORTRESS-IN6 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
ip6tables -A FORTRESS-IN6 -p ipv6-icmp -j ACCEPT
ip6tables -A FORTRESS-IN6 -p udp --sport 547 --dport 546 -j ACCEPT
# WireGuard peers use this host only over IPv4 (DNS on the VIP, the service ports above): over
# IPv6 they reach nothing on it, SSH included.
ip6tables -A FORTRESS-IN6 -i wg0 -j DROP
ip6tables -A FORTRESS-IN6 ! -i lo -p tcp -m multiport --dports 53,3001 -j DROP
ip6tables -A FORTRESS-IN6 ! -i lo -p udp --dport 53 -j DROP
# SSH, rate-limited per /64 like IPv4 per address (one IPv6 host usually owns a whole /64).
ip6tables -A FORTRESS-IN6 -p tcp --dport 22 -m conntrack --ctstate NEW -m recent --set --name ssh6 --mask ffff:ffff:ffff:ffff:: --rsource
ip6tables -A FORTRESS-IN6 -p tcp --dport 22 -m conntrack --ctstate NEW -m recent --update --seconds 60 --hitcount 12 --name ssh6 --mask ffff:ffff:ffff:ffff:: --rsource -j DROP
ip6tables -A FORTRESS-IN6 -p tcp --dport 22 -j ACCEPT
ip6tables -A FORTRESS-IN6 -j RETURN
# IPv6 through WireGuard (FORTRESS_IPV6=1): peers' private IPv6 addresses reach the internet,
# translated to this server's own address, like IPv4; never private, link-local or multicast
# destinations, nor this server's own network.
own_chain ip6tables filter FORTRESS-FWD6 FORWARD
own_chain ip6tables nat FORTRESS-NAT6 POSTROUTING
if [[ "$IPV6" == "1" ]]; then
  ip6tables -A FORTRESS-FWD6 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
  ip6tables -A FORTRESS-FWD6 -i wg0 -o "$WAN_IF" -s "$WG6" -d fc00::/7,fe80::/10,ff00::/8,::ffff:0:0/96,64:ff9b::/96 -j REJECT
  if [[ -n "$OWN6_NET" ]]; then
    ip6tables -A FORTRESS-FWD6 -i wg0 -o "$WAN_IF" -s "$WG6" -d "$OWN6_NET" -j REJECT
  fi
  ip6tables -A FORTRESS-FWD6 -i wg0 -o "$WAN_IF" -s "$WG6" -j ACCEPT
  ip6tables -t nat -A FORTRESS-NAT6 -s "$WG6" -o "$WAN_IF" -j MASQUERADE
fi
ip6tables -A FORTRESS-FWD6 -j RETURN
if (( FIRST_RUN6 )); then
  migrate_builtin ip6tables filter INPUT FORTRESS-IN6
  migrate_builtin ip6tables filter FORWARD FORTRESS-FWD6
fi
ip6tables -P INPUT DROP
ip6tables -P FORWARD DROP
ip6tables -P OUTPUT ACCEPT
own_chain ip6tables filter FORTRESS-OUT6 OUTPUT
if [[ "$SYSTEM_DOT" == "1" && -n "$RESOLVE_UID" ]]; then
  for proto in udp tcp; do
    ip6tables -A FORTRESS-OUT6 -m owner --uid-owner "$RESOLVE_UID" -p "$proto" --dport 53 ! -d ::1/128 -j REJECT
  done
fi
# S11 over IPv6: sing-box's new connections never reach loopback, private, link-local or
# translated ranges, nor this server's own /64 (its own address is sent to 127.0.0.1 by the routes).
ip6tables -N FORTRESS-SB6 2>/dev/null || ip6tables -F FORTRESS-SB6
if [[ -n "$SB_UID" ]]; then
  ip6tables -A FORTRESS-OUT6 -m owner --uid-owner "$SB_UID" -m conntrack --ctstate NEW -j FORTRESS-SB6
  ip6tables -A FORTRESS-SB6 -d "$PRIVATE6" -j REJECT
  if [[ -n "$OWN6_NET" ]]; then
    ip6tables -A FORTRESS-SB6 -d "$OWN6_NET" -j REJECT
  fi
fi
ip6tables -A FORTRESS-SB6 -j RETURN
ip6tables -A FORTRESS-OUT6 -j RETURN
# Forwarding on, but this server keeps its own IPv6 route: where the kernel itself handles the
# router's announcements (accept_ra 1), a forwarding host would ignore them, so it is told to
# keep accepting them (2). systemd-networkd handles them itself (accept_ra 0) and needs nothing.
SYSCTL6=/etc/sysctl.d/98-fortress-ipv6.conf
if [[ "$IPV6" == "1" ]]; then
  {
    if [[ "$(cat "/proc/sys/net/ipv6/conf/${WAN_IF}/accept_ra" 2>/dev/null)" == "1" ]]; then
      echo "net.ipv6.conf.${WAN_IF}.accept_ra = 2"
    fi
    echo "net.ipv6.conf.all.forwarding = 1"
  } >"$SYSCTL6"
  sysctl -q -p "$SYSCTL6" >/dev/null
  echo "  IPv6 through WireGuard: ${WG6} -> ${WAN_IF} (forwarding on)"
else
  if [[ -f "$SYSCTL6" ]]; then
    rm -f "$SYSCTL6"
    sysctl -q -w net.ipv6.conf.all.forwarding=0 >/dev/null
  fi
fi

echo "[3/3] Persisting firewall rules..."
if [[ "${FORTRESS_FW_NO_SAVE:-0}" == "1" ]]; then
  echo "  (not saved: FORTRESS_FW_NO_SAVE=1)"
else
  netfilter-persistent save >/dev/null
fi
