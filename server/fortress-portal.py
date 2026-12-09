#!/usr/bin/env python3
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
"""
Sovereign Fortress HTTPS Portal (:8443).

Security properties:
- Serves a bland decoy response on unauthenticated paths (no Fortress leaks).
- Constant-time token verification (hmac.compare_digest) + source-IP rate limiting.
- F3: DNS for devices is served by AdGuard itself (DoH/DoT/DoQ with per-device ClientIDs on
  its own DuckDNS name); the portal only shows each device's addresses. The v2 Python DoH
  gateway on :8445 is gone (S2), AdGuard owns that port now.
- Offline inline SVG QR code generation via python3-qrcode (zero external CDN calls).
"""

from __future__ import annotations

import base64
import hmac
import html
import io
import ipaddress
import json
import os
import pathlib
import re
import socket
import ssl
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import qrcode
    import qrcode.image.svg
except ImportError:
    qrcode = None

RAM_DIR = pathlib.Path(os.environ.get("FORTRESS_RAM_DIR", "/mnt/fortress-ram"))
PORTAL_CONFIG = RAM_DIR / "portal.json"
# F2: installed by deploy.sh from client/common/doh-providers.json (no secrets in it).
DOH_LIST = pathlib.Path(os.environ.get("FORTRESS_APP_DIR", "/opt/fortress/server")) / "doh-providers.json"


def load_doh_list() -> dict:
    path = DOH_LIST
    if not path.is_file():  # running from a repository checkout
        path = pathlib.Path(__file__).resolve().parent.parent / "client" / "common" / "doh-providers.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    domains = [d for d in data.get("domains", []) if re.fullmatch(r"[a-z0-9.-]+", d)]
    nets = [str(ipaddress.IPv4Network(n)) for n in data.get("ipv4", [])]
    if not domains or not nets:
        raise ValueError(f"{DOH_LIST} has no domains or ipv4 entries")
    return {"domains": domains, "ipv4": nets}


# F2: the DoH name check reads the TLS/QUIC ClientHello. sing-box waits 300 ms for it by default,
# and a client that sends it later passed unchecked (Phase 7 live: a 0.5 s pause reached
# cloudflare-dns.com in Full mode). On 443 the client always speaks first, so wait 1 s there;
# other ports keep the default so server-first protocols (SSH, mail) are not slowed down.
SNIFF_RULES = (
    {"port": [443], "action": "sniff", "timeout": "1s"},
    {"port": [443], "invert": True, "action": "sniff"},
)
# A server without IPv6 (or ipv6 = off): every profile refuses IPv6 (the tunnel still takes the
# IPv6 routes, so nothing leaks). Refused here, above the sniff rules, sing-box answers while the
# connection is being set up (TCP reset, ICMP unreachable: its "pre-match"), and apps move on to
# IPv4 at once.
# Below a sniff rule the connection is accepted first and then closed, which apps take as a broken
# site: live in Traffic mode, Chrome's own DNS client got a page's IPv6 address and failed with
# ERR_CONNECTION_CLOSED instead of using IPv4. DNS (53, 853) is left to the rules further down.
IPV6_REFUSED_AT_ONCE = {"type": "logical", "mode": "and",
                        "rules": [{"ip_version": 6}, {"port": [53, 853], "invert": True}],
                        "action": "reject"}
TLS_CERT = RAM_DIR / "tls" / "fullchain.pem"
TLS_KEY = RAM_DIR / "tls" / "privkey.pem"

_RATE_LOCK = threading.Lock()
_FAIL_BUCKETS: dict[str, list[float]] = {}
FAIL_WINDOW_SEC = 60.0
MAX_TRACKED_IPS = 4096          # S2: bound memory under address-spraying scanners
HANDSHAKE_TIMEOUT_SEC = 10.0    # S2: TLS handshake and per-read timeout
MAX_CONNECTIONS = 256           # S2: global concurrent connection cap
MAX_CONNECTIONS_PER_IP = 64     # S2: one host cannot take every slot
REQUEST_DEADLINE_SEC = 30       # S2: handshake to answer, however slowly a client sends
MAX_REQUEST_BYTES = 16 * 1024   # request line + headers per connection (the portal answers GETs)


class _CappedReader:
    """A connection's input, cut off after `left` bytes: the standard parser would otherwise
    hold up to ~6 MB of headers (100 lines of 64 KB) per connection before any check runs, and
    256 connections of that would exceed the portal's memory cap."""

    def __init__(self, raw, left: int) -> None:
        self._raw = raw
        self._left = left

    def _take(self, read, size) -> bytes:
        if self._left <= 0:
            return b""
        n = self._left if size is None or size < 0 else min(size, self._left)
        data = read(n)
        self._left -= len(data)
        return data

    def readline(self, size: int = -1) -> bytes:
        return self._take(self._raw.readline, size)

    def read(self, size: int = -1) -> bytes:
        return self._take(self._raw.read, size)

    def __getattr__(self, name: str):
        return getattr(self._raw, name)   # close(), closed, ...


def is_rate_limited(ip: str, limit: int = 15, window_sec: float = FAIL_WINDOW_SEC) -> bool:
    now = time.monotonic()
    with _RATE_LOCK:
        hits = [t for t in _FAIL_BUCKETS.get(ip, []) if now - t < window_sec]
        if hits:
            _FAIL_BUCKETS[ip] = hits
        else:
            _FAIL_BUCKETS.pop(ip, None)
        return len(hits) >= limit


def record_auth_failure(ip: str) -> None:
    now = time.monotonic()
    with _RATE_LOCK:
        if ip not in _FAIL_BUCKETS and len(_FAIL_BUCKETS) >= MAX_TRACKED_IPS:
            for k in [k for k, v in _FAIL_BUCKETS.items() if not v or now - v[-1] >= FAIL_WINDOW_SEC]:
                del _FAIL_BUCKETS[k]
            while len(_FAIL_BUCKETS) >= MAX_TRACKED_IPS:
                del _FAIL_BUCKETS[next(iter(_FAIL_BUCKETS))]  # evict oldest entry
        bucket = _FAIL_BUCKETS.setdefault(ip, [])
        bucket.append(now)
        del bucket[:-64]  # never keep more timestamps than the limit could need


def load_params() -> dict:
    return json.loads(PORTAL_CONFIG.read_text(encoding="utf-8"))


def params_for_token(p: dict, token: str) -> dict | None:
    """P8: the parameters of the device whose subscription token this is, or None. Every token
    is compared (in constant time), so the time taken does not tell which one came close."""
    base = {k: v for k, v in p.items() if k != "device_params"}
    found = None
    for dp in (p.get("device_params") or {}).values():
        if hmac.compare_digest(token.encode(), str(dp.get("sub_token", "")).encode()) and found is None:
            found = {**base, **dp}
    if found is None and not p.get("device_params") and hmac.compare_digest(token.encode(), str(p["sub_token"]).encode()):
        found = base  # portal.json from before P8
    return found


def dns_tls_name(p: dict) -> str:
    """Name AdGuard's DoT certificate carries: the F3 DNS name once it exists, else the main one."""
    return str(p.get("dns_domain") or p["domain"])


def device_dns_endpoints(p: dict) -> list[dict]:
    """F3: per-device addresses for Fortress DNS without the VPN (same as `fortressctl device list`)."""
    d = str(p.get("dns_domain") or "")
    if not d:
        return []
    https = f"https://{d}" if p.get("doh_on_443") else f"https://{d}:8445"
    out = []
    for name, cid in sorted((p.get("devices") or {}).items()):
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", str(cid)):
            continue
        q = urllib.parse.urlencode({"host": d, "client_id": cid})
        out.append({
            "name": name,
            "doh": f"https://{d}:8445/dns-query/{cid}",
            "doh_443": f"https://{d}/dns-query/{cid}" if p.get("doh_on_443") else "",
            "dot": f"{cid}.{d}",
            "doq": f"quic://{cid}.{d}",
            "apple_doh": f"{https}/apple/doh.mobileconfig?{q}",
            "apple_dot": f"{https}/apple/dot.mobileconfig?{q}",
            "windows": (f"Add-DnsClientDohServerAddress -ServerAddress {p['server_ipv4']} "
                        f"-DohTemplate {https}/dns-query/{cid} -AllowFallbackToUdp $false -AutoUpgrade $true"),
        })
    return out


MIN_CORE = "1.14"            # tun.dns_mode exists from sing-box 1.14.0
COMPAT_CORES = ("1.12", "1.13")


def for_core(cfg: dict, core: str) -> dict:
    """P9: the same profile for an older core. sing-box 1.12/1.13 reject tun.dns_mode; there the
    hijack-dns route rule (Full mode) captures DNS, and without it (Traffic mode) DNS follows
    the route rules, which is what dns_mode: disabled means on 1.14."""
    if core not in COMPAT_CORES:
        return cfg
    out = json.loads(json.dumps(cfg))
    for inbound in out.get("inbounds", []):
        inbound.pop("dns_mode", None)
    return out


CDN_TAG = "cdn-vmess"
CDN_LOOKUP_TTL = 600
_CDN_CACHE: dict[str, tuple[float, list[str]]] = {}
_CDN_LOCK = threading.Lock()


def lookup_cdn_ipv4(host: str, server_ipv4: str = "") -> list[str]:
    """F6: the CDN's public IPv4 addresses, looked up HERE (the server's resolver), so the only
    address a DNS service sees asking for the CDN name is the server's. Clients dial one of them
    and never look the name up. Same as fortress-vault.py's lookup_cdn_ipv4."""
    try:
        infos = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        return []
    out: list[str] = []
    for info in infos:
        a = str(info[4][0])
        try:
            ok = ipaddress.IPv4Address(a).is_global and a != server_ipv4
        except ValueError:
            ok = False
        if ok and a not in out:
            out.append(a)
    return out[:4]


def with_cdn_address(p: dict) -> dict:
    """The CDN's current address in a device's parameters (looked up at most every
    CDN_LOOKUP_TTL seconds); the one portal.json carries when a lookup finds nothing. With no
    address at all the backup route is left out, as clients would otherwise have to look it up."""
    host = str(p.get("cdn_host") or "")
    if not host:
        return p
    now = time.monotonic()
    with _CDN_LOCK:
        hit = _CDN_CACHE.get(host)
        if hit is None or now - hit[0] > CDN_LOOKUP_TTL:
            found = lookup_cdn_ipv4(host, str(p.get("server_ipv4", "")))
            hit = (now, found) if found else (hit or (now, []))
            _CDN_CACHE[host] = hit
    addrs = hit[1] or [a for a in (p.get("cdn_ipv4") or []) if isinstance(a, str)]
    if not addrs:
        return {**p, "cdn_host": "", "cdn_path": "", "cdn_ipv4": []}
    return {**p, "cdn_ipv4": list(addrs)}


def cdn_outbound(p: dict) -> dict | None:
    """F6: the backup route for a blocked server address, or None while it is off. VMess over
    WebSocket + TLS to the CDN (Amazon CloudFront), which opens it again to this server.
    VMess encrypts with this device's own UUID, so the CDN sees no destinations.
    It dials the CDN's address from the server's own lookup (cdn_ipv4): the device asks no DNS
    service for the name, so none sees the device's address. Without an address: no route.
    Keep in step with tools/fortress_sync.py and fortress.ps1 (Format-CdnOutbound)."""
    host, path = str(p.get("cdn_host") or ""), str(p.get("cdn_path") or "")
    addrs = p.get("cdn_ipv4") or []
    if not host or not addrs:
        return None
    if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+", host) \
            or not re.fullmatch(r"/[A-Za-z0-9_-]{16,64}", path) or not isinstance(addrs, list) \
            or not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", str(addrs[0])):
        raise ValueError("cdn_host, cdn_path or cdn_ipv4 is malformed")
    ipaddress.IPv4Address(addrs[0])   # each part 0-255 (ValueError otherwise)
    return {
        "type": "vmess", "tag": CDN_TAG, "server": addrs[0], "server_port": 443, "uuid": p["uuid"],
        "security": "auto", "packet_encoding": "xudp",
        # WebSocket needs HTTP/1.1; uTLS keeps the browser's fingerprint with that one ALPN.
        "tls": {"enabled": True, "server_name": host, "alpn": ["http/1.1"],
                "utls": {"enabled": True, "fingerprint": "chrome"}},
        "transport": {"type": "ws", "path": path, "headers": {"Host": host}},
    }


ANYTLS_TAG = "anytls"
_ANYTLS_HOST_RE = r"[a-z0-9]{16}\.[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+"


def anytls_outbound(p: dict) -> dict | None:
    """The post-quantum route over TCP: AnyTLS, an ordinary TLS 1.3 connection to TCP 443 with
    the server's random AnyTLS name, or None on a server without it. Dialled by address (no
    name lookup needed); the server accepts only X25519MLKEM768 on it, which every sing-box
    offers first. Keep in step with tools/fortress_sync.py and fortress.ps1 (Format-AnyTlsOutbound)."""
    host, pw = str(p.get("anytls_host") or ""), str(p.get("anytls_password") or "")
    if not host:
        return None
    if not re.fullmatch(_ANYTLS_HOST_RE, host) or not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", pw):
        raise ValueError("anytls_host or anytls_password is malformed")
    return {"type": "anytls", "tag": ANYTLS_TAG, "server": p["server_ipv4"], "server_port": 443, "password": pw,
            "tls": {"enabled": True, "server_name": host, "min_version": "1.3"}}


# F7: the protocol picker. "proxy" is a selector (the sing-box apps show it as a list to pick
# from); "auto" puts post-quantum first (below), "stealth" uses only the protocols that look like
# an ordinary HTTPS website: VLESS-Reality, then the backup route (F6).
PROTOCOLS = ("vless-reality", "hy2-std", "tuic-v5", "ss2022", "hy2-sal", ANYTLS_TAG)
# WireGuard as sing-box's own endpoint: picked by hand, or by "quantum-safe" as its last resort;
# never by auto or stealth (it is the easiest to recognise).
WG_TAG, WG_TCP_TAG = "wg", "wg-tcp"
# Post-quantum with forward secrecy per connection (X25519MLKEM768): the three QUIC protocols
# over UDP and AnyTLS over TCP 443. "pq-fastest" uses the fastest of them that works on this
# network, so a network that blocks UDP still gets AnyTLS. Not VLESS-Reality (X25519 only), not
# Shadowsocks-2022 (one static key, no forward secrecy), not the backup route (static VMess key
# inside).
PQ_FAST_TAG = "pq-fastest"
PQ_PROTOCOLS = ("hy2-std", "tuic-v5", "hy2-sal", ANYTLS_TAG)
# "quantum-safe": only post-quantum routes. The ones above first; WireGuard (post-quantum through
# its pre-shared key, a fixed key rather than new keys per connection) only when none of them
# gets through. Never anything that is not post-quantum.
QUANTUM_TAG = "quantum-safe"
# Picked by hand only, never by "auto": Shadowsocks-2022 encrypts with one fixed key, so a key
# stolen later would decrypt recorded traffic (no forward secrecy). Every protocol "auto" uses
# has forward secrecy on the wire (the backup route through its two TLS connections).
NOT_IN_AUTO = ("ss2022",)
PROTOCOL_CHOICES = ("auto", "stealth", QUANTUM_TAG, *PROTOCOLS, CDN_TAG, WG_TAG)
# The default and the fallback for an unknown choice: only post-quantum routes (owner
# 2026-12-08). "auto", with VLESS-Reality (X25519 only) as its fallback, is picked by hand.
DEFAULT_PROTOCOL = QUANTUM_TAG
# WireGuard over TCP needs the wstunnel program next to sing-box: the Windows client runs it.
WINDOWS_CHOICES = (*PROTOCOL_CHOICES, WG_TCP_TAG)
STEALTH_PROTOCOLS = ("vless-reality", CDN_TAG)
URLTEST_URL = "https://www.gstatic.com/generate_204"
# sing-box's urltest keeps its current member while it works and otherwise takes the first
# member, in list order, that beats the best so far by more than `tolerance` ms. With a
# tolerance far above any real delay (but below uint16 overflow) that is a priority list, never
# "the fastest": stealth = VLESS-Reality, then the backup route; auto = post-quantum, then
# VLESS-Reality, then the backup route. Once it has fallen back, a group stays on the member
# that works until that one fails or the VPN reconnects.
STEALTH_TOLERANCE = 30000
PRIORITY_TOLERANCE = STEALTH_TOLERANCE

# F7/F8: what each choice is for, in plain words. The portal page shows this; the Windows
# window has the same texts (client/windows/fortress_app.py), kept equal by a test.
PROTOCOL_HELP = {
    "auto": ("Post-quantum first: the fastest of Hysteria 2, TUIC, Salamander (UDP) and AnyTLS (TCP 443) that works "
             "on this network, checked every minute. Only when none of them gets through: VLESS-Reality, then the "
             "backup route. Best for everyday use. Never Shadowsocks-2022 (no forward secrecy)."),
    "stealth": ("Only the two that look like an ordinary HTTPS website: VLESS-Reality, and the backup route "
                "when the server's address is blocked. For networks that watch or block VPNs (campus, work, "
                "censored countries). It never falls back to the others, so if both are blocked, pick Automatic."),
    QUANTUM_TAG: ("Only routes that are safe against future quantum computers: the fastest of Hysteria 2, TUIC, "
                  "Salamander (UDP) and AnyTLS (TCP 443) that works on this network, so it also works where UDP is "
                  "blocked; WireGuard (post-quantum through its pre-shared key) only when none of them gets through. "
                  "Never falls back to anything that is not post-quantum."),
    "vless-reality": ("TCP 443. Looks like a visit to a real, well-known website, so it is the hardest to spot. "
                      "Fast. The first choice on filtered networks."),
    "hy2-std": ("UDP 8443 (QUIC). The fastest on slow, lossy or far-away connections such as mobile data or weak "
                "Wi-Fi. Some networks block or slow down QUIC."),
    "tuic-v5": "UDP 443 (QUIC). Another fast QUIC protocol on the HTTP/3 port; a spare when Hysteria 2 is blocked.",
    "ss2022": ("TCP and UDP 10443. Simple and light on battery and CPU. Its traffic is random-looking bytes, which "
               "strict firewalls notice, so it suits networks that only block known VPN apps. Picked by hand only, "
               "never by Automatic: one fixed key, so no forward secrecy."),
    "hy2-sal": ("UDP 9444. Hysteria 2 with scrambled packets, for networks that recognise and block QUIC but let "
                "other UDP through."),
    ANYTLS_TAG: ("TCP 443. An ordinary TLS 1.3 connection to your server's own name, post-quantum (the server "
                 "accepts nothing else), for networks that block UDP. Easier to spot than VLESS-Reality, which "
                 "borrows another website's name."),
    CDN_TAG: ("TCP 443 through Amazon CloudFront. You connect to Amazon, not to your server, so it still works "
              "when the server's address is blocked. The slowest, and the free plan has a monthly allowance "
              "(1 million requests, 100 GB); going over can make it slower, never costs money."),
    WG_TAG: ("UDP 51820. Plain WireGuard: simple, fast and light on the battery, but the easiest to recognise and "
             "block. Picked by hand only, never by Automatic. Works in Full and Traffic like the others."),
    WG_TCP_TAG: ("WireGuard inside an HTTPS WebSocket on TCP 8080 (wstunnel), for networks that block UDP. "
                 "Windows only: Fortress starts wstunnel for it. Slower than plain WireGuard."),
}


PROTOCOL_NAMES = {"auto": "auto", "stealth": "stealth", QUANTUM_TAG: "quantum-safe", "vless-reality": "VLESS-Reality", "hy2-std": "Hysteria 2",
                  "tuic-v5": "TUIC v5", "ss2022": "Shadowsocks-2022", "hy2-sal": "Hysteria 2 Salamander",
                  ANYTLS_TAG: "AnyTLS",
                  CDN_TAG: "Backup route", WG_TAG: "WireGuard", WG_TCP_TAG: "WireGuard over TCP"}


def protocol_guide_html(has_cdn: bool) -> str:
    """The portal's "Which protocol?" card: every choice in the pickers (phone and Windows)."""
    rows = [(c, PROTOCOL_HELP[c]) for c in WINDOWS_CHOICES if c != CDN_TAG or has_cdn]
    def tag(k: str) -> str:   # the name the sing-box app shows, where it differs
        return f' (<code style="display:inline">{html.escape(k)}</code>)' if k in PROTOCOL_CHOICES and PROTOCOL_NAMES[k] != k else ""
    items = "".join(f"<li><strong>{html.escape(PROTOCOL_NAMES[k])}</strong>{tag(k)}: {html.escape(v)}</li>" for k, v in rows)
    return f'<div class="card"><h3>Which protocol?</h3><ul>{items}</ul></div>'


def effective_protocol(choice: str, has_cdn: bool, has_wg: bool = True, has_anytls: bool = True) -> str:
    """The selector's default: a known choice that this profile actually has, else quantum-safe."""
    if choice not in PROTOCOL_CHOICES or (choice == CDN_TAG and not has_cdn) or (choice == WG_TAG and not has_wg) \
            or (choice == ANYTLS_TAG and not has_anytls):
        return DEFAULT_PROTOCOL
    return choice


WG_KEY_RE = re.compile(r"[A-Za-z0-9+/]{43}=")


def wireguard_endpoint(p: dict) -> dict | None:
    """WireGuard (UDP 51820) as a sing-box endpoint with this device's WireGuard key, or None
    without one. No keepalive: while another protocol is picked it sends nothing at all, so the
    network never sees WireGuard unless it is really in use. IPv6 too while the server has it."""
    priv, pub = str(p.get("wg_client_private_key") or ""), str(p.get("wg_server_public_key") or "")
    ip = str(p.get("wg_client_ip") or "").split("/")[0]
    if not (WG_KEY_RE.fullmatch(priv) and WG_KEY_RE.fullmatch(pub)):
        return None
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return None
    v6 = ipv6_on(p)
    peer = {"address": p["server_ipv4"], "port": 51820, "public_key": pub,
            "allowed_ips": ["0.0.0.0/0", *(["::/0"] if v6 else [])]}
    psk = str(p.get("wg_preshared_key") or "")
    if WG_KEY_RE.fullmatch(psk):
        peer["pre_shared_key"] = psk   # post-quantum protection of the handshake
    address = [f"{addr}/32", *([f"{wg_ipv6(str(addr))}/128"] if v6 else [])]
    return {"type": "wireguard", "tag": WG_TAG, "mtu": 1380, "address": address, "private_key": priv,
            "peers": [peer]}


def ipv6_on(p: dict) -> bool:
    """The server carries IPv6 through the tunnels (it has its own IPv6 address, ipv6 = auto)."""
    return p.get("ipv6") is True


def ipv6_rules(p: dict, rules: list) -> list:
    """Without server IPv6 the rules refuse IPv6 at once; with it, IPv6 goes through the tunnel
    like IPv4 (the refusals are left out)."""
    if not ipv6_on(p):
        return rules
    return [r for r in rules if r is not IPV6_REFUSED_AT_ONCE and r != {"ip_version": 6, "action": "reject"}]


def dns_strategy(p: dict) -> str:
    return "prefer_ipv4" if ipv6_on(p) else "ipv4_only"


def build_singbox_client_config(p: dict, mode: str, dns_path: str = "direct", protocol: str = DEFAULT_PROTOCOL) -> dict:
    """Build exact sing-box 1.14.3+ client config for full or traffic-only mode."""
    if mode != "traffic" or not p.get("traffic_login"):
        dns_path = "direct"   # the tunnel variant needs the device's "-traffic" login (P8)
    if dns_path == "tunnel":
        p = {**p, **p["traffic_login"]}
    ipv4 = p["server_ipv4"]
    domain = p["domain"]
    cdn = cdn_outbound(p)
    anytls = anytls_outbound(p)
    # F6: the backup route is last everywhere. It is slower than a direct protocol, so "auto"
    # picks it only when the server's own address no longer answers.
    members = [*(m for m in PROTOCOLS if m != ANYTLS_TAG or anytls), *([CDN_TAG] if cdn else [])]
    wg = wireguard_endpoint(p)
    chosen = effective_protocol(protocol, bool(cdn), bool(wg), bool(anytls))
    # sing-box tests every urltest group when it starts, chosen or not, and the backup route is
    # dialed by name through the CDN: in auto/stealth it would be looked up outside the tunnel and
    # connected to at every start (seen on Windows 2026-12-08). So it is in those groups only when
    # the profile is made for one of them or for it; it stays in the picker.
    tested = [m for m in members if m != CDN_TAG or chosen in ("auto", "stealth", CDN_TAG)]
    stealth = [m for m in STEALTH_PROTOCOLS if m in tested]
    pq = [m for m in PQ_PROTOCOLS if m in members]

    outbounds = [
        {
            "type": "selector",
            "tag": "proxy",
            "outbounds": ["auto", "stealth", QUANTUM_TAG, *members, *([WG_TAG] if wg else [])],
            "default": chosen,
            "interrupt_exist_connections": True,
        },
        # B20: checked every minute, so failover is quick. Post-quantum first (whichever of
        # them is fastest on this network, UDP or TCP), then Reality, then the backup route.
        {"type": "urltest", "tag": "auto",
         "outbounds": [PQ_FAST_TAG, *(m for m in tested if m not in PQ_PROTOCOLS and m not in NOT_IN_AUTO)],
         "url": URLTEST_URL, "interval": "1m", "tolerance": PRIORITY_TOLERANCE},
        {"type": "urltest", "tag": "stealth", "outbounds": stealth, "url": URLTEST_URL, "interval": "1m",
         "tolerance": STEALTH_TOLERANCE},
        {"type": "urltest", "tag": QUANTUM_TAG, "outbounds": [PQ_FAST_TAG, *([WG_TAG] if wg else [])],
         "url": URLTEST_URL, "interval": "1m", "tolerance": PRIORITY_TOLERANCE},
        {"type": "urltest", "tag": PQ_FAST_TAG, "outbounds": pq, "url": URLTEST_URL, "interval": "1m",
         "tolerance": 80},
        {
            "type": "vless",
            "tag": "vless-reality",
            "server": ipv4,
            "server_port": 443,
            "uuid": p["uuid"],
            "flow": "xtls-rprx-vision",
            "tls": {
                "enabled": True,
                "server_name": p["reality_sni"],
                "utls": {"enabled": True, "fingerprint": "chrome"},
                "reality": {
                    "enabled": True,
                    "public_key": p["reality_public_key"],
                    "short_id": p["reality_short_id"],
                },
            },
        },
        {
            "type": "hysteria2",
            "tag": "hy2-std",
            # Every transport dials the IP: dialing the name would make the device look it up
            # outside the tunnel (owner 2026-12-08). The name stays the TLS server name. After an
            # IP change the backup route (F6) carries on until the profile is fetched again.
            "server": ipv4,
            "server_port": 8443,
            # B19: no up_mbps/down_mbps, so Hysteria uses BBR instead of fixed Brutal rates.
            "password": p["hy2_password"],
            "tls": {"enabled": True, "server_name": domain, "alpn": ["h3"]},
        },
        {
            "type": "tuic",
            "tag": "tuic-v5",
            "server": ipv4,
            "server_port": 443,
            "uuid": p["uuid"],
            "password": p["tuic_password"],
            "congestion_control": "bbr",
            "udp_relay_mode": "native",
            "tls": {"enabled": True, "server_name": domain, "alpn": ["h3"]},
        },
        {
            "type": "shadowsocks",
            "tag": "ss2022",
            "server": ipv4,
            "server_port": 10443,
            "method": "2022-blake3-aes-256-gcm",
            "password": p["ss2022_password"],
        },
        {
            "type": "hysteria2",
            "tag": "hy2-sal",
            "server": ipv4,
            "server_port": 9444,
            "password": p["hy2_password"],
            "obfs": {"type": "salamander", "password": p["salamander_password"]},
            "tls": {"enabled": True, "server_name": domain, "alpn": ["h3"]},
        },
        {"type": "direct", "tag": "direct"},
    ]
    if anytls:
        outbounds.insert(-1, anytls)
    if cdn:
        outbounds.insert(-1, cdn)
    endpoints = {"endpoints": [wg]} if wg else {}

    tun_common = {
        "type": "tun",
        "tag": "tun-in",
        "interface_name": "fortress0",
        "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
        "route_address": ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"],
        "mtu": 1400,
        "auto_route": True,
        "strict_route": True,
        "stack": "gvisor",
    }

    if mode == "full":
        # F2: every DNS lookup ends at Fortress AdGuard, over DoT inside the tunnel.
        doh = load_doh_list()
        vip = p.get("dns_vip") or "10.255.255.53"
        return {
            "log": {"level": "warn", "timestamp": True},
            "dns": {
                "servers": [
                    {"tag": "fortress", "type": "tls", "server": vip,
                     "server_port": 853, "tls": {"enabled": True, "server_name": dns_tls_name(p)}, "detour": "proxy"},
                    {"tag": "local-dns", "type": "local"},
                ],
                # Public DoH services are not even found by name, so a browser's own "secure DNS"
                # cannot start (the TLS-name block below can miss a connection now and then).
                "rules": [{"rule_set": ["doh-providers"], "action": "predefined", "rcode": "NXDOMAIN"}],
                "final": "fortress",
                "strategy": dns_strategy(p),
            },
            "inbounds": [{**tun_common, "dns_mode": "hijack"}],
            **endpoints,
            "outbounds": outbounds,
            "route": {
                "rule_set": [{"tag": "doh-providers", "type": "inline",
                              "rules": [{"domain_suffix": doh["domains"]}]}],
                "rules": ipv6_rules(p, [
                    IPV6_REFUSED_AT_ONCE,
                    *SNIFF_RULES,
                    # Plain DNS to any address (8.8.8.8, the campus resolver...) is answered by AdGuard.
                    {"protocol": "dns", "action": "hijack-dns"},
                    # The server refuses tunnel traffic to its own address (S11), so reach it
                    # directly: SSH, unlock-vps and the portal work in every mode.
                    {"ip_cidr": [f"{ipv4}/32"], "outbound": "direct"},
                    # The DNS VIP is private but lives on the server (AdGuard, its VPN-only page).
                    {"ip_cidr": [f"{vip}/32"], "outbound": "proxy"},
                    # Other encrypted DNS is refused, so apps fall back to the captured system DNS.
                    {"port": [853], "action": "reject"},
                    {"rule_set": ["doh-providers"], "action": "reject"},
                    {"ip_cidr": doh["ipv4"], "port": [443], "action": "reject"},
                    {"ip_version": 6, "action": "reject"},
                    {"ip_is_private": True, "outbound": "direct"},
                ]),
                "final": "proxy",
                "default_domain_resolver": "local-dns",
                "auto_detect_interface": True,
            },
        }

    # F4 Traffic mode: everything goes through the tunnel EXCEPT DNS, which leaves exactly as
    # it would without the VPN (router/campus resolver, Private DNS, browser Secure DNS, a DNS
    # app...), from this device's own connection. No resolver profile, no hijack. Mobile cores
    # have no Windows process names, so the process rule is Windows-only (fortress.ps1).
    # dns_path "tunnel": the same DNS goes through the VPN to the same public resolver, with the
    # device's "-traffic" login (P8) so the server lets it out instead of answering from AdGuard.
    # LAN and campus resolvers (private addresses) stay direct either way.
    dns_out = "proxy" if dns_path == "tunnel" else "direct"
    doh = load_doh_list()
    vip = p.get("dns_vip") or "10.255.255.53"
    return {
        "log": {"level": "warn", "timestamp": True},
        # Traffic: every lookup is this device's own DNS (owner 2026-12-08). The backup route
        # needs none: it dials the address the server looked up.
        "dns": {"servers": [{"tag": "local", "type": "local"}], "final": "local", "strategy": dns_strategy(p)},
        "inbounds": [{**tun_common, "dns_mode": "disabled"}],
        **endpoints,
        "outbounds": outbounds,
        "route": {
            "rule_set": [{"tag": "doh-providers", "type": "inline",
                          "rules": [{"domain_suffix": doh["domains"]}]}],
            # No early IPv6 refusal here (P3-F1): it would also refuse the device's own DNS over
            # IPv6 on other ports (DoH to an IPv6 address). Without server IPv6, the reject below the
            # DNS rules refuses every other IPv6 flow once it is sniffed.
            "rules": ipv6_rules(p, [
                *SNIFF_RULES,
                {"ip_cidr": [f"{ipv4}/32"], "outbound": "direct"},  # own server outside the tunnel
                {"ip_cidr": [f"{vip}/32"], "outbound": "proxy"},    # Fortress's own DNS address
                {"ip_version": 4, "ip_is_private": True, "outbound": "direct"},
                # DNS rules above the IPv6 reject, so an IPv6 resolver keeps working.
                {"protocol": "dns", "outbound": dns_out},
                {"port": [53, 853], "outbound": dns_out},
                {"rule_set": ["doh-providers"], "outbound": dns_out},
                {"ip_cidr": doh["ipv4"], "port": [443], "outbound": dns_out},
                {"domain_suffix": [dns_tls_name(p)], "outbound": dns_out},
                {"ip_version": 6, "action": "reject"},
                {"ip_is_private": True, "outbound": "direct"},
            ]),
            "final": "proxy",
            "default_domain_resolver": "local",
            "auto_detect_interface": True,
        },
    }


def build_uris(p: dict) -> list[str]:
    ipv4 = p["server_ipv4"]
    dom = p["domain"]
    sni = p["reality_sni"]
    vless = (
        f"vless://{p['uuid']}@{ipv4}:443?encryption=none&security=reality&sni={sni}"
        f"&fp=chrome&pbk={p['reality_public_key']}&sid={p['reality_short_id']}"
        f"&type=tcp&flow=xtls-rprx-vision#Fortress-VLESS-Reality"
    )
    hy2 = (
        f"hy2://{urllib.parse.quote(p['hy2_password'])}@{ipv4}:8443"
        f"?sni={dom}&alpn=h3#Fortress-HY2"
    )
    hy2_sal = (
        f"hy2://{urllib.parse.quote(p['hy2_password'])}@{ipv4}:9444"
        f"?sni={dom}&alpn=h3&obfs=salamander&obfs-password={urllib.parse.quote(p['salamander_password'])}#Fortress-HY2-Sal"
    )
    tuic = (
        f"tuic://{p['uuid']}:{urllib.parse.quote(p['tuic_password'])}@{ipv4}:443"
        f"?sni={dom}&alpn=h3&congestion_control=bbr&udp_relay_mode=native#Fortress-TUICv5"
    )
    # B21: SIP002 for 2022 ciphers: method and key percent-encoded, not base64 (some clients
    # reject the base64 form).
    ss = f"ss://2022-blake3-aes-256-gcm:{urllib.parse.quote(p['ss2022_password'], safe='')}@{ipv4}:10443#Fortress-SS2022"
    uris = [vless, hy2, tuic, ss, hy2_sal]
    anytls = anytls_outbound(p)
    if anytls:
        uris.append(f"anytls://{urllib.parse.quote(anytls['password'], safe='')}@{ipv4}:443/"
                    f"?sni={anytls['tls']['server_name']}#Fortress-AnyTLS")
    cdn = cdn_outbound(p)
    if cdn:
        # F6: the v2rayN-style link NekoBox imports (base64 JSON). Same settings as the profile.
        # "add" is the address (no lookup on the device); Host and SNI are the CDN name.
        link = {"v": "2", "ps": "Fortress-CDN", "add": cdn["server"], "port": "443", "id": cdn["uuid"],
                "aid": "0", "scy": "auto", "net": "ws", "type": "none", "host": cdn["tls"]["server_name"],
                "path": cdn["transport"]["path"], "tls": "tls", "sni": cdn["tls"]["server_name"], "alpn": "http/1.1",
                "fp": "chrome"}
        uris.append("vmess://" + base64.b64encode(json.dumps(link, separators=(",", ":")).encode("utf-8")).decode("ascii"))
    return uris


def wstunnel_client_command(p: dict) -> str:
    """S12: client side of WireGuard-over-WebSocket; the server only accepts this path prefix."""
    prefix = p.get("wstunnel_path_prefix", "")
    flag = f" -P {prefix}" if prefix else ""
    return (
        "wstunnel client -L 'udp://51820:127.0.0.1:51820?timeout_sec=0'"
        f"{flag} --tls-sni-override {p['domain']} --tls-verify-certificate"
        f" wss://{p['server_ipv4']}:{p.get('wstunnel_port', 8080)}"
    )


def allowed_ips_excluding(host_ipv4: str) -> str:
    """0.0.0.0/0 minus one host (32 prefixes). B6: over wstunnel the WireGuard endpoint is
    127.0.0.1, so the wstunnel client's own TCP connection to the VPS must stay outside the
    tunnel; a full /0 would capture it (Linux) or trip WireGuard for Windows' kill switch."""
    whole = ipaddress.ip_network("0.0.0.0/0")
    host = ipaddress.ip_network(f"{host_ipv4}/32")
    return ", ".join(str(n) for n in sorted(whole.address_exclude(host)))


WG_V6_PREFIX = "fdfe:dcba:9876:8::"   # peers' private IPv6 (fortress-vault.py WG_SUBNET6)


def wg_ipv6(ipv4: str) -> str:
    """10.8.0.N -> fdfe:dcba:9876:8::N, as the server gives each WireGuard peer."""
    return f"{WG_V6_PREFIX}{ipv4.split('/')[0].rsplit('.', 1)[1]}"


def build_wireguard_conf(p: dict, wstunnel: bool = False) -> str:
    endpoint = "127.0.0.1:51820" if wstunnel else f"{p['server_ipv4']}:51820"
    # Direct UDP: WireGuard already routes its own endpoint outside the tunnel.
    allowed = allowed_ips_excluding(p["server_ipv4"]) if wstunnel else "0.0.0.0/0"
    # All IPv6 goes INTO the tunnel too (::/0), so on a dual-stack network nothing leaves around
    # WireGuard. A server with IPv6 carries it to the internet; one without drops it. Either way
    # the private address (ranked below IPv4 for sites that have both) makes apps use IPv4 first.
    v4 = str(p["wg_client_ip"])
    v6 = f"{wg_ipv6(v4)}/128"
    psk = str(p.get("wg_preshared_key") or "")
    if psk and not WG_KEY_RE.fullmatch(psk):
        raise ValueError("wg_preshared_key is malformed")
    return "\n".join([
        "[Interface]",
        f"PrivateKey = {p['wg_client_private_key']}",
        f"Address = {v4}, {v6}",
        f"DNS = {p.get('dns_vip') or '10.255.255.53'}",  # F1/B4: the DNS VIP, answered by AdGuard
        "MTU = 1380",
        "",
        "[Peer]",
        f"PublicKey = {p['wg_server_public_key']}",
        # Post-quantum protection: mixed into every handshake (servers from before have none).
        *([f"PresharedKey = {psk}"] if psk else []),
        f"Endpoint = {endpoint}",
        f"AllowedIPs = {allowed}, ::/0",
        "PersistentKeepalive = 25",
        "",
    ])


def render_qr_svg(payload: str) -> str:
    if qrcode is None:
        return "<p><em>python3-qrcode not installed</em></p>"
    factory = qrcode.image.svg.SvgPathImage
    img = qrcode.make(payload, image_factory=factory, box_size=8, border=2)
    buf = io.BytesIO()
    img.save(buf)
    return buf.getvalue().decode("utf-8")


def render_dns_section(p: dict) -> str:
    """F3 device cards: everything a phone, PC, browser or router needs for Fortress DNS."""
    devices = device_dns_endpoints(p)
    if not devices:
        return ('<div class="card"><h3>Fortress DNS without the VPN</h3><p><em>Not set up on this '
                'server (deploy with a second DuckDNS name, FORTRESS_DNS_DOMAIN).</em></p></div>')
    e = html.escape
    admin = ""
    if p.get("admin_access", "public") == "public":
        admin = (f'<p><strong>AdGuard admin (login required):</strong> '
                 f'<code>https://{e(str(p["dns_domain"]))}:8445/</code></p>')
    cards = []
    for d in devices:
        doh_main = d["doh_443"] or d["doh"]
        rows = [("DoH (browsers, Windows, routers)", doh_main)]
        if d["doh_443"]:
            rows.append(("DoH, port 8445 (if 443 is busy)", d["doh"]))
        rows += [("DoT hostname (Android: Settings > Private DNS)", d["dot"]), ("DoQ", d["doq"]),
                 ("Windows 11 (admin PowerShell, then pick this server for your network adapter)", d["windows"])]
        body = "".join(f"<p><strong>{e(label)}:</strong> <code>{e(v)}</code></p>" for label, v in rows)
        apple = (f'<p><strong>iPhone / iPad / Mac:</strong> <a href="{e(d["apple_doh"])}">DoH profile</a> | '
                 f'<a href="{e(d["apple_dot"])}">DoT profile</a></p>')
        qrs = (f'<div class="grid"><div class="qr"><p>Private DNS</p>{render_qr_svg(d["dot"])}</div>'
               f'<div class="qr"><p>DoH</p>{render_qr_svg(doh_main)}</div></div>')
        cards.append(f'<div class="card"><h3>Device: {e(d["name"])}</h3>{body}{apple}{qrs}</div>')
    return ('<div class="card"><h3>Fortress DNS without the VPN</h3><p>Each device has its own '
            'address; an unknown one gets no answers. Add or remove devices with '
            '<code>sudo fortressctl device add|remove &lt;name&gt;</code>.</p>' + admin + "</div>" + "".join(cards))


class PortalHandler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""
    timeout = HANDSHAKE_TIMEOUT_SEC  # S2: idle or slow clients are dropped

    def setup(self) -> None:
        super().setup()
        self.rfile = _CappedReader(self.rfile, MAX_REQUEST_BYTES)

    def log_message(self, format: str, *args) -> None:
        # Zero disk logging / zero PII logging
        return

    def _send(self, code: int, body: bytes, ctype: str = "text/plain; charset=utf-8") -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("X-Robots-Tag", "noindex, nofollow")
        self.end_headers()
        self.wfile.write(body)

    def _send_decoy(self) -> None:
        html_doc = (
            "<!doctype html><html><head><title>Gateway Health</title></head>"
            "<body><h3>Gateway Edge Node</h3><p>Status: Operational</p></body></html>"
        ).encode("utf-8")
        self._send(200, html_doc, "text/html; charset=utf-8")

    def do_GET(self) -> None:
        client_ip = self.client_address[0]
        if is_rate_limited(client_ip):
            self._send(429, b"Too many requests\n")
            return

        parsed = urllib.parse.urlparse(self.path)
        parts = [seg for seg in parsed.path.split("/") if seg]
        qs = urllib.parse.parse_qs(parsed.query)
        if len(parts) == 2 and parts[0] in ("sub", "portal"):
            p = params_for_token(load_params(), parts[1])
            if p is None:
                record_auth_failure(client_ip)
                self._send_decoy()
                return
            p = with_cdn_address(p)   # F6: the backup route dials an address, never a name

            mode = qs.get("mode", ["full"])[0]
            if mode not in ("full", "traffic"):
                mode = "full"

            if parts[0] == "sub":
                fmt = qs.get("format", ["singbox"])[0]
                if fmt == "singbox":
                    dns_path = "tunnel" if qs.get("dns", [""])[0] == "tunnel" else "direct"   # F4
                    core = qs.get("core", [MIN_CORE])[0]                                     # P9
                    protocol = qs.get("protocol", [DEFAULT_PROTOCOL])[0]                     # F7
                    cfg = json.dumps(for_core(build_singbox_client_config(p, mode, dns_path, protocol), core),
                                     indent=2).encode("utf-8")
                    self._send(200, cfg, "application/json; charset=utf-8")
                    return
                if fmt in ("nekobox", "uri"):
                    raw_uris = "\n".join(build_uris(p))
                    b64 = base64.b64encode(raw_uris.encode("utf-8"))
                    self._send(200, b64, "text/plain; charset=utf-8")
                    return
                if fmt == "wg":
                    ws = qs.get("wstunnel", ["0"])[0] == "1"
                    self._send(200, build_wireguard_conf(p, wstunnel=ws).encode("utf-8"), "text/plain; charset=utf-8")
                    return
                if fmt == "wstunnel":
                    self._send(200, (wstunnel_client_command(p) + "\n").encode("utf-8"), "text/plain; charset=utf-8")
                    return
                if fmt == "dns":
                    self._send(200, json.dumps(device_dns_endpoints(p), indent=2).encode("utf-8"),
                               "application/json; charset=utf-8")
                    return
                if fmt == "params":
                    pub = {k: v for k, v in p.items() if k != "reality_private_key" and k != "wg_server_private_key"}
                    self._send(200, json.dumps(pub, indent=2).encode("utf-8"), "application/json; charset=utf-8")
                    return

            # /portal/<token> HTML dashboard with offline SVG QR codes
            sub_base = f"https://{p['domain']}:{p['portal_port']}/sub/{p['sub_token']}"
            uris = build_uris(p)
            qr_vless = render_qr_svg(uris[0])
            qr_hy2 = render_qr_svg(uris[1])
            qr_sub = render_qr_svg(f"{sub_base}?format=nekobox")
            dns_html = render_dns_section(p)
            traffic_link = (f'<a href="{html.escape(sub_base)}?mode=traffic&format=singbox">JSON</a> '
                            '<em>(traffic through the VPN; DNS stays with whatever this device already uses)</em>')
            # P9: NekoBox ignores the profiles' DNS; point its remote DNS at this device's DoH address.
            ep = device_dns_endpoints(p)
            nekobox_dns = (f"Set its Remote DNS to <code>{html.escape(ep[0]['doh_443'] or ep[0]['doh'])}</code>."
                           if ep else "Use the sing-box or WireGuard profile to get Fortress DNS.")
            cdn_note = ""
            if p.get("cdn_host"):  # F6
                cdn_note = ("<p><strong>Backup route:</strong> the sing-box and NekoBox profiles also connect through "
                            f"<code>{html.escape(str(p['cdn_host']))}</code> (a CDN). A profile made for Automatic or "
                            "Stealth switches to it by itself when this server's own address is blocked; other profiles "
                            "keep it as a manual pick, so their app never looks the CDN name up unless you pick it.</p>")
            if p.get("traffic_login"):
                traffic_link += (f' | <a href="{html.escape(sub_base)}?mode=traffic&dns=tunnel&format=singbox">JSON, DNS through the VPN</a> '
                                 '<em>(the same resolver, reached from the server)</em>')
            page = f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Sovereign Fortress Portal</title>
<style>body{{font-family:system-ui,sans-serif;background:#0f1419;color:#e6edf3;max-width:960px;margin:2rem auto;padding:0 1rem}}
.card{{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:1rem;margin:1rem 0}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:1rem}}
code,pre{{background:#0d1117;padding:.35rem .5rem;border-radius:6px;display:block;overflow-x:auto;font-size:.85rem}}
.qr svg{{background:#fff;padding:8px;border-radius:8px;max-width:200px;height:auto}}
a{{color:#58a6ff}}</style></head><body>
<h1>Sovereign Fortress Portal{(" &mdash; " + html.escape(str(p["device"]))) if p.get("device") else ""}</h1>
<p>Everything on this page belongs to this one device. Keep the address private; removing the device on the server revokes it.</p>
<div class="card"><h3>Subscription &amp; API Endpoints</h3>
<p><strong>Sing-box Full Tunnel (Mode A):</strong> <a href="{html.escape(sub_base)}?mode=full&format=singbox">JSON</a></p>
<p><strong>Sing-box Traffic-Only (Mode B):</strong> {traffic_link}</p>
<p><em>The sing-box profiles need sing-box {MIN_CORE} or newer (the official app). For an older 1.12 or 1.13 core:
<a href="{html.escape(sub_base)}?mode=full&format=singbox&core=1.12">Full (1.12)</a> |
<a href="{html.escape(sub_base)}?mode=traffic&format=singbox&core=1.12">Traffic (1.12)</a>.</em></p>
<p><em>Protocol: the app's "proxy" group lets you pick one (see "Which protocol?" below). It starts on
quantum-safe (only post-quantum routes). Add <code>&amp;protocol=auto</code>, <code>&amp;protocol=stealth</code>
(or a protocol's name) to a profile link to start with that choice.</em></p>
<p><strong>NekoBox / Mobile Subscription:</strong> <code>{html.escape(sub_base)}?format=nekobox</code></p>
<p><em>NekoBox imports only the connections, not Fortress DNS. {nekobox_dns}</em></p>
{cdn_note}
<p><strong>WireGuard:</strong> <a href="{html.escape(sub_base)}?format=wg">Direct UDP</a> | <a href="{html.escape(sub_base)}?format=wg&wstunnel=1">WSTunnel TCP</a></p>
<p><strong>WSTunnel client (run before WireGuard over TCP):</strong> <code>{html.escape(wstunnel_client_command(p))}</code></p></div>
{protocol_guide_html(bool(p.get("cdn_host")))}
{dns_html}
<div class="grid">
<div class="card qr"><h3>NekoBox Subscription QR</h3>{qr_sub}</div>
<div class="card qr"><h3>VLESS Reality QR</h3>{qr_vless}</div>
<div class="card qr"><h3>Hysteria 2 QR</h3>{qr_hy2}</div>
</div>
<div class="card"><h3>Direct URIs</h3><pre>{html.escape(chr(10).join(uris))}</pre></div>
</body></html>"""
            self._send(200, page.encode("utf-8"), "text/html; charset=utf-8")
            return

        self._send_decoy()


class HardenedTLSServer(ThreadingHTTPServer):
    """S2: the listening socket stays plain TCP; each connection's TLS handshake runs in its
    own worker thread with a timeout, so one idle or slow client can no longer block accept()."""

    daemon_threads = True
    request_queue_size = 128

    def __init__(self, addr, handler_cls, ctx: ssl.SSLContext,
                 max_connections: int = MAX_CONNECTIONS,
                 max_per_ip: int = MAX_CONNECTIONS_PER_IP,
                 handshake_timeout: float = HANDSHAKE_TIMEOUT_SEC) -> None:
        super().__init__(addr, handler_cls)
        self._ctx = ctx
        self._max_connections = max_connections
        self._max_per_ip = max_per_ip
        self._handshake_timeout = handshake_timeout
        self._conn_lock = threading.Lock()
        self._active = 0
        self._per_ip: dict[str, int] = {}

    def _acquire(self, ip: str) -> bool:
        with self._conn_lock:
            if self._active >= self._max_connections or self._per_ip.get(ip, 0) >= self._max_per_ip:
                return False
            self._active += 1
            self._per_ip[ip] = self._per_ip.get(ip, 0) + 1
            return True

    def _release(self, ip: str) -> None:
        with self._conn_lock:
            self._active -= 1
            left = self._per_ip.get(ip, 1) - 1
            if left > 0:
                self._per_ip[ip] = left
            else:
                self._per_ip.pop(ip, None)

    def process_request(self, request, client_address) -> None:
        ip = client_address[0]
        if not self._acquire(ip):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._release(ip)
            self.shutdown_request(request)

    def process_request_thread(self, request, client_address) -> None:
        ip = client_address[0]
        conn = request
        # One deadline for the whole connection, handshake included: the read timeout alone lets
        # a client that sends a few bytes every few seconds hold its slot for minutes (slowloris).
        live = [request]   # wrapping hands the socket over to the TLS object: cut that one then
        deadline = threading.Timer(REQUEST_DEADLINE_SEC, _cut, (live,))
        deadline.daemon = True
        deadline.start()
        try:
            request.settimeout(self._handshake_timeout)
            conn = self._ctx.wrap_socket(request, server_side=True, do_handshake_on_connect=False)
            live[0] = conn
            conn.do_handshake()
        except (OSError, ValueError):
            deadline.cancel()
            try:
                conn.close()
            except OSError:
                pass
            self._release(ip)
            return
        try:
            self.finish_request(conn, client_address)
        except Exception:
            pass  # zero logging by design; the connection is closed below
        finally:
            deadline.cancel()
            self.shutdown_request(conn)
            self._release(ip)


def _cut(live: list) -> None:
    """Ends a connection that ran past its deadline: the TCP connection itself is shut down (not
    the TLS layer), so the worker's blocked read fails and the slot is released."""
    try:
        socket.socket.shutdown(live[0], socket.SHUT_RDWR)
    except (OSError, ValueError):
        pass


def make_tls_server(port: int, handler_cls, host: str = "0.0.0.0",
                    certfile: pathlib.Path | None = None,
                    keyfile: pathlib.Path | None = None) -> HardenedTLSServer:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # TLS 1.3 only: always forward secret, AEAD ciphers only (AES-GCM, ChaCha20-Poly1305), no RSA
    # key exchange. Every client of the portal (sing-box apps, browsers, Python) speaks it.
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    # No session tickets: every connection does a fresh key exchange. A ticket is sealed with a
    # key that lives as long as the process, so a stolen ticket key would open every resumed
    # session it covers; without tickets, forward secrecy holds per connection.
    ctx.num_tickets = 0
    ctx.load_cert_chain(certfile=str(certfile or TLS_CERT), keyfile=str(keyfile or TLS_KEY))
    return HardenedTLSServer((host, port), handler_cls, ctx)


def main() -> int:
    p = load_params()
    # F3/S2: no DoH here any more; AdGuard serves DoH itself on 8445 (and 443 via nginx).
    make_tls_server(int(p.get("portal_port", 8443)), PortalHandler).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
