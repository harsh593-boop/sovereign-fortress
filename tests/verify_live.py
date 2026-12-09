#!/usr/bin/env python3
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
"""
Sovereign Fortress v2 Real Live End-to-End Acceptance Verifier.

Designed specifically to execute cleanly under python.exe on Windows 11
(immune to Hard_Configurator H_C Firewall Rules blocking powershell.exe/curl.exe).

Checks:
  1. Server Suite (--phase server):
     - HTTPS Portal (:8443) Let's Encrypt certificate chain trust (no insecure bypass!)
     - Unauthenticated decoy response on /
     - Authenticated /sub/<token> endpoints (singbox full, singbox traffic, nekobox, wg, dns)
     - F3 Fortress DNS (when the server has dns_domain): DoT/DoQ 853 and DoH 8445/443/HTTP3 answer
       only a registered ClientID; TLS 1.2+ with forward secrecy and AEAD only; login page; VLESS through
       the 443 router; plain UDP 53 closed (run that one with the VPN off)
     - Raw port handshakes on TCP (443, 8443, 8080, 10443, and 8445 with F3)
     - Which key exchange each TLS listener picks when offered post-quantum X25519MLKEM768
       (reported), and that the portal issues no TLS session tickets (forward secrecy)
  2. Client Live Egress & Leak Suite (--phase client --mode full|traffic|off):
     - sing-box.exe process + fortress0 adapter + Windows Firewall state
     - Public IPv4 egress check
     - IPv6: refused inside the tunnel, or (server with IPv6) leaving only from the server's IPv6
     - Raw UDP WebRTC STUN Binding Request leak test (stun.l.google.com:19302 & stun.cloudflare.com:3478)
     - Mode-specific DNS verification:
       * Mode A (full): AdGuard adblock sinkhole (0.0.0.0) + NextDNS NOT active
       * traffic (F4): the DNS matrix: plain, DoT, DoH by name and address, this PC's own DNS
         servers and the system resolver all answer, from this PC's own address (not the VPS)
       * dns-only (F5): no VPN; the system resolver answers from Fortress AdGuard
       * Mode off: ISP IP restored + fortress0 absent
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import os
import pathlib
import re
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

# S7: the ProgramData copy is readable by SYSTEM/Administrators only, so an unelevated run
# reads the per-user staging copy written by tools/fortress_sync.py.
_STAGED_PARAMS = pathlib.Path(os.environ.get("LOCALAPPDATA", "")) / "SovereignFortress" / "staging" / "params.json"
DEFAULT_PARAMS = _STAGED_PARAMS if _STAGED_PARAMS.is_file() else pathlib.Path(r"C:\ProgramData\SovereignFortress\params.json")


SKIPPED: list[str] = []


def skip(text: str) -> None:
    """A check that could not run here: shown at once and counted in the final verdict."""
    SKIPPED.append(text)
    print(f"  [SKIP] {text}")


def stun_mapped_ipv4(stun_host: str, stun_port: int = 3478, timeout: float = 4.0) -> str:
    """Send raw RFC 5389 STUN Binding Request over UDP and decode XOR-MAPPED-ADDRESS / MAPPED-ADDRESS."""
    tx_id = os.urandom(12)
    magic = 0x2112A442
    hdr = struct.pack("!HHI12s", 0x0001, 0, magic, tx_id)
    ip_target = socket.gethostbyname(stun_host)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(hdr, (ip_target, stun_port))
        data, _ = s.recvfrom(1024)

    if len(data) < 20:
        raise RuntimeError("STUN response too short")
    _, msg_len, r_magic, r_tx = struct.unpack("!HHI12s", data[:20])
    if r_tx != tx_id:
        raise RuntimeError("STUN transaction ID mismatch")

    pos = 20
    end = min(len(data), 20 + msg_len)
    while pos + 4 <= end:
        attr_type, attr_len = struct.unpack("!HH", data[pos : pos + 4])
        val = data[pos + 4 : pos + 4 + attr_len]
        if attr_type == 0x0020 and len(val) >= 8 and val[1] == 0x01:  # XOR-MAPPED-ADDRESS IPv4
            xip = struct.unpack("!I", val[4:8])[0] ^ magic
            return socket.inet_ntoa(struct.pack("!I", xip))
        if attr_type == 0x0001 and len(val) >= 8 and val[1] == 0x01:  # MAPPED-ADDRESS IPv4
            return socket.inet_ntoa(val[4:8])
        pos += 4 + ((attr_len + 3) & ~3)
    raise RuntimeError("No IPv4 mapped address attribute in STUN response")


def stun_mapped_ipv6(stun_ip6: str, stun_port: int = 3478, timeout: float = 4.0) -> str:
    """The same STUN Binding Request over IPv6 UDP: the IPv6 address the far end sees (WebRTC)."""
    tx_id = os.urandom(12)
    magic = 0x2112A442
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(struct.pack("!HHI12s", 0x0001, 0, magic, tx_id), (stun_ip6, stun_port))
        data, _ = s.recvfrom(1024)
    if len(data) < 20 or data[8:20] != tx_id:
        raise RuntimeError("bad STUN response")
    pos, end = 20, min(len(data), 20 + struct.unpack("!H", data[2:4])[0])
    while pos + 4 <= end:
        attr_type, attr_len = struct.unpack("!HH", data[pos:pos + 4])
        val = data[pos + 4:pos + 4 + attr_len]
        if attr_type == 0x0020 and len(val) >= 20 and val[1] == 0x02:  # XOR-MAPPED-ADDRESS IPv6
            key = struct.pack("!I", magic) + tx_id
            return str(ipaddress.IPv6Address(bytes(a ^ b for a, b in zip(val[4:20], key, strict=False))))
        if attr_type == 0x0001 and len(val) >= 20 and val[1] == 0x02:  # MAPPED-ADDRESS IPv6
            return str(ipaddress.IPv6Address(val[4:20]))
        pos += 4 + ((attr_len + 3) & ~3)
    raise RuntimeError("No IPv6 mapped address attribute in STUN response")


def ipv6_trace(timeout: float = 6.0) -> str:
    """The IPv6 address Cloudflare sees for a TLS connection to its IPv6 address ("" = no IPv6)."""
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s6:
        s6.settimeout(timeout)
        s6.connect(("2606:4700:4700::1111", 443))
        with _tls_context().wrap_socket(s6, server_hostname="cloudflare.com") as ts6:
            ts6.sendall(b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: cloudflare.com\r\nConnection: close\r\n\r\n")
            body = b""
            while b"\nip=" not in body or not body.split(b"\nip=", 1)[1].count(b"\n"):
                chunk = ts6.recv(4096)
                if not chunk:
                    break
                body += chunk
    m = re.search(rb"\nip=([0-9a-fA-F:]+)\r?\n", body)
    return m.group(1).decode() if m else ""


def build_dns_query(qname: str, qtype: int = 1, qclass: int = 1) -> bytes:
    txid = os.urandom(2)
    header = txid + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in qname.rstrip(".").split(".")) + b"\x00"
    return header + labels + struct.pack("!HH", qtype, qclass)


def first_txt(ans: bytes) -> str:
    """First TXT string of a DNS answer (enough for whoami-style replies)."""
    try:
        if len(ans) < 12 or struct.unpack("!H", ans[6:8])[0] == 0:
            return ""
        pos = 12
        while ans[pos]:  # question name
            pos += ans[pos] + 1
        pos += 5
        while pos < len(ans):
            if ans[pos] & 0xC0 == 0xC0:
                pos += 2
            else:
                while ans[pos]:
                    pos += ans[pos] + 1
                pos += 1
            rtype, _, _, rdlen = struct.unpack("!HHIH", ans[pos:pos + 10])
            pos += 10
            if rtype == 16:
                return ans[pos + 1:pos + 1 + ans[pos]].decode("ascii", "replace")
            pos += rdlen
    except (IndexError, struct.error):
        pass
    return ""


WHOAMI = ("whoami.cloudflare", 16, 3)  # TXT/CH: Cloudflare's resolver answers with the asker's IP


def whoami_plain(server: str = "1.1.1.1") -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(5)
        s.sendto(build_dns_query(*WHOAMI), (server, 53))
        return first_txt(s.recvfrom(1024)[0])


def whoami_dot(server: str = "1.1.1.1", sni: str = "one.one.one.one") -> str:
    q = build_dns_query(*WHOAMI)
    with socket.create_connection((server, 853), timeout=6) as raw:
        with _tls_context().wrap_socket(raw, server_hostname=sni) as s:
            s.sendall(struct.pack("!H", len(q)) + q)
            n = struct.unpack("!H", s.recv(2))[0]
            buf = b""
            while len(buf) < n:
                buf += s.recv(n - len(buf))
            return first_txt(buf)


IP_RE = re.compile(r"\d{1,3}(\.\d{1,3}){3}")
MATRIX_ROWS = (
    ("plain", "manual DNS 1.1.1.1 (plain)"),
    ("dot", "Android Private DNS / DoT 1.1.1.1:853"),
    ("doh_name", "browser Secure DNS / Windows DoH by name (cloudflare-dns.com)"),
    ("doh_ip", "DoH by address (1.1.1.1:443)"),
)


def probe_rows(vps_ip: str, tries: int = 3, majority: bool = False) -> dict:
    """Each DNS path tried `tries` times. Networks (campus firewalls) often block or intercept
    public DoT/DoH, sometimes only now and then. With majority=True (the VPN-off baseline) a
    path counts as working only if most tries got an address; otherwise one success is enough.
    Result per path: an address, or the last failure."""
    seen: dict[str, list[str]] = {k: [] for k, _ in MATRIX_ROWS}
    for _ in range(tries):
        got = probe_mechanics()
        for k, _label in MATRIX_ROWS:
            seen[k].append(got.get(k, ""))
    out = {}
    for k, results in seen.items():
        ips = [r for r in results if IP_RE.fullmatch(r or "")]
        enough = len(ips) * 2 > len(results) if majority else bool(ips)
        out[k] = ips[0] if enough else (f"unreliable ({len(ips)}/{len(results)} worked)" if ips else results[-1])
    return out


def probe_mechanics() -> dict:
    """The Traffic-matrix probes run from a host with plain internet (the VPS): each must
    report that host's own address, proving the probes themselves work."""
    out = {}
    for name, fn in (("plain", whoami_plain), ("dot", whoami_dot),
                     ("doh_name", lambda: trace_ip_any_address("https://cloudflare-dns.com/cdn-cgi/trace")),
                     ("doh_ip", lambda: trace_ip("https://1.1.1.1/cdn-cgi/trace")),
                     ("web", public_ipv4)):
        try:
            out[name] = fn()
        except Exception as e:  # noqa: BLE001
            out[name] = f"failed: {type(e).__name__}"
    return out


def trace_ip(url: str) -> str:
    _, body = https_get(url, timeout=10)
    trace = dict(line.split("=", 1) for line in body.decode().splitlines() if "=" in line)
    return trace.get("ip", "")


def _trace_via(ip: str, host: str, path: str) -> str:
    """Cloudflare trace from one address of `host` (certificate checked against `host`)."""
    with socket.create_connection((ip, 443), timeout=8) as raw:
        with _tls_context().wrap_socket(raw, server_hostname=host) as s:
            s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            body = b""
            while chunk := s.recv(4096):
                body += chunk
    for line in body.decode("utf-8", "replace").splitlines():
        if line.startswith("ip="):
            return line[3:].strip()
    return ""


def trace_ip_any_address(url: str) -> str:
    """trace_ip, trying every IPv4 address of the host. Some networks intercept only one of a
    service's addresses (answering for one DoH address with their own certificate), and which
    one the lookup returns first changes from query to query, so a
    single try made the Traffic matrix pass or fail by luck."""
    u = urllib.parse.urlparse(url)
    ips = sorted({a[4][0] for a in socket.getaddrinfo(u.hostname, 443, socket.AF_INET, socket.SOCK_STREAM)})
    last: Exception = OSError(f"no IPv4 address for {u.hostname}")
    for ip in ips:
        try:
            got = _trace_via(ip, u.hostname, u.path or "/")
            if got:
                return got
        except (OSError, ssl.SSLError) as e:
            last = e
    raise last


def public_ipv4() -> str:
    """The IPv4 address the internet sees. Always over IPv4: on a network with IPv6 a plain
    request to the dual-stack name goes over IPv6 and reports the IPv6 address (live 2026-12-09)."""
    return trace_ip_any_address("https://cloudflare.com/cdn-cgi/trace")


def local_dns_servers() -> list[str]:
    """This PC's own IPv4 DNS servers (interfaces with a default route, not the tunnel)."""
    ps = ("Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.InterfaceAlias -ne 'fortress0' } | "
          "ForEach-Object { (Get-DnsClientServerAddress -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4).ServerAddresses } | "
          "Sort-Object -Unique")
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=60).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    return [ln.strip() for ln in out.splitlines() if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ln.strip())]


def _tls_context() -> ssl.SSLContext:
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


def https_get(url: str, timeout: float = 10.0) -> tuple[int, bytes]:
    ctx = _tls_context()
    req = urllib.request.Request(url, headers={"User-Agent": "curl/8.5.0", "Accept": "application/json,text/plain,*/*"})
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def verify_server(p: dict, admin_lockout: bool = False) -> list[str]:
    failures: list[str] = []
    domain = p["domain"]
    ipv4 = p["server_ipv4"]
    pport = p["portal_port"]
    tok = p["sub_token"]

    print(f"\n=== SERVER LIVE SUITE ({domain} / {ipv4}) ===")
    if p.get("portal_pq_only", True) and ssl.OPENSSL_VERSION_INFO < (3, 5):
        # The portal accepts only X25519MLKEM768, which OpenSSL has from 3.5 on.
        print(f"  [FAIL] this Python ({sys.version.split()[0]}, {ssl.OPENSSL_VERSION}) has no post-quantum key exchange,"
              " and the portal accepts nothing else: run this with Python 3.14.6 or newer (OpenSSL 3.5)")
        failures.append("this Python cannot reach the post-quantum-only portal")

    # 1. Trusted TLS Decoy
    try:
        code, body = https_get(f"https://{domain}:{pport}/")
        ok = (code == 200 and b"Sovereign Fortress" not in body and b"Gateway Edge Node" in body)
        print(f"  [{'PASS' if ok else 'FAIL'}] Portal TLS & Unauth Decoy (HTTP {code})")
        if not ok:
            failures.append(f"Portal decoy unexpected: HTTP {code}")
    except Exception as e:
        print(f"  [FAIL] Portal TLS handshake failed: {e}")
        failures.append(f"Portal TLS failed: {e}")

    # 2. Authenticated Subscriptions
    for fmt, mode in [("singbox", "full"), ("singbox", "traffic"), ("nekobox", "full"), ("wg", "full"), ("dns", "full")]:
        try:
            code, body = https_get(f"https://{domain}:{pport}/sub/{tok}?mode={mode}&format={fmt}")
            ok = code == 200 and len(body) > 1
            if fmt == "singbox":
                parsed = json.loads(body.decode("utf-8"))
                # F2 Full: every lookup to AdGuard. F4 Traffic: DNS untouched (no hijack, no resolver profile).
                want = ("hijack", "fortress") if mode == "full" else ("disabled", "local")
                ok = ok and (parsed["inbounds"][0]["dns_mode"], parsed["dns"]["final"]) == want
                if mode == "full":
                    sni = next(s for s in parsed["dns"]["servers"] if s["tag"] == "fortress")["tls"]["server_name"]
                    ok = ok and sni == (p.get("dns_domain") or domain)
            elif fmt == "nekobox":
                decoded = base64.b64decode(body).decode("utf-8")
                ok = ok and "vless://" in decoded and "hy2://" in decoded and "insecure=1" not in decoded
            elif fmt == "dns":  # F3 device addresses (empty list while public DNS is off)
                ok = ok and len(json.loads(body.decode("utf-8"))) == len(p.get("devices") or {})
            print(f"  [{'PASS' if ok else 'FAIL'}] /sub ({fmt}/{mode}): HTTP {code}, {len(body)} bytes")
            if not ok:
                failures.append(f"/sub {fmt}/{mode} failed validation")
        except Exception as e:
            print(f"  [FAIL] /sub ({fmt}/{mode}): {e}")
            failures.append(f"/sub {fmt}/{mode}: {e}")

    # 3. F3 public Fortress DNS (replaces the v2 portal DoH)
    if p.get("dns_domain"):
        failures += verify_public_dns(p)
    else:
        skip("Fortress DNS without the VPN: no dns_domain on this server (F3 off)")

    # 3b. F6 backup route through the CDN relay
    if p.get("cdn_host"):
        failures += verify_backup_route(p)
    else:
        skip("Backup route through the CDN relay: no cdn_host on this server (F6 off)")

    # 3c. The post-quantum TCP route (AnyTLS on 443)
    if p.get("anytls_host"):
        failures += verify_anytls(p)
    else:
        skip("Post-quantum route over TCP (AnyTLS): no anytls_host on this server (pq_tcp off)")

    # 4. TCP reachability of VPN listeners
    listeners = [(443, "VLESS-Reality / SNI router"), (8443, "HTTPS-Portal"), (8080, "WSTunnel"), (10443, "SS2022")]
    if p.get("dns_domain") and p.get("admin_access", "public") == "public":
        listeners.append((8445, "AdGuard HTTPS (DoH + login)"))
    for port, label in listeners:
        try:
            with socket.create_connection((ipv4, port), timeout=4):
                pass
            print(f"  [PASS] TCP {port} ({label}) reachable")
        except Exception as e:
            print(f"  [FAIL] TCP {port} ({label}): {e}")
            failures.append(f"TCP {port} failed: {e}")

    failures += verify_robustness(p, admin_lockout)
    failures += verify_post_quantum(p)
    return failures


GROUP_NAMES = {0x11EC: "X25519MLKEM768", 0x001D: "X25519", 0x0017: "secp256r1"}
_HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


def mlkem768_encapsulation_key() -> bytes:
    """A well-formed ML-KEM-768 public key (3 x 256 coefficients < q, packed 12 bits each, then
    a 32-byte seed). Only its form matters: the probe never decapsulates the server's answer."""
    coeffs = [int.from_bytes(os.urandom(2), "big") % 3329 for _ in range(768)]
    packed = bytearray()
    for a, b in zip(coeffs[0::2], coeffs[1::2], strict=False):
        packed += bytes((a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
    return bytes(packed) + os.urandom(32)


def tls13_client_hello(sni: str, post_quantum: bool = True) -> bytes:
    """A TLS 1.3 ClientHello that offers X25519MLKEM768 (with a key share) and X25519 (without):
    a post-quantum server answers at once; a classical one asks again for X25519.
    post_quantum=False offers X25519 alone (with its key share), as a classical client does."""
    def ext(kind: int, body: bytes) -> bytes:
        return struct.pack("!HH", kind, len(body)) + body
    name = sni.encode()
    group = 0x11EC if post_quantum else 0x001D
    share = mlkem768_encapsulation_key() + os.urandom(32) if post_quantum else os.urandom(32)
    groups = struct.pack("!HHH", 4, 0x11EC, 0x001D) if post_quantum else struct.pack("!HH", 2, 0x001D)
    exts = b"".join((
        ext(0x0000, struct.pack("!HBH", len(name) + 3, 0, len(name)) + name),
        ext(0x000A, groups),
        ext(0x000D, struct.pack("!H9H", 18, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807)),
        ext(0x002B, b"\x02\x03\x04"),
        ext(0x002D, b"\x01\x01"),
        ext(0x0033, struct.pack("!HHH", len(share) + 4, group, len(share)) + share),
    ))
    body = (b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32) + struct.pack("!H3H", 6, 0x1301, 0x1302, 0x1303)
            + b"\x01\x00" + struct.pack("!H", len(exts)) + exts)
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def parse_server_hello(data: bytes) -> str:
    """The key exchange a server picked: its group name, 'retry:<group>' for a HelloRetryRequest
    (the server lacks the offered post-quantum share), or 'alert'/'no answer'."""
    if len(data) < 6:
        return "no answer"
    if data[0] == 0x15:
        return "alert"
    if data[0] != 0x16 or data[5] != 0x02:
        return "unexpected answer"
    hs = data[9:]
    random, sid_len = hs[2:34], hs[34]
    pos = 35 + sid_len + 3
    ext_end = pos + 2 + struct.unpack("!H", hs[pos:pos + 2])[0]
    pos += 2
    while pos + 4 <= min(ext_end, len(hs)):
        kind, size = struct.unpack("!HH", hs[pos:pos + 4])
        if kind == 0x0033:
            group = struct.unpack("!H", hs[pos + 4:pos + 6])[0]
            label = GROUP_NAMES.get(group, f"0x{group:04x}")
            return f"retry:{label}" if random == _HRR_RANDOM else label
        pos += 4 + size
    return "no key share"


def tls13_group(ip: str, port: int, sni: str, timeout: float = 8.0, post_quantum: bool = True) -> str:
    with socket.create_connection((ip, port), timeout=timeout) as s:
        s.sendall(tls13_client_hello(sni, post_quantum))
        data, deadline = b"", time.time() + timeout
        while len(data) < 5 or len(data) < 5 + struct.unpack("!H", data[3:5])[0]:
            if time.time() > deadline:
                break
            chunk = s.recv(65536)
            if not chunk:
                break
            data += chunk
    return parse_server_hello(data)


def portal_issues_tickets(host: str, port: int, timeout: float = 8.0) -> bool:
    """True if the portal hands out TLS session tickets (it should not: without tickets a stolen
    ticket key can never decrypt a recorded session, so every session has forward secrecy)."""
    ctx = _tls_context()
    with socket.create_connection((host, port), timeout=timeout) as raw, \
            ctx.wrap_socket(raw, server_hostname=host) as s:
        s.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        try:
            while s.recv(65536):
                pass
        except (ssl.SSLEOFError, ConnectionResetError):
            pass
        return bool(s.session and s.session.has_ticket)


def verify_post_quantum(p: dict) -> list[str]:
    """Which key exchange each TLS listener picks for a client that offers post-quantum
    X25519MLKEM768. Reported, not failed: it depends on the server's OS and on each program's TLS
    library. Except the portal with portal_pq_only (it hands out every key), Hysteria 2 / TUIC and
    the session-ticket check, which fail."""
    failures: list[str] = []
    ip, domain, pport = p["server_ipv4"], p["domain"], p["portal_port"]
    print("\n  --- Post-quantum key exchange and forward secrecy ---")
    targets = [(pport, domain, "portal"), (8080, domain, "WireGuard over WebSocket (wstunnel)")]
    d = p.get("dns_domain")
    if d and (p.get("devices") or {}):
        cid = sorted(p["devices"].values())[0]
        targets.append((853, f"{cid}.{d}", "Fortress DNS over TLS"))
        if p.get("admin_access", "public") == "public":
            targets.append((8445, d, "Fortress DNS over HTTPS"))
        if p.get("doh_on_443"):
            targets.append((443, d, "Fortress DNS over HTTPS on 443"))
    sb = find_singbox()
    if sb:
        import live_singbox_probe as lsp

        # The QUIC protocols, read on the wire (their Initial packets can be decrypted by anyone).
        for tag, label in (("hy2-std", "Hysteria 2 (UDP 8443)"), ("tuic-v5", "TUIC (UDP 443)")):
            try:
                st, offered, picked = lsp.quic(sb, p, tag)
            except (OSError, RuntimeError, StopIteration) as e:
                st, offered, picked = 0, [], f"error: {type(e).__name__}"
            ok = st == 204 and offered[:1] == ["X25519MLKEM768"] and picked == "X25519MLKEM768"
            print(f"  [{'PASS' if ok else 'FAIL'}] {label}: works and agrees on {picked or 'nothing seen'} "
                  f"(HTTP {st}; client offered {', '.join(offered) or 'nothing seen'})")
            if not ok:
                failures.append(f"{label}: not post-quantum on the wire")
        if p.get("pq_quic_only", True):
            # sing-box's Hysteria 2 server cannot refuse it (measured); TUIC must.
            st, _, picked = lsp.quic(sb, p, "tuic-v5", classical=True)
            ok = st == 0
            print(f"  [{'PASS' if ok else 'FAIL'}] TUIC refuses a client that offers only classical X25519"
                  f": {'refused' if ok else f'HTTP {st}, {picked}'}")
            if not ok:
                failures.append("TUIC let a classical-only client in")
    else:
        skip("Hysteria 2 / TUIC key exchange: no sing-box binary found")
    for port, sni, label in targets:
        try:
            got = tls13_group(ip, port, sni)
        except OSError as e:
            got = f"error: {e}"
        required = label == "portal" and p.get("portal_pq_only", True)
        if got == "X25519MLKEM768":
            print(f"  [PASS] {label} ({port}): post-quantum key exchange X25519MLKEM768")
        elif required:
            print(f"  [FAIL] {label} ({port}): not post-quantum ({got})")
            failures.append(f"{label}: not post-quantum")
        else:
            print(f"  [INFO] {label} ({port}): not post-quantum yet ({got})")
        if required:
            # The portal hands out every key: a client that offers only X25519 must be refused.
            try:
                got = tls13_group(ip, port, sni, post_quantum=False)
            except OSError as e:
                got = f"error: {e}"
            ok = got == "alert" or got.startswith("error")
            print(f"  [{'PASS' if ok else 'FAIL'}] {label} refuses a client that offers only classical X25519: {got}")
            if not ok:
                failures.append(f"{label} let a classical-only client in")
    try:
        tickets = portal_issues_tickets(domain, pport)
        ok = not tickets
        print(f"  [{'PASS' if ok else 'FAIL'}] portal issues no TLS session tickets (forward secrecy for every session)"
              f": {'none' if ok else 'a ticket was sent'}")
        if not ok:
            failures.append("portal issues TLS session tickets")
    except (OSError, ssl.SSLError) as e:
        print(f"  [FAIL] portal session-ticket check: {e}")
        failures.append("portal session-ticket check")
    return failures


def verify_anytls(p: dict) -> list[str]:
    """The post-quantum TCP route: TLS 1.3 on 443 under the random AnyTLS name agrees on
    X25519MLKEM768, refuses a client that offers only classical X25519, and carries traffic to
    the server's own exit (also with the -traffic login); a wrong password gets nothing."""
    failures: list[str] = []
    ip, host = p["server_ipv4"], p["anytls_host"]
    print("\n  --- Post-quantum route over TCP (AnyTLS on 443) ---")

    def check(label: str, ok: bool, detail: str) -> None:
        print(f"  [{'PASS' if ok else 'FAIL'}] {label}: {detail}")
        if not ok:
            failures.append(f"AnyTLS: {label}")

    for pq, label, want in ((True, "a post-quantum client agrees on X25519MLKEM768", ("X25519MLKEM768",)),
                            (False, "a classical-only client (X25519) is refused", ("alert", "no answer"))):
        try:
            got = tls13_group(ip, 443, host, post_quantum=pq)
        except OSError as e:
            got = "no answer" if not pq else f"error: {e}"
        check(label, got in want, got)
    sb = find_singbox()
    if not sb:
        skip("the AnyTLS route alone: no sing-box binary found")
        return failures
    import live_singbox_probe as lsp

    st, exit_ip = lsp.anytls(sb, p)
    check("the AnyTLS route alone exits at the server", st == 200 and exit_ip == ip,
          f"HTTP {st}, exit " + ("= server" if exit_ip == ip else (exit_ip or "unknown")))
    if (p.get("traffic_login") or {}).get("anytls_password"):
        st, exit_ip = lsp.anytls(sb, {**p, **p["traffic_login"]})
        check("the -traffic login works on the AnyTLS route too", st == 200 and exit_ip == ip, f"HTTP {st}")
    st, _ = lsp.anytls(sb, p, classical=True)
    check("sing-box offering only X25519 gets nothing", st == 0, f"HTTP {st}")
    st, _ = lsp.anytls(sb, {**p, "anytls_password": os.urandom(16).hex()})
    check("a wrong password gets nothing", st == 0, f"HTTP {st}")
    return failures


def ws_upgrade_status(host: str, path: str, timeout: float = 10.0) -> int:
    """HTTP status a WebSocket upgrade to https://host/path gets (101 = accepted)."""
    key = base64.b64encode(os.urandom(16)).decode()
    req = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
           f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nUser-Agent: Mozilla/5.0\r\n\r\n")
    ctx = _tls_context()
    ctx.set_alpn_protocols(["http/1.1"])
    try:
        with socket.create_connection((host, 443), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                s.sendall(req.encode())
                head = s.recv(4096)
    except (OSError, ssl.SSLError):
        return 0
    return int(head.split(b" ", 2)[1]) if head.startswith(b"HTTP/") else 0


def verify_backup_route(p: dict) -> list[str]:
    """F6 from outside: the relay's name is not the server's address, the relay answers plain
    requests itself (its own 404; they never reach the server), a WebSocket on any other path is
    refused, and the backup route alone fetches through to the internet from the server."""
    failures: list[str] = []
    host, ip = p["cdn_host"], p["server_ipv4"]

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  [{'PASS' if ok else 'FAIL'}] {label}{(': ' + detail) if detail else ''}")
        if not ok:
            failures.append(label)

    print("\n  --- Backup route through the CDN relay (F6) ---")
    try:
        addrs = sorted({a[4][0] for a in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)})
        check("the relay's name points at the CDN, not at the server", bool(addrs) and ip not in addrs,
              f"{len(addrs)} address(es), server address {'among them' if ip in addrs else 'not among them'}")
    except OSError as e:
        check("the relay's name points at the CDN, not at the server", False, str(e))
    sent = [a for a in (p.get("cdn_ipv4") or []) if isinstance(a, str)]
    check("the server sent the CDN's address, so clients look the name up nowhere",
          bool(sent) and ip not in sent, f"{len(sent)} address(es)")
    if not sent:
        return failures
    try:
        code, _ = https_get(f"https://{host}/")
        check("a plain request gets the relay's own 404", code == 404, f"HTTP {code}")
    except (OSError, ssl.SSLError) as e:
        check("a plain request gets the relay's own 404", False, str(e))
    status = ws_upgrade_status(host, "/" + os.urandom(12).hex())
    check("a WebSocket on another path is refused", status not in (0, 101), f"HTTP {status}")
    sb = find_singbox()
    if not sb:
        skip("the backup route alone: no sing-box binary found")
        return failures
    import live_singbox_probe as lsp

    st, exit_ip = lsp.cdn(sb, p)
    check("the backup route alone (VMess over WebSocket through the relay) exits at the server",
          st == 200 and exit_ip == ip, f"HTTP {st}, exit " + ("= server" if exit_ip == ip else (exit_ip or "unknown")))
    if p.get("traffic_login"):
        st, exit_ip = lsp.cdn(sb, {**p, **p["traffic_login"]})
        check("the -traffic login works on the backup route too", st == 200 and exit_ip == ip, f"HTTP {st}")
    st, _ = lsp.cdn(sb, {**p, "uuid": "00000000-0000-4000-8000-" + os.urandom(6).hex()})
    check("an unknown login gets nothing through the backup route", st == 0, f"HTTP {st}")
    return failures


def _peer_names(ip: str, port: int, sni: str, attempts: int = 3) -> list[str]:
    """DNS names in the certificate the server presents on ip:port for `sni` (verified chain).
    A dropped connection says nothing about the certificate (a campus or ISP middlebox can reset
    one right after the S2 burst), so that is retried; a certificate error is never retried."""
    for attempt in range(attempts):
        try:
            with socket.create_connection((ip, port), timeout=8) as raw:
                with _tls_context().wrap_socket(raw, server_hostname=sni) as s:
                    return [v for k, v in s.getpeercert().get("subjectAltName", ()) if k == "DNS"]
        except (ConnectionError, TimeoutError, ssl.SSLEOFError):
            if attempt == attempts - 1:
                raise
            time.sleep(3)
    return []


def verify_robustness(p: dict, admin_lockout: bool = False) -> list[str]:
    """Phase 7 checklist items that run from outside the VPS: a slow-client flood (S2), the
    certificate names, and (opt-in, it locks this address out of the AdGuard login for a while)
    the AdGuard login lockout."""
    failures: list[str] = []
    ip, domain, pport = p["server_ipv4"], p["domain"], p["portal_port"]

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  [{'PASS' if ok else 'FAIL'}] {label}{(': ' + detail) if detail else ''}")
        if not ok:
            failures.append(label)

    print("\n  --- Robustness and certificates (Phase 7) ---")
    idle: list[socket.socket] = []
    try:
        for _ in range(50):
            idle.append(socket.create_connection((ip, pport), timeout=6))
        t0 = time.time()
        code, _ = https_get(f"https://{domain}:{pport}/", timeout=10)
        took = time.time() - t0
        check("S2: the portal answers within 2 s behind 50 idle connections from this address",
              code == 200 and took < 2.0, f"HTTP {code} in {took:.2f} s with {len(idle)} idle")
    except OSError as e:
        check("S2: the portal answers within 2 s behind 50 idle connections from this address", False, str(e))
    finally:
        for s in idle:
            s.close()

    try:
        names = _peer_names(ip, pport, domain)
        check("portal certificate is valid for the VPN name", domain in names, ", ".join(names))
    except (OSError, ssl.SSLError) as e:
        check("portal certificate is valid for the VPN name", False, str(e))
    d = p.get("dns_domain")
    if d and (p.get("devices") or {}):
        cid = sorted(p["devices"].values())[0]
        try:
            names = _peer_names(ip, 853, f"{cid}.{d}")
            check("Fortress DNS certificate covers the name and *.name (apex + wildcard)",
                  d in names and f"*.{d}" in names, ", ".join(names))
        except (OSError, ssl.SSLError) as e:
            check("Fortress DNS certificate covers the name and *.name (apex + wildcard)", False, str(e))

    if admin_lockout and d and p.get("admin_access", "public") == "public":
        statuses = []
        for _ in range(6):
            body = json.dumps({"name": "probe-" + os.urandom(3).hex(), "password": os.urandom(12).hex()}).encode()
            req = urllib.request.Request(f"https://{d}:8445/control/login", data=body, method="POST",
                                         headers={"Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(req, context=_tls_context(), timeout=8) as r:
                    statuses.append((r.status, r.read()[:120].decode("utf-8", "replace")))
            except urllib.error.HTTPError as e:
                statuses.append((e.code, e.read()[:120].decode("utf-8", "replace")))
        last = statuses[-1]
        check("AdGuard login: wrong passwords refused, the 6th attempt is blocked",
              all(st >= 400 for st, _ in statuses) and ("block" in last[1].lower() or last[0] == 429),
              f"{[st for st, _ in statuses]} last: {last[1].strip()[:80]}")
    elif admin_lockout:
        skip("AdGuard login lockout: the login page is not public on this server")
    return failures


def _skip_name(msg: bytes, i: int) -> int:
    while True:
        n = msg[i]
        if n == 0:
            return i + 1
        if n & 0xC0 == 0xC0:   # compression pointer: two bytes, end of the name
            return i + 2
        i += n + 1


def first_a_record(msg: bytes) -> str:
    """The first IPv4 address in a DNS reply's answer section, or "" (none, or malformed). The
    reply's last bytes are not it: resolvers may append records (EDNS) after the answers."""
    try:
        qd, an = struct.unpack("!HH", msg[4:8])
        i = 12
        for _ in range(qd):
            i = _skip_name(msg, i) + 4
        for _ in range(an):
            i = _skip_name(msg, i)
            rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", msg[i:i + 10])
            i += 10
            if rtype == 1 and rdlen == 4:
                return socket.inet_ntoa(msg[i:i + 4])
            i += rdlen
    except (IndexError, struct.error, OSError):
        pass
    return ""


def _rcode_ip(ans: bytes) -> tuple[str, str]:
    if len(ans) < 12:
        return "short", ""
    rc = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}.get(ans[3] & 0x0F, str(ans[3] & 0x0F))
    return rc, first_a_record(ans)


def dot_query(ip: str, sni: str, qname: str = "example.com", timeout: float = 8.0) -> tuple[str, str]:
    q = build_dns_query(qname)
    try:
        with socket.create_connection((ip, 853), timeout=timeout) as raw:
            with _tls_context().wrap_socket(raw, server_hostname=sni) as s:
                s.sendall(struct.pack("!H", len(q)) + q)
                n = struct.unpack("!H", s.recv(2))[0]
                buf = b""
                while len(buf) < n:
                    chunk = s.recv(n - len(buf))
                    if not chunk:
                        break
                    buf += chunk
                return _rcode_ip(buf)
    except (OSError, ssl.SSLError, struct.error) as e:
        return f"no answer ({type(e).__name__})", ""


def doh_query(ip: str, port: int, host: str, path: str, method: str = "POST", timeout: float = 8.0) -> tuple[int, str, str]:
    """RFC 8484 over HTTP/1.1, connecting to `ip` with SNI/Host `host` (no local DNS needed)."""
    q = build_dns_query("example.com")
    if method == "GET":
        req = f"GET {path}?dns={base64.urlsafe_b64encode(q).decode().rstrip('=')} HTTP/1.1\r\n"
        body = b""
    else:
        req = f"POST {path} HTTP/1.1\r\nContent-Type: application/dns-message\r\nContent-Length: {len(q)}\r\n"
        body = q
    req += f"Host: {host}\r\nAccept: application/dns-message\r\nConnection: close\r\n\r\n"
    try:
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with _tls_context().wrap_socket(raw, server_hostname=host) as s:
                s.sendall(req.encode() + body)
                data = b""
                while True:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    data += chunk
    except (OSError, ssl.SSLError) as e:
        return 0, f"no answer ({type(e).__name__})", ""
    head, _, payload = data.partition(b"\r\n\r\n")
    status = int(head.split(b" ", 2)[1]) if head.startswith(b"HTTP/") else 0
    if b"transfer-encoding: chunked" in head.lower():
        out, rest = b"", payload
        while rest:
            size, _, rest = rest.partition(b"\r\n")
            n = int(size or b"0", 16)
            if not n:
                break
            out, rest = out + rest[:n], rest[n + 2:]
        payload = out
    return (status, *_rcode_ip(payload)) if status == 200 else (status, "", "")


def tls_refused(ip: str, port: int, host: str, max_version: ssl.TLSVersion, ciphers: str) -> bool:
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
    import warnings

    with warnings.catch_warnings():  # TLS 1.1 is offered on purpose, to see it refused
        warnings.simplefilter("ignore", DeprecationWarning)
        c.minimum_version, c.maximum_version = ssl.TLSVersion.MINIMUM_SUPPORTED, max_version
    c.set_ciphers(ciphers)
    try:
        with socket.create_connection((ip, port), timeout=6) as raw:
            with c.wrap_socket(raw, server_hostname=host):
                return False
    except (OSError, ssl.SSLError):
        return True


def find_singbox() -> str:
    if os.environ.get("FORTRESS_SINGBOX") and pathlib.Path(os.environ["FORTRESS_SINGBOX"]).is_file():
        return os.environ["FORTRESS_SINGBOX"]
    for c in (pathlib.Path(os.environ.get("LOCALAPPDATA", "")) / "SovereignFortress" / "staging" / "sing-box.exe",
              pathlib.Path(r"C:\Program Files\SovereignFortress\sing-box.exe"), pathlib.Path("/opt/fortress/bin/sing-box")):
        if c.is_file():
            return str(c)
    return ""


def verify_public_dns(p: dict) -> list[str]:
    """F3 gate, from outside: only registered ClientIDs get answers, over DoT, DoH (8445 and
    443), DoQ and DoH/3; TLS 1.2+ with forward secrecy; login page; plain port 53 closed."""
    failures: list[str] = []
    ip, d = p["server_ipv4"], p["dns_domain"]
    devices = p.get("devices") or {}
    if not devices:
        return ["F3: no registered device in params.json"]
    name, cid = sorted(devices.items())[0]
    bad = "probe-" + os.urandom(8).hex()

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  [{'PASS' if ok else 'FAIL'}] {label}{(': ' + detail) if detail else ''}")
        if not ok:
            failures.append(label)

    print(f"\n  --- Fortress DNS without the VPN ({d}, device '{name}') ---")
    for host in (d, f"{cid}.{d}"):
        try:
            got = socket.gethostbyname(host)
        except OSError as e:
            got = f"not resolved ({e})"
        check(f"DuckDNS answers {host if host == d else '<clientid>.' + d}", got == ip, got)

    def tcp_state(port: int) -> str:
        try:
            with socket.create_connection((ip, port), timeout=6):
                return "open"
        except ConnectionRefusedError:
            return "refused"
        except OSError:
            return "timeout"

    # An unreachable port would make every "gets no answer" check pass for the wrong reason.
    reachable = {port: tcp_state(port) == "open" for port in (853, 8445)}
    if reachable[853]:
        rc, ans = dot_query(ip, f"{cid}.{d}")
        check("DoT 853 with the device ClientID answers", rc == "NOERROR" and bool(ans), f"{rc} {ans}")
        rc, ans = dot_query(ip, f"{bad}.{d}")
        check("DoT 853 with an unknown ClientID gets no answer", rc != "NOERROR", rc)
        rc, ans = dot_query(ip, d)
        check("DoT 853 without a ClientID gets no answer", rc != "NOERROR", rc)
    else:
        check("TCP 853 (DoT) reachable from this network", False,
              f"{tcp_state(853)}: blocked on the way (this Wi-Fi or the Oracle security list); DoT checks not run")

    ports = [(8445, "DoH 8445")] if p.get("admin_access", "public") == "public" else []
    if p.get("doh_on_443"):
        ports.append((443, "DoH 443 (SNI router)"))
    for port, label in ports:
        for method in ("POST", "GET"):
            st, rc, ans = doh_query(ip, port, d, f"/dns-query/{cid}", method)
            check(f"{label} {method} with the device ClientID answers", st == 200 and rc == "NOERROR" and bool(ans), f"HTTP {st} {rc} {ans}")
        st, rc, _ = doh_query(ip, port, d, f"/dns-query/{bad}")
        check(f"{label} with an unknown ClientID gets no answer", not (st == 200 and rc == "NOERROR"), f"HTTP {st} {rc}")
        st, rc, _ = doh_query(ip, port, d, "/dns-query")
        check(f"{label} without a ClientID gets no answer", not (st == 200 and rc == "NOERROR"), f"HTTP {st}")

    for port in [pt for pt in [853] + ([8445] if ports and ports[0][0] == 8445 else []) if reachable[pt]]:
        check(f"TLS 1.1 refused on {port}", tls_refused(ip, port, d, ssl.TLSVersion.TLSv1_1, "ALL:@SECLEVEL=0"))
        check(f"TLS 1.2 without forward secrecy refused on {port}",
              tls_refused(ip, port, d, ssl.TLSVersion.TLSv1_2, "AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA"))
        check(f"TLS 1.2 CBC ciphers refused on {port} (AES-GCM / ChaCha20 only)",
              tls_refused(ip, port, d, ssl.TLSVersion.TLSv1_2, "ECDHE-ECDSA-AES128-SHA:ECDHE-ECDSA-AES256-SHA:ECDHE-ECDSA-AES128-SHA256"))
    if ports and ports[0][0] == 8445:
        st = 0
        try:
            req = urllib.request.Request(f"https://{d}:8445/", method="GET")
            opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=_tls_context()), _NoRedirect())
            loc = ""
            try:
                opener.open(req, timeout=8)
            except urllib.error.HTTPError as e:
                st, loc = e.code, e.headers.get("Location", "")
            check("AdGuard page asks for a login", st in (302, 303, 307) and "login.html" in loc, f"HTTP {st} {loc}")
        except OSError as e:
            check("AdGuard page asks for a login", False, str(e))

    sb = find_singbox()
    if sb:
        import live_singbox_probe as lsp

        rc, ans = lsp.doq(sb, ip, f"{cid}.{d}")
        check("DoQ 853 with the device ClientID answers", rc == "NOERROR" and bool(ans), f"{rc} {ans}")
        if rc == "NOERROR":  # a timeout would make the next check pass for the wrong reason
            rc, _ = lsp.doq(sb, ip, f"{bad}.{d}")
            check("DoQ 853 with an unknown ClientID gets no answer", rc != "NOERROR", rc)
        if ports and ports[0][0] == 8445:
            rc, ans = lsp.doh3(sb, ip, d, cid)
            check("DoH over HTTP/3 (UDP 8445) answers", rc == "NOERROR" and bool(ans), f"{rc} {ans}")
        status = lsp.vless(sb, p)
        check("VLESS-Reality on 443 still connects" + (" (through the SNI router)" if p.get("doh_on_443") else ""),
              status == 204, f"HTTP {status}")
    else:
        skip("DoQ / DoH3 / VLESS-only probes: no sing-box binary found")

    mode = local_vpn_mode()
    if mode in ("full", "traffic"):
        # The tunnel answers every port-53 query itself, so only a VPN-off run can test this.
        skip(f"plain DNS (UDP 53) closed to the internet: this PC's VPN is on ({mode}); run with the VPN off")
        return failures
    def answers_udp53(target: str) -> bool:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(4)
            try:
                s.sendto(build_dns_query("example.com"), (target, 53))
                s.recvfrom(1024)
                return True
            except OSError:
                return False

    # 192.0.2.1 (TEST-NET-1) runs no DNS server. An answer from it means a local DNS filter
    # (YogaDNS, seen live) or the network answers every port-53 query itself, whatever the address.
    if answers_udp53("192.0.2.1"):
        skip("plain DNS (UDP 53) closed to the internet: this PC or its network answers port 53 "
              "for every address (a local DNS filter such as YogaDNS?), so the server cannot be tested from here")
        return failures
    check("plain DNS (UDP 53) is closed to the internet", not answers_udp53(ip))
    return failures


def local_vpn_mode() -> str:
    """Mode of this PC's Windows client (its unelevated status file), or 'off'."""
    status = pathlib.Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "SovereignFortress" / "public" / "status.json"
    try:
        return str(json.loads(status.read_text(encoding="utf-8-sig")).get("mode") or "off")
    except (OSError, ValueError):
        return "off"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # report the redirect instead of following it
        return None


def tls_handshake_ok(host: str, port: int, sni: str, timeout: float = 6.0) -> bool:
    """True if a verified TLS handshake completes (i.e. the path is open)."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with _tls_context().wrap_socket(raw, server_hostname=sni) as tls:
                tls.do_handshake()
                return True
    except (OSError, ssl.SSLError):
        return False


def dns_answer_ipv4(server: str, qname: str, timeout: float = 4.0) -> str:
    q = build_dns_query(qname)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(q, (server, 53))
        ans, _ = s.recvfrom(4096)
    return first_a_record(ans)


def all_txt(msg: bytes) -> list[str]:
    """Every TXT string in a DNS reply's answer section."""
    out: list[str] = []
    try:
        qd, an = struct.unpack("!HH", msg[4:8])
        i = 12
        for _ in range(qd):
            i = _skip_name(msg, i) + 4
        for _ in range(an):
            i = _skip_name(msg, i)
            rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", msg[i:i + 10])
            i += 10
            end = i + rdlen
            while rtype == 16 and i < end:
                out.append(msg[i + 1:i + 1 + msg[i]].decode("ascii", "replace"))
                i += 1 + msg[i]
            i = end
    except (IndexError, struct.error):
        pass
    return out


def nextdns_full_mode_ok(ndata: dict, vps_ip: str) -> tuple[bool, str]:
    """Full mode: test.nextdns.io must be reached from the server, and its name must not have
    been looked up by this PC's own NextDNS. AdGuard may pick anonymous NextDNS
    (dns.nextdns.io) as one of its upstreams: then NextDNS says "ok" for a lookup the server
    sent, with no profile. This PC's own NextDNS (YogaDNS, the app, Windows DoH) carries its
    profile ID."""
    server_upstream = (ndata.get("status") == "ok" and not ndata.get("profile")
                       and ndata.get("client") == vps_ip)
    ok = (ndata.get("status") != "ok" or server_upstream) and ndata.get("srcIP") == vps_ip
    seen = "the server's anonymous upstream" if server_upstream else f"resolver={ndata.get('resolver')}"
    return ok, seen


def network_filters_plain_dns(vps_ip: str, timeout: float = 4.0) -> list[str]:
    """When a direct question to 8.8.8.8 comes back as 0.0.0.0, who answered? Google's
    o-o.myaddr name tells which client subnet reached it. Fortress's path always leaves from the
    server and its AdGuard sends no client subnet; a subnet that is not the server's means the
    question went through this PC's own network, whose filter answered (as with the VPN off).
    Returns those subnets, or [] when that cannot be shown."""
    q = build_dns_query("o-o.myaddr.l.google.com", 16)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(q, ("8.8.8.8", 53))
            ans, _ = s.recvfrom(4096)
        server_net = ipaddress.ip_network(f"{vps_ip}/24", strict=False)
        subnets = [t.split(None, 1)[1] for t in all_txt(ans) if t.startswith("edns0-client-subnet ")]
        nets = [ipaddress.ip_network(n.strip(), strict=False) for n in subnets]
        if nets and not any(n.version == 4 and n.overlaps(server_net) for n in nets):
            return subnets
    except (OSError, ValueError, IndexError):
        pass
    return []


def verify_full_mode_bypasses() -> list[str]:
    """F2: no DNS path around Fortress AdGuard while Full mode is on."""
    failures: list[str] = []
    try:
        ip = dns_answer_ipv4("8.8.8.8", "doubleclick.net")
        ok = ip == "0.0.0.0"
        print(f"  [{'PASS' if ok else 'FAIL'}] Plain DNS to 8.8.8.8 is captured by AdGuard (doubleclick.net -> {ip})")
    except OSError as e:
        ok = False
        print(f"  [FAIL] Plain DNS to 8.8.8.8 got no answer: {e}")
    if not ok:
        failures.append("Hard-coded resolver 8.8.8.8 was not captured by AdGuard")
    for label, host, port, sni in (
        ("DoT to 1.1.1.1:853", "1.1.1.1", 853, "one.one.one.one"),
        ("DoH to dns.google (by name)", "dns.google", 443, "dns.google"),
        ("DoH to 8.8.8.8:443 (by address)", "8.8.8.8", 443, "dns.google"),
    ):
        blocked = not tls_handshake_ok(host, port, sni)
        print(f"  [{'PASS' if blocked else 'FAIL'}] {label} is refused (blocked={blocked})")
        if not blocked:
            failures.append(f"{label} was reachable: DNS could bypass AdGuard")
    return failures


def verify_traffic_dns_matrix(vps_ip: str, baseline: dict | None = None) -> list[str]:
    """F4: every way this PC can resolve names behaves exactly as without the VPN, and what
    works leaves from this PC's OWN connection (never the VPS); nothing is answered by
    Fortress AdGuard. `baseline` = probe_rows() taken with the VPN off on this network."""
    failures: list[str] = []
    baseline = baseline or {}

    def check(label: str, ok: bool, detail: str = "") -> None:
        print(f"  [{'PASS' if ok else 'FAIL'}] {label}{(': ' + detail) if detail else ''}")
        if not ok:
            failures.append(label)

    print("  --- Traffic-mode DNS matrix (each DNS path as without the VPN, from this PC's own connection) ---")
    now = probe_rows(vps_ip)
    for key, label in MATRIX_ROWS:
        seen, before = now.get(key, ""), baseline.get(key)
        if IP_RE.fullmatch(seen or ""):
            check(f"{label}: leaves from this PC's own connection", seen != vps_ip, f"{seen}, VPS is {vps_ip}")
        elif before is not None and not IP_RE.fullmatch(before or ""):
            print(f"  [PASS] {label}: blocked by this network with the VPN off too (same as without it): {seen or 'no answer'}")
        else:
            check(f"{label}: works without the VPN but not in Traffic mode", False,
                  f"now {seen or 'no answer'}, without VPN {before if before is not None else 'not measured'}")
    try:
        ip = dns_answer_ipv4("8.8.8.8", "doubleclick.net")
        if ip == "0.0.0.0" and dns_answer_ipv4("8.8.8.8", "example.com") == "0.0.0.0":
            # A local DNS filter on this PC (YogaDNS with "intercept others" off) answers every
            # direct query with 0.0.0.0, with the VPN off too. Fortress's AdGuard would answer
            # example.com with its real address, so this is not Fortress capturing DNS.
            print("  [PASS] hard-coded 8.8.8.8: a DNS program on this PC answers all direct queries with 0.0.0.0 "
                  "(the same without the VPN), not Fortress")
        elif ip == "0.0.0.0" and (subnets := network_filters_plain_dns(vps_ip)):
            print(f"  [PASS] hard-coded 8.8.8.8: this network filters plain DNS itself (Google sees the question "
                  f"from {', '.join(subnets)}, not the server), so ad names get 0.0.0.0 as without the VPN; not Fortress")
        else:
            check("hard-coded 8.8.8.8 is answered by Google itself, not captured by Fortress", ip not in ("", "0.0.0.0"), ip)
    except OSError as e:
        check("hard-coded 8.8.8.8 answers", False, str(e))
    servers = local_dns_servers()
    if not servers:
        check("this PC's own DNS servers were found", False, "none")
    for srv in servers:  # router / DHCP / campus resolver, through the tunnel's direct rule
        try:
            ip = dns_answer_ipv4(srv, "example.com")
            check(f"this PC's DNS server {srv} (router/DHCP/campus) answers", bool(ip), ip)
        except OSError as e:
            check(f"this PC's DNS server {srv} (router/DHCP/campus) answers", False, f"{type(e).__name__}")
    try:
        sys_ip = socket.gethostbyname("example.com")
        check("system resolver (whatever this PC uses: YogaDNS, DHCP...) answers", bool(sys_ip), sys_ip)
    except OSError as e:
        check("system resolver answers", False, str(e))
    try:
        import secrets as _s

        _, nb = https_get(f"https://{_s.token_hex(4)}.test.nextdns.io", timeout=8)
        nd = json.loads(nb.decode("utf-8"))
        if nd.get("status") == "ok":
            check("NextDNS (in use on this PC) sees this PC's own address", nd.get("client") not in (None, "", vps_ip),
                  str(nd.get("client")))
        else:
            print(f"  [INFO] this PC does not use NextDNS (test.nextdns.io status={nd.get('status')}); that row is not applicable")
    except Exception as e:  # noqa: BLE001
        print(f"  [INFO] test.nextdns.io not reachable ({type(e).__name__}); NextDNS row skipped")
    return failures


def verify_parallel_lookups(clients: int = 5, each: int = 5) -> list[str]:
    """B7 (Phase 7 checklist): several devices querying at once through the VPN. Full mode
    captures plain DNS to any address, so 5 x 5 parallel queries to five different resolver
    addresses stand in for five devices; every one must get an answer (none rate-limited)."""
    from concurrent.futures import ThreadPoolExecutor

    resolvers = ["8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222", "94.140.14.14"][:clients]
    names = ["example.com", "example.net", "example.org", "wikipedia.org", "iana.org"][:each]
    jobs = [(r, n) for r in resolvers for n in names]

    def ask(rn: tuple[str, str]) -> str:
        try:
            return dns_answer_ipv4(*rn)
        except OSError:
            return ""

    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        got = list(pool.map(ask, jobs))
    bad = [f"{r}:{n}" for (r, n), ip in zip(jobs, got, strict=True) if not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ip or "") or ip == "0.0.0.0"]
    ok = not bad
    print(f"  [{'PASS' if ok else 'FAIL'}] B7: {len(jobs)} DNS lookups at once through the VPN all answered"
          + ("" if ok else f" (failed: {', '.join(bad[:5])})"))
    return [] if ok else [f"parallel lookups failed: {', '.join(bad[:5])}"]


def verify_client_mode(p: dict, mode: str, baseline: dict | None = None) -> list[str]:
    failures: list[str] = []
    vps_ip = p["server_ipv4"]

    print(f"\n=== CLIENT LIVE VERIFICATION (expected mode: {mode}) ===")
    status_mode = local_vpn_mode()
    if status_mode != mode:
        print(f"  [FAIL] the Windows client reports mode '{status_mode}'")
        failures.append(f"client mode is {status_mode}, expected {mode}")

    # 1. Public IPv4 Egress
    try:
        pub_ip = public_ipv4()
        if mode in ("full", "traffic"):
            ok_ip = pub_ip == vps_ip   # the exit is the VPS itself, so nothing else carried it
        else:
            ok_ip = (bool(pub_ip) and pub_ip != vps_ip)
        print(f"  [{'PASS' if ok_ip else 'FAIL'}] Public IPv4 egress: {pub_ip} (expected={'VPS ' + vps_ip if mode in ('full', 'traffic') else 'own address != VPS'})")
        if not ok_ip:
            failures.append(f"Public IP mismatch for mode={mode}: got {pub_ip}")
    except Exception as e:
        print(f"  [FAIL] Public IPv4 check error: {e}")
        failures.append(f"Public IPv4 check error: {e}")

    # 2. WebRTC Raw UDP STUN IP Leak Test
    if mode in ("full", "traffic"):
        for stun_host, stun_port in [("stun.l.google.com", 19302), ("stun.cloudflare.com", 3478)]:
            try:
                mapped = stun_mapped_ipv4(stun_host, stun_port)
                ok_stun = mapped == vps_ip
                print(f"  [{'PASS' if ok_stun else 'FAIL'}] Raw UDP STUN ({stun_host}:{stun_port}) mapped IP: {mapped}")
                if not ok_stun:
                    failures.append(f"WebRTC UDP leak on {stun_host}: saw {mapped}, expected {vps_ip}")
            except Exception as e:
                print(f"  [WARN] STUN {stun_host}:{stun_port} probe note: {e}")

        # 3. IPv6. A server without IPv6: every IPv6 connection must fail inside the tunnel. A
        # server with it: IPv6 must work and leave from the server's own IPv6 address only, for
        # TCP (HTTPS) and UDP (STUN, as WebRTC uses it), never from this PC's own.
        server_v6 = str(p.get("server_ipv6") or "") if p.get("ipv6") is True else ""
        try:
            seen6 = ipv6_trace()
        except Exception:
            seen6 = ""
        if not server_v6:
            ok6 = not seen6
            print(f"  [{'PASS' if ok6 else 'FAIL'}] IPv6 refused inside the tunnel (server has no IPv6): "
                  f"{'blocked' if ok6 else 'got through as ' + seen6}")
            if not ok6:
                failures.append("IPv6 connectivity leaked outside tunnel!")
        else:
            ok6 = seen6 == server_v6
            print(f"  [{'PASS' if ok6 else 'FAIL'}] IPv6 through the tunnel (HTTPS): leaves as "
                  f"{'the server' if ok6 else (seen6 or 'nothing (no IPv6)')}")
            if not ok6:
                failures.append(f"IPv6 egress is {seen6 or 'missing'}, expected the server's IPv6")
            try:
                stun6 = socket.getaddrinfo("stun.l.google.com", 19302, socket.AF_INET6, socket.SOCK_DGRAM)[0][4][0]
                mapped6 = stun_mapped_ipv6(stun6, 19302)
                ok_s6 = mapped6 == server_v6
                print(f"  [{'PASS' if ok_s6 else 'FAIL'}] IPv6 UDP STUN (WebRTC) mapped address: "
                      f"{'the server' if ok_s6 else mapped6}")
                if not ok_s6:
                    failures.append(f"IPv6 WebRTC/UDP leak: STUN saw {mapped6}")
            except Exception as e:
                print(f"  [FAIL] IPv6 UDP STUN probe: {type(e).__name__}")
                failures.append("IPv6 UDP STUN probe failed")

    # 4. Mode-specific DNS behavior
    import secrets
    uncached_nextdns_url = f"https://{secrets.token_hex(4)}.test.nextdns.io"
    if mode == "full":
        # Check adblock sinkhole via TUN resolver (172.19.0.2:53) AND OS resolver
        try:
            q_ad = build_dns_query("doubleclick.net")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as ds:
                ds.settimeout(4)
                ds.sendto(q_ad, ("172.19.0.2", 53))
                d_ans, _ = ds.recvfrom(4096)
            last4 = [int(x) for x in first_a_record(d_ans).split(".")] if first_a_record(d_ans) else []
            os_blocked = False
            try:
                ad_ip = socket.gethostbyname("doubleclick.net")
                os_blocked = ad_ip in ("0.0.0.0", "127.0.0.1")
            except socket.gaierror:
                ad_ip = "blocked(gaierror)"
                os_blocked = True
            ok_ad = (last4 == [0, 0, 0, 0] and os_blocked)
            print(f"  [{'PASS' if ok_ad else 'FAIL'}] Mode A AdGuard sinkhole (172.19.0.2->0.0.0.0={last4==[0,0,0,0]}, OS={ad_ip})")
            if not ok_ad:
                failures.append(f"AdGuard did not sinkhole doubleclick.net cleanly (wire={last4}, os={ad_ip})")
        except Exception as e:
            print(f"  [FAIL] Mode A DNS lookup failed: {e}")
            failures.append(f"Mode A DNS lookup failed: {e}")

        failures.extend(verify_full_mode_bypasses())
        failures.extend(verify_parallel_lookups())

        try:
            _, nb = https_get(uncached_nextdns_url, timeout=8)
            ndata = json.loads(nb.decode("utf-8"))
            ok_no_nd, seen = nextdns_full_mode_ok(ndata, vps_ip)
            print(f"  [{'PASS' if ok_no_nd else 'FAIL'}] Mode A NextDNS check (status={ndata.get('status')}, srcIP={ndata.get('srcIP')}, {seen})")
            if not ok_no_nd:
                failures.append(f"Mode A NextDNS/srcIP check failed: {ndata}")
        except Exception as e:
            print(f"  [WARN] test.nextdns.io check err: {e}")

    elif mode == "traffic":
        failures.extend(verify_traffic_dns_matrix(vps_ip, baseline))

    elif mode == "dns-only":
        # F5: no VPN, and this PC's own resolver answers from Fortress AdGuard (through the loopback forwarder).
        def check(label: str, ok: bool, detail: str = "") -> None:
            print(f"  [{'PASS' if ok else 'FAIL'}] {label}{(': ' + detail) if detail else ''}")
            if not ok:
                failures.append(label)

        try:
            ad = socket.gethostbyname("doubleclick.net")
        except socket.gaierror:
            ad = "blocked(gaierror)"
        check("system resolver blocks a known ad domain (Fortress AdGuard answers)", ad in ("0.0.0.0", "blocked(gaierror)"), ad)
        try:
            check("system resolver resolves example.com", bool(socket.gethostbyname("example.com")))
        except OSError as e:
            check("system resolver resolves example.com", False, str(e))
        try:
            tun = subprocess.run(["powershell", "-NoProfile", "-Command",
                                  "(Get-NetAdapter -Name fortress0 -ErrorAction SilentlyContinue).Status"],
                                 capture_output=True, text=True, timeout=60).stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            tun = "unknown"
        check("no VPN adapter (fortress0) while DNS-only is on", tun == "", tun or "absent")

    return failures


def main() -> int:
    ap = argparse.ArgumentParser(description="Sovereign Fortress v2 Live Verification")
    ap.add_argument("--params", default=str(DEFAULT_PARAMS))
    ap.add_argument("--phase", choices=["server", "client", "baseline"], required=True)
    ap.add_argument("--mode", choices=["full", "traffic", "dns-only", "off"], default="full")
    ap.add_argument("--baseline", default="",
                    help="Traffic matrix: JSON from '--phase baseline' taken with the VPN off (read, or written by that phase)")
    ap.add_argument("--admin-lockout", action="store_true",
                    help="Also check the AdGuard login lockout (blocks this address from the login page for a while)")
    args = ap.parse_args()

    p = json.loads(pathlib.Path(args.params).read_text(encoding="utf-8"))
    if args.phase == "baseline":
        rows = probe_rows(p["server_ipv4"], majority=True)
        print(f"Baseline with the VPN off: {rows}")
        if args.baseline:
            pathlib.Path(args.baseline).write_text(json.dumps(rows), encoding="utf-8")
        return 0
    if args.phase == "server":
        fails = verify_server(p, args.admin_lockout)
    else:
        base = json.loads(pathlib.Path(args.baseline).read_text(encoding="utf-8")) if args.baseline else None
        fails = verify_client_mode(p, args.mode, base)

    if fails:
        print("\nVERIFICATION FAILED:")
        for f in fails:
            print(f"  - {f}")
        return 1
    if SKIPPED:
        print(f"\nALL LIVE CHECKS PASSED, {len(SKIPPED)} SKIPPED (each [SKIP] line above says why):")
        for s in SKIPPED:
            print(f"  - {s}")
        return 0
    print("\nALL LIVE CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
