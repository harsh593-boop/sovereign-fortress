#!/usr/bin/env python3
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
"""Live probes that need a QUIC or Reality client, done with the pinned sing-box binary run as
an ordinary user process: no TUN, no route or DNS change on this machine. Used by
tests/verify_live.py (F3 gate):

  doq    DNS over QUIC to <server>:853 with a ClientID in the SNI
  doh3   DNS over HTTPS/3 to <server>:8445/dns-query/<ClientID>
  vless  VLESS-Reality on TCP 443 alone (through the nginx SNI router when DoH is on 443)
  ss2022 SS-2022 on TCP 10443 alone with a device's "PSK:userkey" login (P8)
  plain_dns_through  plain DNS through VLESS with a given login: AdGuard for a device login,
         the resolver itself for its "-traffic" login (P8, F4 tunnel variant)
  cdn    the F6 backup route alone (VMess over WebSocket through the CDN relay), with the very
         outbound the portal hands out; returns the HTTP status and the exit address
  anytls the post-quantum TCP route alone (AnyTLS on 443), the same way; and with a client that
         offers only classical X25519, which the server must refuse
  quic   Hysteria 2 or TUIC alone, with the key exchange read on the wire (tests/quic_kex_probe.py)
"""
from __future__ import annotations

import json
import os
import socket
import ssl
import struct
import subprocess
import tempfile
import time
import urllib.request


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _query(name: str) -> bytes:
    q = os.urandom(2) + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0)
    return q + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00" + struct.pack("!HH", 1, 1)


def _first_a(m: bytes) -> str:
    """First IPv4 address in the answer section (records such as EDNS may follow it)."""
    def skip(i: int) -> int:
        while m[i] and m[i] & 0xC0 != 0xC0:
            i += m[i] + 1
        return i + (2 if m[i] else 1)
    try:
        i = 12
        for _ in range(struct.unpack("!H", m[4:6])[0]):
            i = skip(i) + 4
        for _ in range(struct.unpack("!H", m[6:8])[0]):
            i = skip(i)
            rtype, _, _, rdlen = struct.unpack("!HHIH", m[i:i + 10])
            i += 10
            if rtype == 1 and rdlen == 4:
                return socket.inet_ntoa(m[i:i + 4])
            i += rdlen
    except (IndexError, struct.error):
        pass
    return ""


def _rcode_and_ip(a: bytes) -> tuple[str, str]:
    if len(a) < 12:
        return "short", ""
    rc = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}.get(a[3] & 0x0F, str(a[3] & 0x0F))
    return rc, _first_a(a)


class _SingBox:
    def __init__(self, singbox: str, cfg: dict) -> None:
        self.singbox, self.cfg = singbox, cfg

    def __enter__(self):
        self.dir = tempfile.TemporaryDirectory()
        path = os.path.join(self.dir.name, "probe.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.cfg, f)
        chk = subprocess.run([self.singbox, "check", "-c", path], capture_output=True, text=True, timeout=60)
        if chk.returncode != 0:
            self.dir.cleanup()
            raise RuntimeError("sing-box check failed: " + (chk.stderr or chk.stdout)[-300:])
        self.proc = subprocess.Popen([self.singbox, "run", "-c", path], stdout=subprocess.DEVNULL,
                                     stderr=subprocess.PIPE, text=True)
        time.sleep(1.5)
        return self

    def __exit__(self, *exc) -> None:
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.dir.cleanup()  # the config may hold client keys


def _dns_via(singbox: str, server: dict, name: str = "example.com", extra_outbounds: list | None = None) -> tuple[str, str]:
    port = _free_port()
    cfg = {"log": {"level": "error"},
           "dns": {"servers": [{"tag": "probe", **server}], "final": "probe", "strategy": "ipv4_only"},
           "inbounds": [{"type": "direct", "tag": "dns-in", "listen": "127.0.0.1", "listen_port": port, "network": "udp"}],
           "route": {"rules": [{"inbound": ["dns-in"], "action": "hijack-dns"}]}}
    if extra_outbounds:
        cfg["outbounds"] = [*extra_outbounds, {"type": "direct", "tag": "direct"}]
        cfg["route"]["final"] = "direct"
    with _SingBox(singbox, cfg):
        for _ in range(4):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(8)
                try:
                    s.sendto(_query(name), ("127.0.0.1", port))
                    return _rcode_and_ip(s.recvfrom(2048)[0])
                except OSError:
                    time.sleep(1)
    return "timeout", ""


def doq(singbox: str, server_ip: str, sni: str) -> tuple[str, str]:
    return _dns_via(singbox, {"type": "quic", "server": server_ip, "server_port": 853,
                              "tls": {"enabled": True, "server_name": sni}})


def doh3(singbox: str, server_ip: str, host: str, client_id: str) -> tuple[str, str]:
    return _dns_via(singbox, {"type": "h3", "server": server_ip, "server_port": 8445, "path": f"/dns-query/{client_id}",
                              "tls": {"enabled": True, "server_name": host}})


def _vless_outbound(p: dict, uuid: str = "") -> dict:
    return {"type": "vless", "tag": "vless-reality", "server": p["server_ipv4"], "server_port": 443,
            "uuid": uuid or p["uuid"], "flow": "xtls-rprx-vision",
            "tls": {"enabled": True, "server_name": p["reality_sni"],
                    "utls": {"enabled": True, "fingerprint": "chrome"},
                    "reality": {"enabled": True, "public_key": p["reality_public_key"],
                                "short_id": p["reality_short_id"]}}}


def vless(singbox: str, p: dict, url: str = "https://www.gstatic.com/generate_204") -> int:
    """HTTP status of `url` fetched through VLESS-Reality on <server>:443 alone."""
    return _fetch_through(singbox, _vless_outbound(p), url)


def ss2022(singbox: str, p: dict, url: str = "https://www.gstatic.com/generate_204") -> int:
    """P8: HTTP status of `url` through SS-2022 alone, with this device's "PSK:userkey" login."""
    return _fetch_through(singbox, {"type": "shadowsocks", "tag": "ss", "server": p["server_ipv4"], "server_port": 10443,
                                    "method": "2022-blake3-aes-256-gcm", "password": p["ss2022_password"]}, url)


def plain_dns_through(singbox: str, p: dict, uuid: str, resolver: str = "1.1.1.1",
                      name: str = "doubleclick.net") -> tuple[str, str]:
    """P8/F4: plain DNS to `resolver`, sent through VLESS with login `uuid`. The server answers a
    device login's DNS from AdGuard (an ad domain gets 0.0.0.0); a "-traffic" login's goes out
    to `resolver` itself (a real address)."""
    vl = _vless_outbound(p, uuid)
    return _dns_via(singbox, {"type": "udp", "server": resolver, "server_port": 53, "detour": "vless-reality"},
                    name, extra_outbounds=[vl])


def _portal():
    import importlib.util
    import pathlib

    spec = importlib.util.spec_from_file_location(
        "fortress_portal_probe", pathlib.Path(__file__).resolve().parent.parent / "server" / "fortress-portal.py")
    portal = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(portal)
    return portal


def _status_and_exit_ip(singbox: str, outbound: dict, url: str) -> tuple[int, str]:
    status, body = _fetch_body_through(singbox, outbound, url)
    ip = next((ln[3:] for ln in body.decode("utf-8", "replace").splitlines() if ln.startswith("ip=")), "")
    return status, ip


def cdn(singbox: str, p: dict, url: str = "https://cloudflare.com/cdn-cgi/trace") -> tuple[int, str]:
    """F6: (HTTP status, exit IPv4) of `url` fetched through the backup route alone. The outbound
    comes from the portal's own cdn_outbound, so this tests exactly what clients get."""
    return _status_and_exit_ip(singbox, _portal().cdn_outbound(p), url)


def anytls(singbox: str, p: dict, url: str = "https://cloudflare.com/cdn-cgi/trace", classical: bool = False) -> tuple[int, str]:
    """(HTTP status, exit IPv4) of `url` through the post-quantum TCP route (AnyTLS on 443) alone,
    with the very outbound the portal hands out. classical=True offers only X25519, which the
    server must refuse."""
    out = _portal().anytls_outbound(p)
    if classical:
        out = {**out, "tls": {**out["tls"], "curve_preferences": ["X25519"]}}
    return _status_and_exit_ip(singbox, out, url)


def quic(singbox: str, p: dict, tag: str, classical: bool = False,
         url: str = "https://www.gstatic.com/generate_204") -> tuple[int, list, str]:
    """(HTTP status, key-share groups the client offered, group the server picked) of `url`
    through one QUIC protocol alone ("hy2-std" or "tuic-v5"), with the portal's own outbound,
    read on the wire by a local relay (tests/quic_kex_probe.py). classical=True offers only
    X25519."""
    import socket as _s
    from quic_kex_probe import QuicKexRelay

    out = next(o for o in _portal().build_singbox_client_config(p, "full")["outbounds"] if o["tag"] == tag)
    relay = QuicKexRelay((_s.gethostbyname(out["server"]), out["server_port"])).start()
    out = {**out, "server": "127.0.0.1", "server_port": relay.port}
    if classical:
        out["tls"] = {**out["tls"], "curve_preferences": ["X25519"]}
    try:
        status = _fetch_through(singbox, out, url)
    finally:
        relay.stop()
    return status, relay.client_groups, relay.server_group


def _fetch_through(singbox: str, outbound: dict, url: str) -> int:
    return _fetch_body_through(singbox, outbound, url)[0]


def _fetch_body_through(singbox: str, outbound: dict, url: str) -> tuple[int, bytes]:
    port = _free_port()
    cfg = {"log": {"level": "error"},
           "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": port}],
           "outbounds": [outbound],
           "route": {"final": outbound["tag"]}}
    if outbound.get("domain_resolver") == _portal().CDN_DNS_TAG:
        # The backup route finds the CDN over the clients' own post-quantum DoH resolver.
        cfg["dns"] = {"servers": [_portal().CDN_DNS_SERVER]}
    with _SingBox(singbox, cfg):
        proxy = urllib.request.ProxyHandler({"https": f"http://127.0.0.1:{port}", "http": f"http://127.0.0.1:{port}"})
        try:
            import certifi
            ctx = ssl.create_default_context(cafile=certifi.where())
        except ImportError:
            ctx = ssl.create_default_context()
        opener = urllib.request.build_opener(proxy, urllib.request.HTTPSHandler(context=ctx))
        for _ in range(3):
            try:
                with opener.open(url, timeout=15) as r:
                    return r.status, r.read()
            except OSError:
                time.sleep(2)
    return 0, b""
