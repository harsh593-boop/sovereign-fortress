#!/usr/bin/env python3
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
"""F3 lab helper (used by tests/lab_f3.sh, Linux as root, inside a throwaway network namespace).

  render <repo> <ram dir> <public|off>   render the real server configs with test certificates
  probe <dns ca.pem> <variant>           check what the rendered AdGuard + nginx actually do

Names and addresses are documentation values only (example-dns.duckdns.org, 192.0.2.10).
"""
from __future__ import annotations

import base64
import importlib.util
import json
import os
import pathlib
import socket
import ssl
import struct
import sys

VNIC, VIP, D = "192.0.2.10", "10.255.255.53", "example-dns.duckdns.org"
CID = "pc-0123456789abcdef"
ADMIN_USER, ADMIN_PW = "fortress-lab", "lab-" + "admin-password-0001"
_ok = True


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def render(repo: pathlib.Path, ram: pathlib.Path, variant: str) -> None:
    tests = _load("offline_suite", repo / "tests" / "test_offline_suite.py")
    fv = _load("fortress_vault_lab", repo / "server" / "fortress-vault.py")
    fv.RAM_DIR, fv.TEMPLATE_DIR, fv.pwd = ram, repo / "server", None  # no service accounts in the lab
    (ram / "tls" / "dns").mkdir(parents=True, exist_ok=True)
    tests._make_test_cert(ram / "tls", ("example-portal.duckdns.org",))
    tests._make_test_cert(ram / "tls" / "dns", (D, f"*.{D}"))
    sec = {**tests.MOCK_PARAMS, "dns_vip": VIP, "vnic_ip": VNIC, "wstunnel_path_prefix": "x" * 24,
           "upstreams": list(fv.DEFAULT_UPSTREAMS), "adguard_admin_user": ADMIN_USER,
           "adguard_admin_bcrypt": fv.bcrypt_hash(ADMIN_PW)}
    if variant != "off":
        sec.update({"dns_domain": D, "devices": {"pc": CID}})
    fv.render_configs(sec)
    print(f"rendered ({variant}); nginx.conf: {(ram / 'nginx' / 'nginx.conf').exists()}")


# --------------------------------------------------------------------------- probes

def check(name: str, ok: bool, detail="") -> None:
    global _ok
    _ok &= bool(ok)
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}{': ' + str(detail) if detail != '' else ''}", flush=True)


def query(name: str = "allowed.test") -> bytes:
    q = os.urandom(2) + struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0)
    return q + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00" + struct.pack("!HH", 1, 1)


def first_a(m: bytes) -> str | None:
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
    return None


def parse(a: bytes) -> tuple:
    if len(a) < 12:
        return "short", None
    return ({0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}.get(a[3] & 0x0F, str(a[3] & 0x0F)),
            first_a(a))


def udp(dst: str, src: str) -> tuple:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((src, 0))
    s.settimeout(4)
    s.sendto(query(), (dst, 53))
    try:
        return parse(s.recvfrom(2048)[0])
    except socket.timeout:
        return "timeout", None
    finally:
        s.close()


def tls_sock(ca: str, dst: str, port: int, src: str, sni: str, ctx: ssl.SSLContext | None = None):
    ctx = ctx or ssl.create_default_context(cafile=ca)
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.bind((src, 0))  # explicit source: the VPS address is the "internet" here
    raw.settimeout(6)
    raw.connect((dst, port))
    return ctx.wrap_socket(raw, server_hostname=sni)


def dot(ca: str, sni: str) -> tuple:
    try:
        s = tls_sock(ca, VNIC, 853, VNIC, sni)
    except (OSError, ssl.SSLError) as e:
        return f"tls error {e}", None
    q = query()
    try:
        s.sendall(struct.pack("!H", len(q)) + q)
        n = struct.unpack("!H", s.recv(2))[0]
        buf = b""
        while len(buf) < n:
            buf += s.recv(n - len(buf))
        return parse(buf)
    except (OSError, struct.error) as e:
        return f"closed ({type(e).__name__})", None
    finally:
        s.close()


def http(ca: str, dst: str, port: int, src: str, method: str, path: str, body: bytes = b"",
         headers: dict | None = None) -> tuple:
    s = tls_sock(ca, dst, port, src, D)
    h = {"Host": D, "Connection": "close", **(headers or {})}
    if method == "POST":
        h.update({"Content-Type": "application/json" if path.startswith("/control") else "application/dns-message",
                  "Content-Length": str(len(body))})
    s.sendall((f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n").encode() + body)
    data = b""
    while True:
        try:
            chunk = s.recv(65536)
        except OSError:
            break
        if not chunk:
            break
        data += chunk
    s.close()
    head, _, payload = data.partition(b"\r\n\r\n")
    lines = head.decode(errors="replace").split("\r\n")
    status = int(lines[0].split()[1]) if lines and len(lines[0].split()) > 1 else 0
    hdrs = {ln.split(":", 1)[0].lower(): ln.split(":", 1)[1].strip() for ln in lines[1:] if ":" in ln}
    if hdrs.get("transfer-encoding") == "chunked":
        out, rest = b"", payload
        while rest:
            size_s, _, rest = rest.partition(b"\r\n")
            size = int(size_s or b"0", 16)
            if size == 0:
                break
            out, rest = out + rest[:size], rest[size + 2:]
        payload = out
    return status, hdrs, payload


def doh(ca: str, port: int, path: str, method: str = "GET", headers: dict | None = None) -> tuple:
    q = query()
    if method == "GET":
        st, _, body = http(ca, VNIC, port, VNIC, "GET", f"{path}?dns={base64.urlsafe_b64encode(q).decode().rstrip('=')}",
                           headers=headers)
    else:
        st, _, body = http(ca, VNIC, port, VNIC, "POST", path, q, headers=headers)
    return st, (parse(body) if st == 200 else (None, None))


def answered(st_r: tuple) -> bool:
    st, r = st_r
    return st == 200 and r[0] == "NOERROR"


def probe(ca: str, variant: str) -> int:
    print("== plain DNS")
    check("127.0.0.1 is answered without a ClientID", udp("127.0.0.1", "127.0.0.1") == ("NOERROR", "198.51.100.7"))
    check("the DNS VIP is answered (tunnel path)", udp(VIP, VIP) == ("NOERROR", "198.51.100.7"))
    if variant == "off":
        try:
            tls_sock(ca, VNIC, 853, VNIC, D).close()
            check("public DNS off: nothing on the VPS address", False, "853 answered")
        except OSError:
            check("public DNS off: nothing on the VPS address", True)
        return 0 if _ok else 1
    r = udp(VNIC, VNIC)
    check("plain DNS from the VPS address gets no answer (allowlist)", r[0] in ("REFUSED", "timeout"), r)

    print("== DoT on the VPS address (ClientID in the SNI)")
    check("known ClientID -> NOERROR", dot(ca, f"{CID}.{D}") == ("NOERROR", "198.51.100.7"))
    check("unknown ClientID -> no answer", dot(ca, f"pc-ffffffffffffffff.{D}")[0] != "NOERROR")
    check("no ClientID -> no answer", dot(ca, D)[0] != "NOERROR")

    for port, label in ((8445, "DoH on 8445"), (443, "DoH on 443 through nginx (source 127.0.0.2)")):
        print(f"== {label}")
        for m in ("GET", "POST"):
            r = doh(ca, port, f"/dns-query/{CID}", m)
            check(f"{m} known ClientID -> answer", answered(r), r)
            r = doh(ca, port, "/dns-query/pc-ffffffffffffffff", m)
            check(f"{m} unknown ClientID -> no answer", not answered(r), r)
        check("no ClientID in the path -> no answer", not answered(doh(ca, port, "/dns-query")))
    spoof = {"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1"}
    for path in ("/dns-query", "/dns-query/pc-ffffffffffffffff"):
        r = doh(ca, 443, path, headers=spoof)
        check(f"forged X-Forwarded-For: 127.0.0.1 via 443 on {path} -> no answer", not answered(r), r)

    print("== nginx: every other SNI goes to Reality (stand-in on 127.0.0.1:4443)")
    from cryptography import x509

    insecure = ssl.create_default_context()
    insecure.check_hostname, insecure.verify_mode = False, ssl.CERT_NONE
    for sni, want in (("www.example.com", "example-portal"), (f"{CID}.{D}", "example-dns")):
        s = tls_sock(ca, VNIC, 443, VNIC, sni, insecure)
        cn = x509.load_der_x509_certificate(s.getpeercert(binary_form=True)).subject.rfc4514_string()
        s.close()
        check(f"SNI {sni} -> {want}", want in cn, cn)

    print("== TLS: 1.2+ and forward secrecy only")
    for label, mx, ciphers in (("TLS 1.1", ssl.TLSVersion.TLSv1_1, "ALL:@SECLEVEL=0"),
                               ("TLS 1.2 without forward secrecy", ssl.TLSVersion.TLSv1_2,
                                "AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA"),
                               ("TLS 1.2 CBC (override_tls_ciphers)", ssl.TLSVersion.TLSv1_2,
                                "ECDHE-ECDSA-AES128-SHA:ECDHE-ECDSA-AES256-SHA:ECDHE-ECDSA-AES128-SHA256")):
        for port in (8445, 853):
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
            c.minimum_version, c.maximum_version = ssl.TLSVersion.MINIMUM_SUPPORTED, mx
            c.set_ciphers(ciphers)
            try:
                t = tls_sock(ca, VNIC, port, VNIC, D, c)
                got = f"accepted {t.version()} {t.cipher()[0]}"
                t.close()
            except (OSError, ssl.SSLError) as e:
                got = f"refused ({type(e).__name__})"
            check(f"{label} refused on {port}", got.startswith("refused"), got)
    for port in (8445, 853):  # what older devices use must still work
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
        c.maximum_version = ssl.TLSVersion.TLSv1_2
        c.set_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305")
        try:
            t = tls_sock(ca, VNIC, port, VNIC, D, c)
            got = f"accepted {t.version()} {t.cipher()[0]}"
            t.close()
        except (OSError, ssl.SSLError) as e:
            got = f"refused ({type(e).__name__})"
        check(f"TLS 1.2 with ECDHE + AEAD still works on {port}", got.startswith("accepted"), got)

    print("== admin login")
    st, h, _ = http(ca, VNIC, 8445, VNIC, "GET", "/")
    check("/ redirects to the login page", st in (302, 303, 307) and "login.html" in h.get("location", ""), (st, h.get("location")))
    codes = []
    for i in range(6):
        body = json.dumps({"name": ADMIN_USER, "password": "wrong-password" if i < 5 else ADMIN_PW}).encode()
        codes.append(http(ca, VNIC, 8445, VNIC, "POST", "/control/login", body)[0])
    check("5 wrong passwords, then even the right one is blocked", all(c != 200 for c in codes), codes)
    body = json.dumps({"name": ADMIN_USER, "password": ADMIN_PW}).encode()
    check("right password from another address -> 200", http(ca, VIP, 8445, VIP, "POST", "/control/login", body)[0] == 200)
    print("ALL PASS" if _ok else "SOME FAILED")
    return 0 if _ok else 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["render"]:
        render(pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3]), sys.argv[4])
    elif sys.argv[1:2] == ["probe"]:
        sys.exit(probe(sys.argv[2], sys.argv[3]))
    else:
        sys.exit(__doc__)
