#!/usr/bin/env python3
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
"""
Fast deterministic offline validation suite for Sovereign Fortress v2.
Checks privacy gate, syntax of Python/PowerShell, vault crypto, portal rendering,
and sing-box v1.14.3 schema checks against local/staged binary.
"""

from __future__ import annotations

import argparse
import contextlib
import html
import importlib.util
import io
import json
import datetime
import functools
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import os
import pathlib
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
# The test host's own IPv6 must not decide what is rendered: no IPv6 unless a test says so.
os.environ.setdefault("FORTRESS_SERVER_IPV6", "")


def _load_mod(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if hasattr(mod, "lookup_cdn_ipv4"):
        # F6: the server looks the CDN up; offline, that lookup answers a documentation address.
        mod.real_lookup_cdn_ipv4 = mod.lookup_cdn_ipv4
        mod.lookup_cdn_ipv4 = lambda host, server_ipv4="": [CDN_IPV4]
    return mod


def _skip_unless_ci(case: unittest.TestCase, why: str) -> None:
    """P7: locally a missing binary skips the check; in CI (FORTRESS_CI=1) it fails, so the
    sing-box and AdGuard checks can never be skipped silently there."""
    if os.environ.get("FORTRESS_CI") == "1":
        case.fail(f"required in CI: {why}")
    case.skipTest(why)


def _windows_powershell() -> str:
    """Windows PowerShell, for the tests that run the Windows client's own code. Where it does not
    exist (Linux CI has only pwsh, which lacks the Windows cmdlets) the test is skipped, never
    errored. Every such test calls this; test_windows_powershell_calls_skip_safely enforces it."""
    exe = shutil.which("powershell")
    if not exe:
        raise unittest.SkipTest("Windows PowerShell is not on this machine")
    return exe


def _find_singbox() -> str | None:
    if os.environ.get("FORTRESS_SINGBOX"):   # P12: CI points this at the pinned binary
        return os.environ["FORTRESS_SINGBOX"]
    candidates = [
        pathlib.Path(os.environ.get("LOCALAPPDATA", "")) / "SovereignFortress" / "staging" / "sing-box.exe",
        pathlib.Path(r"C:\Program Files\SovereignFortress\sing-box.exe"),
        pathlib.Path(r"C:\Program Files\sing-box\sing-box.exe"),
        pathlib.Path("/opt/fortress/bin/sing-box"),
        pathlib.Path("/usr/bin/sing-box"),
    ]
    for c in candidates:
        if c.is_file():
            return str(c)
    return None


MOCK_PARAMS = {
    "version": 2,
    "server_ipv4": "203.0.113.10",
    "domain": "example-portal.duckdns.org",
    "reality_sni": "gateway.icloud.com",
    "nextdns_id": "abcdef",
    "uuid": "11111111-2222-4333-8444-555555555555",
    "reality_private_key": "A" * 43,
    "reality_public_key": "B" * 43,
    "reality_short_id": "0123456789abcdef",
    "hy2_password": "test_hy2_password",
    "salamander_password": "test_sal_password",
    "tuic_password": "test_tuic_password",
    "ss2022_password": "A" * 43 + "=",
    "wg_server_private_key": "C" * 43 + "=",
    "wg_server_public_key": "D" * 43 + "=",
    "wg_client_private_key": "E" * 43 + "=",
    "wg_client_public_key": "F" * 43 + "=",
    "wg_client_ip": "10.8.0.2/24",
    "sub_token": "ft_sec_" + "0000111122223333" + "4444555566667777",
    "doh_token": "doh_" + "001122334455" + "66778899aabb",
    "portal_port": 8443,
    "doh_port": 8445,
    "wstunnel_port": 8080,
}
# The first route rule of every client profile (see fortress-portal.py).
IPV6_REFUSED_AT_ONCE = {"type": "logical", "mode": "and",
                        "rules": [{"ip_version": 6}, {"port": [53, 853], "invert": True}], "action": "reject"}


def _make_test_cert(d: pathlib.Path, names: tuple[str, ...] = ("localhost",)) -> tuple[pathlib.Path, pathlib.Path]:
    """Throwaway self-signed ECDSA certificate written to a temp dir (never to the repo)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
    now = datetime.datetime.now(datetime.timezone.utc)
    san = [x509.DNSName(n) for n in names] + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                          data_encipherment=False, key_agreement=False, key_cert_sign=True,
                          crl_sign=False, encipher_only=False, decipher_only=False),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = d / "fullchain.pem", d / "privkey.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return cert_path, key_path


class OfflineSuiteTests(unittest.TestCase):
    def test_privacy_gate(self) -> None:
        res = subprocess.run(
            [sys.executable, str(ROOT / "tools" / "check_repo_privacy.py")],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_python_compile_all(self) -> None:
        for py in ROOT.rglob("*.py"):
            if ".git" in py.parts:
                continue
            res = subprocess.run([sys.executable, "-m", "py_compile", str(py)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"{py}: {res.stderr}")

    def test_powershell_ast_syntax(self) -> None:
        # P7: every .ps1 in the repository, with Windows PowerShell or pwsh (Linux CI).
        shell = "powershell" if os.name == "nt" else shutil.which("pwsh")
        if not shell:
            _skip_unless_ci(self, "no PowerShell (pwsh) for the parser check")
        files = sorted(ROOT.glob("client/**/*.ps1"))
        self.assertGreaterEqual(len(files), 1)   # the client; hooks are the owner's own files now
        for ps1 in files:
            cmd = (
                "$errs=$null; $null=[System.Management.Automation.Language.Parser]::ParseFile("
                f"'{ps1}', [ref]$null, [ref]$errs); "
                "if ($errs.Count -gt 0) { $errs | ForEach-Object { Write-Error $_.Message }; exit 1 }"
            )
            res = subprocess.run([shell, "-NoProfile", "-Command", cmd], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"{ps1.name}: {res.stdout}{res.stderr}")

    def test_windows_powershell_calls_skip_safely(self) -> None:
        # Two CI runs failed because a test started "powershell" on Linux, where it does not exist.
        # Every test that runs Windows PowerShell must get it from _windows_powershell(), which skips.
        src = pathlib.Path(__file__).read_text(encoding="utf-8")
        bad = [n for n, line in enumerate(src.splitlines(), 1)
               if re.search(r"""\[\s*["']powershell(\.exe)?["']""", line, re.I) and "assert" not in line]
        self.assertEqual(bad, [], f"start Windows PowerShell via _windows_powershell() (lines {bad})")

    def test_vault_seal_unseal_roundtrip(self) -> None:
        vault = _load_mod("fortress_vault", ROOT / "server" / "fortress-vault.py")
        with tempfile.TemporaryDirectory() as td:
            vp = pathlib.Path(td) / "vault.enc"
            bundle = {"secrets": MOCK_PARAMS, "tls_files": {"tls/fullchain.pem": "dGVzdA=="}}
            vault.seal_vault(bundle, "CorrectHorseBatteryStaple!", vp)
            restored = vault.unseal_vault("CorrectHorseBatteryStaple!", vp)
            self.assertEqual(restored["secrets"]["uuid"], MOCK_PARAMS["uuid"])
            from cryptography.exceptions import InvalidTag
            with self.assertRaises(InvalidTag):   # wrong passphrase: the AES-GCM tag fails
                vault.unseal_vault("WrongPassword!", vp)

    def test_vault_argon2id_and_old_vaults(self) -> None:
        """New seals use Argon2id (v3); a PBKDF2 vault (v2) still opens, keeps its format when
        re-sealed with the RAM key, and becomes Argon2id when sealed with the passphrase. A
        changed header is refused: it is authenticated, and its limits are checked first."""
        vault = _load_mod("fortress_vault_kdf", ROOT / "server" / "fortress-vault.py")
        if not vault.argon2_available():
            _skip_unless_ci(self, "this cryptography has no Argon2id")
        pw, bundle = "test-kdf-pass", {"secrets": {"uuid": MOCK_PARAMS["uuid"]}, "tls_files": {}}
        with tempfile.TemporaryDirectory() as td:
            vp = pathlib.Path(td) / "vault.enc"
            hdr, key = vault.seal_vault(bundle, pw, vp)
            self.assertEqual((vp.read_bytes()[:8], vault.vault_kdf(vp)), (b"SFVAULT3", "argon2id"))
            self.assertEqual(struct.unpack("!BIBB", hdr[:7]), (1, 65536, 3, 4))
            got, hdr2, key2 = vault.unseal_vault_with_key(pw, vp)
            self.assertEqual((got, hdr2, key2), (bundle, hdr, key))
            from cryptography.exceptions import InvalidTag
            with self.assertRaises(InvalidTag):
                vault.unseal_vault("wrong-pass", vp)
            # Unattended re-seal with the RAM key: same header, same format, fresh nonce.
            before = vp.read_bytes()
            vault.seal_vault(bundle, None, vp, salt=hdr, key=key)
            self.assertEqual(vp.read_bytes()[:9 + 23], before[:9 + 23])
            self.assertNotEqual(vp.read_bytes(), before)
            self.assertEqual(vault.unseal_vault(pw, vp), bundle)
            # A header changed to fewer passes: the key differs and the header is authenticated.
            raw = bytearray(vp.read_bytes())
            raw[9 + 5] = 1
            vp.write_bytes(bytes(raw))
            with self.assertRaises(InvalidTag):   # the header is authenticated
                vault.unseal_vault(pw, vp)
            # Absurd memory is refused before any work.
            raw[9 + 5] = 3
            raw[9 + 1:9 + 5] = struct.pack("!I", 64 * 1024 * 1024)
            vp.write_bytes(bytes(raw))
            with self.assertRaisesRegex(ValueError, "Invalid vault header"):
                vault.unseal_vault(pw, vp)

            # An old PBKDF2 vault (v2), as earlier versions wrote it.
            real = vault.new_kdf_header
            vault.new_kdf_header = lambda: os.urandom(16)
            try:
                salt, key = vault.seal_vault(bundle, pw, vp)
            finally:
                vault.new_kdf_header = real
            self.assertEqual((vp.read_bytes()[:8], len(salt), vault.vault_kdf(vp)), (b"SFVAULT2", 16, "pbkdf2"))
            self.assertEqual(vault.unseal_vault(pw, vp), bundle)
            vault.seal_vault(bundle, None, vp, salt=salt, key=key)   # RAM key: stays v2
            self.assertEqual(vault.vault_kdf(vp), "pbkdf2")
            vault.seal_vault(vault.unseal_vault(pw, vp), pw, vp)     # passphrase (every deploy): v3
            self.assertEqual(vault.vault_kdf(vp), "argon2id")
            self.assertEqual(vault.unseal_vault(pw, vp), bundle)

    def test_new_tokens_have_256_bits(self) -> None:
        vault = _load_mod("fortress_vault_tok", ROOT / "server" / "fortress-vault.py")
        tok = vault.ROTATION_GROUPS["tokens"]()
        self.assertRegex(tok["sub_token"], r"^ft_sec_[0-9a-f]{64}$")
        self.assertRegex(tok["doh_token"], r"^doh_[0-9a-f]{64}$")
        self.assertRegex(vault.new_sub_token(), r"^ft_sec_[0-9a-f]{64}$")
        vault._wg_keypair = lambda: ("priv", "pub")
        # An existing device ("old") keeps its token; a new one ("tablet") gets 256 bits.
        sec = {"devices": {"old": "old-1", "tablet": "tablet-2"},
               "device_logins": {"old": {"sub_token": "ft_sec_" + "0" * 32, "wg_ip": "10.8.0.2", "wg_psk": "k",
                                         "anytls_password": "p", "traffic": {"anytls_password": "p"}}}}
        vault.ensure_device_logins(sec)
        self.assertEqual(sec["device_logins"]["old"]["sub_token"], "ft_sec_" + "0" * 32, "kept until rotated")
        self.assertRegex(sec["device_logins"]["tablet"]["sub_token"], r"^ft_sec_[0-9a-f]{64}$", "a new device")
        vault.rotate_device_logins(sec, "tokens")
        self.assertRegex(sec["device_logins"]["old"]["sub_token"], r"^ft_sec_[0-9a-f]{64}$", "rotated")

    def test_portal_builds_valid_profiles(self) -> None:
        portal = _load_mod("fortress_portal", ROOT / "server" / "fortress-portal.py")
        uris = portal.build_uris(MOCK_PARAMS)
        self.assertGreaterEqual(len(uris), 5)
        joined = "\n".join(uris)
        self.assertNotIn("insecure=1", joined)
        self.assertNotIn("allowInsecure=1", joined)
        self.assertIn("vless://", joined)
        self.assertIn("hy2://", joined)
        self.assertIn("tuic://", joined)
        self.assertIn("ss://", joined)

        wg_direct = portal.build_wireguard_conf(MOCK_PARAMS, wstunnel=False)
        wg_ws = portal.build_wireguard_conf(MOCK_PARAMS, wstunnel=True)
        self.assertIn("Endpoint = 203.0.113.10:51820", wg_direct)
        self.assertIn("Endpoint = 127.0.0.1:51820", wg_ws)

    def test_singbox_schemas_official_check(self) -> None:
        sb = _find_singbox()
        if not sb:
            _skip_unless_ci(self, "sing-box binary not found locally for schema check")
        portal = _load_mod("fortress_portal", ROOT / "server" / "fortress-portal.py")

        with tempfile.TemporaryDirectory() as td:
            tdp = pathlib.Path(td)
            sync = _load_mod("fortress_sync", ROOT / "tools" / "fortress_sync.py")
            sync.render_configs_local(MOCK_PARAMS, tdp)
            for mode in ("full", "traffic"):
                # F2 Full: every lookup to AdGuard. F4 Traffic: DNS untouched (no hijack, no resolver profile).
                want = ("hijack", "fortress") if mode == "full" else ("disabled", "local")
                cfg = portal.build_singbox_client_config(MOCK_PARAMS, mode)
                self.assertEqual((cfg["inbounds"][0]["dns_mode"], cfg["dns"]["final"]), want)
                p = tdp / f"portal_{mode}.json"
                p.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
                for target in (p, tdp / f"{mode}.json"):
                    loaded = json.loads(target.read_text(encoding="utf-8"))
                    self.assertEqual((loaded["inbounds"][0]["dns_mode"], loaded["dns"]["final"]), want)
                    res = subprocess.run([sb, "check", "-c", str(target)], capture_output=True, text=True)
                    self.assertEqual(res.returncode, 0, f"{target.name}: {res.stdout}\n{res.stderr}")

    def test_server_files_have_lf_endings(self) -> None:
        server_dir = ROOT / "server"
        bad = [p.name for p in server_dir.glob("*") if p.is_file() and b"\r" in p.read_bytes()]
        self.assertEqual(bad, [], f"CRLF line endings found in server/: {bad}")


def _tracked_text_files() -> list[pathlib.Path]:
    res = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], capture_output=True, check=True)
    out = []
    for raw in res.stdout.split(b"\x00"):
        if raw:
            p = ROOT / raw.decode("utf-8")
            if p.is_file() and p.suffix.lower() in {".py", ".ps1", ".sh", ".json", ".yaml", ".md", ".toml"}:
                out.append(p)
    return out


class ResolverDefaultTests(unittest.TestCase):
    """S1: no resolver profile is ever a default. F4: Traffic mode needs none at all."""

    DEFAULT_PROFILE_RE = re.compile(
        r"(?i)nextdns[^\n]{0,80}?(default\s*=|:-|\.get\([^)\n]*,|grab\([^)\n]*,)\s*[\"']?"
        r"(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{6}\b"
    )

    def test_no_default_profile_anywhere_in_repo(self) -> None:
        hits = []
        for path in _tracked_text_files():
            text = path.read_text(encoding="utf-8", errors="ignore")
            for m in self.DEFAULT_PROFILE_RE.finditer(text):
                hits.append(f"{path.relative_to(ROOT).as_posix()}:{text.count(chr(10), 0, m.start()) + 1}")
        self.assertEqual(hits, [], f"default resolver profile found: {hits}")

    def test_vault_cli_profile_defaults_to_empty(self) -> None:
        vault = _load_mod("fortress_vault_s1", ROOT / "server" / "fortress-vault.py")
        args = vault.build_parser().parse_args(
            ["init", "--domain", "example.duckdns.org", "--ipv4", "203.0.113.10", "--sni", "www.example.com"]
        )
        self.assertEqual(args.nextdns_id, "")

    def test_deploy_profile_defaults_to_empty(self) -> None:
        text = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        self.assertIn('NEXTDNS_ID="${5:-}"', text)

    def test_traffic_mode_uses_no_resolver_profile(self) -> None:
        # F4: the same Traffic profile with or without a stored nextdns_id, and it never names one.
        portal = _load_mod("fortress_portal_s1", ROOT / "server" / "fortress-portal.py")
        with_id = portal.build_singbox_client_config(MOCK_PARAMS, "traffic")
        without = portal.build_singbox_client_config({**MOCK_PARAMS, "nextdns_id": ""}, "traffic")
        self.assertEqual(with_id, without)
        self.assertNotIn("nextdns", json.dumps(with_id["dns"]))
        # This device's own DNS answers everything (the backup route dials an address).
        self.assertEqual(with_id["dns"]["final"], "local")
        self.assertEqual(with_id["dns"]["servers"], [{"tag": "local", "type": "local"}])
        self.assertNotIn("rules", with_id["dns"])

    def test_local_render_always_has_traffic(self) -> None:
        sync = _load_mod("fortress_sync_s1", ROOT / "tools" / "fortress_sync.py")
        with tempfile.TemporaryDirectory() as td:
            sync.render_configs_local({**MOCK_PARAMS, "nextdns_id": ""}, pathlib.Path(td))
            self.assertTrue((pathlib.Path(td) / "full.json").exists())
            text = (pathlib.Path(td) / "traffic.json").read_text(encoding="utf-8")
        self.assertNotIn("nextdns.io/", text)
        self.assertNotRegex(text, r"__[A-Z0-9_]+__")

    def test_windows_client_needs_no_profile_for_traffic(self) -> None:
        ps1 = (ROOT / "client" / "windows" / "fortress.ps1").read_text(encoding="utf-8")
        self.assertNotIn("nextdns_id", ps1)
        self.assertNotIn("NEXTDNS", (ROOT / "client" / "windows" / "traffic.template.json").read_text(encoding="utf-8"))


class PortalSlowClientTests(unittest.TestCase):
    """S2: idle or slow TCP clients must not freeze the portal (or the DoH listener)."""

    def setUp(self) -> None:
        self.portal = _load_mod("fortress_portal_s2", ROOT / "server" / "fortress-portal.py")
        self._td = tempfile.TemporaryDirectory()
        tdp = pathlib.Path(self._td.name)
        self.cert, self.key = _make_test_cert(tdp)
        cfg = tdp / "portal.json"
        cfg.write_text(json.dumps(MOCK_PARAMS), encoding="utf-8")
        self.portal.PORTAL_CONFIG = cfg

    def tearDown(self) -> None:
        self._td.cleanup()

    def _start(self, **kw):
        srv = self.portal.make_tls_server(0, self.portal.PortalHandler, host="127.0.0.1",
                                          certfile=self.cert, keyfile=self.key)
        for k, v in kw.items():
            setattr(srv, k, v)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv, srv.server_address[1]

    def _https_get(self, port: int) -> tuple[bytes, float]:
        ctx = ssl.create_default_context(cafile=str(self.cert))
        t0 = time.monotonic()
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
                tls.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                data = b""
                while chunk := tls.recv(4096):
                    data += chunk
        return data, time.monotonic() - t0

    def test_tls_1_3_only(self) -> None:
        _, port = self._start()
        data, _ = self._https_get(port)
        self.assertTrue(data.startswith(b"HTTP/1."))
        ctx = ssl.create_default_context(cafile=str(self.cert))
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            with self.assertRaises((ssl.SSLError, ConnectionError)):
                with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
                    tls.recv(1)

    def test_no_session_tickets(self) -> None:
        """Forward secrecy per connection: the portal never issues a resumption ticket."""
        _, port = self._start()
        ctx = ssl.create_default_context(cafile=str(self.cert))
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
                tls.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                while tls.recv(65536):
                    pass
                self.assertIsNone(tls.session if tls.session and tls.session.has_ticket else None)

    def test_fifty_idle_connections_do_not_block_a_request(self) -> None:
        _, port = self._start()
        idle = [socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(50)]
        try:
            data, elapsed = self._https_get(port)
        finally:
            for s in idle:
                s.close()
        self.assertTrue(data.startswith(b"HTTP/1."), data[:80])
        self.assertIn(b" 200 ", data.split(b"\r\n", 1)[0])
        self.assertIn(b"Gateway Edge Node", data)
        self.assertLess(elapsed, 2.0, f"request took {elapsed:.2f}s behind 50 idle connections")

    def test_trickling_client_is_cut_at_the_deadline(self) -> None:
        """Slowloris: a client that sends one header line every half second (each read well inside
        the read timeout) still loses the connection at the whole-request deadline."""
        self.portal.REQUEST_DEADLINE_SEC = 1.5
        _, port = self._start()
        ctx = ssl.create_default_context(cafile=str(self.cert))
        t0 = time.monotonic()
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname="localhost") as tls:
                tls.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n")
                with self.assertRaises(OSError):
                    for i in range(40):
                        tls.sendall(f"X-Slow-{i}: 1\r\n".encode())
                        time.sleep(0.5)
                    raise AssertionError("still connected after 20 s")
        self.assertLess(time.monotonic() - t0, 10)

    def test_header_flood_is_cut_at_the_request_cap(self) -> None:
        """A client sending megabytes of headers gets at most MAX_REQUEST_BYTES read per
        connection, so parallel connections cannot exhaust the portal's 96 MB memory cap."""
        cap = self.portal.MAX_REQUEST_BYTES
        flood = b"GET / HTTP/1.1\r\n" + b"".join(f"X-{i}: {'a' * 60000}\r\n".encode() for i in range(100)) + b"\r\n"
        reader = self.portal._CappedReader(io.BytesIO(flood), cap)
        got = b""
        while line := reader.readline(65537):
            got += line
        self.assertLessEqual(len(got), cap)
        self.assertEqual((reader.read(), reader.readline()), (b"", b""))
        self.assertFalse(reader.closed)
        src = (ROOT / "server" / "fortress-portal.py").read_text(encoding="utf-8")
        self.assertIn("self.rfile = _CappedReader(self.rfile, MAX_REQUEST_BYTES)", src)
        # A normal request still gets its answer through the capped reader.
        _, port = self._start()
        data, _ = self._https_get(port)
        self.assertIn(b" 200 ", data.split(b"\r\n", 1)[0])

    def test_per_ip_connection_cap_drops_excess(self) -> None:
        _, port = self._start(_max_per_ip=2)
        held = [socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(2)]
        try:
            time.sleep(0.2)
            with socket.create_connection(("127.0.0.1", port), timeout=5) as extra:
                extra.settimeout(3)
                try:
                    self.assertEqual(extra.recv(1), b"", "excess connection should be closed at once")
                except ConnectionResetError:
                    pass  # also a refusal
        finally:
            for s in held:
                s.close()

    def test_failure_table_is_bounded(self) -> None:
        self.portal.MAX_TRACKED_IPS = 32
        for i in range(500):
            self.portal.record_auth_failure(f"198.51.100.{i % 250}-{i}")
        self.assertLessEqual(len(self.portal._FAIL_BUCKETS), 32)

    def test_handlers_have_timeouts(self) -> None:
        self.assertEqual(self.portal.PortalHandler.timeout, 10.0)
        self.assertFalse(hasattr(self.portal, "DohHandler"), "F3/S2: AdGuard serves DoH; the portal no longer does")
        src = (ROOT / "server" / "fortress-portal.py").read_text(encoding="utf-8")
        self.assertNotIn("srv.socket = ctx.wrap_socket", src, "listening socket must not be TLS-wrapped")


class PostQuantumSshTests(unittest.TestCase):
    """The SSH tools offer mlkem768x25519-sha256 first and still fall back to curve25519."""

    @classmethod
    def setUpClass(cls) -> None:
        import paramiko

        cls.paramiko = paramiko
        cls.kex = _load_mod("ssh_pq_kex", ROOT / "tools" / "ssh_pq_kex.py")
        if not cls.kex.available():
            raise unittest.SkipTest("this cryptography build has no ML-KEM")
        sys.modules["ssh_pq_kex"] = cls.kex
        cls.saved = (paramiko.Transport._kex_info, paramiko.Transport._preferred_kex, paramiko.Transport._compute_key)
        cls.kex._enabled = False
        assert cls.kex.enable()

    @classmethod
    def tearDownClass(cls) -> None:
        T = cls.paramiko.Transport
        T._kex_info, T._preferred_kex, T._compute_key = cls.saved
        cls.kex._enabled = False
        sys.modules.pop("ssh_pq_kex", None)

    def _session(self, server_kex: tuple[str, ...] | None = None) -> tuple[str, str, bytes]:
        import queue
        import socket
        import threading

        paramiko = self.paramiko
        requests: queue.Queue = queue.Queue()

        class Srv(paramiko.ServerInterface):
            def check_auth_none(self, username):
                return paramiko.AUTH_SUCCESSFUL

            def get_allowed_auths(self, username):
                return "none"

            def check_channel_request(self, kind, chanid):
                return paramiko.OPEN_SUCCEEDED

            def check_channel_exec_request(self, channel, command):
                # Answered by the test once the client has the request's acceptance: answering
                # here (or on a thread started here) can close the channel before paramiko sends
                # that acceptance, and the client then sees "Channel closed" (a CI race).
                requests.put((channel, command))
                return True

        a, b = socket.socketpair()
        server = paramiko.Transport(a)
        if server_kex:
            server.get_security_options().kex = server_kex
        server.add_server_key(paramiko.ECDSAKey.generate())
        server.start_server(event=threading.Event(), server=Srv())  # with an event: does not block
        client = paramiko.Transport(b)
        try:
            client.start_client(timeout=15)
            client.auth_none("u")
            ch = client.open_session()
            ch.exec_command("hi")   # returns once the server has accepted the request
            srv_ch, command = requests.get(timeout=10)
            srv_ch.sendall(b"echo:" + command)
            srv_ch.send_exit_status(0)
            srv_ch.close()
            out = ch.makefile().read()
            return getattr(client, "pq_kex", "classic"), getattr(server, "pq_kex", "classic"), out
        finally:
            client.close()
            server.close()

    def test_post_quantum_exchange_is_preferred_and_works(self) -> None:
        self.assertEqual(self.paramiko.Transport._preferred_kex[0], "mlkem768x25519-sha256")
        self.assertEqual(self._session(), ("mlkem768x25519-sha256", "mlkem768x25519-sha256", b"echo:hi"))

    def test_server_without_it_still_gets_curve25519(self) -> None:
        self.assertEqual(self._session(("curve25519-sha256@libssh.org",)), ("classic", "classic", b"echo:hi"))

    def test_sync_tool_and_helper_turn_it_on(self) -> None:
        src = (ROOT / "tools" / "fortress_sync.py").read_text(encoding="utf-8")
        body = src[src.index("def open_ssh"):src.index("def build_remote_command")]
        self.assertLess(body.index("enable_pq_ssh()"), body.index("paramiko.Transport("))


class HostKeyVerificationTests(unittest.TestCase):
    """S3: the sync tool verifies the server key before any authentication, never TOFU."""

    @classmethod
    def setUpClass(cls) -> None:
        import paramiko

        cls.paramiko = paramiko
        cls.sync = _load_mod("fortress_sync_s3", ROOT / "tools" / "fortress_sync.py")
        cls.good = paramiko.ECDSAKey.generate()
        cls.evil = paramiko.ECDSAKey.generate()

    def _known_hosts(self, td: str, name: str = "vps.example.duckdns.org") -> pathlib.Path:
        hk = self.paramiko.HostKeys()
        hk.add(name, self.good.get_name(), self.good)
        p = pathlib.Path(td) / "known_hosts"
        hk.save(str(p))
        return p

    def test_known_hosts_match_and_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            kh = self._known_hosts(td)
            fp = self.sync.verify_host_key("vps.example.duckdns.org", 22, self.good, kh)
            self.assertTrue(fp.startswith("SHA256:"))
            with self.assertRaisesRegex(self.sync.HostKeyError, "MISMATCH"):
                self.sync.verify_host_key("vps.example.duckdns.org", 22, self.evil, kh)

    def test_unknown_host_is_rejected_not_trusted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            kh = self._known_hosts(td)
            with self.assertRaisesRegex(self.sync.HostKeyError, "Unknown host key"):
                self.sync.verify_host_key("other.example.duckdns.org", 22, self.good, kh)
            with self.assertRaisesRegex(self.sync.HostKeyError, "Unknown host key"):
                self.sync.verify_host_key("vps.example.duckdns.org", 22, self.good, pathlib.Path(td) / "missing")

    def test_non_default_port_uses_bracket_form(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            kh = self._known_hosts(td, "[vps.example.duckdns.org]:2222")
            self.sync.verify_host_key("vps.example.duckdns.org", 2222, self.good, kh)
            with self.assertRaises(self.sync.HostKeyError):
                self.sync.verify_host_key("vps.example.duckdns.org", 22, self.good, kh)

    def test_pinned_fingerprint_is_authoritative(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            kh = self._known_hosts(td)
            good_fp = self.sync.host_key_fingerprint(self.good)
            self.sync.verify_host_key("anything", 22, self.good, None, good_fp)
            with self.assertRaisesRegex(self.sync.HostKeyError, "MISMATCH"):
                self.sync.verify_host_key("vps.example.duckdns.org", 22, self.good, kh,
                                          self.sync.host_key_fingerprint(self.evil))
            with self.assertRaises(self.sync.HostKeyError):
                self.sync.verify_host_key("anything", 22, self.good, None, "md5:aa:bb")

    def test_check_runs_before_authentication(self) -> None:
        src = (ROOT / "tools" / "fortress_sync.py").read_text(encoding="utf-8")
        self.assertLess(src.index("verify_host_key(ssh_cfg"), src.index(".auth_publickey("))


class VaultPassphraseStdinTests(unittest.TestCase):
    """S4: vault passphrase only on stdin, never on a command line or in sudo logs."""

    def _run_vault(self, ram: pathlib.Path, vault: pathlib.Path, argv: list[str], stdin: str):
        env = {**os.environ, "FORTRESS_RAM_DIR": str(ram), "FORTRESS_VAULT_PATH": str(vault),
               "FORTRESS_TEMPLATE_DIR": str(ROOT / "server")}
        env.pop("FORTRESS_VAULT_PASS", None)
        return subprocess.run([sys.executable, str(ROOT / "server" / "fortress-vault.py"), *argv],
                              input=stdin, text=True, capture_output=True, env=env, timeout=120)

    def test_seal_and_unlock_via_stdin(self) -> None:
        vault_mod = _load_mod("fortress_vault_s4", ROOT / "server" / "fortress-vault.py")
        with tempfile.TemporaryDirectory() as td:
            ram, vp = pathlib.Path(td) / "ram", pathlib.Path(td) / "vault.enc"
            ram.mkdir()
            (ram / "portal.json").write_text(json.dumps(MOCK_PARAMS), encoding="utf-8")
            res = self._run_vault(ram, vp, ["seal", "--pass-stdin"], "Stdin-Only-Passphrase!\n")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(vault_mod.unseal_vault("Stdin-Only-Passphrase!", vp)["secrets"]["uuid"],
                             MOCK_PARAMS["uuid"])
            (ram / "portal.json").unlink()
            bad = self._run_vault(ram, vp, ["unlock", "--pass-stdin"], "wrong\n")
            self.assertNotEqual(bad.returncode, 0)
            ok = self._run_vault(ram, vp, ["unlock", "--pass-stdin"], "Stdin-Only-Passphrase!\n")
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertTrue((ram / "sing-box.json").exists())

    def test_empty_passphrase_refused(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ram = pathlib.Path(td)
            (ram / "portal.json").write_text(json.dumps(MOCK_PARAMS), encoding="utf-8")
            res = self._run_vault(ram, ram / "v.enc", ["seal", "--pass-stdin"], "\n")
            self.assertNotEqual(res.returncode, 0)
            self.assertFalse((ram / "v.enc").exists())

    def test_remote_unlock_command_carries_no_secret(self) -> None:
        sync = _load_mod("fortress_sync_s4", ROOT / "tools" / "fortress_sync.py")
        self.assertEqual(sync.UNLOCK_REMOTE_CMD, "sudo -n /opt/fortress/bin/fortressctl unlock")
        ctl = (ROOT / "server" / "fortressctl").read_text(encoding="utf-8")
        self.assertIn("unlock --pass-stdin --start", ctl)
        src = (ROOT / "tools" / "fortress_sync.py").read_text(encoding="utf-8")
        self.assertNotIn("FORTRESS_VAULT_PASS", src)
        self.assertNotIn("b64decode", src)


class CredentialHandlingTests(unittest.TestCase):
    """S5: no stored TOTP/sudo secrets; narrow fortressctl sudo rule; settings in fortress.toml."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.sync = _load_mod("fortress_sync_s5", ROOT / "tools" / "fortress_sync.py")

    def _write(self, td: str, text: str) -> pathlib.Path:
        p = pathlib.Path(td) / "fortress.toml"
        p.write_text(text, encoding="utf-8")
        return p

    def test_example_config_loads_with_safe_defaults(self) -> None:
        cfg = self.sync.load_client_config(ROOT / "fortress.example.toml")
        ssh = cfg["ssh"]
        self.assertEqual(ssh["host"], "example.duckdns.org")
        self.assertEqual((ssh["user"], ssh["port"], ssh["use_agent"]), ("ubuntu", 22, True))
        self.assertEqual(ssh["host_key_fingerprint"], "")
        self.assertTrue(str(ssh["known_hosts"]).endswith("known_hosts"))
        self.assertNotIn("~", str(ssh["known_hosts"]))
        self.assertEqual(cfg["vault"]["keyring_service"], "sovereign-fortress")
        server = self.sync._toml_loads((ROOT / "fortress.example.toml").read_text(encoding="utf-8"))["server"]
        upstreams = server.pop("upstreams")
        self.assertEqual(server, {"ssh_user": "ubuntu", "nextdns_id": "", "reality_sni": "",
                                  "dns_vip": "10.255.255.53", "unlock_mode": "manual", "acme_email": "",
                                  "duckdns_follow_ip": True,   # B11
                                  "dns_provider": "duckdns",   # P5
                                  "ipv6": "auto",   # IPv6 in the tunnels once the VPS has it
                                  "pq_tcp": True,   # AnyTLS: post-quantum over TCP 443
                                  "pq_quic_only": True, "ssh_pq_only": False,   # post-quantum required
                                  "portal_pq_only": True,
                                  "key_rotation_days": 0,   # scheduled key rotation: off
                                  # F3: public DNS off until a second name is set
                                  "dns_domain": "", "doh_on_443": True, "admin_access": "public",
                                  "reality_target": "external", "dnscrypt_enabled": False,
                                  "devices": ["pc", "phone"],
                                  "dns_resolver": "spread",    # privacy: one service per lookup
                                  "cdn_host": ""})             # F6: backup route off
        vault = _load_mod("fortress_vault_s5_up", ROOT / "server" / "fortress-vault.py")
        self.assertEqual(tuple(upstreams), vault.DEFAULT_UPSTREAMS, "example matches the built-in default")

    def test_config_rejects_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            for key in ("totp_secret", "sudo_password", "duckdns_token", "vault_pass"):
                with self.subTest(key=key):
                    p = self._write(td, f'[client.ssh]\nhost = "h"\n{key} = "x"\n')
                    with self.assertRaises(self.sync.ConfigError):
                        self.sync.load_client_config(p)

    def test_config_validates_user_port_and_host(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            for body in ('[client.ssh]\nhost = ""\n', '[client.ssh]\nhost = "h"\nuser = "root; rm"\n',
                         '[client.ssh]\nhost = "h"\nport = 70000\n'):
                with self.subTest(body=body):
                    with self.assertRaises(self.sync.ConfigError):
                        self.sync.load_client_config(self._write(td, body))

    def test_remote_commands_are_fixed(self) -> None:
        self.assertEqual(self.sync.build_remote_command("client-params"),
                         "sudo -n /opt/fortress/bin/fortressctl client-params")
        # P8: "client-params <device>" is allowed, with a checked device name only.
        for bad in ("rm -rf /", "unlock; id", "client-params extra words", "client-params ;id", ""):
            with self.assertRaises(ValueError):
                self.sync.build_remote_command(bad)

    def test_no_secret_parsing_left_in_sync_tool(self) -> None:
        src = (ROOT / "tools" / "fortress_sync.py").read_text(encoding="utf-8")
        for gone in ("_totp(", "load_local_creds", '["sudo_pw"]', "sudo -S", "TOTP 2FA Secret", "b32decode"):
            self.assertFalse(gone in src, f"{gone!r} still present in fortress_sync.py")
        rc = self.sync.main(["sync", "--keys-file", "x.txt"])
        self.assertEqual(rc, 2, "legacy --keys-file must stop with a migration message")

    def test_fortressctl_is_narrow(self) -> None:
        ctl = (ROOT / "server" / "fortressctl").read_text(encoding="utf-8")
        self.assertTrue(ctl.startswith("#!/usr/bin/env bash"))
        self.assertIn("set -euo pipefail", ctl)
        self.assertIn('[[ ${EUID} -ne 0 ]]', ctl)
        self.assertIn('[[ $# -eq 0 ]] || usage', ctl, "subcommands must take no extra arguments")
        self.assertNotIn('"$@"', ctl, "caller arguments must never be passed through")
        self.assertNotIn("eval", ctl)
        self.assertNotIn(b"\r", (ROOT / "server" / "fortressctl").read_bytes())

    def test_sudoers_rule_allows_only_fortressctl(self) -> None:
        rules = [ln for ln in (ROOT / "server" / "sudoers.fortress").read_text(encoding="utf-8").splitlines()
                 if ln.strip() and not ln.lstrip().startswith("#")]
        self.assertEqual(rules, ["__SSH_USER__ ALL=(root) NOPASSWD: /opt/fortress/bin/fortressctl"])
        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        self.assertIn('visudo -cf "$SUDOERS_TMP"', deploy)
        self.assertIn("-m 0440", deploy)

    def test_requirements_declare_client_dependencies(self) -> None:
        req = (ROOT / "requirements.txt").read_text(encoding="utf-8")
        for pkg in ("paramiko", "keyring", "cryptography", "certifi"):
            self.assertIn(pkg, req)
        # Minimums without known vulnerabilities; certifi before 2026.10.18 trusts compromised CA keys.
        floors = dict(re.findall(r"^([A-Za-z0-9_-]+)>=([0-9.]+)", req, re.M))
        self.assertGreaterEqual(tuple(int(x) for x in floors["certifi"].split(".")), (2026, 10, 18))
        self.assertGreaterEqual(int(floors["cryptography"].split(".")[0]), 50)
        self.assertGreaterEqual(int(floors["paramiko"].split(".")[0]), 5)


class WindowsClientAclTests(unittest.TestCase):
    """S7: client secrets readable by SYSTEM and Administrators only; status stays readable."""

    PS1 = ROOT / "client" / "windows" / "fortress.ps1"

    def test_data_dir_is_not_user_readable(self) -> None:
        src = self.PS1.read_text(encoding="utf-8")
        self.assertRegex(src, r"(?m)^\s*Lock-DirectoryAcl \$DataDir\s*$")
        self.assertRegex(src, r"Lock-DirectoryAcl \$PublicDir -AllowUsersRead")
        self.assertRegex(src, r"Lock-DirectoryAcl \$InstallDir -AllowUsersRead")
        users_rule = src.index("'BUILTIN\\Users'")
        self.assertLess(src.rindex("if ($AllowUsersRead)", 0, users_rule), users_rule,
                        "Users may only be granted inside the -AllowUsersRead branch")

    def test_public_status_holds_no_secrets(self) -> None:
        src = self.PS1.read_text(encoding="utf-8")
        start = src.index("function Write-PublicStatus")
        body = src[start:src.index("\nfunction ", start + 1)]
        self.assertTrue(body.strip())
        self.assertIn("mode = $Mode; error = $summary; kill_switch = $ks; updated_utc", body)
        for secret in ("params", "password", "uuid", "private"):
            self.assertNotIn(secret, body.lower())

    def test_verify_live_prefers_user_readable_params(self) -> None:
        src = (ROOT / "tests" / "verify_live.py").read_text(encoding="utf-8")
        self.assertIn("_STAGED_PARAMS if _STAGED_PARAMS.is_file()", src)

    def test_lock_directory_acl_on_disk(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows ACLs only")
        probe = (
            "param([string]$Ps1,[string]$Dir,[switch]$AllowUsersRead)\n"
            "$ErrorActionPreference='Stop'\n"
            "$ast=[System.Management.Automation.Language.Parser]::ParseFile($Ps1,[ref]$null,[ref]$null)\n"
            "$fn=$ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst]"
            " -and $n.Name -eq 'Lock-DirectoryAcl'},$true)|Select-Object -First 1\n"
            ". ([scriptblock]::Create($fn.Extent.Text))\n"
            "if($AllowUsersRead){Lock-DirectoryAcl $Dir -AllowUsersRead}else{Lock-DirectoryAcl $Dir}\n"
            "(Get-Acl $Dir).Access|ForEach-Object{$_.IdentityReference.Value}\n"
        )
        with tempfile.TemporaryDirectory() as td:
            script = pathlib.Path(td) / "probe.ps1"
            script.write_text(probe, encoding="utf-8")
            for public in (False, True):
                target = pathlib.Path(td) / f"dir_{int(public)}"
                target.mkdir()
                cmd = [_windows_powershell(), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script),
                       "-Ps1", str(self.PS1), "-Dir", str(target)] + (["-AllowUsersRead"] if public else [])
                try:
                    res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                    self.assertEqual(res.returncode, 0, res.stderr)
                    ids = {ln.strip() for ln in res.stdout.splitlines() if ln.strip()}
                    expected = {"NT AUTHORITY\\SYSTEM", "BUILTIN\\Administrators"}
                    self.assertEqual(ids, expected | ({"BUILTIN\\Users"} if public else set()))
                finally:
                    subprocess.run(["icacls", str(target), "/reset", "/q"], capture_output=True)


class FirewallTests(unittest.TestCase):
    """S8: route_localnet must be off; loopback-only services stay unreachable from wg0."""

    def test_route_localnet_disabled(self) -> None:
        fw = (ROOT / "server" / "configure-firewall.sh").read_text(encoding="utf-8")
        self.assertNotRegex(fw, r"route_localnet\s*=\s*1")
        self.assertIn("net.ipv4.conf.all.route_localnet=0", fw)
        for name in ("ram-runtime.sh", "deploy.sh"):
            self.assertNotRegex((ROOT / "server" / name).read_text(encoding="utf-8"), r"route_localnet\s*=\s*1")


def _vault_env(ram: pathlib.Path, vault: pathlib.Path) -> dict:
    env = {**os.environ, "FORTRESS_RAM_DIR": str(ram), "FORTRESS_VAULT_PATH": str(vault),
           "FORTRESS_TEMPLATE_DIR": str(ROOT / "server")}
    env.pop("FORTRESS_VAULT_PASS", None)
    return env


def _run_vault_cli(ram: pathlib.Path, vault: pathlib.Path, argv: list[str], stdin: str = ""):
    return subprocess.run([sys.executable, str(ROOT / "server" / "fortress-vault.py"), *argv],
                          input=stdin, text=True, capture_output=True, env=_vault_env(ram, vault), timeout=120)


def _quiet(fn, *args):
    """Call fn without its stdout (the one-time admin password banner)."""
    import contextlib
    import io

    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*args)


def _quiet_stderr(fn, *args):
    import contextlib
    import io

    with contextlib.redirect_stderr(io.StringIO()):
        return fn(*args)


def _vault_module(ram: pathlib.Path, name: str):
    vault = _load_mod(name, ROOT / "server" / "fortress-vault.py")
    vault.RAM_DIR = ram
    vault.TEMPLATE_DIR = ROOT / "server"
    vault.VAULT_PATH = ram.parent / "vault.enc"
    vault._run = _fake_keygen  # P8: device logins need key generation wherever the tests run
    return vault


class RamLinkSafetyTests(unittest.TestCase):
    """S10: adguard/ and nginx/ belong to their services. A link planted there by a hijacked
    service never makes root write, chown or zero a file elsewhere."""

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        base = pathlib.Path(self._td.name)
        self.ram = base / "ram"
        (self.ram / "adguard").mkdir(parents=True)
        self.outside = base / "outside.txt"
        self.outside.write_text("precious", encoding="utf-8")
        self.vault = _vault_module(self.ram, "fortress_vault_links")

    def tearDown(self) -> None:
        self._td.cleanup()

    def _link(self, at: pathlib.Path) -> None:
        try:
            at.symlink_to(self.outside)
        except (OSError, NotImplementedError):
            self.skipTest("this host cannot create symbolic links")

    def test_write_never_follows_a_planted_link(self) -> None:
        target = self.ram / "adguard" / "AdGuardHome.yaml"
        self._link(target.with_name(target.name + ".tmp"))   # the old fixed temporary name
        self.vault._write_placed(target, "rendered: 1\n")
        self.assertEqual(self.outside.read_text(encoding="utf-8"), "precious")
        self.assertEqual(target.read_text(encoding="utf-8"), "rendered: 1\n")
        target.unlink()
        self._link(target)                                   # a link at the final name
        self.vault._write_placed(target, "rendered: 2\n")
        self.assertFalse(target.is_symlink())
        self.assertEqual(self.outside.read_text(encoding="utf-8"), "precious")
        self.assertEqual(sorted(p.name for p in (self.ram / "adguard").iterdir()),
                         ["AdGuardHome.yaml", "AdGuardHome.yaml.tmp"])   # no temporary file left

    def test_place_and_capture_refuse_links(self) -> None:
        link = self.ram / "adguard" / "AdGuardHome.yaml"
        self._link(link)
        with self.assertRaises(SystemExit):
            self.vault._place(link)
        self.assertIsNone(self.vault.capture_adguard_user(link))

    def test_purge_removes_links_without_following(self) -> None:
        (self.ram / "secrets.json").write_text("{}", encoding="utf-8")
        from unittest import mock
        self._link(self.ram / "adguard" / "evil")
        self.vault.SERVICES = ()
        self.vault.subprocess = mock.Mock()
        self.vault.cmd_lock(argparse.Namespace(purge_ram=True))
        self.assertEqual(self.outside.read_text(encoding="utf-8"), "precious")
        self.assertEqual(list(self.ram.rglob("*")), [])


class TunnelReachTests(unittest.TestCase):
    """S11: tunnel clients never reach this server's own services or private ranges, also when
    they name the destination by a domain (sing-box matches ip_cidr only after a resolve), and
    WireGuard peers reach only DNS and the public service ports, never SSH."""

    def test_route_resolves_domains_before_the_ip_rules(self) -> None:
        tmpl = json.loads((ROOT / "server" / "sing-box.server.template.json").read_text(encoding="utf-8"))
        acts = [r.get("action", "route") for r in tmpl["route"]["rules"]]
        self.assertLess(acts.index("hijack-dns"), acts.index("resolve"))
        self.assertLess(acts.index("resolve"), acts.index("reject"))
        first_ip = next(i for i, r in enumerate(tmpl["route"]["rules"]) if "ip_cidr" in r)
        self.assertLess(acts.index("resolve"), first_ip)

    def test_kernel_backs_the_route_rules(self) -> None:
        fw = (ROOT / "server" / "configure-firewall.sh").read_text(encoding="utf-8")
        self.assertIn('--uid-owner "$SB_UID" -m conntrack --ctstate NEW -j FORTRESS-SB', fw)
        self.assertIn('iptables -A FORTRESS-SB -d "$PRIVATE4" -j REJECT', fw)
        self.assertIn('ip6tables -A FORTRESS-SB6 -d "$PRIVATE6" -j REJECT', fw)
        for net in ("100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8", "0.0.0.0/8"):
            self.assertIn(net, fw[fw.index("PRIVATE4="):fw.index("PRIVATE6=")])
        sb = fw[fw.index("FORTRESS-SB 2>/dev/null"):fw.index("iptables -A FORTRESS-SB -j RETURN")]
        # loopback only on the ports the route rules send there; never SSH, 3001, 5335
        self.assertEqual(sorted(set(re.findall(r"--dports ([\d,]+)", sb))), ["443,853,8443,8445", "53,853,8445", "853,8445"])

    def test_wireguard_peers_never_reach_ssh(self) -> None:
        fw = (ROOT / "server" / "configure-firewall.sh").read_text(encoding="utf-8")
        drop = fw.index("iptables -A FORTRESS-IN -i wg0 -j DROP")
        self.assertLess(drop, fw.index("iptables -A FORTRESS-IN -p tcp --dport 22 -j ACCEPT"))
        self.assertLess(drop, fw.index('for p in "${TCP_PORTS[@]}"; do iptables -A FORTRESS-IN'))
        self.assertLess(fw.index("--dports 53,3001 -j DROP"), fw.index("--dport 22 -j ACCEPT"))
        # Over IPv6 too: peers reach nothing on this host, SSH included.
        drop6 = fw.index("ip6tables -A FORTRESS-IN6 -i wg0 -j DROP")
        self.assertLess(drop6, fw.index("ip6tables -A FORTRESS-IN6 -p tcp --dport 22 -j ACCEPT"))


class SyncPrivateFilesTests(unittest.TestCase):
    """The staged params.json and rendered profiles hold this device's keys: owner-only on
    Linux/macOS whatever the umask (Windows keeps them in the user's own AppData)."""

    def test_keys_are_owner_only(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX file modes")
        sync = _load_mod("fortress_sync_private", ROOT / "tools" / "fortress_sync.py")
        old = os.umask(0o022)
        try:
            with tempfile.TemporaryDirectory() as td:
                p = pathlib.Path(td) / "params.json"
                p.write_text("old", encoding="utf-8")
                p.chmod(0o644)   # an older, readable copy is tightened too
                sync._write_private(p, '{"uuid": "x"}')
                self.assertEqual(p.stat().st_mode & 0o777, 0o600)
                self.assertEqual(p.read_text(encoding="utf-8"), '{"uuid": "x"}')
                fresh = pathlib.Path(td) / "full.json"
                sync._write_private(fresh, "{}")
                self.assertEqual(fresh.stat().st_mode & 0o777, 0o600)
        finally:
            os.umask(old)
        src = (ROOT / "tools" / "fortress_sync.py").read_text(encoding="utf-8")
        self.assertIn('_write_private(stage_dir / "params.json"', src)
        self.assertIn('_write_private(out_dir / f"{mode}.json", txt)', src)
        self.assertIn("os.chmod(stage_dir, 0o700)", src)


class FirewallFirstRunTests(unittest.TestCase):
    """The first run with our own chains removes old copies of our rules from the built-in chains
    only on a host the old script ran on; anyone else's rules there are left alone."""

    FAKE_IPT = r"""#!/usr/bin/env bash
echo "$(basename "$0") $*" >> "$FAKE_LOG"
case " $* " in
  *" -n -L FORTRESS-"*) exit 1 ;;                      # our chains do not exist yet
  *" -C "*) exit 1 ;;
  *" -S INPUT "*) [[ "$(basename "$0")" == iptables ]] && printf '%s\n' "-P INPUT ACCEPT" "$FAKE_INPUT" ;;
esac
exit 0
"""

    def _run(self, input_rule: str) -> str:
        bash = shutil.which("bash")
        if os.name == "nt" or not bash:
            self.skipTest("needs bash (Linux)")
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            fakes = {"iptables": self.FAKE_IPT, "ip6tables": self.FAKE_IPT,
                     "ip": '#!/usr/bin/env bash\n[[ "$*" == "-4 route show default" ]] && echo "default via 10.0.0.1 dev ens3"\nexit 0\n',
                     "id": "#!/usr/bin/env bash\necho 1000\n", "sysctl": "#!/usr/bin/env bash\nexit 0\n"}
            for name, body in fakes.items():
                (d / name).write_text(body, encoding="utf-8")
                (d / name).chmod(0o755)
            log = d / "log"
            env = {**os.environ, "PATH": f"{d}:{os.environ['PATH']}", "FAKE_LOG": str(log),
                   "FAKE_INPUT": input_rule, "FORTRESS_FW_NO_SAVE": "1", "FORTRESS_IPV6": "0"}
            res = subprocess.run([bash, str(ROOT / "server" / "configure-firewall.sh")], env=env,
                                 capture_output=True, text=True, timeout=60)
            self.assertEqual(res.returncode, 0, res.stderr)
            return log.read_text(encoding="utf-8")

    def test_someone_elses_rules_stay(self) -> None:
        log = self._run("-A INPUT -s 198.51.100.0/24 -p tcp --dport 22 -j DROP")
        self.assertNotIn("-D INPUT", log, "a fresh host's own rules are not deleted")
        self.assertIn("iptables -P INPUT DROP", log)

    def test_old_copies_of_ours_go(self) -> None:
        log = self._run("-A INPUT -i wg0 -s 10.8.0.0/24 -j ACCEPT")
        self.assertIn("iptables -t filter -D INPUT -i wg0 -s 10.8.0.0/24 -j ACCEPT", log)


class FirewallDuplicateJumpTests(unittest.TestCase):
    """P4 live audit (2026-12-09): the VPS had four `-j FORTRESS-IN` (and -FWD, -NAT) jumps in the
    built-in chains, left by older releases; a deploy kept them. Extra copies are removed now."""

    FAKE_IPT = r"""#!/usr/bin/env bash
echo "$(basename "$0") $*" >> "$FAKE_LOG"
case " $* " in
  *" -n -L FORTRESS-"*) exit 0 ;;                      # our chains exist (not a first run)
  *" -C "*) exit 0 ;;
  *" -S INPUT "*) [[ "$(basename "$0")" == iptables ]] && { echo "-P INPUT DROP"; for _ in $(seq "$FAKE_COPIES"); do echo "-A INPUT -j FORTRESS-IN"; done; } ;;
esac
exit 0
"""

    def _run(self, copies: int) -> str:
        bash = shutil.which("bash")
        if os.name == "nt" or not bash:
            self.skipTest("needs bash (Linux)")
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            fakes = {"iptables": self.FAKE_IPT, "ip6tables": self.FAKE_IPT,
                     "ip": '#!/usr/bin/env bash\n[[ "$*" == "-4 route show default" ]] && echo "default via 10.0.0.1 dev ens3"\nexit 0\n',
                     "id": "#!/usr/bin/env bash\necho 1000\n", "sysctl": "#!/usr/bin/env bash\nexit 0\n"}
            for name, body in fakes.items():
                (d / name).write_text(body, encoding="utf-8")
                (d / name).chmod(0o755)
            log = d / "log"
            env = {**os.environ, "PATH": f"{d}:{os.environ['PATH']}", "FAKE_LOG": str(log), "FAKE_COPIES": str(copies),
                   "FORTRESS_FW_NO_SAVE": "1", "FORTRESS_IPV6": "0"}
            res = subprocess.run([bash, str(ROOT / "server" / "configure-firewall.sh")], env=env,
                                 capture_output=True, text=True, timeout=60)
            self.assertEqual(res.returncode, 0, res.stderr)
            return log.read_text(encoding="utf-8")

    def test_extra_jumps_are_removed(self) -> None:
        log = self._run(4)
        self.assertEqual(log.count("iptables -t filter -D INPUT -j FORTRESS-IN\n"), 3)

    def test_a_single_jump_stays(self) -> None:
        log = self._run(1)
        self.assertNotIn("-D INPUT -j FORTRESS-IN", log)


class ReadmeUninstallTests(unittest.TestCase):
    """P4 staging (2026-12-09): the README's server uninstall, run verbatim, left fortress-logprune.timer
    and the RAM mount enabled (dangling links), the zram config and the service accounts behind."""

    def _uninstall(self) -> str:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        return readme[readme.index("## Uninstall"):readme.index("\n## ", readme.index("## Uninstall") + 5)]

    def test_every_enabled_unit_is_disabled(self) -> None:
        text = self._uninstall()
        disable = next(l for l in text.splitlines() if "systemctl disable --now" in l)
        for name in ("deploy.sh", "ram-runtime.sh"):
            src = (ROOT / "server" / name).read_text(encoding="utf-8")
            for unit in re.findall(r"systemctl enable (?:--now )?(fortress-[\w.-]+)", src):
                self.assertIn(unit.rsplit(".service", 1)[0], disable, f"{name} enables {unit}")
        self.assertIn('systemctl disable --now "$(systemd-escape -p --suffix=mount /mnt/fortress-ram)"', text)

    def test_zram_config_and_accounts_go(self) -> None:
        text = self._uninstall()
        self.assertIn("/etc/systemd/zram-generator.conf", text)
        for acct in ("fortress-sb", "fortress-dns", "fortress-portal", "fortress-ws", "fortress-ngx"):
            self.assertIn(acct, text)
        self.assertIn("groupdel fortress-tls", text)

    def test_every_sshd_dropin_goes(self) -> None:
        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        for f in re.findall(r"/etc/ssh/sshd_config\.d/[\w.-]+\.conf", deploy):
            self.assertIn(f, self._uninstall(), f)


class ReadmeOracleAddressTests(unittest.TestCase):
    """P4 (2026-12-09): the README said an ephemeral public IP changes after a stop/start. Oracle's
    docs: when you stop an instance its ephemeral public IPs remain assigned; the IP goes away only
    when the instance (or its VNIC or private IP) is terminated or deleted."""
    README = (ROOT / "README.md").read_text(encoding="utf-8")

    def _section(self) -> str:
        start = self.README.index("### Keep the server's address")
        return self.README[start:self.README.index("\n### ", start + 5)]

    def test_stop_start_keeps_the_ephemeral_ip(self) -> None:
        text = self._section().lower()
        self.assertNotIn("changes after a stop/start", text)
        self.assertIn("stop", text)
        self.assertIn("terminat", text)


class SysctlLeftoverAndRevisionTests(unittest.TestCase):
    """P4 live audit (2026-12-09): v2's /etc/sysctl.d/90-fortress.conf and 99-fortress-security.conf
    were still on the server (one set kernel.kptr_restrict = 2, which v3 dropped), and the server
    recorded no deployed commit, so audits could only match files by hash."""
    RAM = (ROOT / "server" / "ram-runtime.sh").read_text(encoding="utf-8")
    DEPLOY = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")

    def _conf(self) -> str:
        return self.RAM.split("cat >/etc/sysctl.d/99-fortress.conf <<'EOF'", 1)[1].split("\nEOF", 1)[0]

    def test_kptr_restrict_kept(self) -> None:
        self.assertIn("kernel.kptr_restrict = 2", self._conf())

    def test_v2_sysctl_files_removed_and_covered(self) -> None:
        self.assertIn("rm -f /etc/sysctl.d/90-fortress.conf /etc/sysctl.d/99-fortress-security.conf", self.RAM)
        for key in ("net.core.default_qdisc = fq", "net.ipv4.tcp_congestion_control = bbr", "fs.suid_dumpable = 0",
                    "kernel.core_pattern = |/bin/false", "kernel.dmesg_restrict = 1"):
            self.assertIn(key, self._conf())

    def test_deploy_records_revision(self) -> None:
        self.assertIn('"${APP_DIR}/REVISION"', self.DEPLOY)
        self.assertIn('"${SCRIPT_DIR}/REVISION"', self.DEPLOY)
        self.assertIn("rev-parse HEAD", self.DEPLOY)

    def test_revision_block_runs(self) -> None:
        if not shutil.which("bash") or os.name == "nt":
            self.skipTest("needs bash")
        block = self.DEPLOY.split("REV=\"\"\n", 1)[1].split('chmod 0644 "${APP_DIR}/REVISION"', 1)[0]
        with tempfile.TemporaryDirectory() as d:
            (pathlib.Path(d) / "REVISION").write_text("abc123def-modified\n")
            script = f'SCRIPT_DIR={d}; APP_DIR={d}/app; mkdir -p "$APP_DIR"; REV=""\n{block}\ncat "$APP_DIR/REVISION"'
            out = subprocess.run(["bash", "-c", script], capture_output=True, text=True).stdout
        self.assertEqual(out.strip(), "abc123def-modified")


class SshX11AndApportTests(unittest.TestCase):
    """P4 live drift (2026-12-09): X11Forwarding yes (Ubuntu default) and apport enabled with its
    autoreport timer; apport writes crash dumps with process memory to /var/crash on disk."""
    DEPLOY = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")

    def test_x11_forwarding_off_with_fail_safe(self) -> None:
        block = self.DEPLOY.split("SSH_HARDEN_DROPIN=", 1)[1].split("\nfi\n", 1)[0]
        self.assertIn("X11Forwarding no", block)
        self.assertIn("if sshd -t", block)
        self.assertIn('rm -f "$SSH_HARDEN_DROPIN"', block)

    def test_apport_turned_off(self) -> None:
        for u in ("apport.service", "apport-autoreport.timer", "apport-autoreport.path"):
            self.assertIn(u, self.DEPLOY)
        self.assertIn('systemctl disable --now "$u"', self.DEPLOY)
        self.assertLess(self.DEPLOY.index("apport-autoreport.timer"), self.DEPLOY.index("=== DEPLOY COMPLETE ==="))


class VaultHardeningTests(unittest.TestCase):
    """Review fixes: settings are what they claim to be, a manual rotation revokes at once, old
    vault copies do not pile up, and a seal never shares its temporary file."""

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.ram = pathlib.Path(self._td.name) / "ram"
        self.ram.mkdir()
        self.vault = _vault_module(self.ram, "fortress_vault_hard")

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_identity_settings_are_validated(self) -> None:
        v = self.vault.validate_server_identity
        v("192.0.2.10", "www.example.com", "abc123")
        for bad in (("192.0.2.300", "www.example.com"), ("192.0.2.10", 'www.example.com","x":"y'),
                    ("192.0.2.10", "www.example.com", "ab-c d")):
            with self.subTest(bad=bad), self.assertRaises(SystemExit):
                v(*bad)

    def test_manual_rotation_revokes_the_grace_keys(self) -> None:
        prev = {"uuid": "11111111-1111-4111-8111-111111111111", "wg_public_key": "x", "wg_ip": "10.8.0.9", "until": 2**40}
        for group, dropped in (("uuid", True), ("wireguard", True), ("hysteria2", False)):
            sec = {"device_logins": {"pc": {"uuid": "u", "hy2_password": "h", "traffic": {"uuid": "t", "hy2_password": "h"},
                                            "wg_private_key": "a", "wg_public_key": "b", "previous": dict(prev)}}}
            self.vault.rotate_device_logins(sec, group)
            self.assertEqual("previous" not in sec["device_logins"]["pc"], dropped, group)

    def test_backups_are_pruned_and_private(self) -> None:
        from unittest import mock
        self.vault.VAULT_PATH.write_bytes(b"sealed")
        names = []
        for i in range(8):
            with mock.patch.object(self.vault.time, "strftime", return_value=f"20261201-00000{i}"):
                names.append(self.vault._backup_vault().name)
        left = sorted(p.name for p in self.vault.VAULT_PATH.parent.glob("vault.enc.bak-*"))
        self.assertEqual(left, names[-self.vault.VAULT_BACKUPS_KEPT:])

    def test_seal_leaves_no_temporary_file(self) -> None:
        self.vault.seal_vault({"a": 1}, None, salt=b"\0" * 16, key=b"\1" * 32)
        self.assertEqual(sorted(p.name for p in self.vault.VAULT_PATH.parent.iterdir()), ["ram", "vault.enc"])


class AdGuardAdminTests(unittest.TestCase):
    """S9: AdGuard admin UI has a generated user and bcrypt password; v2 vaults are upgraded."""

    KNOWN_PW = "Known-Test-Admin-Password-0001"

    def test_template_requires_login(self) -> None:
        tmpl = (ROOT / "server" / "AdGuardHome.template.yaml").read_text(encoding="utf-8")
        self.assertNotIn("users: []", tmpl)
        self.assertIn('name: "__ADMIN_USER__"', tmpl)
        self.assertIn('password: "__ADMIN_BCRYPT__"', tmpl)

    def test_tls_1_2_offers_only_forward_secret_aead_ciphers(self) -> None:
        import yaml

        tmpl = (ROOT / "server" / "AdGuardHome.template.yaml").read_text(encoding="utf-8")
        tls = yaml.safe_load(re.sub(r"__[A-Z0-9_]+__", "x", tmpl))["tls"]
        ciphers = tls["override_tls_ciphers"]
        self.assertTrue(ciphers)
        for c in ciphers:
            self.assertRegex(c, r"^TLS_ECDHE_(ECDSA|RSA)_WITH_(AES_(128|256)_GCM_SHA(256|384)|CHACHA20_POLY1305_SHA256)$")
        self.assertIn("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", ciphers, "the ECDSA certificate needs an ECDSA suite")

    def test_rendered_hash_verifies_and_is_cost_12(self) -> None:
        import bcrypt

        with tempfile.TemporaryDirectory() as td:
            ram = pathlib.Path(td) / "ram"
            vault = _vault_module(ram, "fortress_vault_s9a")
            vault.new_admin_password = lambda: self.KNOWN_PW
            sec = dict(MOCK_PARAMS)
            self.assertTrue(_quiet(vault.upgrade_secrets, sec))
            vault.render_configs(sec)
            yaml_text = (ram / "adguard" / "AdGuardHome.yaml").read_text(encoding="utf-8")
            user = re.search(r'- name: "([^"]+)"', yaml_text).group(1)
            hashed = re.search(r'password: "([^"]+)"', yaml_text).group(1)
            self.assertEqual(user, sec["adguard_admin_user"])
            self.assertTrue(hashed.startswith("$2b$12$"))
            self.assertTrue(bcrypt.checkpw(self.KNOWN_PW.encode(), hashed.encode()))
            self.assertNotIn(self.KNOWN_PW, yaml_text)
            self.assertIn((ram / "tls").as_posix() + "/fullchain.pem", yaml_text)

    def test_upgrade_preserves_keys_and_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault = _vault_module(pathlib.Path(td), "fortress_vault_s9b")
            sec = dict(MOCK_PARAMS)
            self.assertTrue(_quiet(vault.upgrade_secrets, sec))
            for k, v in MOCK_PARAMS.items():
                if k != "version":
                    self.assertEqual(sec[k], v, f"{k} changed during upgrade")
            self.assertEqual(sec["version"], 3)
            before = dict(sec)
            self.assertFalse(vault.upgrade_secrets(sec))
            self.assertEqual(sec, before)

    def test_render_refuses_secrets_without_admin(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault = _vault_module(pathlib.Path(td) / "ram", "fortress_vault_s9c")
            with self.assertRaises(SystemExit):
                vault.render_configs(dict(MOCK_PARAMS))

    def test_unlock_upgrades_v2_vault_and_reseals(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ram, vp = pathlib.Path(td) / "ram", pathlib.Path(td) / "vault.enc"
            ram.mkdir()
            vault = _vault_module(ram, "fortress_vault_s9d")
            vault.seal_vault({"secrets": dict(MOCK_PARAMS), "tls_files": {}}, "pw-v2-vault", vp)
            res = _run_vault_cli(ram, vp, ["unlock", "--pass-stdin"], "pw-v2-vault\n")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("password:", res.stdout)
            self.assertIn("re-sealed", res.stdout)
            sec = vault.unseal_vault("pw-v2-vault", vp)["secrets"]
            self.assertEqual(sec["version"], 3)
            self.assertEqual(sec["reality_private_key"], MOCK_PARAMS["reality_private_key"])
            self.assertTrue(sec["adguard_admin_bcrypt"].startswith("$2b$12$"))
            again = _run_vault_cli(ram, vp, ["unlock", "--pass-stdin"], "pw-v2-vault\n")
            self.assertNotIn("password:", again.stdout, "upgrade must happen only once")

    def test_reseal_refuses_wrong_passphrase(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ram, vp = pathlib.Path(td) / "ram", pathlib.Path(td) / "vault.enc"
            ram.mkdir()
            (ram / "portal.json").write_text(json.dumps(MOCK_PARAMS), encoding="utf-8")
            self.assertEqual(_run_vault_cli(ram, vp, ["seal", "--pass-stdin"], "right\n").returncode, 0)
            original = vp.read_bytes()
            for argv in (["seal", "--pass-stdin"], ["admin-password-reset", "--pass-stdin"]):
                res = _run_vault_cli(ram, vp, argv, "typo\n")
                self.assertNotEqual(res.returncode, 0, argv)
                self.assertEqual(vp.read_bytes(), original, f"{argv} must not touch the vault")

    def test_client_params_never_include_admin_hash(self) -> None:
        import contextlib
        import io

        with tempfile.TemporaryDirectory() as td:
            ram = pathlib.Path(td)
            vault = _vault_module(ram, "fortress_vault_s9e")
            sec = dict(MOCK_PARAMS)
            vault.new_admin_password = lambda: self.KNOWN_PW
            with contextlib.redirect_stdout(io.StringIO()):
                vault.upgrade_secrets(sec)
            (ram / "portal.json").write_text(json.dumps(sec), encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                vault.cmd_client_params(None)
            self.assertNotIn("adguard_admin", buf.getvalue())

    def test_fortressctl_reset_is_the_only_two_word_command(self) -> None:
        ctl = (ROOT / "server" / "fortressctl").read_text(encoding="utf-8")
        self.assertIn('[[ $# -eq 1 && "$1" == "reset" ]] || usage', ctl)
        self.assertIn("admin-password-reset --pass-stdin", ctl)


class PerServiceIsolationTests(unittest.TestCase):
    """S10: one account per service; each rendered file holds only what its service needs."""

    SERVER_ONLY = ("reality_private_key", "wg_server_private_key", "wg_client_public_key",
                   "adguard_admin_user", "adguard_admin_bcrypt")

    def _render(self, td: str, name: str):
        ram = pathlib.Path(td) / "ram"
        vault = _vault_module(ram, name)
        sec = dict(MOCK_PARAMS)
        _quiet(vault.upgrade_secrets, sec)
        vault.render_configs(sec)
        return vault, ram, sec

    def test_portal_json_is_client_subset_and_master_is_complete(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault, ram, sec = self._render(td, "fortress_vault_s10a")
            portal = json.loads((ram / "portal.json").read_text(encoding="utf-8"))
            self.assertEqual(set(portal) - {"device", "traffic_login", "device_params"},
                             {*vault.CLIENT_KEYS, "ipv6", "server_ipv6", "anytls_host", "pq_quic_only", "portal_pq_only",
                              "cdn_ipv4"})  # P8; F6: the CDN address the server looked up
            for k in self.SERVER_ONLY:
                self.assertNotIn(k, portal)
            master = json.loads((ram / "secrets.json").read_text(encoding="utf-8"))
            self.assertEqual(master, sec)

    def test_ownership_plan(self) -> None:
        vault = _load_mod("fortress_vault_s10b", ROOT / "server" / "fortress-vault.py")
        plan = vault.OWNERSHIP_PLAN
        self.assertEqual(plan["secrets.json"], ("root", "root", 0o600))
        self.assertEqual(plan["sing-box.json"], ("fortress-sb", "fortress-sb", 0o600))
        self.assertEqual(plan["portal.json"], ("fortress-portal", "fortress-portal", 0o600))
        self.assertEqual(plan["adguard/AdGuardHome.yaml"], ("fortress-dns", "fortress-dns", 0o600))
        self.assertEqual(plan["tls/*"], ("root", "fortress-tls", 0o640))
        self.assertEqual(plan["wg/wg0.conf"][2], 0o600)
        for rel, (_owner, group, mode) in plan.items():
            if mode & 0o040 and not rel.endswith("/*") and rel not in (".", "tls"):
                self.fail(f"{rel} is group-readable")
            if group == "fortress":
                self.assertEqual(rel, ".", "the shared group may only traverse the RAM root")
        self.assertEqual(vault.plan_for("lego/certificates", True)[2], 0o700)
        self.assertEqual(vault.plan_for("lego/certificates/x.key", False)[2], 0o600)
        self.assertEqual(vault.plan_for("unknown.bin", False), ("root", "root", 0o600))

    def test_file_modes_on_posix(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX permission bits only")
        import stat

        with tempfile.TemporaryDirectory() as td:
            vault, ram, _ = self._render(td, "fortress_vault_s10c")
            for rel in ("secrets.json", "sing-box.json", "portal.json", "adguard/AdGuardHome.yaml", "wg/wg0.conf"):
                self.assertEqual(stat.S_IMODE((ram / rel).stat().st_mode), 0o600, rel)

    def test_legacy_v2_portal_json_is_read_then_split(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ram = pathlib.Path(td) / "ram"
            ram.mkdir()
            vault = _vault_module(ram, "fortress_vault_s10d")
            legacy = dict(MOCK_PARAMS)
            _quiet(vault.upgrade_secrets, legacy)
            (ram / "portal.json").write_text(json.dumps(legacy), encoding="utf-8")
            self.assertEqual(vault._load_runtime_secrets(), legacy)
            vault.render_configs(vault._load_runtime_secrets())
            self.assertNotIn("reality_private_key", json.loads((ram / "portal.json").read_text(encoding="utf-8")))
            # The render adds only the host fact server_ipv6 (none on this test host).
            self.assertEqual(vault._load_runtime_secrets(), {**legacy, "server_ipv6": ""})

    def test_restore_ignores_paths_outside_tls_and_lego(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ram = pathlib.Path(td) / "ram"
            ram.mkdir()
            vault = _vault_module(ram, "fortress_vault_s10e")
            blob = "dGVzdA=="
            vault._restore_tls_tree({"tls/fullchain.pem": blob, "../escape.txt": blob,
                                     "sing-box.json": blob, "lego/certificates/a.crt": blob})
            self.assertTrue((ram / "tls" / "fullchain.pem").exists())
            self.assertTrue((ram / "lego" / "certificates" / "a.crt").exists())
            self.assertFalse((pathlib.Path(td) / "escape.txt").exists())
            self.assertFalse((ram / "sing-box.json").exists())

    def test_units_and_provisioning_use_separate_accounts(self) -> None:
        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        self.assertNotRegex(deploy, r"(?m)^User=fortress$")
        for unit, user in (("adguardhome", "fortress-dns"), ("sing-box", "fortress-sb"),
                           ("wstunnel", "fortress-ws"), ("fortress-portal", "fortress-portal")):
            block = deploy[deploy.index(f"/etc/systemd/system/{unit}.service"):]
            block = block[:block.index("\nEOF")]
            self.assertIn(f"User={user}\nGroup={user}\nSupplementaryGroups=fortress fortress-tls", block, unit)
        ram = (ROOT / "server" / "ram-runtime.sh").read_text(encoding="utf-8")
        self.assertIn("for svc in fortress-dns fortress-sb fortress-portal fortress-ws; do", ram)
        self.assertNotIn("chown -R root:fortress", ram)
        acme = (ROOT / "server" / "acme-duckdns.sh").read_text(encoding="utf-8")
        self.assertIn("-g fortress-tls", acme)
        self.assertNotRegex(acme, r"-g fortress\s")


def _render_server(td: str, name: str, params: dict | None = None):
    """Render all server configs into <td>/ram with a throwaway cert; returns (vault, ram, sing-box cfg)."""
    ram = pathlib.Path(td) / "ram"
    (ram / "tls").mkdir(parents=True)
    _make_test_cert(ram / "tls", ("example-portal.duckdns.org", "localhost"))
    vault = _vault_module(ram, name)
    sec = dict(params or MOCK_PARAMS)
    _quiet(vault.upgrade_secrets, sec)
    vault.render_configs(sec)
    return vault, ram, json.loads((ram / "sing-box.json").read_text(encoding="utf-8"))


class ServerRoutingTests(unittest.TestCase):
    """S11: tunnel clients cannot reach private, special-purpose or the server's own addresses."""

    REQUIRED = {"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
                "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::1/128",
                "::ffff:0:0/96", "64:ff9b::/96", "fc00::/7", "fe80::/10"}

    def test_reject_list_is_complete_and_includes_own_ip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, _, cfg = _render_server(td, "fortress_vault_s11a")
        rules = cfg["route"]["rules"]
        reject = [r for r in rules if r.get("action") == "reject" and "ip_cidr" in r]  # P8: the -traffic DNS reject has no ip_cidr
        self.assertEqual(len(reject), 1)
        cidrs = set(reject[0]["ip_cidr"])
        self.assertTrue(self.REQUIRED <= cidrs, f"missing: {self.REQUIRED - cidrs}")
        self.assertIn(MOCK_PARAMS["server_ipv4"] + "/32", cidrs)

    def test_own_portal_ports_are_reached_via_loopback_before_reject(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, _, cfg = _render_server(td, "fortress_vault_s11b")
        rules = cfg["route"]["rules"]
        idx = [i for i, r in enumerate(rules) if r.get("override_address") == "127.0.0.1"]
        got = {tuple(rules[i]["network"]): rules[i]["port"] for i in idx}
        # Portal, AdGuard HTTPS (DoH/login), DoT/DoQ and the 443 router, reached via loopback (F3).
        self.assertEqual(got, {("tcp",): [443, 853, 8443, 8445], ("udp",): [853, 8445]})
        reject = next(j for j, r in enumerate(rules) if r.get("action") == "reject" and "ip_cidr" in r)
        for i in idx:
            self.assertEqual(rules[i]["ip_cidr"], [MOCK_PARAMS["server_ipv4"] + "/32"])
            self.assertLess(i, reject)

    def test_rendered_server_config_has_no_placeholders_and_passes_singbox_check(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, ram, _ = _render_server(td, "fortress_vault_s11c")
            text = (ram / "sing-box.json").read_text(encoding="utf-8")
            self.assertNotRegex(text, r"__[A-Z0-9_]+__")
            sb = _find_singbox()
            if not sb:
                _skip_unless_ci(self, "sing-box binary not found locally for schema check")
            res = subprocess.run([sb, "check", "-c", str(ram / "sing-box.json")], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


class KeyRotationTests(unittest.TestCase):
    """Scheduled key rotation (key_rotation_days): every device gets new UUIDs and WireGuard keys;
    the previous ones keep working through a grace period while clients refresh, then go."""

    DEVICES = {"pc": "pc-0123456789abcdef", "phone": "phone-fedcba9876543210"}
    PS1 = ROOT / "client" / "windows" / "fortress.ps1"

    def test_setting_is_checked(self) -> None:
        vault = _load_mod("fortress_vault_kr0", ROOT / "server" / "fortress-vault.py")
        self.assertEqual(vault.key_rotation_days({}), 0)
        for ok, want in ((0, 0), ("90", 90), (30, 30), (365, 365)):
            self.assertEqual(vault.key_rotation_days({"key_rotation_days": ok}), want)
        for bad in (1, 29, 366, "-5", "90d", "1e3", " "):
            with self.assertRaises(SystemExit, msg=repr(bad)):
                vault.key_rotation_days({"key_rotation_days": bad})

    def test_schedule_grace_period_and_server_users(self) -> None:
        day, t0 = 86400, 1_800_000_000
        with tempfile.TemporaryDirectory() as td:
            ram = pathlib.Path(td) / "ram"
            (ram / "tls").mkdir(parents=True)
            _make_test_cert(ram / "tls", ("example-portal.duckdns.org", "localhost"))
            vault = _vault_module(ram, "fortress_vault_kr1")
            sec = {**MOCK_PARAMS, "devices": dict(self.DEVICES), "key_rotation_days": 90}
            _quiet(vault.upgrade_secrets, sec)
            suffix = vault.TRAFFIC_SUFFIX

            def rendered() -> tuple[set, str]:
                vault.render_configs(sec)
                cfg = json.loads((ram / "sing-box.json").read_text(encoding="utf-8"))
                vless = next(i for i in cfg["inbounds"] if i["tag"] == "vless-reality-in")
                return {u["uuid"] for u in vless["users"]}, (ram / "wg" / "wg0.conf").read_text(encoding="utf-8")

            self.assertEqual(vault.scheduled_rotation(sec, t0), "started", "the clock starts; no new keys yet")
            self.assertEqual(vault.scheduled_rotation(sec, t0 + 89 * day), "")
            old = {n: (lg["uuid"], lg["traffic"]["uuid"], lg["wg_public_key"], lg["wg_ip"])
                   for n, lg in sec["device_logins"].items()}
            self.assertEqual(vault.scheduled_rotation(sec, t0 + 90 * day), "rotated")
            ips = []
            for n, lg in sec["device_logins"].items():
                u, tu, pub, ip = old[n]
                self.assertEqual((lg["previous"]["uuid"], lg["previous"]["traffic_uuid"],
                                  lg["previous"]["wg_public_key"], lg["previous"]["wg_ip"]), old[n])
                self.assertTrue(lg["uuid"] != u and lg["traffic"]["uuid"] != tu and lg["wg_public_key"] != pub)
                ips += [lg["wg_ip"], ip]
            self.assertEqual(len(set(ips)), len(ips), "no address is shared during the grace period")
            pairs = {(n, u) for n, u, _ in vault.uuid_users(sec)}
            for n, (u, tu, _, _) in old.items():
                self.assertIn((n, u), pairs)
                self.assertIn((n + suffix, tu), pairs, "the previous key routes like its device")

            users, wg = rendered()
            for n, lg in sec["device_logins"].items():
                self.assertTrue({old[n][0], old[n][1], lg["uuid"], lg["traffic"]["uuid"]} <= users)
                self.assertIn(f"PublicKey = {old[n][2]}", wg)
                self.assertIn(f"AllowedIPs = {old[n][3]}/32", wg)
                self.assertIn(f"PublicKey = {lg['wg_public_key']}", wg)
            sb = _find_singbox()
            if sb:   # the same user name twice (old and new key) is valid
                res = subprocess.run([sb, "check", "-c", str(ram / "sing-box.json")], capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

            self.assertEqual(vault.scheduled_rotation(sec, t0 + 103 * day), "", "still in the grace period")
            self.assertEqual(vault.scheduled_rotation(sec, t0 + 104 * day), "expired")
            self.assertFalse(any(lg.get("previous") for lg in sec["device_logins"].values()))
            users, wg = rendered()
            for u, tu, pub, _ in old.values():
                self.assertFalse({u, tu} & users, "the old keys no longer connect")
                self.assertNotIn(pub, wg)
            # The next rotation counts from the last one; switching the setting off stops rotating
            # but still ends a grace period.
            self.assertEqual(vault.scheduled_rotation(sec, t0 + 179 * day), "")
            self.assertEqual(vault.scheduled_rotation(sec, t0 + 180 * day), "rotated")
            sec["key_rotation_days"] = 0
            self.assertEqual(vault.scheduled_rotation(sec, t0 + 400 * day), "expired")
            self.assertEqual(vault.scheduled_rotation(sec, t0 + 800 * day), "")

    def test_server_timer_runs_unattended(self) -> None:
        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        unit = deploy[deploy.index("/etc/systemd/system/fortress-rotate.service"):]
        unit = unit[:unit.index("\nEOF")]
        self.assertIn("fortress-vault.py auto-rotate", unit)
        self.assertIn("ProtectSystem=strict", unit)
        self.assertIn("systemctl enable --now fortress-rotate.timer", deploy)
        self.assertIn('--key-rotation-days "${FORTRESS_KEY_ROTATION_DAYS:-}"', deploy)
        src = (ROOT / "server" / "fortress-vault.py").read_text(encoding="utf-8")
        body = src[src.index("def cmd_auto_rotate"):src.index("def cmd_admin_password_reset")]
        self.assertIn("seal_vault(_bundle(sec), None, salt=rk[0], key=rk[1])", body, "never the passphrase")

    def test_pc_refresh_takes_new_keys_and_falls_back(self) -> None:
        """The Windows refresh task: unchanged keys change nothing; new ones restart the running
        mode; keys that fail there put the previous ones back; another server's answer is refused."""
        if os.name != "nt":
            self.skipTest("PowerShell on Windows")
        old = {"domain": "example-portal.duckdns.org", "server_ipv4": "203.0.113.10",
               "sub_token": "ft_sec_" + "a" * 64, "portal_port": 8443,
               "uuid": "11111111-1111-4111-8111-111111111111", "wg_client_private_key": "A" * 43 + "=",
               "wg_client_ip": "10.8.0.2/24", "wg_preshared_key": "B" * 43 + "=",
               "traffic_login": {"uuid": "22222222-2222-4222-8222-222222222222"}}
        new = {**old, "uuid": "33333333-3333-4333-8333-333333333333", "wg_client_private_key": "C" * 43 + "=",
               "wg_client_ip": "10.8.0.4/24", "traffic_login": {"uuid": "44444444-4444-4444-8444-444444444444"}}
        cases = {"same": (old, "full", ""), "new": (new, "full", ""), "fails": (new, "traffic", "fail-new"),
                 "off": (new, "off", ""), "other": ({**new, "domain": "elsewhere.duckdns.org"}, "full", "")}
        with tempfile.TemporaryDirectory() as td:
            for name, (answer, mode, fail) in cases.items():
                d = pathlib.Path(td) / name
                d.mkdir()
                (d / "params.json").write_text(json.dumps(old), encoding="utf-8")
                (d / "answer.json").write_text(json.dumps(answer), encoding="utf-8")
                pre = (f"$ParamsPath='{d / 'params.json'}'; $DataDir='{d}'; $global:applied=@()\n"
                       "function Assert-Admin {}\n"
                       f"function Get-PortalParams($u, $dn, $ip) {{ $global:url=\"$u|$dn|$ip\"; Get-Content -Raw '{d / 'answer.json'}' }}\n"
                       f"function Get-CurrentMode {{ '{mode}' }}\n"
                       "function Apply-Mode($m) { $u=(Get-Content -Raw $ParamsPath | ConvertFrom-Json).uuid;"
                       " $global:applied += \"$m/$u\";"
                       f" if ('{fail}' -eq 'fail-new' -and $u -like '3333*') {{ throw 'no handshake' }} }}\n")
                call = ("try { $r = Update-ParamsFromPortal } catch { $r = 'ERR ' + $_.Exception.Message }\n"
                        "@{r=$r; url=$global:url; applied=@($global:applied)} | ConvertTo-Json -Compress")
                res = _run_ps_functions(self.PS1, ["Test-RefreshedParams", "Update-ParamsFromPortal", "Test-CdnParams"], call, pre)
                self.assertEqual(res.returncode, 0, res.stderr)
                out = json.loads(res.stdout.strip().splitlines()[-1])
                now = json.loads((d / "params.json").read_text(encoding="utf-8-sig"))
                self.assertEqual(out["url"], f"https://example-portal.duckdns.org:8443/sub/{old['sub_token']}?format=params"
                                             "|example-portal.duckdns.org|203.0.113.10", "dials the known address")
                if name == "same":
                    self.assertEqual((out["r"], out["applied"], now), ("keys unchanged", [], old))
                elif name == "new":
                    self.assertIn("full restarted", out["r"])
                    self.assertEqual((out["applied"], now), (["full/" + new["uuid"]], new))
                    self.assertEqual(json.loads((d / "params.previous.json").read_text(encoding="utf-8-sig")), old)
                elif name == "fails":
                    self.assertRegex(out["r"], r"^ERR The new keys did not work.*no handshake")
                    self.assertEqual((out["applied"], now), (["traffic/" + new["uuid"], "traffic/" + old["uuid"]], old))
                elif name == "off":
                    self.assertIn("next start", out["r"])
                    self.assertEqual((out["applied"], now), ([], new))
                else:
                    self.assertRegex(out["r"], r"^ERR The portal's answer was not this device's")
                    self.assertEqual((out["applied"], now), ([], old))

    def test_pc_refresh_takes_a_new_backup_route_address(self) -> None:
        """F6: the CDN address comes from the server's lookup. The refresh takes it when the route
        is new or the address dialled is gone from the server's answers; a reorder changes nothing."""
        if os.name != "nt":
            self.skipTest("PowerShell on Windows")
        base = {"domain": "example-portal.duckdns.org", "server_ipv4": "203.0.113.10",
                "sub_token": "ft_sec_" + "a" * 64, "portal_port": 8443,
                "uuid": "11111111-1111-4111-8111-111111111111", "cdn_host": CDN_HOST, "cdn_path": "/" + "c" * 24}
        a, b, c = CDN_IPV4, "192.0.2.81", "192.0.2.82"
        cases = {   # name: (installed, answer, taken)
            "first address": ({k: v for k, v in base.items()}, {**base, "cdn_ipv4": [a, b]}, True),
            "reordered": ({**base, "cdn_ipv4": [a, b]}, {**base, "cdn_ipv4": [b, c, a]}, False),
            "moved": ({**base, "cdn_ipv4": [a, b]}, {**base, "cdn_ipv4": [b, c]}, True),
            "route off": ({**base, "cdn_ipv4": [a]}, {**base, "cdn_host": "", "cdn_path": "", "cdn_ipv4": []}, True),
        }
        with tempfile.TemporaryDirectory() as td:
            for name, (old, answer, taken) in cases.items():
                with self.subTest(name):
                    d = pathlib.Path(td) / name.replace(" ", "-")
                    d.mkdir()
                    (d / "params.json").write_text(json.dumps(old), encoding="utf-8")
                    (d / "answer.json").write_text(json.dumps(answer), encoding="utf-8")
                    pre = (f"$ParamsPath='{d / 'params.json'}'; $DataDir='{d}'; $global:applied=@()\n"
                           "function Assert-Admin {}\n"
                           f"function Get-PortalParams($u, $dn, $ip) {{ Get-Content -Raw '{d / 'answer.json'}' }}\n"
                           "function Get-CurrentMode { 'full' }\n"
                           "function Apply-Mode($m) { $global:applied += $m }\n")
                    call = ("try { $r = Update-ParamsFromPortal } catch { $r = 'ERR ' + $_.Exception.Message }\n"
                            "@{r=$r; applied=@($global:applied)} | ConvertTo-Json -Compress")
                    res = _run_ps_functions(self.PS1, ["Test-RefreshedParams", "Update-ParamsFromPortal", "Test-CdnParams"],
                                            call, pre)
                    self.assertEqual(res.returncode, 0, res.stderr)
                    out = json.loads(res.stdout.strip().splitlines()[-1])
                    now = json.loads((d / "params.json").read_text(encoding="utf-8-sig"))
                    if taken:
                        self.assertIn("backup route address", out["r"])
                        self.assertEqual((out["applied"], now), (["full"], answer))
                    else:
                        self.assertEqual((out["r"], out["applied"], now), ("keys unchanged", [], old))

    def test_pc_refresh_never_looks_the_name_up(self) -> None:
        """Owner 2026-12-08: the daily refresh (which also runs in Off) connects to the server's
        known address; the name is only the TLS server name. Run with the real sing-box: a
        .invalid name has no DNS answer, so the fetch works only through the pinned address."""
        if os.name != "nt":
            self.skipTest("PowerShell on Windows")
        sb = _find_singbox()
        if not sb:
            self.skipTest("no sing-box binary")
        with tempfile.TemporaryDirectory() as td:
            (pathlib.Path(td) / "p.txt").write_text("params-ok", encoding="utf-8")
            handler = functools.partial(SimpleHTTPRequestHandler, directory=td)
            srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                url = f"http://fortress-probe.invalid:{srv.server_address[1]}/p.txt"
                pre = f"$InstallDir='{pathlib.Path(sb).parent}'"
                call = (f"$r = Get-PortalParams '{url}' 'fortress-probe.invalid' '127.0.0.1'\n"
                        f"$left = @(Get-ChildItem ([IO.Path]::GetTempPath()) -Filter 'tmp*.tmp' | Where-Object {{ $_.LastWriteTime -gt (Get-Date).AddSeconds(-60) -and (Select-String -LiteralPath $_.FullName -Pattern 'fortress-probe' -Quiet) }}).Count\n"
                        "\"$r|$left\"")
                if pathlib.Path(sb).name != "sing-box.exe":
                    self.skipTest("the PowerShell client runs sing-box.exe")
                res = _run_ps_functions(self.PS1, ["New-PinnedFetchConfig", "Get-PortalParams", "Invoke-PinnedFetch"], call, pre)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(res.stdout.strip().splitlines()[-1], "params-ok|0", "fetched by address; pin file removed")
                bad = _run_ps_functions(self.PS1, ["New-PinnedFetchConfig", "Get-PortalParams", "Invoke-PinnedFetch"],
                                        f"try {{ Get-PortalParams '{url}' 'fortress-probe.invalid' 'not-an-ip' }} catch {{ 'refused: ' + $_ }}", pre)
                self.assertIn("refused: params.json has no usable server address", bad.stdout)
            finally:
                srv.shutdown()
                srv.server_close()


class NetworkCardBlockTests(unittest.TestCase):
    """Seen live 2026-12-08: while Full started, programs that Windows Firewall allows by rules of
    their own (and Windows' DNS client, by its built-in rule) sent outside the tunnel; the default
    block does not stop them. Full now adds a BLOCK rule on the physical cards for every address
    except the server, the LAN and special ranges (block rules beat allow rules)."""

    PS1 = ROOT / "client" / "windows" / "fortress.ps1"

    @staticmethod
    def _ranges(text: list[str]) -> list[tuple]:
        out = []
        for r in text:
            a, _, b = r.partition("-")
            out.append((ipaddress.ip_address(a), ipaddress.ip_address(b or a)))
        return out

    def _inside(self, ranges, addr: str) -> bool:
        a = ipaddress.ip_address(addr)
        return any(lo.version == a.version and lo <= a <= hi for lo, hi in ranges)

    def test_outside_ranges_are_the_exact_complement(self) -> None:
        keep4 = ["203.0.113.10/32", "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
                 "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3", "198.51.100.7/24"]
        keep6 = ["::/127", "fe80::/10", "fc00::/7", "ff00::/8"]
        call = ("@{ v4 = @(Get-OutsideRanges @('" + "','".join(keep4) + "') 4); v6 = @(Get-OutsideRanges @('"
                + "','".join(keep6) + "') 6) } | ConvertTo-Json -Compress")
        res = _run_ps_functions(self.PS1, ["Get-OutsideRanges"], call)
        self.assertEqual(res.returncode, 0, res.stderr)
        out = json.loads(res.stdout.strip().splitlines()[-1])
        for fam, keep, total in ((out["v4"], keep4, 2 ** 32), (out["v6"], keep6, 2 ** 128)):
            rng = self._ranges(fam)
            nets = [ipaddress.ip_network(k, strict=False) for k in keep]
            # disjoint from every kept prefix, and together they cover the whole address space
            for lo, hi in rng:
                for n in nets:
                    self.assertFalse(int(lo) <= int(n[-1]) and int(n[0]) <= int(hi), f"{lo}-{hi} overlaps {n}")
            merged = sorted({(int(n[0]), int(n[-1])) for n in nets})
            kept, end = 0, -1
            for a, b in merged:
                if b > end:
                    kept += b - max(a, end + 1) + 1
                    end = b
            self.assertEqual(sum(int(hi) - int(lo) + 1 for lo, hi in rng) + kept, total)
        v4, v6 = self._ranges(out["v4"]), self._ranges(out["v6"])
        for addr, blocked in (("8.8.8.8", True), ("1.1.1.1", True), ("203.0.113.9", True), ("203.0.113.11", True),
                              ("203.0.113.10", False), ("198.51.100.200", False), ("192.168.1.5", False),
                              ("100.64.0.1", False), ("255.255.255.255", False), ("239.255.255.250", False)):
            self.assertEqual(self._inside(v4, addr), blocked, addr)
        for addr, blocked in (("2001:db8::1", True), ("2606:4700::1111", True), ("fe80::1", False),
                              ("fd00::1", False), ("ff02::1", False), ("::1", False)):
            self.assertEqual(self._inside(v6, addr), blocked, addr)

    def _spec(self, mode: str, choice: str, cards: str = "@([pscustomobject]@{Name='Wi-Fi'})", start: bool = False):
        with tempfile.TemporaryDirectory() as td:
            params = pathlib.Path(td) / "params.json"
            params.write_text(json.dumps(CDN_PARAMS), encoding="utf-8")
            (pathlib.Path(td) / "doh-providers.json").write_text(
                json.dumps({"domains": ["dns.example"], "ipv4": ["45.90.28.0/24", "9.9.9.0/24"]}), encoding="utf-8")
            pre = (f"$ParamsPath = '{params}'; $InstallDir = '{td}'; $FwGroup = 'SovereignFortress KS'\n"
                   "$ProtocolChoices = @('auto', 'stealth', 'quantum-safe', 'vless-reality', 'hy2-std', 'tuic-v5', 'ss2022', 'hy2-sal', 'anytls', 'cdn-vmess', 'wg', 'wg-tcp')\n"
                   f"function Get-ProtocolChoice {{ '{choice}' }}\n"
                   f"function Get-NetAdapter {{ {cards} }}\n"
                   # Live 2026-12-08: a lookup here was plain DNS for the CDN name outside the tunnel.
                   "function Resolve-DnsName { throw 'the card block looked a name up' }\n"
                   "function Get-NetIPAddress { @([pscustomobject]@{IPAddress='198.51.100.7'; PrefixLength=24; AddressFamily='IPv4'},"
                   " [pscustomobject]@{IPAddress='fe80::5%7'; PrefixLength=64; AddressFamily='IPv6'}) }\n")
            sw = " -StartWindow" if start else ""
            res = _run_ps_functions(self.PS1, ["Get-OutsideBlockSpec", "Get-OutsideRanges", "Resolve-Protocol", "Test-WgParams",
                                               "Test-CdnParams"],
                                    f"$s = @(Get-OutsideBlockSpec '{mode}'{sw} | Where-Object {{ $_ }}); "
                                    "if ($s.Count) { ConvertTo-Json -InputObject $s -Compress -Depth 4 } else { 'none' }", pre)
            self.assertEqual(res.returncode, 0, res.stderr)
            last = res.stdout.strip().splitlines()[-1]
            return None if last == "none" else json.loads(last)

    @staticmethod
    def _card(specs: list) -> list:
        return [s for s in specs if "nothing else leaves" in s["DisplayName"]]

    def test_full_blocks_dns_on_the_card_even_to_the_lan(self) -> None:
        """Live 2026-12-09 (capture, phone hotspot with IPv6): sing-box stopped in Full, kill switch
        holding: Windows sent internet names in plain DNS to the router over IPv4 and IPv6, which
        the LAN allowance let through. Full blocks ports 53/853 on the card to every address."""
        for choice in ("quantum-safe", "cdn-vmess"):
            for start in (False, True):
                specs = self._spec("full", choice, start=start)
                dns = [s for s in specs if "no DNS on the network card" in s["DisplayName"]]
                self.assertEqual(sorted(s["Protocol"] for s in dns), ["TCP", "UDP"], choice)
                for s in dns:
                    self.assertEqual((s["Action"], s["Direction"], s["InterfaceAlias"]), ("Block", "Outbound", ["Wi-Fi"]))
                    self.assertEqual(s["RemotePort"], ["53", "853"])
                    self.assertNotIn("RemoteAddress", s, "every address, the router and the LAN included")
        for start in (False, True):   # Traffic keeps this PC's own DNS (SPEC 1, mode B)
            self.assertFalse([s for s in (self._spec("traffic", "quantum-safe", start=start) or [])
                              if "no DNS" in s["DisplayName"]])

    def test_full_blocks_the_card_for_everything_but_the_server(self) -> None:
        for start in (False, True):
            specs = self._card(self._spec("full", "quantum-safe", start=start))
            self.assertEqual(len(specs), 1)
            s = specs[0]
            self.assertEqual((s["Action"], s["Direction"], s["InterfaceAlias"]), ("Block", "Outbound", ["Wi-Fi"]))
            self.assertNotIn("starts", s["DisplayName"], "Full on a direct choice: always, not lifted after the start")
            rng = self._ranges(s["RemoteAddress"])
            self.assertFalse(self._inside(rng, CDN_PARAMS["server_ipv4"]), "the tunnel itself")
            self.assertFalse(self._inside(rng, "198.51.100.42"), "the card's own subnet (LAN)")
            self.assertTrue(self._inside(rng, "45.90.28.119"), "a public DNS server")
            self.assertTrue(self._inside(rng, "2001:db8::1"))
            self.assertTrue(self._inside(rng, CDN_IPV4), "no backup route on this choice: the CDN is outside too")

    def test_full_on_the_backup_route_keeps_only_the_servers_cdn_address(self) -> None:
        # The CDN address comes from the server (no lookup here), so Full blocks the card on the
        # backup route too, always, with that one address open.
        for choice in ("auto", "stealth", "cdn-vmess"):
            for start in (False, True):
                specs = self._card(self._spec("full", choice, start=start))
                self.assertEqual(len(specs), 1, choice)
                self.assertNotIn("starts", specs[0]["DisplayName"], f"{choice}: always")
                rng = self._ranges(specs[0]["RemoteAddress"])
                self.assertFalse(self._inside(rng, CDN_IPV4), f"{choice}: the address the server sent")
                self.assertFalse(self._inside(rng, CDN_PARAMS["server_ipv4"]), choice)
                self.assertTrue(self._inside(rng, "192.0.2.77"), f"{choice}: any other CDN address")
                self.assertTrue(self._inside(rng, "203.0.113.50"), choice)

    def test_traffic_blocks_the_card_while_the_tunnel_starts(self) -> None:
        # SPEC 1 "prohibited on the physical NIC": Traffic = Full plus this PC's own DNS.
        self.assertIsNone(self._spec("traffic", "quantum-safe"), "after the start Traffic's DNS leaves this PC's own way")
        self.assertIsNone(self._spec("traffic", "cdn-vmess"))
        specs = self._spec("traffic", "quantum-safe", start=True)
        self.assertEqual(sorted(s["Protocol"] for s in specs), ["TCP", "UDP"])
        for s in specs:
            self.assertEqual((s["Action"], s["InterfaceAlias"]), ("Block", ["Wi-Fi"]))
            self.assertIn("while the tunnel starts", s["DisplayName"])
            self.assertEqual(s["RemotePort"], ["1-52", "54-852", "854-65535"], "DNS ports 53/853 stay open")
            rng = self._ranges(s["RemoteAddress"])
            self.assertFalse(self._inside(rng, CDN_PARAMS["server_ipv4"]))
            self.assertFalse(self._inside(rng, "45.90.28.119"), "DoH providers stay open in Traffic")
            self.assertTrue(self._inside(rng, "203.0.113.50"), "an ordinary site")
        for choice in ("auto", "cdn-vmess"):
            specs = self._spec("traffic", choice, start=True)
            for s in specs:
                self.assertIn("while the tunnel starts", s["DisplayName"])
                rng = self._ranges(s["RemoteAddress"])
                self.assertFalse(self._inside(rng, CDN_PARAMS["server_ipv4"]), choice)
                self.assertFalse(self._inside(rng, CDN_IPV4), f"{choice}: the backup route can start")
                self.assertTrue(self._inside(rng, "203.0.113.50"))
                self.assertTrue(self._inside(rng, "192.0.2.77"), f"{choice}: any other CDN address")
        self.assertIsNone(self._spec("full", "quantum-safe", "@()", start=True), "never a block rule without an interface")
        self.assertIsNone(self._spec("traffic", "quantum-safe", "@()", start=True))

class OutsideConnectionTests(unittest.TestCase):
    """Seen live 2026-12-08 (packet capture on the Wi-Fi card in Full mode): TCP connections opened
    before the tunnel kept running outside it. Full and Traffic now reset them, so programs
    reconnect through the tunnel."""

    PS1 = ROOT / "client" / "windows" / "fortress.ps1"
    FNS = ["Test-LocalAddress", "Get-OutsideTcpConnections", "Close-OutsideConnections", "Block-OutsideIpv6Flow"]

    def test_only_connections_outside_the_tunnel_are_reset(self) -> None:
        if os.name != "nt":
            self.skipTest("PowerShell on Windows")
        rows = [  # local, lport, remote, rport, pid
            ("192.168.1.5", 50001, "198.51.100.20", 443, 100),   # opened before: reset
            ("192.168.1.5", 50002, "198.51.100.30", 443, 101),   # opened before: reset (fails here)
            ("192.168.1.5", 50003, "203.0.113.10", 443, 102),    # the server: kept
            ("192.168.1.5", 50004, "198.51.100.9", 443, 7),      # sing-box itself: kept
            ("172.19.0.1", 50005, "192.0.2.34", 443, 103),    # inside the tunnel: kept
            ("192.168.1.5", 50006, "192.168.1.20", 445, 104),    # the LAN: kept
            ("127.0.0.1", 50007, "127.0.0.1", 9090, 105),        # loopback: kept
            ("2001:db8::5", 50008, "2001:db8:1::1", 443, 106),    # IPv6: no reset in Windows: blocked on the card
            ("fdfe:dcba:9876::1", 50009, "2001:db8:1::2", 443, 107),  # IPv6 inside the tunnel: kept
        ]
        objs = ",".join(f"[pscustomobject]@{{LocalAddress='{a}';LocalPort={b};RemoteAddress='{c}';RemotePort={d};OwningProcess={e}}}"
                        for a, b, c, d, e in rows)
        pre = ("function Get-NetIPAddress { [pscustomobject]@{IPAddress='172.19.0.1'}; [pscustomobject]@{IPAddress='fdfe:dcba:9876::1'} }\n"
               "function Get-Process { [pscustomobject]@{Id=7} }\n"
               f"function Get-NetTCPConnection {{ @({objs}) }}\n"
               "function Get-NetAdapter { [pscustomobject]@{Name='Wi-Fi'} }\n"
               "$FwGroup = 'SovereignFortress KS'\n"
               "$global:rules=@()\n"
               "function New-NetFirewallRule { param($Group,$DisplayName,$Direction,$Action,$Profile,$Protocol,$LocalPort,$RemoteAddress,$RemotePort,$InterfaceAlias,$ErrorAction)\n"
               "  $global:rules += [pscustomobject]@{g=$Group; a=$Action; d=$Direction; p=$Protocol; lp=[string]$LocalPort; ra=$RemoteAddress; rp=[string]$RemotePort; i=@($InterfaceAlias)} }\n"
               "$global:resets=@()\n"
               "function Reset-TcpConnection($la,$lp,$ra,$rp) { $global:resets += \"$ra`:$rp\"; if ($ra -eq '198.51.100.30') { 87 } else { 0 } }\n")
        call = "$s = Close-OutsideConnections '203.0.113.10'\n@{s=$s; r=@($global:resets); f=@($global:rules)} | ConvertTo-Json -Compress -Depth 4"
        res = _run_ps_functions(self.PS1, self.FNS, call, pre)
        self.assertEqual(res.returncode, 0, res.stderr)
        out = json.loads(res.stdout.strip().splitlines()[-1])
        self.assertEqual(out["r"], ["198.51.100.20:443", "198.51.100.30:443"])
        self.assertEqual(out["s"], "connections opened before the tunnel: 1 reset, 1 could not be reset, 1 of 1 over IPv6 blocked on the network card")
        # Live 2026-12-09: an IPv6 connection opened before Traffic kept sending from the card.
        self.assertEqual(out["f"], [{"g": "SovereignFortress KS", "a": "Block", "d": "Outbound", "p": "TCP", "lp": "50008",
                                     "ra": "2001:db8:1::1", "rp": "443", "i": ["Wi-Fi"]}])

    def test_reset_happens_once_the_tunnel_works(self) -> None:
        src = self.PS1.read_text(encoding="utf-8")
        apply = src[src.index("function Apply-Mode("):src.index("function Test-LocalAddress(")]
        ok_path = apply[apply.index('Step-Exclusive "${Mode}: kill switch and status"'):]
        self.assertLess(ok_path.index("Enable-KillSwitch"), ok_path.index("Close-OutsideConnections"),
                        "new connections are blocked outside the tunnel before the old ones are reset")
        self.assertLess(apply.index("if ($problem)"), apply.index("$closed = $(try { Close-OutsideConnections"),
                        "without the card block: only once the tunnel works (earlier, programs with their own firewall rules reconnect outside)")

    def test_reset_count_is_logged(self) -> None:
        """The start runs as a scheduled task whose output nobody sees: the count goes to the
        start-up log (counts only, no addresses), so a live run can show what was reset."""
        src = self.PS1.read_text(encoding="utf-8")
        apply = src[src.index("function Apply-Mode("):src.index("function Test-LocalAddress(")]
        at = apply.index("$closed = $(try { Close-OutsideConnections")
        ok_path = apply[at:apply.index("$err = $_", at)]
        self.assertRegex(ok_path, r'Write-AutostartLog "\$\{Mode\}: .*\$closedEarly.*\$closed"')

    def test_full_resets_as_soon_as_the_card_block_is_up(self) -> None:
        """With Full's network-card block (block beats allow) programs cannot reconnect outside,
        so old connections are reset right when the block goes up; without it, only later."""
        src = self.PS1.read_text(encoding="utf-8")
        apply = src[src.index("function Apply-Mode("):src.index("function Test-LocalAddress(")]
        start = apply[apply.index('Step-Exclusive "${Mode}: stop the old tunnel"'):apply.index("Stop-FortressCore")]
        self.assertIn("Enable-KillSwitch $Mode", start, "the block for the mode being started")
        early = start[start.index("Enable-KillSwitch $Mode"):]
        self.assertRegex(early, r"\$closedEarly = if \(@\(Get-NetFirewallRule -Group \$FwGroup .*'Block' \}\)\.Count\) \{\s*"
                                r"\$\(try \{ Close-OutsideConnections")
        ok_path = apply[apply.index('Step-Exclusive "${Mode}: kill switch and status"'):]
        self.assertIn("Enable-KillSwitch $Mode", ok_path)
        failed = src[src.index("function Stop-FailedStart("):src.index("\nfunction ", src.index("function Stop-FailedStart(") + 1)]
        self.assertIn("Enable-KillSwitch $Mode", failed, "a failed Full start keeps the card block too")

    def test_reset_really_ends_a_connection(self) -> None:
        """The SetTcpEntry call itself, on a loopback connection (needs an elevated prompt)."""
        if os.name != "nt":
            self.skipTest("PowerShell on Windows")
        import ctypes
        if not ctypes.windll.shell32.IsUserAnAdmin():
            self.skipTest("resetting a TCP connection needs administrator rights")
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        cli = socket.create_connection(srv.getsockname(), timeout=10)
        conn, _ = srv.accept()
        try:
            la, lp = cli.getsockname()
            ra, rp = srv.getsockname()
            res = _run_ps_functions(self.PS1, ["Reset-TcpConnection"], f"Reset-TcpConnection '{la}' {lp} '{ra}' {rp}")
            self.assertEqual(res.stdout.strip().splitlines()[-1:], ["0"], res.stderr)
            with self.assertRaises(OSError):
                cli.sendall(b"x")
                cli.recv(1)
                cli.sendall(b"x")
        finally:
            for s in (cli, conn, srv):
                s.close()


class FailedStartKillSwitchTests(unittest.TestCase):
    """A Full/Traffic start that fails (server locked, protocol blocked) keeps the kill switch's
    block when it is armed, and the mode stays chosen so the start-up task retries; without the
    kill switch it goes back to Off (normal connection)."""

    PS1 = ROOT / "client" / "windows" / "fortress.ps1"

    def _run(self, armed: bool | None, mode: str = "full") -> dict:
        if os.name != "nt":
            self.skipTest("PowerShell on Windows")
        with tempfile.TemporaryDirectory() as td:
            ks, sm = pathlib.Path(td) / "ks.txt", pathlib.Path(td) / "mode.txt"
            if armed is not None:   # None: no choice made yet (a fresh install)
                ks.write_text("on" if armed else "off", encoding="utf-8")
            pre = (f"$KillSwitchFlag='{ks}'; $StateMode='{sm}'; $LogDir='logs'; $global:log=@()\n"
                   "function Enable-KillSwitch { $global:log += 'block'; 'pipeline noise' }\n"
                   "function Apply-Off { $global:log += 'off'; 'more noise' }\n")
            call = (f"$m = Stop-FailedStart '{mode}' 'the server did not answer'\n"
                    "$s = if (Test-Path $StateMode) { [string](Get-Content $StateMode -Raw) } else { '' }\n"
                    "@{ m = @($m); log = @($global:log); mode = $s } | ConvertTo-Json -Compress")
            res = _run_ps_functions(self.PS1, ["Test-KillSwitchEnabled", "Stop-FailedStart"], call, pre)
            self.assertEqual(res.returncode, 0, res.stderr)
            return json.loads(res.stdout.strip().splitlines()[-1])

    def test_armed_kill_switch_keeps_blocking(self) -> None:
        out = self._run(True)
        self.assertEqual((out["log"], out["mode"]), (["block"], "full"))
        self.assertEqual(len(out["m"]), 1, "the message must be one string, not pipeline output")
        self.assertIn("kill switch is blocking", out["m"][0])

    def test_kill_switch_is_on_by_default(self) -> None:
        # Owner 2026-12-08 (SPEC Q2): with no choice made, the kill switch is armed.
        out = self._run(None)
        self.assertEqual((out["log"], out["mode"]), (["block"], "full"))

    def test_kill_switch_flag_values(self) -> None:
        if os.name != "nt":
            self.skipTest("PowerShell on Windows")
        with tempfile.TemporaryDirectory() as td:
            ks = pathlib.Path(td) / "ks.txt"
            got = {}
            for label, content in (("missing", None), ("on", "on"), ("off", "off"), ("off+newline", "off\r\n"),
                                   ("empty", ""), ("garbage", "maybe")):
                if ks.exists():
                    ks.unlink()
                if content is not None:
                    ks.write_text(content, encoding="utf-8")
                res = _run_ps_functions(self.PS1, ["Test-KillSwitchEnabled"], "Test-KillSwitchEnabled", f"$KillSwitchFlag='{ks}'")
                self.assertEqual(res.returncode, 0, res.stderr)
                got[label] = res.stdout.strip().splitlines()[-1]
        self.assertEqual(got, {"missing": "True", "on": "True", "off": "False", "off+newline": "False",
                               "empty": "True", "garbage": "True"}, "only an explicit 'off' disarms it")

    def test_without_kill_switch_back_to_off(self) -> None:
        out = self._run(False)
        self.assertEqual(out["log"], ["off"])
        self.assertEqual(len(out["m"]), 1)
        self.assertIn("normal connection is back", out["m"][0])


class PqSteerTests(unittest.TestCase):
    """sing-box's urltest keeps its pick until it fails, so one failed check left 'auto' on
    VLESS-Reality (not post-quantum) for the session (seen live). The Windows watchdog points the
    picker at the post-quantum group when that answers twice, and back at auto after two failures."""

    PS1 = ROOT / "client" / "windows" / "fortress.ps1"

    def _run(self, proxy_now: str, auto_now: str, pq_results: list[bool], protocol: str = "auto",
             mode: str = "full", secret: str = "ab" * 32, status_now: dict | None = None) -> dict:
        if os.name != "nt":
            self.skipTest("PowerShell on Windows")
        with tempfile.TemporaryDirectory() as td:
            sf = pathlib.Path(td) / "secret.txt"
            sf.write_text(secret, encoding="utf-8")
            # status.json as it reads right before steering (the user may have switched meanwhile)
            st = pathlib.Path(td) / "status.json"
            st.write_text(json.dumps(status_now or {"protocol": protocol, "mode": mode}), encoding="utf-8")
            results = "@(" + ",".join("$true" if r else "$false" for r in pq_results) + ")"
            pre = (f"$ClashSecretFile='{sf}'; $StatusFile='{st}'; $global:puts=@(); $global:pq={results}; $global:n=0\n"
                   "function Start-Sleep { }\n"
                   "function Invoke-ClashApi($Method, $Path, $Secret, $Body) {\n"
                   f"  if ($Secret -ne '{secret}') {{ return $null }}\n"
                   f"  if ($Method -eq 'GET' -and $Path -eq '/proxies/proxy') {{ return [pscustomobject]@{{ now = '{proxy_now}' }} }}\n"
                   f"  if ($Method -eq 'GET' -and $Path -eq '/proxies/auto') {{ return [pscustomobject]@{{ now = '{auto_now}' }} }}\n"
                   "  if ($Method -eq 'GET' -and $Path -like '/proxies/pq-fastest/delay?*') {\n"
                   "    $ok = $global:n -lt $global:pq.Count -and $global:pq[$global:n]; $global:n++\n"
                   "    if ($ok) { return [pscustomobject]@{ delay = 120 } } else { return $null } }\n"
                   "  if ($Method -eq 'PUT' -and $Path -eq '/proxies/proxy') { $global:puts += $Body; return [pscustomobject]@{ ok = $true } }\n"
                   "  return $null }\n")
            call = (f"$r = Invoke-PqSteer ([pscustomobject]@{{ protocol = '{protocol}'; mode = '{mode}' }})\n"
                    "@{ r = [string]$r; puts = @($global:puts); tests = $global:n } | ConvertTo-Json -Compress")
            res = _run_ps_functions(self.PS1, ["Test-PqGroup", "Test-SteerStillWanted", "Invoke-PqSteer"], call, pre)
            self.assertEqual(res.returncode, 0, res.stderr)
            return json.loads(res.stdout.strip().splitlines()[-1])

    def test_stuck_auto_moves_to_post_quantum_when_it_answers_twice(self) -> None:
        out = self._run("auto", "vless-reality", [True, True])
        self.assertEqual((out["puts"], out["tests"]), (['{"name":"pq-fastest"}'], 2))
        self.assertIn("auto was on vless-reality", out["r"])

    def test_no_steering_after_the_user_switched_meanwhile(self) -> None:
        """The checks take up to a minute; a switch to another protocol or Off in that time wins."""
        for now in ({"protocol": "quantum-safe", "mode": "full"}, {"protocol": "auto", "mode": "off"}):
            out = self._run("auto", "vless-reality", [True, True], status_now=now)
            self.assertEqual((out["puts"], out["r"]), ([], ""), now)

    def test_no_move_unless_post_quantum_answers_twice(self) -> None:
        for results in ([False], [True, False]):
            out = self._run("auto", "cdn-vmess", results)
            self.assertEqual((out["puts"], out["r"]), ([], ""), results)

    def test_nothing_when_auto_already_post_quantum_or_another_choice(self) -> None:
        for args in (("auto", "pq-fastest", [True, True]), ("vless-reality", "", [True, True])):
            out = self._run(*args)
            self.assertEqual((out["puts"], out["tests"]), ([], 0), args)
        for kw in ({"protocol": "stealth"}, {"mode": "dns-only"}, {"secret": "short"}):
            out = self._run("auto", "vless-reality", [True, True], **kw)
            self.assertEqual((out["puts"], out["tests"]), ([], 0), kw)

    def test_steered_goes_back_to_auto_after_two_failures(self) -> None:
        out = self._run("pq-fastest", "", [True, False, False])
        self.assertEqual(out["puts"], ['{"name":"auto"}'])
        self.assertIn("back to auto", out["r"])
        out = self._run("pq-fastest", "", [False, True, False])   # one failure at a time: stays
        self.assertEqual((out["puts"], out["tests"]), ([], 3))

    def test_watchdog_runs_it_only_while_the_core_runs(self) -> None:
        src = self.PS1.read_text(encoding="utf-8")
        body = src[src.index("function Invoke-Watch {"):src.index("function Set-KillSwitch")]
        self.assertIn("if ($svc.Status -eq 'Running') {\n                $did = Invoke-PqSteer $pub", body)
        self.assertIn("$req.Proxy = $null", src, "the local API is never reached through a proxy")


class WstunnelPathSecretTests(unittest.TestCase):
    """S12: wstunnel accepts only a secret upgrade path, delivered via a RAM-only env file."""

    def test_prefix_generated_once_and_kept(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault = _vault_module(pathlib.Path(td), "fortress_vault_s12a")
            sec = dict(MOCK_PARAMS)
            _quiet(vault.upgrade_secrets, sec)
            prefix = sec["wstunnel_path_prefix"]
            self.assertRegex(prefix, r"^[A-Za-z0-9_-]{24}$")
            _quiet(vault.upgrade_secrets, sec)
            self.assertEqual(sec["wstunnel_path_prefix"], prefix)
            self.assertIn("wstunnel_path_prefix", vault.CLIENT_KEYS)

    def test_env_file_rendered_root_only(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault, ram, _ = _render_server(td, "fortress_vault_s12b")
            sec = json.loads((ram / "secrets.json").read_text(encoding="utf-8"))
            env = (ram / "wstunnel.env").read_text(encoding="utf-8")
            self.assertEqual(env, f"WSTUNNEL_RESTRICT_HTTP_UPGRADE_PATH_PREFIX={sec['wstunnel_path_prefix']}\n")
            self.assertEqual(vault.OWNERSHIP_PLAN["wstunnel.env"], ("root", "root", 0o600))

    def test_unit_reads_env_file_and_argv_has_no_secret(self) -> None:
        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        block = deploy[deploy.index("/etc/systemd/system/wstunnel.service"):]
        block = block[:block.index("\nEOF")]
        self.assertIn("EnvironmentFile=${RAM_DIR}/wstunnel.env", block)
        exec_line = next(ln for ln in block.splitlines() if ln.startswith("ExecStart="))
        self.assertNotIn("path-prefix", exec_line)

    def test_client_command_carries_prefix(self) -> None:
        portal = _load_mod("fortress_portal_s12", ROOT / "server" / "fortress-portal.py")
        p = {**MOCK_PARAMS, "wstunnel_path_prefix": "abcdefghijklmnopqrstuvwx"}
        cmd = portal.wstunnel_client_command(p)
        self.assertIn("-P abcdefghijklmnopqrstuvwx", cmd)
        self.assertIn("udp://51820:127.0.0.1:51820?timeout_sec=0", cmd)
        # Dials the IP (no lookup of the name outside the tunnel); the name is only the TLS name.
        self.assertTrue(cmd.endswith(f"wss://{MOCK_PARAMS['server_ipv4']}:8080"))
        self.assertIn(f"--tls-sni-override {MOCK_PARAMS['domain']} --tls-verify-certificate", cmd)


class NoSigpipeUnderPipefailTests(unittest.TestCase):
    """Live (Ubuntu 22.04 -> 24.04, 2026-11-30): deploy.sh died with exit 141 before printing a
    line. `ip -4 route show default | awk '{print $5; exit}'`: awk stopped reading, `ip` (which
    writes each route separately on 24.04) got SIGPIPE, and pipefail + set -e ended the script.
    In scripts with pipefail, nothing may be piped into a reader that stops early."""

    EARLY_READER = re.compile(r"\|\s*(head\b|grep\s+-\w*[qm]|awk\s+'[^']*\bexit\b)")

    def test_server_scripts(self) -> None:
        checked = 0
        for f in sorted((ROOT / "server").iterdir()):
            if not f.is_file() or f.suffix in (".py", ".json", ".yaml", ".j2"):
                continue
            src = f.read_text(encoding="utf-8", errors="replace")
            if "pipefail" not in src:
                continue
            checked += 1
            for n, line in enumerate(src.splitlines(), 1):
                if line.lstrip().startswith("#"):
                    continue
                self.assertIsNone(self.EARLY_READER.search(line), f"{f.name}:{n}: {line.strip()}")
        self.assertGreaterEqual(checked, 6, "the scripts with pipefail were found")


class Ipv6RefusedAtOnceTests(unittest.TestCase):
    """Live (Traffic mode, 2026-11-30): Chrome's own DNS client got a site's IPv6 address, the
    tunnel accepted the IPv6 connection and then closed it, and Chrome failed with
    ERR_CONNECTION_CLOSED instead of using IPv4. Every profile now refuses IPv6 first, above the
    sniff rules, so sing-box refuses it while the connection is set up and apps use IPv4."""

    def _check(self, cfg: dict, label: str) -> None:
        rules = cfg["route"]["rules"]
        if label.split()[1] == "full":
            self.assertEqual(rules[0], IPV6_REFUSED_AT_ONCE, f"{label}: IPv6 is refused before anything else")
            first_sniff = next(i for i, r in enumerate(rules) if r.get("action") == "sniff")
            self.assertGreater(first_sniff, 0, label)
        else:
            # P3-F1 (model 2026-12-09): the early refusal also refused the device's own DNS over
            # IPv6 on other ports (DoH to an IPv6 address), which Traffic must let leave.
            self.assertNotIn(IPV6_REFUSED_AT_ONCE, rules, f"{label}: no early IPv6 refusal in Traffic")
            reject = rules.index({"ip_version": 6, "action": "reject"})
            dns_rules = [i for i, r in enumerate(rules)
                         if r.get("protocol") == "dns" or r.get("rule_set") == ["doh-providers"]
                         or r.get("port") == [53, 853]]
            self.assertEqual(len(dns_rules), 3, label)
            self.assertGreater(reject, max(dns_rules), f"{label}: own DNS over IPv6 leaves before the reject")
        self.assertIn({"ip_version": 6, "action": "reject"}, rules, f"{label}: IPv6 DNS is still refused later")
        tun = cfg["inbounds"][0]
        self.assertIn("::/1", tun["route_address"], f"{label}: the tunnel still takes IPv6, so it cannot leak")
        # P2 mutation 2026-12-08: without its own IPv6 address the TUN takes no IPv6 route, and IPv6
        # leaves by the network card (only the kit's checker caught the phone profile losing it).
        self.assertTrue(any(ipaddress.ip_interface(a).version == 6 for a in tun["address"]),
                        f"{label}: the tunnel has an IPv6 address, so IPv6 enters it")

    def test_windows_renderer_matches_python(self) -> None:
        # P2 mutation 2026-12-08: dropping the IPv6 reject rule from fortress.ps1 was caught only by
        # the kit's checker. The PowerShell renderer must give exactly what fortress_sync.py gives.
        sync = _load_mod("fortress_sync_v6ps", ROOT / "tools" / "fortress_sync.py")
        ps1 = ROOT / "client" / "windows" / "fortress.ps1"
        for tpl in ("full", "traffic"):
            raw = (ROOT / "client" / "windows" / f"{tpl}.template.json").read_text(encoding="utf-8")
            for v6 in (False, True):
                with tempfile.TemporaryDirectory() as td:
                    src = pathlib.Path(td) / "t.json"
                    src.write_text(raw, encoding="utf-8")
                    res = _run_ps_functions(ps1, ["Expand-Ipv6Rules"],
                                            f"Expand-Ipv6Rules (Get-Content -Raw '{src}') ${str(v6).lower()}")
                self.assertEqual(res.returncode, 0, res.stderr)
                got = re.sub(r"\s+", "", res.stdout)
                want = re.sub(r"\s+", "", sync.expand_ipv6_placeholders(raw, {"ipv6": v6}))
                self.assertEqual(got, want, f"{tpl} ipv6={v6}")

    def test_every_profile(self) -> None:
        portal = _load_mod("fortress_portal_v6", ROOT / "server" / "fortress-portal.py")
        self.assertEqual(portal.IPV6_REFUSED_AT_ONCE, IPV6_REFUSED_AT_ONCE)
        for m in ("full", "traffic"):
            cfg = portal.build_singbox_client_config(MOCK_PARAMS, m)
            self._check(cfg, f"portal {m}")
            self._check(portal.for_core(cfg, "1.12"), f"portal {m} 1.12")
        sync = _load_mod("fortress_sync_v6", ROOT / "tools" / "fortress_sync.py")
        with tempfile.TemporaryDirectory() as td:
            sync.render_configs_local(MOCK_PARAMS, pathlib.Path(td))
            for m in ("full", "traffic"):
                txt = (pathlib.Path(td) / f"{m}.json").read_text(encoding="utf-8").replace('"__DNS_PROCESSES__"', '"x.exe"')
                self._check(json.loads(re.sub(r',\s*"__DNS_SERVER_ROUTES__"', "", txt)), f"windows {m}")


class Ipv6ThroughTunnelTests(unittest.TestCase):
    """IPv6 inside every tunnel, only while the server has its own IPv6 address (ipv6 = auto):
    the server routes it (WireGuard peers get private addresses, translated on the way out), the
    profiles stop refusing it, and everything stays IPv4-only without it or with ipv6 = off."""

    V6 = "2001:db8:1:2::5"   # documentation address

    def _render(self, name: str, v6: str, extra: dict | None = None):
        old = os.environ.get("FORTRESS_SERVER_IPV6")
        os.environ["FORTRESS_SERVER_IPV6"] = v6
        try:
            td = tempfile.mkdtemp()
            self.addCleanup(shutil.rmtree, td, True)
            vault, ram, cfg = _render_server(td, name, {**MOCK_PARAMS, **(extra or {})})
            sec = json.loads((ram / "secrets.json").read_text(encoding="utf-8"))
            return vault, ram, cfg, sec
        finally:
            os.environ["FORTRESS_SERVER_IPV6"] = old if old is not None else ""

    def test_server_with_ipv6(self) -> None:
        vault, ram, cfg, sec = self._render("fortress_vault_v6a", self.V6)
        self.assertTrue(vault.ipv6_active(sec))
        self.assertEqual(cfg["dns"]["strategy"], "prefer_ipv4")
        rules = cfg["route"]["rules"]
        for r in (r for r in rules if r.get("override_address") == "127.0.0.1"):
            self.assertIn(f"{self.V6}/128", r["ip_cidr"], "own IPv6: portal/DNS ports via loopback, like IPv4")
        reject = next(r for r in rules if r.get("action") == "reject" and "ip_cidr" in r)
        self.assertIn(f"{self.V6}/128", reject["ip_cidr"])
        self.assertIn("2001:db8:1:2::/64", reject["ip_cidr"], "the server's own network is never a destination")
        wg = (ram / "wg" / "wg0.conf").read_text(encoding="utf-8")
        self.assertIn("Address = 10.8.0.1/24, fdfe:dcba:9876:8::1/64", wg)
        peers = re.findall(r"AllowedIPs = (\S+), (\S+)", wg)
        self.assertTrue(peers)
        for v4, v6 in peers:
            self.assertEqual(v6, f"fdfe:dcba:9876:8::{v4.split('/')[0].rsplit('.', 1)[1]}/128")
        agh = (ram / "adguard" / "AdGuardHome.yaml").read_text(encoding="utf-8")
        self.assertRegex(agh, r"(?m)^\s+aaaa_disabled: false$")
        cp = vault.client_params(sec)
        self.assertIs(cp["ipv6"], True)
        self.assertEqual(cp["server_ipv6"], self.V6)

    def test_server_without_ipv6_or_switched_off(self) -> None:
        for name, v6, extra in (("fortress_vault_v6b", "", None), ("fortress_vault_v6c", self.V6, {"ipv6": "off"})):
            with self.subTest(v6=v6, extra=extra):
                vault, ram, cfg, sec = self._render(name, v6, extra)
                self.assertFalse(vault.ipv6_active(sec))
                self.assertEqual(cfg["dns"]["strategy"], "ipv4_only")
                self.assertNotIn(":", json.dumps([r.get("ip_cidr") for r in cfg["route"]["rules"]
                                                  if r.get("override_address")]))
                wg = (ram / "wg" / "wg0.conf").read_text(encoding="utf-8")
                self.assertNotIn("fdfe", wg)
                agh = (ram / "adguard" / "AdGuardHome.yaml").read_text(encoding="utf-8")
                self.assertRegex(agh, r"(?m)^\s+aaaa_disabled: true$")
                self.assertIs(vault.client_params(sec)["ipv6"], False)

    def test_setting(self) -> None:
        vault = _load_mod("fortress_vault_v6d", ROOT / "server" / "fortress-vault.py")
        self.assertEqual(vault.validate_ipv6_mode(""), "auto")
        with self.assertRaises(SystemExit):
            vault.validate_ipv6_mode("on")
        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        self.assertIn('--ipv6 "${FORTRESS_IPV6:-}"', deploy)
        self.assertIn("IPV6_ON=0; feature ipv6 && IPV6_ON=1", deploy)
        self.assertIn('FORTRESS_IPV6="$IPV6_ON"', deploy)

    def _profile_ok(self, cfg: dict, v6: bool, label: str) -> None:
        rules = cfg["route"]["rules"]
        has_refuse = IPV6_REFUSED_AT_ONCE in rules
        has_reject = {"ip_version": 6, "action": "reject"} in rules
        full = label.split()[1] == "full"
        self.assertEqual((has_refuse, has_reject), (not v6 and full, not v6), label)
        self.assertEqual(cfg["dns"]["strategy"], "prefer_ipv4" if v6 else "ipv4_only", label)
        self.assertIn("::/1", cfg["inbounds"][0]["route_address"], f"{label}: IPv6 always enters the tunnel")
        self.assertEqual(cfg["route"]["final"], "proxy", label)

    def test_profiles(self) -> None:
        portal = _load_mod("fortress_portal_v6t", ROOT / "server" / "fortress-portal.py")
        sync = _load_mod("fortress_sync_v6t", ROOT / "tools" / "fortress_sync.py")
        for v6 in (False, True):
            p = {**MOCK_PARAMS, "ipv6": v6}
            for m in ("full", "traffic"):
                self._profile_ok(portal.build_singbox_client_config(p, m), v6, f"portal {m} ipv6={v6}")
            with tempfile.TemporaryDirectory() as td:
                sync.render_configs_local(p, pathlib.Path(td))
                for m in ("full", "traffic"):
                    txt = (pathlib.Path(td) / f"{m}.json").read_text(encoding="utf-8")
                    self.assertNotIn("__IPV6_", txt)
                    self.assertNotIn("__DNS_STRATEGY__", txt)
                    cfg = json.loads(re.sub(r',\s*"__DNS_SERVER_ROUTES__"', "", txt.replace('"__DNS_PROCESSES__"', '"x.exe"')))
                    self._profile_ok(cfg, v6, f"windows {m} ipv6={v6}")

    def test_wireguard(self) -> None:
        portal = _load_mod("fortress_portal_v6w", ROOT / "server" / "fortress-portal.py")
        sync = _load_mod("fortress_sync_v6w", ROOT / "tools" / "fortress_sync.py")
        ip = MOCK_PARAMS["wg_client_ip"].split("/")[0]
        mine = f"fdfe:dcba:9876:8::{ip.rsplit('.', 1)[1]}"
        for v6 in (False, True):
            p = {**MOCK_PARAMS, "ipv6": v6}
            for label, ep in (("portal", portal.wireguard_endpoint(p)), ("windows", sync.wireguard_endpoint(p, "wg"))):
                self.assertEqual(f"{mine}/128" in ep["address"], v6, label)
                self.assertEqual("::/0" in ep["peers"][0]["allowed_ips"], v6, label)
            conf = portal.build_wireguard_conf(p)
            # The app file always takes IPv6 into the tunnel (no leak around it), with this address.
            self.assertIn(f"Address = {MOCK_PARAMS['wg_client_ip']}, {mine}/128", conf)
            self.assertIn(", ::/0", conf)

    def test_singbox_accepts_every_ipv6_profile(self) -> None:
        sb = _find_singbox()
        if not sb:
            _skip_unless_ci(self, "sing-box binary not found locally for schema check")
        portal = _load_mod("fortress_portal_v6s", ROOT / "server" / "fortress-portal.py")
        sync = _load_mod("fortress_sync_v6s", ROOT / "tools" / "fortress_sync.py")
        _, ram, _, _ = self._render("fortress_vault_v6s", self.V6)
        td = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, td, True)
        files = {"server": ram / "sing-box.json"}
        p = {**CDN_PARAMS, "ipv6": True}
        for mode in ("full", "traffic"):
            for choice in ("auto", "wg"):
                f = td / f"portal-{mode}-{choice}.json"
                f.write_text(json.dumps(portal.build_singbox_client_config(p, mode, "direct", choice)), encoding="utf-8")
                files[f.stem] = f
        for choice in ("auto", "wg", "wg-tcp"):
            out = td / f"win-{choice}"
            sync.render_configs_local(p, out, protocol=choice)
            for mode in ("full", "traffic"):
                f = out / f"{mode}.json"
                f.write_text(re.sub(r',\s*"__DNS_SERVER_ROUTES__"', "", f.read_text(encoding="utf-8")
                                    .replace('"__DNS_PROCESSES__"', '"x.exe"')), encoding="utf-8")
                files[f"win-{mode}-{choice}"] = f
        for label, f in files.items():
            res = subprocess.run([sb, "check", "-c", str(f)], capture_output=True, text=True, timeout=60)
            self.assertEqual(res.returncode, 0, f"{label}: {res.stderr}")

    def test_firewall(self) -> None:
        fw = (ROOT / "server" / "configure-firewall.sh").read_text(encoding="utf-8")
        body = fw[fw.index('if [[ "$IPV6" == "1" ]]; then\n  ip6tables'):]
        body = body[:body.index("\nfi\n")]
        self.assertIn('-s "$WG6" -d fc00::/7,fe80::/10,ff00::/8,::ffff:0:0/96,64:ff9b::/96 -j REJECT', body)
        self.assertIn('-s "$WG6" -d "$OWN6_NET" -j REJECT', body)
        self.assertLess(body.index("-j REJECT"), body.index('-s "$WG6" -j ACCEPT'), "refusals before the accept")
        self.assertIn('ip6tables -t nat -A FORTRESS-NAT6 -s "$WG6" -o "$WAN_IF" -j MASQUERADE', body)
        self.assertIn('WG6="fdfe:dcba:9876:8::/64"', fw)
        vault = _load_mod("fortress_vault_v6f", ROOT / "server" / "fortress-vault.py")
        self.assertEqual(vault.WG_SUBNET6, "fdfe:dcba:9876:8::/64")
        # Inbound IPv6 stays closed except SSH and ICMPv6: the VPN is reached over IPv4 only.
        in6 = fw[fw.index("own_chain ip6tables filter FORTRESS-IN6 INPUT"):fw.index("ip6tables -A FORTRESS-IN6 -j RETURN")]
        self.assertEqual(re.findall(r"--dport (\d+)[^\n]*-j ACCEPT", in6), ["546", "22"])
        self.assertIn("ip6tables -A FORTRESS-IN6 ! -i lo -p tcp -m multiport --dports 53,3001 -j DROP", in6)
        self.assertIn("--name ssh6 --mask ffff:ffff:ffff:ffff:: --rsource -j DROP", in6)   # SSH rate limit per /64
        self.assertIn("net.ipv6.conf.all.forwarding = 1", fw)
        self.assertIn('echo "net.ipv6.conf.${WAN_IF}.accept_ra = 2"', fw)


class OwnServerDirectTests(unittest.TestCase):
    """S11 follow-up (seen live): clients send traffic for the server's own IP outside the tunnel,
    because the server refuses tunnel traffic to itself. SSH/unlock must work in every mode."""

    def _rules_ok(self, rules: list, label: str) -> None:
        want = {"ip_cidr": [MOCK_PARAMS["server_ipv4"] + "/32"], "outbound": "direct"}
        self.assertIn(want, rules, label)
        idx = rules.index(want)
        self.assertLess(idx, next(i for i, r in enumerate(rules) if r.get("ip_version") == 6), label)
        hijack = [i for i, r in enumerate(rules) if r.get("action") == "hijack-dns"]
        if hijack:  # Full mode; Traffic mode (F4) hijacks nothing
            self.assertGreater(idx, hijack[0], f"{label}: DNS hijack stays first")

    def test_portal_configs(self) -> None:
        portal = _load_mod("fortress_portal_own", ROOT / "server" / "fortress-portal.py")
        for mode in ("full", "traffic"):
            self._rules_ok(portal.build_singbox_client_config(MOCK_PARAMS, mode)["route"]["rules"], f"portal {mode}")

    def test_windows_templates(self) -> None:
        sync = _load_mod("fortress_sync_own", ROOT / "tools" / "fortress_sync.py")
        with tempfile.TemporaryDirectory() as td:
            sync.render_configs_local(MOCK_PARAMS, pathlib.Path(td))
            for mode in ("full", "traffic"):
                cfg = json.loads((pathlib.Path(td) / f"{mode}.json").read_text(encoding="utf-8"))
                self._rules_ok(cfg["route"]["rules"], f"windows {mode}")


class FullModeDnsCaptureTests(unittest.TestCase):
    """F2: in Full mode every DNS lookup ends at Fortress AdGuard; known bypasses are refused."""

    DOH = json.loads((ROOT / "client" / "common" / "doh-providers.json").read_text(encoding="utf-8"))

    def _check(self, cfg: dict, label: str, tls_name: str = MOCK_PARAMS["domain"]) -> None:
        dns = cfg["dns"]
        self.assertEqual(dns["final"], "fortress", label)
        server = next(s for s in dns["servers"] if s["tag"] == "fortress")
        self.assertEqual((server["type"], server["server"], server["server_port"], server["detour"]),
                         ("tls", "10.255.255.53", 853, "proxy"), label)
        self.assertEqual(server["tls"], {"enabled": True, "server_name": tls_name}, label)
        self.assertEqual(cfg["inbounds"][0]["dns_mode"], "hijack", label)
        # Full check live: the TLS-name block let a browser DoH connection through now and then,
        # so DoH services are not even found by name (sing-box 1.12+ knows "predefined").
        self.assertEqual(dns.get("rules"), [{"rule_set": ["doh-providers"], "action": "predefined", "rcode": "NXDOMAIN"}],
                         label)
        rs = cfg["route"]["rule_set"][0]
        self.assertEqual((rs["tag"], rs["type"], rs["rules"][0]["domain_suffix"]),
                         ("doh-providers", "inline", self.DOH["domains"]), label)
        rules = cfg["route"]["rules"]
        expected = [
            IPV6_REFUSED_AT_ONCE,
            # Phase 7 live: a ClientHello sent after the default 300 ms passed the DoH name check.
            {"port": [443], "action": "sniff", "timeout": "1s"},
            {"port": [443], "invert": True, "action": "sniff"},
            {"protocol": "dns", "action": "hijack-dns"},
            {"ip_cidr": [MOCK_PARAMS["server_ipv4"] + "/32"], "outbound": "direct"},
            # F3: the VIP is private but on the server (AdGuard and its VPN-only login page).
            {"ip_cidr": ["10.255.255.53/32"], "outbound": "proxy"},
            {"port": [853], "action": "reject"},
            {"rule_set": ["doh-providers"], "action": "reject"},
            {"ip_cidr": self.DOH["ipv4"], "port": [443], "action": "reject"},
            {"ip_version": 6, "action": "reject"},
            {"ip_is_private": True, "outbound": "direct"},
        ]
        self.assertEqual(rules, expected, label)

    def test_windows_full_template(self) -> None:
        sync = _load_mod("fortress_sync_f2", ROOT / "tools" / "fortress_sync.py")
        for params, name in ((MOCK_PARAMS, MOCK_PARAMS["domain"]),
                             ({**MOCK_PARAMS, "dns_domain": "example-dns.duckdns.org"}, "example-dns.duckdns.org")):
            with tempfile.TemporaryDirectory() as td:
                sync.render_configs_local(params, pathlib.Path(td))
                self._check(json.loads((pathlib.Path(td) / "full.json").read_text(encoding="utf-8")), "windows", name)

    def test_portal_full_profile(self) -> None:
        portal = _load_mod("fortress_portal_f2", ROOT / "server" / "fortress-portal.py")
        self._check(portal.build_singbox_client_config(MOCK_PARAMS, "full"), "portal")
        # F3: once the server has a DNS name, AdGuard's DoT certificate is for that name.
        f3 = {**MOCK_PARAMS, "dns_domain": "example-dns.duckdns.org"}
        self._check(portal.build_singbox_client_config(f3, "full"), "portal F3", "example-dns.duckdns.org")

    def test_powershell_renderer_fills_the_dns_tls_name(self) -> None:
        ps = (ROOT / "client" / "windows" / "fortress.ps1").read_text(encoding="utf-8")
        self.assertIn("'__DNS_TLS_NAME__'        = $(if ($p.dns_domain) { $p.dns_domain } else { $p.domain })", ps)
        tmpl = (ROOT / "client" / "windows" / "full.template.json").read_text(encoding="utf-8")
        self.assertEqual(tmpl.count("__DNS_TLS_NAME__"), 1)

    def test_doh_list_is_validated(self) -> None:
        sync = _load_mod("fortress_sync_f2b", ROOT / "tools" / "fortress_sync.py")
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "doh.json"
            for bad in ({"domains": ['x", "evil'], "ipv4": ["1.1.1.1/32"]}, {"domains": ["dns.google"], "ipv4": ["1.1.1.1/40"]},
                        {"domains": [], "ipv4": ["1.1.1.1/32"]}):
                with self.subTest(bad=bad):
                    p.write_text(json.dumps(bad), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        sync.load_doh_list(p)

    def test_adguard_disables_app_level_dns_escapes(self) -> None:
        tmpl = (ROOT / "server" / "AdGuardHome.template.yaml").read_text(encoding="utf-8")
        for rule in ("||use-application-dns.net^$dnsrewrite=NXDOMAIN;;", "||mask.icloud.com^$dnsrewrite=NXDOMAIN;;",
                     "||mask-h2.icloud.com^$dnsrewrite=NXDOMAIN;;"):
            self.assertIn(f"  - '{rule}'", tmpl)

    def test_live_wireguard_check_script(self) -> None:
        script = (ROOT / "tests" / "live_wg_dns_check.sh").read_bytes()
        self.assertNotIn(b"\r", script)
        text = script.decode("utf-8")
        self.assertIn("trap cleanup EXIT", text, "the throwaway namespace is always removed")
        self.assertIn('private-key <(client_key)', text, "the key never lands on disk or argv")
        self.assertIn('-P "$PREFIX" "wss://127.0.0.1:8080"', text)
        bash = shutil.which("bash")
        if os.name != "nt" and bash:
            self.assertEqual(subprocess.run([bash, "-n", str(ROOT / "tests" / "live_wg_dns_check.sh")]).returncode, 0)

    def test_list_ships_with_client_and_server(self) -> None:
        ps1 = (ROOT / "client" / "windows" / "fortress.ps1").read_text(encoding="utf-8")
        self.assertIn("'traffic.template.json', 'doh-providers.json'", ps1)
        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        self.assertIn('install -m 0644 "$DOH_SRC" "${APP_DIR}/doh-providers.json"', deploy)
        live = (ROOT / "tests" / "verify_live.py").read_text(encoding="utf-8")
        self.assertIn("failures.extend(verify_full_mode_bypasses())", live)


class BrowserDohPolicyTests(unittest.TestCase):
    """B9: the policy names browsers really read, Full mode only, restored exactly on off."""

    PS1 = ROOT / "client" / "windows" / "fortress.ps1"

    def test_policy_names(self) -> None:
        src = self.PS1.read_text(encoding="utf-8")
        for needle in (r"Mozilla\Firefox\DNSOverHTTPS'; Name = 'Enabled';          Kind = 'DWord';  Data = 0",
                       r"Mozilla\Firefox\DNSOverHTTPS'; Name = 'Locked';           Kind = 'DWord';  Data = 1",
                       r"BraveSoftware\Brave';          Name = 'DnsOverHttpsMode'; Kind = 'String'; Data = 'off'"):
            self.assertIn(needle, src)
        apply = src[src.index("function Apply-Mode"):src.index("\nfunction ", src.index("function Apply-Mode") + 1)]
        branch = apply[apply.index("if ($Mode -eq 'full') {\n            # F2/B9"):apply.index("Start-FortressCore   # B8")]
        full, other = branch.split("} else {")
        self.assertIn("Disable-BrowserDoh", full)
        self.assertIn("Restore-BrowserDoh", other)
        self.assertNotIn("Disable-BrowserDoh", other, "F4: Traffic mode leaves browsers alone")

    def test_exact_restore_on_a_real_registry(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows registry")
        root = r"HKCU:\Software\SovereignFortressTest-" + os.urandom(4).hex()
        script = f"""
$ErrorActionPreference = 'Stop'
$ast = [System.Management.Automation.Language.Parser]::ParseFile('{self.PS1}', [ref]$null, [ref]$null)
foreach ($n in 'Get-MissingKeyChain', 'Disable-BrowserDoh', 'Restore-BrowserDoh') {{
  $fn = $ast.FindAll({{ param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }}, $true) | Select-Object -First 1
  . ([scriptblock]::Create($fn.Extent.Text))
}}
$PolicyRoot = '{root}'
$DohBackup = Join-Path $env:TEMP ('sf-doh-' + [guid]::NewGuid() + '.json')
$LegacyBrowserDohReg = @()
$BrowserDohPolicies = @(
  @{{ Key = "$PolicyRoot\\Google\\Chrome"; Name = 'DnsOverHttpsMode'; Kind = 'String'; Data = 'off' }},
  @{{ Key = "$PolicyRoot\\Microsoft\\Edge"; Name = 'DnsOverHttpsMode'; Kind = 'String'; Data = 'off' }},
  @{{ Key = "$PolicyRoot\\Mozilla\\Firefox\\DNSOverHTTPS"; Name = 'Enabled'; Kind = 'DWord'; Data = 0 }},
  @{{ Key = "$PolicyRoot\\Mozilla\\Firefox\\DNSOverHTTPS"; Name = 'Locked'; Kind = 'DWord'; Data = 1 }}
)
function Snap {{ if (Test-Path $PolicyRoot) {{ (Get-ChildItem $PolicyRoot -Recurse | ForEach-Object {{ $k = $_; "$($k.Name)|" + (($k.GetValueNames() | Sort-Object | ForEach-Object {{ "$_=$($k.GetValueKind($_)):$($k.GetValue($_))" }}) -join ',') }}) -join ';' }} else {{ 'none' }} }}
try {{
  New-Item -Path "$PolicyRoot\\Google\\Chrome" -Force | Out-Null
  New-ItemProperty -Path "$PolicyRoot\\Google\\Chrome" -Name DnsOverHttpsMode -Value automatic -PropertyType String | Out-Null
  New-Item -Path "$PolicyRoot\\Microsoft\\Edge" -Force | Out-Null
  $before = Snap
  Disable-BrowserDoh
  Disable-BrowserDoh
  $on = Snap
  $ff = Get-Item "$PolicyRoot\\Mozilla\\Firefox\\DNSOverHTTPS"
  $ffEnabled = $ff.GetValue('Enabled'); $ffLocked = $ff.GetValue('Locked'); $ffKind = [string]$ff.GetValueKind('Enabled')
  $ff.Close()
  Restore-BrowserDoh
  $after = Snap
  [pscustomobject]@{{ before = $before; after = $after; on = $on;
    ffEnabled = $ffEnabled; ffLocked = $ffLocked; ffKind = $ffKind;
    chromeOn = ($on -match 'DnsOverHttpsMode=String:off'); backupGone = -not (Test-Path $DohBackup) }} | ConvertTo-Json -Compress
}} finally {{
  if (Test-Path $PolicyRoot) {{ Remove-Item $PolicyRoot -Recurse -Force }}
  if (Test-Path $DohBackup) {{ Remove-Item $DohBackup -Force }}
}}
exit 0
"""
        res = subprocess.run([_windows_powershell(), "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
                             capture_output=True, text=True, timeout=120)
        self.assertEqual(res.returncode, 0, res.stderr)
        out = json.loads(res.stdout.strip().splitlines()[-1])
        self.assertEqual((out["ffEnabled"], out["ffLocked"], out["ffKind"]), (0, 1, "DWord"))
        self.assertTrue(out["chromeOn"])
        self.assertEqual(out["after"], out["before"], "off must restore the registry exactly")
        self.assertNotIn("Mozilla", out["after"], "keys Fortress created are removed again")
        self.assertTrue(out["backupGone"])


class HysteriaMasqueradeTests(unittest.TestCase):
    """S13: unauthenticated HTTP/3 probes get an ordinary page, not a bare 404."""

    def test_both_hysteria_inbounds_masquerade(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, _, cfg = _render_server(td, "fortress_vault_s13")
        hy2 = [ib for ib in cfg["inbounds"] if ib["type"] == "hysteria2"]
        self.assertEqual({ib["tag"] for ib in hy2}, {"hy2-std-in", "hy2-sal-in"})
        portal_decoy = "Gateway Edge Node"
        for ib in hy2:
            m = ib.get("masquerade")
            self.assertIsInstance(m, dict, ib["tag"])
            self.assertEqual((m["type"], m["status_code"]), ("string", 200))
            self.assertIn(portal_decoy, m["content"], "match the portal decoy so probes see one site")
            self.assertNotIn("Fortress", m["content"])


class RealityTargetTests(unittest.TestCase):
    """S14: no borrowed default SNI; the chosen target is checked from the server at deploy."""

    CHECK = ROOT / "server" / "check-reality-target.sh"

    def test_no_default_reality_target(self) -> None:
        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        self.assertRegex(deploy, r'REALITY_SNI="\$\{4:\?')
        for path in _tracked_text_files():
            if path.suffix in (".py", ".sh", ".ps1", ".toml") and path.name != "test_offline_suite.py":
                self.assertNotIn("gateway.icloud.com", path.read_text(encoding="utf-8"), path.name)
        vault = _load_mod("fortress_vault_s14", ROOT / "server" / "fortress-vault.py")
        with self.assertRaises(SystemExit):
            _quiet_stderr(vault.build_parser().parse_args, ["init", "--domain", "d", "--ipv4", "203.0.113.10"])

    def test_check_script_requires_modern_tls(self) -> None:
        src = self.CHECK.read_text(encoding="utf-8")
        for flag in ("-tls1_3", "-groups X25519", "-alpn h2", "-verify_return_error", "-verify_hostname"):
            self.assertIn(flag, src)
        self.assertIn("ALPN protocol: h2", src)
        self.assertNotIn(b"\r", self.CHECK.read_bytes())
        # The target's distance is shown (Reality waits for it on every new connection; live, a
        # borrowed name 239 ms away slowed every connection) but never fails the check.
        timing = src[src.index("ms from this server") - 400:]
        self.assertIn("if (( ms > 50 )); then", timing)
        self.assertTrue(src.rstrip().endswith("exit 0"))

    def test_deploy_runs_check_before_changing_anything(self) -> None:
        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        call = deploy.index('"${SCRIPT_DIR}/check-reality-target.sh" "$REALITY_SNI"')
        self.assertIn("command -v openssl >/dev/null || { apt-get -o DPkg::Lock::Timeout=600 update -qq &&", deploy)
        for later in ('echo "[1/7]', '"${APP_DIR}/ram-runtime.sh"', '"${APP_DIR}/acme-duckdns.sh"\n',
                      'fortress-vault.py" init'):
            self.assertLess(call, deploy.index(later), later)

    def test_deploy_asks_for_the_duckdns_token(self) -> None:
        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        self.assertIn('if [[ "$DUCKDNS_TOKEN_ARG" == "-" ]]; then', deploy)
        self.assertIn('read -rsp "DuckDNS token: " DUCKDNS_TOKEN', deploy)
        self.assertIn("visible in ps and shell history", deploy)

    def test_shell_scripts_parse(self) -> None:
        bash = shutil.which("bash")
        if os.name == "nt" or not bash:
            self.skipTest("bash -n runs on Linux CI")
        for script in [*sorted((ROOT / "server").glob("*.sh")), ROOT / "server" / "fortressctl"]:
            res = subprocess.run([bash, "-n", str(script)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"{script.name}: {res.stderr}")


def _fake_keygen(cmd: list[str], stdin_data: str | None = None) -> str:
    """Stand-in for `sing-box generate` and `wg genkey/pubkey` so key logic runs anywhere."""
    import base64
    import hashlib

    if "reality-keypair" in cmd:
        k = lambda: base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")  # noqa: E731
        return f"PrivateKey: {k()}\nPublicKey: {k()}"
    if "rand" in cmd or cmd[:2] == ["wg", "genkey"]:
        return base64.b64encode(os.urandom(32)).decode()
    if cmd[:2] == ["wg", "pubkey"]:
        return base64.b64encode(hashlib.sha256((stdin_data or "").encode()).digest()).decode()
    raise AssertionError(f"unexpected command {cmd}")


class _VaultStateCase(unittest.TestCase):
    PW = "phase2-test-passphrase"
    SETTINGS = ["--domain", "example.duckdns.org", "--ipv4", "203.0.113.10", "--sni", "www.example.com"]

    def setUp(self) -> None:
        from unittest import mock
        import types

        self._td = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._td.name)
        self.ram = self.root / "ram"
        self.vault = _vault_module(self.ram, f"fortress_vault_{type(self).__name__}_{self._testMethodName}")
        self.vault.VAULT_PATH = self.root / "vault.enc"
        self.vault._run = _fake_keygen
        self.systemctl_calls: list = []
        self.vault.subprocess = types.SimpleNamespace(run=lambda cmd, **kw: self.systemctl_calls.append(cmd))
        self._env = mock.patch.dict(os.environ, {"FORTRESS_VAULT_PASS": self.PW,
                                                 "DUCKDNS_TOKEN": "1234abcd-" + "test-token"})
        self._env.start()

    def tearDown(self) -> None:
        self._env.stop()
        self._td.cleanup()

    def run_cmd(self, *argv: str) -> None:
        args = self.vault.build_parser().parse_args(list(argv))
        _quiet(getattr(self.vault, "cmd_" + args.cmd.replace("-", "_")), args)

    def init(self, *extra: str) -> None:
        self.run_cmd("init", *self.SETTINGS, *extra)

    def secrets(self) -> dict:
        """Keys and settings. The owner's AdGuard dashboard choices, captured from the running
        AdGuard on each render, are not keys and are left out (AdGuardDashboardChoicesTests)."""
        sec = json.loads((self.ram / "secrets.json").read_text(encoding="utf-8"))
        sec.pop("adguard_user", None)
        return sec

    def reboot(self) -> None:
        shutil.rmtree(self.ram)


class IdempotentDeployTests(_VaultStateCase):
    """B3: re-running deploy keeps every key; keys change only through an explicit rotate."""

    def test_rerun_keeps_every_key(self) -> None:
        self.init()
        first = self.secrets()
        self.init()
        self.assertEqual(self.secrets(), first)

    def test_reboot_unlock_then_redeploy_keeps_every_key(self) -> None:
        self.init()
        first = self.secrets()
        self.reboot()
        self.run_cmd("unlock", "--if-locked")
        self.assertEqual(self.secrets(), first)
        self.init()
        self.assertEqual(self.secrets(), first)

    def test_redeploy_on_empty_ram_reads_the_vault(self) -> None:
        self.init()
        first = self.secrets()
        self.reboot()
        self.init()
        self.assertEqual(self.secrets(), first)

    def test_settings_change_needs_explicit_flag_and_keeps_keys(self) -> None:
        self.init()
        first = self.secrets()
        changed = ["--domain", "example.duckdns.org", "--ipv4", "203.0.113.20", "--sni", "www.example.com"]
        with self.assertRaises(SystemExit):
            self.run_cmd("init", *changed)
        self.assertEqual(self.secrets(), first)
        self.run_cmd("init", *changed, "--apply-settings")
        after = self.secrets()
        self.assertEqual(after["server_ipv4"], "203.0.113.20")
        for k in ("uuid", "reality_private_key", "hy2_password", "wg_server_private_key", "sub_token"):
            self.assertEqual(after[k], first[k])

    def test_running_v2_state_wins_over_a_stale_vault(self) -> None:
        stale = {**MOCK_PARAMS, "uuid": "99999999-2222-4333-8444-555555555555"}
        self.vault.seal_vault({"secrets": stale, "tls_files": {}}, self.PW, self.vault.VAULT_PATH)
        self.ram.mkdir()
        (self.ram / "portal.json").write_text(json.dumps(MOCK_PARAMS), encoding="utf-8")  # v2 layout
        self.run_cmd("unlock", "--if-locked")
        self.assertEqual(json.loads((self.ram / "portal.json").read_text(encoding="utf-8"))["uuid"],
                         MOCK_PARAMS["uuid"], "--if-locked must not restore the vault over a running state")
        self.run_cmd("init", "--domain", MOCK_PARAMS["domain"], "--ipv4", MOCK_PARAMS["server_ipv4"],
                     "--sni", MOCK_PARAMS["reality_sni"])
        sec = self.secrets()
        self.assertEqual(sec["uuid"], MOCK_PARAMS["uuid"])
        self.assertEqual(sec["nextdns_id"], MOCK_PARAMS["nextdns_id"], "empty --nextdns-id keeps the stored one")
        self.assertEqual(self.vault.unseal_vault(self.PW, self.vault.VAULT_PATH)["secrets"]["uuid"], MOCK_PARAMS["uuid"])
        # An old profile ID is never handed to clients (none uses it), and "none" forgets it.
        self.assertNotIn("nextdns_id", self.vault.client_params(sec))
        same = ("init", "--domain", MOCK_PARAMS["domain"], "--ipv4", MOCK_PARAMS["server_ipv4"],
                "--sni", MOCK_PARAMS["reality_sni"], "--nextdns-id", "none")
        with self.assertRaises(SystemExit):
            self.run_cmd(*same)   # forgetting it is a settings change
        self.run_cmd(*same, "--apply-settings")
        self.assertEqual(self.secrets()["nextdns_id"], "")
        self.assertEqual(self.secrets()["uuid"], MOCK_PARAMS["uuid"], "keys kept")

    def test_rotate_one_group_with_backup(self) -> None:
        self.init()
        first = self.secrets()
        self.run_cmd("rotate", "--protocol", "hysteria2", "--no-restart")
        after = self.secrets()
        for k in first:
            if k in ("hy2_password", "salamander_password"):
                self.assertNotEqual(after[k], first[k], k)
            elif k != "device_logins":
                self.assertEqual(after[k], first[k], k)
        # P8: each device's Hysteria password is renewed too, and nothing else of its logins.
        for name, lg in after["device_logins"].items():
            was = first["device_logins"][name]
            self.assertNotEqual(lg["hy2_password"], was["hy2_password"], name)
            self.assertEqual({k: v for k, v in lg.items() if k not in ("hy2_password", "traffic")},
                             {k: v for k, v in was.items() if k not in ("hy2_password", "traffic")}, name)
        backups = list(self.root.glob("vault.enc.bak-*"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(self.vault.unseal_vault(self.PW, backups[0])["secrets"], first)
        self.assertEqual(self.systemctl_calls, [], "--no-restart must not touch services")

    def test_rotate_all_changes_every_group_but_not_settings(self) -> None:
        self.init()
        first = self.secrets()
        self.run_cmd("rotate", "--no-restart")
        after = self.secrets()
        for group in self.vault.ROTATION_GROUPS:
            for k in self.vault.ROTATION_GROUPS[group]().keys() if group not in ("reality", "shadowsocks", "wireguard") else []:
                self.assertNotEqual(after[k], first[k], k)
        for k in ("reality_private_key", "ss2022_password", "wg_server_private_key"):
            self.assertNotEqual(after[k], first[k], k)
        for k in ("domain", "server_ipv4", "reality_sni", "adguard_admin_bcrypt", "duckdns_token"):
            self.assertEqual(after[k], first[k], k)

    def test_preflight_stops_before_any_change(self) -> None:
        from unittest import mock

        self.init()
        before = (self.vault.VAULT_PATH.read_bytes(), self.secrets())
        self.run_cmd("preflight", *self.SETTINGS)  # same settings + right passphrase: OK
        with self.assertRaises(SystemExit):
            self.run_cmd("preflight", "--domain", "other.duckdns.org", "--ipv4", "203.0.113.10", "--sni", "www.example.com")
        with mock.patch.dict(os.environ, {"FORTRESS_VAULT_PASS": "typo"}):
            with self.assertRaises(SystemExit):
                self.run_cmd("preflight", *self.SETTINGS)
        self.run_cmd("preflight", "--domain", "other.duckdns.org", "--ipv4", "203.0.113.10",
                     "--sni", "www.example.com", "--apply-settings")
        self.assertEqual((self.vault.VAULT_PATH.read_bytes(), self.secrets()), before, "preflight never writes")

    def test_deploy_runs_preflight_first(self) -> None:
        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        pre = deploy.index('fortress-vault.py" preflight')
        for later in ('echo "[0/7]', 'echo "[1/7]', '"${APP_DIR}/ram-runtime.sh"'):
            self.assertLess(pre, deploy.index(later), later)

    def test_rotate_cli_choices_match_fortressctl(self) -> None:
        ctl = (ROOT / "server" / "fortressctl").read_text(encoding="utf-8")
        groups = re.search(r'ROTATE_GROUPS="([^"]+)"', ctl).group(1).split()
        self.assertEqual(groups, ["all", *self.vault.ROTATION_GROUPS])
        self.assertIn('rotate --protocol "$group" --pass-stdin', ctl)


class UnlockWithVpnOnTests(unittest.TestCase):
    """B2 (Phase 7 live gate): a locked server takes the tunnel and Fortress DNS down, so a server
    name no longer resolves on this PC; unlock-vps then turns this PC's VPN off for the unlock."""

    SSH = {"host": "example.duckdns.org", "port": 22}

    @classmethod
    def setUpClass(cls) -> None:
        cls.sync = _load_mod("fortress_sync_unlock", ROOT / "tools" / "fortress_sync.py")

    def run_case(self, mode: str, reachable: bool, action=None, off_rc: int = 0):
        log: list = []

        def set_mode(m):
            log.append(("mode", m))
            return off_rc if m == "off" else 0

        def act():
            log.append(("action",))
            return action() if action else "unlocked"

        out = self.sync.with_server_reachable(self.SSH, act, mode_reader=lambda: mode,
                                              reach=lambda h, p: reachable, set_mode=set_mode)
        return out, log

    def test_vpn_off_or_server_reachable_changes_nothing(self) -> None:
        for mode, reachable in (("off", False), ("", False), ("full", True), ("traffic", True)):
            with self.subTest(mode=mode, reachable=reachable):
                out, log = self.run_case(mode, reachable)
                self.assertEqual((out, log), ("unlocked", [("action",)]))

    def test_unreachable_with_vpn_on_turns_it_off_then_back_to_the_same_mode(self) -> None:
        for mode in ("full", "traffic", "dns-only"):
            with self.subTest(mode=mode):
                out, log = self.run_case(mode, False)
                self.assertEqual(out, "unlocked")
                self.assertEqual(log, [("mode", "off"), ("action",), ("mode", mode)])

    def test_mode_is_restored_when_the_unlock_fails(self) -> None:
        def boom():
            raise RuntimeError("fortressctl unlock failed")

        log: list = []
        with self.assertRaises(RuntimeError):
            self.sync.with_server_reachable(self.SSH, boom, mode_reader=lambda: "full", reach=lambda h, p: False,
                                            set_mode=lambda m: log.append(m) or 0)
        self.assertEqual(log, ["off", "full"], "the kill-switch choice holds even after a failed unlock")

    def test_no_unlock_attempt_if_the_vpn_cannot_be_turned_off(self) -> None:
        called: list = []
        with self.assertRaises(RuntimeError):
            self.sync.with_server_reachable(self.SSH, lambda: called.append(1), mode_reader=lambda: "full",
                                            reach=lambda h, p: False, set_mode=lambda m: 1)
        self.assertEqual(called, [])

    def test_mode_comes_from_the_public_status_file(self) -> None:
        # mode.txt is admin-only; unlock-vps runs as a normal user.
        with tempfile.TemporaryDirectory() as td:
            pd = pathlib.Path(td)
            self.assertEqual(self.sync.local_vpn_mode(pd), "", "no client installed")
            (pd / "public").mkdir()
            (pd / "public" / "status.json").write_text('﻿{"mode": "Full", "kill_switch": "on"}', encoding="utf-8")
            self.assertEqual(self.sync.local_vpn_mode(pd), "full")
            (pd / "public" / "status.json").write_text("not json", encoding="utf-8")
            (pd / "mode.txt").write_text("traffic", encoding="utf-8")
            self.assertEqual(self.sync.local_vpn_mode(pd), "traffic")

    def test_unlock_and_status_use_it(self) -> None:
        src = (ROOT / "tools" / "fortress_sync.py").read_text(encoding="utf-8")
        self.assertIn('with_server_reachable(cfg["ssh"], lambda: run_fortressctl(cfg["ssh"], remote', src)
        self.assertIn('with_server_reachable(cfg["ssh"], lambda: run_fortressctl(cfg["ssh"], "status"))', src)


class RebootUnlockTests(_VaultStateCase):
    """B2: sealing is mandatory; services wait for an unlocked vault; unlock modes."""

    DEPLOY = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")

    def test_init_always_seals_and_marks_unlocked(self) -> None:
        self.init()
        self.assertTrue(self.vault.VAULT_PATH.exists())
        self.assertTrue((self.ram / ".unlocked").exists())
        self.assertEqual(self.vault.unseal_vault(self.PW, self.vault.VAULT_PATH)["secrets"], self.secrets())

    def test_unlock_and_lock_manage_marker_and_ram_key(self) -> None:
        self.init("--pq-tcp", "false")
        self.reboot()
        self.run_cmd("unlock", "--start")
        self.assertTrue((self.ram / ".unlocked").exists())
        self.assertTrue((self.ram / ".vault-key").exists())
        self.assertEqual([c[-1] for c in self.systemctl_calls if "restart" in c], list(self.vault.SERVICES))
        # No nginx.conf (DoH on 443 off): nginx is stopped first, so sing-box can take port 443.
        self.assertEqual(self.systemctl_calls[0], ["systemctl", "stop", "fortress-nginx"])
        key_text = (self.ram / ".vault-key").read_text(encoding="utf-8")
        self.assertNotIn(self.PW, key_text, "the passphrase itself is never stored")
        self.run_cmd("lock")
        self.assertFalse((self.ram / ".unlocked").exists())
        self.assertFalse((self.ram / ".vault-key").exists())

    def test_reseal_with_ram_key_needs_no_passphrase(self) -> None:
        from unittest import mock

        self.init()
        before = self.vault.VAULT_PATH.read_bytes()
        with mock.patch.dict(os.environ, {"FORTRESS_VAULT_PASS": ""}):
            self.run_cmd("seal", "--ram-key")
        after = self.vault.VAULT_PATH.read_bytes()
        self.assertNotEqual(before, after, "fresh nonce on every seal")
        self.assertEqual(self.vault.unseal_vault(self.PW, self.vault.VAULT_PATH)["secrets"], self.secrets())
        (self.ram / ".vault-key").unlink()
        with self.assertRaises(SystemExit):
            self.run_cmd("seal", "--ram-key")

    def test_wrong_passphrase_never_reseals(self) -> None:
        from unittest import mock

        self.init()
        before = self.vault.VAULT_PATH.read_bytes()
        with mock.patch.dict(os.environ, {"FORTRESS_VAULT_PASS": "typo"}):
            for argv in (["init", *self.SETTINGS], ["seal"], ["rotate", "--no-restart"]):
                with self.assertRaises(SystemExit):
                    self.run_cmd(*argv)
        self.assertEqual(self.vault.VAULT_PATH.read_bytes(), before)

    def test_every_service_waits_for_unlock(self) -> None:
        for unit in ("adguardhome", "sing-box", "fortress-wg", "wstunnel", "fortress-portal", "fortress-renew"):
            block = self.DEPLOY[self.DEPLOY.index(f"/etc/systemd/system/{unit}.service"):]
            block = block[:block.index("\nEOF")]
            self.assertIn("${UNLOCK_COND}", block, unit)
        self.assertIn('UNLOCK_COND="ConditionPathExists=${RAM_DIR}/.unlocked"', self.DEPLOY)

    def test_unlock_modes(self) -> None:
        self.assertIn('UNLOCK_MODE="${FORTRESS_UNLOCK_MODE:-manual}"', self.DEPLOY)
        self.assertIn("systemd-creds has-tpm2", self.DEPLOY)
        self.assertIn("systemd-creds encrypt --with-key=tpm2", self.DEPLOY)
        self.assertIn("defeats the RAM-only design", self.DEPLOY)
        self.assertIn("""PASS_FILE_ARG='"$$CREDENTIALS_DIRECTORY/fortress-vault-pass"'""", self.DEPLOY)
        self.assertIn("--pass-file ${PASS_FILE_ARG} --start", self.DEPLOY)
        self.assertIn("(( SYSTEMD_VER < 250 ))", self.DEPLOY, "tpm needs systemd-creds (250+)")
        self.assertIn("(( SYSTEMD_VER >= 247 ))", self.DEPLOY, "LoadCredential needs 247+; older reads the file")
        self.assertIn("ConditionPathExists=!${RAM_DIR}/.unlocked", self.DEPLOY)
        self.assertNotIn("SEAL_FLAG", self.DEPLOY, "sealing is no longer optional")
        self.assertLess(self.DEPLOY.index('read -rsp "Vault passphrase: "'), self.DEPLOY.index("[1/7]"))

    def test_mount_unit_orders_only_real_units(self) -> None:
        ram = (ROOT / "server" / "ram-runtime.sh").read_text(encoding="utf-8")
        self.assertNotIn("fortress-bootstrap", ram)
        self.assertNotIn("wg-quick@wg0", ram)
        self.assertIn("fortress-unlock.service", ram)


class CertificateRenewalTests(_VaultStateCase):
    """B1: twice-daily renewal, deploy hook installs + restarts + re-seals; staging for tests."""

    ACME = (ROOT / "server" / "acme-duckdns.sh").read_text(encoding="utf-8")
    HOOK = (ROOT / "server" / "fortress-cert-deployed").read_text(encoding="utf-8")
    DEPLOY = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")

    def test_renewal_credentials_live_in_ram_only(self) -> None:
        self.init()
        env = (self.ram / "acme.env").read_text(encoding="utf-8")
        self.assertIn("DUCKDNS_TOKEN=1234abcd-test-token\n", env)
        self.assertIn("FORTRESS_DOMAIN=example.duckdns.org\n", env)
        self.assertEqual(self.vault.OWNERSHIP_PLAN["acme.env"], ("root", "root", 0o600))
        self.assertNotIn("duckdns_token", json.loads((self.ram / "portal.json").read_text(encoding="utf-8")))
        self.assertEqual(self.vault.unseal_vault(self.PW, self.vault.VAULT_PATH)["secrets"]["duckdns_token"],
                         "1234abcd-test-token")

    def test_timer_and_service(self) -> None:
        timer = self.DEPLOY[self.DEPLOY.index("fortress-renew.timer <<EOF"):]
        timer = timer[:timer.index("\nEOF")]
        for line in ("OnCalendar=*-*-* 00,12:00:00", "RandomizedDelaySec=1h", "Persistent=true"):
            self.assertIn(line, timer)
        self.assertIn("ExecStart=${APP_DIR}/acme-duckdns.sh --env-file ${RAM_DIR}/acme.env", self.DEPLOY)
        self.assertIn("systemctl enable --now fortress-renew.timer", self.DEPLOY)

    def test_acme_script(self) -> None:
        for needle in ("--renew-days 30", "--key-type ec256", '--deploy-hook "$HOOK"', 'ACME_SERVER="${FORTRESS_ACME_SERVER:-letsencrypt}"',
                       "--renew-force", "curl -fsS --connect-timeout 10 --max-time 30 --config -"):
            self.assertIn(needle, self.ACME)
        self.assertNotRegex(self.ACME, r"(?m)^\s*(source|\.)\s", "env file must be parsed, never sourced")
        self.assertNotRegex(self.ACME, r'curl[^\n]*token=\$\{?DUCKDNS_TOKEN', "token must not be in curl argv")

    def test_deploy_hook(self) -> None:
        self.assertIn('mv -f "${TLS_DIR}/fullchain.pem.new" "${TLS_DIR}/fullchain.pem"', self.HOOK)
        self.assertIn('if [[ "$SUB" == dns ]]; then UNITS=(adguardhome); else UNITS=(adguardhome fortress-portal wstunnel); fi',
                      self.HOOK)
        self.assertNotRegex(self.HOOK, r"try-restart\s+sing-box|restart\s+sing-box",
                            "sing-box reloads its certificate files itself (verified on 1.14.3)")
        self.assertIn("fortress-vault.py seal --ram-key", self.HOOK)
        self.assertIn('[[ "$LEGO_PATH" == "${RAM_DIR}/"* ]]', self.HOOK)
        self.assertIn('install -o root -g root -m 0755 "${SCRIPT_DIR}/fortress-cert-deployed"', self.DEPLOY)

    def test_new_scripts_have_lf_and_shebang(self) -> None:
        for name in ("fortress-cert-deployed", "fortressctl", "acme-duckdns.sh"):
            raw = (ROOT / "server" / name).read_bytes()
            self.assertTrue(raw.startswith(b"#!/usr/bin/env bash\n"), name)
            self.assertNotIn(b"\r", raw, name)


class AdGuardTemplateTests(unittest.TestCase):
    """B16: native schema-35 template with an explicit log block; B15: deploy stops on a bad config."""

    TMPL = (ROOT / "server" / "AdGuardHome.template.yaml").read_text(encoding="utf-8")

    def test_native_schema_35_with_log_block(self) -> None:
        self.assertRegex(self.TMPL, r"(?m)^schema_version: 35$")
        self.assertRegex(self.TMPL, r"(?m)^log:\n  enabled: true\n  file: \"\"\n  verbose: false$")
        self.assertNotIn("allow_unencrypted_doh", self.TMPL, "replaced by http.doh.insecure_enabled in schema 35")
        self.assertIn("insecure_enabled: false", self.TMPL)

    def test_doh_routes_require_a_client_id(self) -> None:
        routes = re.search(r"(?m)^  doh:\n    routes:\n((?:      - [^\n]*\n)+)", self.TMPL).group(1)
        self.assertEqual(routes.split(), ["-", "GET", "/dns-query/{ClientID}", "-", "POST", "/dns-query/{ClientID}"])

    def test_deploy_fails_on_a_bad_config(self) -> None:
        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        self.assertNotRegex(deploy, r"check-config[^\n]*\|\| true")
        self.assertIn("AdGuardHome rejected the rendered config", deploy)

    def test_adguard_check_config_if_available(self) -> None:
        agh = os.environ.get("FORTRESS_ADGUARDHOME") or shutil.which("AdGuardHome")
        if not agh or os.name == "nt":
            _skip_unless_ci(self, "set FORTRESS_ADGUARDHOME to an AdGuardHome v1.0.0 binary (Linux CI)")
        for label, params in (("public DNS off", None), ("F3 public DNS", F3_PARAMS),
                              ("owner's dashboard choices", {**MOCK_PARAMS, "adguard_user": AGH_USER_SAMPLE}),
                              ("own recursive resolver", {**MOCK_PARAMS, "dns_resolver": "recursive"})):
            with self.subTest(label), tempfile.TemporaryDirectory() as td:
                _, ram, _ = _render_server(td, "fortress_vault_b16", params)
                (ram / "tls" / "dns").mkdir(exist_ok=True)
                _make_test_cert(ram / "tls" / "dns", ("example-dns.duckdns.org", "*.example-dns.duckdns.org"))
                res = subprocess.run([agh, "--no-check-update", "--check-config", "-c", str(ram / "adguard" / "AdGuardHome.yaml"),
                                      "-w", str(ram / "adguard")], capture_output=True, text=True, timeout=60)
                out = res.stdout + res.stderr
                self.assertEqual(res.returncode, 0, out)
                self.assertIn("configuration file is ok", out)
                self.assertNotIn("config_migrator", out, "template must already be at the current schema")
                self.assertNotIn("ERROR", out)


AGH_USER_SAMPLE = {
    "filters": [
        {"enabled": True, "url": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt",
         "name": "AdGuard DNS filter", "id": 1},
        {"enabled": True, "url": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_30.txt",
         "name": "Phishing URL Blocklist (PhishTank and OpenPhish)", "id": 1795740971},
    ],
    "whitelist_filters": [],
    "user_rules": ["||ads.example.com^"],
    "filtering": {"safe_search": {"enabled": True, "google": True}, "parental_enabled": False,
                  "safebrowsing_enabled": True, "blocked_services": {"ids": ["tiktok"], "schedule": {"time_zone": "Local"}}},
    "querylog": {"enabled": False, "interval": "6h"},
    "statistics": {"enabled": False, "interval": "1d"},
}


class AdGuardDashboardChoicesTests(unittest.TestCase):
    """The owner's AdGuard dashboard changes survive deploys, device changes and reboots;
    Fortress's security settings always win."""

    def _running(self, ram: pathlib.Path) -> dict:
        import yaml
        return yaml.safe_load((ram / "adguard" / "AdGuardHome.yaml").read_text(encoding="utf-8"))

    def _write_running(self, ram: pathlib.Path, cfg: dict) -> None:
        import yaml
        (ram / "adguard" / "AdGuardHome.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")

    def test_dashboard_changes_survive_a_redeploy_and_security_settings_win(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault, ram, _ = _render_server(td, "fortress_vault_agh_a")
            fresh = self._running(ram)
            cfg = self._running(ram)
            cfg["filters"].append({"enabled": True, "url": "https://example.org/list.txt", "name": "Mine", "id": 99})
            cfg["filters"].append({"enabled": True, "url": "/etc/shadow", "name": "local file", "id": 100})
            cfg["filters"].append({"enabled": True, "url": "http://example.org/plain.txt", "name": "plain http", "id": 101})
            cfg["user_rules"] = ["||ads.example.com^"]          # the owner deleted Fortress's F2 rules
            cfg["filtering"] = {"safe_search": {"enabled": True}, "blocked_services": {"ids": ["tiktok"]}}
            cfg["dns"]["bind_hosts"] = ["0.0.0.0"]              # not a dashboard choice Fortress keeps
            cfg["dns"]["upstream_dns"] = ["8.8.8.8"]
            cfg["users"] = [{"name": "intruder", "password": "x"}]
            self._write_running(ram, cfg)
            sec = json.loads((ram / "secrets.json").read_text(encoding="utf-8"))
            vault.render_configs(sec)
            out = self._running(ram)
            stored = json.loads((ram / "secrets.json").read_text(encoding="utf-8"))["adguard_user"]
        urls = [f["url"] for f in out["filters"]]
        self.assertIn("https://example.org/list.txt", urls)
        self.assertNotIn("/etc/shadow", urls, "local files are never kept")
        self.assertNotIn("http://example.org/plain.txt", urls)
        self.assertIn("||ads.example.com^", out["user_rules"])
        self.assertIn("||use-application-dns.net^$dnsrewrite=NXDOMAIN;;", out["user_rules"], "F2 rules always stay")
        self.assertEqual(out["filtering"]["safe_search"], {"enabled": True})
        self.assertEqual(out["filtering"]["blocked_services"], {"ids": ["tiktok"]})
        self.assertEqual(out["dns"]["bind_hosts"], fresh["dns"]["bind_hosts"])
        self.assertEqual(out["dns"]["upstream_dns"], fresh["dns"]["upstream_dns"])
        self.assertEqual(out["users"], fresh["users"])
        self.assertIn("https://example.org/list.txt", [f["url"] for f in stored["filters"]], "kept in the vault copy")

    def test_after_a_reboot_the_vault_copy_is_used(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, ram, _ = _render_server(td, "fortress_vault_agh_b", {**MOCK_PARAMS, "adguard_user": AGH_USER_SAMPLE})
            out = self._running(ram)
        self.assertIn(1795740971, [f["id"] for f in out["filters"]])
        self.assertIn("||ads.example.com^", out["user_rules"])
        self.assertEqual(out["filtering"]["blocked_services"]["ids"], ["tiktok"])
        # Strict logless: a vault from before still holding log choices never turns them on.
        self.assertIs(out["querylog"]["enabled"], False)
        self.assertIs(out["querylog"]["file_enabled"], False)
        self.assertIs(out["statistics"]["enabled"], False)

    def test_log_switches_are_never_kept(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault, ram, _ = _render_server(td, "fortress_vault_agh_d")
            cfg = self._running(ram)
            cfg["querylog"].update(enabled=True, file_enabled=True, interval="2160h")
            cfg["statistics"].update(enabled=True)
            self._write_running(ram, cfg)
            sec = json.loads((ram / "secrets.json").read_text(encoding="utf-8"))
            vault.render_configs(sec)
            out = self._running(ram)
            stored = json.loads((ram / "secrets.json").read_text(encoding="utf-8"))["adguard_user"]
        self.assertEqual((out["querylog"]["enabled"], out["querylog"]["file_enabled"], out["statistics"]["enabled"]),
                         (False, False, False), "a redeploy or unlock never brings the logs back")
        self.assertNotIn("querylog", stored)
        self.assertNotIn("statistics", stored)

    def test_old_log_files_are_deleted_at_render(self) -> None:
        # Seen live: statistics were off, yet an old stats.db was still in AdGuard's folder.
        with tempfile.TemporaryDirectory() as td:
            vault, ram, _ = _render_server(td, "fortress_vault_agh_f")
            data = ram / "adguard" / "data"
            data.mkdir(exist_ok=True)
            for f in ("querylog.json", "querylog.json.1", "stats.db", "sessions.db"):
                (data / f).write_text("x", encoding="utf-8")
            vault.render_configs(json.loads((ram / "secrets.json").read_text(encoding="utf-8")))
            left = sorted(p.name for p in data.iterdir())
        self.assertEqual(left, ["sessions.db"], "log files deleted; the dashboard login stays")

    def test_dashboard_switching_logs_on_is_undone_at_once(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault, ram, _ = _render_server(td, "fortress_vault_agh_e")
            cfg = self._running(ram)
            cfg["querylog"].update(enabled=True)
            cfg["statistics"].update(enabled=True)
            self._write_running(ram, cfg)
            data = ram / "adguard" / "data"
            data.mkdir(exist_ok=True)
            for f in ("querylog.json", "stats.db", "sessions.db"):
                (data / f).write_text("x", encoding="utf-8")
            calls: list = []
            self.assertTrue(vault.enforce_adguard_no_logs(run=lambda a, **k: calls.append(a[1:])))
            out = self._running(ram)
            left = sorted(p.name for p in data.iterdir())
            again = vault.enforce_adguard_no_logs(run=lambda a, **k: calls.append(a[1:]))
        self.assertEqual(calls, [["stop", "adguardhome"], ["start", "adguardhome"]], "stopped first, started after")
        self.assertEqual((out["querylog"]["enabled"], out["statistics"]["enabled"]), (False, False))
        self.assertEqual(left, ["sessions.db"], "log files deleted; the dashboard login stays")
        self.assertFalse(again, "nothing to do once they are off")
        src = (ROOT / "server" / "fortress-vault.py").read_text(encoding="utf-8")
        capture = src[src.index("def cmd_adguard_capture"):src.index("def cmd_client_params")]
        self.assertIn("enforce_adguard_no_logs()", capture, "the dashboard watcher runs it on every change")

    def test_deploy_waits_until_adguard_really_answers(self) -> None:
        # Phase 7 live: with 1.8 million rules AdGuard was "active" but not yet serving DNS when
        # deploy reported OK, so the first lookups after a deploy failed.
        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        tail = deploy[deploy.index('echo "=== SERVICE CHECK ==="'):]
        self.assertIn('ss -lun | grep -F "${DNS_VIP}:53 " >/dev/null', tail)
        self.assertIn("not answering DNS after 120 s", tail)

    def test_capture_unit_command_and_package(self) -> None:
        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        self.assertIn("PathChanged=${RAM_DIR}/adguard/AdGuardHome.yaml", deploy)
        self.assertIn("fortress-vault.py adguard-capture", deploy)
        self.assertIn("systemctl enable --now fortress-agh-capture.path", deploy)
        self.assertIn("python3-yaml", (ROOT / "server" / "install-binaries.sh").read_text(encoding="utf-8"))
        self.assertIn("pyyaml", (ROOT / "requirements.txt").read_text(encoding="utf-8"))
        vault = _load_mod("fortress_vault_agh_c", ROOT / "server" / "fortress-vault.py")
        self.assertEqual(vault.build_parser().parse_args(["adguard-capture"]).cmd, "adguard-capture")


class DnsVipTests(unittest.TestCase):
    """F1 (+B4, B18, S8): one DNS address for every tunnel, AdGuard on port 53 there."""

    VIP = "10.255.255.53"

    def test_vip_validation(self) -> None:
        vault = _load_mod("fortress_vault_f1a", ROOT / "server" / "fortress-vault.py")
        self.assertEqual(vault.validate_dns_vip(self.VIP, "10.0.0.175/24"), self.VIP)
        for bad, wan in (("10.8.0.53", ""), ("172.19.0.2", ""), ("10.0.0.53", "10.0.0.175/24"),
                         ("8.8.8.8", ""), ("127.0.0.53", ""), ("169.254.0.53", ""), ("not-an-ip", "")):
            with self.subTest(vip=bad):
                with self.assertRaises(SystemExit):
                    vault.validate_dns_vip(bad, wan)

    def test_rendered_adguard_and_singbox_use_the_vip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, ram, cfg = _render_server(td, "fortress_vault_f1b")
            agh = (ram / "adguard" / "AdGuardHome.yaml").read_text(encoding="utf-8")
        self.assertIn(f"  bind_hosts:\n    - 127.0.0.1\n    - {self.VIP}\n  port: 53\n", agh)
        self.assertIn(f"  ratelimit_whitelist:\n    - 127.0.0.1\n    - {self.VIP}\n", agh)
        self.assertNotIn("5353", agh)
        dns = cfg["dns"]["servers"][0]
        self.assertEqual((dns["server"], dns["server_port"]), (self.VIP, 53))
        rules = cfg["route"]["rules"]
        allow = rules.index({"ip_cidr": [f"{self.VIP}/32"], "port": [53, 853, 8445], "outbound": "direct"})
        reject = next(i for i, r in enumerate(rules) if r.get("action") == "reject" and "ip_cidr" in r)
        self.assertLess(allow, reject, "the VIP sits inside 10.0.0.0/8, so it needs an allow rule above the reject")

    def test_existing_vaults_get_the_default_vip_without_a_settings_conflict(self) -> None:
        vault = _load_mod("fortress_vault_f1c", ROOT / "server" / "fortress-vault.py")
        sec = dict(MOCK_PARAMS)
        self.assertTrue(_quiet(vault.upgrade_secrets, sec))
        self.assertEqual(sec["dns_vip"], self.VIP)
        self.assertIn("dns_vip", vault.CLIENT_KEYS)
        args = vault.build_parser().parse_args(["preflight", "--domain", MOCK_PARAMS["domain"], "--ipv4",
                                                MOCK_PARAMS["server_ipv4"], "--sni", MOCK_PARAMS["reality_sni"],
                                                "--dns-vip", self.VIP])
        self.assertEqual(vault._settings_diff(dict(MOCK_PARAMS), args, "test"), {}, "missing stored VIP is no conflict")
        args.dns_vip = "10.255.255.54"
        with self.assertRaises(SystemExit):
            vault._settings_diff(sec, args, "test")

    def test_wireguard_peers_use_the_vip(self) -> None:
        portal = _load_mod("fortress_portal_f1", ROOT / "server" / "fortress-portal.py")
        for ws in (False, True):
            self.assertIn(f"DNS = {self.VIP}", portal.build_wireguard_conf(MOCK_PARAMS, wstunnel=ws))
        # F3: the portal no longer forwards DoH; AdGuard serves it with ClientIDs.
        self.assertNotIn("SOCK_DGRAM", (ROOT / "server" / "fortress-portal.py").read_text(encoding="utf-8"))

    def test_firewall_dns_only_from_wireguard_and_no_redirect(self) -> None:
        fw = (ROOT / "server" / "configure-firewall.sh").read_text(encoding="utf-8")
        self.assertNotIn("-j REDIRECT", fw)
        self.assertFalse("iptables -A INPUT -i wg0 -s 10.8.0.0/24 -j ACCEPT" in fw, "wg0 no longer reaches every host service")
        self.assertIn('-d "$DNS_VIP" -p "$proto" -m multiport --dports 53,853,8445 -j ACCEPT', fw)
        opens = "\n".join(ln for ln in fw.splitlines() if not ln.rstrip().endswith(("-j REJECT", "-j DROP")))
        self.assertNotRegex(opens, r"--dport 53\b(?!,)", "plain DNS is never opened on the WAN")
        for ln in fw.splitlines():
            if re.search(r"--dport 53\b(?!,)", ln):
                self.assertRegex(ln, r"(-A FORTRESS-OUT6? .*-j REJECT|-A FORTRESS-IN6? ! -i lo .*-j DROP)$",
                                 "every other port 53 rule refuses it")

    def test_deploy_creates_the_vip_before_adguard(self) -> None:
        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        self.assertIn("ip link add fortress-dns type dummy", deploy)
        agh = deploy[deploy.index("/etc/systemd/system/adguardhome.service"):]
        self.assertIn("Requires=fortress-dns-vip.service", agh[:agh.index("[Service]")])
        self.assertLess(deploy.index("systemctl restart fortress-dns-vip.service"), deploy.index('for u in "${SERVICES[@]}"; do\n  systemctl enable'))
        self.assertIn('FORTRESS_DNS_VIP="$DNS_VIP" FORTRESS_PUBLIC_DNS="$PUBLIC_DNS" FORTRESS_PUBLIC_DOH="$PUBLIC_DOH"', deploy)
        self.assertIn('--dns-vip "$DNS_VIP" --wan-cidr "$WAN_CIDR"', deploy)


class AdGuardSelfUpdateTests(unittest.TestCase):
    """AdGuard updates itself on the server, but only a release two separate places agree on."""
    DEPLOY = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
    INSTALL = (ROOT / "server" / "install-binaries.sh").read_text(encoding="utf-8")

    def _mod(self, name: str, gh_ver="1.0.2", site_ver="1.0.2", gh_sha="ab" * 32, site_sha="ab" * 32, pre=False):
        upd = _load_mod(name, ROOT / "server" / "fortress-agh-update.py")
        asset = "AdGuardHome_linux_amd64.tar.gz"

        def fake(url, limit=0):
            if url == upd.GH_API:
                return json.dumps({"tag_name": "v" + gh_ver, "prerelease": pre, "draft": False,
                                   "assets": [{"name": asset, "digest": "sha256:" + gh_sha}]}).encode()
            if url.endswith("version.json"):
                return json.dumps({"version": "v" + site_ver}).encode()
            if url.endswith("checksums.txt"):
                return f"{site_sha}  ./{asset}\n{'cd' * 32}  ./AdGuardHome_linux_arm64.tar.gz\n".encode()
            raise AssertionError(url)
        upd.fetch = fake
        return upd

    def test_both_places_must_agree(self) -> None:
        ver, sha, url = self._mod("agh_upd1").newest("amd64")
        self.assertEqual((ver, sha), ("1.0.2", "ab" * 32))
        self.assertTrue(url.startswith("https://github.com/AdguardTeam/AdGuardHome/releases/download/v1.0.2/"))
        with self.assertRaisesRegex(ValueError, "agree"):
            self._mod("agh_upd2", site_ver="1.0.1").newest("amd64")
        with self.assertRaisesRegex(ValueError, "checksums"):
            self._mod("agh_upd3", site_sha="ef" * 32).newest("amd64")
        with self.assertRaisesRegex(ValueError, "stable"):
            self._mod("agh_upd4", pre=True).newest("amd64")
        with self.assertRaises(ValueError):
            self._mod("agh_upd5", gh_ver="1.1.0-b.1", site_ver="1.1.0-b.1").newest("amd64")

    def test_archive_member_with_or_without_dot_slash(self) -> None:
        """P4 (2026-12-09): AdGuard 1.0.2 packs ./AdGuardHome/AdGuardHome; the updater asked for
        AdGuardHome/AdGuardHome only, failed with KeyError every day and stayed on 1.0.1."""
        upd = _load_mod("agh_upd_member", ROOT / "server" / "fortress-agh-update.py")
        for prefix in ("./", ""):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                for name, data in ((f"{prefix}AdGuardHome/README.md", b"r"), (f"{prefix}AdGuardHome/AdGuardHome", b"bin")):
                    ti = tarfile.TarInfo(name)
                    ti.size = len(data)
                    tf.addfile(ti, io.BytesIO(data))
            buf.seek(0)
            with tarfile.open(fileobj=buf) as tf:
                m = upd.binary_member(tf)
                self.assertEqual(tf.extractfile(m).read(), b"bin", prefix)

    def test_failures_reach_the_journal(self) -> None:
        """journald keeps warnings and errors only (MaxLevelStore=warning): a failure printed at
        the default level vanished, so nobody could see why the daily update failed."""
        upd = _load_mod("agh_upd_warn", ROOT / "server" / "fortress-agh-update.py")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            upd.warn("x")
        self.assertEqual(out.getvalue(), "<4>x\n")
        src = (ROOT / "server" / "fortress-agh-update.py").read_text(encoding="utf-8")
        for msg in ("Update stopped", "does not match", "rejects the current config", "did not answer properly"):
            line = next(l for l in src.splitlines() if msg in l)
            self.assertIn("warn(", line, msg)

    def test_no_major_jump_and_nothing_while_locked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            upd = self._mod("agh_upd6", gh_ver="2.0.0", site_ver="2.0.0")
            upd.RAM_DIR, upd.STAMP, upd.STATE = td, os.path.join(td, "stamp"), os.path.join(td, "st.json")
            pathlib.Path(upd.STAMP).write_text("1.0.1 " + "00" * 32, encoding="utf-8")
            calls = []
            upd.subprocess = type("S", (), {"run": staticmethod(lambda *a, **k: calls.append(a))})
            self.assertEqual(upd.main(), 0, "locked vault: nothing to do")
            pathlib.Path(td, ".unlocked").write_text("", encoding="utf-8")
            upd.arch = lambda: "amd64"
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(upd.main(), 0)
            self.assertIn("new major version", out.getvalue())
            self.assertEqual(calls, [], "nothing was run or restarted")

    def test_deploy_schedules_it_and_keeps_a_newer_one(self) -> None:
        self.assertIn("fortress-agh-update.py; do", self.DEPLOY)
        self.assertIn("systemctl enable --now fortress-agh-update.timer", self.DEPLOY)
        unit = self.DEPLOY.split("fortress-agh-update.service <<EOF", 1)[1].split("EOF", 1)[0]
        self.assertIn("${UNLOCK_COND}", unit)
        self.assertIn("ProtectSystem=strict", unit)
        self.assertIn("--no-check-update", self.DEPLOY, "AdGuard's own updater stays off")
        self.assertIn('"${AGH_HAVE%%.*}" == "${ADGUARD_VER%%.*}"', self.INSTALL)
        self.assertIn("sort -V", self.INSTALL)


class ServerOwnLookupsTests(unittest.TestCase):
    """The server's own lookups are encrypted too, and plain DNS from its resolver is refused."""
    DEPLOY = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
    FW = (ROOT / "server" / "configure-firewall.sh").read_text(encoding="utf-8")

    def test_resolved_dot_without_plain_fallback(self) -> None:
        conf = self.DEPLOY.split("cat >\"$RESOLVED_DROPIN\" <<'EOF'", 1)[1].split("\nEOF", 1)[0]
        self.assertIn("DNSOverTLS=yes", conf)
        self.assertIn("\nFallbackDNS=\n", conf + "\n")
        self.assertIn("Domains=~.", conf)
        for srv in re.search(r"^DNS=(.*)$", conf, re.M).group(1).split():
            self.assertIn("#", srv, "every server named, so its certificate is checked")

    def test_kept_only_if_it_works_with_plain_refused(self) -> None:
        d = self.DEPLOY
        self.assertLess(d.index("\nfw_apply\n"), d.index("resolvectl query --cache=no api.github.com"),
                        "tested after the firewall refuses plain DNS")
        self.assertIn('rm -f "$RESOLVED_DROPIN"', d)

    def test_firewall_rule_only_when_asked(self) -> None:
        self.assertIn('if [[ "$SYSTEM_DOT" == "1" && -n "$RESOLVE_UID" ]]', self.FW)
        self.assertIn('--uid-owner "$RESOLVE_UID" -p "$proto" --dport 53 ! -d 127.0.0.0/8 -j REJECT', self.FW)
        self.assertIn('--dport 53 ! -d ::1/128 -j REJECT', self.FW)


class PrivateSafeBrowsingTests(unittest.TestCase):
    """Malware and phishing blocked from lists on the server (nothing about lookups goes to anyone);
    AdGuard's Safe Browsing (hashes of looked-up names to AdGuard) stays off."""

    def _render_with_user(self, td: str, mod: str, user: dict):
        import yaml
        vault, ram, _ = _render_server(td, mod)
        sec = json.loads((ram / "secrets.json").read_text(encoding="utf-8"))
        cfg = yaml.safe_load((ram / "adguard" / "AdGuardHome.yaml").read_text(encoding="utf-8"))
        cfg["filters"] = user["filters"]
        cfg["dns"]["safebrowsing_enabled"] = True
        cfg.setdefault("filtering", {})["safebrowsing_enabled"] = True
        (ram / "adguard" / "AdGuardHome.yaml").write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
        vault.render_configs(sec)
        return vault, yaml.safe_load((ram / "adguard" / "AdGuardHome.yaml").read_text(encoding="utf-8"))

    def test_template_lists(self) -> None:
        import yaml
        cfg = yaml.safe_load((ROOT / "server" / "AdGuardHome.template.yaml").read_text(encoding="utf-8")
                             .replace("__", "x"))
        names = {f["url"].rsplit("/", 1)[1]: f["name"] for f in cfg["filters"]}
        self.assertEqual(names.get("filter_48.txt"), "HaGeZi Pro Blocklist")
        self.assertNotIn("filter_49.txt", names, "the Ultimate list is not Fortress's default")
        ids = [f["id"] for f in cfg["filters"]]
        self.assertEqual(len(ids), len(set(ids)))
        vault = _load_mod("fortress_vault_sb0", ROOT / "server" / "fortress-vault.py")
        for url, _ in vault.SECURITY_FILTERS:
            self.assertIn(url, [f["url"] for f in cfg["filters"]])
        self.assertFalse(cfg["dns"]["safebrowsing_enabled"])

    def test_old_server_lists_are_fixed_and_completed(self) -> None:
        old = {"filters": [
            {"enabled": True, "url": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt",
             "name": "AdGuard DNS filter", "id": 1},
            {"enabled": True, "url": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_49.txt",
             "name": "HaGeZi Light Blocklist", "id": 2},
            {"enabled": False, "url": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_11.txt",
             "name": "Malicious URL Blocklist (URLHaus)", "id": 9},
        ]}
        with tempfile.TemporaryDirectory() as td:
            vault, out = self._render_with_user(td, "fortress_vault_sb1", old)
        by_url = {f["url"].rsplit("/", 1)[1]: f for f in out["filters"]}
        self.assertNotIn("filter_49.txt", by_url, "the mislabelled Ultimate entry became Pro")
        self.assertEqual(by_url["filter_48.txt"]["name"], "HaGeZi Pro Blocklist")
        self.assertFalse(by_url["filter_11.txt"]["enabled"], "a list the owner switched off stays off")
        for url, _ in vault.SECURITY_FILTERS:
            self.assertIn(url.rsplit("/", 1)[1], by_url, "every security list is present")
        ids = [f["id"] for f in out["filters"]]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertFalse(out["dns"]["safebrowsing_enabled"], "Safe Browsing stays off even if switched on")
        self.assertFalse((out.get("filtering") or {}).get("safebrowsing_enabled", False))

    def test_no_mini_threat_feed_beside_a_bigger_one(self) -> None:
        mini = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.mini.txt"
        medium = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.medium.txt"
        mine = {"filters": [{"enabled": True, "url": medium, "name": "HaGeZi TIF medium", "id": 3},
                            {"enabled": True, "url": mini, "name": "HaGeZi Threat Intelligence Feeds (mini)", "id": 9}]}
        with tempfile.TemporaryDirectory() as td:
            _, out = self._render_with_user(td, "fortress_vault_sb3", mine)
        urls = [f["url"] for f in out["filters"]]
        self.assertIn(medium, urls)
        self.assertNotIn(mini, urls, "the mini feed is a subset of the medium one: memory for nothing")
        with tempfile.TemporaryDirectory() as td:
            _, out = self._render_with_user(td, "fortress_vault_sb4", {"filters": []})
        self.assertIn(mini, [f["url"] for f in out["filters"]], "without a bigger feed the mini one is added")

    def test_an_ultimate_list_the_owner_added_stays(self) -> None:
        mine = {"filters": [{"enabled": True, "url": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_49.txt",
                             "name": "HaGeZi's Ultimate Blocklist", "id": 5}]}
        with tempfile.TemporaryDirectory() as td:
            _, out = self._render_with_user(td, "fortress_vault_sb2", mine)
        self.assertIn("https://adguardteam.github.io/HostlistsRegistry/assets/filter_49.txt", [f["url"] for f in out["filters"]])


class EncryptedUpstreamTests(unittest.TestCase):
    """B17: AdGuard reaches the internet only over encrypted DNS, including its fallback."""

    def test_rendered_upstreams_bootstrap_and_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault, ram, _ = _render_server(td, "fortress_vault_b17a")
            agh = (ram / "adguard" / "AdGuardHome.yaml").read_text(encoding="utf-8")
        block = re.search(r"(?m)^  upstream_dns:\n((?:    - [^\n]*\n)+)", agh).group(1)
        self.assertEqual([ln.strip()[2:] for ln in block.splitlines()],
                         ["https://security.cloudflare-dns.com/dns-query", "https://unfiltered.adguard-dns.com/dns-query",
                          "https://dns.nextdns.io/dns-query"])
        # Owner 2026-12-08: post-quantum only; fallback and bootstrap are services measured to agree
        # on X25519MLKEM768 (Quad9's offer only classical X25519).
        self.assertIn("  fallback_dns:\n    - https://cloudflare-dns.com/dns-query\n", agh)
        self.assertIn("  bootstrap_dns:\n    - tls://1.1.1.1\n    - tls://1.0.0.1\n    - tls://94.140.14.140\n", agh)
        for classical in ("quad9", "9.9.9.9", "149.112.112.112", "mullvad", "controld", "joindns4"):
            self.assertNotIn(classical, agh)
        boot = re.search(r"(?m)^  bootstrap_dns:\n((?:    - [^\n]*\n)+)", agh).group(1)
        self.assertTrue(all(ln.strip().startswith("- tls://") for ln in boot.splitlines()), boot)
        self.assertIn("  safebrowsing_enabled: false\n", agh)
        # Privacy: each lookup to ONE service ("parallel" asked every service every time).
        self.assertIn("  upstream_mode: load_balance\n", agh)
        self.assertNotIn("parallel", agh)
        for plain in ("1.0.0.2", "https://1.1.1.2", "__UPSTREAMS__"):
            self.assertNotIn(plain, agh)

    def test_plain_dns_upstreams_are_refused(self) -> None:
        vault = _load_mod("fortress_vault_b17b", ROOT / "server" / "fortress-vault.py")
        self.assertEqual(vault.validate_upstreams("tls://dns.quad9.net, https://dns.google/dns-query"),
                         ["tls://dns.quad9.net", "https://dns.google/dns-query"])
        for bad in ("8.8.8.8", "udp://1.1.1.1", "tcp://9.9.9.9", "", "tls://ok\nfoo: bar"):
            with self.subTest(bad=bad):
                with self.assertRaises(SystemExit):
                    vault.validate_upstreams(bad)

    def test_custom_upstreams_survive_and_need_no_settings_flag(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ram = pathlib.Path(td) / "ram"
            vault = _vault_module(ram, "fortress_vault_b17c")
            vault.VAULT_PATH = pathlib.Path(td) / "vault.enc"
            vault._run = _fake_keygen
            from unittest import mock

            with mock.patch.dict(os.environ, {"FORTRESS_VAULT_PASS": "pw-b17"}):
                base = ["init", "--domain", "example.duckdns.org", "--ipv4", "203.0.113.10", "--sni", "www.example.com"]
                _quiet(vault.cmd_init, vault.build_parser().parse_args(base))
                _quiet(vault.cmd_init, vault.build_parser().parse_args(base + ["--upstreams", "quic://dns.adguard-dns.com"]))
                self.assertEqual(json.loads((ram / "secrets.json").read_text(encoding="utf-8"))["upstreams"],
                                 ["quic://dns.adguard-dns.com"])
                _quiet(vault.cmd_init, vault.build_parser().parse_args(base))  # empty = keep
                self.assertEqual(json.loads((ram / "secrets.json").read_text(encoding="utf-8"))["upstreams"],
                                 ["quic://dns.adguard-dns.com"])


class DnsPrivacyTests(unittest.TestCase):
    """Upstream privacy: ready-made services, one service per lookup ("spread"), or an own
    recursive resolver (Unbound) so no DNS service is used at all."""

    def test_presets_resolve_dedupe_and_unknown_names_are_refused(self) -> None:
        vault = _load_mod("fortress_vault_dnsp_a", ROOT / "server" / "fortress-vault.py")
        self.assertEqual(vault.validate_upstreams("Cloudflare, nextdns, tls://dns.example.net"),
                         ["cloudflare", "nextdns", "tls://dns.example.net"])
        self.assertEqual(vault.upstream_addresses(["adguard", "https://unfiltered.adguard-dns.com/dns-query", "google"]),
                         ["https://unfiltered.adguard-dns.com/dns-query", "https://dns.google/dns-query"])
        # Owner 2026-12-08: post-quantum only; these offer classical key exchange only (measured).
        for bad in ("dns0", "quad9x", "8.8.8.8", "quad9", "Mullvad", "controld", "dns4eu"):
            with self.subTest(bad=bad), self.assertRaises(SystemExit):
                vault.validate_upstreams(bad)
        for name, url in vault.UPSTREAM_PRESETS.items():
            self.assertTrue(url.startswith("https://"), name)
        self.assertEqual(vault.DEFAULT_UPSTREAMS, ("cloudflare", "adguard", "nextdns"))
        self.assertTrue(set(vault.DEFAULT_UPSTREAMS) <= set(vault.PQ_PRESETS))

    def test_first_v3_default_becomes_the_presets_but_a_custom_list_stays(self) -> None:
        vault = _load_mod("fortress_vault_dnsp_b", ROOT / "server" / "fortress-vault.py")
        old = {**MOCK_PARAMS, "upstreams": list(vault.V3_FIRST_UPSTREAMS)}
        _quiet(vault.upgrade_secrets, old)
        self.assertEqual(old["upstreams"], list(vault.DEFAULT_UPSTREAMS))
        classical = {**MOCK_PARAMS, "upstreams": ["quad9", "mullvad", "cloudflare", "controld"]}
        _quiet(vault.upgrade_secrets, classical)
        self.assertEqual(classical["upstreams"], list(vault.DEFAULT_UPSTREAMS), "the old default becomes post-quantum")
        # The live server's list after the dnsfix stage: classical presets go, the rest stays.
        mixed = {**MOCK_PARAMS, "upstreams": ["quad9", "cloudflare", "controld", "tls://dns.example.net"]}
        _quiet(vault.upgrade_secrets, mixed)
        self.assertEqual(mixed["upstreams"], ["cloudflare", "tls://dns.example.net"])
        only = {**MOCK_PARAMS, "upstreams": ["quad9", "mullvad"]}
        _quiet(vault.upgrade_secrets, only)
        self.assertEqual(only["upstreams"], list(vault.DEFAULT_UPSTREAMS))
        custom = {**MOCK_PARAMS, "upstreams": ["tls://dns.quad9.net"]}
        _quiet(vault.upgrade_secrets, custom)
        self.assertEqual(custom["upstreams"], ["tls://dns.quad9.net"])

    def test_recursive_uses_only_the_local_unbound_and_spread_removes_it(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault, ram, _ = _render_server(td, "fortress_vault_dnsp_c", {**MOCK_PARAMS, "dns_resolver": "recursive"})
            agh = (ram / "adguard" / "AdGuardHome.yaml").read_text(encoding="utf-8")
            conf = (ram / "unbound" / "unbound.conf").read_text(encoding="utf-8")
            sec = json.loads((ram / "secrets.json").read_text(encoding="utf-8"))
            sec["dns_resolver"] = "spread"
            vault.render_configs(sec)
            gone = not (ram / "unbound" / "unbound.conf").exists()
        block = re.search(r"(?m)^  upstream_dns:\n((?:    - [^\n]*\n)+)", agh).group(1)
        self.assertEqual(block.split(), ["-", "127.0.0.1:5335"])
        for needle in ("interface: 127.0.0.1@5335", "access-control: 0.0.0.0/0 refuse", "access-control: 127.0.0.0/8 allow",
                       "qname-minimisation: yes", "log-queries: no", 'logfile: ""', "hide-identity: yes",
                       'auto-trust-anchor-file: "/var/lib/unbound/root.key"', "private-address: 10.0.0.0/8",
                       "control-enable: no", "do-ip6: no"):
            self.assertIn(needle, conf)
        self.assertTrue(gone, "back to spread: the Unbound config is removed, so its unit stays stopped")
        with self.assertRaises(SystemExit):
            vault.validate_dns_resolver("forwarding")

    def test_deploy_runs_unbound_only_when_wanted_and_never_the_distro_unit(self) -> None:
        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        unit = deploy[deploy.index("/etc/systemd/system/fortress-unbound.service <<EOF"):]
        unit = unit[:unit.index("\nEOF")]
        self.assertIn("ConditionPathExists=${UNBOUND_CONF}", unit)
        self.assertIn("Before=adguardhome.service", unit)
        self.assertIn("ExecStart=/usr/sbin/unbound -d -p -c ${UNBOUND_CONF}", unit)
        mask = deploy.index("systemctl mask unbound.service unbound-resolvconf.service")
        self.assertLess(mask, deploy.index("unbound unbound-anchor >/dev/null"), "masked before the package can start it")
        self.assertIn('/usr/sbin/unbound-checkconf "$UNBOUND_CONF"', deploy)
        tail = deploy[deploy.index('echo "[7/7]'):]
        self.assertLess(tail.index("systemctl restart fortress-unbound.service"), tail.index('for u in "${SERVICES[@]}"; do'))
        self.assertIn("systemctl disable --now fortress-unbound.service", tail)
        self.assertIn('--dns-resolver "${FORTRESS_DNS_RESOLVER:-}"', deploy)

    def test_unbound_checkconf_if_available(self) -> None:
        checkconf = shutil.which("unbound-checkconf")
        if not checkconf or os.name == "nt":
            _skip_unless_ci(self, "unbound-checkconf not installed (Linux CI installs it)")
        with tempfile.TemporaryDirectory() as td:
            _, ram, _ = _render_server(td, "fortress_vault_dnsp_e", {**MOCK_PARAMS, "dns_resolver": "recursive"})
            conf = ram / "unbound" / "unbound.conf"
            # The CI runner has no unbound user or root key: check everything else.
            text = conf.read_text(encoding="utf-8").replace('    username: "unbound"\n', "")
            text = text.replace('    auto-trust-anchor-file: "/var/lib/unbound/root.key"\n', "")
            conf.write_text(text, encoding="utf-8")
            res = subprocess.run([checkconf, str(conf)], capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


class DnsRateLimitTests(unittest.TestCase):
    """B7: tunnel DNS arrives from loopback and must not share one per-IP limit."""

    def test_loopback_is_exempt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, ram, _ = _render_server(td, "fortress_vault_b7")
            text = (ram / "adguard" / "AdGuardHome.yaml").read_text(encoding="utf-8")
        block = text[text.index("ratelimit_whitelist:"):].splitlines()[:2]
        self.assertEqual([ln.strip() for ln in block], ["ratelimit_whitelist:", "- 127.0.0.1"])
        self.assertRegex(text, r"(?m)^  ratelimit: \d+$", "public listeners keep a per-IP limit")


class WireGuardOverWstunnelTests(unittest.TestCase):
    """B6: over wstunnel the VPS address stays outside WireGuard's AllowedIPs."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.portal = _load_mod("fortress_portal_b6", ROOT / "server" / "fortress-portal.py")

    def _allowed(self, conf: str) -> list:
        line = next(ln for ln in conf.splitlines() if ln.startswith("AllowedIPs = "))
        return [ipaddress.ip_network(x.strip()) for x in line.split("=", 1)[1].split(",")]

    def test_wstunnel_excludes_exactly_the_vps(self) -> None:
        nets = self._allowed(self.portal.build_wireguard_conf(MOCK_PARAMS, wstunnel=True))
        vps = ipaddress.ip_address(MOCK_PARAMS["server_ipv4"])
        self.assertFalse(any(vps in n for n in nets), "VPS address must stay outside the tunnel")
        v4 = [n for n in nets if n.version == 4]
        self.assertEqual(sum(n.num_addresses for n in v4), 2**32 - 1, "everything else is tunnelled")
        for probe in ("1.1.1.1", "203.0.113.11", "255.255.255.254", "0.0.0.1"):
            self.assertTrue(any(ipaddress.ip_address(probe) in n for n in nets), probe)

    def test_direct_mode_keeps_full_route(self) -> None:
        nets = self._allowed(self.portal.build_wireguard_conf(MOCK_PARAMS, wstunnel=False))
        self.assertEqual(nets, [ipaddress.ip_network("0.0.0.0/0"), ipaddress.ip_network("::/0")])

    def test_ipv6_cannot_leave_around_wireguard(self) -> None:
        # Full check: with IPv4-only AllowedIPs, a dual-stack network carried IPv6 outside the
        # tunnel. All IPv6 now enters it (the server drops it), from a private address.
        for ws in (False, True):
            conf = self.portal.build_wireguard_conf(MOCK_PARAMS, wstunnel=ws)
            self.assertIn(ipaddress.ip_network("::/0"), self._allowed(conf))
            addr = next(ln for ln in conf.splitlines() if ln.startswith("Address = ")).split("=", 1)[1]
            v6 = [ipaddress.ip_interface(a.strip()) for a in addr.split(",") if ":" in a]
            self.assertEqual(len(v6), 1)
            self.assertTrue(v6[0].ip.is_private and v6[0].network.prefixlen == 128, v6[0])

    def test_portal_ships_matching_client_command(self) -> None:
        cmd = self.portal.wstunnel_client_command({**MOCK_PARAMS, "wstunnel_path_prefix": "x" * 24})
        self.assertIn("udp://51820:127.0.0.1:51820?timeout_sec=0", cmd)


F3_PARAMS = {**MOCK_PARAMS, "dns_domain": "example-dns.duckdns.org", "vnic_ip": "10.0.0.175",
             "devices": {"pc": "pc-0123456789abcdef", "phone": "phone-fedcba9876543210"}}


class PublicDnsTests(unittest.TestCase):
    """F3: AdGuard on its own DuckDNS name; DoH/DoT/DoQ only for registered ClientIDs; optional
    DoH on 443 through an nginx SNI router. Behaviour (ClientID enforcement, forged headers,
    SNI routing, TLS policy, login lockout) was verified against AdGuard 1.0.0 + nginx in
    tests/lab_f3.sh; these tests pin the rendered configuration that lab exercised."""

    def _render(self, td: str, name: str, **extra) -> tuple:
        ram = pathlib.Path(td) / "ram"
        (ram / "tls" / "dns").mkdir(parents=True)
        vault = _vault_module(ram, name)
        sec = {**F3_PARAMS, **extra}
        _quiet(vault.upgrade_secrets, sec)
        vault.render_configs(sec)
        agh = (ram / "adguard" / "AdGuardHome.yaml").read_text(encoding="utf-8")
        sb = json.loads((ram / "sing-box.json").read_text(encoding="utf-8"))
        nginx = ram / "nginx" / "nginx.conf"
        return vault, agh, sb, (nginx.read_text(encoding="utf-8") if nginx.exists() else None)

    @staticmethod
    def _vless(sb: dict) -> tuple:
        v = next(i for i in sb["inbounds"] if i["tag"] == "vless-reality-in")
        return v["listen"], v["listen_port"]

    def test_dns_domain_validation(self) -> None:
        vault = _load_mod("fortress_vault_f3a", ROOT / "server" / "fortress-vault.py")
        self.assertEqual(vault.validate_dns_domain("My-DNS.duckdns.org ", "x.duckdns.org"), "my-dns.duckdns.org")
        # One label under the VPN's own name: DuckDNS answers it with the same address.
        self.assertEqual(vault.validate_dns_domain("dns.x.duckdns.org", "x.duckdns.org"), "dns.x.duckdns.org")
        for bad in ("example.com", "a.b.duckdns.org", "-x.duckdns.org", "x.duckdns.org", "", "dns.duckdns.org;id",
                    "dns\n.duckdns.org", "dns_x.duckdns.org", "a.dns.x.duckdns.org", "dns.xx.duckdns.org",
                    "dnsx.duckdns.org.evil", ".x.duckdns.org"):
            with self.subTest(bad=bad):
                with self.assertRaises(SystemExit):
                    vault.validate_dns_domain(bad, "x.duckdns.org")

    def test_feature_settings_refuse_what_is_not_built(self) -> None:
        vault = _load_mod("fortress_vault_f3b", ROOT / "server" / "fortress-vault.py")
        vault.validate_feature_settings({"reality_target": "external", "admin_access": "vpn-only",
                                         "dnscrypt_enabled": False, "doh_on_443": "false"})
        for bad in ({"reality_target": "self"}, {"reality_target": "nope"}, {"dnscrypt_enabled": True},
                    {"admin_access": "everyone"}, {"doh_on_443": "maybe"}):
            with self.subTest(bad=bad):
                with self.assertRaises(SystemExit):
                    vault.validate_feature_settings(bad)

    def test_off_by_default_matches_phase3(self) -> None:
        # Without the post-quantum TCP route (pq_tcp = false) nothing needs the SNI router.
        with tempfile.TemporaryDirectory() as td:
            _, ram, cfg = _render_server(td, "fortress_vault_f3c", {**MOCK_PARAMS, "pq_tcp": False})
            agh = (ram / "adguard" / "AdGuardHome.yaml").read_text(encoding="utf-8")
            self.assertFalse((ram / "nginx" / "nginx.conf").exists())
        for line in ("  address: 127.0.0.1:3001\n", "  allowed_clients: []\n", "  port_https: 0\n",
                     "  force_https: false\n", "  serve_http3: false\n", "  trusted_proxies: []\n",
                     f"  server_name: {MOCK_PARAMS['domain']}\n", f"  certificate_path: {(ram / 'tls').as_posix()}/fullchain.pem\n"):
            self.assertIn(line, agh)
        self.assertEqual(self._vless(cfg), ("0.0.0.0", 443))

    def test_public_listeners_and_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault, agh, sb, nginx = self._render(td, "fortress_vault_f3d")
            tls = (pathlib.Path(td) / "ram" / "tls" / "dns").as_posix()
        self.assertIn("  address: 0.0.0.0:3001\n", agh)
        self.assertIn("  bind_hosts:\n    - 127.0.0.1\n    - 10.255.255.53\n    - 10.0.0.175\n  port: 53\n", agh)
        allowed = re.search(r"(?m)^  allowed_clients:\n((?:    - [^\n]*\n)+)", agh).group(1).split()[1::2]
        self.assertEqual(allowed, ["127.0.0.1", "10.255.255.53", "10.8.0.0/24", "pc-0123456789abcdef", "phone-fedcba9876543210"])
        self.assertNotIn("10.0.0.175", allowed, "the VPS address must not be allowlisted, or public DNS skips the ClientID")
        self.assertNotIn("127.0.0.2", allowed, "the 443 router's source must not be allowlisted")
        for line in ("  trusted_proxies: []\n", "  port_https: 8445\n", "  force_https: true\n", "  serve_http3: true\n",
                     "  server_name: example-dns.duckdns.org\n", f"  certificate_path: {tls}/fullchain.pem\n",
                     f"  private_key_path: {tls}/privkey.pem\n", "  port_dns_over_tls: 853\n", "  port_dns_over_quic: 853\n"):
            self.assertIn(line, agh)
        self.assertIn("  ratelimit_whitelist:\n    - 127.0.0.1\n    - 10.255.255.53\n    - 127.0.0.2\n", agh)
        self.assertRegex(agh, r"(?m)^  ratelimit: 30$")
        self.assertNotRegex(re.sub(r"(?m)^\s*#.*$", "", agh), r"__[A-Z][A-Z0-9_]*__")
        self.assertEqual(self._vless(sb), ("127.0.0.1", 4443))
        self.assertIsNotNone(nginx)

    def test_nginx_sni_router(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault, _, _, nginx = self._render(td, "fortress_vault_f3e")
        body = "\n".join(ln for ln in nginx.splitlines() if not ln.lstrip().startswith("#"))
        self.assertIn("load_module /usr/lib/nginx/modules/ngx_stream_module.so;", body)
        self.assertRegex(body, r"        hostnames;\n        \.example-dns\.duckdns\.org 127\.0\.0\.1:8445;\n"
                               r"        [0-9a-f]{16}\.example-portal\.duckdns\.org 127\.0\.0\.1:4445;\n"
                               r"        default 127\.0\.0\.1:4443;")
        for line in ("listen 0.0.0.0:443;", "ssl_preread on;", "proxy_bind 127.0.0.2;", "error_log stderr warn;", "daemon off;"):
            self.assertIn(line, body)
        self.assertNotRegex(body, r"(?m)^\s*pid\b", "a root-run nginx -t would leave a root-owned pid file")
        self.assertNotIn("http {", body, "stream only: nginx never terminates TLS or sees a key")
        self.assertEqual(vault.OWNERSHIP_PLAN["nginx/nginx.conf"], ("fortress-ngx", "fortress-ngx", 0o600))

    def test_doh_on_443_off_or_vpn_only_admin_keeps_vless_on_443(self) -> None:
        for extra, http in (({"doh_on_443": False}, "0.0.0.0:3001"), ({"admin_access": "vpn-only"}, "10.255.255.53:3001")):
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as td:
                _, agh, sb, nginx = self._render(td, "fortress_vault_f3f", pq_tcp=False, **extra)
                self.assertIsNone(nginx)
                self.assertEqual(self._vless(sb), ("0.0.0.0", 443))
                self.assertIn(f"  address: {http}\n", agh)
                self.assertNotIn("127.0.0.2", agh)

    def test_public_dns_needs_vnic_and_devices(self) -> None:
        for extra in ({"vnic_ip": ""}, {"vnic_ip": "10.255.255.53"}, {"devices": {"pc": "PC_BAD"}}):  # P8: no devices = pc, phone
            with self.subTest(extra=extra), tempfile.TemporaryDirectory() as td:
                with self.assertRaises(SystemExit):
                    self._render(td, "fortress_vault_f3g", **extra)

    def test_client_params_and_device_endpoints(self) -> None:
        vault = _load_mod("fortress_vault_f3h", ROOT / "server" / "fortress-vault.py")
        p = vault.client_params(F3_PARAMS)
        self.assertEqual((p["dns_domain"], p["devices"], p["doh_on_443"], p["admin_access"]),
                         ("example-dns.duckdns.org", F3_PARAMS["devices"], True, "public"))
        self.assertNotIn("vnic_ip", p)
        self.assertFalse(vault.client_params(MOCK_PARAMS)["doh_on_443"])
        ep = vault.device_endpoints(F3_PARAMS, "pc")
        self.assertEqual(ep, {"doh": "https://example-dns.duckdns.org:8445/dns-query/pc-0123456789abcdef",
                              "dot": "pc-0123456789abcdef.example-dns.duckdns.org",
                              "doq": "quic://pc-0123456789abcdef.example-dns.duckdns.org",
                              "doh_443": "https://example-dns.duckdns.org/dns-query/pc-0123456789abcdef"})
        cid = vault.new_client_id("tablet")
        self.assertRegex(cid, r"^tablet-[0-9a-f]{16}$")
        self.assertNotEqual(cid, vault.new_client_id("tablet"))

    def test_portal_device_cards(self) -> None:
        portal = _load_mod("fortress_portal_f3", ROOT / "server" / "fortress-portal.py")
        p = {**F3_PARAMS, "doh_on_443": True, "admin_access": "public"}
        eps = portal.device_dns_endpoints(p)
        self.assertEqual([e["name"] for e in eps], ["pc", "phone"])
        self.assertEqual(eps[0]["apple_doh"], "https://example-dns.duckdns.org/apple/doh.mobileconfig"
                                              "?host=example-dns.duckdns.org&client_id=pc-0123456789abcdef")
        self.assertIn("-DohTemplate https://example-dns.duckdns.org/dns-query/pc-0123456789abcdef", eps[0]["windows"])
        page = portal.render_dns_section(p)
        self.assertIn("pc-0123456789abcdef.example-dns.duckdns.org", page)
        self.assertIn("https://example-dns.duckdns.org:8445/", page)
        self.assertNotIn("8445/", portal.render_dns_section({**p, "admin_access": "vpn-only", "doh_on_443": False})
                         .split("Device:")[0], "no admin link when the login page is VPN-only")
        self.assertIn("Not set up", portal.render_dns_section(MOCK_PARAMS))
        self.assertEqual(portal.device_dns_endpoints({**p, "devices": {"x": "<script>"}}), [])

    def test_example_toml_documents_every_f3_setting(self) -> None:
        import tomllib

        toml = (ROOT / "fortress.example.toml").read_text(encoding="utf-8")
        srv = tomllib.loads(toml)["server"]
        self.assertEqual((srv["dns_domain"], srv["doh_on_443"], srv["admin_access"], srv["reality_target"],
                          srv["dnscrypt_enabled"], srv["devices"]),
                         ("", True, "public", "external", False, ["pc", "phone"]))
        for env in ("FORTRESS_DNS_DOMAIN", "FORTRESS_DOH_ON_443", "FORTRESS_ADMIN_ACCESS", "FORTRESS_REALITY_TARGET",
                    "FORTRESS_DNSCRYPT", "FORTRESS_DEVICES"):
            self.assertIn(env, toml)
            self.assertIn(env, (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8"))

    def test_lab_script_exists_for_linux_ci(self) -> None:
        lab = (ROOT / "tests" / "lab_f3.sh").read_bytes()
        self.assertTrue(lab.startswith(b"#!/usr/bin/env bash\n"))
        self.assertNotIn(b"\r", lab)
        self.assertIn(b"forged X-Forwarded-For", (ROOT / "tests" / "lab_f3_probe.py").read_bytes())


class PublicDnsStateTests(_VaultStateCase):
    """F3 through init/deploy: devices, settings conflicts, renewal env, device commands."""

    DNS = ["--dns-domain", "example-dns.duckdns.org", "--wan-cidr", "10.0.0.175/24"]

    def test_init_registers_default_devices_and_keeps_them(self) -> None:
        self.init(*self.DNS)
        sec = self.secrets()
        self.assertEqual(sorted(sec["devices"]), ["pc", "phone"])
        self.assertEqual(sec["vnic_ip"], "10.0.0.175")
        first = dict(sec["devices"])
        self.init()  # re-deploy without F3 env: everything kept
        self.assertEqual(self.secrets()["devices"], first)
        self.assertEqual(self.secrets()["dns_domain"], "example-dns.duckdns.org")
        self.init("--devices", "pc,tablet")
        self.assertEqual(sorted(self.secrets()["devices"]), ["pc", "phone", "tablet"])
        self.assertEqual(self.secrets()["devices"]["pc"], first["pc"])
        env = (self.ram / "acme.env").read_text(encoding="utf-8")
        self.assertIn("FORTRESS_DNS_DOMAIN=example-dns.duckdns.org\n", env)

    def test_dns_name_under_the_main_name(self) -> None:
        self.init("--dns-domain", "dns.example.duckdns.org", "--wan-cidr", "10.0.0.175/24")
        self.assertEqual(self.secrets()["dns_domain"], "dns.example.duckdns.org")
        nginx = (self.ram / "nginx" / "nginx.conf").read_text(encoding="utf-8")
        self.assertIn(".dns.example.duckdns.org 127.0.0.1:8445;", nginx)
        self.assertNotIn(" .example.duckdns.org ", nginx, "the main name itself must still go to Reality")
        self.assertIn("FORTRESS_DNS_DOMAIN=dns.example.duckdns.org\n", (self.ram / "acme.env").read_text(encoding="utf-8"))

    def test_changing_or_disabling_the_dns_name_needs_apply_settings(self) -> None:
        self.init(*self.DNS)
        for value in ("other-dns.duckdns.org", "off"):
            with self.subTest(value=value):
                with self.assertRaises(SystemExit):
                    self.init("--dns-domain", value)
        self.init("--dns-domain", "off", "--apply-settings")
        self.assertEqual(self.secrets()["dns_domain"], "")
        nginx = (self.ram / "nginx" / "nginx.conf").read_text(encoding="utf-8")
        self.assertNotIn("8445", nginx, "no DoH route once public DNS is off (the AnyTLS route stays)")
        self.init("--pq-tcp", "false")
        self.assertFalse((self.ram / "nginx" / "nginx.conf").exists())

    def test_server_only_settings_need_no_flag(self) -> None:
        self.init(*self.DNS)
        self.assertTrue((self.ram / "nginx" / "nginx.conf").exists())
        self.init("--doh-on-443", "false", "--admin-access", "vpn-only", "--pq-tcp", "false")
        sec = self.secrets()
        self.assertEqual((sec["doh_on_443"], sec["admin_access"], sec["pq_tcp"]), (False, "vpn-only", False))
        self.assertFalse((self.ram / "nginx" / "nginx.conf").exists())
        self.init("--pq-tcp", "true")   # back on without --apply-settings: it only adds a profile member
        self.assertTrue((self.ram / "nginx" / "nginx.conf").exists())
        for bad in (["--reality-target", "self"], ["--dnscrypt", "true"]):
            with self.subTest(bad=bad):
                with self.assertRaises(SystemExit):
                    self.init(*bad)

    def test_fresh_install_with_custom_vip_and_upstreams(self) -> None:
        # Regression: a fresh install ignored --dns-vip and crashed with --upstreams.
        self.init("--dns-vip", "10.255.254.53", "--upstreams", "tls://dns.quad9.net")
        sec = self.secrets()
        self.assertEqual((sec["dns_vip"], sec["upstreams"]), ("10.255.254.53", ["tls://dns.quad9.net"]))

    def test_device_commands(self) -> None:
        self.init(*self.DNS)
        self.systemctl_calls.clear()
        self.run_cmd("device", "add", "tablet")
        self.assertRegex(self.secrets()["devices"]["tablet"], r"^tablet-[0-9a-f]{16}$")
        self.assertIn(["systemctl", "restart", "adguardhome"], self.systemctl_calls)
        sealed = self.vault.unseal_vault(self.PW, self.vault.VAULT_PATH)["secrets"]
        self.assertIn("tablet", sealed["devices"], "the vault is re-sealed with the new device")
        self.assertIn(self.secrets()["devices"]["tablet"], (self.ram / "adguard" / "AdGuardHome.yaml").read_text(encoding="utf-8"))
        with self.assertRaises(SystemExit):
            self.run_cmd("device", "add", "tablet")
        self.run_cmd("device", "remove", "tablet")
        self.run_cmd("device", "remove", "phone")
        with self.assertRaises(SystemExit):
            self.run_cmd("device", "remove", "pc")  # the last one stays
        for bad in ("Bad_Name", "x" * 21, ""):
            with self.subTest(bad=bad):
                with self.assertRaises(SystemExit):
                    self.run_cmd("device", "add", bad)

    def test_device_change_updates_wireguard_peers_in_place(self) -> None:
        # Phase 7 live gate: restarting wg0 for one device dropped every other WireGuard device.
        import types

        self.init(*self.DNS)
        calls: list = []

        def run_up(cmd, **kw):
            calls.append(cmd)
            out = "[Interface]\nPrivateKey = k\n" if cmd[:2] == ["wg-quick", "strip"] else ""
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")

        self.vault.subprocess = types.SimpleNamespace(run=run_up)
        self.run_cmd("device", "add", "tablet")
        self.assertIn(["wg", "syncconf", "wg0", "/dev/stdin"], calls)
        self.assertNotIn(["systemctl", "restart", "fortress-wg"], calls, "other devices keep their session")
        self.assertIn(["systemctl", "restart", "adguardhome"], calls)
        self.assertFalse(any("PrivateKey" in " ".join(c) for c in calls), "the key goes through a pipe")

        calls.clear()

        def run_down(cmd, **kw):  # wg0 is not up: the live update fails, so restart the tunnel
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 1 if cmd[0] == "wg" else 0, stdout="[Interface]\n", stderr="")

        self.vault.subprocess = types.SimpleNamespace(run=run_down)
        self.run_cmd("device", "remove", "tablet")
        self.assertIn(["systemctl", "restart", "fortress-wg"], calls)

    def test_features_output_for_deploy(self) -> None:
        import contextlib
        import io

        self.init(*self.DNS)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.vault.cmd_features(self.vault.build_parser().parse_args(["features"]))
        self.assertEqual(buf.getvalue().split(), ["public_dns=1", "public_doh=1", "doh_on_443=1",
                                                  "dns_domain=example-dns.duckdns.org", "dns_recursive=0",
                                                  "ssh_pq_only=0", "portal_pq_only=1", "anytls=1", "cdn=0", "nginx=1", "ipv6=0"])


class PublicDnsDeployTests(unittest.TestCase):
    """F3 in deploy.sh, the firewall, ACME, the hook and fortressctl."""

    DEPLOY = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
    FW = (ROOT / "server" / "configure-firewall.sh").read_text(encoding="utf-8")
    ACME = (ROOT / "server" / "acme-duckdns.sh").read_text(encoding="utf-8")
    CTL = (ROOT / "server" / "fortressctl").read_text(encoding="utf-8")

    def _unit(self, name: str) -> str:
        block = self.DEPLOY[self.DEPLOY.index(f"/etc/systemd/system/{name} <<EOF"):]
        return block[:block.index("\nEOF")]

    def test_nginx_unit_is_unprivileged_and_conditional(self) -> None:
        unit = self._unit("fortress-nginx.service")
        for line in ("User=fortress-ngx", "AmbientCapabilities=CAP_NET_BIND_SERVICE", "CapabilityBoundingSet=CAP_NET_BIND_SERVICE",
                     "NoNewPrivileges=yes", "ProtectSystem=strict", "RuntimeDirectory=fortress-nginx",
                     "ConditionPathExists=${NGINX_CONF}", "${UNLOCK_COND}", "ExecReload=/bin/kill -HUP \\$MAINPID",
                     "ExecStart=/usr/sbin/nginx -c ${NGINX_CONF} -g '${NGINX_PID_ARG}'"):
            self.assertIn(line, unit)
        self.assertIn('NGINX_PID_ARG="pid /run/fortress-nginx/nginx.pid;"', self.DEPLOY)
        self.assertIn('-g "pid ${NGINX_TEST_DIR}/nginx.pid;"', self.DEPLOY, "root-run check uses a throwaway pid")

    def test_nginx_install_never_starts_the_distro_unit(self) -> None:
        self.assertIn("systemctl mask nginx.service", self.DEPLOY)
        self.assertIn("printf '#!/bin/sh\\nexit 101\\n' >\"$POLICY\"", self.DEPLOY)
        self.assertLess(self.DEPLOY.index("systemctl mask nginx.service"),
                        self.DEPLOY.index('apt-get -o DPkg::Lock::Timeout=600 install -y -qq --no-install-recommends'))

    def test_package_installs_wait_for_unattended_upgrades(self) -> None:
        # Seen live: unattended-upgrades held the dpkg lock and the deploy stopped (exit 100).
        inst = (ROOT / "server" / "install-binaries.sh").read_text(encoding="utf-8")
        self.assertIn("fuser /var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock", inst)
        self.assertLess(inst.index("wait_for_apt\napt-get"), inst.index('apt-get "${APT_WAIT[@]}" install'))
        for text, label in ((inst, "install-binaries.sh"), (self.DEPLOY, "deploy.sh")):
            calls = re.findall(r"apt-get[^\n;|&]*", text)
            self.assertTrue(calls, label)
            for call in calls:
                self.assertTrue("Lock::Timeout" in call or "APT_WAIT" in call, f"{label}: {call.strip()}")

    def test_port_443_handover_order(self) -> None:
        start = self.DEPLOY.index('echo "[7/7]')
        tail = self.DEPLOY[start:]
        self.assertLess(tail.index("systemctl disable --now fortress-nginx.service"), tail.index('for u in "${SERVICES[@]}"; do'))
        self.assertLess(tail.index('for u in "${SERVICES[@]}"; do'), tail.index("systemctl restart fortress-nginx.service"))
        self.assertIn("CHECK_SERVICES+=(fortress-nginx)", tail)

    def test_firewall_opens_public_dns_ports_only_when_served(self) -> None:
        self.assertIn("TCP_PORTS=(443 8443 8080 10443)", self.FW)
        self.assertIn("UDP_PORTS=(443 8443 9444 10443 51820)", self.FW)
        self.assertIn('[[ "$PUBLIC_DNS" == "1" ]] && { TCP_PORTS+=(853); UDP_PORTS+=(853); }', self.FW)
        self.assertIn('[[ "$PUBLIC_DOH" == "1" ]] && { TCP_PORTS+=(8445); UDP_PORTS+=(8445); }', self.FW)
        self.assertNotRegex(self.FW, r"\b(53|3001)\b(?![,\d])[^\n]*-j ACCEPT", "never 53 or 3001 from the WAN")

    def test_acme_dns_order_and_modes(self) -> None:
        self.assertIn('order "$DNS_DOMAIN" dns "$DNS_DOMAIN" "*.${DNS_DOMAIN}"', self.ACME)
        self.assertIn('FORTRESS_DOMAIN="$name" FORTRESS_TLS_SUBDIR="$sub" "$LEGO" "${args[@]}"', self.ACME)
        self.assertIn("FORTRESS_DOMAIN|FORTRESS_DNS_DOMAIN|DUCKDNS_TOKEN|", self.ACME)
        for flag in ("--only", "--no-install", "--update-only"):
            self.assertIn(flag, self.ACME)
        self.assertIn("ExecStart=${APP_DIR}/acme-duckdns.sh --env-file ${RAM_DIR}/acme.env --update-only", self.DEPLOY)
        self.assertIn("OnUnitActiveSec=5min", self._unit("fortress-duckdns.timer"))

    def test_fortressctl_device_commands(self) -> None:
        self.assertIn('[[ $# -eq 2 && "$2" =~ ^[a-z0-9][a-z0-9-]{0,19}$ ]] || usage', self.CTL)
        self.assertIn('exec python3 -I "$VAULT" device "$action" "$2"', self.CTL)
        self.assertIn("SERVICES=(adguardhome sing-box fortress-wg wstunnel fortress-portal fortress-nginx)", self.CTL)

    def test_service_account_and_mount_ordering(self) -> None:
        ram = (ROOT / "server" / "ram-runtime.sh").read_text(encoding="utf-8")
        self.assertIn("useradd --system --user-group --no-create-home --shell /usr/sbin/nologin fortress-ngx", ram)
        self.assertNotIn("usermod -a -G fortress,fortress-tls fortress-ngx", ram, "nginx never reads a key")
        self.assertIn("fortress-nginx.service", ram)


def _run_ps_function(ps1: pathlib.Path, function: str, call: str, preamble: str = "") -> subprocess.CompletedProcess:
    """Load one function from a .ps1 via the AST (nothing else runs) and evaluate `call`."""
    script = (
        "$ErrorActionPreference='Stop'\n"
        f"{preamble}\n"
        f"$ast=[System.Management.Automation.Language.Parser]::ParseFile('{ps1}',[ref]$null,[ref]$null)\n"
        "$fn=$ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst]"
        f" -and $n.Name -eq '{function}'}},$true)|Select-Object -First 1\n"
        ". ([scriptblock]::Create($fn.Extent.Text))\n"
        f"{call}\n"
    )
    return subprocess.run([_windows_powershell(), "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
                          capture_output=True, text=True, timeout=120)


def _run_ps_functions(ps1: pathlib.Path, functions: list[str], call: str, preamble: str = "") -> subprocess.CompletedProcess:
    """Like _run_ps_function, for several functions. The preamble runs AFTER they are loaded,
    so it can replace any of them (or a cmdlet) with a stub."""
    names = ",".join(f"'{f}'" for f in functions)
    script = (
        "$ErrorActionPreference='Stop'\n"
        f"$ast=[System.Management.Automation.Language.Parser]::ParseFile('{ps1}',[ref]$null,[ref]$null)\n"
        f"foreach ($n in @({names})) {{\n"
        "  $fn=$ast.FindAll({param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst]"
        " -and $x.Name -eq $n},$true)|Select-Object -First 1\n"
        "  . ([scriptblock]::Create($fn.Extent.Text))\n"
        "}\n"
        f"{preamble}\n{call}\n"
    )
    return subprocess.run([_windows_powershell(), "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
                          capture_output=True, text=True, timeout=180)


class TrafficModeTests(unittest.TestCase):
    """F4/B10: Traffic mode sends everything through the tunnel except DNS, which leaves exactly
    as it would without the VPN, from this device's own connection."""

    PS1 = ROOT / "client" / "windows" / "fortress.ps1"
    SRC = PS1.read_text(encoding="utf-8")
    DOH = json.loads((ROOT / "client" / "common" / "doh-providers.json").read_text(encoding="utf-8"))

    def _body(self, name: str) -> str:
        start = self.SRC.index(f"function {name}")
        return self.SRC[start:self.SRC.index("\nfunction ", start + 1)]

    def _check_rules(self, cfg: dict, label: str, windows: bool) -> None:
        self.assertEqual(cfg["inbounds"][0]["dns_mode"], "disabled", label)
        # Every lookup is this device's own DNS (the backup route dials an address).
        self.assertEqual(cfg["dns"], {"servers": [{"tag": "local", "type": "local"}],
                                      "final": "local", "strategy": "ipv4_only"}, label)
        rules = cfg["route"]["rules"]
        self.assertFalse(any(r.get("action") == "hijack-dns" for r in rules), f"{label}: no hijack")
        self.assertNotIn("nextdns", json.dumps(cfg["dns"]), label)
        dns_rules = [{"protocol": "dns", "outbound": "direct"}, {"port": [53, 853], "outbound": "direct"},
                     {"rule_set": ["doh-providers"], "outbound": "direct"},
                     {"ip_cidr": self.DOH["ipv4"], "port": [443], "outbound": "direct"}]
        if windows:
            dns_rules.append({"process_name": self.DOH["processes"], "outbound": "direct"})
        v6 = rules.index({"ip_version": 6, "action": "reject"})
        for r in dns_rules:
            self.assertIn(r, rules, label)
            self.assertLess(rules.index(r), v6, f"{label}: DNS rules sit above the IPv6 reject")
        vip = rules.index({"ip_cidr": ["10.255.255.53/32"], "outbound": "proxy"})
        self.assertLess(vip, rules.index(dns_rules[0]), f"{label}: Fortress's own DNS address goes through the tunnel")
        self.assertEqual(rules[-1], {"ip_is_private": True, "outbound": "direct"}, label)
        self.assertEqual(cfg["route"]["final"], "proxy", label)
        self.assertEqual(cfg["route"]["rule_set"][0]["rules"][0]["domain_suffix"], self.DOH["domains"], label)

    def test_portal_traffic_profile(self) -> None:
        portal = _load_mod("fortress_portal_f4", ROOT / "server" / "fortress-portal.py")
        cfg = portal.build_singbox_client_config(F3_PARAMS, "traffic")
        self._check_rules(cfg, "portal", windows=False)
        self.assertFalse(any("process_name" in r for r in cfg["route"]["rules"]), "mobile cores have no Windows processes")
        self.assertIn({"domain_suffix": ["example-dns.duckdns.org"], "outbound": "direct"}, cfg["route"]["rules"])

    def test_windows_traffic_template(self) -> None:
        sync = _load_mod("fortress_sync_f4", ROOT / "tools" / "fortress_sync.py")
        with tempfile.TemporaryDirectory() as td:
            sync.render_configs_local(MOCK_PARAMS, pathlib.Path(td))
            cfg = json.loads((pathlib.Path(td) / "traffic.json").read_text(encoding="utf-8"))
        self._check_rules(cfg, "windows", windows=True)
        self.assertEqual(cfg["inbounds"][0]["route_address"], ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"])
        self.assertTrue(cfg["inbounds"][0]["strict_route"])
        self.assertIn({"domain_suffix": [MOCK_PARAMS["domain"]], "outbound": "direct"}, cfg["route"]["rules"],
                      "never an empty suffix (it would match every name)")

    def test_dns_server_routes_splice(self) -> None:
        sync = _load_mod("fortress_sync_f4b", ROOT / "tools" / "fortress_sync.py")
        doh = sync.load_doh_list()
        tmpl = (ROOT / "client" / "windows" / "traffic.template.json").read_text(encoding="utf-8")
        out = sync.expand_list_placeholders(tmpl, doh, ["192.168.1.1/32", "8.8.8.8/32"])
        routes = json.loads(out)["inbounds"][0]["route_address"]
        self.assertEqual(routes[-2:], ["192.168.1.1/32", "8.8.8.8/32"])

    def test_apply_mode_leaves_dns_programs_alone_in_traffic(self) -> None:
        apply = self._body("Apply-Mode")
        self.assertIn("if ($Mode -eq 'full') { Invoke-Hooks 'full' }", apply, "F4/P1: opt-in hooks run in Full mode only")
        full, other = apply[apply.index("if ($Mode -eq 'full') {\n"):apply.index("Start-FortressCore   # B8")].split("} else {")
        self.assertIn("Stop-YogaDns", full)
        self.assertNotIn("Stop-YogaDns", other)
        self.assertIn("Restore-YogaDnsState", other)
        # Traffic verification: the tunnel carries traffic AND this PC's own DNS still works.
        self.assertIn("Test-TrafficTunnel $vip", apply)
        self.assertIn("Test-SystemDns", apply)
        self.assertIn("$strict = $false", apply, "requirement 5: drop strict_route if it blocks this PC's DNS")

    def test_local_dns_server_routes_skip_loopback_and_vps(self) -> None:
        if os.name != "nt":
            self.skipTest("PowerShell on Windows")
        stub = ("function Get-PhysicalDnsInterfaces { @([pscustomobject]@{InterfaceIndex=10}, [pscustomobject]@{InterfaceIndex=9}) }\n"
                "function Get-DnsClientServerAddress { param($InterfaceIndex, $AddressFamily, $ErrorAction)\n"
                "  [pscustomobject]@{ ServerAddresses = @('192.168.1.1','8.8.8.8','127.0.0.1','203.0.113.10','169.254.1.1','fe80::1') } }")
        res = _run_ps_functions(self.PS1, ["Get-LocalDnsServerRoutes"], "(Get-LocalDnsServerRoutes '203.0.113.10') -join ','", stub)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), "192.168.1.1/32,8.8.8.8/32")

    def test_traffic_settings_in_fortress_toml(self) -> None:
        sync = _load_mod("fortress_sync_f4c", ROOT / "tools" / "fortress_sync.py")
        self.assertEqual(sync.load_traffic_settings(ROOT / "fortress.example.toml"),
                         {"dns_path": "direct", "dns_bypass_processes": self.DOH["processes"]})
        with tempfile.TemporaryDirectory() as td:
            cfg = pathlib.Path(td) / "fortress.toml"
            self.assertEqual(sync.load_traffic_settings(cfg)["dns_path"], "direct", "no file: defaults")
            cfg.write_text('[client.traffic]\ndns_path = "tunnel"\n', encoding="utf-8")
            self.assertEqual(sync.load_traffic_settings(cfg)["dns_path"], "tunnel", "F4 tunnel variant (P8 logins)")
            for body in ('[client.traffic]\ndns_path = "nope"\n',
                         '[client.traffic]\ndns_bypass_processes = ["bad name"]\n'):
                cfg.write_text(body, encoding="utf-8")
                with self.assertRaises(sync.ConfigError, msg=body):
                    sync.load_traffic_settings(cfg)
            # The user's own process list replaces the default one in the staged list.
            cfg.write_text('[client.traffic]\ndns_bypass_processes = ["MyDns.exe"]\n', encoding="utf-8")
            stage = pathlib.Path(td) / "stage"
            stage.mkdir()
            for f in ("sing-box.exe", "wstunnel.exe", *sync.SERVICE_WRAPPERS):
                (stage / f).write_bytes(b"x")  # pretend the downloads are already staged
            (stage / ".pins.json").write_text(json.dumps({
                "sing-box": f"{sync.SINGBOX_WIN_VER} {sync.SINGBOX_WIN_ZIP_SHA256}",
                "winsw": f"{sync.WINSW_VER} {sync.WINSW_SHA256}",
                "wstunnel": f"{sync.WSTUNNEL_WIN_VER} {sync.WSTUNNEL_WIN_SHA256}"}), encoding="utf-8")
            _quiet(sync.stage_client_files, stage, None, sync.load_traffic_settings(cfg))
            staged = json.loads((stage / "doh-providers.json").read_text(encoding="utf-8"))
        self.assertEqual(staged["processes"], ["MyDns.exe"])
        self.assertEqual(staged["domains"], self.DOH["domains"])


class DnsOnlyModeTests(unittest.TestCase):
    """F5: DNS-only sends every lookup through sing-box on the loopback (post-quantum DoH) to this
    device's Fortress address, no VPN; every change is snapshotted first and 'off' (or any other
    mode) restores it exactly."""

    PS1 = ROOT / "client" / "windows" / "fortress.ps1"
    SRC = PS1.read_text(encoding="utf-8")

    def _body(self, name: str) -> str:
        start = self.SRC.index(f"function {name}")
        return self.SRC[start:self.SRC.index("\nfunction ", start + 1)]

    def test_command_task_and_order(self) -> None:
        self.assertIn("'dns-only'", self.SRC[:self.SRC.index(")]\n    [string]$Action")])
        self.assertIn("@{N='dnsonly'; A='_apply_dnsonly'}", self.SRC)
        self.assertIn("foreach ($tn in @('full', 'traffic', 'dnsonly', 'off', 'yogadns', 'refresh') + @($protoTasks", self.SRC)
        body = self._body("Apply-DnsOnly")
        order = ["Get-DnsOnlyTarget", "Save-PreState", "Stop-FortressCore", "Disable-KillSwitch", "Stop-YogaDns",
                 "Disable-BrowserDoh", "Enable-DnsOnlySettings", "Test-SystemDns -ExpectFortressBlock"]
        idx = [body.index(s) for s in order]
        self.assertEqual(idx, sorted(idx), "target first (nothing changes without Fortress DNS), verification last")
        fail = body[body.index("if (-not (Test-SystemDns -ExpectFortressBlock))"):]
        self.assertLess(fail.index("Apply-Off"), fail.index("throw"), "a DNS-only that does not answer is undone")

    def test_snapshot_is_written_before_anything_changes(self) -> None:
        body = self._body("Enable-DnsOnlySettings")
        written = body.index("WriteAllText($DnsOnlyBackup")
        self.assertLess(written, body.index("Set-DnsClientServerAddress"))
        self.assertIn("reg.exe export", body)
        # Measured 2026-12-08: Windows' own DoH client offers only classical key exchange, so
        # DNS-only no longer uses it: every interface asks the loopback forwarder, IPv4 and IPv6.
        self.assertNotIn("DnsClientDohServerAddress", body)
        self.assertIn("-ServerAddresses @('127.0.0.1', '::1')", body)

    def test_forwarder_profile(self) -> None:
        if os.name != "nt":
            self.skipTest("PowerShell on Windows")
        t = ("@{ Server = '203.0.113.10'; Host = 'example-dns.duckdns.org'; Port = 443; Path = '/dns-query/pc-0123456789abcdef'; "
             "Template = 'x'; Device = 'pc' }")
        res = _run_ps_functions(self.PS1, ["Get-DnsOnlyConfig"], f"Get-DnsOnlyConfig {t}", "")
        self.assertEqual(res.returncode, 0, res.stderr)
        cfg = json.loads(res.stdout)
        self.assertEqual(cfg["dns"]["final"], "fortress")
        self.assertEqual(cfg["dns"]["servers"], [{
            "tag": "fortress", "type": "https", "server": "203.0.113.10", "server_port": 443,
            "path": "/dns-query/pc-0123456789abcdef", "headers": {"Host": "example-dns.duckdns.org"},
            "tls": {"enabled": True, "server_name": "example-dns.duckdns.org"}}],
            "dials the server's address (its name is never looked up), checks the DNS name's certificate; "
            "Go's TLS, so X25519MLKEM768")
        self.assertEqual([(i["type"], i["listen"], i["listen_port"]) for i in cfg["inbounds"]],
                         [("direct", "127.0.0.1", 53), ("direct", "::1", 53)], "loopback only, never the LAN")
        self.assertEqual(cfg["route"]["rules"], [{"inbound": ["dns-in", "dns-in6"], "action": "hijack-dns"}])
        self.assertNotIn("outbounds", cfg, "no VPN, nothing but DNS")
        self.assertNotIn("utls", json.dumps(cfg), "uTLS fingerprints may offer no ML-KEM")

    def test_forwarder_starts_after_its_profile_is_checked_and_failures_end_off(self) -> None:
        body = self._body("Apply-DnsOnly")
        order = ["$target = Get-DnsOnlyTarget", "Get-DnsOnlyConfig $target", "sing-box.exe\" check", "Save-PreState", "Stop-FortressCore",
                 "Move-Item -Path $staged -Destination $ActiveConfig", "Start-FortressCore", "Enable-DnsOnlySettings",
                 "Test-SystemDns -ExpectFortressBlock"]
        idx = [body.index(s) for s in order]
        self.assertEqual(idx, sorted(idx), "checked before anything changes; DNS pointed at the forwarder once it runs")
        catch = body[body.rindex("    } catch {\n"):]
        self.assertIn("if ($changed) { try { Apply-Off", catch, "a failure after a change ends Off, never half-way")

    def test_restore_puts_everything_back(self) -> None:
        body = self._body("Restore-DnsOnlySettings")
        self.assertLess(body.index("-ResetServerAddresses"), body.index("-ServerAddresses $servers"))
        self.assertIn("Remove-DnsClientDohServerAddress -ServerAddress $b.server", body, "a DoH entry we added is removed")
        self.assertIn("reg.exe import", body)
        off = self._body("Apply-Off")
        self.assertIn("Restore-PreFortressState", off)
        self.assertIn("Remove-Item -Path $PreStateFile", off)
        pre = self._body("Restore-PreFortressState")
        for step in ("Restore-DnsOnlySettings", "Restore-BrowserDoh", "Restore-YogaDnsState"):
            self.assertIn(step, pre)
        self.assertIn("Restore-DnsOnlySettings", self._body("Apply-Mode"), "switching to another mode undoes DNS-only")
        self.assertIn("Restore-PreFortressState", self._body("Install-Fortress"), "a reinstall never loses the snapshots")

    def test_target_from_params(self) -> None:
        if os.name != "nt":
            self.skipTest("PowerShell on Windows")
        with tempfile.TemporaryDirectory() as td:
            out = {}
            for label, extra in (("443", {"doh_on_443": True}), ("8445", {"doh_on_443": False}), ("none", {"dns_domain": ""})):
                params = pathlib.Path(td) / f"{label}.json"
                params.write_text(json.dumps({**F3_PARAMS, **extra}), encoding="utf-8")
                res = _run_ps_functions(self.PS1, ["Get-DnsOnlyTarget"],
                                        "$t = Get-DnsOnlyTarget; \"$($t.Server)|$($t.Template)|$($t.Device)\"",
                                        f"$ParamsPath = '{params}'")
                out[label] = (res.returncode, res.stdout.strip())
        self.assertEqual(out["443"], (0, "203.0.113.10|https://example-dns.duckdns.org/dns-query/pc-0123456789abcdef|pc"))
        self.assertEqual(out["8445"][1], "203.0.113.10|https://example-dns.duckdns.org:8445/dns-query/pc-0123456789abcdef|pc")
        self.assertNotEqual(out["none"][0], 0, "no Fortress DNS: refused before anything changes")

    def test_registry_dump_detects_changes(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows registry")
        key = r"HKCU:\Software\SovereignFortressTest-" + os.urandom(4).hex()
        call = (f"New-Item -Path '{key}\\Doh\\203.0.113.10' -Force | Out-Null; "
                f"New-ItemProperty -Path '{key}\\Doh\\203.0.113.10' -Name DohFlags -Value 1 -PropertyType QWord | Out-Null; "
                f"$a = Get-RegTreeDump '{key}'; "
                f"Set-ItemProperty -Path '{key}\\Doh\\203.0.113.10' -Name DohFlags -Value 2; $b = Get-RegTreeDump '{key}'; "
                f"Remove-Item -Path '{key}' -Recurse -Force; $c = Get-RegTreeDump '{key}'; "
                "\"$($a -ne $b)|$($a -match 'DohFlags=QWord:1')|$($c -eq '')\"")
        res = _run_ps_functions(self.PS1, ["Get-RegTreeDump"], call)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), "True|True|True")


class PreFortressStateTests(unittest.TestCase):
    """F4/F5: YogaDNS runs again after Fortress only if it ran before; a user-started one is never killed."""

    PS1 = ROOT / "client" / "windows" / "fortress.ps1"

    def _run(self, pre_state: str | None, mode: str, running: bool) -> str:
        if os.name != "nt":
            self.skipTest("PowerShell on Windows")
        with tempfile.TemporaryDirectory() as td:
            pre = pathlib.Path(td) / "pre-state.json"
            if pre_state is not None:
                pre.write_text(pre_state, encoding="utf-8")
            stub = (f"$PreStateFile = '{pre}'\n"
                    f"function Get-CurrentMode {{ '{mode}' }}\n"
                    "function Test-YogaInstalled { $true }\n"
                    f"function Test-YogaRunning {{ ${str(running).lower()} }}\n"
                    "$script:log = @()\n"
                    "function Start-YogaDns { $script:log += 'start' }\n"
                    "function Stop-YogaDns { $script:log += 'stop' }")
            res = _run_ps_functions(self.PS1, ["Restore-YogaDnsState", "Save-PreState"],
                                    "Restore-YogaDnsState; ($script:log -join ',')", stub)
            self.assertEqual(res.returncode, 0, res.stderr)
            return res.stdout.strip()

    def test_restore_follows_the_snapshot(self) -> None:
        self.assertEqual(self._run('{"version":1,"yogadns_running":true}', "full", False), "start")
        self.assertEqual(self._run('{"version":1,"yogadns_running":false}', "full", True), "", "never stopped")
        self.assertEqual(self._run(None, "full", False), "start", "mode set by an older client: old behaviour")
        self.assertEqual(self._run(None, "off", False), "", "already off: nothing to undo")


class ClientProfileFixTests(unittest.TestCase):
    """B19 (no fixed Hysteria rates), B20 (full, quick failover), B21 (SIP002 SS link)."""

    def _profiles(self) -> list[tuple[str, dict]]:
        portal = _load_mod("fortress_portal_b19", ROOT / "server" / "fortress-portal.py")
        sync = _load_mod("fortress_sync_b19", ROOT / "tools" / "fortress_sync.py")
        out = [(f"portal {m}", portal.build_singbox_client_config(MOCK_PARAMS, m)) for m in ("full", "traffic")]
        with tempfile.TemporaryDirectory() as td:
            sync.render_configs_local(MOCK_PARAMS, pathlib.Path(td))
            out += [(f"windows {m}", json.loads((pathlib.Path(td) / f"{m}.json").read_text(encoding="utf-8")))
                    for m in ("full", "traffic")]
        return out

    def test_hysteria_uses_bbr_and_failover_covers_everything(self) -> None:
        for label, cfg in self._profiles():
            for o in cfg["outbounds"]:
                self.assertNotIn("up_mbps", o, label)
                self.assertNotIn("down_mbps", o, label)
            groups = {o["tag"]: o for o in cfg["outbounds"] if o["type"] == "urltest"}

            def members(tag: str) -> set:   # through groups inside groups ("pq-fastest")
                return set().union(*(members(m) if m in groups else {m} for m in groups[tag]["outbounds"]))  # noqa: B023 (used in this pass only)
            proxies = {o["tag"] for o in cfg["outbounds"] if o["type"] not in ("urltest", "selector", "direct")}
            # every transport except Shadowsocks-2022 (no forward secrecy: picked by hand only)
            self.assertEqual(members("auto"), proxies - {"ss2022"}, f"{label}: every transport in the automatic choice")
            for g in groups.values():
                self.assertEqual(g["interval"], "1m", label)

    def test_every_transport_dials_the_ip_so_the_name_is_never_looked_up(self) -> None:
        # Owner 2026-12-08 (SPEC Q1): the server's name is never looked up outside the tunnel, so
        # every transport dials the IP; the QUIC ones keep the name only as their TLS server name.
        ip, dom = MOCK_PARAMS["server_ipv4"], MOCK_PARAMS["domain"]
        for label, cfg in self._profiles():
            servers = {o["tag"]: o.get("server") for o in cfg["outbounds"] if o["type"] not in ("urltest", "selector", "direct")}
            self.assertEqual(servers, {t: ip for t in ("vless-reality", "ss2022", "hy2-std", "tuic-v5", "hy2-sal")}, label)
            for o in cfg["outbounds"]:
                if o["tag"] in ("hy2-std", "tuic-v5", "hy2-sal"):
                    self.assertEqual(o["tls"]["server_name"], dom, f"{label}: certificate still checked for the name")
        portal = _load_mod("fortress_portal_q1", ROOT / "server" / "fortress-portal.py")
        for uri in portal.build_uris(MOCK_PARAMS):
            if uri.startswith(("hy2://", "tuic://")):
                self.assertIn(f"@{ip}:", uri)
                self.assertIn(f"sni={dom}", uri)
            resolver = cfg["route"]["default_domain_resolver"]
            server = next(s for s in cfg["dns"]["servers"] if s["tag"] == resolver)
            self.assertEqual(server["type"], "local", f"{label}: the name is resolved outside the tunnel")
            self.assertTrue(cfg["route"]["auto_detect_interface"], label)

    def test_ss2022_share_link_is_sip002(self) -> None:
        import urllib.parse

        portal = _load_mod("fortress_portal_b21", ROOT / "server" / "fortress-portal.py")
        ss = next(u for u in portal.build_uris(MOCK_PARAMS) if u.startswith("ss://"))
        userinfo = ss[len("ss://"):].split("@", 1)[0]
        method, key = userinfo.split(":", 1)
        self.assertEqual(method, "2022-blake3-aes-256-gcm")
        self.assertEqual(urllib.parse.unquote(key), MOCK_PARAMS["ss2022_password"])
        self.assertNotIn("=", key, "padding is percent-encoded")
        self.assertTrue(ss.endswith(f"@{MOCK_PARAMS['server_ipv4']}:10443#Fortress-SS2022"))


class AcmeContactTests(_VaultStateCase):
    """P14: no invented contact address; an email is optional."""

    def test_no_email_by_default_and_the_invented_one_is_dropped(self) -> None:
        self.init()
        self.assertEqual(self.secrets().get("acme_email", ""), "")
        self.assertIn("ACME_EMAIL=\n", (self.ram / "acme.env").read_text(encoding="utf-8"))
        sec = {**MOCK_PARAMS, "acme_email": f"admin@{MOCK_PARAMS['domain']}"}
        _quiet(self.vault.upgrade_secrets, sec)
        self.assertEqual(sec["acme_email"], "")

    def test_explicit_email_and_none(self) -> None:
        self.init("--acme-email", "me@example.org")
        self.assertEqual(self.secrets()["acme_email"], "me@example.org")
        self.init()  # empty keeps it
        self.assertEqual(self.secrets()["acme_email"], "me@example.org")
        self.init("--acme-email", "none")
        self.assertEqual(self.secrets()["acme_email"], "")
        with self.assertRaises(SystemExit):
            self.init("--acme-email", "not an email")

    def test_deploy_never_invents_one(self) -> None:
        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        self.assertNotIn('ACME_EMAIL="admin@${DOMAIN}"', deploy)
        self.assertIn('ACME_EMAIL="$ACME_CONTACT"', deploy)
        self.assertIn('[[ -n "$ACME_EMAIL" ]] && args+=(--email "$ACME_EMAIL")',
                      (ROOT / "server" / "acme-duckdns.sh").read_text(encoding="utf-8"))


class StrictLoglessServerTests(unittest.TestCase):
    """Owner 2026-12-08 (SPEC Q3): no record of connections, logins or addresses on the server."""

    def test_journal_keeps_no_info_lines_and_feeds_no_syslog(self) -> None:
        conf = (ROOT / "server" / "ram-runtime.sh").read_text(encoding="utf-8")
        m = re.search(r"cat >/etc/systemd/journald\.conf\.d/([\w.-]+) <<'EOF'\n(.*?)\nEOF", conf, re.S)
        self.assertIsNotNone(m)
        name, block = m.group(1), m.group(2)
        for line in ("Storage=volatile", "MaxLevelStore=warning", "ForwardToSyslog=no"):
            self.assertIn(f"\n{line}", block)
        # Seen live (Ubuntu 26.04): systemd's own /usr/lib/systemd/journald.conf.d/syslog.conf sets
        # ForwardToSyslog=yes, and drop-ins apply in file-name order, so ours must sort after it.
        self.assertGreater(name, "syslog.conf")
        self.assertIn("rm -f /etc/systemd/journald.conf.d/70-fortress-volatile.conf", conf, "the older name is removed")
        self.assertIn("journalctl --vacuum-time=1s", conf, "what the journal held before goes")

    def test_login_records_are_deleted_and_kept_empty(self) -> None:
        bash = shutil.which("bash")
        if os.name == "nt" or not bash:
            self.skipTest("needs bash (Linux)")
        conf = (ROOT / "server" / "ram-runtime.sh").read_text(encoding="utf-8")
        loop = re.search(r"\nfor f in /var/log/wtmp .*?\ndone\n", conf, re.S).group(0)
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            for n in ("wtmp", "btmp", "btmp.1", "lastlog", "wtmp.2.gz", "syslog"):
                (d / n).write_text("record from 198.51.100.7", encoding="utf-8")
            res = subprocess.run([bash, "-euo", "pipefail", "-c", loop.replace("/var/log/", f"{td}/")],
                                 capture_output=True, text=True, timeout=30)
            self.assertEqual(res.returncode, 0, res.stderr)
            again = subprocess.run([bash, "-euo", "pipefail", "-c", loop.replace("/var/log/", f"{td}/")],
                                   capture_output=True, text=True, timeout=30)
            self.assertEqual(again.returncode, 0, "a second deploy runs it again without error")
            for n in ("wtmp", "btmp", "lastlog"):
                self.assertTrue((d / n).is_symlink() and os.readlink(d / n) == "/dev/null", n)
            self.assertEqual(sorted(p.name for p in d.iterdir()), ["btmp", "lastlog", "syslog", "wtmp"],
                             "rotated copies deleted; other files untouched")

    def test_sshd_logs_nothing_and_is_tested_before_reload(self) -> None:
        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        part = deploy[deploy.index("SSH_QUIET_DROPIN="):deploy.index('echo "=== DEPLOY COMPLETE ==="')]
        self.assertIn("LogLevel QUIET", part)
        self.assertLess(part.index("sshd -t"), part.index("ssh_reload"), "tested before sshd reloads")
        self.assertIn('rm -f "$SSH_QUIET_DROPIN"', part, "a refused setting is removed, so SSH stays usable")

    RAM = (ROOT / "server" / "ram-runtime.sh").read_text(encoding="utf-8")

    def test_connection_table_forgets_idle_clients_after_an_hour(self) -> None:
        m = re.search(r"cat >/etc/sysctl\.d/([\w.-]+) <<'EOF'\n(.*?)\nEOF", self.RAM[self.RAM.index("nf_conntrack"):], re.S)
        self.assertIsNotNone(m)
        self.assertIn("net.netfilter.nf_conntrack_tcp_timeout_established = 3600", m.group(2))
        # The key exists only once the module is loaded: loaded at boot (before systemd-sysctl)
        # and now, before the file is applied, or the setting would silently not hold.
        self.assertIn("echo nf_conntrack >/etc/modules-load.d/fortress-conntrack.conf", self.RAM)
        self.assertLess(self.RAM.index("modprobe nf_conntrack"), self.RAM.index(f"sysctl -q -p /etc/sysctl.d/{m.group(1)}"))

    def test_os_logs_are_pruned_every_day_and_sysstat_is_off(self) -> None:
        self.assertIn("systemctl enable --now fortress-logprune.timer", self.RAM)
        # Live 2026-12-08: /var/log/letsencrypt came back after the prune; an old certbot's timer
        # (apt or snap) writes it. It is stopped before the first prune runs.
        stop = self.RAM.index("systemctl disable --now certbot.timer")
        self.assertIn("snap.certbot.renew.timer", self.RAM[stop:stop + 200])
        self.assertLess(stop, self.RAM.index("\n/usr/local/sbin/fortress-logprune"))
        timer = re.search(r"cat >/etc/systemd/system/fortress-logprune\.timer <<'EOF'\n(.*?)\nEOF", self.RAM, re.S).group(1)
        self.assertIn("OnCalendar=daily", timer)
        self.assertIn("Persistent=true", timer, "a day missed while the server was off is caught up")
        self.assertIn("systemctl disable --now sysstat.service sysstat-collect.timer", self.RAM)
        self.assertIn("""sed -i 's/^ENABLED=.*/ENABLED="false"/' /etc/default/sysstat""", self.RAM)

    def test_log_prune_removes_rotated_copies_only(self) -> None:
        bash = shutil.which("bash")
        if os.name == "nt" or not bash:
            self.skipTest("needs bash (Linux)")
        script = re.search(r"cat >/usr/local/sbin/fortress-logprune <<'EOF'\n(.*?)\nEOF", self.RAM, re.S).group(1)
        keep = ("dpkg.log", "cloud-init.log", "apt/history.log", "syslog", "auth.log")
        gone = ("dpkg.log.1", "dmesg.0", "apt/history.log.2.gz", "apt/eipp.log.xz", "oracle-cloud-agent/agent-2026-12-01.log.gz",
                "letsencrypt/letsencrypt.log", "letsencrypt/letsencrypt.log.1.gz", "sysstat/sa08", "sysstat/sar07", "old.log.old")
        with tempfile.TemporaryDirectory() as td:
            d = pathlib.Path(td)
            for n in keep + gone:
                (d / n).parent.mkdir(parents=True, exist_ok=True)
                (d / n).write_text("198.51.100.7", encoding="utf-8")
            os.symlink("/dev/null", d / "wtmp")
            for _ in range(2):   # every day again, without error
                res = subprocess.run([bash, "-c", script], env={**os.environ, "LOG_ROOT": td},
                                     capture_output=True, text=True, timeout=30)
                self.assertEqual(res.returncode, 0, res.stderr)
            left = sorted(str(p.relative_to(d)).replace(os.sep, "/") for p in d.rglob("*") if p.is_file() or p.is_symlink())
            self.assertEqual(left, sorted((*keep, "wtmp")), "rotated copies, certbot logs and sysstat go; current logs stay")


class ServerHardeningTests(unittest.TestCase):
    """P4 supported OS check, B12 memory, B13 firewall in its own chains (tests/lab_firewall.sh
    runs the real script in a network namespace)."""

    DEPLOY = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
    FW = (ROOT / "server" / "configure-firewall.sh").read_text(encoding="utf-8")

    def test_supported_os_check(self) -> None:
        self.assertIn("ubuntu:22.04|ubuntu:24.04|ubuntu:26.04|debian:12) ;;", self.DEPLOY)
        self.assertIn("FORTRESS_ALLOW_UNSUPPORTED_OS", self.DEPLOY)
        self.assertNotRegex(self.DEPLOY, r"(?m)^\s*(source|\.)\s+/etc/os-release", "parsed, never sourced")
        self.assertLess(self.DEPLOY.index("ubuntu:22.04|ubuntu:24.04|ubuntu:26.04|debian:12"), self.DEPLOY.index('echo "[1/7]'))

    def test_zram_swap_never_disk_and_adguard_capped(self) -> None:
        ram = (ROOT / "server" / "ram-runtime.sh").read_text(encoding="utf-8")
        self.assertIn("grep -v '^/dev/zram' | xargs -r swapoff", ram, "disk swap off, zram kept")
        self.assertNotIn("swapoff -a", ram)
        # A swapoff that failed (too little free memory) stops the deploy: disk swap never stays.
        check = ram[ram.index("xargs -r swapoff"):ram.index("sed -i '/[[:space:]]swap[[:space:]]/d'")]
        self.assertIn('disk_swap="$(swapon --show=NAME --noheadings 2>/dev/null | grep -v \'^/dev/zram\' || true)"', check)
        self.assertIn("exit 1", check)
        self.assertIn("zram-size = min(ram / 2, 1024)", ram)
        agh = self.DEPLOY[self.DEPLOY.index("/etc/systemd/system/adguardhome.service"):]
        self.assertIn("MemoryMax=256M", agh[:agh.index("\nEOF")])
        self.assertIn("systemd-zram-generator", (ROOT / "server" / "install-binaries.sh").read_text(encoding="utf-8"))
        # The config is written even before the generator exists (a fresh host installs it later),
        # and a changed config re-creates zram0 instead of keeping the package defaults.
        conf_at = ram.index('printf \'%s\\n\' "$ZRAM_CONF" >/etc/systemd/zram-generator.conf')
        self.assertLess(conf_at, ram.index("system-generators/zram-generator ]]"))
        self.assertIn("systemctl restart systemd-zram-setup@zram0.service", ram)

    def test_zram_block_runs_in_bash(self) -> None:
        bash = shutil.which("bash")
        if os.name == "nt" or not bash:
            self.skipTest("needs bash (Linux)")
        self.assertEqual(subprocess.run([bash, "-n", str(ROOT / "server" / "ram-runtime.sh")]).returncode, 0)

    def test_firewall_owns_only_its_chains(self) -> None:
        for chain, parent in (("FORTRESS-IN", "INPUT"), ("FORTRESS-FWD", "FORWARD"), ("FORTRESS-IN6", "INPUT"),
                              ("FORTRESS-FWD6", "FORWARD")):
            self.assertRegex(self.FW, rf"own_chain ip6?tables filter {chain} {parent}")
        self.assertIn("own_chain iptables nat FORTRESS-NAT POSTROUTING", self.FW)
        self.assertNotRegex(self.FW, r"iptables(\s+-t\s+\w+)?\s+-F\s+(INPUT|FORWARD|POSTROUTING|PREROUTING)\b",
                            "never flush a built-in chain")
        self.assertIn('"$ipt" -t "$table" -I "$parent" 1 -j "$chain"', self.FW)
        self.assertLess(self.DEPLOY.index('"${APP_DIR}/configure-firewall.sh"'), self.DEPLOY.index('for u in "${SERVICES[@]}"; do'),
                        "B13: firewall before the services start")
        lab = (ROOT / "tests" / "lab_firewall.sh").read_bytes()
        self.assertTrue(lab.startswith(b"#!/usr/bin/env bash\n"))
        self.assertNotIn(b"\r", lab)


class PinnedBinaryTests(unittest.TestCase):
    """P3 + P11: one lock file pins every binary for amd64 and arm64; installers read it."""

    LOCK = ROOT / "server" / "binaries.lock"

    def test_lock_is_complete_for_both_architectures(self) -> None:
        bump = _load_mod("bump_versions_p11", ROOT / "tools" / "bump_versions.py")
        pins = bump.read_lock(self.LOCK)
        for name, (prefix, _repo, assets) in bump.COMPONENTS.items():
            self.assertRegex(pins[f"{prefix}_VER"], r"^\d+\.\d+\.\d+$", name)
            for suffix in assets:
                self.assertRegex(pins[f"{prefix}_{suffix}_SHA256"], r"^[0-9a-f]{64}$", f"{prefix}_{suffix}")
                self.assertRegex(pins[f"{prefix}_{suffix}_SHA512"], r"^[0-9a-f]{128}$", f"{prefix}_{suffix} SHA-512")
        for prefix in ("SINGBOX", "LEGO", "WSTUNNEL", "ADGUARD"):
            self.assertIn(f"{prefix}_LINUX_ARM64_SHA256", pins, "P3: Oracle's Ampere VMs are arm64")
        self.assertNotIn(b"\r", self.LOCK.read_bytes())

    def test_installers_take_every_pin_from_the_lock(self) -> None:
        inst = (ROOT / "server" / "install-binaries.sh").read_text(encoding="utf-8")
        self.assertNotRegex(inst, r"[0-9a-f]{64}", "no checksum hard-coded in the installer")
        self.assertIn('x86_64) ARCH=amd64 ;;', inst)
        self.assertIn('aarch64|arm64) ARCH=arm64 ;;', inst)
        self.assertIn("unsupported CPU architecture", inst)
        self.assertIn("grep -v '^[[:space:]]*#' \"$LOCK_FILE\"", inst, "parsed, never sourced")
        self.assertNotRegex(inst, r"(?m)^\s*(source|\.)\s")
        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        self.assertIn('"${SCRIPT_DIR}/binaries.lock" "${APP_DIR}/"', deploy)
        sync = _load_mod("fortress_sync_p11", ROOT / "tools" / "fortress_sync.py")
        pins = sync._read_pins()
        self.assertEqual((sync.SINGBOX_WIN_VER, sync.SINGBOX_WIN_ZIP_SHA256),
                         (pins["SINGBOX_VER"], pins["SINGBOX_WINDOWS_AMD64_SHA256"]))
        src = (ROOT / "tools" / "fortress_sync.py").read_text(encoding="utf-8")
        self.assertNotRegex(src, r"[0-9a-f]{64}", "Windows pins come from the lock too")

    def test_bump_tool_rewrites_only_known_keys(self) -> None:
        bump = _load_mod("bump_versions_p11b", ROOT / "tools" / "bump_versions.py")
        with tempfile.TemporaryDirectory() as td:
            lock = pathlib.Path(td) / "binaries.lock"
            lock.write_bytes(self.LOCK.read_bytes())
            bump.write_lock({"LEGO_VER": "9.9.9"}, lock)
            self.assertEqual(bump.read_lock(lock)["LEGO_VER"], "9.9.9")
            self.assertEqual(lock.read_text(encoding="utf-8").count("\n"), self.LOCK.read_text(encoding="utf-8").count("\n"))
            with self.assertRaises(SystemExit):
                bump.write_lock({"NOT_A_KEY": "x"}, lock)

    def test_installers_check_sha512_and_bump_checks_provenance(self) -> None:
        inst = (ROOT / "server" / "install-binaries.sh").read_text(encoding="utf-8")
        for name in ("SINGBOX", "LEGO", "WSTUNNEL", "ADGUARD"):
            self.assertIn(f'{name}_SHA512="$(pin "{name}_LINUX_${{ARCH_UC}}_SHA512")"', inst)
            self.assertIn(f'"${name}_SHA256" "${name}_SHA512"', inst)
        verify = inst[inst.index("download_verify() {"):inst.index("install_pinned() {")]
        self.assertIn('sha512sum "$out"', verify)
        self.assertLess(verify.index("SHA-512 mismatch"), verify.index("\n}"))
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn('echo "$3  $4" | sha512sum -c -', ci)
        bump = (ROOT / "tools" / "bump_versions.py").read_text(encoding="utf-8")
        self.assertIn('["gh", "attestation", "verify", str(path), "--repo", repo]', bump)
        self.assertIn('["gh", "release", "verify-asset", f"v{version}", str(path), "-R", repo]', bump)
        mod = _load_mod("bump_versions_p3", ROOT / "tools" / "bump_versions.py")
        self.assertEqual(mod.ATTESTED, {"singbox": "provenance", "lego": "provenance", "wstunnel": "release"})
        # Filling in SHA-512 for a pinned version never trusts a download that differs from the pin.
        pin_src = bump[bump.index("def pin("):bump.index("def run_tests(")]
        self.assertLess(pin_src.index("differs from the pinned"), pin_src.index("out[k256], out[k512] = sha256, sha512"))
        self.assertLess(pin_src.index("verify_attestation("), pin_src.index("out[k256], out[k512] = sha256, sha512"))


class NeverStrandThePcTests(unittest.TestCase):
    """Seen live (Phase 3): a new client switched to full mode against a server that was not
    updated lost all DNS, and with the kill switch on the PC had no internet at all."""

    SRC = (ROOT / "client" / "windows" / "fortress.ps1").read_text(encoding="utf-8")

    def _apply(self) -> str:
        start = self.SRC.index("function Apply-Mode")
        return self.SRC[start:self.SRC.index("\nfunction ", start + 1)]

    def test_full_mode_refuses_an_unupdated_server_before_changing_anything(self) -> None:
        self.assertIn("if ($Mode -eq 'full' -and [string]::IsNullOrWhiteSpace([string]$p.dns_vip))", self.SRC)
        apply = self._apply()
        render = apply.index('Render-Config $Mode "$ActiveConfig.new"')
        for later in ("Invoke-Hooks 'full'", "Stop-FortressCore", "Stop-YogaDns",
                      "Disable-BrowserDoh", "Start-FortressCore"):
            self.assertLess(render, apply.index(later), f"render/check must come before {later}")
        self.assertLess(apply.index("Stop-FortressCore"), apply.index("Move-Item -Path $staged -Destination $ActiveConfig"))

    def test_a_start_that_does_not_work_goes_back_to_off(self) -> None:
        apply = self._apply()
        self.assertIn("if (-not (Test-TunnelDns))", apply)
        failure = apply[apply.index("if ($problem) {"):]
        self.assertLess(failure.index("Stop-FailedStart"), failure.index("Enable-KillSwitch"))
        # Back to Off, unless the kill switch is armed (FailedStartKillSwitchTests runs both ways).
        fs = self.SRC[self.SRC.index("function Stop-FailedStart"):]
        fs = fs[:fs.index("\nfunction ")]
        self.assertLess(fs.index("Test-KillSwitchEnabled"), fs.index("Apply-Off"))
        self.assertIn("your normal connection is back", fs)
        # A step that throws after the old tunnel stopped takes the same way back.
        self.assertIn("if ($stopped -and -not $handled)", apply)
        dns = self.SRC[self.SRC.index("function Test-TunnelDns"):]
        self.assertIn("Wait-DnsServer '172.19.0.2'", dns[:600])

    def test_kill_switch_up_before_the_tunnel_starts(self) -> None:
        """Armed, it blocks before the start (no window outside a tunnel) and is applied again
        once the tunnel works (then the adapter exists for its own rule as well)."""
        apply = self._apply()
        first = apply.index("Enable-KillSwitch $Mode -StartWindow")
        self.assertLess(first, apply.index("Start-FortressCore"))
        status = apply.index('kill switch and status"')
        self.assertLess(apply.index("if ($problem) {"), status)
        self.assertLess(status, apply.index("Enable-KillSwitch $Mode", status))
        # The start-window-only card block (Traffic, backup route) goes once the adapter is up,
        # before the checks that use this PC's own DNS.
        lift = apply.index("*while the tunnel starts*")
        self.assertLess(apply.index("Wait-TunInterface"), lift)
        self.assertLess(lift, apply.index('check the tunnel"'))


class WindowsFailClosedTests(unittest.TestCase):
    """B8: sing-box runs as a restart-on-failure service; persistent kill switch (on by default); warning."""

    PS1 = ROOT / "client" / "windows" / "fortress.ps1"
    SRC = PS1.read_text(encoding="utf-8")

    def _body(self, name: str) -> str:
        start = self.SRC.index(f"function {name}")
        return self.SRC[start:self.SRC.index("\nfunction ", start + 1)]

    def test_core_runs_as_service_not_loose_process(self) -> None:
        apply = self._body("Apply-Mode")
        self.assertIn("Start-FortressCore", apply)
        self.assertNotIn("Start-Process", apply)
        wrapper = self._body("Install-ServiceWrapper")
        for needle in ('<onfailure action="restart" delay="2 sec"/>', "<resetfailure>1 hour</resetfailure>",
                       "<startmode>Manual</startmode>", "[Security.SecurityElement]::Escape"):
            self.assertIn(needle, wrapper)
        delays = [int(d) for d in re.findall(r'<onfailure action="restart" delay="(\d+) sec"/>', wrapper)]
        self.assertTrue(delays and max(delays) <= 3, f"B8: a restart must stay under 5 s, even the third: {delays}")
        # Windows keeps the restart delays from the first install, so every install sets them,
        # and they match the XML.
        sc = re.search(r"sc\.exe failure \$Id reset= (\d+) actions= (\S+)", wrapper)
        self.assertIsNotNone(sc, "an existing service gets the restart delays too")
        self.assertEqual(int(sc.group(1)), 3600, "matches <resetfailure>1 hour</resetfailure>")
        self.assertEqual([int(ms) // 1000 for ms in re.findall(r"restart/(\d+)", sc.group(2))], delays)
        self.assertIn('$SvcDir      = "$DataDir\\svc"', self.SRC, "wrappers live in the admin-only folder")

    def test_kill_switch_rules(self) -> None:
        if os.name != "nt":
            self.skipTest("PowerShell on Windows")
        res = _run_ps_function(self.PS1, "Get-KillSwitchRuleSpecs", "Get-KillSwitchRuleSpecs | ConvertTo-Json -Depth 4",
                               "$InstallDir='C:\\Program Files\\SovereignFortress'; $FwGroup='SovereignFortress-KillSwitch'\n"
                               "function Get-OutsideBlockSpec($m, [switch]$StartWindow) { }   # Full's card block: NetworkCardBlockTests")
        self.assertEqual(res.returncode, 0, res.stderr)
        rules = json.loads(res.stdout)
        self.assertTrue(all(r["Action"] == "Allow" and r["Direction"] == "Outbound" for r in rules))
        self.assertTrue(all(r["Group"] == "SovereignFortress-KillSwitch" for r in rules))
        names = " ".join(r["DisplayName"] for r in rules)
        for part in ("sing-box core", "tunnel address", "tunnel interface", "LAN", "LAN discovery", "DHCP"):
            self.assertIn(part, names)
        addrs = [a for r in rules for a in (r.get("RemoteAddress") or [])]
        for bad in ("::1", "127.0.0.0/8", "ff00::/8"):
            self.assertNotIn(bad, addrs, "Windows Firewall rejects loopback/multicast ranges (seen live)")
        # The adapter rule cannot be made before the adapter exists (Windows refuses it, seen
        # live), so the core rule allows the tunnel by its own addresses: the templates' ones.
        self.assertEqual({r["DisplayName"].split(" - ")[1] for r in rules if r.get("Core")},
                         {"sing-box core", "wstunnel client", "tunnel address", "DHCP"})
        local = next(r["LocalAddress"] for r in rules if r["DisplayName"].endswith("tunnel address"))
        for tpl in ("full", "traffic"):
            cfg = json.loads((ROOT / "client" / "windows" / f"{tpl}.template.json").read_text(encoding="utf-8"))
            tun = next(i for i in cfg["inbounds"] if i["type"] == "tun")
            self.assertEqual(sorted(str(ipaddress.ip_interface(a).network) for a in tun["address"]), sorted(local), tpl)
        programs = {r.get("Program") for r in rules if r.get("Program")}
        self.assertEqual(programs, {"C:\\Program Files\\SovereignFortress\\sing-box.exe",
                                    "C:\\Program Files\\SovereignFortress\\wstunnel.exe"})
        self.assertEqual([r.get("InterfaceAlias") for r in rules if r.get("InterfaceAlias")], ["fortress0"])

    def test_kill_switch_rules_and_only_off_lifts_it(self) -> None:
        enable = self._body("Enable-KillSwitch")
        self.assertIn("if (-not (Test-KillSwitchEnabled)) { return }", enable)
        self.assertIn("-DefaultOutboundAction Block", enable)
        self.assertIn("if (-not (Test-Path $FwBackup))", enable, "keep the first snapshot")
        catch_block = enable[enable.index("} catch {"):enable.index("Set-NetFirewallProfile")]
        self.assertIn("Disable-KillSwitchRulesOnly", catch_block, "roll back before ever switching to Block")
        self.assertIn("Kill switch NOT enabled (firewall unchanged)", catch_block)
        # A re-apply under an active kill switch: new allow rules first, the old ones after, so
        # sing-box is never blocked in between (live finding).
        self.assertLess(enable.index("$old = @(Get-NetFirewallRule -Group $FwGroup"), enable.index("Add-KillSwitchRule $spec"))
        self.assertLess(enable.index("Add-KillSwitchRule $spec"), enable.index("Where-Object { $old -contains"))
        self.assertNotIn("Disable-KillSwitchRulesOnly\n    try", enable)
        add = self._body("Add-KillSwitchRule")
        self.assertIn("does not accept $addr; skipped", add, "one rejected address must not sink the rule")
        apply = self._body("Apply-Mode")
        # Armed: the block goes up before the old tunnel stops and the new one starts, so nothing
        # leaves outside a tunnel during a start (a failed start keeps it: Stop-FailedStart).
        first = apply.index("        Enable-KillSwitch $Mode -StartWindow")
        self.assertLess(apply.index("$stopped = $true"), first)
        self.assertLess(first, apply.index("Stop-FortressCore"))
        self.assertLess(first, apply.index("Start-FortressCore"))
        add = self._body("Add-KillSwitchRule")
        self.assertIn("if ($core) { throw }", add, "a core rule that fails stops the kill switch")
        self.assertIn("Disable-KillSwitch", self._body("Apply-Off"))
        self.assertIn("$keepKillSwitch = Test-KillSwitchEnabled", self.SRC, "a reinstall keeps the user's choice")
        self.assertIn("-Value $(if ($keepKillSwitch) { 'on' } else { 'off' })", self.SRC,
                      "first install: on (Test-KillSwitchEnabled is true without a flag file)")

    def test_watchdog_warns_when_tunnel_stays_down(self) -> None:
        watch = self._body("Invoke-Watch")
        self.assertIn("Show-FortressToast", watch)
        self.assertIn("TotalMinutes -lt 10", watch)
        self.assertIn("NOT protected", watch)
        self.assertIn("-RepetitionInterval (New-TimeSpan -Minutes 1)", self.SRC)
        self.assertIn("-TaskName 'watchdog'", self.SRC)

    def test_wstunnel_service_command(self) -> None:
        self.assertIn("Start-WstunnelService $p", self._body("Set-Wstunnel"))
        body = self._body("Get-WstunnelArgs")
        self.assertIn("-notmatch '^[A-Za-z0-9_-]{16,}$'", body)
        self.assertIn('client -L `"udp://51820:127.0.0.1:51820?timeout_sec=0`" -P $prefix --tls-sni-override $domain '
                      '--tls-verify-certificate wss://${ip}:$port', body)

    def test_binaries_are_pinned(self) -> None:
        sync = _load_mod("fortress_sync_b8", ROOT / "tools" / "fortress_sync.py")
        for sha in (sync.WINSW_SHA256, sync.WSTUNNEL_WIN_SHA256, sync.SINGBOX_WIN_ZIP_SHA256):
            self.assertRegex(sha, r"^[0-9a-f]{64}$")
        self.assertIn(f"v{sync.WINSW_VER}/", sync.WINSW_URL)
        self.assertEqual(sync.SERVICE_WRAPPERS, ("fortress-singbox-svc.exe", "fortress-wstunnel-svc.exe"))

    def test_fetch_verified_rejects_tampered_download(self) -> None:
        import hashlib
        import io
        from unittest import mock

        sync = _load_mod("fortress_sync_b8b", ROOT / "tools" / "fortress_sync.py")
        payload = b"pretend-binary"

        class Resp(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        with mock.patch.object(sync, "_open_https", lambda *a, **k: Resp(payload)):
            s256, s512 = hashlib.sha256(payload).hexdigest(), hashlib.sha512(payload).hexdigest()
            self.assertEqual(sync.fetch_verified("https://example.invalid/x", s256, s512), payload)
            with self.assertRaisesRegex(RuntimeError, "SHA-256 mismatch"):
                sync.fetch_verified("https://example.invalid/x", "0" * 64, s512)
            with self.assertRaisesRegex(RuntimeError, "SHA-512 mismatch"):
                sync.fetch_verified("https://example.invalid/x", s256, "0" * 128)
            with self.assertRaisesRegex(RuntimeError, "no SHA-512"):
                sync.fetch_verified("https://example.invalid/x", s256)
            # Only HTTPS: never plain http:// or file:// (keys and binaries must not travel in clear).
            for bad in ("http://example.invalid/x", "file:///etc/passwd", "ftp://example.invalid/x"):
                with self.subTest(url=bad), self.assertRaises(SystemExit):
                    sync.fetch_verified(bad, s256, s512)
                with self.subTest(url=bad), self.assertRaises(SystemExit):
                    sync.fetch_params_https(bad)
        # The refusal never echoes the path: a portal path carries the subscription token.
        with self.assertRaises(SystemExit) as cm:
            sync.fetch_params_https("http://portal.invalid:8443/sub/" + "ab" * 32)
        self.assertNotIn("abab", str(cm.exception))
        # A redirect may not leave HTTPS either (urllib would follow https -> http by itself).
        import urllib.request
        req = urllib.request.Request("https://example.invalid/x")
        for handler in (sync._HttpsOnlyRedirects(), _load_mod("bump_versions_redir", ROOT / "tools" / "bump_versions.py")._HttpsOnlyRedirects()):
            with self.subTest(handler=type(handler).__module__), self.assertRaises((SystemExit, ValueError)):
                handler.redirect_request(req, None, 302, "Found", {}, "http://example.invalid/x")
            self.assertIsNotNone(handler.redirect_request(req, None, 302, "Found", {}, "https://example.invalid/y"))
        agh = _load_mod("agh_update_redir", ROOT / "server" / "fortress-agh-update.py")
        with self.assertRaises(ValueError):
            agh._HttpsOnlyRedirects().redirect_request(req, None, 302, "Found", {}, "http://example.invalid/x")
        bump = _load_mod("bump_versions_https", ROOT / "tools" / "bump_versions.py")
        with self.assertRaisesRegex(ValueError, "non-HTTPS"):
            bump._get("file:///etc/passwd")


class PrivacyScannerTests(unittest.TestCase):
    """S6: generic detectors, local deny list, no literal secrets in the scanner itself."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.priv = _load_mod("check_repo_privacy", ROOT / "tools" / "check_repo_privacy.py")

    def _labels(self, text: str, deny: list[str] | None = None) -> list[str]:
        return self.priv.scan_text("fixture.txt", text, deny or [])

    def test_detects_generic_secrets(self) -> None:
        # Fixtures are assembled at runtime so this test file never holds a literal match.
        cases = {
            "PEM private key": "-----BEGIN " + "OPENSSH PRIVATE KEY-----",
            "Subscription token": "ft_sec_" + "ab" * 16,
            "Base32 TOTP seed": "seed " + ("ABCDEFGH" + "234567AB") * 2,
            "UUID-style API token": "duckdns token: " + "1234abcd-12ab-" + "34cd-56ef-1234567890ab",
            "Resolver profile ID": '"nextdns_id": "' + "a1b2" + 'c3"',
            "Personal Windows profile path": "C:" + "\\Users\\" + "alice\\keys.txt",
            "Public IPv4 address": "host " + ".".join(["93", "184", "216", "34"]),
        }
        for label, text in cases.items():
            with self.subTest(label=label):
                hits = self._labels(text)
                self.assertTrue(any(label in h for h in hits), f"{label} not detected: {hits}")
        more = {
            "Public IPv6 address": "AAAA " + ":".join(["2a01", "4f8", "c0c", "1234", "", "1"]),
            "E-mail address": "acme_email = " + "jane.doe" + "@" + "mailbox.org",
            "Key or password value (YAML, single quotes, env)": "  private_key: " + "Q" * 43 + "=",
            "WireGuard pre-shared key line": "PresharedKey = " + "P" * 43 + "=",
            "AWS access key": "AKIA" + "ABCDEFGH" + "IJKLMNOP",
            "GitHub token": "gh" + "p_" + "a1" * 18,
            "Oracle Cloud identifier": "ocid1" + ".tenancy.oc1.." + "a" * 60,
            "Cloudflare/DNS-provider token": "CF_DNS_API_" + "TOKEN=" + "x" * 40,
            "Personal Unix home path": "/" + "home/" + "alice/.ssh/id_ed25519",
        }
        for label, text in more.items():
            with self.subTest(label=label):
                hits = self._labels(text)
                self.assertTrue(any(label in h for h in hits), f"{label} not detected: {hits}")
        # ...and not on look-alikes the repository uses on purpose.
        for ok in ("sntrup761x25519-sha512" + "@" + "openssh.com", "systemd-zram-setup" + "@" + "zram0.service",
                   "noreply" + "@" + "anthropic.com", "admin" + "@" + "example.com", "/" + "home/" + "user/x",
                   "Quad9 " + ":".join(["2620", "fe", "", "fe"]), "doc " + ":".join(["2001", "db8", "", "1"]),
                   "password = secrets.token_urlsafe(32)"):
            with self.subTest(ok=ok):
                self.assertEqual(self._labels(ok), [])
        # The 256-bit tokens new installs get are caught too.
        for label, text in (("Subscription token", "ft_sec_" + "cd" * 32), ("DoH token", "doh_" + "ef" * 32)):
            with self.subTest(label=label, bits=256):
                self.assertTrue(any(label in h for h in self._labels(text)))

    def test_ignores_documentation_and_private_addresses(self) -> None:
        text = "\n".join([
            "server 203.0.113.10", "vip 10.255.255.53", "tun 172.19.0.1/30",
            "route 0.0.0.0/1 and 128.0.0.0/1", "upstream 9.9.9.9 and 1.1.1.1:53",
            "nextdns 45.90.28.0/24", r"C:\Users\Public\x", r"C:\Program Files\x",
        ])
        self.assertEqual(self._labels(text), [])

    def test_local_denylist_is_case_insensitive(self) -> None:
        hits = self._labels("Connect to MY-HOST.Example.ORG now", ["my-host.example.org"])
        self.assertEqual(len(hits), 1)
        self.assertIn("Local deny list", hits[0])
        self.assertNotIn("my-host.example.org", hits[0], "deny-list hits must be masked")

    def test_denylist_file_loading(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "deny.txt"
            p.write_text("# comment\n\nsecret-literal\n", encoding="utf-8")
            self.assertIn("secret-literal", self.priv.load_denylist(p))
            self.assertNotIn("# comment", self.priv.load_denylist(p))

    def test_scanner_scans_itself_and_holds_no_literals(self) -> None:
        src = (ROOT / "tools" / "check_repo_privacy.py").read_text(encoding="utf-8")
        self.assertNotIn('== "tools/check_repo_privacy.py"', src, "scanner must not skip itself")
        self.assertEqual(self.priv.scan_text("tools/check_repo_privacy.py", src, []), [])

    def test_denylist_and_local_config_are_gitignored(self) -> None:
        for name in (".privacy-denylist.txt", "fortress.toml", "vault.pass"):
            res = subprocess.run(["git", "-C", str(ROOT), "check-ignore", "-q", name])
            self.assertEqual(res.returncode, 0, f"{name} must be gitignored")


class PerDeviceLoginTests(unittest.TestCase):
    """P8: own logins per device; the old shared logins stay with 'pc', so nothing breaks."""

    def _old_deployment(self, td: str, name: str):
        sec = {**MOCK_PARAMS, "devices": {"pc": "pc-0123456789abcdef", "phone": "phone-0123456789abcdef"}}
        sec.pop("device_logins", None)
        return _render_server(td, name, sec)

    def test_pc_inherits_the_shared_logins_and_phone_gets_its_own(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault, ram, cfg = self._old_deployment(td, "fortress_vault_p8a")
            sec = json.loads((ram / "secrets.json").read_text(encoding="utf-8"))
        pc, phone = sec["device_logins"]["pc"], sec["device_logins"]["phone"]
        for k in ("uuid", "hy2_password", "tuic_password", "sub_token"):
            self.assertEqual(pc[k], MOCK_PARAMS[k], f"pc keeps today's {k}")
            self.assertNotEqual(phone[k], pc[k], k)
        self.assertEqual((pc["wg_private_key"], pc["wg_ip"]), (MOCK_PARAMS["wg_client_private_key"], "10.8.0.2"))
        self.assertEqual(phone["wg_ip"], "10.8.0.3")
        self.assertNotEqual(pc["traffic"]["uuid"], pc["uuid"])

    def test_server_has_one_user_per_login_and_one_peer_per_device(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, ram, cfg = self._old_deployment(td, "fortress_vault_p8b")
            wg = (ram / "wg" / "wg0.conf").read_text(encoding="utf-8")
        names = ["pc", "pc-traffic", "phone", "phone-traffic"]
        for inbound in cfg["inbounds"]:
            self.assertEqual([u["name"] for u in inbound["users"]], names, inbound["tag"])
        ss = next(i for i in cfg["inbounds"] if i["type"] == "shadowsocks")
        self.assertEqual(ss["password"], MOCK_PARAMS["ss2022_password"], "the server PSK stays")
        rules = cfg["route"]["rules"]
        hijack = rules.index({"protocol": "dns", "action": "hijack-dns"})
        self.assertEqual(rules[hijack - 2], {"auth_user": ["pc-traffic", "phone-traffic"], "protocol": "dns",
                                             "ip_is_private": True, "action": "reject"})
        self.assertEqual(rules[hijack - 1], {"auth_user": ["pc-traffic", "phone-traffic"], "protocol": "dns",
                                             "outbound": "direct"})
        # The -traffic login still reaches Fortress's DNS VIP (Windows checks the tunnel through it).
        self.assertEqual(rules[hijack - 3], {"auth_user": ["pc-traffic", "phone-traffic"],
                                             "ip_cidr": [f"{MOCK_PARAMS.get('dns_vip') or '10.255.255.53'}/32"],
                                             "port": [53, 853, 8445], "outbound": "direct"})
        self.assertEqual(wg.count("[Peer]"), 2)
        self.assertIn("AllowedIPs = 10.8.0.2/32", wg)
        self.assertIn("AllowedIPs = 10.8.0.3/32", wg)

    def test_device_params_and_portal_tokens(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault, ram, _ = self._old_deployment(td, "fortress_vault_p8c")
            sec = json.loads((ram / "secrets.json").read_text(encoding="utf-8"))
            portal_json = json.loads((ram / "portal.json").read_text(encoding="utf-8"))
        phone = vault.client_params(sec, "phone")
        lg = sec["device_logins"]["phone"]
        self.assertEqual((phone["device"], phone["uuid"], phone["sub_token"]), ("phone", lg["uuid"], lg["sub_token"]))
        self.assertEqual(phone["ss2022_password"], f"{MOCK_PARAMS['ss2022_password']}:{lg['ss2022_key']}")
        self.assertEqual(phone["wg_client_ip"], "10.8.0.3/24")
        self.assertEqual(phone["devices"], {"phone": "phone-0123456789abcdef"}, "no other device's ClientID")
        self.assertEqual(vault.client_params(sec)["device"], "pc")
        portal = _load_mod("fortress_portal_p8", ROOT / "server" / "fortress-portal.py")
        got = portal.params_for_token(portal_json, lg["sub_token"])
        self.assertEqual((got["device"], got["uuid"]), ("phone", lg["uuid"]))
        self.assertNotIn("device_params", got)
        self.assertEqual(portal.params_for_token(portal_json, MOCK_PARAMS["sub_token"])["device"], "pc")
        self.assertIsNone(portal.params_for_token(portal_json, "ft_sec_" + "0" * 32))
        old = {k: v for k, v in portal_json.items() if k != "device_params"}
        self.assertIsNotNone(portal.params_for_token(old, old["sub_token"]), "a pre-P8 portal.json still works")
        self.assertIsNone(portal.params_for_token(old, "ft_sec_" + "0" * 32), "a pre-P8 portal.json refuses a wrong token")
        # Every profile the portal builds for the phone uses the phone's own logins.
        cfg = portal.build_singbox_client_config(got, "full")
        vless = next(o for o in cfg["outbounds"] if o["type"] == "vless")
        self.assertEqual(vless["uuid"], lg["uuid"])
        self.assertIn(f"PrivateKey = {lg['wg_private_key']}", portal.build_wireguard_conf(got))

    def test_every_device_has_a_wireguard_preshared_key(self) -> None:
        # Post-quantum protection: a random 256-bit key mixed into every WireGuard handshake,
        # one per device, on both ends, and kept across re-deploys.
        import base64
        with tempfile.TemporaryDirectory() as td:
            vault, ram, _ = self._old_deployment(td, "fortress_vault_psk")
            sec = json.loads((ram / "secrets.json").read_text(encoding="utf-8"))
            wg = (ram / "wg" / "wg0.conf").read_text(encoding="utf-8")
        psks = [lg["wg_psk"] for lg in sec["device_logins"].values()]
        self.assertEqual(len(set(psks)), 2, "one key per device")
        for name, lg in sec["device_logins"].items():
            self.assertEqual(len(base64.b64decode(lg["wg_psk"], validate=True)), 32, name)
            self.assertIn(f"PublicKey = {lg['wg_public_key']}\nPresharedKey = {lg['wg_psk']}\n", wg, name)
            self.assertEqual(vault.client_params(sec, name)["wg_preshared_key"], lg["wg_psk"])
        kept = json.loads(json.dumps(sec))
        vault.ensure_device_logins(kept)
        self.assertEqual([lg["wg_psk"] for lg in kept["device_logins"].values()], psks, "re-deploys keep them")
        vault.rotate_device_logins(kept, "wireguard")
        self.assertTrue(all(lg["wg_psk"] not in psks for lg in kept["device_logins"].values()), "rotation renews them")
        self.assertIn("wg_preshared_key", vault.CLIENT_KEYS)
        # Every client profile carries it.
        portal = _load_mod("fortress_portal_psk", ROOT / "server" / "fortress-portal.py")
        sync = _load_mod("fortress_sync_psk", ROOT / "tools" / "fortress_sync.py")
        p = vault.client_params(sec, "phone")
        psk = p["wg_preshared_key"]
        for ws in (False, True):
            self.assertIn(f"\nPresharedKey = {psk}\n", portal.build_wireguard_conf(p, wstunnel=ws))
        self.assertEqual(portal.wireguard_endpoint(p)["peers"][0]["pre_shared_key"], psk)
        for tag in ("wg", "wg-tcp"):
            self.assertEqual(sync.wireguard_endpoint(p, tag)["peers"][0]["pre_shared_key"], psk, tag)
        self.assertNotIn("PresharedKey", portal.build_wireguard_conf(MOCK_PARAMS), "older servers: none, still works")

    def test_removing_a_device_revokes_it_and_frees_its_address(self) -> None:
        vault = _vault_module(pathlib.Path(tempfile.gettempdir()) / "unused", "fortress_vault_p8d")
        sec = {**MOCK_PARAMS, "devices": {"pc": "pc-0123456789abcdef", "phone": "phone-0123456789abcdef"}}
        sec.pop("device_logins", None)
        vault.ensure_device_logins(sec)
        del sec["devices"]["phone"]
        vault.ensure_device_logins(sec)
        self.assertEqual(sorted(sec["device_logins"]), ["pc"])
        self.assertEqual([n for n, _ in vault.vpn_users(sec)], ["pc", "pc-traffic"])
        sec["devices"]["tablet"] = "tablet-0123456789abcdef"
        vault.ensure_device_logins(sec)
        self.assertEqual(sec["device_logins"]["tablet"]["wg_ip"], "10.8.0.3", "the freed address is reused")

    def test_wireguard_keys_are_a_real_pair(self) -> None:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        import base64

        vault = _load_mod("fortress_vault_p8e", ROOT / "server" / "fortress-vault.py")
        priv, pub = vault._wg_keypair()
        derived = X25519PrivateKey.from_private_bytes(base64.b64decode(priv)).public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.assertEqual(base64.b64decode(pub), derived)
        self.assertEqual(len(base64.b64decode(priv)), 32)

    def test_sync_uses_the_configured_device(self) -> None:
        sync = _load_mod("fortress_sync_p8", ROOT / "tools" / "fortress_sync.py")
        self.assertEqual(sync.load_client_config(ROOT / "fortress.example.toml")["device"], "pc")
        self.assertTrue(sync.build_remote_command("client-params phone").endswith("fortressctl client-params phone"))
        for bad in ("client-params ../x", "client-params a b", "status phone"):
            with self.assertRaises(ValueError, msg=bad):
                sync.build_remote_command(bad)

    def test_traffic_suffix_is_reserved(self) -> None:
        vault = _load_mod("fortress_vault_p8r", ROOT / "server" / "fortress-vault.py")
        for bad in ("pc-traffic", "phone-traffic"):
            with self.assertRaises(SystemExit):
                vault.validate_device_name(bad)
        self.assertEqual(vault.validate_device_name("traffic-pc"), "traffic-pc")

    def test_rotation_reaches_every_device_login(self) -> None:
        vault = _vault_module(pathlib.Path(tempfile.gettempdir()) / "unused", "fortress_vault_p8s")
        sec = {**MOCK_PARAMS, "devices": {"pc": "pc-0123456789abcdef", "phone": "phone-0123456789abcdef"}}
        sec.pop("device_logins", None)
        vault.ensure_device_logins(sec)
        old = json.loads(json.dumps(sec["device_logins"]))
        for group in ("uuid", "hysteria2", "tuic", "shadowsocks", "wireguard", "tokens"):
            vault.rotate_device_logins(sec, group)
        for name, lg in sec["device_logins"].items():
            for k in ("uuid", "hy2_password", "tuic_password", "ss2022_key", "wg_private_key", "wg_public_key", "sub_token"):
                self.assertNotEqual(lg[k], old[name][k], f"{name}.{k} must change on rotate")
            for k in ("uuid", "hy2_password", "tuic_password", "ss2022_key"):
                self.assertNotEqual(lg["traffic"][k], old[name]["traffic"][k], f"{name} -traffic {k}")
            self.assertEqual(lg["wg_ip"], old[name]["wg_ip"], "addresses stay")
        src = (ROOT / "server" / "fortress-vault.py").read_text(encoding="utf-8")
        self.assertIn("rotate_device_logins(sec, g)", src[src.index("def cmd_rotate"):])

    def test_fortressctl_passes_only_a_checked_device_name(self) -> None:
        ctl = (ROOT / "server" / "fortressctl").read_text(encoding="utf-8")
        self.assertIn('[[ $# -eq 1 && "$1" =~ ^[a-z0-9][a-z0-9-]{0,19}$ ]] || usage\n'
                      '  exec python3 -I "$VAULT" client-params --device "$1"', ctl)


class DocumentationTests(unittest.TestCase):
    """B22: the README is checked against the real configuration, so it cannot drift again."""

    README = (ROOT / "README.md").read_text(encoding="utf-8")

    def test_no_stale_claims(self) -> None:
        for stale in ("48M", "LUKS", "5353", "5443", "detour: direct", "Hard_Configurator", "wg-quick@wg0"):
            self.assertNotIn(stale, self.README, stale)

    def test_tmpfs_size_matches(self) -> None:
        ram = (ROOT / "server" / "ram-runtime.sh").read_text(encoding="utf-8")
        size = re.search(r"tmpfs (\d+)M", ram).group(1)
        self.assertIn(f"({size} MB", self.README)

    def test_versions_named_match_the_pins(self) -> None:
        lock = (ROOT / "server" / "binaries.lock").read_text(encoding="utf-8")
        pinned = re.search(r"^SINGBOX_VER=(\S+)", lock, re.M).group(1)
        for v in re.findall(r"sing-box[ `v]*(\d+\.\d+\.\d+)", self.README):
            self.assertEqual(v, pinned, "a sing-box patch version in the README must be the pinned one")

    def test_ingress_table_matches_the_firewall(self) -> None:
        oci = _load_mod("oci_open_ports_b22", ROOT / "tools" / "oci_open_ports.py")
        want = oci.fortress_ports(public_dns=True, public_doh=True)
        table = self.README[self.README.index("| Protocol | Destination port |"):]
        table = table[:table.index("\n\n")]
        got: dict[str, set] = {"tcp": set(), "udp": set()}
        for proto, port in re.findall(r"^\| (TCP \+ UDP|TCP|UDP) \| (\d+) \|", table, re.M):
            for p in ("tcp", "udp"):
                if p.upper() in proto:
                    got[p].add(int(port))
        self.assertEqual(got, {k: set(v) for k, v in want.items()})

    def test_every_documented_setting_exists(self) -> None:
        import tomllib

        toml = tomllib.loads((ROOT / "fortress.example.toml").read_text(encoding="utf-8"))
        keys = set(toml["server"]) | {k for t in toml["client"].values() if isinstance(t, dict) for k in t}
        for name in ("duckdns_follow_ip", "dns_provider", "doh_on_443", "admin_access", "unlock_mode", "dns_path"):
            self.assertIn(name, keys)
            self.assertIn(name, self.README + (ROOT / "fortress.example.toml").read_text(encoding="utf-8"))

    def test_licence_and_legal_notice(self) -> None:
        import hashlib

        lic = (ROOT / "LICENSE").read_bytes().replace(b"\r\n", b"\n")
        self.assertEqual(hashlib.sha256(lic).hexdigest(),
                         "9eb48619fbc193ab7bb327b090cfcc703000265b83e670f81f231d0b1c43c56e",
                         "verbatim PolyForm Strict 1.0.0 text (tag 1.0.0 of polyformproject/polyform-licenses)")
        notice = (ROOT / "DISCLAIMER.md").read_text(encoding="utf-8")
        for needle in ('"as is", without warranty', "at your own risk", "Do not use this software for anything illegal",
                       "Not advice", "AI assistant", "not affiliated with", "noncommercial purposes only",
                       "prior written permission"):
            self.assertIn(needle, notice)
        rights = (ROOT / "NOTICE").read_text(encoding="utf-8")
        for needle in ("PolyForm Strict License 1.0.0", "any commercial use", "prior written permission",
                       "No warranty and no liability"):
            self.assertIn(needle, rights)
        self.assertIn("[legal notice](DISCLAIMER.md)", self.README)
        self.assertIn("PolyForm Strict License 1.0.0 ([LICENSE](LICENSE), [NOTICE](NOTICE))", self.README)

    def test_every_source_file_carries_the_copyright_line(self) -> None:
        mark = "SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0"
        files = [f for pat in ("server/*.sh", "server/*.py", "server/fortressctl", "server/fortress-cert-deployed",
                               "server/AdGuardHome.template.yaml", "server/sudoers.fortress", "tools/*.py",
                               "tools/*.sh", "tests/*.py", "tests/*.sh", "client/windows/*.ps1",
                               "client/windows/hooks/*.ps1", "fortress.example.toml", ".github/workflows/*.yml")
                 for f in ROOT.glob(pat)]
        self.assertGreater(len(files), 25)
        missing = [str(f.relative_to(ROOT)) for f in files if mark not in f.read_text(encoding="utf-8")[:600]]
        self.assertEqual(missing, [], "copyright / SPDX line near the top")
        for f in files:
            if f.read_bytes().startswith(b"#!"):
                self.assertTrue(f.read_bytes().startswith(b"#!"), f"{f.name}: shebang stays first")
        notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
        for needle in ("are not licensed", "Contributions:", "No implied rights"):
            self.assertIn(needle, notice)
        self.assertIn("Export controls", (ROOT / "DISCLAIMER.md").read_text(encoding="utf-8"))

    def test_security_scans_are_pinned_and_publish_nothing(self) -> None:
        wf = (ROOT / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")
        for f in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
            uses = re.findall(r"uses:\s*(\S+)", f.read_text(encoding="utf-8"))
            self.assertTrue(uses, f.name)
            for u in uses:
                self.assertRegex(u, r"@[0-9a-f]{40}$", f"{f.name}: {u}: pin every action to a commit")
        # Bandit and Ruff come from hash-pinned requirement files.
        for tool in ("bandit", "ruff"):
            self.assertIn(f"--require-hashes --only-binary=:all: --no-deps -r .github/requirements/{tool}.txt", wf)
            pins = (ROOT / ".github" / "requirements" / f"{tool}.txt").read_text(encoding="utf-8")
            reqs = re.findall(r"^([A-Za-z0-9_.\-\[\],]+)==\S+ \\$", pins, re.M)
            self.assertTrue(reqs, tool)
            for block in re.split(r"\n(?=[A-Za-z])", pins.split("\n", 3)[3].strip()):
                self.assertRegex(block, r"--hash=sha256:[0-9a-f]{64}", block.splitlines()[0])
        for needle in ("codeql-action/init", "ossf/scorecard-action", "publish_results: false",
                       "persist-credentials: false", "pip-audit==", "semgrep==", "--metrics off", "zizmor==",
                       "govulncheck@v", "sha512sum -c -"):
            self.assertIn(needle, wf)
        # Semgrep stops with exit code 7 on a rule set that does not exist (p/bash does not).
        for rules in re.findall(r"--config (p/[\w-]+)", wf):
            self.assertIn(rules, ("p/security-audit", "p/python", "p/secrets", "p/github-actions"), rules)
        self.assertNotIn("id-token: write", wf)   # nothing is published outside this repository
        # Dependabot keeps both pin sets current, waiting a week before adopting any release.
        dep = (ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
        for needle in ("package-ecosystem: github-actions", "package-ecosystem: pip",
                       "directory: /.github/requirements"):
            self.assertIn(needle, dep)
        self.assertEqual(dep.count("default-days: 7"), 2)

    def test_public_pages_carry_no_fix_plan_codes(self) -> None:
        # The owner's request: the fix plan's internal codes (S1, B8, P5, F3...) mean nothing to
        # readers, so the pages people read (and the example settings) leave them out.
        for rel in ("README.md", "CHANGELOG.md", "client/mobile/README.md", "fortress.example.toml", "docs/ARCHITECTURE.md"):
            text = (ROOT / rel).read_text(encoding="utf-8")
            self.assertEqual(re.findall(r"\b[SBPF]\d{1,2}\b", text), [], rel)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        anchors = {re.sub(r"[^a-z0-9 -]", "", h.lower()).replace(" ", "-")
                   for h in re.findall(r"^#+ (.+)$", readme, re.M)}
        for link in re.findall(r"\]\(#([a-z0-9-]+)\)", readme):
            self.assertIn(link, anchors, f"README link #{link} points to a heading")


class OlderCoreTests(unittest.TestCase):
    """P9: a 1.12-compatible variant on request; the portal says what it needs."""

    def test_variant_only_drops_dns_mode(self) -> None:
        portal = _load_mod("fortress_portal_p9", ROOT / "server" / "fortress-portal.py")
        for mode in ("full", "traffic"):
            cfg = portal.build_singbox_client_config(MOCK_PARAMS, mode)
            old = portal.for_core(cfg, "1.12")
            self.assertNotIn("dns_mode", old["inbounds"][0])
            self.assertIn("dns_mode", cfg["inbounds"][0], "the default profile is untouched")
            cfg["inbounds"][0].pop("dns_mode")
            self.assertEqual(old, cfg, mode)
        full = portal.for_core(portal.build_singbox_client_config(MOCK_PARAMS, "full"), "1.12")
        self.assertIn({"protocol": "dns", "action": "hijack-dns"}, full["route"]["rules"],
                      "1.12 still captures DNS in Full mode through the route rule")
        self.assertIs(portal.for_core(full, "9.9"), full, "unknown cores get the normal profile")

    def test_portal_serves_each_device_its_own_pages(self) -> None:
        """P8/P9 end to end through the request handler (no socket): pages, profiles, decoy."""
        with tempfile.TemporaryDirectory() as td:
            sec = {**F3_PARAMS, "devices": {"pc": "pc-0123456789abcdef", "phone": "phone-0123456789abcdef"}}
            sec.pop("device_logins", None)
            vault, ram, _ = _render_server(td, "fortress_vault_p9h", sec)
            portal_json = json.loads((ram / "portal.json").read_text(encoding="utf-8"))
            phone_token = json.loads((ram / "secrets.json").read_text(encoding="utf-8"))["device_logins"]["phone"]["sub_token"]
        portal = _load_mod("fortress_portal_p9h", ROOT / "server" / "fortress-portal.py")
        portal.load_params = lambda: portal_json
        portal.is_rate_limited = lambda ip: False

        def get(path: str) -> tuple[int, bytes]:
            h = portal.PortalHandler.__new__(portal.PortalHandler)
            h.path, h.client_address, out = path, ("198.51.100.7", 1), {}
            h._send = lambda code, body, ctype="": out.update(code=code, body=body)
            h.do_GET()
            return out["code"], out["body"]

        code, page = get(f"/portal/{phone_token}")
        self.assertEqual(code, 200)
        self.assertIn(b"Portal &mdash; phone", page)
        self.assertIn(b"phone-0123456789abcdef", page)
        self.assertNotIn(b"pc-0123456789abcdef", page, "another device's ClientID never shows")
        self.assertIn(b"Set its Remote DNS to", page)
        code, body = get(f"/sub/{phone_token}?mode=full&format=singbox&core=1.12")
        self.assertNotIn("dns_mode", json.loads(body)["inbounds"][0])
        code, body = get("/portal/ft_sec_" + "0" * 32)
        self.assertIn(b"Gateway Edge Node", body, "a wrong token gets the decoy")

    def test_portal_page_states_the_minimum_and_nekobox_dns(self) -> None:
        src = (ROOT / "server" / "fortress-portal.py").read_text(encoding="utf-8")
        self.assertIn('MIN_CORE = "1.14"', src)
        self.assertIn("need sing-box {MIN_CORE} or newer", src)
        self.assertIn("&core=1.12", src)
        self.assertIn("Set its Remote DNS to", src)


class TrafficDnsTunnelTests(unittest.TestCase):
    """F4 dns_path = tunnel: public DNS through the VPN with the device's -traffic login (P8)."""

    TRAFFIC_LOGIN = {"uuid": "11111111-2222-4333-8444-555555555555", "hy2_password": "tr-hy2",
                     "tuic_password": "tr-tuic", "ss2022_password": "A" * 43 + "=:" + "B" * 43 + "="}
    DNS_RULE_KEYS = ("protocol", "port", "rule_set", "process_name", "domain_suffix")

    def _profiles(self, dns_path: str) -> list[tuple[str, dict]]:
        params = {**MOCK_PARAMS, "traffic_login": self.TRAFFIC_LOGIN}
        portal = _load_mod("fortress_portal_f4t", ROOT / "server" / "fortress-portal.py")
        sync = _load_mod("fortress_sync_f4t", ROOT / "tools" / "fortress_sync.py")
        out = [("portal", portal.build_singbox_client_config(params, "traffic", dns_path))]
        with tempfile.TemporaryDirectory() as td:
            sync.render_configs_local(params, pathlib.Path(td), dns_path)
            txt = (pathlib.Path(td) / "traffic.json").read_text(encoding="utf-8")
            txt = txt.replace('"__DNS_PROCESSES__"', '"YogaDNS.exe"')   # fortress.ps1 fills this one
            out.append(("windows", json.loads(re.sub(r',\s*"__DNS_SERVER_ROUTES__"', "", txt))))
        return out

    def _dns_rules(self, cfg: dict) -> list[dict]:
        rules = cfg["route"]["rules"]
        return [r for r in rules if any(k in r for k in self.DNS_RULE_KEYS) and "outbound" in r
                and not r.get("ip_cidr", [""])[0].endswith("/32")]

    def test_tunnel_sends_dns_through_the_vpn_with_the_traffic_login(self) -> None:
        for label, cfg in self._profiles("tunnel"):
            self.assertTrue(self._dns_rules(cfg), label)
            self.assertEqual({r["outbound"] for r in self._dns_rules(cfg)}, {"proxy"}, label)
            vless = next(o for o in cfg["outbounds"] if o["type"] == "vless")
            self.assertEqual(vless["uuid"], self.TRAFFIC_LOGIN["uuid"], label)
            ss = next(o for o in cfg["outbounds"] if o["type"] == "shadowsocks")
            self.assertEqual(ss["password"], self.TRAFFIC_LOGIN["ss2022_password"], label)
            rules = cfg["route"]["rules"]
            private = rules.index({"ip_version": 4, "ip_is_private": True, "outbound": "direct"})
            self.assertLess(private, rules.index(self._dns_rules(cfg)[0]), f"{label}: LAN/campus resolvers stay direct")

    def test_direct_is_unchanged(self) -> None:
        for label, cfg in self._profiles("direct"):
            self.assertEqual({r["outbound"] for r in self._dns_rules(cfg)}, {"direct"}, label)
            vless = next(o for o in cfg["outbounds"] if o["type"] == "vless")
            self.assertEqual(vless["uuid"], MOCK_PARAMS["uuid"], label)

    def test_tunnel_needs_p8_logins(self) -> None:
        sync = _load_mod("fortress_sync_f4u", ROOT / "tools" / "fortress_sync.py")
        with tempfile.TemporaryDirectory() as td, self.assertRaises(sync.ConfigError):
            sync.render_configs_local(MOCK_PARAMS, pathlib.Path(td), "tunnel")
        portal = _load_mod("fortress_portal_f4u", ROOT / "server" / "fortress-portal.py")
        cfg = portal.build_singbox_client_config(MOCK_PARAMS, "traffic", "tunnel")
        self.assertEqual({r["outbound"] for r in self._dns_rules(cfg)}, {"direct"}, "older server: stays direct")
        src = (ROOT / "client" / "windows" / "fortress.ps1").read_text(encoding="utf-8")
        self.assertIn("if (-not $p.traffic_login) { throw", src)

    def test_windows_reads_the_setting(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows PowerShell")
        with tempfile.TemporaryDirectory() as td:
            f = pathlib.Path(td) / "client-settings.json"
            f.write_text(json.dumps({"hooks": {}, "traffic": {"dns_path": "tunnel"}}), encoding="utf-8")
            res = _run_ps_functions(ROOT / "client" / "windows" / "fortress.ps1", ["Get-ClientSettings"],
                                    "(Get-ClientSettings).dns_path", f"$ClientSettingsFile = '{f}'")
        self.assertEqual(res.stdout.strip(), "tunnel", res.stderr)


class LiveCheckScriptTests(unittest.TestCase):
    """P7: the live checklist items have scripts (run by the owner's helper over SSH)."""

    def test_multidevice_script(self) -> None:
        text = (ROOT / "tests" / "live_multidevice_check.sh").read_text(encoding="utf-8")
        self.assertIn("trap cleanup EXIT", text)
        self.assertIn('private-key <(sec device_logins "$dev" wg_private_key)', text, "keys never on disk or argv")
        self.assertIn('/opt/fortress/bin/fortressctl device remove "$B"', text)
        self.assertIn("wg show wg0 latest-handshakes", text)
        self.assertIn("/sys/class/net/wg0/ifindex", text, "checks wg0 was updated in place, not restarted")
        self.assertNotIn("sleep 8", text, "waits for AdGuard instead of a fixed pause")
        bash = shutil.which("bash")
        if os.name != "nt" and bash:
            self.assertEqual(subprocess.run([bash, "-n", str(ROOT / "tests" / "live_multidevice_check.sh")]).returncode, 0)

    def _verify_live(self):
        sys.path.insert(0, str(ROOT / "tests"))
        try:
            import verify_live
        finally:
            sys.path.pop(0)
        return verify_live

    def test_dns_reply_parsers_read_the_answer_not_the_last_bytes(self) -> None:
        """Replies may end with an EDNS record; the address is the first A record in the answers
        (a misread made every lookup look like AdGuard's 0.0.0.0, live)."""
        v = self._verify_live()
        q = v.build_dns_query("www.example.com")
        hdr = lambda an, ar: q[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, an, 0, ar)
        cname = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, 4) + b"\x01x\xc0\x10"
        a_rec = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, 14])
        opt = b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0)
        body = q[12:]
        cases = {"A then EDNS": (hdr(1, 1) + body + a_rec + opt, "192.0.2.14"),
                 "CNAME, A, EDNS": (hdr(2, 1) + body + cname + a_rec + opt, "192.0.2.14"),
                 "blocked": (hdr(1, 0) + body + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 10, 4) + bytes(4), "0.0.0.0"),
                 "no answer, EDNS": (hdr(0, 1) + body + opt, ""),
                 "truncated": (hdr(1, 0) + body + a_rec[:8], "")}
        probe = _load_mod("live_singbox_probe_dns", ROOT / "tests" / "live_singbox_probe.py")
        lab = _load_mod("lab_f3_probe_dns", ROOT / "tests" / "lab_f3_probe.py")
        for name, (msg, want) in cases.items():
            self.assertEqual(v.first_a_record(msg), want, name)
            self.assertEqual(probe._rcode_and_ip(msg)[1], want, name)
            self.assertEqual(lab.parse(msg)[1], want or None, name)
        for sh in ("live_multidevice_check.sh", "live_wg_dns_check.sh"):
            text = (ROOT / "tests" / sh).read_text(encoding="utf-8")
            self.assertNotIn("a[-4:]", text, sh)
            self.assertIn("def first_a(m):", text, sh)

    def test_ipv4_egress_checks_ask_over_ipv4(self) -> None:
        """Live 2026-12-09, first PC network with its own IPv6: the "public IPv4" check and the
        Traffic matrix's web row asked the dual-stack name without a family, went over IPv6 and
        got the IPv6 address, so Full and Traffic failed although the exit was right."""
        from unittest import mock
        v = self._verify_live()
        v4 = "192.0.2.10"
        def gai(host, port, family=0, *a, **k):
            if family == socket.AF_INET:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (v4, port))]
            return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::10", port, 0, 0))]
        via = lambda ip, host, path: ip if ":" not in ip else "2001:db8::99"
        with mock.patch.object(v.socket, "getaddrinfo", gai), mock.patch.object(v, "_trace_via", via), \
                mock.patch.object(v, "https_get", lambda url, timeout=10: (200, b"ip=2001:db8::99\n")), \
                mock.patch.object(v, "whoami_plain", lambda *a, **k: v4), mock.patch.object(v, "whoami_dot", lambda *a, **k: v4):
            self.assertEqual(v.public_ipv4(), v4)
            self.assertEqual(v.probe_mechanics()["web"], v4)
        src = (ROOT / "tests" / "verify_live.py").read_text(encoding="utf-8")
        self.assertIn("pub_ip = public_ipv4()", src)

    def test_full_mode_nextdns_check_allows_the_servers_upstream(self) -> None:
        """Full mode: anonymous NextDNS picked by the server's AdGuard is fine (seen live); this
        PC's own NextDNS profile, or the page reached from anywhere but the server, is not."""
        v = self._verify_live()
        vps = "192.0.2.10"
        cases = (({"status": "unconfigured", "srcIP": vps, "resolver": "198.51.100.7"}, True),
                 ({"status": "ok", "protocol": "DOH", "client": vps, "srcIP": vps, "clientName": "unknown-doh"}, True),
                 ({"status": "ok", "protocol": "DOH", "profile": "abc123", "client": vps, "srcIP": vps}, False),
                 ({"status": "ok", "client": "203.0.113.5", "srcIP": vps}, False),
                 ({"status": "unconfigured", "srcIP": "203.0.113.5"}, False))
        for data, want in cases:
            self.assertEqual(v.nextdns_full_mode_ok(data, vps)[0], want, data)

    def test_network_dns_filter_is_told_apart_from_fortress(self) -> None:
        """Traffic mode: 8.8.8.8 answering an ad name with 0.0.0.0 is this network's own filter
        (as with the VPN off, seen live) only when Google sees a client subnet that is not the
        server's; no subnet, or the server's, still counts as Fortress capturing DNS."""
        from unittest import mock
        v = self._verify_live()
        q = v.build_dns_query("o-o.myaddr.l.google.com", 16)

        def reply(*texts: str) -> bytes:
            recs = b"".join(b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 60, len(t) + 1) + bytes([len(t)]) + t.encode()
                            for t in texts)
            return q[:2] + b"\x81\x80" + struct.pack("!HHHH", 1, len(texts), 0, 0) + q[12:] + recs

        self.assertEqual(v.all_txt(reply("edns0-client-subnet 198.51.100.0/24", "203.0.113.9")),
                         ["edns0-client-subnet 198.51.100.0/24", "203.0.113.9"])

        class FakeSock:
            answer = b""

            def __init__(self, *a): pass
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def settimeout(self, t): pass
            def sendto(self, data, addr): pass
            def recvfrom(self, n): return FakeSock.answer, ("8.8.8.8", 53)

        for texts, want in ((("edns0-client-subnet 198.51.100.0/24", "203.0.113.9"), ["198.51.100.0/24"]),
                            (("edns0-client-subnet 192.0.2.0/24", "203.0.113.9"), []),   # the server's own /24
                            (("203.0.113.9",), [])):                                     # no subnet: cannot tell
            FakeSock.answer = reply(*texts)
            with mock.patch.object(v.socket, "socket", FakeSock):
                self.assertEqual(v.network_filters_plain_dns("192.0.2.10"), want, texts)

    def test_post_quantum_probe_offers_a_valid_ml_kem_key(self) -> None:
        v = self._verify_live()
        key = v.mlkem768_encapsulation_key()
        self.assertEqual(len(key), 1184)
        try:
            from cryptography.hazmat.primitives.asymmetric import mlkem
        except ImportError:
            self.skipTest("this cryptography has no ML-KEM to check the key with")
        mlkem.MLKEM768PublicKey.from_public_bytes(key)  # raises on a malformed key

    def test_post_quantum_probe_reads_server_hellos(self) -> None:
        v = self._verify_live()

        def server_hello(random: bytes, group: int) -> bytes:
            ks = struct.pack("!HHH", 0x0033, 2, group)
            body = b"\x03\x03" + random + b"\x00" + b"\x13\x01" + b"\x00" + struct.pack("!H", len(ks)) + ks
            hs = b"\x02" + len(body).to_bytes(3, "big") + body
            return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs

        self.assertEqual(v.parse_server_hello(server_hello(os.urandom(32), 0x11EC)), "X25519MLKEM768")
        self.assertEqual(v.parse_server_hello(server_hello(v._HRR_RANDOM, 0x001D)), "retry:X25519")
        self.assertEqual(v.parse_server_hello(b"\x15\x03\x03\x00\x02\x02\x28"), "alert")
        self.assertEqual(v.parse_server_hello(b""), "no answer")

    def test_post_quantum_probe_against_a_real_tls_server(self) -> None:
        """The ClientHello is accepted by OpenSSL: a post-quantum build answers X25519MLKEM768,
        an older one asks again for X25519."""
        v = self._verify_live()
        with tempfile.TemporaryDirectory() as d:
            cert, key = _make_test_cert(pathlib.Path(d))
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(str(cert), str(key))
            srv = socket.create_server(("127.0.0.1", 0))
            port = srv.getsockname()[1]

            def serve() -> None:
                conn, _ = srv.accept()
                with contextlib.suppress(OSError, ssl.SSLError):
                    ctx.wrap_socket(conn, server_side=True).close()
                conn.close()

            th = threading.Thread(target=serve, daemon=True)
            th.start()
            try:
                got = v.tls13_group("127.0.0.1", port, "localhost", timeout=5)
            finally:
                th.join(5)
                srv.close()
        self.assertIn(got, ("X25519MLKEM768", "retry:X25519"))

    def test_verify_live_reports_post_quantum_and_tickets(self) -> None:
        live = (ROOT / "tests" / "verify_live.py").read_text(encoding="utf-8")
        for needle in ("failures += verify_post_quantum(p)", "portal issues no TLS session tickets",
                       "(8080, domain, \"WireGuard over WebSocket (wstunnel)\")"):
            self.assertIn(needle, live)

    def test_deploy_explains_a_failed_service_and_loads_wireguard(self) -> None:
        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        self.assertIn('journalctl -u "$u" -n 25', deploy)
        binaries = (ROOT / "server" / "install-binaries.sh").read_text(encoding="utf-8")
        self.assertIn("modprobe wireguard", binaries)
        self.assertIn('linux-modules-extra-$(uname -r)', binaries)
        # Ubuntu 25.04+ AppArmor keeps wg/wg-quick to /etc/wireguard; the RAM config gets a local rule.
        self.assertIn("for prof in wg wg-quick; do", deploy)
        self.assertIn("printf '# Sovereign Fortress: the WireGuard config is kept in RAM", deploy)
        self.assertIn('%s/wg/ r,\\n%s/wg/** r,\\n', deploy)
        self.assertIn('apparmor_parser -r "/etc/apparmor.d/${prof}"', deploy)
        self.assertLess(deploy.index("for prof in wg wg-quick; do"), deploy.index('for u in "${SERVICES[@]}"; do'))

    def test_verify_live_covers_the_outside_checks(self) -> None:
        live = (ROOT / "tests" / "verify_live.py").read_text(encoding="utf-8")
        for needle in ("behind 50 idle connections", "apex + wildcard", "def verify_parallel_lookups",
                       "--admin-lockout", "failures.extend(verify_parallel_lookups())"):
            self.assertIn(needle, live)

    def test_certificate_check_retries_a_reset_but_not_a_bad_certificate(self) -> None:
        from unittest import mock

        sys.path.insert(0, str(ROOT / "tests"))
        try:
            import verify_live
        finally:
            sys.path.pop(0)
        tries: list = []

        def flaky(*a, **kw):
            tries.append(1)
            raise ConnectionResetError(10054, "reset")

        with mock.patch.object(verify_live.socket, "create_connection", flaky), \
                mock.patch.object(verify_live.time, "sleep", lambda s: None):
            with self.assertRaises(ConnectionResetError):
                verify_live._peer_names("203.0.113.10", 8443, "example.duckdns.org")
        self.assertEqual(len(tries), 3, "a dropped connection is retried")

        tries.clear()

        def bad_cert(*a, **kw):
            tries.append(1)
            raise ssl.SSLCertVerificationError("certificate verify failed")

        with mock.patch.object(verify_live.socket, "create_connection", bad_cert):
            with self.assertRaises(ssl.SSLCertVerificationError):
                verify_live._peer_names("203.0.113.10", 8443, "example.duckdns.org")
        self.assertEqual(len(tries), 1, "a certificate error is never retried")

    def test_doh_by_name_tries_every_address_of_the_name(self) -> None:
        # A network may intercept only one of a DoH name's addresses (with its own certificate),
        # and the lookup order decides which one a single try gets.
        from unittest import mock

        sys.path.insert(0, str(ROOT / "tests"))
        try:
            import verify_live
        finally:
            sys.path.pop(0)
        addrs = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)) for ip in ("203.0.113.2", "203.0.113.1")]
        tried: list = []

        def via(ip, host, path):
            tried.append(ip)
            if ip == "203.0.113.1":
                raise ssl.SSLCertVerificationError("self-signed certificate")
            return "198.51.100.7"

        with mock.patch.object(verify_live.socket, "getaddrinfo", lambda *a, **k: addrs), \
                mock.patch.object(verify_live, "_trace_via", via):
            self.assertEqual(verify_live.trace_ip_any_address("https://cloudflare-dns.com/cdn-cgi/trace"), "198.51.100.7")
            self.assertEqual(tried, ["203.0.113.1", "203.0.113.2"])
        with mock.patch.object(verify_live.socket, "getaddrinfo", lambda *a, **k: addrs[1:]), \
                mock.patch.object(verify_live, "_trace_via", via):
            with self.assertRaises(ssl.SSLError, msg="every address failing is still a failure"):
                verify_live.trace_ip_any_address("https://cloudflare-dns.com/cdn-cgi/trace")
        self.assertIn('("doh_name", lambda: trace_ip_any_address(', (ROOT / "tests" / "verify_live.py").read_text(encoding="utf-8"))

    def test_ram_runtime_applies_only_its_own_sysctl_file(self) -> None:
        text = (ROOT / "server" / "ram-runtime.sh").read_text(encoding="utf-8")
        self.assertIn("sysctl -q -p /etc/sysctl.d/99-fortress.conf", text)
        self.assertNotIn("sysctl --system", text, "the OS's own keys print errors on Ubuntu 24.04 kernels")


class CiWorkflowTests(unittest.TestCase):
    """P7/P12: the checklist's offline checks run in GitHub Actions, none skippable."""

    CI = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

    def test_every_offline_check_is_in_ci(self) -> None:
        for needle in ('FORTRESS_CI: "1"', "fetch-depth: 0", "python -m unittest tests.test_offline_suite",
                       "FORTRESS_SINGBOX=", "FORTRESS_ADGUARDHOME=", "pwsh --version",
                       "shellcheck -S error server/*.sh", '"$gl" git --no-banner --redact --verbose .',
                       '"$gl" dir --no-banner --redact --verbose .', 'PYTHONDONTWRITEBYTECODE: "1"',
                       "-name __pycache__ -type d -prune -exec rm -rf {} +",
                       "python tools/check_repo_privacy.py", "sha256sum -c -",
                       "install -y -qq --no-install-recommends unbound"):
            self.assertIn(needle, self.CI)

    def test_binaries_come_from_the_lock_file(self) -> None:
        self.assertIn('pin SINGBOX_LINUX_AMD64_SHA256', self.CI)
        self.assertIn('pin ADGUARD_LINUX_AMD64_SHA256', self.CI)
        self.assertRegex(self.CI, r'GITLEAKS_SHA256: "[0-9a-f]{64}"')


class DeviceCountSchemaTests(unittest.TestCase):
    """P7 checklist: sing-box check passes on the rendered server config and on every client
    profile, for one and for three devices (DNS-only mode has no sing-box profile: Windows DoH)."""

    def _check_all(self, devices: dict) -> int:
        sb = _find_singbox()
        if not sb:
            _skip_unless_ci(self, "sing-box binary not found locally for schema check")
        portal = _load_mod(f"fortress_portal_p7_{len(devices)}", ROOT / "server" / "fortress-portal.py")
        sec = {**F3_PARAMS, "devices": devices}
        sec.pop("device_logins", None)
        checked = 0
        with tempfile.TemporaryDirectory() as td:
            vault, ram, _ = _render_server(td, f"fortress_vault_p7_{len(devices)}", sec)
            state = json.loads((ram / "secrets.json").read_text(encoding="utf-8"))
            configs = [("server", ram / "sing-box.json")]
            users = {i["tag"]: len(i["users"]) for i in json.loads(configs[0][1].read_text(encoding="utf-8"))["inbounds"]}
            self.assertEqual(set(users.values()), {2 * len(devices)}, users)
            for name in devices:
                p = vault.client_params(state, name)
                for mode, dns, core in (("full", "direct", "1.14"), ("traffic", "direct", "1.14"),
                                        ("traffic", "tunnel", "1.14"), ("full", "direct", "1.12"),
                                        ("traffic", "direct", "1.12")):
                    cfg = portal.for_core(portal.build_singbox_client_config(p, mode, dns), core)
                    path = pathlib.Path(td) / f"{name}-{mode}-{dns}-{core}.json"
                    path.write_text(json.dumps(cfg), encoding="utf-8")
                    configs.append((path.stem, path))
            for label, path in configs:
                if label.endswith("-1.12"):
                    continue  # a 1.14 binary rejects nothing the 1.12 variant has, but it is not a 1.12 check
                res = subprocess.run([sb, "check", "-c", str(path)], capture_output=True, text=True, timeout=60)
                self.assertEqual(res.returncode, 0, f"{label}: {res.stderr}")
                checked += 1
        return checked

    def test_one_device(self) -> None:
        self.assertEqual(self._check_all({"pc": "pc-0123456789abcdef"}), 1 + 3)

    def test_three_devices(self) -> None:
        self.assertEqual(self._check_all({"pc": "pc-0123456789abcdef", "phone": "phone-0123456789abcdef",
                                          "tablet": "tablet-0123456789abcdef"}), 1 + 3 * 3)


class WindowsHookTests(unittest.TestCase):
    """P1: helpers for one particular PC are the owner's own hook files, never part of the
    project; another VPN is detected, never killed."""

    PS1 = ROOT / "client" / "windows" / "fortress.ps1"

    def test_project_ships_no_hooks_and_names_no_owner_setup(self) -> None:
        self.assertFalse((ROOT / "client" / "windows" / "hooks").exists(), "hooks stay on the owner's computer")
        src = self.PS1.read_text(encoding="utf-8")
        # F8: the one allowed pythonw is the Fortress window's own Start-menu shortcut.
        start = src.index("function Install-AppShortcut")
        shortcut = src[start:src.index("\nfunction ", start + 1)]
        self.assertIn('"$InstallDir\\fortress_app.py"', shortcut)
        src = src.replace(shortcut, "")
        self.assertNotIn("pythonw", src)
        # No hook is named in the client: the one hook function is the generic interface.
        self.assertEqual(set(re.findall(r"Invoke-\w*Hook\b", src)), {"Invoke-FortressHook"})
        self.assertNotIn("$Hooks = @(", src)
        sync = (ROOT / "tools" / "fortress_sync.py").read_text(encoding="utf-8")
        self.assertIn('return cfg_path.parent / "hooks"', sync, "hooks come from next to the owner's fortress.toml")

    def _stage(self, sync, td: pathlib.Path, cfg: pathlib.Path) -> dict:
        stage = td / "stage"
        stage.mkdir(exist_ok=True)
        for f in ("sing-box.exe", "wstunnel.exe", *sync.SERVICE_WRAPPERS):
            (stage / f).write_bytes(b"x")
        (stage / ".pins.json").write_text(json.dumps({
            "sing-box": f"{sync.SINGBOX_WIN_VER} {sync.SINGBOX_WIN_ZIP_SHA256}",
            "winsw": f"{sync.WINSW_VER} {sync.WINSW_SHA256}",
            "wstunnel": f"{sync.WSTUNNEL_WIN_VER} {sync.WSTUNNEL_WIN_SHA256}"}), encoding="utf-8")
        _quiet(sync.stage_client_files, stage, None, None, sync.load_hook_settings(cfg), "auto", True,
               sync.hooks_dir_for(cfg))
        return json.loads((stage / "client-settings.json").read_text(encoding="utf-8"))

    def test_settings_are_validated_and_only_enabled_hooks_are_staged(self) -> None:
        sync = _load_mod("fortress_sync_p1", ROOT / "tools" / "fortress_sync.py")
        self.assertEqual(sync.load_hook_settings(ROOT / "fortress.example.toml"), {})
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            cfg = td / "fortress.toml"
            self.assertEqual(sync.load_hook_settings(cfg), {})
            (td / "hooks").mkdir()
            (td / "hooks" / "alpha.ps1").write_text("function Invoke-FortressHook($Event) { }\n", encoding="utf-8")
            (td / "hooks" / "beta.ps1").write_text("function Invoke-FortressHook($Event) { }\n", encoding="utf-8")
            for body in ('[client.hooks]\nalpha = "yes"\n', '[client.hooks]\n"Bad-Name" = true\n',
                         '[client.hooks]\nmissing = true\n'):
                cfg.write_text(body, encoding="utf-8")
                with self.assertRaises(sync.ConfigError, msg=body):
                    sync.load_hook_settings(cfg)
            cfg.write_text("[client.hooks]\nalpha = true\nbeta = false\n", encoding="utf-8")
            (td / "stage" / "hooks").mkdir(parents=True)
            (td / "stage" / "hooks" / "stale.ps1").write_text("old", encoding="utf-8")
            staged = self._stage(sync, td, cfg)
            self.assertEqual(staged, {"hooks": {"alpha": True, "beta": False}, "traffic": {"dns_path": "direct"},
                                      "protocol": "auto", "start_on_boot": True})
            self.assertEqual(sorted(p.name for p in (td / "stage" / "hooks").iterdir()), ["alpha.ps1"],
                             "only enabled hooks are staged; old ones are cleared")

    def test_only_enabled_hooks_run_each_in_its_own_scope(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows PowerShell")
        with tempfile.TemporaryDirectory() as td:
            hooks = pathlib.Path(td) / "hooks"
            hooks.mkdir()
            for name in ("alpha", "beta"):
                (hooks / f"{name}.ps1").write_text(
                    f"function Invoke-FortressHook([string]$Event) {{ Write-Output \"ran {name} $Event\" }}\n", encoding="utf-8")
            settings = pathlib.Path(td) / "client-settings.json"
            settings.write_text(json.dumps({"hooks": {"alpha": True}}), encoding="utf-8")
            pre = f"$ClientSettingsFile = '{settings}'; $HookDir = '{hooks}'; $HookNamePattern = '^[a-z][a-z0-9_]{{0,31}}$'"
            res = _run_ps_functions(self.PS1, ["Get-ClientSettings", "Get-HookFiles", "Invoke-Hooks"],
                                    "Invoke-Hooks 'full'; Invoke-Hooks 'uninstall' -All", pre)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.split(), "ran alpha full ran alpha uninstall ran beta uninstall".split())

    def test_other_vpn_is_detected_not_stopped(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows PowerShell")
        pre = ("function Get-NetAdapter { @("
               "[pscustomobject]@{Name='fortress0'; InterfaceDescription='sing-tun Tunnel'; Status='Up'},"
               "[pscustomobject]@{Name='Wi-Fi'; InterfaceDescription='Intel Wi-Fi 6'; Status='Up'},"
               "[pscustomobject]@{Name='wg-home'; InterfaceDescription='WireGuard Tunnel'; Status='Up'},"
               "[pscustomobject]@{Name='othervpn'; InterfaceDescription='Example VPN Interface'; Status='Up'},"
               "[pscustomobject]@{Name='old'; InterfaceDescription='TAP-Windows Adapter V9'; Status='Disconnected'}) }\n"
               "function Get-HookAdapterPatterns { @('Example VPN') }")   # an enabled hook's own adapter
        res = _run_ps_functions(self.PS1, ["Get-OtherVpnAdapters", "Confirm-NoOtherVpn"],
                                "(Get-OtherVpnAdapters | ForEach-Object Name) -join ','; Confirm-NoOtherVpn 'full'", pre)
        self.assertEqual(res.returncode, 0, res.stderr)
        lines = res.stdout.split()
        self.assertEqual(lines[0], "wg-home,othervpn", "a hook's adapter is detected like any VPN")
        self.assertEqual(lines[-1], "True", "without a keyboard it warns and goes on")
        self.assertIn("wg-home", res.stderr + res.stdout)
        self.assertNotIn("othervpn (", res.stderr, "in Full mode the hook takes care of its own adapter")


class StartWithWindowsTests(unittest.TestCase):
    """F9: the last chosen mode starts with Windows (before logon) and is kept working; 'off'
    ends both, so another tool can take over."""

    PS1 = ROOT / "client" / "windows" / "fortress.ps1"
    SRC = PS1.read_text(encoding="utf-8")

    def _body(self, name: str) -> str:
        start = self.SRC.index(f"function {name}")
        return self.SRC[start:self.SRC.index("\nfunction ", start + 1)]

    def test_setting_default_validation_and_staging(self) -> None:
        sync = _load_mod("fortress_sync_f9", ROOT / "tools" / "fortress_sync.py")
        self.assertIs(sync.load_start_on_boot(ROOT / "fortress.example.toml"), True)
        with tempfile.TemporaryDirectory() as td:
            cfg = pathlib.Path(td) / "fortress.toml"
            self.assertIs(sync.load_start_on_boot(cfg), True, "no config file: on")
            cfg.write_text("[client]\nstart_on_boot = false\n", encoding="utf-8")
            self.assertIs(sync.load_start_on_boot(cfg), False)
            cfg.write_text('[client]\nstart_on_boot = "yes"\n', encoding="utf-8")
            with self.assertRaises(sync.ConfigError):
                sync.load_start_on_boot(cfg)
        self.assertIn("if ($j.start_on_boot -is [bool])", self._body("Get-ClientSettings"))

    def test_boot_task_and_entry_points(self) -> None:
        src = self.SRC
        self.assertNotIn("startup_clean", src, "a boot no longer always starts off")
        install = self._body("Install-Fortress")
        for needle in ("-TaskName 'autostart'", 'fortress.ps1`" _resume"', "New-ScheduledTaskTrigger -AtStartup",
                       "-MultipleInstances IgnoreNew", "-Principal $principalSys -Settings $bootSet",
                       "$keepAutostart = Read-AutostartChoice", "Set-Autostart $keepAutostart"):
            self.assertIn(needle, install)
        for line in ("'_apply_full'    { Invoke-UserMode 'full' }", "'_apply_traffic' { Invoke-UserMode 'traffic' }",
                     "'_apply_dnsonly' { Invoke-UserMode 'dns-only' }", "'_apply_off'     { Invoke-UserOff }",
                     "'_resume'        { Invoke-Resume }", "'_apply_protocol' { Invoke-Exclusive { Set-Protocol $Value } }"):
            self.assertIn(line, src)
        off = self._body("Invoke-UserOff")
        self.assertLess(off.index("Set-Autostart 'off'"), off.index("Invoke-Exclusive"), "off ends the start-up mode first")
        locked = off[off.index("Invoke-Exclusive"):]
        self.assertLess(locked.index("Set-Autostart 'off'"), locked.index("Apply-Off"),
                        "and again inside the lock: Off pressed while a mode is starting must win (live finding)")
        user = self._body("Invoke-UserMode")
        self.assertLess(user.index("Apply-Mode $Mode"), user.index("Set-Autostart $Mode"), "only a mode that works is kept")
        self.assertIn("Set-Autostart 'off'", self._body("Uninstall-Fortress"))
        for fn in ("Apply-Off", "Apply-Mode", "Apply-DnsOnly"):
            self.assertNotIn("Set-Autostart", self._body(fn), f"{fn}: a failed start must not end the start-up mode")

    def test_repair_never_lifts_the_kill_switch(self) -> None:
        rep = self._body("Repair-AutostartMode")
        self.assertIn("Restart-ServiceBounded $CoreSvc", rep)
        for bad in ("Apply-Off", "Disable-KillSwitch", "Apply-Mode"):
            self.assertNotIn(bad, rep, "a tunnel that stops answering must not fall back to the open network")
        wait = self._body("Wait-Autostart")
        self.assertIn("Stop-YogaDns", wait, "YogaDNS's own autorun must not undo Full or DNS-only after logon")
        self.assertIn("keeps trying", self._body("Invoke-Watch"))
        self.assertIn("$obj.startup_mode = Get-Autostart", self._body("Write-PublicStatus"))

    def test_start_and_reconnect_are_quick(self) -> None:
        # Live: after a restart or a network change the PC waited 2-5 minutes for its internet.
        src = self.SRC
        for fn in ("Test-TunnelDns", "Test-TrafficTunnel"):
            body = self._body(fn)
            self.assertIn("Wait-DnsServer", body, f"{fn}: bounded in total time")
            self.assertNotIn("Resolve-DnsName", body)
        self.assertIn("while ($sw.Elapsed.TotalSeconds -lt 20)", self._body("Test-SystemDns"))
        self.assertIn("-QuickTimeout", self._body("Test-DnsServer"), "Windows' own lookup: raw packets can be filtered")
        self.assertIn("while ($sw.Elapsed.TotalSeconds -lt $Seconds)", self._body("Wait-DnsServer"))
        resume = self._body("Invoke-Resume")
        self.assertIn("[Math]::Min(60, 10 * [Math]::Pow(2, $fails - 1))", resume, "a failed start is tried again within a minute")
        self.assertIn("TotalSeconds -ge 60", resume, "repairs at most once a minute, not every 5 minutes")
        self.assertIn("Wait-Autostart 60 $want -UntilNetwork", resume, "starts as soon as a network appears")
        self.assertIn("(Test-NetworkUp)", resume)
        self.assertNotIn("Wait-Autostart 30", resume)
        self.assertIn("Get-NetAdapter -Physical", self._body("Test-NetworkUp"))
        self.assertIn("TotalMinutes -lt 4", self._body("Invoke-Watch"), "no alarm while the restart is still connecting")
        self.assertNotIn("Resolve-DnsName -Name 'example.com' -Type A -Server '172.19.0.2'", src)

    def test_resume_steps(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows PowerShell")
        cases = [(("off", "full", True, True, 0), "stop"),
                 (("", "off", False, True, 0), "stop"),
                 (("full", "off", False, False, 0), "wait"),
                 (("full", "off", False, True, 0), "start"),
                 (("full", "full", False, True, 0), "start"),      # after a boot: mode file says full, core down
                 (("traffic", "full", True, True, 0), "start"),
                 (("dns-only", "dns-only", False, True, 0), "start"),  # DNS-only's forwarder is sing-box too
                 (("dns-only", "dns-only", True, True, 0), "watch"),
                 (("full", "full", True, True, 2), "watch"),
                 (("full", "full", True, True, 3), "repair")]
        call = "; ".join(f"Get-ResumeStep '{w}' '{c}' ${str(core).lower()} ${str(net).lower()} {bad}"
                         for (w, c, core, net, bad), _ in cases)
        res = _run_ps_functions(self.PS1, ["Get-ResumeStep"], call, "$AutostartModes = @('full', 'traffic', 'dns-only')")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.split(), [want for _, want in cases])

    def test_choice_file_and_setting(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows PowerShell")
        with tempfile.TemporaryDirectory() as td:
            f = pathlib.Path(td) / "autostart.txt"
            pre = (f"$AutostartFile = '{f}'; $AutostartModes = @('full', 'traffic', 'dns-only')\n"
                   "$script:boot = $true; function Get-ClientSettings { @{ start_on_boot = $script:boot } }")
            call = ("Read-AutostartChoice; Set-Autostart 'traffic'; Get-Autostart; $script:boot = $false; Get-Autostart; "
                    "Read-AutostartChoice; Set-Autostart 'off'; Read-AutostartChoice; "
                    f"Set-Content -Path '{f}' -Value 'everything'; Read-AutostartChoice; "
                    "try { Set-Autostart 'everything' } catch { 'refused' }")
            res = _run_ps_functions(self.PS1, ["Read-AutostartChoice", "Get-Autostart", "Set-Autostart"], call, pre)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.split(), ["off", "traffic", "off", "traffic", "off", "off", "refused"])

    LOCK_FUNCS = ["Invoke-Exclusive", "Get-AwakeSeconds", "Read-ExclusiveLease", "Step-Exclusive",
                  "Get-ExclusiveVerdict", "Get-LeaseHolder", "Format-ExclusiveLease", "Protect-AfterAbandonedChange"]

    @staticmethod
    def _lock_preamble(td: str) -> str:
        # The lock path itself, without admin rights; the kill switch and the log are stubs.
        lease = pathlib.Path(td) / "change-lock.json"
        return (f"$ExclusiveName = 'Local\\SovereignFortressTest-' + [guid]::NewGuid().ToString('N')\n"
                f"$ExclusiveLease = '{lease}'; $FwBackup = '{pathlib.Path(td) / 'no-fw-backup.json'}'\n"
                "$TaskFolder = '\\SovereignFortressTest\\'; $Action = '_apply_traffic'; $Value = ''\n"
                "function Test-IsAdmin { $true }\n"
                "function Write-AutostartLog([string]$Text) { Write-Output \"log: $Text\" }\n"
                "function Get-Autostart { 'off' }\n"
                "function Test-KillSwitchEnabled { $true }\n"
                "function Get-CurrentMode { 'full' }\n"
                "function Enable-KillSwitch { 'KS-ON' }\n")

    def test_one_change_at_a_time(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows PowerShell")
        call = ("Invoke-Exclusive { 'a'; Invoke-Exclusive { 'b' } }; "
                "try { Invoke-Exclusive { throw 'boom' } } catch { \"caught $($_.Exception.Message)\" }; "
                "Invoke-Exclusive { 'again'; (Read-ExclusiveLease).what; Step-Exclusive 'traffic: check the tunnel'; "
                "(Read-ExclusiveLease).step }; "
                "\"lease-left $(Test-Path $ExclusiveLease)\"")
        with tempfile.TemporaryDirectory() as td:
            res = _run_ps_functions(self.PS1, self.LOCK_FUNCS, call, self._lock_preamble(td))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.split("\n")[:8],
                         ["a", "b", "caught boom", "again", "_apply_traffic", "traffic: check the tunnel", "lease-left False", ""],
                         "released after an error; the holder's lease names it and its step, and goes with the lock")

    def test_lock_time_limit_counts_awake_time_only(self) -> None:
        # Live: a switch hung while the laptop slept and kept the lock all night. A holder is
        # hung once it makes no progress for its limit in AWAKE time: sleeping does not count,
        # so a switch the PC slept through gets its full time again after waking.
        if os.name != "nt":
            self.skipTest("Windows PowerShell")
        cases = [  # (awake now, seconds of wall clock since the last step) -> stale, stuck, slept
            ((1010, 10), "False 10 0"),          # moving on normally
            ((1100, 100), "True 100 0"),         # no progress for 100 s > 90 s limit: hung
            ((1020, 28820), "False 20 28800"),   # slept 8 h mid-switch, awake 20 s since: still its time
            ((1200, 28900), "True 200 28700"),   # and still stuck 200 awake seconds after waking: hung
            ((50, 60), "True -950 1010"),        # awake time went backwards: a lease from before a restart
        ]
        lines = ["$l = [pscustomobject]@{ limit = 90; beat_awake = 1000.0; since_awake = 990.0; beat_utc = '2026-01-01T00:00:00Z' }",
                 "$base = ([datetime]'2026-01-01T00:00:00Z').ToUniversalTime()"]
        for (awake, wall), _ in cases:
            lines.append(f"$v = Get-ExclusiveVerdict $l {awake} $base.AddSeconds({wall}); "
                         "\"$($v.stale) $([int]$v.stuck) $([int]$v.slept)\"")
        lines.append("$v = Get-ExclusiveVerdict $null 5 $base; \"$($v.stale)\"")   # no lease: just wait
        lines.append("Format-ExclusiveLease ([pscustomobject]@{ what = '_apply_full'; step = 'full: start the tunnel' }) "
                     "@{ stuck = 20.4; slept = 28800 }")
        lines.append("Format-ExclusiveLease $null @{ stuck = 0; slept = 0 }")
        res = _run_ps_functions(self.PS1, ["Get-ExclusiveVerdict", "Format-ExclusiveLease"], "\n".join(lines))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip().splitlines(),
                         [want for _, want in cases] + ["False",
                          "'_apply_full' (step 'full: start the tunnel', no progress for 20 s; the PC slept 480 min meanwhile)",
                          "another Fortress change"])

    def _holder_script(self, td: str, name_file: pathlib.Path, age: int, limit: int, hold_sec: int) -> pathlib.Path:
        # Another Fortress process: takes the lock, writes its lease (last step $age awake
        # seconds ago), then holds it for $hold_sec and exits WITHOUT releasing it.
        child = pathlib.Path(td) / "holder.ps1"
        child.write_text(
            "$ErrorActionPreference='Stop'\n"
            f"$ast=[System.Management.Automation.Language.Parser]::ParseFile('{self.PS1}',[ref]$null,[ref]$null)\n"
            "$fn=$ast.FindAll({param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq 'Get-AwakeSeconds'},$true)|Select-Object -First 1\n"
            ". ([scriptblock]::Create($fn.Extent.Text))\n"
            f"$name = (Get-Content -Path '{name_file}' -Raw).Trim(); $created = $false\n"
            "$m = [System.Threading.Mutex]::new($false, $name, [ref]$created); $null = $m.WaitOne()\n"
            "$me = [Diagnostics.Process]::GetCurrentProcess(); $now = Get-AwakeSeconds\n"
            "$lease = [ordered]@{ pid = $me.Id; started = $me.StartTime.ToUniversalTime().ToString('o'); what = '_apply_full';\n"
            f"  step = 'full: start the tunnel'; limit = {limit}; since_awake = $now - {age}; beat_awake = $now - {age};\n"
            f"  beat_utc = [datetime]::UtcNow.AddSeconds(-{age}).ToString('o') }}\n"
            f"[IO.File]::WriteAllText('{pathlib.Path(td) / 'change-lock.json'}', ($lease | ConvertTo-Json -Compress))\n"
            f"Start-Sleep -Seconds {hold_sec}\n"
            "[Environment]::Exit(0)\n", encoding="utf-8")
        return child

    def _run_against_holder(self, age: int, limit: int, hold_sec: int, call: str) -> subprocess.CompletedProcess:
        with tempfile.TemporaryDirectory() as td:
            name_file = pathlib.Path(td) / "mutex-name.txt"
            child = self._holder_script(td, name_file, age, limit, hold_sec)
            pre = self._lock_preamble(td) + (
                f"Set-Content -Path '{name_file}' -Value $ExclusiveName\n"
                "$c = Start-Process powershell -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File',"
                f"'\"{child}\"' -PassThru -WindowStyle Hidden\n"
                "for ($i = 0; $i -lt 150 -and -not (Test-Path $ExclusiveLease); $i++) { Start-Sleep -Milliseconds 200 }\n"
                "Start-Sleep -Milliseconds 300\n"
                "$sw = [Diagnostics.Stopwatch]::StartNew()\n")
            try:
                return _run_ps_functions(self.PS1, self.LOCK_FUNCS, call + "\nif (-not $c.HasExited) { $c.Kill() }", pre)
            finally:
                time.sleep(0.5)   # the child's files are released before the folder goes

    def test_a_hung_holder_is_ended_and_the_kill_switch_comes_back_first(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows PowerShell")
        call = ("Invoke-Exclusive { 'BODY' }\n"
                "\"took $([int]$sw.Elapsed.TotalSeconds)\"; \"holder-alive $(-not $c.HasExited)\"; "
                "\"lease-left $(Test-Path $ExclusiveLease)\"")
        res = self._run_against_holder(age=100, limit=30, hold_sec=120, call=call)
        self.assertEqual(res.returncode, 0, res.stderr)
        out = res.stdout.splitlines()
        self.assertIn("KS-ON", out, res.stdout)
        self.assertIn("BODY", out)
        self.assertLess(out.index("KS-ON"), out.index("BODY"), "the kill switch is back before the next change runs")
        self.assertTrue(any(l.startswith("log: ended a hung change: '_apply_full' (step 'full: start the tunnel'")
                            for l in out), res.stdout)
        self.assertTrue(any("was hung and has been ended" in l and l.startswith("log: change lock taken over")
                            for l in out), res.stdout)
        self.assertIn("holder-alive False", out)
        self.assertIn("lease-left False", out)
        took = int(next(l for l in out if l.startswith("took ")).split()[1])
        self.assertLess(took, 30, "taken over at once, not after 300 s")

    def test_a_holder_that_died_is_taken_over_with_the_kill_switch_on(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows PowerShell")
        call = "Invoke-Exclusive { 'BODY' }"
        res = self._run_against_holder(age=0, limit=600, hold_sec=4, call=call)
        self.assertEqual(res.returncode, 0, res.stderr)
        out = res.stdout.splitlines()
        self.assertTrue(any("ended without finishing" in l for l in out), res.stdout)
        self.assertLess(out.index("KS-ON"), out.index("BODY"))

    def test_a_waiter_gives_up_quickly_and_clearly(self) -> None:
        # A holder that is still making progress is never ended; a waiter does not queue for long.
        if os.name != "nt":
            self.skipTest("Windows PowerShell")
        call = ("try { Invoke-Exclusive { 'BODY' } 4 } catch { \"refused: $($_.Exception.Message)\" }\n"
                "\"took $([int]$sw.Elapsed.TotalSeconds)\"; \"holder-alive $(-not $c.HasExited)\"")
        res = self._run_against_holder(age=0, limit=600, hold_sec=60, call=call)
        self.assertEqual(res.returncode, 0, res.stderr)
        out = res.stdout.splitlines()
        self.assertNotIn("BODY", out)
        self.assertNotIn("KS-ON", out)
        refused = next(l for l in out if l.startswith("refused: "))
        self.assertIn("Another Fortress change is still running: '_apply_full' (step 'full: start the tunnel'", refused)
        self.assertIn("Nothing was changed; try again in a minute.", refused)
        self.assertIn("holder-alive True", out)
        took = int(next(l for l in out if l.startswith("took ")).split()[1])
        self.assertLess(took, 20)

    def test_a_service_that_never_stops_is_ended(self) -> None:
        # Stop-Service waits for ever; the bounded stop ends the service's process instead.
        if os.name != "nt":
            self.skipTest("Windows PowerShell")
        pre = ("$script:killed = $false; $script:log = New-Object System.Collections.ArrayList\n"
               "$svc = [pscustomobject]@{ Status = 'Running' }\n"
               "$svc | Add-Member ScriptMethod Stop { [void]$script:log.Add('stop-asked') }\n"
               "$svc | Add-Member ScriptMethod WaitForStatus { param($s, $t) if (-not $script:killed) { throw 'timeout' } }\n"
               "function Get-Service { $svc }\n"
               "function Get-CimInstance { [pscustomobject]@{ ProcessId = 4242 } }\n"
               "function Stop-Process { [CmdletBinding()] param([int]$Id, [switch]$Force) "
               "[void]$script:log.Add(\"killed $Id\"); $script:killed = $true }\n")
        call = ("Stop-ServiceBounded 'FortressSingBox' 1\n"
                "$script:killed = $false\n"
                "function Stop-Process { [CmdletBinding()] param([int]$Id, [switch]$Force) [void]$script:log.Add('kill-failed') }\n"
                "try { Stop-ServiceBounded 'FortressSingBox' 1 } catch { [void]$script:log.Add($_.Exception.Message) }\n"
                "$script:log")
        res = _run_ps_functions(self.PS1, ["Stop-ServiceBounded"], call, pre)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip().splitlines(),
                         ["stop-asked", "killed 4242", "stop-asked", "kill-failed", "Service FortressSingBox did not stop within 11 s."])

    def test_every_step_has_a_time_limit(self) -> None:
        src = self.SRC
        calls = re.findall(r"\b(?:Stop|Start|Restart)-Service\s+(?:-Name\s+)?[$'\"]", src)
        self.assertEqual(calls, [], "Stop/Start/Restart-Service can wait for ever while holding the change lock")
        apply = self._body("Apply-Mode")
        for step in ("Step-Exclusive \"${Mode}: stop the old tunnel\"", "Step-Exclusive \"${Mode}: start the tunnel\"",
                     "Step-Exclusive \"${Mode}: check the tunnel\"", "Step-Exclusive \"${Mode}: kill switch and status\""):
            self.assertIn(step, apply)
        self.assertIn("Step-Exclusive 'dns-only: check DNS'", self._body("Apply-DnsOnly"))
        self.assertIn("Step-Exclusive 'off: stop the tunnel'", self._body("Apply-Off"))
        lock = self._body("Invoke-Exclusive")
        self.assertIn("[int]$WaitSec = 120, [int]$HoldSec = 90", lock)
        self.assertIn("$m.WaitOne(1000)", lock, "waits in short slices, so it can see a hung holder")
        self.assertLess(lock.index("Step-Exclusive 'begin'"), lock.index("Protect-AfterAbandonedChange $why"))
        self.assertLess(lock.index("Protect-AfterAbandonedChange $why"), lock.rindex("& $Body"),
                        "after a takeover the kill switch is back before the next change starts")
        # A holder that died while nobody else had the lock open leaves no "abandoned" lock, only
        # its record: that record is read before this change writes its own (live finding).
        left = lock.index("$left = Read-ExclusiveLease")
        self.assertLess(left, lock.index("Step-Exclusive 'begin'"))
        self.assertIn("[int]$left.pid -ne $PID", lock)
        protect = self._body("Protect-AfterAbandonedChange")
        self.assertIn("Enable-KillSwitch", protect)
        for bad in ("Disable-KillSwitch", "Apply-Off", "Restore-PreFortressState"):
            self.assertNotIn(bad, protect, "a takeover never opens the kill switch")
        self.assertIn("QueryUnbiasedInterruptTime", self._body("Get-AwakeSeconds"), "sleep does not count")
        self.assertIn("ProcessName -notmatch '^(powershell|pwsh)$'", self._body("Get-LeaseHolder"))
        self.assertIn("-gt 2) { return $null }", self._body("Get-LeaseHolder"), "a reused process number is never ended")
        install = self._body("Install-Fortress")
        self.assertIn("$switchSet = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
                      "-ExecutionTimeLimit (New-TimeSpan -Minutes 15)", install)
        self.assertIn("-Principal $principalSys -Settings $switchSet -Force", install, "mode and protocol tasks: 15 min at most")
        self.assertIn("-Principal $principalSys -Settings $bootSet", install, "the start-up task runs for ever, as before")
        self.assertIn("-Action $yAct -Principal $uPrin -Settings $settings", install, "YogaDNS is never ended")
        self.assertIn("'install'        { Invoke-Exclusive { Install-Fortress } 600 900 }", src)


class DnsProviderTests(_VaultStateCase):
    """P5: any lego DNS provider; its credentials go file -> vault -> a 0600 file in RAM."""

    def _creds(self, text: str) -> str:
        p = self.root / "cf.env"
        p.write_text(text, encoding="utf-8")
        os.chmod(p, 0o600)
        return str(p)

    def test_validation(self) -> None:
        v = self.vault
        self.assertEqual(v.validate_dns_provider(""), "duckdns")
        self.assertEqual(v.validate_dns_provider("Cloudflare"), "cloudflare")
        for bad in ("cloud flare", "x", "-dash", "a;b"):
            with self.assertRaises(SystemExit):
                v.validate_dns_provider(bad)
        with self.assertRaises(SystemExit):
            v.validate_main_domain("vpn.example.com")   # DuckDNS (default) needs a DuckDNS name
        self.assertEqual(v.validate_main_domain("vpn.example.com", "cloudflare"), "vpn.example.com")
        self.assertEqual(v.validate_dns_domain("dns.example.net", "vpn.example.com", "cloudflare"), "dns.example.net")
        with self.assertRaises(SystemExit):
            v.validate_dns_domain("dns.example.net", "vpn.example.com")

    def test_credentials_file(self) -> None:
        env = self.vault.read_provider_env(self._creds('# lego names\nCF_DNS_API_TOKEN="abc123"\n\nCF_ZONE_API_TOKEN=z9\n'))
        self.assertEqual(env, {"CF_DNS_API_TOKEN": "abc123", "CF_ZONE_API_TOKEN": "z9"})
        for bad in ("lower_case=1\n", "NOVALUE=\n", "JUST_A_WORD\n", "# only a comment\n"):
            with self.assertRaises(SystemExit):
                self.vault.read_provider_env(self._creds(bad))
        if os.name == "posix":
            p = self._creds("CF_DNS_API_TOKEN=abc\n")
            os.chmod(p, 0o644)
            with self.assertRaises(SystemExit):
                self.vault.read_provider_env(p)

    def test_init_stores_credentials_and_renders_them_for_renewal(self) -> None:
        from unittest import mock

        self.SETTINGS = ["--domain", "vpn.example.com", "--ipv4", "203.0.113.10", "--sni", "www.example.com"]
        with mock.patch.dict(os.environ, {"FORTRESS_DNS_PROVIDER_ENV": self._creds("CF_DNS_API_TOKEN=abc123\n"),
                                          "DUCKDNS_TOKEN": ""}):
            self.init("--dns-provider", "cloudflare", "--dns-domain", "dns.example.net", "--wan-cidr", "10.0.0.175/24")
        self.assertEqual((self.ram / "dns-provider.env").read_text(encoding="utf-8"), "CF_DNS_API_TOKEN=abc123\n")
        self.assertEqual(self.vault.OWNERSHIP_PLAN["dns-provider.env"], ("root", "root", 0o600))
        acme = (self.ram / "acme.env").read_text(encoding="utf-8")
        self.assertIn("FORTRESS_DNS_PROVIDER=cloudflare\n", acme)
        self.assertIn("FORTRESS_DNS_DOMAIN=dns.example.net\n", acme)
        self.assertNotIn("CF_DNS_API_TOKEN", (self.ram / "portal.json").read_text(encoding="utf-8"))
        self.assertEqual(self.vault.unseal_vault(self.PW, self.vault.VAULT_PATH)["secrets"]["dns_provider_env"],
                         {"CF_DNS_API_TOKEN": "abc123"})

    def test_default_stays_duckdns(self) -> None:
        self.init()
        self.assertIn("FORTRESS_DNS_PROVIDER=duckdns\n", (self.ram / "acme.env").read_text(encoding="utf-8"))
        self.assertFalse((self.ram / "dns-provider.env").exists())

    def test_acme_script_uses_the_provider(self) -> None:
        bash = shutil.which("bash")
        if os.name == "nt" or not bash or os.geteuid() != 0:
            self.skipTest("needs bash as root (Linux; the script creates root-owned directories)")
        td = self.root
        (td / "lego").write_text('#!/usr/bin/env bash\nprintf "%s\\n" "$@" > "$FAKE_DIR/lego.args"\n'
                                 'printf "%s" "${CF_DNS_API_TOKEN:-}" > "$FAKE_DIR/lego.token"\n', encoding="utf-8")
        (td / "curl").write_text('#!/usr/bin/env bash\ntouch "$FAKE_DIR/curl.called"\n', encoding="utf-8")
        for f in ("lego", "curl"):
            (td / f).chmod(0o755)
        env = {**os.environ, "PATH": f"{td}:{os.environ['PATH']}", "FAKE_DIR": str(td),
               "FORTRESS_DOMAIN": "vpn.example.com", "FORTRESS_SERVER_IPV4": "203.0.113.10",
               "FORTRESS_DNS_PROVIDER": "cloudflare", "FORTRESS_LEGO_BIN": str(td / "lego"),
               "FORTRESS_LEGO_PATH": str(td / "legostate"), "FORTRESS_ACME_SERVER": "letsencrypt-staging",
               "FORTRESS_DNS_PROVIDER_ENV_FILE": self._creds("CF_DNS_API_TOKEN=abc123\n")}
        env.pop("DUCKDNS_TOKEN", None)
        res = subprocess.run([bash, str(ROOT / "server" / "acme-duckdns.sh"), "--no-install"],
                             env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(res.returncode, 0, res.stderr)
        args = (td / "lego.args").read_text(encoding="utf-8").split("\n")
        self.assertEqual(args[args.index("--dns") + 1], "cloudflare")
        self.assertEqual((td / "lego.token").read_text(encoding="utf-8"), "abc123", "credentials reach lego")
        self.assertFalse((td / "curl.called").exists(), "no DuckDNS update with another provider")


class DuckDnsFollowIpTests(unittest.TestCase):
    """B11: the DuckDNS updater follows the address DuckDNS sees, and says so when it changed."""

    def test_setting_reaches_the_updater(self) -> None:
        vault = _load_mod("fortress_vault_b11", ROOT / "server" / "fortress-vault.py")
        ns = argparse.Namespace(duckdns_follow_ip="false")
        self.assertEqual(vault._feature_settings(ns)["duckdns_follow_ip"], False)
        self.assertNotIn("duckdns_follow_ip", vault._feature_settings(argparse.Namespace(duckdns_follow_ip="")))
        with self.assertRaises(SystemExit):
            vault.validate_feature_settings({"duckdns_follow_ip": "maybe"})
        src = (ROOT / "server" / "fortress-vault.py").read_text(encoding="utf-8")
        self.assertIn('"FORTRESS_DUCKDNS_FOLLOW_IP": "1" if parse_bool(sec.get("duckdns_follow_ip", True)', src)
        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        self.assertIn('--duckdns-follow-ip "${FORTRESS_DUCKDNS_FOLLOW_IP:-}"', deploy)
        acme = (ROOT / "server" / "acme-duckdns.sh").read_text(encoding="utf-8")
        self.assertIn("|FORTRESS_DUCKDNS_FOLLOW_IP|", acme.split("\n# P5", 1)[0][:4000], "the key is accepted from acme.env")
        self.assertIn("public-ip-changed", (ROOT / "server" / "fortressctl").read_text(encoding="utf-8"))

    def _update_only(self, follow: str, duck_reply: str) -> tuple[subprocess.CompletedProcess, str, str]:
        bash = shutil.which("bash")
        if os.name == "nt" or not bash:
            self.skipTest("needs bash (Linux)")
        with tempfile.TemporaryDirectory() as td:
            tdp = pathlib.Path(td)
            (tdp / "curl").write_text("#!/usr/bin/env bash\ncat > \"$FAKE_DIR/curl.in\"\nprintf '%b' \"$FAKE_REPLY\"\n",
                                      encoding="utf-8")
            (tdp / "curl").chmod(0o755)
            env = {**os.environ, "PATH": f"{td}:{os.environ['PATH']}", "FAKE_DIR": td, "FAKE_REPLY": duck_reply,
                   "FORTRESS_DOMAIN": "example.duckdns.org", "DUCKDNS_TOKEN": "t0ken",
                   "FORTRESS_SERVER_IPV4": "203.0.113.10", "FORTRESS_DUCKDNS_FOLLOW_IP": follow,
                   "FORTRESS_IP_STATUS_FILE": str(tdp / "status")}
            res = subprocess.run([bash, str(ROOT / "server" / "acme-duckdns.sh"), "--update-only"],
                                 env=env, capture_output=True, text=True, timeout=30)
            sent = (tdp / "curl.in").read_text(encoding="utf-8") if (tdp / "curl.in").exists() else ""
            status = (tdp / "status").read_text(encoding="utf-8") if (tdp / "status").exists() else ""
            return res, sent, status

    def test_follow_asks_duckdns_for_the_seen_address(self) -> None:
        res, sent, status = self._update_only("1", "OK\\n203.0.113.10\\n\\nNOCHANGE\\n")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("domains=example&token=t0ken&ip=&verbose=true", sent)
        self.assertEqual(status, "", "same address: no warning")

    def test_changed_address_is_reported(self) -> None:
        res, _, status = self._update_only("1", "OK\\n198.51.100.7\\n\\nUPDATED\\n")
        self.assertEqual(res.returncode, 0)
        self.assertIn("now 198.51.100.7", status)
        self.assertIn("203.0.113.10", res.stderr)


class OciOpenPortsTests(unittest.TestCase):
    """B14: tools/oci_open_ports.py adds the missing Oracle ingress rules and removes none."""

    def setUp(self) -> None:
        self.oci = _load_mod("oci_open_ports_b14", ROOT / "tools" / "oci_open_ports.py")

    def test_ports_come_from_the_firewall_script(self) -> None:
        self.assertEqual(self.oci.fortress_ports(), {"tcp": [22, 443, 8443, 8080, 10443], "udp": [443, 8443, 9444, 10443, 51820]})
        both = self.oci.fortress_ports(public_dns=True, public_doh=True)
        self.assertEqual(both["tcp"][-2:], [853, 8445])
        self.assertEqual(both["udp"][-2:], [853, 8445])

    def test_coverage_rules(self) -> None:
        o = self.oci
        wide = {"source": "0.0.0.0/0", "protocol": "6", "tcp-options": {"destination-port-range": {"min": 8000, "max": 52000}}}
        self.assertTrue(o.covers(wide, "tcp", 8443))
        self.assertFalse(o.covers(wide, "tcp", 443))
        self.assertFalse(o.covers(wide, "udp", 8443), "a TCP rule never opens UDP")
        self.assertTrue(o.covers({"source": "0.0.0.0/0", "protocol": "all"}, "udp", 51820))
        self.assertTrue(o.covers({"source": "0.0.0.0/0", "protocol": "17"}, "udp", 853), "no port range = every port")
        self.assertFalse(o.covers({"source": "10.0.0.0/16", "protocol": "all"}, "tcp", 443), "a narrower source is not enough")
        mistake = {"source": "0.0.0.0/0", "protocol": "17", "udp-options": {"source-port-range": {"min": 853, "max": 853}}}
        self.assertFalse(o.covers(mistake, "udp", 853))
        self.assertEqual(len(o.misplaced([mistake], {"udp": [853]})), 1, "the console mistake is pointed out")

    def test_apply_keeps_every_rule_and_adds_only_missing_ones(self) -> None:
        o = self.oci
        existing = [{"source": "0.0.0.0/0", "protocol": "6", "is-stateless": False,
                     "tcp-options": {"destination-port-range": {"min": 22, "max": 22}}},
                    {"source": "0.0.0.0/0", "protocol": "6", "tcp-options": {"destination-port-range": {"min": 8000, "max": 52000}}},
                    {"source": "0.0.0.0/0", "protocol": "17", "udp-options": {"destination-port-range": {"min": 9000, "max": 52000}}}]
        calls = []

        def fake(args):
            calls.append(args)
            if args[:3] == ["network", "security-list", "get"]:
                return {"data": {"ingress-security-rules": existing}, "etag": "etag-1"}
            return {}

        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(o.main(["--security-list", "ocid1.securitylist.oc1..x"], run=fake), 0)
        self.assertEqual(len(calls), 1, "dry run by default: no update call")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(o.main(["--security-list", "ocid1.securitylist.oc1..x", "--apply"], run=fake), 0)
        update = calls[-1]
        self.assertEqual(update[:3], ["network", "security-list", "update"])
        self.assertEqual(update[update.index("--if-match") + 1], "etag-1")
        rules = json.loads(update[update.index("--ingress-security-rules") + 1])
        self.assertEqual(rules[:3], o.camel(existing), "existing rules are kept, in camelCase")
        added = {(r["protocol"], r.get("tcpOptions", r.get("udpOptions"))["destinationPortRange"]["min"]) for r in rules[3:]}
        self.assertEqual(added, {("6", 443), ("17", 443), ("17", 8443)})
        self.assertNotIn("tcp-options", json.dumps(rules), "the CLI reads camelCase keys")


CDN_HOST = "d1234abcdef8.cloudfront.net"
CDN_IPV4 = "192.0.2.80"   # the address the server looked up for CDN_HOST
CDN_PARAMS = {**MOCK_PARAMS, "cdn_host": CDN_HOST, "cdn_path": "/" + "c" * 24, "cdn_ipv4": [CDN_IPV4]}
ANYTLS_HOST = "0123456789abcdef.example-portal.duckdns.org"
ANYTLS_PARAMS = {**MOCK_PARAMS, "anytls_host": ANYTLS_HOST, "anytls_password": "test_anytls_password"}


def _cdn_expected(uuid: str, host: str = CDN_HOST, path: str = "/" + "c" * 24) -> dict:
    return {"type": "vmess", "tag": "cdn-vmess", "server": CDN_IPV4, "server_port": 443, "uuid": uuid,
            "security": "auto", "packet_encoding": "xudp",
            "tls": {"enabled": True, "server_name": host, "alpn": ["http/1.1"],
                    "utls": {"enabled": True, "fingerprint": "chrome"}},
            "transport": {"type": "ws", "path": path, "headers": {"Host": host}}}


class CdnFallbackTests(unittest.TestCase):
    """F6: a backup route through a CDN (Amazon CloudFront) for when the server's own
    address is blocked: VMess over WebSocket + TLS, arriving on TCP 443 through the SNI router."""

    def test_backup_route_dials_the_servers_lookup_and_no_device_asks_dns(self) -> None:
        # Owner 2026-12-08: no DNS service may see a device's own address for the CDN name, at
        # most the server's. Live 2026-12-08 sing-box's system resolver sent 289 plain queries for
        # it; the DoH fix after that still showed Cloudflare the device's address. Now the server
        # looks the name up and every profile dials that address, with the name only as TLS/Host.
        for name, cfg in self._client_profiles(CDN_PARAMS, "cdn-vmess"):
            cdn = next(o for o in cfg["outbounds"] if o.get("tag") == "cdn-vmess")
            self.assertEqual(cdn["server"], CDN_IPV4, name)
            self.assertNotIn("domain_resolver", cdn, name)
            self.assertEqual((cdn["tls"]["server_name"], cdn["transport"]["headers"]["Host"]), (CDN_HOST, CDN_HOST), name)
            self.assertNotIn("cdn-dns", json.dumps(cfg), name)
            self.assertNotIn("cloudflare-dns.com", json.dumps(cfg["dns"]), name)
            if name.endswith("traffic"):
                self.assertEqual(cfg["dns"]["servers"], [{"tag": "local", "type": "local"}], f"{name}: device DNS only")

    def test_no_address_from_the_server_means_no_backup_route(self) -> None:
        # Parameters from before (no cdn_ipv4): the route is left out rather than looked up.
        old = {k: v for k, v in CDN_PARAMS.items() if k != "cdn_ipv4"}
        portal = _load_mod("fortress_portal_f6n", ROOT / "server" / "fortress-portal.py")
        sync = _load_mod("fortress_sync_f6n", ROOT / "tools" / "fortress_sync.py")
        self.assertIsNone(portal.cdn_outbound(old))
        self.assertIsNone(sync.cdn_outbound(old))
        self.assertEqual(sync.effective_protocol("cdn-vmess", old), sync.DEFAULT_PROTOCOL)
        for label, cfg in self._client_profiles(old, "cdn-vmess"):
            self.assertNotIn("cdn-vmess", json.dumps(cfg), label)
        for bad in (["d1.cloudfront.net"], ["300.1.1.1"], "192.0.2.80", [""]):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    portal.cdn_outbound({**CDN_PARAMS, "cdn_ipv4": bad})
                with self.assertRaises(sync.ConfigError):
                    sync.cdn_outbound({**CDN_PARAMS, "cdn_ipv4": bad})

    def test_server_side_lookup(self) -> None:
        # Only public IPv4 answers, never the server's own address; a failed lookup is no route.
        # Two public addresses, built from numbers (no real-looking address literal in the repo).
        pub1, pub2 = str(ipaddress.IPv4Address(0x0D000005)), str(ipaddress.IPv4Address(0x0D000006))
        answers = ["192.168.1.9", pub1, "203.0.113.10", pub1, pub2, "10.0.0.1"]
        for path, name in ((ROOT / "server" / "fortress-vault.py", "fortress_vault_f6l"),
                           (ROOT / "server" / "fortress-portal.py", "fortress_portal_f6l")):
            mod = _load_mod(name, path)
            import socket as _s

            def gai(host, port, fam=0, typ=0, *a, _ans=answers):
                self.assertEqual((port, fam), (443, _s.AF_INET))
                return [(_s.AF_INET, _s.SOCK_STREAM, 6, "", (x, 443)) for x in _ans]

            def gai_fail(*a, **k):
                raise _s.gaierror("no such name")

            orig = _s.getaddrinfo
            try:
                _s.getaddrinfo = gai
                self.assertEqual(mod.real_lookup_cdn_ipv4(CDN_HOST, "203.0.113.10"), [pub1, pub2], name)
                self.assertEqual(mod.real_lookup_cdn_ipv4(CDN_HOST, pub2), [pub1], f"{name}: never the server's own address")
                _s.getaddrinfo = gai_fail
                self.assertEqual(mod.real_lookup_cdn_ipv4(CDN_HOST, "203.0.113.10"), [], name)
            finally:
                _s.getaddrinfo = orig
        vault = _load_mod("fortress_vault_f6l2", ROOT / "server" / "fortress-vault.py")
        sec = {**MOCK_PARAMS, "cdn_host": CDN_HOST, "cdn_path": "/" + "c" * 24}
        self.assertEqual(vault.client_params(sec)["cdn_ipv4"], [CDN_IPV4])
        vault.lookup_cdn_ipv4 = lambda host, server_ipv4="": []
        p = vault.client_params(sec)
        self.assertEqual((p["cdn_host"], p["cdn_path"], p["cdn_ipv4"]), ("", "", []), "no address: no route")

    def test_portal_refreshes_the_address_and_keeps_the_last_good_one(self) -> None:
        portal = _load_mod("fortress_portal_f6r", ROOT / "server" / "fortress-portal.py")
        calls: list[str] = []
        answer = [["198.51.100.5"]]
        portal.lookup_cdn_ipv4 = lambda host, server_ipv4="": (calls.append(host), answer[0])[1]
        self.assertEqual(portal.with_cdn_address(CDN_PARAMS)["cdn_ipv4"], ["198.51.100.5"])
        portal.with_cdn_address(CDN_PARAMS)
        self.assertEqual(len(calls), 1, "cached between requests")
        portal._CDN_CACHE[CDN_HOST] = (portal._CDN_CACHE[CDN_HOST][0] - portal.CDN_LOOKUP_TTL - 1, ["198.51.100.5"])
        answer[0] = []
        self.assertEqual(portal.with_cdn_address(CDN_PARAMS)["cdn_ipv4"], ["198.51.100.5"], "a failed refresh keeps the last good one")
        self.assertEqual(len(calls), 2)
        portal._CDN_CACHE.clear()
        self.assertEqual(portal.with_cdn_address(CDN_PARAMS)["cdn_ipv4"], [CDN_IPV4], "else the one portal.json carries")
        portal._CDN_CACHE.clear()
        p = portal.with_cdn_address({**CDN_PARAMS, "cdn_ipv4": []})
        self.assertEqual((p["cdn_host"], p["cdn_ipv4"]), ("", []), "none at all: no backup route")
        self.assertIs(portal.with_cdn_address(MOCK_PARAMS), MOCK_PARAMS)
        src = (ROOT / "server" / "fortress-portal.py").read_text(encoding="utf-8")
        get = src[src.index("    def do_GET"):]
        self.assertLess(get.index("p = with_cdn_address(p)"), get.index('if parts[0] == "sub":'),
                        "every profile and the PC's params carry the address")

    def _render(self, td: str, name: str, base: dict | None = None, **extra) -> tuple:
        # The post-quantum TCP route off, so the SNI router holds only what these tests look at
        # (AnyTlsRouteTests checks all routes together).
        vault, ram, sb = _render_server(td, name, {**(base or MOCK_PARAMS), "cdn_host": CDN_HOST, "pq_tcp": False, **extra})
        nginx = ram / "nginx" / "nginx.conf"
        sec = json.loads((ram / "secrets.json").read_text(encoding="utf-8"))
        return vault, ram, sb, (nginx.read_text(encoding="utf-8") if nginx.exists() else None), sec

    @staticmethod
    def _inbound(sb: dict) -> dict | None:
        return next((i for i in sb["inbounds"] if i["tag"] == "cdn-vmess-in"), None)

    def _client_profiles(self, params: dict, windows_protocol: str | None = None) -> list[tuple[str, dict]]:
        portal = _load_mod("fortress_portal_f6p", ROOT / "server" / "fortress-portal.py")
        sync = _load_mod("fortress_sync_f6p", ROOT / "tools" / "fortress_sync.py")
        proto = windows_protocol or sync.DEFAULT_PROTOCOL
        out = [(f"portal {m}", portal.build_singbox_client_config(params, m, "direct", proto)) for m in ("full", "traffic")]
        with tempfile.TemporaryDirectory() as td:
            sync.render_configs_local(params, pathlib.Path(td), protocol=proto)
            for m in ("full", "traffic"):
                txt = (pathlib.Path(td) / f"{m}.json").read_text(encoding="utf-8")
                self.assertNotIn("__CDN_", txt, f"windows {m}: CDN placeholders filled or removed")
                txt = txt.replace('"__DNS_PROCESSES__"', '"YogaDNS.exe"')   # fortress.ps1 fills these two
                out.append((f"windows {m}", json.loads(re.sub(r',\s*"__DNS_SERVER_ROUTES__"', "", txt))))
        return out

    def test_off_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault, ram, sb = _render_server(td, "fortress_vault_f6a", {**MOCK_PARAMS, "pq_tcp": False})
            sec = json.loads((ram / "secrets.json").read_text(encoding="utf-8"))
            self.assertFalse((ram / "nginx" / "nginx.conf").exists())
        self.assertIsNone(self._inbound(sb))
        self.assertEqual(PublicDnsTests._vless(sb), ("0.0.0.0", 443))
        self.assertRegex(sec["cdn_path"], r"^/[A-Za-z0-9_-]{24}$", "the secret path is ready before it is switched on")
        p = vault.client_params(sec)
        self.assertEqual((p["cdn_host"], p["cdn_path"]), ("", ""), "no backup route reaches clients while it is off")
        for label, cfg in self._client_profiles(MOCK_PARAMS):
            self.assertNotIn("cdn-vmess", json.dumps(cfg), label)
        portal = _load_mod("fortress_portal_f6a", ROOT / "server" / "fortress-portal.py")
        self.assertFalse(any(u.startswith("vmess://") for u in portal.build_uris(MOCK_PARAMS)))

    def test_server_inbound_and_sni_route(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault, ram, sb, nginx, sec = self._render(td, "fortress_vault_f6b")
            tls = (ram / "tls").as_posix()
        inbound = self._inbound(sb)
        self.assertEqual((inbound["type"], inbound["listen"], inbound["listen_port"]), ("vmess", "127.0.0.1", 4444))
        self.assertEqual(inbound["transport"], {"type": "ws", "path": sec["cdn_path"]})
        self.assertEqual(inbound["tls"], {"enabled": True, "server_name": MOCK_PARAMS["domain"], "alpn": ["http/1.1"],
                                          "certificate_path": f"{tls}/fullchain.pem", "key_path": f"{tls}/privkey.pem"})
        want = {n: lg["uuid"] for n, lg in vault.vpn_users(sec)}
        self.assertEqual({u["name"]: u["uuid"] for u in inbound["users"]}, want, "every device and its -traffic twin")
        self.assertEqual(sorted(want), ["pc", "pc-traffic", "phone", "phone-traffic"])
        self.assertEqual(PublicDnsTests._vless(sb), ("127.0.0.1", 4443), "nginx owns 443 now")
        body = "\n".join(ln for ln in nginx.splitlines() if not ln.lstrip().startswith("#"))
        self.assertIn("        hostnames;\n        example-portal.duckdns.org 127.0.0.1:4444;\n        default 127.0.0.1:4443;", body)
        self.assertNotIn(".example-portal.duckdns.org", body, "only the exact main name; sub-names stay with Reality")
        self.assertNotIn("8445", body, "no DoH route without Fortress DNS")
        for line in ("listen 0.0.0.0:443;", "ssl_preread on;"):
            self.assertIn(line, body)

    def test_with_doh_on_443_both_routes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, _, sb, nginx, _ = self._render(td, "fortress_vault_f6c", F3_PARAMS)
        self.assertIn("        hostnames;\n        .example-dns.duckdns.org 127.0.0.1:8445;\n"
                      "        example-portal.duckdns.org 127.0.0.1:4444;\n        default 127.0.0.1:4443;", nginx)
        self.assertIsNotNone(self._inbound(sb))

    def test_rendered_server_config_passes_singbox_check(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, ram, _, _, _ = self._render(td, "fortress_vault_f6d")
            sb = _find_singbox()
            if not sb:
                _skip_unless_ci(self, "sing-box binary not found locally for schema check")
            res = subprocess.run([sb, "check", "-c", str(ram / "sing-box.json")], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_cdn_host_validation(self) -> None:
        vault = _load_mod("fortress_vault_f6e", ROOT / "server" / "fortress-vault.py")
        sec = {"domain": "example.duckdns.org", "dns_domain": "dns.example.duckdns.org"}
        self.assertEqual(vault.validate_cdn_host(" D1234.CloudFront.Net. ", sec), "d1234.cloudfront.net")
        self.assertEqual(vault.validate_cdn_host("cdn.example.com", {"domain": "example.com"}), "cdn.example.com",
                         "a proxied name under your own Cloudflare domain is fine")
        for bad in ("", "example.duckdns.org", "dns.example.duckdns.org", "other.duckdns.org", "203.0.113.10",
                    "relay..workers.dev", "relay.workers.dev;id", "https://relay.workers.dev", "relay", "-a.workers.dev",
                    "relay.work\ners.dev"):
            with self.subTest(bad=bad):
                with self.assertRaises(SystemExit):
                    vault.validate_cdn_host(bad, sec)
        with self.assertRaises(SystemExit):
            vault.validate_feature_settings({"cdn_host": "x.duckdns.org"})
        with tempfile.TemporaryDirectory() as td:
            for bad_path in ("", "/short", "no-slash-" + "c" * 20, "/" + "c" * 20 + "/x"):
                with self.subTest(path=bad_path), self.assertRaises(SystemExit):
                    ram = pathlib.Path(td) / f"ram{len(bad_path)}"
                    (ram / "tls").mkdir(parents=True)
                    v = _vault_module(ram, "fortress_vault_f6e2")
                    sec2 = {**MOCK_PARAMS, "cdn_host": CDN_HOST}
                    _quiet(v.upgrade_secrets, sec2)
                    sec2["cdn_path"] = bad_path
                    v.render_configs(sec2)

    def test_client_profiles_carry_the_backup_route_last(self) -> None:
        # Profiles made for 'auto': automatic groups hold the backup route only while the choice
        # uses it (test_windows_start_tests_nothing_dialed_by_name).
        for label, cfg in self._client_profiles(CDN_PARAMS, "auto"):
            for group in ("proxy", "auto", "stealth"):
                g = next(o for o in cfg["outbounds"] if o["tag"] == group)
                # The picker lists WireGuard (picked by hand only) after it.
                members = [m for m in g["outbounds"] if m not in ("wg", "wg-tcp")]
                self.assertEqual(members[-1], "cdn-vmess", f"{label}: last in {group}")
            groups = {o["tag"]: o for o in cfg["outbounds"] if o["type"] == "urltest"}

            def inside(tag: str) -> set:
                return set().union(*(inside(m) if m in groups else {m} for m in groups[tag]["outbounds"]))  # noqa: B023 (used in this pass only)
            proxies = {o["tag"] for o in cfg["outbounds"] if o["type"] not in ("urltest", "selector", "direct")}
            self.assertEqual(inside("auto"), proxies - {"ss2022"}, label)
            cdn = next(o for o in cfg["outbounds"] if o["tag"] == "cdn-vmess")
            self.assertEqual(cdn, _cdn_expected(MOCK_PARAMS["uuid"]), label)
            self.assertNotIn(MOCK_PARAMS["server_ipv4"], json.dumps(cdn), f"{label}: never the blocked address")
            self.assertEqual(cfg["outbounds"][-1], {"type": "direct", "tag": "direct"}, label)

    def test_traffic_tunnel_uses_the_traffic_login(self) -> None:
        tr = {**TrafficDnsTunnelTests.TRAFFIC_LOGIN, "uuid": "99999999-2222-4333-8444-555555555555"}
        params = {**CDN_PARAMS, "traffic_login": tr}
        portal = _load_mod("fortress_portal_f6t", ROOT / "server" / "fortress-portal.py")
        sync = _load_mod("fortress_sync_f6t", ROOT / "tools" / "fortress_sync.py")
        cfgs = [portal.build_singbox_client_config(params, "traffic", "tunnel")]
        with tempfile.TemporaryDirectory() as td:
            sync.render_configs_local(params, pathlib.Path(td), "tunnel")
            txt = (pathlib.Path(td) / "traffic.json").read_text(encoding="utf-8").replace('"__DNS_PROCESSES__"', '"x.exe"')
            cfgs.append(json.loads(re.sub(r',\s*"__DNS_SERVER_ROUTES__"', "", txt)))
        for cfg in cfgs:
            self.assertEqual(next(o for o in cfg["outbounds"] if o["tag"] == "cdn-vmess")["uuid"], tr["uuid"])

    def test_vault_hands_out_the_route_per_device(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault, _, _, _, sec = self._render(td, "fortress_vault_f6f")
        portal = _load_mod("fortress_portal_f6f", ROOT / "server" / "fortress-portal.py")
        for name in ("pc", "phone"):
            p = vault.client_params(sec, name)
            self.assertEqual((p["cdn_host"], p["cdn_path"]), (CDN_HOST, sec["cdn_path"]))
            cfg = portal.build_singbox_client_config(p, "full")
            cdn = next(o for o in cfg["outbounds"] if o["tag"] == "cdn-vmess")
            self.assertEqual(cdn["uuid"], sec["device_logins"][name]["uuid"], f"{name} logs in as itself")

    def test_share_link_for_nekobox(self) -> None:
        import base64

        portal = _load_mod("fortress_portal_f6g", ROOT / "server" / "fortress-portal.py")
        uris = portal.build_uris(CDN_PARAMS)
        self.assertEqual(len(uris), 6)
        link = json.loads(base64.b64decode(uris[-1][len("vmess://"):]))
        self.assertEqual(link, {"v": "2", "ps": "Fortress-CDN", "add": CDN_IPV4, "port": "443",
                                "id": MOCK_PARAMS["uuid"], "aid": "0", "scy": "auto", "net": "ws", "type": "none",
                                "host": CDN_HOST, "path": CDN_PARAMS["cdn_path"], "tls": "tls", "sni": CDN_HOST,
                                "alpn": "http/1.1", "fp": "chrome"})
        # The device page says so, and its NekoBox subscription carries the link.
        portal.load_params = lambda: CDN_PARAMS
        portal.is_rate_limited = lambda ip: False

        def get(path: str) -> bytes:
            h = portal.PortalHandler.__new__(portal.PortalHandler)
            h.path, h.client_address, out = path, ("198.51.100.7", 1), {}
            h._send = lambda code, body, ctype="": out.update(code=code, body=body)
            h.do_GET()
            return out["body"]

        page = get(f"/portal/{MOCK_PARAMS['sub_token']}")
        self.assertIn(b"<strong>Backup route:</strong>", page)
        self.assertIn(CDN_HOST.encode(), page)
        sub = base64.b64decode(get(f"/sub/{MOCK_PARAMS['sub_token']}?format=nekobox")).decode()
        self.assertEqual(sub.splitlines()[-1], uris[-1])
        portal.load_params = lambda: MOCK_PARAMS
        self.assertNotIn(b"Backup route", get(f"/portal/{MOCK_PARAMS['sub_token']}"), "nothing while it is off")

    def test_malformed_server_values_are_refused(self) -> None:
        portal = _load_mod("fortress_portal_f6h", ROOT / "server" / "fortress-portal.py")
        sync = _load_mod("fortress_sync_f6h", ROOT / "tools" / "fortress_sync.py")
        for bad in ({"cdn_host": 'a.dev", "x": "'}, {"cdn_path": "/short"}, {"cdn_host": "A.DEV"}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    portal.cdn_outbound({**CDN_PARAMS, **bad})
                with self.assertRaises(sync.ConfigError):
                    sync.cdn_outbound({**CDN_PARAMS, **bad})

    def test_powershell_renderer_matches(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows PowerShell")
        ps1 = ROOT / "client" / "windows" / "fortress.ps1"
        sync = _load_mod("fortress_sync_f6i", ROOT / "tools" / "fortress_sync.py")
        fns = ["Format-CdnOutbound", "Test-CdnParams"]

        def obj(host: str = CDN_HOST, ips: str = f"@('{CDN_IPV4}')") -> str:
            return (f"(ConvertTo-Json -Depth 3 @{{cdn_host='{host}'; cdn_path='{CDN_PARAMS['cdn_path']}'; "
                    f"uuid='{MOCK_PARAMS['uuid']}'; cdn_ipv4={ips}}} | ConvertFrom-Json)")

        res = _run_ps_functions(ps1, fns, f"Format-CdnOutbound {obj()}")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads(res.stdout), sync.cdn_outbound(CDN_PARAMS))
        res = _run_ps_functions(ps1, fns, "'[' + (Format-CdnOutbound ([pscustomobject]@{uuid='x'})) + ']'")
        self.assertEqual(res.stdout.strip(), "[]", "off: nothing to splice")
        res = _run_ps_functions(ps1, fns, "'[' + (Format-CdnOutbound " + obj(ips="@()") + ") + ']'")
        self.assertEqual(res.stdout.strip(), "[]", "no address from the server: no route (never a lookup)")
        for host, ips in (("D1234.cloudfront.net", None), ('a.dev\\"', None), ("a.dev x", None), ("a.dev, x", None),
                          (CDN_HOST, "@('300.1.1.1')"), (CDN_HOST, "@('d1.cloudfront.net')"), (CDN_HOST, "@('192.0.2.1\"')")):
            with self.subTest(host=host, ips=ips):
                res = _run_ps_functions(ps1, fns, f"Format-CdnOutbound {obj(host, ips or obj.__defaults__[1])}")
                self.assertNotEqual(res.returncode, 0, f"{host} {ips}: {res.stdout}")
        render = ps1.read_text(encoding="utf-8")
        body = render[render.index("function Render-Config"):]
        self.assertLess(body.index("-NotePropertyValue $p.traffic_login.$k"), body.index("Format-CdnOutbound $p"),
                        "the tunnel variant's UUID is in place first")

    def test_every_profile_passes_singbox_check(self) -> None:
        sb = _find_singbox()
        if not sb:
            _skip_unless_ci(self, "sing-box binary not found locally for schema check")
        portal = _load_mod("fortress_portal_f6j", ROOT / "server" / "fortress-portal.py")
        params = {**CDN_PARAMS, "traffic_login": TrafficDnsTunnelTests.TRAFFIC_LOGIN}
        with tempfile.TemporaryDirectory() as td:
            tdp = pathlib.Path(td)
            paths = []
            for mode, dns in (("full", "direct"), ("traffic", "direct"), ("traffic", "tunnel")):
                for core in ("1.14", "1.12"):
                    cfg = portal.for_core(portal.build_singbox_client_config(params, mode, dns), core)
                    self.assertIn("cdn-vmess", json.dumps(cfg))
                    paths.append(tdp / f"portal-{mode}-{dns}-{core}.json")
                    paths[-1].write_text(json.dumps(cfg), encoding="utf-8")
            for label, cfg in self._client_profiles(params):
                paths.append(tdp / (label.replace(" ", "-") + ".json"))
                paths[-1].write_text(json.dumps(cfg), encoding="utf-8")
            for path in paths:
                res = subprocess.run([sb, "check", "-c", str(path)], capture_output=True, text=True, timeout=60)
                self.assertEqual(res.returncode, 0, f"{path.name}: {res.stderr}")

    def test_end_to_end_through_a_relay_on_localhost(self) -> None:
        """The real sing-box client and server, with a relay that behaves like the CDN in
        between: it ends the client's TLS (the relay's own name), takes only WebSocket upgrades,
        and opens a new TLS connection to the server's main name with the same path."""
        import http.server
        import select
        import urllib.request

        sb = _find_singbox()
        if not sb:
            _skip_unless_ci(self, "sing-box binary not found locally for the relay test")
        portal = _load_mod("fortress_portal_f6k", ROOT / "server" / "fortress-portal.py")

        def free_port() -> int:
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                return s.getsockname()[1]

        def pump(a, b) -> None:
            try:
                while True:
                    ready = [s for s in (a, b) if s.pending()] or select.select([a, b], [], [], 20)[0]
                    if not ready:
                        return
                    for s in ready:
                        data = s.recv(65536)
                        if not data:
                            return
                        (b if s is a else a).sendall(data)
            except OSError:
                return
            finally:
                for s in (a, b):
                    with contextlib.suppress(OSError):
                        s.close()

        seen: list = []

        def relay_one(raw, front, origin_port, origin_name, origin_ctx) -> None:
            try:
                c = front.wrap_socket(raw, server_side=True)
                head = b""
                while b"\r\n\r\n" not in head:
                    chunk = c.recv(4096)
                    if not chunk:
                        return
                    head += chunk
                req, rest = head.split(b"\r\n\r\n", 1)
                lines = req.split(b"\r\n")
                seen.append(lines[0])
                if not any(ln.lower() == b"upgrade: websocket" for ln in lines):
                    c.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    c.close()
                    return
                lines = [b"Host: " + origin_name.encode() if ln.lower().startswith(b"host:") else ln for ln in lines]
                up = origin_ctx.wrap_socket(socket.create_connection(("127.0.0.1", origin_port), timeout=20),
                                            server_hostname=origin_name)
                up.sendall(b"\r\n".join(lines) + b"\r\n\r\n" + rest)
                pump(c, up)
            except OSError:
                return

        class Page(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "13")
                self.end_headers()
                self.wfile.write(b"through-relay")

            def log_message(self, *a):
                return

        with tempfile.TemporaryDirectory() as td:
            tdp = pathlib.Path(td)
            vault, ram, srv, _, sec = self._render(td, "fortress_vault_f6k")
            (tdp / "front").mkdir()
            front_cert, front_key = _make_test_cert(tdp / "front", (CDN_HOST,))
            inbound = {**self._inbound(srv), "listen_port": free_port()}
            server_cfg = {"log": {"level": "error"}, "inbounds": [inbound], "outbounds": [{"type": "direct", "tag": "direct"}]}
            front = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            front.load_cert_chain(str(front_cert), str(front_key))
            front.set_alpn_protocols(["http/1.1"])
            origin_ctx = ssl.create_default_context(cafile=str(ram / "tls" / "fullchain.pem"))
            origin_ctx.set_alpn_protocols(["http/1.1"])
            lsock = socket.socket()
            lsock.bind(("127.0.0.1", 0))
            lsock.listen(16)
            relay_port = lsock.getsockname()[1]

            def accept_loop() -> None:
                while True:
                    try:
                        raw, _ = lsock.accept()
                    except OSError:
                        return
                    threading.Thread(target=relay_one, daemon=True,
                                     args=(raw, front, inbound["listen_port"], sec["domain"], origin_ctx)).start()

            threading.Thread(target=accept_loop, daemon=True).start()
            web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Page)
            threading.Thread(target=web.serve_forever, daemon=True).start()
            mixed = free_port()
            out = portal.cdn_outbound(vault.client_params(sec, "phone"))
            out = {**out, "server": "127.0.0.1", "server_port": relay_port,
                   "tls": {**out["tls"], "certificate_path": str(front_cert)}}
            client_cfg = {"log": {"level": "error"},
                          "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": mixed}],
                          "outbounds": [out], "route": {"final": "cdn-vmess"}}
            procs = []
            try:
                for name, cfg in (("server", server_cfg), ("client", client_cfg)):
                    path = tdp / f"{name}.json"
                    path.write_text(json.dumps(cfg), encoding="utf-8")
                    procs.append(subprocess.Popen([sb, "run", "-c", str(path)], stdout=subprocess.DEVNULL,
                                                  stderr=subprocess.DEVNULL))
                time.sleep(1.5)
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{mixed}"}))
                body = b""
                for _ in range(5):
                    try:
                        with opener.open(f"http://127.0.0.1:{web.server_address[1]}/", timeout=10) as r:
                            body = r.read()
                        break
                    except OSError:
                        time.sleep(1)
                self.assertEqual(body, b"through-relay", "fetched through client -> relay -> server")
                self.assertTrue(seen and seen[0].startswith(b"GET " + sec["cdn_path"].encode() + b" "), seen)
                # A device that is not registered gets nothing, even with the right path.
                bad = {**client_cfg, "outbounds": [{**out, "uuid": "99999999-2222-4333-8444-555555555555"}]}
                (tdp / "client.json").write_text(json.dumps(bad), encoding="utf-8")
                procs[1].terminate()
                procs[1].wait(timeout=5)
                procs[1] = subprocess.Popen([sb, "run", "-c", str(tdp / "client.json")], stdout=subprocess.DEVNULL,
                                            stderr=subprocess.DEVNULL)
                time.sleep(1.5)
                # The refusal must come from the server, not from a client that never ran.
                self.assertIsNone(procs[1].poll(), "the test client exited at once (config refused?)")
                with self.assertRaises(OSError):
                    with opener.open(f"http://127.0.0.1:{web.server_address[1]}/", timeout=8) as r:
                        r.read()
            finally:
                for p in procs:
                    p.terminate()
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        p.wait(timeout=5)
                lsock.close()
                web.shutdown()
                web.server_close()

    def test_no_cloudflare_relay_is_shipped(self) -> None:
        # Cloudflare's Self-Serve Subscription Agreement 2.2.1(j) forbids using it for a VPN.
        self.assertFalse((ROOT / "tools" / "cloudflare-worker.js").exists())
        vault = _load_mod("fortress_vault_f6w", ROOT / "server" / "fortress-vault.py")
        self.assertTrue("relay.acct.workers.dev".endswith(vault.CLOUDFLARE_SUFFIXES))
        self.assertFalse(CDN_HOST.endswith(vault.CLOUDFLARE_SUFFIXES))
    def test_deploy_firewall_and_docs(self) -> None:
        import tomllib

        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        self.assertIn('--cdn-host "${FORTRESS_CDN_HOST:-}"', deploy)
        self.assertIn("feature nginx && NGINX_WANTED=1", deploy, "the router runs for F3 or F6")
        self.assertNotIn("feature doh_on_443 && NGINX_WANTED=1", deploy)
        self.assertEqual(tomllib.loads((ROOT / "fortress.example.toml").read_text(encoding="utf-8"))["server"]["cdn_host"], "")
        oci = _load_mod("oci_open_ports_f6", ROOT / "tools" / "oci_open_ports.py")
        self.assertIn(443, oci.fortress_ports()["tcp"], "the relay arrives on TCP 443: no new rule")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for needle in ("FORTRESS_CDN_HOST", "cdn_host", "cloudfront.net", "AllViewerExceptHostHeader", "2.2.1(j)"):
            self.assertIn(needle, readme)
        self.assertIn("Optional backup route", (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"))


class ProtocolPickerTests(unittest.TestCase):
    """F7: the profiles' "proxy" group is a picker: auto (fastest), stealth (VLESS-Reality, then
    the backup route) or one protocol; Windows sets it with 'fortress.ps1 protocol <name>'."""

    PS1 = ROOT / "client" / "windows" / "fortress.ps1"
    MEMBERS = ["vless-reality", "hy2-std", "tuic-v5", "ss2022", "hy2-sal"]

    def _groups(self, cfg: dict) -> dict:
        return {o["tag"]: o for o in cfg["outbounds"] if o["type"] in ("selector", "urltest")}

    def _windows(self, params: dict, protocol: str) -> list[tuple[str, dict]]:
        sync = _load_mod("fortress_sync_f7w", ROOT / "tools" / "fortress_sync.py")
        out = []
        with tempfile.TemporaryDirectory() as td:
            sync.render_configs_local(params, pathlib.Path(td), protocol=protocol, clash_secret="ab" * 32)
            for m in ("full", "traffic"):
                txt = (pathlib.Path(td) / f"{m}.json").read_text(encoding="utf-8").replace('"__DNS_PROCESSES__"', '"x.exe"')
                out.append((f"windows {m}", json.loads(re.sub(r',\s*"__DNS_SERVER_ROUTES__"', "", txt))))
        return out

    def test_groups_in_every_profile(self) -> None:
        portal = _load_mod("fortress_portal_f7a", ROOT / "server" / "fortress-portal.py")
        cases = ((MOCK_PARAMS, self.MEMBERS), (CDN_PARAMS, [*self.MEMBERS, "cdn-vmess"]),
                 (ANYTLS_PARAMS, [*self.MEMBERS, "anytls"]), ({**CDN_PARAMS, **ANYTLS_PARAMS}, [*self.MEMBERS, "anytls", "cdn-vmess"]))
        for params, members in cases:
            cfgs = [(f"portal {m}", portal.build_singbox_client_config(params, m)) for m in ("full", "traffic")]
            cfgs += [(f"{l} 1.12", portal.for_core(c, "1.12")) for l, c in list(cfgs)]
            for label, cfg in cfgs + self._windows(params, "auto"):
                label = f"{label} {sorted(set(members) - set(self.MEMBERS))}"
                g = self._groups(cfg)
                phone = label.startswith("portal")
                default = "quantum-safe" if phone else "auto"   # Windows here: auto chosen by hand
                # Phones always have WireGuard to pick; Windows only the WireGuard chosen.
                picker = [*members, *(["wg"] if phone else [])]
                # Windows' watchdog may point the picker at the post-quantum group (Invoke-PqSteer).
                steer = [] if phone else ["pq-fastest"]
                self.assertEqual(g["proxy"], {"type": "selector", "tag": "proxy", "outbounds": ["auto", "stealth", "quantum-safe", *steer, *picker],
                                              "default": default, "interrupt_exist_connections": True}, label)
                # pq-fastest: the post-quantum protocols, UDP and TCP, the fastest that works here
                pq = ["hy2-std", "tuic-v5", "hy2-sal", *(["anytls"] if "anytls" in members else [])]
                self.assertEqual((g["pq-fastest"]["outbounds"], g["pq-fastest"]["tolerance"], g["pq-fastest"]["interval"]),
                                 (pq, 80, "1m"), label)
                # auto: post-quantum first, then Reality, then the backup route; never Shadowsocks-2022.
                # The backup route only in profiles made for auto/stealth/it (phones here: quantum-safe).
                tested_cdn = ["cdn-vmess"] if "cdn-vmess" in members and not phone else []
                self.assertEqual((g["auto"]["outbounds"], g["auto"]["tolerance"], g["auto"]["interval"]),
                                 (["pq-fastest", "vless-reality", *tested_cdn],
                                  portal.PRIORITY_TOLERANCE, "1m"), label)
                # stealth: only what looks like ordinary HTTPS, VLESS-Reality first, the backup route next
                want = ["vless-reality", *tested_cdn]
                self.assertEqual(g["stealth"]["outbounds"], want, label)
                self.assertEqual(g["stealth"]["tolerance"], portal.STEALTH_TOLERANCE, label)
                # quantum-safe: only post-quantum; WireGuard (pre-shared key) only as the last resort
                self.assertEqual((g["quantum-safe"]["outbounds"], g["quantum-safe"]["tolerance"]),
                                 (["pq-fastest", *(["wg"] if phone else [])], portal.PRIORITY_TOLERANCE), label)
                self.assertTrue(cfg["route"]["final"] == "proxy", f"{label}: everything goes through the picker")
        # Windows renders WireGuard only when it is chosen, or as quantum-safe's last resort.
        for label, cfg in self._windows(MOCK_PARAMS, "quantum-safe"):
            g = self._groups(cfg)
            self.assertEqual(g["quantum-safe"]["outbounds"], ["pq-fastest", "wg"], label)
            self.assertEqual(g["proxy"]["default"], "quantum-safe", label)
            wg = next(e for e in cfg.get("endpoints", []) if e["tag"] == "wg")
            self.assertNotIn("persistent_keepalive_interval", json.dumps(wg), f"{label}: a spare sends nothing while unused")

    def test_windows_start_tests_nothing_dialed_by_name(self) -> None:
        """Seen live 2026-12-08: sing-box tests every urltest group at start, chosen or not. With the
        backup route in auto/stealth, each Full start on quantum-safe looked the CDN relay up outside
        the tunnel and opened a VMess test connection through the CDN. Windows renders the profile
        again on every protocol switch, so the relay is in those groups only when the choice uses it."""
        sync = _load_mod("fortress_sync_f7cdn", ROOT / "tools" / "fortress_sync.py")
        portal = _load_mod("fortress_portal_f7cdn", ROOT / "server" / "fortress-portal.py")
        uses_cdn = ("auto", "stealth", "cdn-vmess")
        for choice in sync.PROTOCOL_CHOICES:
            phones = [(f"portal {m} {c}", portal.for_core(portal.build_singbox_client_config(CDN_PARAMS, m, "direct", choice), c))
                      for m in ("full", "traffic") for c in ("1.14", "1.12")]
            for label, cfg in self._windows(CDN_PARAMS, choice) + phones:
                with self.subTest(choice=choice, profile=label):
                    g = self._groups(cfg)
                    self.assertIn("cdn-vmess", g["proxy"]["outbounds"], "still a manual pick")
                    by_tag = {o["tag"]: o for o in cfg["outbounds"]}
                    tested = {m for o in g.values() if o["type"] == "urltest" for m in o["outbounds"]}
                    by_name = {t for t in tested if t in by_tag and "server" in by_tag[t]
                               and not re.fullmatch(r"[0-9.]+|[0-9a-fA-F:]+", by_tag[t]["server"])}
                    # The backup route dials the server's lookup now: nothing in a group needs a name.
                    self.assertEqual(by_name, set())
                    self.assertEqual("cdn-vmess" in tested, choice in uses_cdn)
        # fortress.ps1's own renderer (the one the PC runs) does the same.
        ps = _windows_powershell()
        src = self.PS1.read_text(encoding="utf-8")
        block = src[src.index("    $cdn = Format-CdnOutbound $p"):src.index("    # The post-quantum TCP route")]
        tmpl = ROOT / "client" / "windows" / "full.template.json"
        for choice in ("quantum-safe", "auto", "stealth", "cdn-vmess", "hy2-std"):
            script = ("function Format-CdnOutbound($x) { '{\"type\": \"vmess\", \"tag\": \"cdn-vmess\"}' }\n$p = 1\n"
                      f"$map = @{{ '__DEFAULT_PROTOCOL__' = '{choice}' }}\n"
                      f"$raw = [IO.File]::ReadAllText('{tmpl}')\n{block}\n$raw")
            res = subprocess.run([ps, "-NoProfile", "-NonInteractive", "-Command", "-"], input=script,
                                 capture_output=True, text=True, timeout=60)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertNotIn("__CDN_", res.stdout)
            for grp in ("auto", "stealth"):
                members = re.search(r'"tag": "%s",\s*"outbounds": \[([^\]]*)\]' % grp, res.stdout).group(1)
                self.assertEqual("cdn-vmess" in members, choice in uses_cdn, f"{choice} {grp}")

    def test_stealth_tolerance_is_a_priority_list_without_overflow(self) -> None:
        portal = _load_mod("fortress_portal_f7b", ROOT / "server" / "fortress-portal.py")
        # sing-box compares in uint16: delay + tolerance must stay below 65536 for any real delay
        # (a URL test gives up long before 30 s), and tolerance must dwarf every real difference.
        self.assertGreaterEqual(portal.STEALTH_TOLERANCE, 20000)
        self.assertLess(portal.STEALTH_TOLERANCE + 30000, 65536)

    def test_choice_sets_the_default_and_falls_back_safely(self) -> None:
        portal = _load_mod("fortress_portal_f7c", ROOT / "server" / "fortress-portal.py")
        sync = _load_mod("fortress_sync_f7c", ROOT / "tools" / "fortress_sync.py")
        cases = (("stealth", MOCK_PARAMS, "stealth"), ("hy2-sal", MOCK_PARAMS, "hy2-sal"),
                 ("cdn-vmess", MOCK_PARAMS, "quantum-safe"), ("cdn-vmess", CDN_PARAMS, "cdn-vmess"), ("bogus", MOCK_PARAMS, "quantum-safe"),
                 ("auto", MOCK_PARAMS, "auto"))
        for choice, params, want in cases:
            with self.subTest(choice=choice, cdn=bool(params.get("cdn_host"))):
                self.assertEqual(self._groups(portal.build_singbox_client_config(params, "full", "direct", choice))["proxy"]["default"], want)
                for label, cfg in self._windows(params, choice):
                    self.assertEqual(self._groups(cfg)["proxy"]["default"], want, label)
        self.assertEqual(tuple(sync.PROTOCOL_CHOICES), portal.WINDOWS_CHOICES, "one list of choices")

    def test_default_route_is_post_quantum_only(self) -> None:
        """Owner 2026-12-08: without a choice, every route the profile uses on its own is
        post-quantum; VLESS-Reality (X25519), Shadowsocks-2022 and the backup route only by hand."""
        portal = _load_mod("fortress_portal_f7pq", ROOT / "server" / "fortress-portal.py")
        sync = _load_mod("fortress_sync_f7pq", ROOT / "tools" / "fortress_sync.py")
        self.assertEqual(sync.DEFAULT_PROTOCOL, portal.DEFAULT_PROTOCOL)
        self.assertIn("protocol = 'quantum-safe'; start_on_boot", self.PS1.read_text(encoding="utf-8"),
                      "Windows without a saved choice")
        for params in (MOCK_PARAMS, CDN_PARAMS):
            for mode in ("full", "traffic"):
                cfgs = [("portal", portal.build_singbox_client_config(params, mode))]
                cfgs += self._windows(params, sync.load_protocol_setting(pathlib.Path("no-such-file.toml")))
                for label, cfg in cfgs:
                    g = self._groups(cfg)
                    seen, todo = set(), [g["proxy"]["default"]]
                    while todo:
                        t = todo.pop()
                        seen.add(t)
                        todo += [m for m in g.get(t, {}).get("outbounds", []) if m not in seen]
                    leaves = {t for t in seen if t not in g}
                    self.assertTrue(leaves, label)
                    self.assertLessEqual(leaves, {*portal.PQ_PROTOCOLS, portal.WG_TAG}, f"{mode} {label}: {leaves}")

    def test_portal_link_takes_a_choice(self) -> None:
        portal = _load_mod("fortress_portal_f7d", ROOT / "server" / "fortress-portal.py")
        portal.load_params = lambda: MOCK_PARAMS
        portal.is_rate_limited = lambda ip: False

        def default(query: str) -> str:
            h = portal.PortalHandler.__new__(portal.PortalHandler)
            h.path, h.client_address, out = f"/sub/{MOCK_PARAMS['sub_token']}?{query}", ("198.51.100.7", 1), {}
            h._send = lambda code, body, ctype="": out.update(body=body)
            h.do_GET()
            return self._groups(json.loads(out["body"]))["proxy"]["default"]

        self.assertEqual(default("mode=full&format=singbox"), "quantum-safe", "no choice: only post-quantum routes")
        self.assertEqual(default("mode=full&format=singbox&protocol=auto"), "auto")
        self.assertEqual(default("mode=full&format=singbox&protocol=stealth"), "stealth")
        self.assertEqual(default("mode=traffic&format=singbox&core=1.12&protocol=tuic-v5"), "tuic-v5")
        self.assertEqual(default("mode=full&format=singbox&protocol=%22x%22"), "quantum-safe")

    def test_setting_in_fortress_toml(self) -> None:
        sync = _load_mod("fortress_sync_f7e", ROOT / "tools" / "fortress_sync.py")
        self.assertEqual(sync.load_protocol_setting(ROOT / "fortress.example.toml"), "quantum-safe")
        with tempfile.TemporaryDirectory() as td:
            cfg = pathlib.Path(td) / "fortress.toml"
            self.assertEqual(sync.load_protocol_setting(cfg), "quantum-safe", "no file: the default")
            cfg.write_text('[client]\nprotocol = "stealth"\n', encoding="utf-8")
            self.assertEqual(sync.load_protocol_setting(cfg), "stealth")
            cfg.write_text('[client]\nprotocol = "fastest"\n', encoding="utf-8")
            with self.assertRaises(sync.ConfigError):
                sync.load_protocol_setting(cfg)

    def test_windows_command_tasks_and_fallback(self) -> None:
        src = self.PS1.read_text(encoding="utf-8")
        params = src[:src.index("$ErrorActionPreference")]
        for choice in ("auto", "stealth", "quantum-safe", *self.MEMBERS, "anytls", "cdn-vmess"):
            self.assertIn(f"'{choice}'", params, f"{choice} is an accepted value")
        self.assertIn("$ProtocolChoices = @('auto', 'stealth', 'quantum-safe', 'vless-reality', 'hy2-std', 'tuic-v5', 'ss2022', 'hy2-sal', 'anytls', 'cdn-vmess', 'wg', 'wg-tcp')", src)
        self.assertIn('$protoTasks = @($ProtocolChoices | ForEach-Object { @{ N = "proto_$_"; A = "_apply_protocol $_" } })', src)
        self.assertIn("foreach ($tn in @('full', 'traffic', 'dnsonly', 'off', 'yogadns', 'refresh') + @($protoTasks", src,
                      "users may start the protocol tasks without admin rights")
        self.assertIn('Trigger-Task "proto_$Value" 200', src)
        body = src[src.index("function Set-Protocol"):src.index("\nfunction ", src.index("function Set-Protocol") + 1)]
        self.assertIn("Assert-Admin", body)
        rollback = body[body.index("} catch {"):]
        self.assertLess(rollback.index("Set-Content -Path $ProtocolFile -Value $prev"), rollback.index("Apply-Mode $mode"),
                        "a choice that does not work here gives the previous one back")
        render = src[src.index("function Render-Config"):src.index("\nfunction ", src.index("function Render-Config") + 1)]
        self.assertIn("'__DEFAULT_PROTOCOL__'    = $(Resolve-Protocol (Get-ProtocolChoice) (Test-CdnParams $p) (Test-WgParams $p) ([bool][string]$p.anytls_host))", render)

    def test_resolve_protocol_in_powershell(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows PowerShell")
        pre = "$ProtocolChoices = @('auto', 'stealth', 'quantum-safe', 'vless-reality', 'hy2-std', 'tuic-v5', 'ss2022', 'hy2-sal', 'anytls', 'cdn-vmess', 'wg', 'wg-tcp')"
        res = _run_ps_function(self.PS1, "Resolve-Protocol",
                               "@((Resolve-Protocol 'stealth' $false), (Resolve-Protocol 'cdn-vmess' $false), "
                               "(Resolve-Protocol 'cdn-vmess' $true), (Resolve-Protocol 'Stealth' $false), (Resolve-Protocol 'x' $true), "
                               "(Resolve-Protocol 'anytls' $false $true $false), (Resolve-Protocol 'anytls' $false $true $true)) -join ','", pre)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(res.stdout.strip(), "stealth,quantum-safe,cdn-vmess,quantum-safe,quantum-safe,quantum-safe,anytls")

    def test_every_choice_passes_singbox_check(self) -> None:
        sb = _find_singbox()
        if not sb:
            _skip_unless_ci(self, "sing-box binary not found locally for schema check")
        portal = _load_mod("fortress_portal_f7f", ROOT / "server" / "fortress-portal.py")
        with tempfile.TemporaryDirectory() as td:
            for choice in portal.PROTOCOL_CHOICES:
                cfg = portal.build_singbox_client_config(CDN_PARAMS, "full", "direct", choice)
                path = pathlib.Path(td) / f"{choice}.json"
                path.write_text(json.dumps(cfg), encoding="utf-8")
                res = subprocess.run([sb, "check", "-c", str(path)], capture_output=True, text=True, timeout=60)
                self.assertEqual(res.returncode, 0, f"{choice}: {res.stderr}")


class WireGuardChoiceTests(unittest.TestCase):
    """WireGuard as a protocol choice inside Full and Traffic: sing-box's own WireGuard endpoint,
    over UDP (phones and Windows) or through the local wstunnel client (Windows)."""

    PS1 = ROOT / "client" / "windows" / "fortress.ps1"

    def _windows(self, params: dict, protocol: str) -> dict:
        return dict(ProtocolPickerTests._windows(ProtocolPickerTests(), params, protocol))

    def test_phone_profiles_offer_wireguard_but_never_send_it_unasked(self) -> None:
        portal = _load_mod("fortress_portal_wg1", ROOT / "server" / "fortress-portal.py")
        for mode in ("full", "traffic"):
            cfg = portal.build_singbox_client_config(MOCK_PARAMS, mode)
            (ep,) = cfg["endpoints"]
            self.assertEqual((ep["type"], ep["tag"], ep["address"]), ("wireguard", "wg", ["10.8.0.2/32"]), mode)
            (peer,) = ep["peers"]
            self.assertEqual((peer["address"], peer["port"], peer["allowed_ips"]), (MOCK_PARAMS["server_ipv4"], 51820, ["0.0.0.0/0"]))
            self.assertNotIn("persistent_keepalive_interval", peer, "nothing is sent while another protocol is in use")
            groups = {o["tag"]: o for o in cfg["outbounds"] if o["type"] in ("selector", "urltest")}
            self.assertIn("wg", groups["proxy"]["outbounds"])
            self.assertNotIn("wg", groups["auto"]["outbounds"], "picked by hand only")
            self.assertNotIn("wg", groups["stealth"]["outbounds"])
            self.assertEqual(portal.build_singbox_client_config(MOCK_PARAMS, mode, protocol="wg")["outbounds"][0]["default"], "wg")
            self.assertEqual(portal.build_singbox_client_config(MOCK_PARAMS, mode, protocol="wg-tcp")["outbounds"][0]["default"],
                             "quantum-safe", "phones have no wstunnel")
        nowg = {k: v for k, v in MOCK_PARAMS.items() if k != "wg_client_private_key"}
        cfg = portal.build_singbox_client_config(nowg, "full", protocol="wg")
        self.assertNotIn("endpoints", cfg)
        self.assertEqual(cfg["outbounds"][0]["default"], "quantum-safe", "no key: no WireGuard, and the choice falls back")

    def test_windows_profile_has_only_the_chosen_wireguard(self) -> None:
        for choice in ("auto", "vless-reality"):
            for label, cfg in self._windows(MOCK_PARAMS, choice).items():
                self.assertEqual(cfg["endpoints"], [], f"{label} {choice}")
                self.assertNotIn("wg", cfg["outbounds"][0]["outbounds"])
        for label, cfg in self._windows(MOCK_PARAMS, "wg").items():
            (ep,) = cfg["endpoints"]
            self.assertEqual((ep["tag"], ep["peers"][0]["address"]), ("wg", MOCK_PARAMS["server_ipv4"]), label)
            self.assertNotIn("bind_interface", ep)
            self.assertEqual(cfg["outbounds"][0]["default"], "wg")
            self.assertEqual(cfg["outbounds"][0]["outbounds"][-1], "wg")
        for label, cfg in self._windows(MOCK_PARAMS, "wg-tcp").items():
            (ep,) = cfg["endpoints"]
            self.assertEqual((ep["tag"], ep["peers"][0]["address"], ep["peers"][0]["port"]), ("wg-tcp", "127.0.0.1", 51820), label)
            self.assertEqual(ep["bind_interface"], "Loopback Pseudo-Interface 1",
                             "to the local wstunnel, not out of the interface auto_detect_interface picks (live finding)")
            self.assertEqual(cfg["outbounds"][0]["default"], "wg-tcp")
            # wstunnel's own TCP connection to the server leaves directly, never through the tunnel
            direct = [r for r in cfg["route"]["rules"] if r.get("outbound") == "direct" and "ip_cidr" in r]
            self.assertIn(f"{MOCK_PARAMS['server_ipv4']}/32", direct[0]["ip_cidr"], label)

    def test_every_wireguard_profile_passes_singbox_check(self) -> None:
        sb = _find_singbox()
        if not sb:
            _skip_unless_ci(self, "sing-box binary not found locally for schema check")
        portal = _load_mod("fortress_portal_wg3", ROOT / "server" / "fortress-portal.py")
        with tempfile.TemporaryDirectory() as td:
            cfgs = [(f"phone-{m}", portal.build_singbox_client_config(MOCK_PARAMS, m, protocol="wg")) for m in ("full", "traffic")]
            for choice in ("wg", "wg-tcp", "auto"):
                cfgs += [(f"{l}-{choice}".replace(" ", "-"), c) for l, c in self._windows(MOCK_PARAMS, choice).items()]
            for name, cfg in cfgs:
                if os.name != "nt":
                    for ep in cfg.get("endpoints", []):
                        ep.pop("bind_interface", None)   # the Windows interface name exists only there
                path = pathlib.Path(td) / f"{name}.json"
                path.write_text(json.dumps(cfg), encoding="utf-8")
                res = subprocess.run([sb, "check", "-c", str(path)], capture_output=True, text=True, timeout=60)
                self.assertEqual(res.returncode, 0, f"{name}: {res.stderr}")

    def test_windows_runs_wstunnel_only_for_wg_tcp(self) -> None:
        src = self.PS1.read_text(encoding="utf-8")

        def body(name: str) -> str:
            return src[src.index(f"function {name}"):src.index("\nfunction ", src.index(f"function {name}") + 1)]
        apply = body("Apply-Mode")
        self.assertLess(apply.index("Start-WstunnelService $p"), apply.index("Start-FortressCore   # B8"))
        self.assertIn("} else { Stop-WgTcpWstunnel }", apply, "another protocol stops the wstunnel Fortress started")
        for fn in ("Apply-Off", "Apply-DnsOnly"):
            self.assertIn("Stop-WgTcpWstunnel", body(fn), fn)
        stop = body("Stop-WgTcpWstunnel")
        self.assertIn("if (Test-Path $WsAutoFlag)", stop, "a wstunnel the user started with 'wstunnel on' is left alone")
        ws = body("Get-WstunnelArgs")
        self.assertIn("--tls-sni-override $domain --tls-verify-certificate wss://${ip}:$port", ws,
                      "by address: in Full mode a name lookup would need the tunnel it carries; certificate checked")
        self.assertIn("Restart-ServiceBounded $WsSvc", body("Repair-AutostartMode"))
        self.assertIn("'SovereignFortress KS - wstunnel client'; Program = \"$InstallDir\\wstunnel.exe\"; Core = $true",
                      body("Get-KillSwitchRuleSpecs"), "the kill switch lets wstunnel out")

    def test_endpoint_in_powershell_matches_python(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows PowerShell")
        sync = _load_mod("fortress_sync_wg5", ROOT / "tools" / "fortress_sync.py")
        base = {k: MOCK_PARAMS[k] for k in ("server_ipv4", "wg_client_private_key", "wg_server_public_key", "wg_client_ip")}
        pre = "function Get-LoopbackInterfaceName { 'Loopback Pseudo-Interface 1' }"
        for params in (base, {**base, "wg_preshared_key": "F" * 43 + "="}, {**base, "ipv6": True}):
            p = json.dumps(params)
            for tag in ("wg", "wg-tcp", "x"):
                with self.subTest(tag=tag, psk="wg_preshared_key" in params, ipv6="ipv6" in params):
                    res = _run_ps_functions(self.PS1, ["Format-WgEndpoint", "Test-WgParams"],
                                            f"Format-WgEndpoint (ConvertFrom-Json '{p}') '{tag}'", pre)
                    self.assertEqual(res.returncode, 0, res.stderr)
                    want = sync.wireguard_endpoint(params, tag)
                    self.assertEqual(json.loads(res.stdout) if res.stdout.strip() else None, want)


class WindowStatusApiTests(unittest.TestCase):
    """F8: sing-box's local status API, for the Fortress window, on Windows profiles only."""

    PS1 = ROOT / "client" / "windows" / "fortress.ps1"

    def test_windows_profiles_only_and_loopback(self) -> None:
        sync = _load_mod("fortress_sync_f8a", ROOT / "tools" / "fortress_sync.py")
        portal = _load_mod("fortress_portal_f8a", ROOT / "server" / "fortress-portal.py")
        with tempfile.TemporaryDirectory() as td:
            sync.render_configs_local(MOCK_PARAMS, pathlib.Path(td), clash_secret="cd" * 32)
            for m in ("full", "traffic"):
                txt = (pathlib.Path(td) / f"{m}.json").read_text(encoding="utf-8")
                api = json.loads(re.sub(r',\s*"__DNS_SERVER_ROUTES__"', "", txt.replace('"__DNS_PROCESSES__"', '"x.exe"')))["experimental"]["clash_api"]
                self.assertEqual(api, {"external_controller": "127.0.0.1:19190", "secret": "cd" * 32}, m)
            sync.render_configs_local(MOCK_PARAMS, pathlib.Path(td))
            txt = (pathlib.Path(td) / "full.json").read_text(encoding="utf-8")
            self.assertRegex(txt, r'"secret": "[0-9a-f]{32}"', "a throwaway secret, never an empty one")
        for m in ("full", "traffic"):
            self.assertNotIn("experimental", portal.build_singbox_client_config(MOCK_PARAMS, m), "phones use their own app")

    def test_secret_and_public_status(self) -> None:
        src = self.PS1.read_text(encoding="utf-8")
        self.assertIn("$ClashController = '127.0.0.1:19190'", src)
        sec = src[src.index("function Get-ClashSecret"):src.index("\nfunction ", src.index("function Get-ClashSecret") + 1)]
        self.assertIn("RandomNumberGenerator", sec)
        self.assertIn("'^[0-9a-f]{64}$'", sec)
        inst = src[src.index("function Install-Fortress"):src.index("\nfunction ", src.index("function Install-Fortress") + 1)]
        self.assertLess(inst.index("Lock-DirectoryAcl $UiDir"), inst.index("$null = Get-ClashSecret"),
                        "the folder is locked before the secret is written")
        self.assertIn("FileSystemAccessRule($curUser, 'ReadAndExecute'", inst)
        facts = src[src.index("function Get-PublicServerFacts"):src.index("\nfunction ", src.index("function Get-PublicServerFacts") + 1)]
        self.assertIn("$out = @{ server_ipv4 = ''; backup_route = $false }", facts, "only these two facts leave the parameters")
        for secret in ("password", "uuid", "private", "token", "secret"):
            self.assertNotIn(secret, facts.lower())


class FortressWindowTests(unittest.TestCase):
    """F8: the Fortress window, a small Python program that runs fortress.ps1's fixed commands
    (never with admin rights) and reads the public status file and the local status API."""

    APP = ROOT / "client" / "windows" / "fortress_app.py"

    def setUp(self) -> None:
        self.app = _load_mod("fortress_app_f8", self.APP)

    def test_commands_are_fixed(self) -> None:
        cmd = self.app.fortress_command("protocol", "stealth")
        self.assertEqual(cmd[:6], ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(self.app.PS1)])
        self.assertEqual(cmd[6:], ["protocol", "stealth"])
        self.assertEqual(self.app.fortress_command("dns-only")[6:], ["dns-only"])
        for bad in (("protocol", "x; rm"), ("protocol", ""), ("install", ""), ("full", "now"), ("killswitch", "off"), ("uninstall", "")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.app.fortress_command(*bad)
        portal = _load_mod("fortress_portal_f8w", ROOT / "server" / "fortress-portal.py")
        self.assertEqual(self.app.CHOICES, portal.WINDOWS_CHOICES)
        self.assertNotIn("RunAs", self.APP.read_text(encoding="utf-8"), "never asks for elevation")

    def test_status_api_secret_is_never_kept(self) -> None:
        # Live: every install makes a new secret, and a window opened before a reinstall kept the
        # old one, so every protocol showed "no answer". Read it fresh for every use.
        src = self.APP.read_text(encoding="utf-8")
        main = src[src.index("def main()"):]
        self.assertNotIn('state["secret"]', main)
        self.assertNotIn('"secret":', main)
        self.assertGreaterEqual(main.count("read_secret()"), 2, "refresh and the connection test read it fresh")

    def test_every_choice_is_explained_the_same_everywhere(self) -> None:
        portal = _load_mod("fortress_portal_f8h", ROOT / "server" / "fortress-portal.py")
        self.assertEqual(self.app.HELP, portal.PROTOCOL_HELP, "the window and the portal page say the same")
        self.assertEqual(set(self.app.HELP), set(self.app.CHOICES))
        page = portal.protocol_guide_html(True)
        for choice in self.app.CHOICES:
            self.assertIn(html.escape(portal.PROTOCOL_HELP[choice]), page)
        self.assertIn("WireGuard over TCP", page)
        self.assertNotIn("CloudFront", portal.protocol_guide_html(False), "no backup route text while it is off")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("#### Which protocol?", readme)

    def test_status_lines(self) -> None:
        self.assertIn("not installed", self.app.describe({}, "")[0][1])
        rows = dict(self.app.describe({"mode": "full", "kill_switch": "on", "protocol": "stealth", "backup_route": True,
                                       "error": ""}, "hy2-std"))
        self.assertEqual(rows, {"Mode": "Full", "Starts with Windows": "no (Off ends it)", "Kill switch": "on",
                                "Protocol choice": "Stealth (VLESS-Reality, then the backup route)",
                                "In use now": "Hysteria 2", "Protection": "Post-quantum + forward secrecy",
                                "Backup route": "on"})
        rows = dict(self.app.describe({"mode": "traffic", "protocol": "auto"}, "ss2022"))
        self.assertEqual(rows["Protection"], "One fixed key: no forward secrecy")
        self.assertEqual(set(self.app.PROTECTION), {*self.app.PROTOCOLS, *self.app.WIREGUARD}, "every protocol is rated")
        rows = dict(self.app.describe({"mode": "dns-only", "protocol": "auto", "error": "Switch failed",
                                       "startup_mode": "dns-only"}, ""))
        self.assertEqual((rows["Mode"], rows["Last problem"]), ("DNS only", "Switch failed"))
        self.assertEqual(rows["Starts with Windows"], "yes, DNS only")   # F9
        self.assertNotIn("In use now", rows)
        self.assertEqual(self.app.parse_trace("fl=1\nip=203.0.113.10\nts=1\n"), "203.0.113.10")

    def test_secret_and_controller_are_checked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            f = pathlib.Path(td) / "s.txt"
            f.write_text("ab" * 32 + "\n", encoding="utf-8")
            self.assertEqual(self.app.read_secret(f), "ab" * 32)
            f.write_text("not-a-secret", encoding="utf-8")
            self.assertEqual(self.app.read_secret(f), "")
            self.assertEqual(self.app.read_secret(pathlib.Path(td) / "missing"), "")
        self.assertEqual(self.app.controller({"clash_controller": "198.51.100.7:80"}), "127.0.0.1:19190", "loopback only")
        self.assertIsNone(self.app.api_get({}, "", "/proxies/proxy"), "no secret, no request")

    def test_status_api_through_a_fake_controller(self) -> None:
        import http.server

        seen = []
        secret = "cd" * 32

        class Api(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, self.headers.get("Authorization")))
                if self.headers.get("Authorization") != f"Bearer {secret}":
                    self.send_response(401); self.end_headers(); return
                body = {"/proxies/proxy": {"now": "stealth"}, "/proxies/stealth": {"now": "vless-reality"}}.get(
                    self.path.split("?")[0], {"delay": 87} if "/delay" in self.path else {})
                data = json.dumps(body).encode()
                self.send_response(200); self.send_header("Content-Length", str(len(data))); self.end_headers()
                self.wfile.write(data)

            def log_message(self, *a):
                return

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Api)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            st = {"clash_controller": f"127.0.0.1:{srv.server_address[1]}"}
            self.assertEqual(self.app.in_use(st, secret), "vless-reality", "inside stealth, its current member")
            self.assertEqual(self.app.delay_ms(st, secret, "hy2-std"), 87)
            self.assertIsNone(self.app.delay_ms(st, "ef" * 32, "hy2-std"), "a wrong secret gets nothing")
            with self.assertRaises(ValueError):
                self.app.delay_ms(st, secret, "../configs")
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertIn(("/proxies/proxy", f"Bearer {secret}"), seen)
        self.assertTrue(any(p.startswith("/proxies/hy2-std/delay?timeout=5000&url=") for p, _ in seen))

    def test_installed_with_a_shortcut_and_removed_again(self) -> None:
        src = (ROOT / "client" / "windows" / "fortress.ps1").read_text(encoding="utf-8")
        self.assertIn("'doh-providers.json', 'fortress_app.py')", src)
        self.assertIn('$AppShortcut     = "$env:ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Sovereign Fortress.lnk"', src)
        self.assertIn("Get-Command pythonw.exe", src)
        uninstall = src[src.index("function Uninstall-Fortress"):src.index("\nfunction ", src.index("function Uninstall-Fortress") + 1)]
        self.assertIn("Remove-Item -Path $AppShortcut", uninstall)
        self.assertIn('"fortress_app.py")', (ROOT / "tools" / "fortress_sync.py").read_text(encoding="utf-8"))


class CdnFallbackStateTests(_VaultStateCase):
    """F6 through init/deploy: switched on, kept, off again, rotated."""

    def features(self) -> list[str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.vault.cmd_features(self.vault.build_parser().parse_args(["features"]))
        return buf.getvalue().split()

    def test_on_kept_and_off(self) -> None:
        self.init("--pq-tcp", "false")   # the SNI router then runs for the backup route alone
        self.assertEqual(self.secrets().get("cdn_host", ""), "")
        path = self.secrets()["cdn_path"]
        self.assertEqual(self.features()[-3:-1], ["cdn=0", "nginx=0"])
        self.init("--cdn-host", CDN_HOST)   # no --apply-settings: nothing that works stops working
        self.assertEqual((self.secrets()["cdn_host"], self.secrets()["cdn_path"]), (CDN_HOST, path))
        self.assertEqual(self.features()[-3:-1], ["cdn=1", "nginx=1"])
        self.assertIn("example.duckdns.org 127.0.0.1:4444;", (self.ram / "nginx" / "nginx.conf").read_text(encoding="utf-8"))
        self.init()   # a later deploy without the variable keeps it
        self.assertEqual(self.secrets()["cdn_host"], CDN_HOST)
        sealed = self.vault.unseal_vault(self.PW, self.vault.VAULT_PATH)["secrets"]
        self.assertEqual((sealed["cdn_host"], sealed["cdn_path"]), (CDN_HOST, path), "survives a reboot")
        self.init("--cdn-host", "off")
        self.assertEqual(self.secrets()["cdn_host"], "")
        self.assertFalse((self.ram / "nginx" / "nginx.conf").exists())
        self.assertEqual(self.features()[-3:-1], ["cdn=0", "nginx=0"])

    def test_bad_hosts_stop_before_any_change(self) -> None:
        self.init()
        before = self.vault.VAULT_PATH.read_bytes()
        for bad in ("example.duckdns.org", "x.duckdns.org", "not a name"):
            with self.subTest(bad=bad):
                for cmd in ("preflight", "init"):
                    with self.assertRaises(SystemExit):
                        self.run_cmd(cmd, *self.SETTINGS, "--cdn-host", bad)
        self.assertEqual(self.vault.VAULT_PATH.read_bytes(), before)

    def test_rotating_tokens_renews_the_path(self) -> None:
        self.init("--cdn-host", CDN_HOST)
        first = self.secrets()["cdn_path"]
        self.run_cmd("rotate", "--protocol", "tokens", "--no-restart")
        self.assertNotEqual(self.secrets()["cdn_path"], first)
        self.assertRegex(self.secrets()["cdn_path"], r"^/[A-Za-z0-9_-]{24}$")
        sb = json.loads((self.ram / "sing-box.json").read_text(encoding="utf-8"))
        inbound = next(i for i in sb["inbounds"] if i["tag"] == "cdn-vmess-in")
        self.assertEqual(inbound["transport"]["path"], self.secrets()["cdn_path"])


class AnyTlsRouteTests(unittest.TestCase):
    """Post-quantum over TCP: AnyTLS on 443 under a random sub-name of the main name, behind the
    SNI router; the server accepts only X25519MLKEM768. "auto" and "quantum-safe" try it with the
    QUIC protocols, so a network that blocks UDP still gets a post-quantum route."""

    @staticmethod
    def _inbound(sb: dict) -> dict | None:
        return next((i for i in sb["inbounds"] if i["tag"] == "anytls-in"), None)

    def test_server_inbound_users_and_sni_route(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault, ram, sb = _render_server(td, "fortress_vault_at1")
            sec = json.loads((ram / "secrets.json").read_text(encoding="utf-8"))
            nginx = (ram / "nginx" / "nginx.conf").read_text(encoding="utf-8")
            tls = (ram / "tls").as_posix()
        self.assertRegex(sec["anytls_label"], r"^[a-z0-9]{16}$", "a random name nobody can guess")
        host = f"{sec['anytls_label']}.{MOCK_PARAMS['domain']}"
        inbound = self._inbound(sb)
        self.assertEqual((inbound["type"], inbound["listen"], inbound["listen_port"]), ("anytls", "127.0.0.1", 4445))
        self.assertEqual(inbound["tls"], {"enabled": True, "server_name": host, "min_version": "1.3",
                                          "curve_preferences": ["X25519MLKEM768"],
                                          "certificate_path": f"{tls}/fullchain.pem", "key_path": f"{tls}/privkey.pem"})
        want = {n: lg["anytls_password"] for n, lg in vault.vpn_users(sec)}
        self.assertEqual({u["name"]: u["password"] for u in inbound["users"]}, want, "every device and its -traffic twin")
        self.assertEqual(sorted(want), ["pc", "pc-traffic", "phone", "phone-traffic"])
        self.assertEqual(len(set(want.values())), 4, "each login its own password")
        self.assertEqual(PublicDnsTests._vless(sb), ("127.0.0.1", 4443), "nginx owns 443")
        body = "\n".join(ln for ln in nginx.splitlines() if not ln.lstrip().startswith("#"))
        self.assertIn(f"        {host} 127.0.0.1:4445;\n        default 127.0.0.1:4443;", body)
        p = vault.client_params(sec, "phone")
        self.assertEqual((p["anytls_host"], p["anytls_password"]), (host, sec["device_logins"]["phone"]["anytls_password"]))
        self.assertEqual(p["traffic_login"]["anytls_password"], sec["device_logins"]["phone"]["traffic"]["anytls_password"])

    def test_off_when_switched_off(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            vault, ram, sb = _render_server(td, "fortress_vault_at2", {**MOCK_PARAMS, "pq_tcp": False})
            sec = json.loads((ram / "secrets.json").read_text(encoding="utf-8"))
            self.assertFalse((ram / "nginx" / "nginx.conf").exists())
        self.assertIsNone(self._inbound(sb))
        self.assertEqual(vault.client_params(sec)["anytls_host"], "", "no route reaches clients while it is off")
        self.assertRegex(sec["anytls_label"], r"^[a-z0-9]{16}$", "ready before it is switched on")
        with self.assertRaises(SystemExit):
            vault.validate_feature_settings({"pq_tcp": "maybe"})

    def test_older_secrets_are_upgraded(self) -> None:
        vault = _vault_module(pathlib.Path(tempfile.gettempdir()) / "unused", "fortress_vault_at3")
        sec = {**MOCK_PARAMS, "devices": {"pc": "pc-0123456789abcdef", "phone": "phone-0123456789abcdef"}}
        vault.ensure_device_logins(sec)
        for lg in sec["device_logins"].values():   # logins made before AnyTLS
            lg.pop("anytls_password")
            lg["traffic"].pop("anytls_password")
        old = json.loads(json.dumps(sec["device_logins"]))
        _quiet(vault.upgrade_secrets, sec)
        self.assertRegex(sec["anytls_label"], r"^[a-z0-9]{16}$")
        self.assertRegex(sec["anytls_password"], r"^[A-Za-z0-9_-]{32}$")
        for name, lg in sec["device_logins"].items():
            for login in (lg, lg["traffic"]):
                self.assertRegex(login["anytls_password"], r"^[A-Za-z0-9_-]{32}$", name)
            self.assertEqual({k: v for k, v in lg.items() if k not in ("anytls_password", "traffic")},
                             {k: v for k, v in old[name].items() if k != "traffic"}, f"{name}: nothing else changes")
        label = sec["anytls_label"]
        _quiet(vault.upgrade_secrets, sec)
        self.assertEqual(sec["anytls_label"], label, "kept on every later deploy")
        # Rotation renews every AnyTLS password; "tokens" renews the name.
        before = json.loads(json.dumps(sec["device_logins"]))
        vault.rotate_device_logins(sec, "anytls")
        for name, lg in sec["device_logins"].items():
            self.assertNotEqual(lg["anytls_password"], before[name]["anytls_password"], name)
            self.assertNotEqual(lg["traffic"]["anytls_password"], before[name]["traffic"]["anytls_password"], name)
            self.assertEqual(lg["uuid"], before[name]["uuid"])
        self.assertIn("anytls", vault.ROTATION_GROUPS)
        self.assertRegex(vault.ROTATION_GROUPS["tokens"]()["anytls_label"], r"^[a-z0-9]{16}$")

    def test_client_profiles_everywhere(self) -> None:
        portal = _load_mod("fortress_portal_at4", ROOT / "server" / "fortress-portal.py")
        sync = _load_mod("fortress_sync_at4", ROOT / "tools" / "fortress_sync.py")
        want = {"type": "anytls", "tag": "anytls", "server": MOCK_PARAMS["server_ipv4"], "server_port": 443,
                "password": ANYTLS_PARAMS["anytls_password"],
                "tls": {"enabled": True, "server_name": ANYTLS_HOST, "min_version": "1.3"}}
        self.assertEqual(portal.anytls_outbound(ANYTLS_PARAMS), want)
        self.assertEqual(sync.anytls_outbound(ANYTLS_PARAMS), want)
        self.assertIsNone(portal.anytls_outbound(MOCK_PARAMS))
        cfgs = [(f"portal {m}", portal.build_singbox_client_config(ANYTLS_PARAMS, m)) for m in ("full", "traffic")]
        cfgs += ProtocolPickerTests._windows(self, ANYTLS_PARAMS, "anytls")
        for label, cfg in cfgs:
            self.assertEqual(next(o for o in cfg["outbounds"] if o["tag"] == "anytls"), want, label)
        for label, cfg in ProtocolPickerTests._windows(self, MOCK_PARAMS, "anytls"):
            self.assertNotIn("anytls", json.dumps(cfg), f"{label}: no route the server does not have")
            self.assertEqual(next(o for o in cfg["outbounds"] if o["tag"] == "proxy")["default"], "quantum-safe", label)
        for bad in ({"anytls_host": "short.example-portal.duckdns.org"}, {"anytls_host": ANYTLS_HOST + '"'},
                    {"anytls_password": "short"}, {"anytls_password": 'x' * 20 + '"'}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    portal.anytls_outbound({**ANYTLS_PARAMS, **bad})
                with self.assertRaises(sync.ConfigError):
                    sync.anytls_outbound({**ANYTLS_PARAMS, **bad})
        uri = [u for u in portal.build_uris(ANYTLS_PARAMS) if u.startswith("anytls://")]
        self.assertEqual(uri, [f"anytls://{ANYTLS_PARAMS['anytls_password']}@{MOCK_PARAMS['server_ipv4']}:443/"
                               f"?sni={ANYTLS_HOST}#Fortress-AnyTLS"])
        self.assertEqual(portal.effective_protocol("anytls", False, True, False), "quantum-safe")

    def test_powershell_renderer_matches(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows PowerShell")
        ps1 = ROOT / "client" / "windows" / "fortress.ps1"
        sync = _load_mod("fortress_sync_at5", ROOT / "tools" / "fortress_sync.py")

        def obj(**kw) -> str:
            v = {"anytls_host": ANYTLS_HOST, "anytls_password": ANYTLS_PARAMS["anytls_password"],
                 "server_ipv4": MOCK_PARAMS["server_ipv4"], **kw}
            return "([pscustomobject]@{" + "; ".join(f"{k}='{x}'" for k, x in v.items()) + "})"

        res = _run_ps_function(ps1, "Format-AnyTlsOutbound", f"Format-AnyTlsOutbound {obj()}")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads(res.stdout), sync.anytls_outbound(ANYTLS_PARAMS))
        res = _run_ps_function(ps1, "Format-AnyTlsOutbound", "'[' + (Format-AnyTlsOutbound " + obj(anytls_host="") + ") + ']'")
        self.assertEqual(res.stdout.strip(), "[]", "off: nothing to splice")
        for bad in ({"anytls_host": "ABCDEF0123456789.example.org"}, {"anytls_host": ANYTLS_HOST + '\\"'},
                    {"anytls_password": "short"}, {"anytls_password": "x" * 20 + '\\"'}, {"server_ipv4": "a.b"}):
            with self.subTest(bad=bad):
                res = _run_ps_function(ps1, "Format-AnyTlsOutbound", f"Format-AnyTlsOutbound {obj(**bad)}")
                self.assertNotEqual(res.returncode, 0, f"{bad}: {res.stdout}")
        src = ps1.read_text(encoding="utf-8")
        body = src[src.index("function Render-Config"):]
        self.assertLess(body.index("-NotePropertyValue $p.traffic_login.$k"), body.index("Format-AnyTlsOutbound $p"),
                        "the tunnel variant's password is in place first")
        self.assertIn("foreach ($k in @('uuid', 'hy2_password', 'tuic_password', 'anytls_password', 'ss2022_password'))", body)

    def test_window_shows_the_protocol_inside_a_group(self) -> None:
        app = _load_mod("fortress_app_at6", ROOT / "client" / "windows" / "fortress_app.py")
        portal = _load_mod("fortress_portal_at6", ROOT / "server" / "fortress-portal.py")
        now = {"/proxies/proxy": "auto", "/proxies/auto": "pq-fastest", "/proxies/pq-fastest": "anytls"}
        app.api_get = lambda st, secret, path, timeout: {"now": now[path]} if path in now else None
        self.assertEqual(app.in_use({}, "ab" * 32), "anytls")
        now.update({"/proxies/proxy": "quantum-safe", "/proxies/quantum-safe": "wg"})
        self.assertEqual(app.in_use({}, "ab" * 32), "wg")
        now["/proxies/proxy"] = "hy2-sal"
        self.assertEqual(app.in_use({}, "ab" * 32), "hy2-sal")
        self.assertIn("anytls", app.PROTOCOLS)
        self.assertEqual(app.HELP["anytls"], portal.PROTOCOL_HELP["anytls"])
        self.assertEqual(app.HELP["quantum-safe"], portal.PROTOCOL_HELP["quantum-safe"])
        self.assertTrue(app.PROTECTION["anytls"].startswith("Post-quantum"))

    def test_certificate_covers_the_random_name(self) -> None:
        acme = (ROOT / "server" / "acme-duckdns.sh").read_text(encoding="utf-8")
        self.assertIn('order "$DOMAIN" "" "$DOMAIN" "*.${DOMAIN}"', acme, "one order: the main name and every sub-name")
        order = acme[acme.index("order() {"):]
        self.assertIn("lacks_names", order, "a certificate without the new name is ordered again at once")
        self.assertIn("--renew-force", order)

    def test_end_to_end_only_post_quantum_gets_in(self) -> None:
        import http.server
        import ssl
        import urllib.request

        sb = _find_singbox()
        if not sb:
            _skip_unless_ci(self, "sing-box binary not found locally")

        def free_port() -> int:
            with socket.socket() as s:
                s.bind(("127.0.0.1", 0))
                return s.getsockname()[1]

        class Page(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "14")
                self.end_headers()
                self.wfile.write(b"through-anytls")

            def log_message(self, *a):
                return

        portal = _load_mod("fortress_portal_at7", ROOT / "server" / "fortress-portal.py")
        with tempfile.TemporaryDirectory() as td:
            tdp = pathlib.Path(td)
            vault, ram, srv = _render_server(td, "fortress_vault_at7")
            sec = json.loads((ram / "secrets.json").read_text(encoding="utf-8"))
            host = vault.anytls_host(sec)
            (tdp / "own").mkdir()
            cert, key = _make_test_cert(tdp / "own", (host,))
            port = free_port()
            inbound = {**self._inbound(srv), "listen_port": port}
            inbound["tls"] = {**inbound["tls"], "certificate_path": str(cert), "key_path": str(key)}
            server_cfg = {"log": {"level": "error"}, "inbounds": [inbound], "outbounds": [{"type": "direct", "tag": "direct"}]}
            web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Page)
            threading.Thread(target=web.serve_forever, daemon=True).start()
            mixed = free_port()
            out = portal.anytls_outbound(vault.client_params(sec, "phone"))
            out = {**out, "server": "127.0.0.1", "server_port": port, "tls": {**out["tls"], "certificate_path": str(cert)}}

            def client(o: dict) -> dict:
                return {"log": {"level": "error"},
                        "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": mixed}],
                        "outbounds": [o], "route": {"final": "anytls"}}

            opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{mixed}"}))
            url = f"http://127.0.0.1:{web.server_address[1]}/"
            procs: list = []

            def start_client(o: dict) -> None:
                if len(procs) > 1:
                    procs[1].terminate()
                    procs[1].wait(timeout=5)
                    procs.pop()
                (tdp / "client.json").write_text(json.dumps(client(o)), encoding="utf-8")
                procs.append(subprocess.Popen([sb, "run", "-c", str(tdp / "client.json")], stdout=subprocess.DEVNULL,
                                              stderr=subprocess.DEVNULL))
                time.sleep(1.5)
                # A refusal later must come from the server, not from a client that never ran.
                self.assertIsNone(procs[-1].poll(), "the test client exited at once (config refused?)")

            try:
                (tdp / "server.json").write_text(json.dumps(server_cfg), encoding="utf-8")
                procs.append(subprocess.Popen([sb, "run", "-c", str(tdp / "server.json")], stdout=subprocess.DEVNULL,
                                              stderr=subprocess.DEVNULL))
                start_client(out)
                body = b""
                for _ in range(5):
                    try:
                        with opener.open(url, timeout=10) as r:
                            body = r.read()
                        break
                    except OSError:
                        time.sleep(1)
                self.assertEqual(body, b"through-anytls", "a sing-box client gets in (it offers X25519MLKEM768)")
                # A classical TLS client (no ML-KEM) is refused in the handshake (an alert or a reset).
                ctx = ssl.create_default_context(cafile=str(cert))
                # Python on OpenSSL 3.5+ offers ML-KEM by default; keep this client classical.
                ctx.set_ecdh_curve("prime256v1")
                with self.assertRaises(OSError):
                    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                        ctx.wrap_socket(raw, server_hostname=host).close()
                # The live checker's own probes (tests/verify_live.py) see the same.
                sys.path.insert(0, str(ROOT / "tests"))
                try:
                    import verify_live
                finally:
                    sys.path.pop(0)
                self.assertEqual(verify_live.tls13_group("127.0.0.1", port, host), "X25519MLKEM768")
                try:
                    got = verify_live.tls13_group("127.0.0.1", port, host, post_quantum=False)
                except OSError:
                    got = "no answer"
                self.assertIn(got, ("alert", "no answer"))
                for bad in ({**out, "tls": {**out["tls"], "curve_preferences": ["X25519"]}},   # classical only
                            {**out, "password": "x" * 32}):                                     # not a registered device
                    with self.subTest(bad=bad.get("password") == out["password"]):
                        start_client(bad)
                        with self.assertRaises(OSError):
                            with opener.open(url, timeout=8) as r:
                                r.read()
            finally:
                for p in procs:
                    p.terminate()
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        p.wait(timeout=5)
                web.shutdown()
                web.server_close()

    def test_rendered_profiles_pass_singbox_check(self) -> None:
        sb = _find_singbox()
        if not sb:
            _skip_unless_ci(self, "sing-box binary not found locally for schema check")
        portal = _load_mod("fortress_portal_at8", ROOT / "server" / "fortress-portal.py")
        cfgs = [(f"portal {m} {c}", portal.build_singbox_client_config(ANYTLS_PARAMS, m, "direct", c))
                for m in ("full", "traffic") for c in ("auto", "quantum-safe", "anytls")]
        for c in ("auto", "quantum-safe", "anytls"):
            cfgs += [(f"{l} {c}", cfg) for l, cfg in ProtocolPickerTests._windows(self, ANYTLS_PARAMS, c)]
        with tempfile.TemporaryDirectory() as td:
            for i, (label, cfg) in enumerate(cfgs):
                path = pathlib.Path(td) / f"c{i}.json"
                path.write_text(json.dumps(cfg), encoding="utf-8")
                res = subprocess.run([sb, "check", "-c", str(path)], capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, f"{label}: {res.stdout}{res.stderr}")


class PqRequiredTests(unittest.TestCase):
    """Post-quantum required where only our own apps connect: the QUIC protocols refuse a client
    without X25519MLKEM768 (pq_quic_only, default on), and SSH can be made post-quantum only
    (ssh_pq_only, default off, fail-safe)."""

    QUIC = ("hy2-std-in", "hy2-sal-in", "tuic-in")

    def test_quic_inbounds_require_ml_kem_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, _, sb = _render_server(td, "fortress_vault_pq1")
        for tag in self.QUIC:
            inbound = next(i for i in sb["inbounds"] if i["tag"] == tag)
            self.assertEqual(inbound["tls"]["curve_preferences"], ["X25519MLKEM768"], tag)
        for i in sb["inbounds"]:
            if i["tag"] not in (*self.QUIC, "anytls-in"):
                self.assertNotIn("curve_preferences", json.dumps(i), f"{i['tag']}: unchanged")
        with tempfile.TemporaryDirectory() as td:
            vault, _, sb = _render_server(td, "fortress_vault_pq2", {**MOCK_PARAMS, "pq_quic_only": False})
        for tag in self.QUIC:
            self.assertNotIn("curve_preferences", next(i for i in sb["inbounds"] if i["tag"] == tag)["tls"], tag)
        with self.assertRaises(SystemExit):
            vault.validate_feature_settings({"pq_quic_only": "maybe"})
        with self.assertRaises(SystemExit):
            vault.validate_feature_settings({"ssh_pq_only": "yes please"})

    def test_deploy_passes_the_settings_and_guards_ssh(self) -> None:
        import tomllib

        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        self.assertIn('--pq-quic-only "${FORTRESS_PQ_QUIC_ONLY:-}" --ssh-pq-only "${FORTRESS_SSH_PQ_ONLY:-}"', deploy)
        self.assertIn("SSH_PQ=0; feature ssh_pq_only && SSH_PQ=1", deploy)
        ssh = deploy[deploy.index("SSH_PQ_DROPIN="):deploy.index('echo "=== DEPLOY COMPLETE ==="')]
        self.assertIn('KEX="mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com"', ssh)
        self.assertIn("grep -x mlkem768x25519-sha256 >/dev/null", ssh, "skipped where OpenSSH lacks ML-KEM; no -q (SIGPIPE)")
        # Tested before the reload; a refused setting is removed; switching off removes it again.
        self.assertLess(ssh.index("if sshd -t"), ssh.index("ssh_reload\n"))
        self.assertIn('rm -f "$SSH_PQ_DROPIN"\n      echo "WARNING: sshd refused', ssh)
        self.assertIn('elif [[ -f "$SSH_PQ_DROPIN" ]]; then\n  rm -f "$SSH_PQ_DROPIN"', ssh)
        self.assertIn("try-reload-or-restart", ssh, "a reload never ends open sessions")
        server = tomllib.loads((ROOT / "fortress.example.toml").read_text(encoding="utf-8"))["server"]
        self.assertEqual((server["pq_quic_only"], server["ssh_pq_only"], server["portal_pq_only"]), (True, False, True))

    def test_deploy_guards_the_portal_setting(self) -> None:
        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        self.assertIn('--portal-pq-only "${FORTRESS_PORTAL_PQ_ONLY:-}"', deploy)
        self.assertIn("PORTAL_PQ=0; feature portal_pq_only && PORTAL_PQ=1", deploy)
        # Written before the portal starts, only where OpenSSL has ML-KEM (3.5+).
        setup = deploy[deploy.index("PORTAL_PQ_DROPIN="):]
        self.assertLess(setup.index('Environment=OPENSSL_CONF=%s'), setup.index("systemctl daemon-reload"))
        self.assertIn("ssl.OPENSSL_VERSION_INFO < (3, 5)", setup[:setup.index("systemctl daemon-reload")])
        self.assertLess(deploy.index("PORTAL_PQ_DROPIN="), deploy.index('for u in "${SERVICES[@]}"'))
        # After the start: a real post-quantum handshake, or the setting is undone.
        check = deploy[deploy.index("portal_hs()"):deploy.index('echo "=== DEPLOY COMPLETE ==="')]
        self.assertIn("portal_hs X25519MLKEM768", check)
        undo = check[check.index("if (( ! PORTAL_PQ_OK ))"):check.index("elif portal_hs X25519")]
        for step in ('rm -f "$PORTAL_PQ_DROPIN"', "systemctl daemon-reload", "systemctl restart fortress-portal.service"):
            self.assertIn(step, undo)

    def test_portal_openssl_conf_refuses_other_groups(self) -> None:
        """The OPENSSL_CONF deploy.sh gives the portal really limits Python's TLS groups. This
        machine's OpenSSL may lack ML-KEM, so the same file is tried with P-256 alone: a client
        that offers only X25519 is then refused, and accepted without the file."""
        deploy = (ROOT / "server" / "deploy.sh").read_text(encoding="utf-8")
        cnf = re.search(r"cat >\"\$PORTAL_PQ_CNF\" <<'EOF'\n(.*?)\nEOF\n", deploy, re.S).group(1)
        self.assertIn("Groups = X25519MLKEM768", cnf)
        sys.path.insert(0, str(ROOT / "tests"))
        try:
            import verify_live
        finally:
            sys.path.pop(0)
        with tempfile.TemporaryDirectory() as td:
            tdp = pathlib.Path(td)
            _, ram, _ = _render_server(td, "fortress_vault_pqportal")
            (tdp / "p256.cnf").write_text(cnf.replace("X25519MLKEM768", "P-256"), encoding="utf-8")
            (tdp / "serve.py").write_text(
                "import importlib.util, http.server, pathlib, sys\n"
                "spec = importlib.util.spec_from_file_location('portal', sys.argv[1])\n"
                "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)\n"
                "tls = pathlib.Path(sys.argv[3])\n"
                "s = m.make_tls_server(int(sys.argv[2]), http.server.BaseHTTPRequestHandler, '127.0.0.1',"
                " tls / 'fullchain.pem', tls / 'privkey.pem')\n"
                "print('ready', flush=True)\n"
                "s.serve_forever()\n", encoding="utf-8")

            def group(conf: str | None) -> str:
                with socket.socket() as s:
                    s.bind(("127.0.0.1", 0))
                    port = s.getsockname()[1]
                env = {k: v for k, v in os.environ.items() if k != "OPENSSL_CONF"}
                if conf:
                    env["OPENSSL_CONF"] = conf
                p = subprocess.Popen([sys.executable, str(tdp / "serve.py"), str(ROOT / "server" / "fortress-portal.py"),
                                      str(port), str(ram / "tls")], env=env, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
                try:
                    self.assertEqual(p.stdout.readline().strip(), "ready")
                    for _ in range(20):
                        try:
                            return verify_live.tls13_group("127.0.0.1", port, "example.com", post_quantum=False)
                        except ConnectionRefusedError:
                            time.sleep(0.25)
                    return "no listener"
                finally:
                    p.terminate()
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        p.wait(timeout=5)
                    p.stdout.close()

            self.assertEqual(group(None), "X25519", "without the file a classical client gets in")
            self.assertEqual(group(str(tdp / "p256.cnf")), "alert", "with it, only the listed group is accepted")

    def test_end_to_end_quic_refuses_classical_clients(self) -> None:
        import http.server
        import urllib.request

        sb = _find_singbox()
        if not sb:
            _skip_unless_ci(self, "sing-box binary not found locally")

        def free_port(kind: int = socket.SOCK_STREAM) -> int:
            with socket.socket(socket.AF_INET, kind) as s:
                s.bind(("127.0.0.1", 0))
                return s.getsockname()[1]

        class Page(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Length", "12")
                self.end_headers()
                self.wfile.write(b"through-quic")

            def log_message(self, *a):
                return

        portal = _load_mod("fortress_portal_pq3", ROOT / "server" / "fortress-portal.py")
        with tempfile.TemporaryDirectory() as td:
            tdp = pathlib.Path(td)
            vault, ram, srv = _render_server(td, "fortress_vault_pq3")
            sec = json.loads((ram / "secrets.json").read_text(encoding="utf-8"))
            cert = str(ram / "tls" / "fullchain.pem")
            ports = {tag: free_port(socket.SOCK_DGRAM) for tag in self.QUIC}
            inbounds = [{**i, "listen": "127.0.0.1", "listen_port": ports[i["tag"]]} for i in srv["inbounds"] if i["tag"] in ports]
            (tdp / "server.json").write_text(json.dumps({"log": {"level": "error"}, "inbounds": inbounds,
                                                          "outbounds": [{"type": "direct", "tag": "direct"}]}), encoding="utf-8")
            cfg = portal.build_singbox_client_config(vault.client_params(sec, "phone"), "full")
            outs = {o["tag"]: o for o in cfg["outbounds"]}
            web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Page)
            threading.Thread(target=web.serve_forever, daemon=True).start()
            url = f"http://127.0.0.1:{web.server_address[1]}/"
            procs: list = []

            def fetch(out: dict) -> bytes:
                mixed = free_port()
                (tdp / "client.json").write_text(json.dumps({
                    "log": {"level": "error"},
                    "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": mixed}],
                    "outbounds": [out], "route": {"final": out["tag"]}}), encoding="utf-8")
                p = subprocess.Popen([sb, "run", "-c", str(tdp / "client.json")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    time.sleep(1.5)
                    # A refused connection must come from the server, not from a client that never ran.
                    self.assertIsNone(p.poll(), "the test client exited at once (config refused?)")
                    socket.create_connection(("127.0.0.1", mixed), timeout=3).close()
                    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{mixed}"}))
                    for _ in range(3):
                        try:
                            with opener.open(url, timeout=6) as r:
                                return r.read()
                        except OSError:
                            time.sleep(1)
                    return b""
                finally:
                    p.terminate()
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        p.wait(timeout=5)

            try:
                procs.append(subprocess.Popen([sb, "run", "-c", str(tdp / "server.json")],
                                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
                time.sleep(1.5)
                sys.path.insert(0, str(ROOT / "tests"))
                try:
                    from quic_kex_probe import QuicKexRelay
                finally:
                    sys.path.pop(0)
                for out_tag, in_tag in (("hy2-std", "hy2-std-in"), ("hy2-sal", "hy2-sal-in"), ("tuic-v5", "tuic-in")):
                    relay = QuicKexRelay(("127.0.0.1", ports[in_tag])).start()
                    out = {**outs[out_tag], "server": "127.0.0.1", "server_port": relay.port}
                    out["tls"] = {**out["tls"], "certificate_path": cert}
                    with self.subTest(protocol=out_tag):
                        try:
                            self.assertEqual(fetch(out), b"through-quic", f"{out_tag}: the profile's client gets in")
                        finally:
                            relay.stop()
                        if out_tag != "hy2-sal":   # Salamander scrambles the packets: nothing to read
                            # Read on the wire: the profile's client and the server agree on ML-KEM.
                            self.assertEqual((relay.client_groups[:1], relay.server_group), (["X25519MLKEM768"], "X25519MLKEM768"))
                        if out_tag == "tuic-v5":
                            # sing-box 1.14's Hysteria 2 server ignores X25519MLKEM768 in curve_preferences
                            # (measured), so only TUIC can refuse an old client that offers X25519 alone.
                            out = {**out, "server_port": ports[in_tag]}
                            classical = {**out, "tls": {**out["tls"], "curve_preferences": ["X25519"]}}
                            self.assertEqual(fetch(classical), b"", f"{out_tag}: a classical-only client is refused")
            finally:
                for p in procs:
                    p.terminate()
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        p.wait(timeout=5)
                web.shutdown()
                web.server_close()


class PqRequiredStateTests(_VaultStateCase):
    """The settings through init/deploy: defaults, switched, kept."""

    def features(self) -> list[str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.vault.cmd_features(self.vault.build_parser().parse_args(["features"]))
        return buf.getvalue().split()

    def test_defaults_switch_and_keep(self) -> None:
        self.init()
        self.assertIn("ssh_pq_only=0", self.features())
        self.assertIn("portal_pq_only=1", self.features())
        quic = lambda: [i["tls"].get("curve_preferences") for i in json.loads(  # noqa: E731
            (self.ram / "sing-box.json").read_text(encoding="utf-8"))["inbounds"] if i["type"] in ("hysteria2", "tuic")]
        self.assertEqual(quic(), [["X25519MLKEM768"]] * 3)
        self.init("--ssh-pq-only", "true")
        self.assertIn("ssh_pq_only=1", self.features())
        self.init()
        self.assertIn("ssh_pq_only=1", self.features(), "kept by a later deploy without the variable")
        self.init("--pq-quic-only", "false")
        self.assertEqual(quic(), [None] * 3)
        self.init("--ssh-pq-only", "false")
        self.assertIn("ssh_pq_only=0", self.features())
        self.init("--portal-pq-only", "false")
        self.assertIn("portal_pq_only=0", self.features())
        self.init()
        self.assertIn("portal_pq_only=0", self.features(), "kept")


class AnyTlsStateTests(_VaultStateCase):
    """The post-quantum TCP route through init/deploy: on by default, off and on again, rotated."""

    def features(self) -> list[str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.vault.cmd_features(self.vault.build_parser().parse_args(["features"]))
        return buf.getvalue().split()

    def test_on_by_default_off_and_rotated(self) -> None:
        self.init()
        self.assertIn("anytls=1", self.features())
        self.assertIn("nginx=1", self.features())
        label = self.secrets()["anytls_label"]
        self.assertIn(f"{label}.{self.secrets()['domain']} 127.0.0.1:4445;",
                      (self.ram / "nginx" / "nginx.conf").read_text(encoding="utf-8"))
        self.init()
        self.assertEqual(self.secrets()["anytls_label"], label, "kept across deploys")
        self.run_cmd("rotate", "--protocol", "tokens", "--no-restart")
        self.assertNotEqual(self.secrets()["anytls_label"], label, "a new name with the other tokens")
        first = {n: lg["anytls_password"] for n, lg in self.secrets()["device_logins"].items()}
        self.run_cmd("rotate", "--protocol", "anytls", "--no-restart")
        for n, lg in self.secrets()["device_logins"].items():
            self.assertNotEqual(lg["anytls_password"], first[n], n)
        self.init("--pq-tcp", "false")
        self.assertIn("anytls=0", self.features())
        self.assertIsNone(next((i for i in json.loads((self.ram / "sing-box.json").read_text(encoding="utf-8"))["inbounds"]
                                if i["tag"] == "anytls-in"), None))


class ShippedSettingsTests(unittest.TestCase):
    """Settings that only the verification checker caught when mutated (P2, 2026-12-08)."""

    def setUp(self) -> None:
        self.win = json.loads((ROOT / "client" / "windows" / "full.template.json").read_text(encoding="utf-8"))
        portal = _load_mod("fortress_portal_shipped", ROOT / "server" / "fortress-portal.py")
        self.phone = portal.build_singbox_client_config(MOCK_PARAMS, "full")
        self.srv = json.loads((ROOT / "server" / "sing-box.server.template.json").read_text(encoding="utf-8"))
        self.agh = (ROOT / "server" / "AdGuardHome.template.yaml").read_text(encoding="utf-8")

    @staticmethod
    def _tls_blocks(node):
        if isinstance(node, dict):
            if isinstance(node.get("tls"), dict):
                yield node.get("tag", "?"), node["tls"]
            for v in node.values():
                yield from ShippedSettingsTests._tls_blocks(v)
        elif isinstance(node, list):
            for v in node:
                yield from ShippedSettingsTests._tls_blocks(v)

    def test_full_mode_tun_uses_strict_route(self) -> None:
        for name, cfg in (("windows", self.win), ("phone", self.phone)):
            tun = next(i for i in cfg["inbounds"] if i.get("type") == "tun")
            self.assertIs(tun.get("strict_route"), True, name)

    def test_no_client_tls_skips_certificate_checks(self) -> None:
        for name, cfg in (("windows", self.win), ("phone", self.phone)):
            for tag, tls in self._tls_blocks(cfg):
                self.assertFalse(tls.get("insecure", False), f"{name} {tag}")

    def test_ss2022_client_port_matches_server(self) -> None:
        port = next(i["listen_port"] for i in self.srv["inbounds"] if i.get("type") == "shadowsocks")
        for name, cfg in (("windows", self.win), ("phone", self.phone)):
            ss = [o for o in cfg["outbounds"] if isinstance(o, dict) and o.get("type") == "shadowsocks"]
            self.assertTrue(ss, name)
            for o in ss:
                self.assertEqual(o["server_port"], port, name)

    def test_server_logs_off(self) -> None:
        self.assertIs(self.srv["log"].get("disabled"), True, "sing-box server log")
        ql = re.search(r"^querylog:\n((?:[ \t]+.*\n)+)", self.agh, re.M)
        self.assertIsNotNone(ql)
        self.assertRegex(ql.group(1), r"(?m)^\s+enabled: false$", "AdGuard query log")
        self.assertRegex(ql.group(1), r"(?m)^\s+file_enabled: false$", "AdGuard query log file")

    def test_adguard_fallback_and_bootstrap_are_encrypted(self) -> None:
        for key in ("fallback_dns", "bootstrap_dns"):
            m = re.search(rf"^\s*{key}:\n((?:\s+- .*\n)+)", self.agh, re.M)
            self.assertIsNotNone(m, key)
            for item in re.findall(r"- (\S+)", m.group(1)):
                self.assertRegex(item, r"^(https|tls|quic)://", f"{key}: {item}")


class ExecutableBitTests(unittest.TestCase):
    """P4 staging (2026-12-09): a fresh clone ran `sudo ./deploy.sh` (README) into "Permission denied":
    every server script was stored as 100644, and deploy.sh runs check-reality-target.sh directly.
    The live VPS never showed it because the helper set the modes on upload."""

    def test_scripts_with_a_shebang_are_executable_in_git(self) -> None:
        if shutil.which("git") is None or not (ROOT / ".git").exists():
            self.skipTest("needs a git checkout")
        out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-s"], capture_output=True, text=True, check=True).stdout
        wrong = []
        for line in out.splitlines():
            mode, _, rest = line.partition(" ")
            path = rest.split("\t", 1)[1]
            p = ROOT / path
            if not p.is_file():
                continue
            with open(p, "rb") as f:
                if f.read(2) == b"#!" and mode != "100755":
                    wrong.append(path)
        self.assertEqual(wrong, [], "scripts with a #! line must be stored executable (git update-index --chmod=+x)")


if __name__ == "__main__":
    unittest.main(verbosity=2)
