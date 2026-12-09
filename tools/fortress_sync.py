#!/usr/bin/env python3
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
"""
Sovereign Fortress client sync & staging tool.

Runs under python.exe (some Windows policies block powershell.exe/curl.exe sockets).

Commands:
  stage          Download + SHA-256 verify sing-box for Windows and stage scripts/templates
  sync           Pull client parameters from the server over SSH into staging (and ProgramData)
  server-status  Show the state of the server's Fortress services
  unlock-vps     Unseal the server vault after a reboot (passphrase sent on stdin only)
  vault-pass     Store, import or forget the vault passphrase in the OS keyring

Credentials (S5). Nothing secret is read from a notes file:
  - SSH key: from ssh-agent, or a key file whose passphrase is prompted
  - TOTP code: typed by you at the prompt, never stored
  - sudo: the server lets the SSH user run only /opt/fortress/bin/fortressctl without a password
  - vault passphrase: OS keyring (Windows Credential Manager), or prompted
  - server host key: verified against a pinned fingerprint or known_hosts before any login (S3)
Settings live in fortress.toml (see fortress.example.toml), default
%LOCALAPPDATA%\\SovereignFortress\\fortress.toml.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import http.client
import io
import json
import os
import pathlib
import re
import shutil
import ssl
import sys
import tarfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
LOCAL_DIR = pathlib.Path(os.environ.get("LOCALAPPDATA") or (pathlib.Path.home() / ".config")) / "SovereignFortress"
DEFAULT_STAGE = LOCAL_DIR / "staging"
DEFAULT_CONFIG = LOCAL_DIR / "fortress.toml"
DEFAULT_PROGRAM_DATA = pathlib.Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "SovereignFortress"

def _read_pins(path: pathlib.Path = ROOT / "server" / "binaries.lock") -> dict[str, str]:
    """P11: one pin file for every platform (written by tools/bump_versions.py)."""
    pins = {}
    for ln in path.read_text(encoding="utf-8").splitlines():
        if ln.strip() and not ln.lstrip().startswith("#"):
            k, _, v = ln.partition("=")
            pins[k.strip()] = v.strip()
    return pins


PINS = _read_pins()
SINGBOX_WIN_VER = PINS["SINGBOX_VER"]
SINGBOX_WIN_URL = (
    f"https://github.com/SagerNet/sing-box/releases/download/v{SINGBOX_WIN_VER}/"
    f"sing-box-{SINGBOX_WIN_VER}-windows-amd64.zip"
)
SINGBOX_WIN_ZIP_SHA256 = PINS["SINGBOX_WINDOWS_AMD64_SHA256"]
SINGBOX_WIN_ZIP_SHA512 = PINS.get("SINGBOX_WINDOWS_AMD64_SHA512", "")

# B8: WinSW runs sing-box (and the B6 wstunnel client) as Windows services with restart on
# failure. v2.12.0 predates GitHub's published digests and is unsigned; its SHA-256 was
# recorded at first download (2026-11-26).
WINSW_VER = PINS["WINSW_VER"]
WINSW_URL = f"https://github.com/winsw/winsw/releases/download/v{WINSW_VER}/WinSW.NET461.exe"
WINSW_SHA256 = PINS["WINSW_NET461_SHA256"]
WINSW_SHA512 = PINS.get("WINSW_NET461_SHA512", "")

# B6: wstunnel client for WireGuard over WebSocket.
WSTUNNEL_WIN_VER = PINS["WSTUNNEL_VER"]
WSTUNNEL_WIN_URL = (
    f"https://github.com/erebe/wstunnel/releases/download/v{WSTUNNEL_WIN_VER}/"
    f"wstunnel_{WSTUNNEL_WIN_VER}_windows_amd64.tar.gz"
)
WSTUNNEL_WIN_SHA256 = PINS["WSTUNNEL_WINDOWS_AMD64_SHA256"]
WSTUNNEL_WIN_SHA512 = PINS.get("WSTUNNEL_WINDOWS_AMD64_SHA512", "")

# Copies of WinSW: WinSW finds its XML by its own file name, so each service gets its own exe.
SERVICE_WRAPPERS = ("fortress-singbox-svc.exe", "fortress-wstunnel-svc.exe")

FORTRESSCTL = "/opt/fortress/bin/fortressctl"
REMOTE_COMMANDS = ("status", "client-params", "unlock", "seal", "renew", "admin-password reset")
KEYRING_USER = "vault-passphrase"

# Keys that must never appear in fortress.toml: secrets belong in the agent, the keyring or your head.
FORBIDDEN_CONFIG_KEYS = {
    "totp", "totp_secret", "otp_secret", "scratch_codes", "sudo_pw", "sudo_password", "password",
    "duckdns_token", "token", "vault_pass", "vault_passphrase", "passphrase", "private_key",
}
SSH_DEFAULTS = {
    "host": "",
    "user": "ubuntu",
    "port": 22,
    "host_key_fingerprint": "",
    "known_hosts": "~/.ssh/known_hosts",
    "use_agent": True,
    "key_file": "",
}
LEGACY_KEYS_FILE_MSG = (
    "--keys-file was removed in v3 (S5): TOTP seeds and sudo passwords are no longer read from a "
    "notes file. Copy fortress.example.toml to {cfg}, fill in [client.ssh], load your SSH key into "
    "ssh-agent (or set key_file), and type the TOTP code when prompted."
)


class ConfigError(ValueError):
    pass


class HostKeyError(RuntimeError):
    """Raised before any authentication when the server's host key cannot be verified (S3)."""


# --------------------------------------------------------------------------- configuration

def _toml_loads(text: str) -> dict:
    try:
        import tomllib
    except ModuleNotFoundError:  # Python < 3.11
        import tomli as tomllib  # type: ignore[no-redef]
    return tomllib.loads(text)


def _reject_secrets(node: dict, prefix: str = "") -> None:
    for key, value in node.items():
        if key.lower() in FORBIDDEN_CONFIG_KEYS:
            raise ConfigError(f"'{prefix}{key}' looks like a secret; secrets never go in fortress.toml (S5)")
        if isinstance(value, dict):
            _reject_secrets(value, f"{prefix}{key}.")


def load_client_config(path: pathlib.Path) -> dict:
    if not path.is_file():
        raise ConfigError(f"{path} not found. Copy fortress.example.toml there and edit [client.ssh].")
    data = _toml_loads(path.read_text(encoding="utf-8"))
    _reject_secrets(data)
    client = data.get("client", {})
    ssh = {**SSH_DEFAULTS, **client.get("ssh", {})}
    if not str(ssh["host"]).strip():
        raise ConfigError("[client.ssh] host is required")
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", str(ssh["user"])):
        raise ConfigError(f"[client.ssh] user {ssh['user']!r} is not a valid Unix user name")
    ssh["port"] = int(ssh["port"])
    if not 0 < ssh["port"] < 65536:
        raise ConfigError("[client.ssh] port out of range")
    ssh["use_agent"] = bool(ssh["use_agent"])
    ssh["known_hosts"] = pathlib.Path(os.path.expanduser(str(ssh["known_hosts"])))
    ssh["key_file"] = os.path.expanduser(str(ssh["key_file"])) if ssh["key_file"] else ""
    vault = {"keyring_service": "sovereign-fortress", **client.get("vault", {})}
    device = str(client.get("device", "pc"))  # P8: whose logins this PC uses
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,19}", device):
        raise ConfigError(f"[client] device {device!r}: 1-20 of a-z, 0-9 and '-'")
    return {"ssh": ssh, "vault": vault, "device": device}


# --------------------------------------------------------------------------- SSH (S3 + S5)

def host_key_fingerprint(key) -> str:
    """OpenSSH-style SHA256 fingerprint (same format as `ssh-keygen -lf`)."""
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def verify_host_key(host: str, port: int, key, known_hosts: pathlib.Path | None = None,
                    pinned: str = "") -> str:
    """Accept the server key only if it equals the pinned fingerprint or a known_hosts entry.

    Never trust-on-first-use: an unknown key aborts the connection, so a man-in-the-middle on
    an untrusted network never receives a TOTP code or the vault passphrase.
    """
    fp = host_key_fingerprint(key)
    pinned = (pinned or "").strip()
    if pinned:
        if not pinned.startswith("SHA256:"):
            raise HostKeyError(f"host_key_fingerprint must look like 'SHA256:...', got {pinned!r}")
        if not hmac.compare_digest(fp, pinned):
            raise HostKeyError(
                f"HOST KEY MISMATCH for {host}:{port}: server presented {fp}, pinned {pinned}. "
                "Do not continue on this network."
            )
        return fp
    if known_hosts is not None and known_hosts.is_file():
        import paramiko

        entry = paramiko.HostKeys(str(known_hosts)).lookup(host if port == 22 else f"[{host}]:{port}")
        if entry:
            recorded = entry.get(key.get_name())
            if recorded is not None and recorded.asbytes() == key.asbytes():
                return fp
            raise HostKeyError(
                f"HOST KEY MISMATCH for {host}:{port}: server presented {key.get_name()} {fp}, which is "
                f"not the key recorded in {known_hosts}. Do not continue on this network."
            )
    raise HostKeyError(
        f"Unknown host key for {host}:{port} ({key.get_name()} {fp}). Confirm it on the server console "
        "with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`, then set host_key_fingerprint in "
        "fortress.toml (or add it to known_hosts)."
    )


def _prompt_handler(title: str, instructions: str, prompts):
    """Keyboard-interactive (PAM TOTP): every answer is typed by the user, nothing is stored."""
    if title.strip():
        print(title.strip())
    if instructions.strip():
        print(instructions.strip())
    answers = []
    for text, echo in prompts:
        label = text if text.strip() else "Verification code: "
        answers.append(input(label) if echo else getpass.getpass(label))
    return answers


def _agent_keys(use_agent: bool) -> list:
    if not use_agent:
        return []
    try:
        import paramiko

        return list(paramiko.Agent().get_keys())
    except Exception:
        return []


def _file_key(path: str):
    import paramiko

    try:
        return paramiko.PKey.from_path(path)
    except paramiko.PasswordRequiredException:
        return paramiko.PKey.from_path(path, passphrase=getpass.getpass(f"Passphrase for {path}: ").encode())


def enable_pq_ssh() -> bool:
    """Offer the post-quantum mlkem768x25519-sha256 key exchange first (tools/ssh_pq_kex.py).
    Servers without it (OpenSSH before 9.9) still agree on curve25519 as before."""
    import importlib.util

    mod = sys.modules.get("ssh_pq_kex")
    if mod is None:
        spec = importlib.util.spec_from_file_location("ssh_pq_kex", pathlib.Path(__file__).with_name("ssh_pq_kex.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        sys.modules["ssh_pq_kex"] = mod
    return mod.enable()


def open_ssh(ssh_cfg: dict):
    """Connect, verify the host key, then authenticate with agent/file key plus typed TOTP."""
    import paramiko

    enable_pq_ssh()
    t = paramiko.Transport((ssh_cfg["host"], ssh_cfg["port"]))
    try:
        t.start_client(timeout=20)
        verify_host_key(ssh_cfg["host"], ssh_cfg["port"], t.get_remote_server_key(),
                        ssh_cfg["known_hosts"], ssh_cfg["host_key_fingerprint"])
        user = ssh_cfg["user"]
        remaining = None
        candidates = _agent_keys(ssh_cfg["use_agent"])
        if ssh_cfg["key_file"]:
            candidates.append(None)  # loaded lazily so its passphrase is only asked if needed
        for key in candidates:
            try:
                remaining = t.auth_publickey(user, key if key is not None else _file_key(ssh_cfg["key_file"]))
                break
            except paramiko.AuthenticationException:
                continue
        if remaining is None:
            raise RuntimeError("No SSH key was accepted. Load your key into ssh-agent or set key_file.")
        if not t.is_authenticated():
            if "keyboard-interactive" not in remaining:
                raise RuntimeError(f"Server asks for unsupported second factor: {remaining}")
            t.auth_interactive(user, _prompt_handler)
        if not t.is_authenticated():
            raise RuntimeError("SSH authentication failed")
        return t
    except Exception:
        t.close()
        raise


def build_remote_command(sub: str) -> str:
    head, _, device = sub.partition(" ")
    if sub not in REMOTE_COMMANDS and not (head == "client-params" and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,19}", device)):
        raise ValueError(f"unsupported remote command {sub!r}")
    return f"sudo -n {FORTRESSCTL} {sub}"


def run_fortressctl(ssh_cfg: dict, sub: str, stdin_secret: str | None = None) -> str:
    t = open_ssh(ssh_cfg)
    try:
        ch = t.open_session()
        ch.exec_command(build_remote_command(sub))
        if stdin_secret is not None:
            ch.sendall((stdin_secret + "\n").encode("utf-8"))  # S4: secrets only on stdin
        ch.shutdown_write()
        out = ch.makefile("rb", -1).read().decode("utf-8")
        err = ch.makefile_stderr("rb", -1).read().decode("utf-8")
        rc = ch.recv_exit_status()
        if rc != 0:
            hint = " (is the fortressctl sudoers rule installed?)" if "password is required" in err else ""
            raise RuntimeError(f"fortressctl {sub} failed ({rc}){hint}: {err.strip()}")
        return out
    finally:
        t.close()


UNLOCK_REMOTE_CMD = build_remote_command("unlock")


# --------------------------------------------------------------------------- locked server, VPN on

INSTALLED_CLIENT = pathlib.Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "SovereignFortress" / "fortress.ps1"


def local_vpn_mode(program_data: pathlib.Path = DEFAULT_PROGRAM_DATA) -> str:
    """This PC's Fortress mode ("" when the Windows client is not installed). mode.txt is
    admin-only, so a normal user reads the client's public status file."""
    try:
        return str(json.loads((program_data / "public" / "status.json").read_text(encoding="utf-8-sig"))
                   .get("mode", "")).strip().lower()
    except (OSError, ValueError, AttributeError):
        pass
    try:
        return (program_data / "mode.txt").read_text(encoding="utf-8").strip().lower()
    except OSError:
        return ""


def server_reachable(host: str, port: int, timeout: float = 8.0) -> bool:
    import socket

    try:
        socket.create_connection((host, port), timeout=timeout).close()
        return True
    except OSError:
        return False


def set_local_vpn_mode(mode: str) -> int:
    import subprocess

    return subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                           str(INSTALLED_CLIENT), mode], check=False).returncode


def with_server_reachable(ssh_cfg: dict, action, mode_reader=local_vpn_mode, reach=server_reachable,
                          set_mode=set_local_vpn_mode):
    """B2: after a server reboot the vault is locked, so the tunnel and Fortress DNS are down; in
    Full and DNS-only mode this PC's DNS goes through the server, so a server name does not
    resolve. If the server cannot be reached while this PC's VPN is on, the VPN is turned off for
    `action` and back to the same mode afterwards, so the kill-switch choice holds."""
    mode = mode_reader()
    if mode in ("", "off") or reach(ssh_cfg["host"], ssh_cfg["port"]):
        return action()
    print(f"The server cannot be reached while this PC's VPN is on ({mode}); it is probably locked "
          "after a restart, and this PC's DNS goes through it. Turning the VPN off for this step...",
          file=sys.stderr)
    if set_mode("off") != 0:
        raise RuntimeError("Could not turn this PC's VPN off; run 'fortress.ps1 off' and try again.")
    try:
        return action()
    finally:
        print(f"Turning this PC's VPN back on ({mode})...", file=sys.stderr)
        if set_mode(mode) != 0:
            print(f"Could not turn the VPN back on; run 'fortress.ps1 {mode}'.", file=sys.stderr)


# --------------------------------------------------------------------------- vault passphrase

def _keyring():
    import keyring

    return keyring


def get_vault_passphrase(service: str) -> str:
    try:
        pw = _keyring().get_password(service, KEYRING_USER)
    except Exception:
        pw = None
    return pw or getpass.getpass("Vault passphrase: ")


def cmd_vault_pass(args: argparse.Namespace, cfg_vault: dict) -> int:
    service = cfg_vault["keyring_service"]
    kr = _keyring()
    if args.action == "set":
        pw = getpass.getpass("Vault passphrase: ")
        if not pw or pw != getpass.getpass("Repeat: "):
            print("Passphrases empty or different; nothing stored.", file=sys.stderr)
            return 1
        kr.set_password(service, KEYRING_USER, pw)
    elif args.action == "import":
        src = pathlib.Path(args.file)
        pw = src.read_text(encoding="utf-8").strip()
        if not pw:
            print(f"{src} is empty", file=sys.stderr)
            return 1
        kr.set_password(service, KEYRING_USER, pw)
        print(f"Stored. {src} still holds the passphrase in plain text; delete it once unlock-vps works.")
    else:
        try:
            kr.delete_password(service, KEYRING_USER)
        except Exception:
            pass
    print(f"Keyring entry '{service}/{KEYRING_USER}': {args.action} done.")
    return 0


# --------------------------------------------------------------------------- params + staging

def _tls_context() -> ssl.SSLContext:
    try:
        import certifi

        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


def _https_only(url: str) -> str:
    """Keys and binaries travel only over HTTPS: never plain http://, file:// or another scheme.
    The message names only scheme and host: a portal path carries the subscription token."""
    if not url.lower().startswith("https://"):
        parts = urllib.parse.urlsplit(url)
        raise SystemExit(f"refusing a non-HTTPS URL: {parts.scheme}://{parts.netloc}/...")
    return url


class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    """A redirect may not leave HTTPS either."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ANN201
        _https_only(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open_https(req: urllib.request.Request, timeout: int):  # noqa: ANN202
    opener = urllib.request.build_opener(_HttpsOnlyRedirects(), urllib.request.HTTPSHandler(context=_tls_context()))
    return opener.open(req, timeout=timeout)


def fetch_params_https(url: str) -> dict:
    req = urllib.request.Request(_https_only(url), headers={"User-Agent": "SovereignFortress/3"})
    try:
        with _open_https(req, timeout=15) as r:
            return json.loads(r.read().decode("utf-8"))
    except (ssl.SSLError, urllib.error.URLError, ConnectionError) as e:
        if ssl.OPENSSL_VERSION_INFO < (3, 5):
            # The portal accepts only post-quantum key exchange (portal_pq_only), from OpenSSL 3.5 on.
            raise SystemExit(f"could not reach the portal ({e}). It accepts only post-quantum key exchange, which this "
                             f"Python's {ssl.OPENSSL_VERSION} lacks: use Python 3.14.6 or newer, or sync over SSH.") from e
        raise


def fetch_verified(url: str, sha256: str, sha512: str = "", attempts: int = 4) -> bytes:
    """Download with retries; return the bytes only if they match the pinned SHA-256 and SHA-512."""
    if not sha512:
        raise RuntimeError(f"binaries.lock has no SHA-512 for {url} (run tools/bump_versions.py all --fill-missing)")
    last: Exception | None = None
    for _ in range(attempts):
        try:
            req = urllib.request.Request(_https_only(url), headers={"User-Agent": "SovereignFortress/3"})
            with _open_https(req, timeout=300) as r:
                blob = r.read()
            break
        except (OSError, http.client.HTTPException) as e:  # flaky links: retry, never skip the check
            last = e
    else:
        raise RuntimeError(f"Download failed after {attempts} attempts: {url}: {last}")
    digest = hashlib.sha256(blob).hexdigest()
    if not hmac.compare_digest(digest, sha256):
        raise RuntimeError(f"SHA-256 mismatch for {url}: expected={sha256} actual={digest}")
    digest = hashlib.sha512(blob).hexdigest()
    if not hmac.compare_digest(digest, sha512):
        raise RuntimeError(f"SHA-512 mismatch for {url}: expected={sha512} actual={digest}")
    return blob


TRAFFIC_DNS_PATHS = ("direct", "tunnel")


def load_traffic_settings(cfg_path: pathlib.Path) -> dict:
    """F4 [client.traffic] from fortress.toml (optional; defaults when the file is absent).
    dns_path: direct (DNS leaves from this device's own connection). 'tunnel' sends it through
    the VPN to the same resolver and needs per-device VPN logins, which arrive with P8.
    dns_bypass_processes: replaces the 'processes' list in doh-providers.json."""
    settings = {"dns_path": "direct", "dns_bypass_processes": None}
    if not cfg_path.is_file():
        return settings
    data = _toml_loads(cfg_path.read_text(encoding="utf-8"))
    _reject_secrets(data)
    t = data.get("client", {}).get("traffic", {})
    path = str(t.get("dns_path", "direct"))
    if path not in TRAFFIC_DNS_PATHS:
        raise ConfigError(f"[client.traffic] dns_path must be one of {TRAFFIC_DNS_PATHS}")
    procs = t.get("dns_bypass_processes")
    if procs is not None:
        if not isinstance(procs, list) or not procs or not all(
                isinstance(p, str) and re.fullmatch(r"[A-Za-z0-9._ -]{1,64}\.exe", p) for p in procs):
            raise ConfigError("[client.traffic] dns_bypass_processes must be a non-empty list of names like 'YogaDNS.exe'")
    settings.update(dns_path=path, dns_bypass_processes=procs)
    return settings


# P1: helpers for one particular PC are the owner's own files (never part of Fortress):
# <config folder>\hooks\<name>.ps1, turned on with <name> = true under [client.hooks].
HOOK_NAME_RE = re.compile(r"[a-z][a-z0-9_]{0,31}")
# F7: what the profiles' "proxy" group starts with (fortress.ps1 protocol <name> changes it).
# WireGuard ("wg" over UDP, "wg-tcp" through wstunnel) is picked by hand, or by quantum-safe as
# its last resort; never by auto.
PROTOCOL_CHOICES = ("auto", "stealth", "quantum-safe", "vless-reality", "hy2-std", "tuic-v5", "ss2022", "hy2-sal", "anytls",
                    "cdn-vmess", "wg", "wg-tcp")
WG_CHOICES = ("wg", "wg-tcp")
# The default, and the fallback for a choice this profile lacks: only post-quantum routes.
DEFAULT_PROTOCOL = "quantum-safe"


def load_protocol_setting(cfg_path: pathlib.Path) -> str:
    """F7 [client] protocol: quantum-safe (default), auto, stealth, or one protocol by name."""
    if not cfg_path.is_file():
        return DEFAULT_PROTOCOL
    data = _toml_loads(cfg_path.read_text(encoding="utf-8"))
    choice = str(data.get("client", {}).get("protocol", DEFAULT_PROTOCOL))
    if choice not in PROTOCOL_CHOICES:
        raise ConfigError(f"[client] protocol must be one of {', '.join(PROTOCOL_CHOICES)}")
    return choice


def load_start_on_boot(cfg_path: pathlib.Path) -> bool:
    """F9 [client] start_on_boot: Windows starts the last chosen mode at boot (default true)."""
    if not cfg_path.is_file():
        return True
    value = _toml_loads(cfg_path.read_text(encoding="utf-8")).get("client", {}).get("start_on_boot", True)
    if not isinstance(value, bool):
        raise ConfigError("[client] start_on_boot must be true or false")
    return value


def effective_protocol(choice: str, params: dict) -> str:
    """A choice the profile really has (the backup route only while the server has it on)."""
    if choice not in PROTOCOL_CHOICES or (choice == "cdn-vmess" and not has_cdn(params)) \
            or (choice in WG_CHOICES and wireguard_endpoint(params, choice) is None) \
            or (choice == "anytls" and not params.get("anytls_host")):
        return DEFAULT_PROTOCOL
    return choice


WG_KEY_RE = re.compile(r"[A-Za-z0-9+/]{43}=")
LOOPBACK_IF = "Loopback Pseudo-Interface 1"   # fortress.ps1 asks Windows for the real name
WG_V6_PREFIX = "fdfe:dcba:9876:8::"   # WireGuard peers' private IPv6 (server WG_SUBNET6)
# A server without IPv6 (or ipv6 = off): IPv6 is refused at once, above the sniff rules, so apps
# move on to IPv4 (fortress-portal.py IPV6_REFUSED_AT_ONCE); Traffic has only the later reject, below
# its DNS rules, so the device's own DNS over IPv6 still leaves. With it, IPv6 goes through the tunnel.
IPV6_REFUSE_RULE = {"type": "logical", "mode": "and", "rules": [{"ip_version": 6}, {"port": [53, 853], "invert": True}],
                    "action": "reject"}
IPV6_REJECT_RULE = {"ip_version": 6, "action": "reject"}


def expand_ipv6_placeholders(txt: str, params: dict) -> str:
    """Same as fortress.ps1's Expand-Ipv6Rules."""
    if params.get("ipv6") is True:
        return re.sub(r',\s*"__IPV6_REJECT_RULE__"', "", re.sub(r'"__IPV6_REFUSE_RULE__",\s*', "", txt))
    return txt.replace('"__IPV6_REFUSE_RULE__"', json.dumps(IPV6_REFUSE_RULE)).replace(
        '"__IPV6_REJECT_RULE__"', json.dumps(IPV6_REJECT_RULE))


def wireguard_endpoint(params: dict, tag: str, loopback_if: str = LOOPBACK_IF) -> dict | None:
    """WireGuard as a sing-box endpoint, only in a profile that uses it (the same key in two
    endpoints at once would break both). "wg-tcp" goes to the local wstunnel client, so it must
    leave on the loopback interface, not the one auto_detect_interface picks. "quantum-safe"
    gets the UDP one as its last resort, without keepalive (while another member is in use it
    sends only the group's checks). Same as the portal's wireguard_endpoint and fortress.ps1's
    Format-WgEndpoint."""
    spare = tag == "quantum-safe"
    if spare:
        tag = "wg"
    priv, pub = str(params.get("wg_client_private_key") or ""), str(params.get("wg_server_public_key") or "")
    ip = str(params.get("wg_client_ip") or "").split("/")[0]
    if tag not in WG_CHOICES or not (WG_KEY_RE.fullmatch(priv) and WG_KEY_RE.fullmatch(pub)) \
            or not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", ip):
        return None
    tcp = tag == "wg-tcp"
    v6 = params.get("ipv6") is True   # the server carries IPv6: this peer's own private IPv6 too
    address = [f"{ip}/32", *([f"{WG_V6_PREFIX}{ip.rsplit('.', 1)[1]}/128"] if v6 else [])]
    ep = {"type": "wireguard", "tag": tag, "mtu": 1380, "address": address, "private_key": priv,
          "peers": [{"address": "127.0.0.1" if tcp else params["server_ipv4"], "port": 51820, "public_key": pub,
                     "allowed_ips": ["0.0.0.0/0", *(["::/0"] if v6 else [])]}]}
    if not spare:
        ep["peers"][0]["persistent_keepalive_interval"] = 25
    psk = str(params.get("wg_preshared_key") or "")
    if WG_KEY_RE.fullmatch(psk):
        ep["peers"][0]["pre_shared_key"] = psk   # post-quantum protection of the handshake
    if tcp:
        ep["bind_interface"] = loopback_if
    return ep


def expand_wg_placeholders(txt: str, params: dict, protocol: str) -> str:
    """The chosen WireGuard endpoint and its picker entry, or neither. "quantum-safe" gets the
    UDP one as its last resort ("wg" itself is then in that group too)."""
    choice = effective_protocol(protocol, params)
    ep = wireguard_endpoint(params, choice) if choice in (*WG_CHOICES, "quantum-safe") else None
    if ep is None:
        txt = re.sub(r',\s*"__WG_MEMBER__"', "", txt).replace('"__WG_ENDPOINT__"', "")
    else:
        txt = txt.replace('"__WG_MEMBER__"', json.dumps(ep["tag"])).replace('"__WG_ENDPOINT__"', json.dumps(ep))
        if ep["tag"] == "wg":
            txt = txt.replace('"__WG_PQ_MEMBER__"', '"wg"')
    return re.sub(r',\s*"__WG_PQ_MEMBER__"', "", txt)


ANYTLS_TAG = "anytls"


def anytls_outbound(params: dict) -> dict | None:
    """The post-quantum route over TCP 443 (AnyTLS: ordinary TLS 1.3 to the server's random
    AnyTLS name, dialled by address), or None on a server without it. Same as the portal's
    anytls_outbound and fortress.ps1's Format-AnyTlsOutbound."""
    host, pw = str(params.get("anytls_host") or ""), str(params.get("anytls_password") or "")
    if not host:
        return None
    if not re.fullmatch(r"[a-z0-9]{16}\.[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+", host) \
            or not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", pw) \
            or not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", str(params.get("server_ipv4") or "")):
        raise ConfigError("the server sent a malformed anytls_host, anytls_password or server_ipv4")
    return {"type": "anytls", "tag": ANYTLS_TAG, "server": params["server_ipv4"], "server_port": 443, "password": pw,
            "tls": {"enabled": True, "server_name": host, "min_version": "1.3"}}


def expand_anytls_placeholders(txt: str, params: dict) -> str:
    """The post-quantum TCP route in the picker and in the post-quantum group, or nowhere."""
    out = anytls_outbound(params)
    if out is None:
        return re.sub(r',\s*"__ANYTLS_(MEMBER|OUTBOUND)__"', "", txt)
    return txt.replace('"__ANYTLS_MEMBER__"', json.dumps(ANYTLS_TAG)).replace('"__ANYTLS_OUTBOUND__"', json.dumps(out))


def hooks_dir_for(cfg_path: pathlib.Path) -> pathlib.Path:
    """Where the owner's own hook files live: next to fortress.toml, never in the repository."""
    return cfg_path.parent / "hooks"


def load_hook_settings(cfg_path: pathlib.Path) -> dict:
    """P1 [client.hooks]: <name> = true runs the owner's <config folder>/hooks/<name>.ps1."""
    if not cfg_path.is_file():
        return {}
    data = _toml_loads(cfg_path.read_text(encoding="utf-8"))
    hooks: dict = {}
    for k, v in data.get("client", {}).get("hooks", {}).items():
        if not HOOK_NAME_RE.fullmatch(str(k)):
            raise ConfigError(f"[client.hooks] {k!r}: a hook name is lowercase letters, digits and _")
        if not isinstance(v, bool):
            raise ConfigError(f"[client.hooks] {k} must be true or false")
        if v and not (hooks_dir_for(cfg_path) / f"{k}.ps1").is_file():
            raise ConfigError(f"[client.hooks] {k} = true, but {hooks_dir_for(cfg_path) / (k + '.ps1')} does not exist")
        hooks[k] = v
    return hooks


def _write_private(path: pathlib.Path, text: str) -> None:
    """A file holding this device's keys: owner-only on Linux/macOS whatever the umask (the
    user's own AppData already keeps it private on Windows)."""
    if os.name == "nt":
        path.write_text(text, encoding="utf-8")
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        os.fchmod(f.fileno(), 0o600)   # an older file keeps its mode through O_CREAT
        f.write(text)


def stage_client_files(stage_dir: pathlib.Path, params: dict | None = None,
                       traffic: dict | None = None, hooks: dict | None = None, protocol: str = DEFAULT_PROTOCOL,
                       start_on_boot: bool = True, hooks_dir: pathlib.Path | None = None) -> None:
    stage_dir.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(stage_dir, 0o700)   # it holds params.json (this device's keys)
    # P11: what is staged, as "<version> <sha256>" per binary, so a new pin is re-downloaded.
    stamp_path = stage_dir / ".pins.json"
    try:
        stamps = json.loads(stamp_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        stamps = {}

    def fresh(name: str, files: list[str], ver: str, sha: str) -> bool:
        return all((stage_dir / f).exists() for f in files) and stamps.get(name) == f"{ver} {sha}"

    if not fresh("sing-box", ["sing-box.exe"], SINGBOX_WIN_VER, SINGBOX_WIN_ZIP_SHA256):
        print(f"Downloading sing-box v{SINGBOX_WIN_VER} Windows amd64 release...")
        blob = fetch_verified(SINGBOX_WIN_URL, SINGBOX_WIN_ZIP_SHA256, SINGBOX_WIN_ZIP_SHA512)
        with zipfile.ZipFile(io.BytesIO(blob)) as zf:
            for member in zf.namelist():
                bn = os.path.basename(member)
                if bn in ("sing-box.exe", "libcronet.dll"):
                    with zf.open(member) as src, open(stage_dir / bn, "wb") as dst:
                        shutil.copyfileobj(src, dst)
        stamps["sing-box"] = f"{SINGBOX_WIN_VER} {SINGBOX_WIN_ZIP_SHA256}"
        print("Verified SHA-256 and extracted sing-box.exe")

    if not fresh("winsw", list(SERVICE_WRAPPERS), WINSW_VER, WINSW_SHA256):
        print(f"Downloading WinSW v{WINSW_VER} (service wrapper)...")
        blob = fetch_verified(WINSW_URL, WINSW_SHA256, WINSW_SHA512)
        for w in SERVICE_WRAPPERS:
            (stage_dir / w).write_bytes(blob)
        stamps["winsw"] = f"{WINSW_VER} {WINSW_SHA256}"
        print("Verified SHA-256 and staged the service wrappers")

    if not fresh("wstunnel", ["wstunnel.exe"], WSTUNNEL_WIN_VER, WSTUNNEL_WIN_SHA256):
        print(f"Downloading wstunnel v{WSTUNNEL_WIN_VER} Windows amd64 client...")
        blob = fetch_verified(WSTUNNEL_WIN_URL, WSTUNNEL_WIN_SHA256, WSTUNNEL_WIN_SHA512)
        with tarfile.open(fileobj=io.BytesIO(blob)) as tf:
            member = next(m for m in tf.getmembers() if m.isfile() and os.path.basename(m.name) == "wstunnel.exe")
            with tf.extractfile(member) as src, open(stage_dir / "wstunnel.exe", "wb") as dst:
                shutil.copyfileobj(src, dst)
        stamps["wstunnel"] = f"{WSTUNNEL_WIN_VER} {WSTUNNEL_WIN_SHA256}"
        print("Verified SHA-256 and extracted wstunnel.exe")
    stamp_path.write_text(json.dumps(stamps, indent=2), encoding="utf-8")

    win_dir = ROOT / "client" / "windows"
    for fname in ("fortress.ps1", "full.template.json", "traffic.template.json", "fortress_app.py"):   # F8: the window
        shutil.copy2(win_dir / fname, stage_dir / fname)
    load_doh_list()  # refuse to stage a malformed list
    procs = (traffic or {}).get("dns_bypass_processes")
    if procs:
        data = json.loads(DOH_LIST.read_text(encoding="utf-8"))
        data["processes"] = procs  # F4: the user's own list from fortress.toml [client.traffic]
        (stage_dir / "doh-providers.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        load_doh_list(stage_dir / "doh-providers.json")
    else:
        shutil.copy2(DOH_LIST, stage_dir / "doh-providers.json")

    # P1: the owner's enabled hook files (from their own folder) and the switches; 'fortress.ps1
    # install' copies both. A hook turned off is not staged at all.
    shutil.rmtree(stage_dir / "hooks", ignore_errors=True)
    (stage_dir / "hooks").mkdir()
    for name, on in sorted((hooks or {}).items()):
        if on:
            shutil.copy2((hooks_dir or hooks_dir_for(DEFAULT_CONFIG)) / f"{name}.ps1", stage_dir / "hooks" / f"{name}.ps1")
    settings = {"hooks": dict(hooks or {}),
                "traffic": {"dns_path": (traffic or {}).get("dns_path") or "direct"},  # F4
                "protocol": protocol if protocol in PROTOCOL_CHOICES else DEFAULT_PROTOCOL,  # F7
                "start_on_boot": bool(start_on_boot)}                                    # F9
    (stage_dir / "client-settings.json").write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8")

    if params is not None:
        _write_private(stage_dir / "params.json", json.dumps(params, indent=2))
        if DEFAULT_PROGRAM_DATA.exists():
            try:
                _write_private(DEFAULT_PROGRAM_DATA / "params.json", json.dumps(params, indent=2))
                print(f"Updated {DEFAULT_PROGRAM_DATA / 'params.json'}")
            except PermissionError:
                print(f"Saved {stage_dir / 'params.json'} (an elevated 'fortress.ps1 install' copies it to ProgramData)")

    print(f"Staged client binaries and templates in: {stage_dir}")


DOH_LIST = ROOT / "client" / "common" / "doh-providers.json"


def load_doh_list(path: pathlib.Path = DOH_LIST) -> dict:
    """F2: DoH resolvers Full mode refuses (validated, so they can be spliced into JSON)."""
    import ipaddress

    data = json.loads(path.read_text(encoding="utf-8"))
    domains = [d.strip().lower() for d in data.get("domains", []) if d.strip()]
    nets = [n.strip() for n in data.get("ipv4", []) if n.strip()]
    for d in domains:
        if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+", d):
            raise ValueError(f"doh-providers.json: bad domain {d!r}")
    for n in nets:
        ipaddress.IPv4Network(n)  # raises on anything that is not an IPv4 network
    if not domains or not nets:
        raise ValueError("doh-providers.json needs at least one domain and one ipv4 entry")
    # F4: DNS programs whose own traffic Traffic mode sends straight out (Windows process names).
    procs = [p.strip() for p in data.get("processes", []) if p.strip()]
    for p in procs:
        if not re.fullmatch(r"[A-Za-z0-9._ -]{1,64}\.exe", p):
            raise ValueError(f"doh-providers.json: bad process name {p!r}")
    if not procs:
        raise ValueError("doh-providers.json needs at least one entry in 'processes'")
    return {"domains": domains, "ipv4": nets, "processes": procs}


def expand_list_placeholders(txt: str, doh: dict, dns_server_routes: list[str] | None = None) -> str:
    txt = txt.replace('"__DOH_DOMAINS__"', ", ".join(json.dumps(d) for d in doh["domains"]))
    txt = txt.replace('"__DOH_IPS__"', ", ".join(json.dumps(n) for n in doh["ipv4"]))
    txt = txt.replace('"__DNS_PROCESSES__"', ", ".join(json.dumps(p) for p in doh["processes"]))
    # F4: this PC's own DNS servers as /32 TUN routes (only the Windows client knows them).
    extra = "".join(f", {json.dumps(r)}" for r in (dns_server_routes or []))
    return re.sub(r',\s*"__DNS_SERVER_ROUTES__"', extra, txt)


CDN_TAG = "cdn-vmess"


def _is_ipv4(value: object) -> bool:
    if not isinstance(value, str) or not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", value):
        return False
    return all(int(part) <= 255 for part in value.split("."))


def has_cdn(params: dict) -> bool:
    """The backup route exists for this PC: the server has it on and sent its address."""
    return bool(params.get("cdn_host")) and bool(params.get("cdn_ipv4"))


def cdn_outbound(params: dict) -> dict | None:
    """F6: the backup route (VMess over WebSocket + TLS through the CDN relay), or None while the
    server has it off. Same as the portal's cdn_outbound and fortress.ps1's Format-CdnOutbound.
    It dials the address the server looked up (cdn_ipv4), so this PC asks no DNS service for the
    CDN name. Parameters from before that carry no address: no backup route (sync again)."""
    host, path = str(params.get("cdn_host") or ""), str(params.get("cdn_path") or "")
    addrs = params.get("cdn_ipv4") or []
    if not host or not addrs:
        return None
    if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+", host) \
            or not re.fullmatch(r"/[A-Za-z0-9_-]{16,64}", path) or not isinstance(addrs, list) \
            or not _is_ipv4(addrs[0]):
        raise ConfigError("the server sent a malformed cdn_host, cdn_path or cdn_ipv4")
    return {
        "type": "vmess", "tag": CDN_TAG, "server": addrs[0], "server_port": 443, "uuid": params["uuid"],
        "security": "auto", "packet_encoding": "xudp",
        "tls": {"enabled": True, "server_name": host, "alpn": ["http/1.1"],
                "utls": {"enabled": True, "fingerprint": "chrome"}},
        "transport": {"type": "ws", "path": path, "headers": {"Host": host}},
    }


def expand_cdn_placeholders(txt: str, params: dict, protocol: str = DEFAULT_PROTOCOL) -> str:
    """F6: the backup route in the picker and its outbound, or neither. It is the last member of
    the auto/stealth groups only when the choice uses it: sing-box tests every urltest group at
    start, so otherwise each start would look the relay up outside the tunnel (fortress.ps1)."""
    cdn = cdn_outbound(params)
    if cdn is not None:
        txt = txt.replace('"__CDN_MEMBER__"', json.dumps(CDN_TAG)).replace('"__CDN_OUTBOUND__"', json.dumps(cdn))
        if protocol in ("auto", "stealth", CDN_TAG):
            txt = txt.replace('"__CDN_GROUP_MEMBER__"', json.dumps(CDN_TAG))
    return re.sub(r',\s*"__CDN_(MEMBER|OUTBOUND|GROUP_MEMBER)__"', "", txt)


def render_configs_local(params: dict, out_dir: pathlib.Path, dns_path: str = "direct",
                         protocol: str = DEFAULT_PROTOCOL, clash_secret: str = "") -> None:
    """The Windows profiles as fortress.ps1 renders them (tests and `sync --render-dir`). The
    clash_api secret is fortress.ps1's own at install; a throwaway one is used here."""
    import secrets as _secrets

    clash_secret = clash_secret or _secrets.token_hex(16)
    out_dir.mkdir(parents=True, exist_ok=True)
    win_dir = ROOT / "client" / "windows"
    doh = load_doh_list()
    for mode in ("full", "traffic"):
        p = dict(params)
        if mode == "traffic" and dns_path == "tunnel":
            # F4 tunnel variant: DNS goes through the VPN with the device's "-traffic" login (P8).
            if not params.get("traffic_login"):
                raise ConfigError("dns_path = 'tunnel' needs a server with per-device logins (P8)")
            p.update(params["traffic_login"])
        txt = (win_dir / f"{mode}.template.json").read_text(encoding="utf-8")
        for k, v in _profile_replacements(p, "proxy" if mode == "traffic" and dns_path == "tunnel" else "direct").items():
            txt = txt.replace(k, str(v))
        txt = txt.replace("__DEFAULT_PROTOCOL__", effective_protocol(protocol, p))   # F7
        txt = txt.replace("__CLASH_SECRET__", clash_secret)                          # F8
        txt = expand_list_placeholders(txt, doh)
        txt = expand_cdn_placeholders(txt, p, effective_protocol(protocol, p))   # -traffic UUID in tunnel mode
        txt = expand_anytls_placeholders(txt, p)
        txt = expand_wg_placeholders(txt, p, protocol)
        txt = expand_ipv6_placeholders(txt, p)
        _write_private(out_dir / f"{mode}.json", txt)   # profiles carry the keys too


def _profile_replacements(params: dict, dns_outbound: str) -> dict:
    return {
        "__DNS_OUTBOUND__": dns_outbound,
        "__DNS_STRATEGY__": "prefer_ipv4" if params.get("ipv6") is True else "ipv4_only",
        "__SERVER_IPV4__": params["server_ipv4"],
        "__DOMAIN__": params["domain"],
        "__REALITY_SNI__": params["reality_sni"],
        "__UUID__": params["uuid"],
        "__REALITY_PUBLIC_KEY__": params["reality_public_key"],
        "__REALITY_SHORT_ID__": params["reality_short_id"],
        "__HY2_PASSWORD__": params["hy2_password"],
        "__SALAMANDER_PASSWORD__": params["salamander_password"],
        "__TUIC_PASSWORD__": params["tuic_password"],
        "__SS2022_PASSWORD__": params["ss2022_password"],
        "__DNS_VIP__": params.get("dns_vip") or "10.255.255.53",
        # F3: AdGuard's DoT certificate is for the DNS name once the server has one.
        "__DNS_TLS_NAME__": params.get("dns_domain") or params["domain"],
    }


# --------------------------------------------------------------------------- CLI

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Sovereign Fortress client sync & stage")
    ap.add_argument("--config", default=str(DEFAULT_CONFIG), help="fortress.toml path")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def legacy(p: argparse.ArgumentParser) -> None:
        p.add_argument("--keys-file", help=argparse.SUPPRESS)

    p_stage = sub.add_parser("stage", help="Download/verify sing-box and stage client files")
    p_stage.add_argument("--stage-dir", default=str(DEFAULT_STAGE))
    p_stage.add_argument("--portal-url", default="", help="Optional: fetch params from /sub/<token>?format=params")
    legacy(p_stage)

    p_sync = sub.add_parser("sync", help="Fetch client params over SSH and stage them")
    p_sync.add_argument("--stage-dir", default=str(DEFAULT_STAGE))
    p_sync.add_argument("--render-dir", default="")
    legacy(p_sync)

    p_status = sub.add_parser("server-status", help="Show server service state")
    legacy(p_status)

    p_un = sub.add_parser("unlock-vps", help="Unseal the server vault after a reboot")
    legacy(p_un)

    sub.add_parser("admin-password-reset", help="New AdGuard admin password (S9), printed once")

    p_vp = sub.add_parser("vault-pass", help="Manage the vault passphrase in the OS keyring")
    p_vp.add_argument("action", choices=["set", "import", "forget"])
    p_vp.add_argument("--file", default=str(LOCAL_DIR / "vault.pass"), help="for 'import'")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg_path = pathlib.Path(args.config)
    if getattr(args, "keys_file", None):
        print(LEGACY_KEYS_FILE_MSG.format(cfg=cfg_path), file=sys.stderr)
        return 2

    if args.cmd == "stage":
        try:
            traffic, hooks = load_traffic_settings(cfg_path), load_hook_settings(cfg_path)
            protocol, boot = load_protocol_setting(cfg_path), load_start_on_boot(cfg_path)
        except ConfigError as e:
            print(f"Config error: {e}", file=sys.stderr)
            return 2
        params = fetch_params_https(args.portal_url) if args.portal_url else None
        stage_client_files(pathlib.Path(args.stage_dir), params, traffic, hooks, protocol, boot, hooks_dir_for(cfg_path))
        return 0

    try:
        cfg = load_client_config(cfg_path)
        traffic, hooks = load_traffic_settings(cfg_path), load_hook_settings(cfg_path)
        protocol, boot = load_protocol_setting(cfg_path), load_start_on_boot(cfg_path)
    except ConfigError as e:
        print(f"Config error: {e}", file=sys.stderr)
        return 2

    if args.cmd == "vault-pass":
        return cmd_vault_pass(args, cfg["vault"])
    if args.cmd == "server-status":
        print(with_server_reachable(cfg["ssh"], lambda: run_fortressctl(cfg["ssh"], "status")), end="")
        return 0
    if args.cmd in ("unlock-vps", "admin-password-reset"):
        remote = "unlock" if args.cmd == "unlock-vps" else "admin-password reset"
        passphrase = get_vault_passphrase(cfg["vault"]["keyring_service"])
        out = with_server_reachable(cfg["ssh"], lambda: run_fortressctl(cfg["ssh"], remote, stdin_secret=passphrase))
        print(out, end="")
        return 0

    params = json.loads(run_fortressctl(cfg["ssh"], f"client-params {cfg['device']}"))
    stage_client_files(pathlib.Path(args.stage_dir), params, traffic, hooks, protocol, boot, hooks_dir_for(cfg_path))
    if args.render_dir:
        try:
            render_configs_local(params, pathlib.Path(args.render_dir), traffic["dns_path"], protocol)
        except ConfigError as e:
            print(f"Config error: {e}", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
