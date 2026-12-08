#!/usr/bin/env python3
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
"""
Sovereign Fortress RAM Runtime & Encrypted Vault Manager.

- Keeps zero plaintext secrets on root disk (/).
- Populates /mnt/fortress-ram (tmpfs) with secrets.json (root-only master copy), TLS cert/key,
  and per-service files: sing-box.json, adguard/AdGuardHome.yaml, wg/wg0.conf, portal.json
  (client-side parameters only). Ownership follows OWNERSHIP_PLAN (S10).
- Seals secrets + ACME certs into AES-256-GCM encrypted /var/lib/fortress/vault.enc
  and supports cold RAM purge (lock --purge-ram) + unlock.
"""

from __future__ import annotations

import argparse
import base64
import getpass
import ipaddress
import json
import os
import pathlib
import re
import secrets
import struct
import subprocess
import sys
import tempfile
import time
import uuid

try:
    import grp
    import pwd
except ImportError:  # Windows unit tests
    grp = None  # type: ignore[assignment]
    pwd = None  # type: ignore[assignment]

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

RAM_DIR = pathlib.Path(os.environ.get("FORTRESS_RAM_DIR", "/mnt/fortress-ram"))
VAULT_PATH = pathlib.Path(os.environ.get("FORTRESS_VAULT_PATH", "/var/lib/fortress/vault.enc"))
TEMPLATE_DIR = pathlib.Path(os.environ.get("FORTRESS_TEMPLATE_DIR", "/opt/fortress/server"))
BIN_DIR = pathlib.Path(os.environ.get("FORTRESS_BIN_DIR", "/opt/fortress/bin"))
VAULT_MAGIC = b"SFVAULT2"


def _run(cmd: list[str], stdin_data: str | None = None) -> str:
    res = subprocess.run(cmd, input=stdin_data, text=True, capture_output=True, check=True)
    return res.stdout.strip()


# --------------------------------------------------------------------------- S10 file ownership
# One system account per service. Each rendered file is readable only by the service that needs
# it; the TLS key is shared through the fortress-tls group; the `fortress` group only lets the
# services traverse /mnt/fortress-ram. The master secrets file is root-only.
TRAVERSE_GROUP = "fortress"
TLS_GROUP = "fortress-tls"
SVC_DNS, SVC_SINGBOX, SVC_PORTAL, SVC_WSTUNNEL = "fortress-dns", "fortress-sb", "fortress-portal", "fortress-ws"
SVC_NGINX = "fortress-ngx"
SECRETS_FILE = "secrets.json"

# Client-side parameters: everything a client needs, nothing that lets someone impersonate the
# server (Reality / WireGuard server private keys) or log into AdGuard. Not the optional NextDNS
# profile ID either: no client uses it since Traffic mode leaves DNS to each device.
CLIENT_KEYS = (
    "version", "server_ipv4", "domain", "reality_sni", "uuid", "reality_public_key",
    "reality_short_id", "hy2_password", "salamander_password", "tuic_password", "anytls_password", "ss2022_password",
    "wg_server_public_key", "wg_client_private_key", "wg_client_ip", "wg_preshared_key", "sub_token", "doh_token",
    "portal_port", "doh_port", "wstunnel_port", "wstunnel_path_prefix", "dns_vip",
    "dns_domain", "devices", "doh_on_443", "admin_access", "cdn_host", "cdn_path",
)

# F3: AdGuard on its own DuckDNS name with public DoH/DoT/DoQ for registered devices only.
DEFAULT_DEVICES = ("pc", "phone")
REALITY_TARGETS = ("external", "self")
ADMIN_ACCESS = ("public", "vpn-only")
WG_SUBNET = "10.8.0.0/24"
# IPv6 inside the tunnels (setting ipv6 = auto): only while the server itself has a public IPv6
# address and route. WireGuard peers get a private address here (the one a client already uses
# for its IPv6 route), translated to the server's own address on the way out, like IPv4.
WG_SUBNET6 = "fdfe:dcba:9876:8::/64"
WG_SERVER_IP6 = "fdfe:dcba:9876:8::1"
IPV6_MODES = ("auto", "off")
NGINX_REALITY_PORT = 4443   # VLESS-Reality moves behind the SNI router when DoH is on 443
# nginx connects to AdGuard from this loopback address. It is NOT in allowed_clients, so DoH
# arriving through port 443 must carry a ClientID like any other public request.
NGINX_SOURCE = "127.0.0.2"
NGINX_CONF = "nginx/nginx.conf"
UNBOUND_CONF = "unbound/unbound.conf"
NGINX_STREAM_MODULE = "/usr/lib/nginx/modules/ngx_stream_module.so"  # Debian/Ubuntu libnginx-mod-stream
# F6: the backup route for a blocked server address. A CDN (Amazon CloudFront) on `cdn_host`
# takes the client's WebSocket and opens it again to this server's main name on TCP 443; the
# SNI router hands that name to a VMess-over-WebSocket inbound here. VMess encrypts with the
# device's own key, so the CDN sees only volume and timing, not which sites are visited.
CDN_PORT = 4444
CDN_INBOUND_TAG = "cdn-vmess-in"
_CDN_PATH_RE = r"/[A-Za-z0-9_-]{16,64}"
# The post-quantum route over TCP: AnyTLS (an ordinary TLS 1.3 connection) on TCP 443, for
# networks that block UDP (where Hysteria 2 and TUIC cannot pass). The SNI router hands it a
# random name under the main one (<anytls_label>.<domain>), covered by the main certificate's
# wildcard, so the name never appears in Certificate Transparency logs. The server accepts only
# the post-quantum X25519MLKEM768 key exchange on it: a classical-only client is refused.
ANYTLS_PORT = 4445
ANYTLS_INBOUND_TAG = "anytls-in"
_ANYTLS_LABEL_RE = r"[a-z0-9]{16}"
# Cloudflare's Self-Serve Subscription Agreement 2.2.1(j): you may not "use the Services to
# provide a virtual private network or other similar proxy services" (free plans included).
CLOUDFLARE_SUFFIXES = (".workers.dev", ".pages.dev", ".trycloudflare.com")


def parse_bool(value, name: str) -> bool:
    if isinstance(value, bool):
        return value
    v = str(value).strip().lower()
    if v in ("1", "true", "yes", "on"):
        return True
    if v in ("0", "false", "no", "off"):
        return False
    raise SystemExit(f"{name} must be true or false, not {value!r}")


_DNS_LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"


DEFAULT_DNS_PROVIDER = "duckdns"
_PROVIDER_RE = r"[a-z0-9][a-z0-9.-]{1,40}"   # a lego DNS provider code: cloudflare, route53, ...
_ENV_KEY_RE = r"[A-Z][A-Z0-9_]{1,63}"
_FQDN_RE = rf"({_DNS_LABEL}\.)+[a-z]{{2,63}}"


def validate_dns_provider(name: str) -> str:
    name = (name or DEFAULT_DNS_PROVIDER).strip().lower()
    if not re.fullmatch(_PROVIDER_RE, name):
        raise SystemExit(f"dns_provider {name!r} is not a lego DNS provider code (e.g. duckdns, cloudflare)")
    return name


def read_provider_env(path: str) -> dict:
    """P5: the DNS provider's credentials, KEY=VALUE lines as lego documents them (for example
    CF_DNS_API_TOKEN=...). The file must be readable by its owner only; it is copied into the
    vault, so it can be deleted afterwards."""
    p = pathlib.Path(path)
    if not p.is_file():
        raise SystemExit(f"FORTRESS_DNS_PROVIDER_ENV: {path} does not exist")
    if os.name == "posix" and p.stat().st_mode & 0o077:
        raise SystemExit(f"{path} is readable by others; run: chmod 600 {path}")
    env: dict = {}
    for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        if not sep or not re.fullmatch(_ENV_KEY_RE, key) or not value:
            raise SystemExit(f"{path} line {n}: expected KEY=VALUE (KEY in capitals, as lego names it)")
        env[key] = value
    if not env:
        raise SystemExit(f"{path} holds no KEY=VALUE lines")
    return env


def validate_main_domain(domain: str, provider: str = DEFAULT_DNS_PROVIDER) -> str:
    d = domain.strip().lower()
    pattern = _DNS_LABEL + r"\.duckdns\.org" if provider == "duckdns" else _FQDN_RE
    if not re.fullmatch(pattern, d):
        raise SystemExit(f"domain {domain!r} is not a DuckDNS name (set FORTRESS_DNS_PROVIDER for another DNS provider)"
                         if provider == "duckdns" else f"domain {domain!r} is not a valid DNS name")
    return d


def validate_dns_domain(dns_domain: str, main_domain: str, provider: str = DEFAULT_DNS_PROVIDER) -> str:
    """A second DuckDNS name (shareable without revealing the VPN name), or one label under the
    VPN's own name, e.g. dns.<main>.duckdns.org: DuckDNS answers every name below <main> with
    its address, so there is nothing extra to create or keep in sync. With another DNS
    provider (P5) any name works; its A records (and *.<name> for DoT ClientIDs) are yours."""
    d, main = dns_domain.strip().lower(), main_domain.strip().lower()
    if d == main:
        raise SystemExit("dns_domain must differ from the main domain (use e.g. dns.<main> or a second name)")
    if provider != "duckdns":
        if re.fullmatch(_FQDN_RE, d):
            return d
        raise SystemExit(f"dns_domain {dns_domain!r} is not a valid DNS name")
    if re.fullmatch(_DNS_LABEL + r"\.duckdns\.org", d):
        return d
    if main.endswith(".duckdns.org") and re.fullmatch(_DNS_LABEL + r"\." + re.escape(main), d):
        return d
    raise SystemExit(f"dns_domain {dns_domain!r} must be a DuckDNS name like myname-dns.duckdns.org, "
                     f"or one label under the main name like dns.{main}")


def validate_acme_email(email: str) -> str:
    e = email.strip()
    if not re.fullmatch(r"[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}", e):
        raise SystemExit(f"acme_email {email!r} is not an email address ('none' = register without one)")
    return e


def validate_device_name(name: str) -> str:
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,19}", name or ""):
        raise SystemExit(f"device name {name!r}: use 1-20 lowercase letters, digits or '-'")
    if name.endswith(TRAFFIC_SUFFIX):  # P8: reserved for each device's Traffic-mode twin login
        raise SystemExit(f"device name {name!r}: names ending in '{TRAFFIC_SUFFIX}' are reserved")
    return name


def validate_client_id(cid: str) -> str:
    # AdGuard ClientIDs: lowercase letters, digits and '-', at most 64 characters.
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", cid or ""):
        raise SystemExit(f"malformed ClientID {cid!r}")
    return cid


def new_client_id(name: str) -> str:
    """AdGuard ClientID: the device name plus 64 random bits. Knowing it is what lets a device
    use the public resolver, so it is never derived from anything guessable."""
    return f"{validate_device_name(name)}-{secrets.token_hex(8)}"


def public_dns_enabled(sec: dict) -> bool:
    return bool(sec.get("dns_domain"))


def doh_on_443_active(sec: dict) -> bool:
    # With a VPN-only admin page the HTTPS listener (DoH + UI) is VPN-only too, so no 443 route.
    return (public_dns_enabled(sec) and parse_bool(sec.get("doh_on_443", True), "doh_on_443")
            and sec.get("admin_access", "public") == "public")


def validate_cdn_host(host: str, sec: dict | None = None) -> str:
    """F6: the CDN name clients dial, e.g. a CloudFront distribution's <id>.cloudfront.net or a
    name of your own served by the CDN. A name that resolves to this server would dial the
    blocked address again, so the server's own names and DuckDNS names (which no CDN can
    serve) are refused."""
    h = host.strip().lower().rstrip(".")
    if not re.fullmatch(_FQDN_RE, h):
        raise SystemExit(f"cdn_host {host!r} is not a DNS name (your CDN's name, e.g. <id>.cloudfront.net)")
    if h.endswith(".duckdns.org"):
        raise SystemExit("cdn_host must be the CDN's name (for example <id>.cloudfront.net), not a "
                         "DuckDNS name: DuckDNS points straight at the server")
    own = {str((sec or {}).get(k) or "").lower() for k in ("domain", "dns_domain")} - {""}
    if h in own:
        raise SystemExit(f"cdn_host {h} is this server's own name; use the CDN relay's address")
    return h


def cdn_active(sec: dict) -> bool:
    return bool(sec.get("cdn_host"))


def lookup_cdn_ipv4(host: str, server_ipv4: str = "") -> list[str]:
    """F6: the CDN's public IPv4 addresses, looked up HERE (the server's resolver), so the only
    address a DNS service sees asking for the CDN name is the server's. Clients dial an address
    from this list and never look the name up themselves. Keep in step with the portal's copy."""
    import socket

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


def anytls_active(sec: dict) -> bool:
    """The post-quantum TCP route (setting pq_tcp, default on) with its random name."""
    return (parse_bool(sec.get("pq_tcp", True), "pq_tcp")
            and bool(re.fullmatch(_ANYTLS_LABEL_RE, str(sec.get("anytls_label") or ""))))


def anytls_host(sec: dict) -> str:
    """The name clients send for the post-quantum TCP route (empty while it is off)."""
    return f"{sec['anytls_label']}.{sec['domain']}" if anytls_active(sec) else ""


def pq_quic_only(sec: dict) -> bool:
    """The QUIC protocols use only the post-quantum X25519MLKEM768 key exchange (setting
    pq_quic_only, default on): TUIC refuses a client that offers only classical X25519; Hysteria 2
    and Salamander agree on it with every sing-box client but cannot refuse a classical-only one."""
    return parse_bool(sec.get("pq_quic_only", True), "pq_quic_only")


def ssh_pq_only(sec: dict) -> bool:
    """SSH logins only with post-quantum key exchange (setting ssh_pq_only, default off: SSH
    clients without it, such as Windows' built-in ssh 9.5, could no longer log in)."""
    return parse_bool(sec.get("ssh_pq_only", False), "ssh_pq_only")


def portal_pq_only(sec: dict) -> bool:
    """The portal, which hands out every key, accepts only X25519MLKEM768 (setting portal_pq_only,
    default on). Its clients are sing-box apps, current browsers and Python 3.14.6 or newer
    (OpenSSL 3.5); Python with OpenSSL 3.0 can then no longer fetch from it."""
    return parse_bool(sec.get("portal_pq_only", True), "portal_pq_only")


def nginx_wanted(sec: dict) -> bool:
    """The SNI router owns TCP 443 for DoH on 443 (F3), the backup route (F6) and the
    post-quantum TCP route (AnyTLS)."""
    return doh_on_443_active(sec) or cdn_active(sec) or anytls_active(sec)


def validate_feature_settings(sec: dict) -> None:
    if sec.get("reality_target", "external") not in REALITY_TARGETS:
        raise SystemExit(f"reality_target must be one of {REALITY_TARGETS}")
    if sec.get("reality_target") == "self":
        raise SystemExit("reality_target=self (self-hosted decoy site) is not built yet; keep 'external'")
    if sec.get("admin_access", "public") not in ADMIN_ACCESS:
        raise SystemExit(f"admin_access must be one of {ADMIN_ACCESS}")
    if parse_bool(sec.get("dnscrypt_enabled", False), "dnscrypt_enabled"):
        raise SystemExit("dnscrypt_enabled=true is not built yet; leave it false")
    parse_bool(sec.get("doh_on_443", True), "doh_on_443")
    parse_bool(sec.get("pq_tcp", True), "pq_tcp")
    pq_quic_only(sec)
    ssh_pq_only(sec)
    portal_pq_only(sec)
    key_rotation_days(sec)
    parse_bool(sec.get("duckdns_follow_ip", True), "duckdns_follow_ip")
    validate_dns_provider(sec.get("dns_provider", DEFAULT_DNS_PROVIDER))
    if sec.get("cdn_host"):
        validate_cdn_host(sec["cdn_host"], sec)


def ensure_devices(sec: dict, names) -> list[str]:
    """Give every named device a ClientID; existing ones keep theirs. Returns the new names."""
    devices = dict(sec.get("devices") or {})
    added = []
    for name in names:
        validate_device_name(name)
        if name not in devices:
            devices[name] = new_client_id(name)
            added.append(name)
    sec["devices"] = devices
    return added


# --------------------------------------------------------------------------- P8 per-device logins
# Every device has its own VLESS/TUIC UUID, Hysteria 2 and TUIC passwords, SS-2022 user key
# (multi-user, behind the server PSK), WireGuard peer, subscription token and portal page, plus
# a second login set "<device>-traffic" for Traffic mode's dns_path = "tunnel" (F4): the server
# lets that login's DNS out to the device's own resolver instead of answering it from AdGuard.
LEGACY_DEVICE = "pc"
TRAFFIC_SUFFIX = "-traffic"
WG_SERVER_IP = "10.8.0.1"


def _new_login() -> dict:
    return {"uuid": str(uuid.uuid4()), "hy2_password": secrets.token_urlsafe(24),
            "tuic_password": secrets.token_urlsafe(24), "anytls_password": secrets.token_urlsafe(24),
            "ss2022_key": base64.b64encode(secrets.token_bytes(32)).decode("ascii")}  # = sing-box rand --base64 32


def _wg_keypair() -> tuple[str, str]:
    """A WireGuard key pair (X25519, base64), the same as `wg genkey | wg pubkey`."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    key = X25519PrivateKey.generate()
    raw = serialization.Encoding.Raw
    priv = key.private_bytes(raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub = key.public_key().public_bytes(raw, serialization.PublicFormat.Raw)
    return base64.b64encode(priv).decode("ascii"), base64.b64encode(pub).decode("ascii")


def _wg_psk() -> str:
    """A WireGuard pre-shared key (256 random bits, base64; the same as `wg genpsk`). WireGuard
    mixes it into every handshake, so a recorded session stays secret even if X25519 is broken
    one day (post-quantum protection, as the WireGuard paper recommends)."""
    return base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def _free_wg_ip(used: set) -> str:
    for host in ipaddress.ip_network(WG_SUBNET).hosts():
        if str(host) != WG_SERVER_IP and str(host) not in used:
            return str(host)
    raise SystemExit(f"The WireGuard pool {WG_SUBNET} is full; remove a device first")


def ensure_device_logins(sec: dict) -> list[str]:
    """Logins for every device in sec["devices"]; removed devices lose theirs. On the first run
    (a deployment from before P8) the device 'pc', or the first one, inherits the logins every
    client uses today (UUID, passwords, WireGuard key and 10.8.0.2, subscription token), so
    nothing breaks; only SS-2022 needs a re-sync, as it becomes multi-user. Returns new names."""
    names = sorted(sec.get("devices") or {})
    logins = {n: v for n, v in (sec.get("device_logins") or {}).items() if n in names}
    added = []
    if not sec.get("device_logins") and names:
        heir = LEGACY_DEVICE if LEGACY_DEVICE in names else names[0]
        logins[heir] = {"uuid": sec["uuid"], "hy2_password": sec["hy2_password"],
                        "tuic_password": sec["tuic_password"], "ss2022_key": _new_login()["ss2022_key"],
                        "wg_private_key": sec["wg_client_private_key"], "wg_public_key": sec["wg_client_public_key"],
                        "wg_ip": str(sec.get("wg_client_ip") or "10.8.0.2/24").split("/")[0],
                        "sub_token": sec["sub_token"], "traffic": _new_login()}
        added.append(heir)
    used = {v["wg_ip"] for v in logins.values()} | {v["previous"]["wg_ip"] for v in logins.values() if v.get("previous")}
    for name in names:
        if name in logins:
            continue
        priv, pub = _wg_keypair()
        ip = _free_wg_ip(used)
        used.add(ip)
        logins[name] = {**_new_login(), "wg_private_key": priv, "wg_public_key": pub, "wg_ip": ip, "sub_token": new_sub_token(), "traffic": _new_login()}
        added.append(name)
    for login in logins.values():   # devices from before pre-shared keys get one now
        if not login.get("wg_psk"):
            login["wg_psk"] = _wg_psk()
        for lg in (login, login.get("traffic") or {}):   # and from before the AnyTLS route
            if not lg.get("anytls_password"):
                lg["anytls_password"] = secrets.token_urlsafe(24)
    sec["device_logins"] = logins
    return added


# Which per-device login fields each rotation group renews (P8): since the server's users,
# WireGuard peers and portal tokens come from device_logins, rotating only the shared keys
# would leave every device's old credentials working.
_DEVICE_ROTATION = {"uuid": ("uuid",), "hysteria2": ("hy2_password",), "tuic": ("tuic_password",),
                    "anytls": ("anytls_password",), "shadowsocks": ("ss2022_key",), "wireguard": ("wg",),
                    "tokens": ("sub_token",)}


def rotate_device_logins(sec: dict, group: str) -> None:
    fresh = _new_login
    for login in (sec.get("device_logins") or {}).values():
        if group in ("uuid", "wireguard"):
            # A manual rotation revokes: the keys a scheduled rotation left working for its grace
            # period (UUIDs and the WireGuard peer) stop now, not up to 14 days later.
            login.pop("previous", None)
        for field in _DEVICE_ROTATION.get(group, ()):
            if field == "wg":
                login["wg_private_key"], login["wg_public_key"] = _wg_keypair()
                login["wg_psk"] = _wg_psk()
            elif field == "sub_token":
                login["sub_token"] = new_sub_token()
            else:
                login[field] = fresh()[field]
                login["traffic"][field] = fresh()[field]


# Scheduled key rotation (setting key_rotation_days, 0 = off): every device gets a new UUID (its
# VLESS, TUIC and backup-route VMess key, for itself and its -traffic login) and a new WireGuard
# key pair, pre-shared key and address. The previous ones keep working for this grace period,
# while the Windows client's daily refresh task and the phone apps' profile auto-update fetch the
# new ones from the portal; then the server drops them.
KEY_ROTATION_GRACE_DAYS = 14
KEY_ROTATION_MIN_DAYS = 30


def key_rotation_days(sec: dict) -> int:
    raw = str(sec.get("key_rotation_days", 0)).strip()
    if not re.fullmatch(r"\d{1,3}", raw) or not (int(raw) == 0 or KEY_ROTATION_MIN_DAYS <= int(raw) <= 365):
        raise SystemExit(f"key_rotation_days must be 0 (off) or {KEY_ROTATION_MIN_DAYS}-365, not {raw!r}")
    return int(raw)


def rotate_device_keys(sec: dict, now: int) -> None:
    logins = sec.get("device_logins") or {}
    used = {lg["wg_ip"] for lg in logins.values()}
    for lg in logins.values():
        lg["previous"] = {"uuid": lg["uuid"], "traffic_uuid": lg["traffic"]["uuid"],
                          "wg_public_key": lg["wg_public_key"], "wg_psk": lg.get("wg_psk", ""),
                          "wg_ip": lg["wg_ip"], "until": now + KEY_ROTATION_GRACE_DAYS * 86400}
        lg["uuid"], lg["traffic"]["uuid"] = str(uuid.uuid4()), str(uuid.uuid4())
        lg["wg_private_key"], lg["wg_public_key"] = _wg_keypair()
        lg["wg_psk"] = _wg_psk()
        lg["wg_ip"] = _free_wg_ip(used | {lg["previous"]["wg_ip"]})
        used.add(lg["wg_ip"])
    sec["keys_rotated_at"] = now


def scheduled_rotation(sec: dict, now: int) -> str:
    """What the daily timer does: 'rotated', 'expired' (a grace period ended), 'started' (the
    clock started: the first run after the setting was switched on) or '' (nothing)."""
    logins = sec.get("device_logins") or {}
    expired = False
    for lg in logins.values():
        if lg.get("previous") and int(lg["previous"].get("until", 0)) <= now:
            del lg["previous"]
            expired = True
    days = key_rotation_days(sec)
    if not days or not logins:
        return "expired" if expired else ""
    last = int(sec.get("keys_rotated_at") or 0)
    if not last:
        sec["keys_rotated_at"] = now
        return "expired" if expired else "started"
    if now - last >= days * 86400 and not any(lg.get("previous") for lg in logins.values()):
        rotate_device_keys(sec, now)
        return "rotated"
    return "expired" if expired else ""


def uuid_users(sec: dict) -> list[tuple[str, str, dict]]:
    """(name, uuid, login) for VLESS, TUIC and VMess: every login's UUID and, during a rotation's
    grace period, its previous one under the same name (so routing treats both alike)."""
    out = [(n, lg["uuid"], lg) for n, lg in vpn_users(sec)]
    for name, lg in sorted((sec.get("device_logins") or {}).items()):
        prev = lg.get("previous") or {}
        if prev.get("uuid"):
            out.append((name, prev["uuid"], lg))
        if prev.get("traffic_uuid"):
            out.append((name + TRAFFIC_SUFFIX, prev["traffic_uuid"], lg["traffic"]))
    return out


def vpn_users(sec: dict) -> list[tuple[str, dict]]:
    """(name, login) for every server-side user: each device and its "-traffic" twin."""
    out = []
    for name, login in sorted((sec.get("device_logins") or {}).items()):
        out.append((name, login))
        out.append((name + TRAFFIC_SUFFIX, login["traffic"]))
    return out


def default_device(sec: dict) -> str:
    logins = sec.get("device_logins") or {}
    if not logins:
        raise SystemExit("No device logins yet; run `fortressctl unlock` or deploy.sh to create them")
    return LEGACY_DEVICE if LEGACY_DEVICE in logins else sorted(logins)[0]


def device_params(sec: dict, name: str) -> dict:
    """What a client of device `name` needs, under the keys the profile renderers already use."""
    logins = sec.get("device_logins") or {}
    if name not in logins:
        raise SystemExit(f"No device '{name}'")
    lg, tr, psk = logins[name], logins[name]["traffic"], sec["ss2022_password"]
    return {"device": name, "uuid": lg["uuid"], "hy2_password": lg["hy2_password"],
            "tuic_password": lg["tuic_password"], "anytls_password": lg.get("anytls_password", ""),
            "ss2022_password": f"{psk}:{lg['ss2022_key']}",
            "wg_client_private_key": lg["wg_private_key"], "wg_client_ip": f"{lg['wg_ip']}/24",
            "wg_preshared_key": lg.get("wg_psk", ""),
            "sub_token": lg["sub_token"],
            "traffic_login": {"uuid": tr["uuid"], "hy2_password": tr["hy2_password"],
                              "tuic_password": tr["tuic_password"], "anytls_password": tr.get("anytls_password", ""),
                              "ss2022_password": f"{psk}:{tr['ss2022_key']}"}}


def device_endpoints(sec: dict, name: str) -> dict:
    """What a device pastes into its OS, browser or router (F3 listener plan)."""
    d, cid = sec["dns_domain"], sec["devices"][name]
    out = {"doh": f"https://{d}:8445/dns-query/{cid}", "dot": f"{cid}.{d}", "doq": f"quic://{cid}.{d}"}
    if doh_on_443_active(sec):
        out["doh_443"] = f"https://{d}/dns-query/{cid}"
    return out

# F1: one DNS address, reachable from every tunnel, held by a dummy interface on the VPS.
DEFAULT_DNS_VIP = "10.255.255.53"
# Addresses the VIP must never collide with: the WireGuard pool and the client TUN network.
RESERVED_NETS = ("10.8.0.0/24", "172.19.0.0/30")

# B17: AdGuard talks to the internet only over encrypted DNS.
# B17: ready-made encrypted DNS services, one DoH address each, so "spread" shares the lookups
# per service. AdGuard blocks ads itself; where a service has a malware-blocking variant it is
# used. Each service sees only the server's address, never a device's (no client subnet).
UPSTREAM_PRESETS = {
    "quad9": "https://dns.quad9.net/dns-query",                     # Swiss non-profit, no IP logs; malware
    "mullvad": "https://base.dns.mullvad.net/dns-query",            # no logs; ads, trackers, malware
    "cloudflare": "https://security.cloudflare-dns.com/dns-query",  # logs deleted within 25 h; malware
    "controld": "https://freedns.controld.com/p1",                  # free, no logs on free plan; malware
    "google": "https://dns.google/dns-query",                       # keeps some logs
    "adguard": "https://unfiltered.adguard-dns.com/dns-query",
    "nextdns": "https://dns.nextdns.io/dns-query",                  # anonymous use, no filtering
    "dns4eu": "https://protective.joindns4.eu/dns-query",           # EU resolver; malware
}
# Owner 2026-12-08: post-quantum only, also on the hop from this server to the DNS services.
# Measured 2026-12-08 (a TLS 1.3 ClientHello offering X25519MLKEM768): these four agree on it;
# quad9, mullvad, controld and dns4eu answer with classical X25519 only, so they are refused
# until they offer it (re-measure: docs in README "Upstream DNS").
PQ_PRESETS = ("cloudflare", "google", "adguard", "nextdns")
DEFAULT_UPSTREAMS = ("cloudflare", "adguard", "nextdns")
# Earlier defaults: replaced by DEFAULT_UPSTREAMS on upgrade (a custom list stays).
CLASSICAL_DEFAULT_UPSTREAMS = ("quad9", "mullvad", "cloudflare", "controld")
V3_FIRST_UPSTREAMS = (
    "https://dns.quad9.net/dns-query",
    "tls://dns.quad9.net",
    "https://security.cloudflare-dns.com/dns-query",
    "tls://security.cloudflare-dns.com",
)
ENCRYPTED_SCHEMES = ("https://", "tls://", "quic://", "h3://", "sdns://")
DNS_RESOLVERS = ("spread", "recursive")
UNBOUND_ADDR = "127.0.0.1:5335"   # the recursive resolver; loopback only, never in the firewall


def validate_upstreams(upstreams) -> list[str]:
    """Preset names (see UPSTREAM_PRESETS) or encrypted DNS addresses; plain DNS is refused."""
    items = [u.strip() for u in (upstreams.split(",") if isinstance(upstreams, str) else upstreams) if u.strip()]
    if not items:
        raise SystemExit("upstreams: at least one encrypted DNS upstream is required")
    for u in items:
        if u.lower() in UPSTREAM_PRESETS:
            if u.lower() not in PQ_PRESETS:
                raise SystemExit(f"upstream {u!r} refused: it offers no post-quantum key exchange (measured "
                                 f"2026-12-08); use {', '.join(PQ_PRESETS)} or an encrypted DNS address")
            continue
        if not u.startswith(ENCRYPTED_SCHEMES) or not re.fullmatch(r"[A-Za-z0-9:/.\-_\[\]%{}=+~@]+", u):
            raise SystemExit(f"upstream {u!r} refused: a preset ({', '.join(UPSTREAM_PRESETS)}) or encrypted "
                             f"DNS ({', '.join(ENCRYPTED_SCHEMES)})")
    return [u.lower() if u.lower() in UPSTREAM_PRESETS else u for u in items]


def upstream_addresses(upstreams) -> list[str]:
    """The DoH/DoT/DoQ addresses AdGuard gets, presets resolved; each listed once."""
    out: list[str] = []
    for u in validate_upstreams(upstreams):
        addr = UPSTREAM_PRESETS.get(u, u)
        if addr not in out:
            out.append(addr)
    return out


def validate_dns_resolver(value: str) -> str:
    v = (value or "spread").strip().lower()
    if v not in DNS_RESOLVERS:
        raise SystemExit(f"dns_resolver must be one of {', '.join(DNS_RESOLVERS)}")
    return v


def validate_dns_vip(vip: str, wan_cidr: str = "") -> str:
    try:
        ip = ipaddress.IPv4Address(vip)
    except ValueError:
        raise SystemExit(f"dns_vip {vip!r} is not an IPv4 address") from None
    if not ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified:
        raise SystemExit(f"dns_vip {vip} must be a private, routable address (e.g. {DEFAULT_DNS_VIP})")
    nets = [ipaddress.ip_network(n) for n in RESERVED_NETS]
    if wan_cidr:
        nets.append(ipaddress.ip_interface(wan_cidr).network)
    for net in nets:
        if ip in net:
            raise SystemExit(f"dns_vip {vip} overlaps {net}; choose an address outside it")
    return vip

# relative path -> (owner, group, mode)
OWNERSHIP_PLAN: dict[str, tuple[str, str, int]] = {
    ".": ("root", TRAVERSE_GROUP, 0o750),
    SECRETS_FILE: ("root", "root", 0o600),
    "sing-box.json": (SVC_SINGBOX, SVC_SINGBOX, 0o600),
    "portal.json": (SVC_PORTAL, SVC_PORTAL, 0o600),
    "adguard": (SVC_DNS, SVC_DNS, 0o700),
    "adguard/AdGuardHome.yaml": (SVC_DNS, SVC_DNS, 0o600),
    "tls": ("root", TLS_GROUP, 0o750),
    "tls/*": ("root", TLS_GROUP, 0o640),
    "lego": ("root", "root", 0o700),
    "lego/*": ("root", "root", 0o600),
    "wg": ("root", "root", 0o700),
    "wg/wg0.conf": ("root", "root", 0o600),
    "nginx": (SVC_NGINX, SVC_NGINX, 0o700),            # F3: SNI router for TCP 443 (no secrets)
    NGINX_CONF: (SVC_NGINX, SVC_NGINX, 0o600),
    "unbound": ("root", "root", 0o700),   # dns_resolver = recursive; read by Unbound as root
    UNBOUND_CONF: ("root", "root", 0o600),  # before it drops to its own user
    # Read by systemd (PID 1) through EnvironmentFile=, so it can stay root-only.
    "wstunnel.env": ("root", "root", 0o600),
    "acme.env": ("root", "root", 0o600),      # B1: renewal credentials
    "dns-provider.env": ("root", "root", 0o600),  # P5: credentials of a non-DuckDNS DNS provider
    ".vault-key": ("root", "root", 0o600),    # B1: unattended re-seal while unlocked
    ".unlocked": ("root", "root", 0o600),     # B2: services start only when present
}


def validate_ipv6_mode(value: str) -> str:
    v = str(value or "auto").strip().lower()
    if v not in IPV6_MODES:
        raise SystemExit(f"ipv6 must be one of {', '.join(IPV6_MODES)}")
    return v


def detect_server_ipv6() -> str:
    """This server's public IPv6 address: a global address on the interface of an IPv6 default
    route. Empty when there is none (or `ip` is missing), and then everything stays IPv4.
    FORTRESS_SERVER_IPV6 (tests) replaces the lookup."""
    if "FORTRESS_SERVER_IPV6" in os.environ:
        return os.environ["FORTRESS_SERVER_IPV6"]

    def ip_json(*args: str) -> list:
        res = subprocess.run(["ip", "-j", "-6", *args], capture_output=True, text=True, check=True, timeout=10)
        return json.loads(res.stdout or "[]")

    try:
        devs = [r.get("dev") for r in ip_json("route", "show", "default") if r.get("dev")]
        for dev in devs:
            for link in ip_json("addr", "show", "dev", dev, "scope", "global"):
                for a in link.get("addr_info", []):
                    ip = ipaddress.IPv6Address(a.get("local", "::"))
                    if ip.is_global and not a.get("tentative") and not a.get("dadfailed") and not a.get("deprecated"):
                        return str(ip)
    except (OSError, subprocess.CalledProcessError, ValueError, json.JSONDecodeError):
        pass
    return ""


def ipv6_active(sec: dict) -> bool:
    """IPv6 through the tunnels: setting not off, and the server found its own IPv6 at render."""
    return validate_ipv6_mode(sec.get("ipv6", "auto")) == "auto" and bool(sec.get("server_ipv6"))


def wg_ipv6_for(ipv4: str) -> str:
    """A WireGuard peer's private IPv6 address, derived from its IPv4 one (10.8.0.N -> ...:8::N,
    the same address clients already carry for their IPv6 route)."""
    return WG_SUBNET6.split("/")[0] + str(ipaddress.IPv4Address(ipv4)).rsplit(".", 1)[1]


def client_params(sec: dict, device: str = "") -> dict:
    """One device's client parameters (P8; default: 'pc' or the first device). Other devices'
    ClientIDs are left out, so one device's page never shows another's."""
    p = {k: sec.get(k, "") for k in CLIENT_KEYS}
    p["ipv6"] = ipv6_active(sec)   # clients route IPv6 through the tunnel instead of refusing it
    p["server_ipv6"] = sec.get("server_ipv6", "") if p["ipv6"] else ""   # the expected IPv6 exit (checks)
    p["doh_on_443"] = doh_on_443_active(sec)
    p["admin_access"] = sec.get("admin_access", "public")
    # F6: the backup route reaches clients only while it is on (empty = no such profile).
    p["cdn_host"] = sec.get("cdn_host", "") if cdn_active(sec) else ""
    p["cdn_path"] = sec.get("cdn_path", "") if cdn_active(sec) else ""
    # The address clients dial (no DNS lookup on the device). None found: no backup route.
    p["cdn_ipv4"] = lookup_cdn_ipv4(p["cdn_host"], str(sec.get("server_ipv4", ""))) if p["cdn_host"] else []
    if not p["cdn_ipv4"]:
        p["cdn_host"] = p["cdn_path"] = ""
    p["anytls_host"] = anytls_host(sec)   # the post-quantum TCP route (empty = none)
    p["pq_quic_only"] = pq_quic_only(sec)       # what the live checks expect
    p["portal_pq_only"] = portal_pq_only(sec)
    if sec.get("device_logins"):
        name = device or default_device(sec)
        p.update(device_params(sec, name))
        p["devices"] = {name: sec["devices"][name]} if name in (sec.get("devices") or {}) else {}
    else:
        p["devices"] = dict(sec.get("devices") or {})
    return p


def portal_params(sec: dict) -> dict:
    """portal.json: the default device's parameters plus every device's own set (P8), which the
    portal picks by subscription token."""
    p = client_params(sec)
    if sec.get("device_logins"):
        p["device_params"] = {n: {**device_params(sec, n), "devices": {n: sec["devices"][n]}}
                              for n in sec["device_logins"]}
    return p


def plan_for(rel: str, is_dir: bool) -> tuple[str, str, int]:
    """Owner, group and mode for a path relative to RAM_DIR. Unlisted paths are root-only."""
    if rel in OWNERSHIP_PLAN:
        return OWNERSHIP_PLAN[rel]
    top = rel.split("/", 1)[0]
    if is_dir and top in OWNERSHIP_PLAN:
        return OWNERSHIP_PLAN[top]  # nested directories inherit their top-level directory's plan
    if not is_dir and f"{top}/*" in OWNERSHIP_PLAN:
        return OWNERSHIP_PLAN[f"{top}/*"]
    return ("root", "root", 0o700 if is_dir else 0o600)


def _plan_ids(rel: str, is_dir: bool) -> tuple[int | None, int | None, int]:
    """(uid, gid, mode) for a path relative to RAM_DIR; uid/gid are None where ownership is not
    changed (Windows test hosts and unprivileged renders: permission bits only)."""
    owner, group, mode = plan_for(rel, is_dir)
    if pwd is None or grp is None or os.geteuid() != 0:
        return None, None, mode
    try:
        uid, gid = pwd.getpwnam(owner).pw_uid, grp.getgrnam(group).gr_gid
    except KeyError:
        # v2 host where ram-runtime.sh has not created the per-service accounts yet: keep the v2
        # layout (root:fortress, group-readable) so the running v2 services do not lose access.
        try:
            gid = grp.getgrnam(TRAVERSE_GROUP).gr_gid
        except KeyError:
            raise SystemExit(f"Service account {owner}/{group} missing; run server/ram-runtime.sh first") from None
        print(f"WARNING: account {owner}/{group} missing; using legacy root:{TRAVERSE_GROUP} for {rel}",
              file=sys.stderr)
        uid = 0
        mode |= 0o050 if is_dir else 0o040
    return uid, gid, mode


def _place(path: pathlib.Path) -> None:
    """chmod/chown `path` according to OWNERSHIP_PLAN (no-op ownership on Windows test hosts).
    A symbolic link is refused: some folders belong to a service (adguard/, nginx/), and root
    must never be steered by a link planted there into changing a file elsewhere."""
    if path.is_symlink():
        raise SystemExit(f"Refusing a symbolic link in the RAM folder: {path}")
    rel = "." if path == RAM_DIR else path.relative_to(RAM_DIR).as_posix()
    uid, gid, mode = _plan_ids(rel, path.is_dir())
    if uid is not None:
        os.chown(path, uid, gid, follow_symlinks=False)
    os.chmod(path, mode)


def _write_placed(path: pathlib.Path, text: str) -> None:
    """Write a rendered file safely, also inside a folder a service owns: a fresh temporary file
    (O_EXCL, never through a link), owner and mode set on the open file, then renamed into place
    (a rename replaces a link rather than following it). Nothing is changed by path afterwards."""
    path.parent.mkdir(parents=True, exist_ok=True)
    rel = path.relative_to(RAM_DIR).as_posix()
    uid, gid, mode = _plan_ids(rel, False)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            if uid is not None:
                os.fchown(f.fileno(), uid, gid)
            if os.name != "nt":
                os.fchmod(f.fileno(), mode)
        if os.name == "nt":
            os.chmod(tmp, mode)   # Windows test hosts: no fchmod before Python 3.13
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def read_passphrase(args: argparse.Namespace, confirm: bool = False) -> str:
    """S4: the passphrase never travels on a command line.

    --pass-stdin: one line from stdin (typed without echo when stdin is a terminal), so remote
    callers can pipe it over the SSH channel. Otherwise FORTRESS_VAULT_PASS or an interactive prompt.
    """
    if getattr(args, "pass_file", ""):
        pw = pathlib.Path(args.pass_file).read_text(encoding="utf-8").strip("\r\n")
    elif getattr(args, "pass_stdin", False):
        if sys.stdin.isatty():
            pw = getpass.getpass("Vault passphrase: ")
            if confirm and getpass.getpass("Repeat vault passphrase: ") != pw:
                raise SystemExit("Passphrases do not match")
        else:
            pw = sys.stdin.readline().rstrip("\r\n")
    else:
        pw = os.environ.get("FORTRESS_VAULT_PASS") or getpass.getpass("Vault passphrase: ")
    if not pw:
        raise SystemExit("Refusing an empty vault passphrase")
    return pw


# The passphrase becomes the vault key through a KDF header kept beside the ciphertext:
#   v2 (SFVAULT2): a 16-byte salt for PBKDF2-SHA256, 600,000 rounds. Still opened; written only
#                  where Argon2id is missing (cryptography older than 44).
#   v3 (SFVAULT3): Argon2id (RFC 9106's second recommended setting: 64 MiB, 3 passes, 4 lanes).
#                  Memory-hard, so guessing the passphrase on GPUs or ASICs costs far more. The
#                  header (KDF id, memory, passes, lanes, salt) is authenticated with the data.
VAULT_MAGIC3 = b"SFVAULT3"
KDF_ARGON2ID = 1
ARGON2_MEMORY_KIB, ARGON2_PASSES, ARGON2_LANES = 64 * 1024, 3, 4
_ARGON2_HDR = struct.Struct("!BIBB")   # kdf id, memory (KiB), passes, lanes; then the 16-byte salt


def _argon2id(salt: bytes, memory_kib: int, passes: int, lanes: int, secret: bytes) -> bytes:
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    return Argon2id(salt=salt, length=32, iterations=passes, lanes=lanes, memory_cost=memory_kib).derive(secret)


def argon2_available() -> bool:
    try:
        _argon2id(b"\0" * 16, 8, 1, 1, b"probe")
        return True
    except Exception:  # noqa: BLE001 - ImportError or UnsupportedAlgorithm (old cryptography/OpenSSL)
        return False


def new_kdf_header() -> bytes:
    """A fresh salt with the KDF settings for a new seal: Argon2id where available, else PBKDF2."""
    salt = os.urandom(16)
    if argon2_available():
        return _ARGON2_HDR.pack(KDF_ARGON2ID, ARGON2_MEMORY_KIB, ARGON2_PASSES, ARGON2_LANES) + salt
    return salt


def _derive_key(passphrase: str, hdr: bytes) -> bytes:
    secret = passphrase.encode("utf-8")
    if len(hdr) == 16:   # v2: the salt alone
        return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=hdr, iterations=600_000,
                          backend=default_backend()).derive(secret)
    if len(hdr) != _ARGON2_HDR.size + 16:
        raise ValueError("Invalid vault header or corrupt file")
    kdf, mem, passes, lanes = _ARGON2_HDR.unpack(hdr[:_ARGON2_HDR.size])
    # Bounds, so a tampered header cannot make an unlock eat the server's memory.
    if kdf != KDF_ARGON2ID or not (8 * lanes <= mem <= 1024 * 1024 and 1 <= passes <= 16 and 1 <= lanes <= 16):
        raise ValueError("Invalid vault header or corrupt file")
    return _argon2id(hdr[_ARGON2_HDR.size:], mem, passes, lanes, secret)


def seal_vault(bundle: dict, passphrase: str | None, out_path: pathlib.Path | None = None, *,
               salt: bytes | None = None, key: bytes | None = None) -> tuple[bytes, bytes]:
    """Encrypt `bundle` to out_path (default: VAULT_PATH, read at call time). Pass a passphrase
    (fresh salt and KDF settings), or a salt+key pair taken from an earlier unseal so unattended
    jobs can re-seal without the passphrase (B1); `salt` is then the whole KDF header, which keeps
    the vault's format. Every seal uses a fresh random nonce. Returns (salt, key)."""
    out_path = out_path or VAULT_PATH
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if key is None:
        if not passphrase:
            raise ValueError("seal_vault needs a passphrase or a salt+key pair")
        salt = new_kdf_header()
        key = _derive_key(passphrase, salt)
    # A real check, not an assert: `python -O` would skip an assert and seal with a bad key.
    if salt is None or len(salt) not in (16, _ARGON2_HDR.size + 16) or len(key) != 32:
        raise ValueError("seal_vault: invalid salt or key")
    nonce = os.urandom(12)
    plaintext = json.dumps(bundle, sort_keys=True).encode("utf-8")
    if len(salt) == 16:
        head, aad = VAULT_MAGIC + salt, VAULT_MAGIC
    else:
        head = aad = VAULT_MAGIC3 + bytes([len(salt)]) + salt
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    # A temporary file of its own (two writers never share one), on disk before the rename.
    fd, tmp = tempfile.mkstemp(dir=out_path.parent, prefix=f".{out_path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(head + nonce + ct)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, out_path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return salt, key


def vault_kdf(in_path: pathlib.Path | None = None) -> str:
    """Which KDF a sealed vault uses: 'argon2id' or 'pbkdf2' (for checks and status)."""
    return "argon2id" if (in_path or VAULT_PATH).read_bytes()[:8] == VAULT_MAGIC3 else "pbkdf2"


def unseal_vault_with_key(passphrase: str, in_path: pathlib.Path | None = None) -> tuple[dict, bytes, bytes]:
    raw = (in_path or VAULT_PATH).read_bytes()
    magic = raw[:8]
    if magic == VAULT_MAGIC and len(raw) >= 8 + 28:
        salt, aad, rest = raw[8:24], VAULT_MAGIC, raw[24:]
    elif magic == VAULT_MAGIC3 and len(raw) > 9 and len(raw) >= 9 + raw[8] + 28:
        n = raw[8]
        salt, rest = raw[9:9 + n], raw[9 + n:]
        aad = raw[:9 + n]
    else:
        raise ValueError("Invalid vault header or corrupt file")
    nonce, ct = rest[:12], rest[12:]
    key = _derive_key(passphrase, salt)
    pt = AESGCM(key).decrypt(nonce, ct, aad)
    return json.loads(pt.decode("utf-8")), salt, key


def unseal_vault(passphrase: str, in_path: pathlib.Path | None = None) -> dict:
    return unseal_vault_with_key(passphrase, in_path)[0]


def _gen_reality() -> dict:
    kp_out = _run([str(BIN_DIR / "sing-box"), "generate", "reality-keypair"])
    m_priv = re.search(r"PrivateKey:\s*(\S+)", kp_out)
    m_pub = re.search(r"PublicKey:\s*(\S+)", kp_out)
    if not (m_priv and m_pub):
        raise RuntimeError("Failed parsing sing-box reality-keypair output")
    return {"reality_private_key": m_priv.group(1), "reality_public_key": m_pub.group(1),
            "reality_short_id": secrets.token_hex(8)}


def _gen_shadowsocks() -> dict:
    return {"ss2022_password": _run([str(BIN_DIR / "sing-box"), "generate", "rand", "--base64", "32"])}


def _gen_wireguard() -> dict:
    srv = _run(["wg", "genkey"])
    cli = _run(["wg", "genkey"])
    return {"wg_server_private_key": srv, "wg_server_public_key": _run(["wg", "pubkey"], stdin_data=srv + "\n"),
            "wg_client_private_key": cli, "wg_client_public_key": _run(["wg", "pubkey"], stdin_data=cli + "\n")}


def new_cdn_path() -> str:
    """F6: the secret WebSocket path of the backup route; the server answers no other path."""
    return "/" + secrets.token_urlsafe(18)


def new_sub_token() -> str:
    """A device's portal token: it opens every key of that device, so 256 random bits (tokens
    from before were 128 bits and keep working until `fortressctl rotate tokens`)."""
    return "ft_sec_" + secrets.token_hex(32)


def new_anytls_label() -> str:
    """The random first label of the post-quantum TCP route's name (64 bits, DNS-safe)."""
    return secrets.token_hex(8)


# B3: rotation is explicit and per group; everything else is reused on every deploy.
ROTATION_GROUPS = {
    "uuid": lambda: {"uuid": str(uuid.uuid4())},  # shared by VLESS and TUIC
    "reality": _gen_reality,
    "hysteria2": lambda: {"hy2_password": secrets.token_urlsafe(24),
                          "salamander_password": secrets.token_urlsafe(24)},
    "tuic": lambda: {"tuic_password": secrets.token_urlsafe(24)},
    "anytls": lambda: {"anytls_password": secrets.token_urlsafe(24)},
    "shadowsocks": _gen_shadowsocks,
    "wireguard": _gen_wireguard,
    "tokens": lambda: {"sub_token": new_sub_token(), "doh_token": "doh_" + secrets.token_hex(32),
                       "wstunnel_path_prefix": secrets.token_urlsafe(18), "cdn_path": new_cdn_path(),
                       "anytls_label": new_anytls_label()},
}
SETTING_KEYS = ("domain", "server_ipv4", "reality_sni", "nextdns_id")


def generate_secrets(domain: str, server_ipv4: str, reality_sni: str, nextdns_id: str = "") -> dict:
    sec: dict = {"version": 3, "server_ipv4": server_ipv4, "domain": domain,
                 "reality_sni": reality_sni, "nextdns_id": nextdns_id}
    for gen in ROTATION_GROUPS.values():
        sec.update(gen())
    sec.update({"wg_client_ip": "10.8.0.2/24", "portal_port": 8443, "doh_port": 8445, "wstunnel_port": 8080,
                "dns_vip": DEFAULT_DNS_VIP, "upstreams": list(DEFAULT_UPSTREAMS)})
    return sec


# --------------------------------------------------------------------------- v3 upgrade (rule 7)
SECRETS_VERSION = 3
ADMIN_BCRYPT_COST = 12


def new_admin_password() -> str:
    return secrets.token_urlsafe(24)  # 32 characters, ~192 bits


def bcrypt_hash(password: str) -> str:
    import bcrypt  # python3-bcrypt (apt); imported lazily so tooling without it still loads

    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=ADMIN_BCRYPT_COST)).decode("ascii")


def set_admin_password(sec: dict) -> None:
    """S9: (re)generate the AdGuard admin password. Only the bcrypt hash is stored; the
    plaintext is printed once, here, and never written anywhere."""
    user = sec.get("adguard_admin_user") or ("fortress-" + secrets.token_hex(3))
    password = new_admin_password()
    sec["adguard_admin_user"] = user
    sec["adguard_admin_bcrypt"] = bcrypt_hash(password)
    print("=" * 64)
    print("AdGuard Home admin login (shown once; reset with `fortressctl admin-password reset`):")
    print(f"  user:     {user}")
    print(f"  password: {password}")
    print("=" * 64)


def upgrade_secrets(sec: dict) -> bool:
    """Bring older secrets up to the current version. Only adds fields: every existing key,
    password and token is preserved, so v2 clients keep working. Returns True if changed."""
    changed = False
    if not (sec.get("adguard_admin_user") and sec.get("adguard_admin_bcrypt")):
        set_admin_password(sec)
        changed = True
    if not sec.get("wstunnel_path_prefix"):
        # S12: secret WebSocket upgrade path; the server rejects any other path.
        sec["wstunnel_path_prefix"] = secrets.token_urlsafe(18)
        changed = True
    if not re.fullmatch(_CDN_PATH_RE, str(sec.get("cdn_path") or "")):
        sec["cdn_path"] = new_cdn_path()  # F6: ready before the backup route is first switched on
        changed = True
    if not re.fullmatch(_ANYTLS_LABEL_RE, str(sec.get("anytls_label") or "")):
        sec["anytls_label"] = new_anytls_label()  # the post-quantum TCP route
        changed = True
    if not sec.get("anytls_password"):
        sec["anytls_password"] = secrets.token_urlsafe(24)
        changed = True
    if any(not lg.get("anytls_password") or not (lg.get("traffic") or {}).get("anytls_password")
           for lg in (sec.get("device_logins") or {}).values()):
        ensure_device_logins(sec)  # every device (and its -traffic twin) gets an AnyTLS password
        changed = True
    if not sec.get("dns_vip"):
        sec["dns_vip"] = DEFAULT_DNS_VIP  # F1
        changed = True
    if not sec.get("upstreams") or tuple(sec["upstreams"]) in (V3_FIRST_UPSTREAMS, CLASSICAL_DEFAULT_UPSTREAMS):
        sec["upstreams"] = list(DEFAULT_UPSTREAMS)  # B17; the first v3 default becomes the presets
        changed = True
    elif any(str(u).lower() in UPSTREAM_PRESETS and str(u).lower() not in PQ_PRESETS for u in sec["upstreams"]):
        # Owner 2026-12-08: post-quantum only. A stored list keeps its post-quantum services and
        # custom addresses; classical presets go (all gone: the defaults).
        kept = [u for u in sec["upstreams"] if str(u).lower() not in UPSTREAM_PRESETS or str(u).lower() in PQ_PRESETS]
        sec["upstreams"] = kept or list(DEFAULT_UPSTREAMS)
        print(f"DNS services: classical-only presets removed; now {', '.join(sec['upstreams'])} (post-quantum).")
        changed = True
    if sec.get("acme_email") == f"admin@{sec.get('domain', '')}":
        sec["acme_email"] = ""  # P14: that address was invented by v2 and never received mail
        changed = True
    if not sec.get("devices"):
        ensure_devices(sec, DEFAULT_DEVICES)
        changed = True
    if not sec.get("device_logins") or set(sec["device_logins"]) != set(sec["devices"]):
        ensure_device_logins(sec)  # P8; the first run keeps today's logins for 'pc'
        changed = True
    if int(sec.get("version", 2)) < SECRETS_VERSION:
        sec["version"] = SECRETS_VERSION
        changed = True
    return changed


def _collect_tls_tree() -> dict[str, str]:
    out: dict[str, str] = {}
    for sub in ("tls", "lego"):
        base = RAM_DIR / sub
        if base.exists():
            for p in base.rglob("*"):
                if p.is_file():
                    rel = p.relative_to(RAM_DIR).as_posix()
                    out[rel] = base64.b64encode(p.read_bytes()).decode("ascii")
    return out


def _restore_tls_tree(files: dict[str, str]) -> None:
    root = RAM_DIR.resolve()
    for rel, b64 in files.items():
        target = (RAM_DIR / rel).resolve()
        if root not in target.parents or rel.split("/", 1)[0] not in ("tls", "lego"):
            continue
        # Checked on the resolved path, then spelled under RAM_DIR again, so the ownership plan
        # finds it even when RAM_DIR itself is reached another way (a link, a short Windows name).
        target = RAM_DIR / target.relative_to(root)
        target.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(base64.b64decode(b64))
        _place(target)
    for sub in ("tls", "lego"):
        base = RAM_DIR / sub
        if base.exists():
            for d in [base, *[p for p in base.rglob("*") if p.is_dir()]]:
                _place(d)


def _yaml_list(key: str, items: list[str], indent: int = 2) -> str:
    pad = " " * indent
    for item in items:
        if not re.fullmatch(r"[A-Za-z0-9.:/-]+", item):
            raise SystemExit(f"Refusing unsafe characters in AdGuard {key}: {item!r}")
    if not items:
        return f"{pad}{key}: []"
    return f"{pad}{key}:\n" + "\n".join(f"{pad}  - {i}" for i in items)


def adguard_settings(sec: dict) -> dict:
    """AdGuard listener values. Without dns_domain: internal only (loopback + VIP), as in
    Phase 3. With it (F3): DoT/DoQ on the VPS address, HTTPS (DoH + login page) on 8445, and
    only the internal addresses plus registered ClientIDs get answers."""
    vip = validate_dns_vip(sec.get("dns_vip") or DEFAULT_DNS_VIP)
    tls_dir = (RAM_DIR / "tls").as_posix()
    out = {"http_address": "127.0.0.1:3001", "bind_hosts": ["127.0.0.1", vip],
           "ratelimit_whitelist": ["127.0.0.1", vip], "allowed_clients": [],
           "server_name": sec["domain"], "force_https": "false", "port_https": "0",
           "serve_http3": "false", "tls_dir": tls_dir}
    if not public_dns_enabled(sec):
        return out
    validate_feature_settings(sec)
    dns_domain = validate_dns_domain(sec["dns_domain"], sec["domain"], sec.get("dns_provider", DEFAULT_DNS_PROVIDER))
    vnic = str(sec.get("vnic_ip") or "")
    try:
        ipaddress.IPv4Address(vnic)
    except ValueError:
        raise SystemExit("Public DNS needs this VPS's own interface address (vnic_ip); re-run deploy.sh") from None
    if vnic in ("127.0.0.1", vip):
        raise SystemExit(f"vnic_ip {vnic} must be the VPS's network address, not loopback or the DNS VIP")
    ids = sorted(validate_client_id(c) for c in (sec.get("devices") or {}).values())
    if not ids:
        raise SystemExit("Public DNS is on but no device is registered (fortressctl device add <name>)")
    admin_public = sec.get("admin_access", "public") == "public"
    out.update({
        # AdGuard binds HTTPS to this address; plain port 3001 is never opened in the firewall.
        "http_address": f"{'0.0.0.0' if admin_public else vip}:3001",
        "bind_hosts": ["127.0.0.1", vip, vnic],
        # The internal addresses must stay, or the VPN loses DNS; the VPS address must NOT be
        # here, so public DoT/DoQ/DoH work only with a registered ClientID.
        "allowed_clients": ["127.0.0.1", vip, WG_SUBNET, *ids],
        "server_name": dns_domain, "force_https": "true", "port_https": "8445", "serve_http3": "true",
        "tls_dir": tls_dir + "/dns",
    })
    if doh_on_443_active(sec):
        # Everything via port 443 shares nginx's source address; it still needs a ClientID.
        out["ratelimit_whitelist"] = [*out["ratelimit_whitelist"], NGINX_SOURCE]
    return out


def render_nginx(sec: dict) -> str | None:
    """F3: nginx `stream` owns TCP 443 and routes on the TLS SNI without decrypting anything:
    the DNS name and its sub-names go to AdGuard (DoH on 443), the main name to the backup
    route's inbound (F6), the AnyTLS name to the post-quantum TCP route, everything else to
    VLESS-Reality."""
    if not nginx_wanted(sec):
        return None
    routes = []
    if doh_on_443_active(sec):
        d = validate_dns_domain(sec["dns_domain"], sec["domain"], sec.get("dns_provider", DEFAULT_DNS_PROVIDER))
        # `hostnames`: .{d} matches {d} itself and every name below it (ClientIDs in the SNI).
        routes.append(f"        .{d} 127.0.0.1:8445;")
    if cdn_active(sec):
        # F6: the CDN relay opens its connection with the main name, which nothing else uses on TCP
        # 443 (Reality shows its own server name). An exact name: sub-names still go to Reality.
        main = validate_main_domain(sec["domain"], sec.get("dns_provider", DEFAULT_DNS_PROVIDER))
        routes.append(f"        {main} 127.0.0.1:{CDN_PORT};")
    if anytls_active(sec):
        # An exact name, so it wins over any `.name` entry; every other sub-name still goes to Reality.
        validate_main_domain(sec["domain"], sec.get("dns_provider", DEFAULT_DNS_PROVIDER))
        routes.append(f"        {anytls_host(sec)} 127.0.0.1:{ANYTLS_PORT};")
    route_lines = "\n".join(routes)
    return f"""# Rendered by fortress-vault.py (F3 DoH on TCP 443, F6 backup route). No secrets in this file.
load_module {NGINX_STREAM_MODULE};
worker_processes 1;
# No `pid` here: fortress-nginx.service passes -g 'pid /run/fortress-nginx/nginx.pid;', and
# deploy.sh's root-run `nginx -t` a throwaway one, so it never leaves a root-owned pid file.
error_log stderr warn;
daemon off;

events {{
    worker_connections 1024;
}}

stream {{
    # `hostnames`: .<name> matches <name> and every name below it; a plain name only itself.
    map $ssl_preread_server_name $fortress_upstream {{
        hostnames;
{route_lines}
        default 127.0.0.1:{NGINX_REALITY_PORT};
    }}

    server {{
        listen 0.0.0.0:443;
        ssl_preread on;
        preread_timeout 10s;
        proxy_pass $fortress_upstream;
        # Not in AdGuard's allowed_clients: DoH through 443 needs a ClientID like any other.
        proxy_bind {NGINX_SOURCE};
        proxy_connect_timeout 5s;
        proxy_timeout 1h;
    }}
}}
"""


def render_unbound() -> str:
    """dns_resolver = recursive: Unbound on loopback asks each domain's own name servers, so no
    DNS service sees the lookups. Those questions travel unencrypted from the server (as all
    recursive DNS does); QNAME minimisation sends each name server only the part it needs.
    No logs, no remote control, DNSSEC validated, private answers refused (rebinding)."""
    host, port = UNBOUND_ADDR.split(":")
    private = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10",
               "127.0.0.0/8", "0.0.0.0/8", "fd00::/8", "fe80::/10", "::ffff:0:0/96")
    lines = [
        "server:",
        f"    interface: {host}@{port}",
        "    do-ip4: yes",
        "    do-ip6: no",
        "    do-udp: yes",
        "    do-tcp: yes",
        "    access-control: 0.0.0.0/0 refuse",
        "    access-control: 127.0.0.0/8 allow",
        '    username: "unbound"',
        '    chroot: ""',
        '    pidfile: ""',
        "    use-syslog: no",
        '    logfile: ""',
        "    verbosity: 0",
        "    log-queries: no",
        "    log-replies: no",
        "    hide-identity: yes",
        "    hide-version: yes",
        "    qname-minimisation: yes",
        "    aggressive-nsec: yes",
        "    harden-glue: yes",
        "    harden-dnssec-stripped: yes",
        "    harden-below-nxdomain: yes",
        "    use-caps-for-id: no",
        "    prefetch: yes",
        "    num-threads: 1",
        "    msg-cache-size: 8m",
        "    rrset-cache-size: 16m",
        "    edns-buffer-size: 1232",
        '    auto-trust-anchor-file: "/var/lib/unbound/root.key"',
        *[f"    private-address: {n}" for n in private],
        "remote-control:",
        "    control-enable: no",
        "",
    ]
    return "\n".join(lines)


# --------------------------------------------------------------------------- AdGuard dashboard choices
# What the owner may change in AdGuard's dashboard: block and allow lists, custom rules, blocked
# services, safe search, rewrites, query log and statistics. render_configs captures them from
# the running AdGuardHome.yaml into the vault and lays them over the template, so deploys,
# unlocks after a reboot and device changes keep them; fortress-agh-capture.path saves each
# dashboard change within seconds. Everything security-relevant (listeners, login, TLS, allowed
# clients, upstreams, rate limits) always comes from Fortress.
AGH_RUNNING = pathlib.Path("adguard") / "AdGuardHome.yaml"
# Not safebrowsing_enabled: Fortress keeps it off (it sends hashes of looked-up names to AdGuard).
AGH_FILTERING_KEYS = ("blocked_services", "safe_search", "rewrites", "rewrites_enabled", "parental_enabled",
                      "protection_enabled", "filtering_enabled", "filters_update_interval")
_REGISTRY = "https://adguardteam.github.io/HostlistsRegistry/assets/"
# Safe browsing without telling anyone what is looked up: every name is checked here, against
# lists this server downloads. Block lists Fortress keeps: malware and phishing (threat feeds,
# URLHaus, PhishTank/OpenPhish, all updated daily), the most abused domain endings
# (where most newly registered scam domains live; the full new-domain lists are millions of
# entries, too many for a 1 GB server), and DNS rebinding (public names answered with private
# addresses). Kept by address: the owner may switch one off, and it then stays off.
SECURITY_FILTERS = (
    ("https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.mini.txt", "HaGeZi Threat Intelligence Feeds (mini)"),
    (_REGISTRY + "filter_56.txt", "HaGeZi Most Abused TLDs"),
    (_REGISTRY + "filter_71.txt", "HaGeZi DNS Rebind Protection"),
    (_REGISTRY + "filter_11.txt", "Malicious URL Blocklist (URLHaus)"),
    (_REGISTRY + "filter_30.txt", "Phishing URL Blocklist (PhishTank and OpenPhish)"),
)
# The template once called HaGeZi's Ultimate list (filter_49, the most aggressive) "Light"; that
# entry becomes the balanced Pro list. An Ultimate list the owner added by its own name stays.
_TIF_MINI = SECURITY_FILTERS[0][0]
_TIF_BIGGER = re.compile(r"hagezi.*/tif(\.medium)?\.txt$|HostlistsRegistry/assets/filter_44\.txt$")
_MISLABELED = (_REGISTRY + "filter_49.txt", "HaGeZi Light Blocklist")
_PRO_LIST = (_REGISTRY + "filter_48.txt", "HaGeZi Pro Blocklist")


def fortress_filters(filters: list[dict]) -> list[dict]:
    """The owner's block lists with the mislabelled entry fixed and every security list present."""
    out = []
    for f in filters:
        if (f["url"], f["name"]) == _MISLABELED:
            f = {**f, "url": _PRO_LIST[0], "name": _PRO_LIST[1]}
        if f["url"] not in [g["url"] for g in out]:
            out.append(f)
    # A bigger HaGeZi threat feed (medium, full) already holds every name of the mini one: the
    # mini one would only cost memory, so it is neither added nor kept beside it.
    if any(_TIF_BIGGER.search(f["url"]) for f in out):
        out = [f for f in out if f["url"] != _TIF_MINI]
    next_id = max([f["id"] for f in out] + [0]) + 1
    for url, name in SECURITY_FILTERS:
        if url == _TIF_MINI and any(_TIF_BIGGER.search(f["url"]) for f in out):
            continue
        if url not in [f["url"] for f in out]:
            out.append({"enabled": True, "url": url, "name": name, "id": next_id})
            next_id += 1
    return out
# Strict logless (owner 2026-12-08): the query log and statistics are always off. The dashboard
# can still flip them for a moment; fortress-agh-capture.path then turns them off again within
# seconds, restarts AdGuard (clearing what it held in memory) and deletes any files they wrote.
AGH_LOGS_OFF = {"querylog": {"enabled": False, "file_enabled": False, "size_memory": 0},
                "statistics": {"enabled": False}}
AGH_LOG_FILES = ("querylog.json", "querylog.json.1", "stats.db")


def adguard_logs_on(cfg: dict) -> bool:
    """True when an AdGuard config would keep any query log or statistics."""
    return any(isinstance(cfg.get(sec), dict) and any(bool(cfg[sec].get(k)) for k, off in keys.items() if off is False)
               for sec, keys in AGH_LOGS_OFF.items())


def remove_adguard_log_files(agh_dir: pathlib.Path) -> None:
    """Delete what the query log or statistics ever wrote (a link is removed, never followed).
    The dashboard login (sessions.db) stays."""
    for name in AGH_LOG_FILES:
        f = agh_dir / "data" / name
        if f.is_symlink() or f.is_file():
            f.unlink()


def force_adguard_logs_off(cfg: dict) -> dict:
    for sec, keys in AGH_LOGS_OFF.items():
        if not isinstance(cfg.get(sec), dict):
            cfg[sec] = {}
        cfg[sec].update(keys)
    return cfg


def _clean_filter_list(items) -> list[dict]:
    """Block or allow lists from the dashboard; only https:// lists are kept (no local files)."""
    out = []
    for f in items if isinstance(items, list) else []:
        if not isinstance(f, dict):
            continue
        url = str(f.get("url", ""))
        if not re.fullmatch(r"https://[^\s]+", url):
            continue
        try:
            fid = int(f.get("id", 0))
        except (TypeError, ValueError):
            continue
        out.append({"enabled": bool(f.get("enabled", True)), "url": url, "name": str(f.get("name", ""))[:200], "id": fid})
    return out


def capture_adguard_user(path: pathlib.Path) -> dict | None:
    """The owner's dashboard choices from a running AdGuardHome.yaml; None when there is none."""
    if path.is_symlink() or not path.is_file():   # AdGuard owns that folder: never follow a link
        return None
    try:
        import yaml
    except ImportError:
        print("WARNING: python3-yaml is missing, so AdGuard dashboard changes are not kept", file=sys.stderr)
        return None
    try:
        cfg = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return None
    if not isinstance(cfg, dict):
        return None
    filtering = cfg.get("filtering") if isinstance(cfg.get("filtering"), dict) else {}
    dns = cfg.get("dns") if isinstance(cfg.get("dns"), dict) else {}
    user = {
        "filters": _clean_filter_list(cfg.get("filters")),
        "whitelist_filters": _clean_filter_list(cfg.get("whitelist_filters")),
        "user_rules": [str(r) for r in cfg.get("user_rules") or []
                       if isinstance(r, (str, int)) and "\n" not in str(r) and str(r).strip()],
        "filtering": {k: (filtering[k] if k in filtering else dns[k]) for k in AGH_FILTERING_KEYS
                      if k in filtering or k in dns},
    }
    # Query log and statistics are not dashboard choices any more (strict logless): never kept.
    return json.loads(json.dumps(user, default=str))  # plain JSON types for the vault


def apply_adguard_user(rendered: str, user: dict | None) -> str:
    """Lay the owner's dashboard choices over the rendered template. Fortress's own custom
    rules (F2) always stay; the owner's rules are added after them."""
    if not user:
        return rendered
    import yaml

    cfg = yaml.safe_load(rendered)
    if isinstance(user.get("filters"), list):
        cfg["filters"] = fortress_filters(_clean_filter_list(user["filters"]))
    if isinstance(user.get("whitelist_filters"), list):
        cfg["whitelist_filters"] = _clean_filter_list(user["whitelist_filters"])
    base = list(cfg.get("user_rules") or [])
    cfg["user_rules"] = base + [r for r in user.get("user_rules") or [] if isinstance(r, str) and r not in base]
    if not isinstance(cfg.get("filtering"), dict):
        cfg["filtering"] = {}
    for k, v in (user.get("filtering") or {}).items():
        if k in AGH_FILTERING_KEYS:
            cfg["filtering"][k] = v
            if k in (cfg.get("dns") or {}):
                cfg["dns"][k] = v
    # A vault from before strict logless may still hold log choices: they are ignored.
    force_adguard_logs_off(cfg)
    return yaml.safe_dump(cfg, sort_keys=False, allow_unicode=True, default_flow_style=False)


def render_configs(sec: dict) -> None:
    if not (sec.get("adguard_admin_user") and sec.get("adguard_admin_bcrypt")):
        raise SystemExit("Secrets lack the AdGuard admin account (S9); run `fortressctl unlock` to upgrade them")
    RAM_DIR.mkdir(parents=True, exist_ok=True)
    _place(RAM_DIR)
    for sub in ("adguard", "tls", "lego", "wg"):
        d = RAM_DIR / sub
        d.mkdir(parents=True, exist_ok=True)
        _place(d)
    # Keep the owner's AdGuard dashboard changes: capture them before the file is rebuilt.
    captured = capture_adguard_user(RAM_DIR / AGH_RUNNING)
    if captured is not None:
        sec["adguard_user"] = captured
    # IPv6 is a fact of the host, looked up afresh on every render (deploy, unlock).
    sec["server_ipv6"] = detect_server_ipv6() if validate_ipv6_mode(sec.get("ipv6", "auto")) == "auto" else ""
    v6 = ipv6_active(sec)
    # S10: the master copy of every secret is root-only; services get rendered subsets.
    _write_placed(RAM_DIR / SECRETS_FILE, json.dumps(sec, indent=2))

    # 1. sing-box.json
    sb_tmpl = (TEMPLATE_DIR / "sing-box.server.template.json").read_text(encoding="utf-8")
    replacements = {
        "__UUID__": sec["uuid"],
        "__REALITY_SNI__": sec["reality_sni"],
        "__REALITY_PRIVATE_KEY__": sec["reality_private_key"],
        "__REALITY_SHORT_ID__": sec["reality_short_id"],
        "__HY2_PASSWORD__": sec["hy2_password"],
        "__SALAMANDER_PASSWORD__": sec["salamander_password"],
        "__TUIC_PASSWORD__": sec["tuic_password"],
        "__SS2022_PASSWORD__": sec["ss2022_password"],
        "__SERVER_IPV4__": sec["server_ipv4"],  # S11: own public IP is never a tunnel destination
        "__TLS_DIR__": (RAM_DIR / "tls").as_posix(),
        "__DNS_VIP__": validate_dns_vip(sec.get("dns_vip") or DEFAULT_DNS_VIP),
    }
    for k, v in replacements.items():
        sb_tmpl = sb_tmpl.replace(k, v)
    sb_cfg = json.loads(sb_tmpl)
    if v6:
        # Sites reached over IPv6 too. Own address: the same rules as the IPv4 one (S11), and the
        # server's own /64 (Oracle's network around it) is never a tunnel destination.
        own6 = sec["server_ipv6"]
        sb_cfg["dns"]["strategy"] = "prefer_ipv4"
        for rule in sb_cfg["route"]["rules"]:
            cidrs = rule.get("ip_cidr") or []
            if f"{sec['server_ipv4']}/32" in cidrs:
                cidrs.append(f"{own6}/128")
                if rule.get("action") == "reject":
                    cidrs.append(str(ipaddress.IPv6Network(f"{own6}/64", strict=False)))
    users = vpn_users(sec)
    if users:  # P8: one user per device (and its -traffic twin) on every inbound
        for inbound in sb_cfg["inbounds"]:
            kind = inbound["type"]
            if kind == "vless":
                inbound["users"] = [{"name": n, "uuid": u, "flow": "xtls-rprx-vision"} for n, u, _ in uuid_users(sec)]
            elif kind == "hysteria2":
                inbound["users"] = [{"name": n, "password": lg["hy2_password"]} for n, lg in users]
            elif kind == "tuic":
                inbound["users"] = [{"name": n, "uuid": u, "password": lg["tuic_password"]} for n, u, lg in uuid_users(sec)]
            elif kind == "shadowsocks":
                # SS-2022 multi-user: the inbound keeps the server PSK; clients send "PSK:userkey".
                inbound["users"] = [{"name": n, "password": lg["ss2022_key"]} for n, lg in users]
        traffic =[n for n, _ in users if n.endswith(TRAFFIC_SUFFIX)]
        rules = sb_cfg["route"]["rules"]
        at = next(i for i, r in enumerate(rules) if r.get("action") == "hijack-dns")
        # F4 tunnel variant: plain DNS of a "-traffic" login goes to the device's own resolver,
        # never to a private address (the VCN, metadata), and everyone else's is hijacked. The
        # one private address it may reach is Fortress's own DNS VIP (the client checks the
        # tunnel through it), exactly like every other login.
        vip = validate_dns_vip(sec.get("dns_vip") or DEFAULT_DNS_VIP)
        rules[at:at] = [{"auth_user": traffic, "ip_cidr": [f"{vip}/32"], "port": [53, 853, 8445], "outbound": "direct"},
                        {"auth_user": traffic, "protocol": "dns", "ip_is_private": True, "action": "reject"},
                        {"auth_user": traffic, "protocol": "dns", "outbound": "direct"}]
    if pq_quic_only(sec):
        # QUIC is always TLS 1.3; with only the hybrid key exchange allowed, a client that cannot
        # do X25519MLKEM768 gets no connection rather than a classical one. Measured with
        # sing-box 1.14: TUIC enforces it; the Hysteria 2 server ignores X25519MLKEM768 there
        # (it still agrees on it with every client that offers it, which every sing-box does).
        for inbound in sb_cfg["inbounds"]:
            if inbound["type"] in ("hysteria2", "tuic"):
                inbound["tls"]["curve_preferences"] = ["X25519MLKEM768"]
    if cdn_active(sec):
        # F6: the backup route. TLS ends here (the SNI router only reads the name), with the main
        # name's certificate, which sing-box reloads by itself on renewal. Only the secret path
        # gets a WebSocket; VMess then needs the device's own UUID, like VLESS and TUIC.
        if not re.fullmatch(_CDN_PATH_RE, str(sec.get("cdn_path") or "")):
            raise SystemExit("cdn_path missing or malformed; run `fortressctl unlock` to upgrade")
        validate_cdn_host(sec["cdn_host"], sec)
        tls_dir = (RAM_DIR / "tls").as_posix()
        vmess_users = [{"name": n, "uuid": u} for n, u, _ in uuid_users(sec)] or [{"name": "fortress", "uuid": sec["uuid"]}]
        sb_cfg["inbounds"].append({
            "type": "vmess", "tag": CDN_INBOUND_TAG, "listen": "127.0.0.1", "listen_port": CDN_PORT,
            "users": vmess_users,
            "tls": {"enabled": True, "server_name": sec["domain"], "alpn": ["http/1.1"],
                    "certificate_path": f"{tls_dir}/fullchain.pem", "key_path": f"{tls_dir}/privkey.pem"},
            "transport": {"type": "ws", "path": sec["cdn_path"]},
        })
    if anytls_active(sec):
        # The post-quantum route over TCP, behind the SNI router. TLS 1.3 only, and only the
        # hybrid X25519MLKEM768 key exchange: a client that cannot do it is refused instead of
        # being let in with classical X25519 (no silent downgrade). The main certificate covers
        # the name through its wildcard.
        tls_dir = (RAM_DIR / "tls").as_posix()
        anytls_users = ([{"name": n, "password": lg["anytls_password"]} for n, lg in users]
                        or [{"name": "fortress", "password": sec["anytls_password"]}])
        sb_cfg["inbounds"].append({
            "type": "anytls", "tag": ANYTLS_INBOUND_TAG, "listen": "127.0.0.1", "listen_port": ANYTLS_PORT,
            "users": anytls_users,
            "tls": {"enabled": True, "server_name": anytls_host(sec), "min_version": "1.3",
                    "curve_preferences": ["X25519MLKEM768"],
                    "certificate_path": f"{tls_dir}/fullchain.pem", "key_path": f"{tls_dir}/privkey.pem"},
        })
    if nginx_wanted(sec):
        # F3/F6: nginx owns TCP 443 and hands every other SNI to Reality here.
        vless = next(i for i in sb_cfg["inbounds"] if i.get("tag") == "vless-reality-in")
        vless["listen"], vless["listen_port"] = "127.0.0.1", NGINX_REALITY_PORT
    _write_placed(RAM_DIR / "sing-box.json", json.dumps(sb_cfg, indent=2) + "\n")

    # 2. AdGuardHome.yaml
    agh = adguard_settings(sec)
    agh_tmpl = (TEMPLATE_DIR / "AdGuardHome.template.yaml").read_text(encoding="utf-8")
    for key in ("bind_hosts", "ratelimit_whitelist", "allowed_clients"):
        agh_tmpl = agh_tmpl.replace(f"  {key}: __{key.upper()}__", _yaml_list(key, agh[key]))
    for k, v in {
        "__HTTP_ADDRESS__": agh["http_address"],
        "__SERVE_HTTP3__": agh["serve_http3"],
        "__TLS_SERVER_NAME__": agh["server_name"],
        "__FORCE_HTTPS__": agh["force_https"],
        "__PORT_HTTPS__": agh["port_https"],
        "__AGH_TLS_DIR__": agh["tls_dir"],
        "__ADMIN_USER__": sec["adguard_admin_user"],
        "__ADMIN_BCRYPT__": sec["adguard_admin_bcrypt"],
        # IPv6 addresses (AAAA) only while the tunnels carry IPv6.
        "__AAAA_DISABLED__": "false" if v6 else "true",
    }.items():
        agh_tmpl = agh_tmpl.replace(k, v)
    # Privacy: load_balance sends each lookup to ONE upstream, so no single DNS service sees all
    # of them ("parallel" asked every service every time). "recursive": Unbound on this server
    # asks each domain's own name servers, and no DNS service is used at all.
    if validate_dns_resolver(sec.get("dns_resolver", "spread")) == "recursive":
        addresses = [UNBOUND_ADDR]
    else:
        addresses = upstream_addresses(sec.get("upstreams") or DEFAULT_UPSTREAMS)
    agh_tmpl = agh_tmpl.replace("    - __UPSTREAMS__", "\n".join(f"    - {u}" for u in addresses))
    if re.search(r"__[A-Z][A-Z0-9_]*__", re.sub(r"(?m)^\s*#.*$", "", agh_tmpl)):
        raise SystemExit("AdGuardHome.template.yaml has a placeholder render_configs does not fill")
    _write_placed(RAM_DIR / AGH_RUNNING, apply_adguard_user(agh_tmpl, sec.get("adguard_user")))
    remove_adguard_log_files((RAM_DIR / AGH_RUNNING).parent)   # strict logless: old log files go too

    # 2b. nginx SNI router (F3 DoH on 443, F6 backup route): present only while wanted, so its unit's
    # ConditionPathExists= keeps it stopped otherwise and sing-box keeps port 443.
    # 2c. Unbound (dns_resolver = recursive): only while wanted; fortress-unbound.service has
    # ConditionPathExists= on this file, like nginx.
    if validate_dns_resolver(sec.get("dns_resolver", "spread")) == "recursive":
        (RAM_DIR / "unbound").mkdir(parents=True, exist_ok=True)
        _place(RAM_DIR / "unbound")
        _write_placed(RAM_DIR / UNBOUND_CONF, render_unbound())
    else:
        (RAM_DIR / UNBOUND_CONF).unlink(missing_ok=True)

    nginx = render_nginx(sec)
    if nginx is None:
        (RAM_DIR / NGINX_CONF).unlink(missing_ok=True)
    else:
        (RAM_DIR / "nginx").mkdir(parents=True, exist_ok=True)
        _place(RAM_DIR / "nginx")
        _write_placed(RAM_DIR / NGINX_CONF, nginx)

    # 3. wg0.conf
    address = f"{WG_SERVER_IP}/24" + (f", {WG_SERVER_IP6}/64" if v6 else "")
    lines = ["[Interface]", f"PrivateKey = {sec['wg_server_private_key']}", f"Address = {address}",
             "ListenPort = 51820", "MTU = 1380", ""]
    peers = [(n, lg["wg_public_key"], lg["wg_ip"], lg.get("wg_psk", ""))
             for n, lg in sorted((sec.get("device_logins") or {}).items())]
    peers += [(f"{n} (previous keys, until the rotation's grace period ends)", lg["previous"]["wg_public_key"],
               lg["previous"]["wg_ip"], lg["previous"].get("wg_psk", ""))
              for n, lg in sorted((sec.get("device_logins") or {}).items()) if lg.get("previous")]
    if not peers:  # before P8: the one shared peer
        peers = [("shared", sec["wg_client_public_key"], "10.8.0.2", "")]
    for name, pub, ip, psk in peers:  # P8: one peer per device, so devices can use WireGuard at once
        lines += [f"# {name}", "[Peer]", f"PublicKey = {pub}", *([f"PresharedKey = {psk}"] if psk else []),
                  f"AllowedIPs = {ip}/32" + (f", {wg_ipv6_for(ip)}/128" if v6 else ""), ""]
    _write_placed(RAM_DIR / "wg" / "wg0.conf", "\n".join(lines))

    # 4. portal.json: client-side parameters only (S10), per device (P8)
    _write_placed(RAM_DIR / "portal.json", json.dumps(portal_params(sec), indent=2))

    # 5. wstunnel.env (S12): the path secret reaches wstunnel via its environment, never argv
    prefix = sec.get("wstunnel_path_prefix", "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,}", prefix):
        raise SystemExit("wstunnel_path_prefix missing or malformed; run `fortressctl unlock` to upgrade")
    _write_placed(RAM_DIR / "wstunnel.env", f"WSTUNNEL_RESTRICT_HTTP_UPGRADE_PATH_PREFIX={prefix}\n")

    # 6. acme.env (B1): what the renewal timer needs, only in RAM and in the vault
    token = sec.get("duckdns_token", "")
    provider = validate_dns_provider(sec.get("dns_provider", DEFAULT_DNS_PROVIDER))
    provider_env = sec.get("dns_provider_env") or {}
    if provider_env:  # P5: read by acme-duckdns.sh, exported to lego only
        for k, v in provider_env.items():
            if not re.fullmatch(_ENV_KEY_RE, str(k)) or "\n" in str(v) or not str(v):
                raise SystemExit(f"Refusing a malformed DNS provider credential {k!r}")
        _write_placed(RAM_DIR / "dns-provider.env", "".join(f"{k}={v}\n" for k, v in provider_env.items()))
    if token or provider != DEFAULT_DNS_PROVIDER:
        env = {"FORTRESS_DOMAIN": sec["domain"], "FORTRESS_SERVER_IPV4": sec["server_ipv4"],
               "DUCKDNS_TOKEN": token, "ACME_EMAIL": sec.get("acme_email", ""),
               "FORTRESS_DNS_PROVIDER": provider,
               "FORTRESS_DUCKDNS_FOLLOW_IP": "1" if parse_bool(sec.get("duckdns_follow_ip", True), "duckdns_follow_ip") else "0"}
        if public_dns_enabled(sec):
            env["FORTRESS_DNS_DOMAIN"] = sec["dns_domain"]  # F3: second order, apex + wildcard
        for k, v in env.items():
            if not re.fullmatch(r"[A-Za-z0-9@._:+-]*", str(v)):
                raise SystemExit(f"Refusing unsafe characters in {k} for acme.env")
        _write_placed(RAM_DIR / "acme.env", "".join(f"{k}={v}\n" for k, v in env.items()))


def _load_runtime_secrets() -> dict:
    """The root-only master copy; falls back to a v2 portal.json, which held every secret."""
    master = RAM_DIR / SECRETS_FILE
    if master.exists():
        return json.loads(master.read_text(encoding="utf-8"))
    legacy = RAM_DIR / "portal.json"
    if legacy.exists():
        sec = json.loads(legacy.read_text(encoding="utf-8"))
        if "reality_private_key" in sec:
            return sec
    raise FileNotFoundError(f"{master} missing (vault locked?)")


# --------------------------------------------------------------------------- B2 / B3 state
RAM_KEY_FILE = ".vault-key"     # salt + derived AES key while unlocked; never the passphrase
UNLOCKED_MARKER = ".unlocked"   # services carry ConditionPathExists= on this (B2)
# sing-box before fortress-nginx: it must leave port 443 before nginx takes it (F3).
SERVICES = ("adguardhome", "sing-box", "fortress-wg", "wstunnel", "fortress-portal", "fortress-nginx")


def _bundle(sec: dict) -> dict:
    return {"secrets": sec, "tls_files": _collect_tls_tree()}


def _remember_key(salt: bytes, key: bytes) -> None:
    """Keep the derived key in RAM (root 0600) so the renewal hook can re-seal unattended.
    It unlocks nothing that RAM does not already hold in plaintext while running."""
    _write_placed(RAM_DIR / RAM_KEY_FILE, json.dumps({
        "salt": base64.b64encode(salt).decode("ascii"), "key": base64.b64encode(key).decode("ascii")}))


def _ram_key() -> tuple[bytes, bytes] | None:
    p = RAM_DIR / RAM_KEY_FILE
    if not p.exists():
        return None
    d = json.loads(p.read_text(encoding="utf-8"))
    return base64.b64decode(d["salt"]), base64.b64decode(d["key"])


def _mark_unlocked() -> None:
    _write_placed(RAM_DIR / UNLOCKED_MARKER, time.strftime("%Y-%m-%dT%H:%M:%SZ\n", time.gmtime()))


def _seal_with_passphrase(sec: dict, pw: str) -> None:
    salt, key = seal_vault(_bundle(sec), pw)
    _remember_key(salt, key)


def _verified_passphrase(args: argparse.Namespace, confirm_new: bool = True) -> str:
    """Read the passphrase. If a vault exists it must open it, so a typo can never re-seal the
    vault under a passphrase nobody knows (which would lock you out at the next reboot)."""
    new_vault = not VAULT_PATH.exists()
    pw = read_passphrase(args, confirm=new_vault and confirm_new)
    if not new_vault:
        try:
            unseal_vault(pw)
        except Exception:
            raise SystemExit("That passphrase does not open the existing vault; nothing changed.") from None
    return pw


def _existing_state(pw: str) -> tuple[dict | None, str]:
    """Running RAM state first (it is what clients use right now), then the sealed vault."""
    try:
        return _load_runtime_secrets(), "running RAM state"
    except FileNotFoundError:
        pass
    if VAULT_PATH.exists():
        return unseal_vault(pw)["secrets"], "sealed vault"
    return None, ""


def _restart_services() -> None:
    # From the boot-time unlock unit, queue the restarts instead of waiting on them.
    no_block = ["--no-block"] if os.environ.get("FORTRESS_UNLOCK_FROM_SYSTEMD") == "1" else []
    if not (RAM_DIR / NGINX_CONF).exists():
        # DoH on 443 switched off: nginx must release port 443 before sing-box takes it back.
        subprocess.run(["systemctl", *no_block, "stop", "fortress-nginx"], check=False)
    # dns_resolver = recursive: AdGuard's upstream, so it starts first (its unit also carries
    # ConditionPathExists= on the config, so with "spread" it simply stays stopped).
    unbound = "restart" if (RAM_DIR / UNBOUND_CONF).exists() else "stop"
    subprocess.run(["systemctl", *no_block, unbound, "fortress-unbound"], check=False)
    for u in SERVICES:
        subprocess.run(["systemctl", *no_block, "restart", u], check=False)


def validate_server_identity(ipv4: str, sni: str, nextdns_id: str = "") -> None:
    """The server address, Reality's borrowed name and the NextDNS ID go into JSON and YAML
    templates as text, so each must be exactly what it claims to be."""
    try:
        ipaddress.IPv4Address(ipv4)
    except ValueError:
        raise SystemExit(f"--ipv4 must be an IPv4 address, not {ipv4[:60]!r}") from None
    if not re.fullmatch(_FQDN_RE, (sni or "").lower()):
        raise SystemExit(f"--sni must be a host name (such as www.example.com), not {sni[:60]!r}")
    if nextdns_id and nextdns_id != "none" and not re.fullmatch(r"[A-Za-z0-9]{1,32}", nextdns_id):
        raise SystemExit("--nextdns-id must be letters and digits only")


def _wanted_settings(args: argparse.Namespace) -> dict:
    """Settings that clients depend on: changing a stored value needs --apply-settings."""
    validate_server_identity(args.ipv4, args.sni, args.nextdns_id or "")
    wanted = {"domain": args.domain, "server_ipv4": args.ipv4, "reality_sni": args.sni}
    if args.nextdns_id:  # empty argument = keep whatever is stored; "none" forgets it
        wanted["nextdns_id"] = "" if args.nextdns_id == "none" else args.nextdns_id
    if getattr(args, "dns_vip", ""):
        validate_dns_vip(args.dns_vip, getattr(args, "wan_cidr", ""))
        wanted["dns_vip"] = args.dns_vip
    provider = validate_dns_provider(getattr(args, "dns_provider", ""))
    validate_main_domain(args.domain, provider)
    dns_domain = getattr(args, "dns_domain", "")
    if dns_domain:  # F3; "off" turns public DNS off again
        wanted["dns_domain"] = "" if dns_domain == "off" else validate_dns_domain(dns_domain, args.domain, provider)
    return wanted


def _feature_settings(args: argparse.Namespace) -> dict:
    """Settings that never break a working client: set when given, kept when empty. The F6
    backup route only adds (or takes away) one profile member; every other protocol keeps working."""
    out: dict = {}
    if getattr(args, "doh_on_443", ""):
        out["doh_on_443"] = parse_bool(args.doh_on_443, "doh_on_443")
    if getattr(args, "admin_access", ""):
        out["admin_access"] = args.admin_access
    if getattr(args, "reality_target", ""):
        out["reality_target"] = args.reality_target
    if getattr(args, "dnscrypt", ""):
        out["dnscrypt_enabled"] = parse_bool(args.dnscrypt, "dnscrypt_enabled")
    if getattr(args, "duckdns_follow_ip", ""):
        out["duckdns_follow_ip"] = parse_bool(args.duckdns_follow_ip, "duckdns_follow_ip")
    if getattr(args, "dns_provider", ""):
        out["dns_provider"] = validate_dns_provider(args.dns_provider)
    if getattr(args, "dns_resolver", ""):
        out["dns_resolver"] = validate_dns_resolver(args.dns_resolver)
    if getattr(args, "ipv6", ""):
        out["ipv6"] = validate_ipv6_mode(args.ipv6)
    if getattr(args, "pq_tcp", ""):  # the post-quantum TCP route (AnyTLS); adds or removes one member
        out["pq_tcp"] = parse_bool(args.pq_tcp, "pq_tcp")
    if getattr(args, "pq_quic_only", ""):  # QUIC protocols refuse classical-only clients
        out["pq_quic_only"] = parse_bool(args.pq_quic_only, "pq_quic_only")
    if getattr(args, "ssh_pq_only", ""):  # SSH logins only with post-quantum key exchange
        out["ssh_pq_only"] = parse_bool(args.ssh_pq_only, "ssh_pq_only")
    if getattr(args, "portal_pq_only", ""):  # the portal refuses classical-only clients
        out["portal_pq_only"] = parse_bool(args.portal_pq_only, "portal_pq_only")
    if getattr(args, "key_rotation_days", ""):  # scheduled key rotation (0 = off)
        out["key_rotation_days"] = key_rotation_days({"key_rotation_days": args.key_rotation_days})
    if getattr(args, "cdn_host", ""):  # F6; "off" switches the backup route off again
        out["cdn_host"] = "" if args.cdn_host == "off" else validate_cdn_host(args.cdn_host, {"domain": args.domain})
    validate_feature_settings(out)
    return out


def _device_names(args: argparse.Namespace) -> list[str]:
    raw = getattr(args, "devices", "") or ""
    return [validate_device_name(n.strip()) for n in raw.split(",") if n.strip()]


def _settings_diff(sec: dict, args: argparse.Namespace, source: str) -> dict:
    wanted = _wanted_settings(args)
    # A setting the stored state does not have yet (added by a newer version) is simply set.
    diff = {k: (sec.get(k, ""), v) for k, v in wanted.items()
            if str(sec.get(k, "")) not in ("", str(v))}
    if diff and not args.apply_settings:
        lines = "\n".join(f"  {k}: stored={old!r} requested={new!r}" for k, (old, new) in diff.items())
        raise SystemExit(
            f"Existing deployment found ({source}) with different settings:\n{lines}\n"
            "Nothing changed. Keys are kept either way; to change these settings re-run with "
            "--apply-settings (deploy.sh: FORTRESS_APPLY_SETTINGS=1), then re-sync every client."
        )
    return diff


def cmd_preflight(args: argparse.Namespace) -> None:
    """Run by deploy.sh before it changes anything: the passphrase must open the existing vault
    and the requested settings must match the existing deployment (unless --apply-settings)."""
    pw = _verified_passphrase(args, confirm_new=False)
    if args.upstreams:
        validate_upstreams(args.upstreams)
    _feature_settings(args)
    _device_names(args)
    if getattr(args, "acme_email", "") not in ("", "none"):
        validate_acme_email(args.acme_email)
    sec, source = _existing_state(pw)
    if sec is None:
        _wanted_settings(args)  # validates dns_domain / dns_vip
        print("Fresh install: new keys will be generated.")
        return
    _settings_diff(sec, args, source)
    print(f"Existing deployment ({source}): every key will be reused; passphrase opens the vault.")


def _apply_server_settings(sec: dict, args: argparse.Namespace) -> None:
    """Upstreams, F3 features, the VPS address and device ClientIDs (no client re-sync needed)."""
    if args.upstreams:
        sec["upstreams"] = validate_upstreams(args.upstreams)
    sec.update(_feature_settings(args))
    if getattr(args, "wan_cidr", ""):
        sec["vnic_ip"] = str(ipaddress.ip_interface(args.wan_cidr).ip)  # F3: public DoT/DoQ bind here
    # P8: devices exist with or without public DNS; each has its own VPN logins.
    names = _device_names(args) or ([] if sec.get("devices") else list(DEFAULT_DEVICES))
    for name in ensure_devices(sec, names):
        print(f"Registered device '{name}' (see `fortressctl device list`).")
    for name in ensure_device_logins(sec):
        print(f"Device '{name}' has its own VPN logins now (P8).")
    validate_feature_settings(sec)
    if doh_on_443_active(sec) and sec.get("reality_target", "external") == "external":
        print("WARNING: DoH on 443 with an external Reality target: a prober who connects with the DNS "
              "name sees a different site than one using the borrowed SNI on the same address.")
    if cdn_active(sec):
        print(f"Backup route (F6) on: clients dial {sec['cdn_host']}, which must forward to "
              f"https://{sec['domain']}/ (README: Backup route through a CDN). Re-sync clients to get it.")
        if sec["cdn_host"].endswith(CLOUDFLARE_SUFFIXES):
            print("WARNING: that is a Cloudflare name. Cloudflare's terms (Self-Serve Subscription Agreement "
                  "2.2.1(j)) forbid using its services for a VPN or similar proxy; they may close the account.")


def cmd_init(args: argparse.Namespace) -> None:
    """B3: idempotent. An existing deployment keeps every key; only a fresh host generates."""
    pw = _verified_passphrase(args)
    sec, source = _existing_state(pw)
    wanted = _wanted_settings(args)
    if sec is None:
        sec = generate_secrets(args.domain, args.ipv4, args.sni, "" if args.nextdns_id == "none" else args.nextdns_id)
        sec.update(wanted)
        print("Fresh install: generated new keys.")
    else:
        diff = _settings_diff(sec, args, source)
        sec.update(wanted)
        print(f"Reusing every existing key from the {source} (B3); current clients keep working.")
        if diff:
            print("Settings changed: " + ", ".join(diff) + ". Re-sync clients.")
    _apply_server_settings(sec, args)
    token = os.environ.get("DUCKDNS_TOKEN", "").strip()
    if token:
        sec["duckdns_token"] = token  # B1: unattended renewal needs it; lives only in vault + RAM
    env_file = os.environ.get("FORTRESS_DNS_PROVIDER_ENV", "").strip()
    if env_file:
        sec["dns_provider_env"] = read_provider_env(env_file)  # P5: vault + RAM only, like the token
    # P14: no invented contact address. Empty = Let's Encrypt account without an email
    # (renewal is automatic; there are just no expiry warning mails).
    if getattr(args, "acme_email", ""):
        sec["acme_email"] = "" if args.acme_email == "none" else validate_acme_email(args.acme_email)
    upgrade_secrets(sec)
    render_configs(sec)
    _seal_with_passphrase(sec, pw)  # B2: sealing is mandatory
    _mark_unlocked()
    print(f"Vault sealed at {VAULT_PATH}.")


def cmd_seal(args: argparse.Namespace) -> None:
    sec = _load_runtime_secrets()
    if args.ram_key:
        rk = _ram_key()
        if rk is None:
            raise SystemExit("No vault key in RAM (vault locked); seal with the passphrase instead")
        seal_vault(_bundle(sec), None, salt=rk[0], key=rk[1])
        print(f"Re-sealed {VAULT_PATH} with the in-RAM key.")
        return
    _seal_with_passphrase(sec, _verified_passphrase(args))
    print(f"Sealed RAM runtime state & TLS cert tree into {VAULT_PATH}")


def cmd_unlock(args: argparse.Namespace) -> None:
    if args.if_locked:
        try:
            _load_runtime_secrets()
        except FileNotFoundError:
            pass
        else:
            print("RAM already holds the running state; the vault is not restored over it.")
            return
    pw = read_passphrase(args)
    bundle, salt, key = unseal_vault_with_key(pw)
    sec = bundle["secrets"]
    upgraded = upgrade_secrets(sec)
    _restore_tls_tree(bundle.get("tls_files", {}))
    render_configs(sec)
    if upgraded:
        salt, key = seal_vault(_bundle(sec), pw)
        print(f"Vault upgraded to v{SECRETS_VERSION} (existing keys preserved) and re-sealed.")
    _remember_key(salt, key)
    _mark_unlocked()
    print("Unlocked encrypted vault into RAM runtime.")
    if args.start:
        _restart_services()


def cmd_rotate(args: argparse.Namespace) -> None:
    """B3: the only way keys change. Keeps an encrypted backup of the previous vault."""
    groups = list(ROTATION_GROUPS) if args.protocol == "all" else [args.protocol]
    sec = _load_runtime_secrets()
    pw = _verified_passphrase(args, confirm_new=False)
    if VAULT_PATH.exists():
        backup = _backup_vault()
        print(f"Previous vault kept at {backup} (same passphrase).")
    for g in groups:
        sec.update(ROTATION_GROUPS[g]())
        rotate_device_logins(sec, g)
    render_configs(sec)
    _seal_with_passphrase(sec, pw)
    if not args.no_restart:
        _restart_services()
    print(f"Rotated: {', '.join(groups)}. Every client must re-sync (fortress_sync.py sync or the portal).")


def cmd_auto_rotate(args: argparse.Namespace) -> None:
    """The daily timer (fortress-rotate.timer): scheduled key rotation with a grace period, see
    KEY_ROTATION_GRACE_DAYS. Unattended: re-seals with the in-RAM key, never the passphrase,
    and does nothing while the vault is locked."""
    rk = _ram_key()
    if rk is None:
        print("Vault locked; no scheduled rotation.")
        return
    sec = _load_runtime_secrets()
    what = scheduled_rotation(sec, int(time.time()))
    if not what:
        print("Keys are current.")
        return
    if what == "rotated" and VAULT_PATH.exists():
        _backup_vault()
    render_configs(sec)
    seal_vault(_bundle(sec), None, salt=rk[0], key=rk[1])
    if what in ("rotated", "expired") and not args.no_restart:
        # Only the services whose logins changed; the portal reads portal.json on every request.
        subprocess.run(["systemctl", "try-restart", "sing-box", "fortress-wg"], check=False)
    print({"rotated": f"New device keys; the previous ones work for {KEY_ROTATION_GRACE_DAYS} more days "
                      "while clients refresh from the portal.",
           "expired": "Previous device keys removed (grace period over).",
           "started": f"Scheduled rotation on: first new keys in {key_rotation_days(sec)} days."}[what])


def cmd_admin_password_reset(args: argparse.Namespace) -> None:
    sec = _load_runtime_secrets()
    pw = _verified_passphrase(args)
    set_admin_password(sec)
    render_configs(sec)
    _seal_with_passphrase(sec, pw)
    subprocess.run(["systemctl", "restart", "adguardhome"], check=False)
    print("AdGuard admin password reset, vault re-sealed, AdGuard restarted.")


def cmd_lock(args: argparse.Namespace) -> None:
    for u in reversed(SERVICES):
        subprocess.run(["systemctl", "stop", u], check=False)
    for name in (UNLOCKED_MARKER, RAM_KEY_FILE):
        (RAM_DIR / name).unlink(missing_ok=True)
    if args.purge_ram and RAM_DIR.exists():
        # Bottom-up, never through a link: a link planted in a service's folder is removed,
        # not followed (root must not overwrite whatever it points at).
        for top, dirs, files in os.walk(RAM_DIR, topdown=False, followlinks=False):
            for name in files + [d for d in dirs if os.path.islink(os.path.join(top, d))]:
                p = os.path.join(top, name)
                if not os.path.islink(p):
                    try:
                        fd = os.open(p, os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0))
                        try:
                            os.write(fd, b"\x00" * os.fstat(fd).st_size)
                        finally:
                            os.close(fd)
                    except OSError:
                        pass
                try:
                    os.unlink(p)
                except OSError:
                    pass
            for name in dirs:
                try:
                    os.rmdir(os.path.join(top, name))
                except OSError:
                    pass
        print("Purged RAM secrets & halted VPN/DNS/Portal services (SSH 2FA unaffected).")


def cmd_render(args: argparse.Namespace) -> None:
    render_configs(_load_runtime_secrets())
    print("Re-rendered configs in RAM.")


def enforce_adguard_no_logs(run=subprocess.run) -> bool:
    """Strict logless: if the dashboard turned the query log or statistics on, stop AdGuard (what
    it logged in memory goes with it), write its settings back with them off, delete any log files
    and start it again. True when it had to step in."""
    path = RAM_DIR / AGH_RUNNING
    if path.is_symlink() or not path.is_file():
        return False
    import yaml

    try:
        cfg = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return False
    if not isinstance(cfg, dict) or not adguard_logs_on(cfg):
        return False
    run(["systemctl", "stop", "adguardhome"], check=False)
    _write_placed(path, yaml.safe_dump(force_adguard_logs_off(cfg), sort_keys=False, allow_unicode=True,
                                       default_flow_style=False))
    remove_adguard_log_files(path.parent)
    run(["systemctl", "start", "adguardhome"], check=False)
    print("AdGuard query log / statistics were switched on: turned off again, AdGuard restarted, files deleted.")
    return True


def cmd_adguard_capture(args: argparse.Namespace) -> None:
    """Run by fortress-agh-capture.path after AdGuard rewrites its settings: keep the owner's
    dashboard choices in the vault (re-sealed with the in-RAM key; no passphrase needed)."""
    sec = _load_runtime_secrets()
    enforce_adguard_no_logs()
    captured = capture_adguard_user(RAM_DIR / AGH_RUNNING)
    if captured is None or captured == sec.get("adguard_user"):
        print("AdGuard dashboard settings unchanged.")
        return
    rk = _ram_key()
    if rk is None:
        raise SystemExit("Vault locked; AdGuard dashboard settings not saved")
    sec["adguard_user"] = captured
    _write_placed(RAM_DIR / SECRETS_FILE, json.dumps(sec, indent=2))
    seal_vault(_bundle(sec), None, salt=rk[0], key=rk[1])
    print("AdGuard dashboard settings saved into the vault.")


def cmd_client_params(args: argparse.Namespace) -> None:
    device = validate_device_name(args.device) if getattr(args, "device", "") else ""
    print(json.dumps(client_params(_load_runtime_secrets(), device), indent=2))


def cmd_features(args: argparse.Namespace) -> None:
    """For deploy.sh and the firewall: which optional listeners the current state wants."""
    sec = _load_runtime_secrets()
    public = public_dns_enabled(sec)
    print(f"public_dns={int(public)}")
    print(f"public_doh={int(public and sec.get('admin_access', 'public') == 'public')}")
    print(f"doh_on_443={int(doh_on_443_active(sec))}")
    print(f"dns_domain={sec.get('dns_domain', '') if public else ''}")
    print(f"dns_recursive={int(validate_dns_resolver(sec.get('dns_resolver', 'spread')) == 'recursive')}")
    print(f"ssh_pq_only={int(ssh_pq_only(sec))}")   # sshd drop-in: post-quantum key exchange only
    print(f"portal_pq_only={int(portal_pq_only(sec))}")   # the portal's own OpenSSL groups
    print(f"anytls={int(anytls_active(sec))}")   # the post-quantum TCP route
    print(f"cdn={int(cdn_active(sec))}")         # F6 backup route
    print(f"nginx={int(nginx_wanted(sec))}")     # the SNI router owns TCP 443 (F3, F6 and/or AnyTLS)
    print(f"ipv6={int(ipv6_active(sec))}")       # IPv6 through the tunnels (forwarding, NAT for WireGuard)


def _print_device(sec: dict, name: str) -> None:
    lg = (sec.get("device_logins") or {}).get(name)
    portal = f"https://{sec['domain']}:{sec.get('portal_port', 8443)}/portal/"
    print(f"{name}:")
    if lg:
        print(f"  portal   {portal}{lg['sub_token']}   (this device's profiles; keep it private)")
        print(f"  wg       {lg['wg_ip']}")
    if public_dns_enabled(sec):
        print(f"  clientid {sec['devices'][name]}")
        for label, value in device_endpoints(sec, name).items():
            print(f"  {label:8} {value}")


def cmd_device(args: argparse.Namespace) -> None:
    """P8: each device has its own VPN logins, WireGuard peer and portal page; F3: its ClientID
    (only registered devices get answers from the public resolver). Removing a device revokes
    all of them at once."""
    sec = _load_runtime_secrets()
    devices = dict(sec.get("devices") or {})
    if args.action == "list":
        for name in sorted(devices):
            _print_device(sec, name)
        return
    name = validate_device_name(args.name or "")
    if args.action == "add":
        if name in devices:
            raise SystemExit(f"Device '{name}' already exists")
        ensure_devices(sec, [name])
    else:
        if name not in devices:
            raise SystemExit(f"No device '{name}'")
        if len(devices) == 1:
            raise SystemExit("Refusing to remove the last device (nothing could connect any more)")
        del devices[name]
        sec["devices"] = devices
    ensure_device_logins(sec)
    rk = _ram_key()
    if rk is None:
        raise SystemExit("Vault locked; run `fortressctl unlock` first")
    render_configs(sec)
    seal_vault(_bundle(sec), None, salt=rk[0], key=rk[1])
    # New or revoked logins take effect at once; open connections of a removed device end here.
    for unit in ("sing-box", "adguardhome"):
        subprocess.run(["systemctl", "restart", unit], check=False)
    _reload_wireguard_peers()
    if args.action == "add":
        _print_device(sec, name)
    else:
        print(f"Removed device '{name}': its VPN logins, WireGuard peer, portal page and ClientID no longer work.")
    print("Vault re-sealed; sing-box and AdGuard restarted (a few seconds without VPN); "
          "WireGuard peers updated in place.")


def _reload_wireguard_peers() -> None:
    """P8: apply peer changes to the running wg0 in place (`wg syncconf`), so the other devices
    keep their WireGuard sessions while one device is added or removed. Falls back to restarting
    the tunnel when wg0 is not up or the live update fails. The key goes through a pipe, never
    argv or disk."""
    conf = str(RAM_DIR / "wg" / "wg0.conf")
    strip = subprocess.run(["wg-quick", "strip", conf], capture_output=True, text=True, check=False)
    if strip is not None and strip.returncode == 0 and strip.stdout.strip():
        sync = subprocess.run(["wg", "syncconf", "wg0", "/dev/stdin"], input=strip.stdout,
                              capture_output=True, text=True, check=False)
        if sync is not None and sync.returncode == 0:
            return
    subprocess.run(["systemctl", "restart", "fortress-wg"], check=False)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Sovereign Fortress RAM Vault Manager")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init")
    p_init.add_argument("--domain", required=True)
    p_init.add_argument("--ipv4", required=True)
    p_init.add_argument("--sni", required=True,
                        help="Reality handshake target (S14: no default; TLS 1.3 + h2 site near the VPS)")
    # S1: no default resolver profile. Empty = Traffic-mode profile not offered (until F4).
    p_init.add_argument("--nextdns-id", dest="nextdns_id", default="",
                        help="Your own NextDNS profile ID (optional, empty by default)")
    p_init.add_argument("--seal", action="store_true", help="Accepted for v2 compatibility; init always seals (B2)")
    pass_help = "Read the vault passphrase from stdin (one line), never from argv"
    p_pre = sub.add_parser("preflight", help="Check passphrase and settings before deploy changes anything")
    for p in (p_init, p_pre):
        if p is p_pre:
            p.add_argument("--domain", required=True)
            p.add_argument("--ipv4", required=True)
            p.add_argument("--sni", required=True)
            p.add_argument("--nextdns-id", dest="nextdns_id", default="")
        p.add_argument("--dns-vip", dest="dns_vip", default="",
                       help=f"DNS address for every tunnel (F1; default {DEFAULT_DNS_VIP})")
        p.add_argument("--wan-cidr", dest="wan_cidr", default="",
                       help="The VPS's own subnet (e.g. 10.0.0.175/24), checked for overlap with --dns-vip")
        p.add_argument("--upstreams", default="",
                       help="Comma-separated encrypted DNS upstreams for AdGuard (B17); empty keeps the stored list")
        p.add_argument("--dns-domain", dest="dns_domain", default="",
                       help="Second DuckDNS name for public DoH/DoT/DoQ (F3); empty keeps, 'off' disables")
        p.add_argument("--doh-on-443", dest="doh_on_443", default="", choices=["", "true", "false"],
                       help="Also serve DoH on TCP 443 through the nginx SNI router (F3; default true)")
        p.add_argument("--admin-access", dest="admin_access", default="", choices=["", *ADMIN_ACCESS],
                       help="AdGuard login page for anyone (public) or only through the VPN (F3)")
        p.add_argument("--reality-target", dest="reality_target", default="", choices=["", *REALITY_TARGETS],
                       help="external = borrowed SNI (today); self is not built yet")
        p.add_argument("--dnscrypt", default="", choices=["", "true", "false"],
                       help="DNSCrypt via dnsdist (not built yet; only false is accepted)")
        p.add_argument("--devices", default="",
                       help="Comma-separated device names that must have a ClientID (added, never removed)")
        p.add_argument("--duckdns-follow-ip", dest="duckdns_follow_ip", default="", choices=["", "true", "false"],
                       help="DuckDNS names follow the address DuckDNS sees from the VPS (B11; default true)")
        p.add_argument("--dns-provider", dest="dns_provider", default="",
                       help="lego DNS provider for the certificates (P5; default duckdns)")
        p.add_argument("--dns-resolver", dest="dns_resolver", default="", choices=["", *DNS_RESOLVERS],
                       help="spread = each lookup to one of the upstreams (default); recursive = own Unbound")
        p.add_argument("--ipv6", default="", choices=["", *IPV6_MODES],
                       help="auto (default): IPv6 through the tunnels when this server has an IPv6 address; off")
        p.add_argument("--acme-email", dest="acme_email", default="",
                       help="Let's Encrypt contact (P14); empty keeps the stored one, 'none' registers without one")
        p.add_argument("--pq-tcp", dest="pq_tcp", default="", choices=["", "true", "false"],
                       help="The post-quantum route over TCP 443 (AnyTLS; default true); empty keeps the stored value")
        p.add_argument("--pq-quic-only", dest="pq_quic_only", default="", choices=["", "true", "false"],
                       help="Hysteria 2, Salamander and TUIC refuse clients without X25519MLKEM768 (default true)")
        p.add_argument("--ssh-pq-only", dest="ssh_pq_only", default="", choices=["", "true", "false"],
                       help="SSH accepts only post-quantum key exchange (default false); empty keeps the stored value")
        p.add_argument("--portal-pq-only", dest="portal_pq_only", default="", choices=["", "true", "false"],
                       help="The portal accepts only X25519MLKEM768 (default true); empty keeps the stored value")
        p.add_argument("--key-rotation-days", dest="key_rotation_days", default="",
                       help=f"New device UUIDs and WireGuard keys every N days ({KEY_ROTATION_MIN_DAYS}-365; 0 = off, "
                            "the default); empty keeps the stored value")
        p.add_argument("--cdn-host", dest="cdn_host", default="",
                       help="F6 backup route: the CDN name clients dial (e.g. a CloudFront distribution's "
                            "<id>.cloudfront.net); empty keeps the stored one, 'off' disables")
        p.add_argument("--apply-settings", action="store_true",
                       help="Allow changing domain/IP/SNI/profile of an existing deployment (keys kept)")
        p.add_argument("--pass-stdin", action="store_true", help=pass_help)

    p_seal = sub.add_parser("seal")
    p_seal.add_argument("--pass-stdin", action="store_true", help=pass_help)
    p_seal.add_argument("--ram-key", action="store_true",
                        help="Re-seal with the key kept in RAM while unlocked (renewal hook, B1)")
    p_un = sub.add_parser("unlock")
    p_un.add_argument("--start", action="store_true")
    p_un.add_argument("--pass-stdin", action="store_true", help=pass_help)
    p_un.add_argument("--pass-file", default="",
                      help="Read the passphrase from a file, e.g. a systemd credential (B2 tpm/keyfile modes)")
    p_un.add_argument("--if-locked", action="store_true",
                      help="Do nothing if RAM already holds a running state (deploy.sh, B3)")

    p_rot = sub.add_parser("rotate", help="Generate new keys for one group or all (B3); backs up the old vault")
    p_rot.add_argument("--protocol", choices=["all", *ROTATION_GROUPS], default="all")
    p_rot.add_argument("--pass-stdin", action="store_true", help=pass_help)
    p_rot.add_argument("--no-restart", action="store_true")
    p_ar = sub.add_parser("auto-rotate", help="Scheduled key rotation (daily timer; key_rotation_days)")
    p_ar.add_argument("--no-restart", action="store_true")

    p_lk = sub.add_parser("lock")
    p_lk.add_argument("--purge-ram", action="store_true")

    sub.add_parser("render")
    sub.add_parser("adguard-capture", help="Keep the AdGuard dashboard choices in the vault")
    p_cp = sub.add_parser("client-params", help="One device's client parameters (P8; default pc)")
    p_cp.add_argument("--device", default="")
    sub.add_parser("features", help="Optional listeners the current state wants (for deploy.sh)")
    p_dev = sub.add_parser("device", help="Devices: own VPN logins (P8) and Fortress DNS ClientIDs (F3)")
    p_dev.add_argument("action", choices=["add", "remove", "list"])
    p_dev.add_argument("name", nargs="?", default="")
    p_reset = sub.add_parser("admin-password-reset", help="New AdGuard admin password (S9)")
    p_reset.add_argument("--pass-stdin", action="store_true", help=pass_help)
    return ap


VAULT_BACKUPS_KEPT = 5


def _backup_vault() -> pathlib.Path:
    """Copy the vault before a rotation (created 0600, never briefly readable), keeping only the
    newest few copies: old ones still open with the passphrase and hold old keys."""
    backup = VAULT_PATH.with_name(f"{VAULT_PATH.name}.bak-{time.strftime('%Y%m%d-%H%M%S')}")
    fd = os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(VAULT_PATH.read_bytes())
    for old in sorted(VAULT_PATH.parent.glob(f"{VAULT_PATH.name}.bak-*"))[:-VAULT_BACKUPS_KEPT]:
        old.unlink(missing_ok=True)
    return backup


READ_ONLY_CMDS = ("client-params", "features", "preflight")


def _vault_lock(wait: int = 600) -> object | None:
    """One vault writer at a time: every command that reads, changes and re-seals the secrets
    (device changes, rotation, dashboard capture, certificate re-seal, unlock, render) holds an
    exclusive lock, so two of them never overwrite each other's change. None on Windows tests."""
    try:
        import fcntl
    except ImportError:
        return None
    try:
        VAULT_PATH.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(VAULT_PATH.parent / ".vault.lock", os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except PermissionError:
        if os.geteuid() == 0:
            raise
        return None   # an unprivileged test render: it cannot write the real vault anyway
    end = time.monotonic() + wait
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if time.monotonic() > end:
                os.close(fd)
                raise SystemExit("Another vault change is still running; try again in a few minutes") from None
            time.sleep(0.5)


def main() -> int:
    args = build_parser().parse_args()
    if args.cmd not in READ_ONLY_CMDS and not (args.cmd == "device" and args.action == "list"):
        _lock = _vault_lock()   # held until this process exits  # noqa: F841
    {
        "init": cmd_init,
        "seal": cmd_seal,
        "unlock": cmd_unlock,
        "lock": cmd_lock,
        "render": cmd_render,
        "adguard-capture": cmd_adguard_capture,
        "client-params": cmd_client_params,
        "admin-password-reset": cmd_admin_password_reset,
        "rotate": cmd_rotate,
        "auto-rotate": cmd_auto_rotate,
        "preflight": cmd_preflight,
        "features": cmd_features,
        "device": cmd_device,
    }[args.cmd](args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
