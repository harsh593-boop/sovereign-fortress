#!/usr/bin/env python3
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
"""Scan tracked and staged files for secrets, keys, tokens, public IPs and personal paths.

This file holds detectors only, never real values. Owner-specific literals (your server IP,
domain, username, token prefixes) go in an untracked deny list, one literal per line:

  .privacy-denylist.txt            (repo root, ignored by git), or
  $FORTRESS_PRIVACY_DENYLIST       (path to any file)

Lines starting with '#' are comments. Matching is case-insensitive.
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_DENYLIST = ROOT / ".privacy-denylist.txt"

TEXT_EXTS = {
    ".py", ".ps1", ".sh", ".json", ".yaml", ".yml", ".md", ".txt", ".conf", ".service",
    ".mount", ".timer", ".toml", ".cfg", ".ini", ".env", ".lua", ".html", ".lock", ".path",
    ".xml", ".csv", ".pem", ".key", ".crt", ".cnf",
}
TEXT_NAMES = {"Dockerfile", "Makefile", "fortressctl", "sudoers.fortress", ".gitignore", ".gitattributes",
              "fortress-cert-deployed", "LICENSE", "NOTICE", ".gitleaksignore"}

GENERIC_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("PEM private key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("Subscription token", re.compile(r"\bft_sec_(?:[0-9a-f]{32}|[0-9a-f]{64})\b")),   # 128-bit (old) and 256-bit
    ("DoH token", re.compile(r"\bdoh_(?:[0-9a-f]{24}|[0-9a-f]{64})\b")),
    ("Base32 TOTP seed", re.compile(r"\b[A-Z2-7]{32}\b")),
    (
        "TOTP/2FA secret assignment",
        re.compile(r"(?i)\b(totp|otp|2fa|authenticator)\w*\b[^\n]{0,40}?\b[A-Z2-7]{16,}\b"),
    ),
    (
        "UUID-style API token",
        re.compile(
            r"(?i)(duck\s*dns|token|api[_ -]?key)[^\n]{0,40}?"
            r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"
        ),
    ),
    (
        "Key or password literal",
        re.compile(r'(private_key|public_key|password|token|secret)"?\s*[:=]\s*"[A-Za-z0-9+/_-]{30,}={0,2}"'),
    ),
    (
        "Key or password value (YAML, single quotes, env)",
        re.compile(r"(?i)\b(private_?key|password|passwd|secret|api_?token|psk)['\"]?\s*[:=]\s*'?[A-Za-z0-9+/_-]{30,}={0,2}'?(?![\w(.])"),
    ),
    ("WireGuard private key line", re.compile(r"(?m)^\s*PrivateKey\s*=\s*[A-Za-z0-9+/]{42,43}=")),
    ("WireGuard pre-shared key line", re.compile(r"(?m)^\s*PresharedKey\s*=\s*[A-Za-z0-9+/]{42,43}=")),
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b")),
    ("Oracle Cloud identifier", re.compile(r"\bocid1\.[a-z]+\.oc1\.[a-z0-9-]*\.[a-z0-9]{40,}\b")),
    ("Cloudflare/DNS-provider token", re.compile(r"(?m)^\s*(?:CF_[A-Z_]*TOKEN|CF_API_KEY|[A-Z]+_API_(?:TOKEN|KEY|SECRET))\s*=\s*[A-Za-z0-9_-]{20,}")),
    (
        "E-mail address",
        re.compile(
            r"(?i)\b[A-Z0-9._%+-]+@(?!(?:[a-z0-9-]+\.)*(?:example\.(?:com|net|org)|invalid|test|localhost)\b)"
            # SSH algorithm names (name@openssh.com) and systemd instances (unit@x.service) look alike
            r"(?!users\.noreply\.github\.com\b)(?!anthropic\.com\b)(?!openssh\.com\b)(?!libssh\.org\b)"
            r"[A-Z0-9-]+(?:\.[A-Z0-9-]+)*\.(?!(?:service|socket|mount|timer|target|path)\b)[A-Z]{2,}\b"
        ),
    ),
    (
        "Personal Unix home path",
        re.compile(r"(?<![\w.])/(?:home|Users)/(?!(?:user|username|ubuntu|runner|example|me|you|<[^>]*>|\$\w+|\{[^}]*\})(?:/|\b))[a-z][a-z0-9._-]{1,31}/"),
    ),
    (
        "Resolver profile ID",
        re.compile(r"(?i)(dns\.nextdns\.io/|nextdns[\w\"' ]{0,24}?[:=,(]\s*[\"']?)(?=[0-9a-f]*[0-9])(?=[0-9a-f]*[a-f])[0-9a-f]{6}\b"),
    ),
    (
        "Personal Windows profile path",
        re.compile(
            r"(?i)\b[A-Z]:[\\/]{1,2}Users[\\/]{1,2}"
            r"(?!(?:public|default|all users|<[^>]*>|%\w+%|\$|username|example|user)\b)[A-Za-z0-9._-]+"
        ),
    ),
]

# Public resolvers referenced on purpose (upstreams, bootstrap, DoH block lists).
PUBLIC_ALLOWLIST = [
    ipaddress.ip_network(n)
    for n in (
        "1.0.0.0/24", "1.1.1.0/24",            # Cloudflare
        "104.16.248.249/32", "104.16.249.249/32",  # Cloudflare DoH (cloudflare-dns.com)
        "162.159.61.3/32", "162.159.61.4/32",  # Cloudflare DoH (chrome./mozilla.cloudflare-dns.com)
        "172.64.41.3/32", "172.64.41.4/32",
        "8.8.4.0/24", "8.8.8.0/24",            # Google
        "9.9.9.0/24", "149.112.112.0/24",      # Quad9
        "94.140.14.0/23",                      # AdGuard DNS
        "45.90.28.0/22",                       # NextDNS anycast
        "208.67.216.0/21", "146.112.41.2/32",  # OpenDNS (doh.opendns.com)
        "194.242.2.0/24",                      # Mullvad DNS
        "76.76.2.0/24", "76.76.10.0/24",       # Control D
    )
]
IPV4_RE = re.compile(r"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})(?:/(\d{1,2}))?(?![\w.])")
# Public resolvers' IPv6 addresses referenced on purpose (as PUBLIC_ALLOWLIST above).
PUBLIC_ALLOWLIST6 = [
    ipaddress.ip_network(n)
    for n in (
        "2606:4700::/32",        # Cloudflare
        "2001:4860:4860::/48",   # Google
        "2620:fe::/48",          # Quad9
        "2a10:50c0::/32",        # AdGuard DNS
        "2a07:a8c0::/29",        # NextDNS
        "2620:119::/32",         # OpenDNS
        "2a07:e340::/32",        # Mullvad DNS
        "2606:1a40::/32",        # Control D
    )
]
IPV6_RE = re.compile(r"(?<![\w:.])((?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{1,4})*)(?:/(\d{1,3}))?(?![\w:.])")


def load_denylist(path: pathlib.Path | None = None) -> list[str]:
    candidates = [path] if path else []
    env = os.environ.get("FORTRESS_PRIVACY_DENYLIST")
    if env:
        candidates.append(pathlib.Path(env))
    candidates.append(DEFAULT_DENYLIST)
    out: list[str] = []
    for c in candidates:
        if c and c.is_file():
            for line in c.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    out.append(line)
    return out


def _mask(value: str) -> str:
    return value[:4] + "..." if len(value) > 4 else "****"


def _public_ipv4_hits(text: str) -> list[tuple[int, str]]:
    hits: list[tuple[int, str]] = []
    for m in IPV4_RE.finditer(text):
        addr_s, prefix = m.group(1), m.group(2)
        if prefix is not None and int(prefix) < 24:
            continue  # a route or range, not a host
        try:
            addr = ipaddress.IPv4Address(addr_s)
        except ValueError:
            continue
        if not addr.is_global or addr.is_multicast:
            continue
        if any(addr in net for net in PUBLIC_ALLOWLIST):
            continue
        hits.append((m.start(), addr_s))
    return hits


def _public_ipv6_hits(text: str) -> list[tuple[int, str]]:
    hits: list[tuple[int, str]] = []
    for m in IPV6_RE.finditer(text):
        addr_s, prefix = m.group(1), m.group(2)
        if prefix is not None and int(prefix) < 96:
            continue  # a network (a /64 and wider), not one host
        try:
            addr = ipaddress.IPv6Address(addr_s)
        except ValueError:
            continue
        if not addr.is_global or addr.is_multicast or addr in ipaddress.ip_network("2001:db8::/32"):
            continue
        if any(addr in net for net in PUBLIC_ALLOWLIST6):
            continue
        hits.append((m.start(), addr_s))
    return hits


def scan_text(rel: str, text: str, denylist: list[str]) -> list[str]:
    found: list[str] = []

    def line_of(pos: int) -> int:
        return text.count("\n", 0, pos) + 1

    for label, regex in GENERIC_PATTERNS:
        for m in regex.finditer(text):
            found.append(f"{rel}:{line_of(m.start())}: [{label}] `{_mask(m.group(0))}`")
    for pos, ip in _public_ipv4_hits(text):
        found.append(f"{rel}:{line_of(pos)}: [Public IPv4 address] `{_mask(ip)}`")
    for pos, ip in _public_ipv6_hits(text):
        found.append(f"{rel}:{line_of(pos)}: [Public IPv6 address] `{_mask(ip)}`")
    low = text.lower()
    for literal in denylist:
        start = 0
        needle = literal.lower()
        while (idx := low.find(needle, start)) != -1:
            found.append(f"{rel}:{line_of(idx)}: [Local deny list] `{_mask(literal)}`")
            start = idx + len(needle)
    return found


def iter_files() -> list[pathlib.Path]:
    res = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], capture_output=True, check=False)
    if res.returncode == 0 and res.stdout:
        out = []
        for raw in res.stdout.split(b"\x00"):
            if raw:
                p = ROOT / raw.decode("utf-8", errors="replace")
                if p.is_file():
                    out.append(p)
        return out
    return [p for p in ROOT.rglob("*") if p.is_file() and ".git" not in p.parts]


def is_text_candidate(path: pathlib.Path) -> bool:
    return path.suffix.lower() in TEXT_EXTS or path.name in TEXT_NAMES


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("paths", nargs="*", help="Scan these files instead of every tracked file")
    ap.add_argument("--denylist", type=pathlib.Path, default=None)
    args = ap.parse_args(argv)

    denylist = load_denylist(args.denylist)
    files = [pathlib.Path(p).resolve() for p in args.paths] if args.paths else iter_files()
    violations: list[str] = []
    for path in files:
        if not is_text_candidate(path):
            continue
        try:
            rel = path.relative_to(ROOT).as_posix()
        except ValueError:
            rel = path.as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        violations.extend(scan_text(rel, text, denylist))

    if violations:
        print("PRIVACY GATE FAILED:", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        return 1
    note = f", {len(denylist)} local deny-list entries" if denylist else ", no local deny list"
    print(f"Privacy gate passed ({len(files)} files checked{note}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
