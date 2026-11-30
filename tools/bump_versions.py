#!/usr/bin/env python3
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
"""Pin or bump a binary release (P3, P11).

Downloads every platform asset of a release (Linux amd64 + arm64, and Windows amd64 where the
client uses it), records each SHA-256 in server/binaries.lock, then runs the offline suite.

  python tools/bump_versions.py singbox --latest-patch     newest 1.14.x (same minor)
  python tools/bump_versions.py singbox --version 1.14.5
  python tools/bump_versions.py all --fill-missing         checksums missing for the pinned versions
  python tools/bump_versions.py list                       what is pinned

A checksum is recorded the first time a release is fetched (trust on first download from the
project's GitHub release); after that every install verifies against it.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import ssl
import subprocess
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
LOCK = ROOT / "server" / "binaries.lock"

# component -> (lock prefix, GitHub repo, {lock key suffix: asset URL template})
COMPONENTS = {
    "singbox": ("SINGBOX", "SagerNet/sing-box", {
        "LINUX_AMD64": "https://github.com/SagerNet/sing-box/releases/download/v{v}/sing-box-{v}-linux-amd64.tar.gz",
        "LINUX_ARM64": "https://github.com/SagerNet/sing-box/releases/download/v{v}/sing-box-{v}-linux-arm64.tar.gz",
        "WINDOWS_AMD64": "https://github.com/SagerNet/sing-box/releases/download/v{v}/sing-box-{v}-windows-amd64.zip",
    }),
    "lego": ("LEGO", "go-acme/lego", {
        "LINUX_AMD64": "https://github.com/go-acme/lego/releases/download/v{v}/lego_v{v}_linux_amd64.tar.gz",
        "LINUX_ARM64": "https://github.com/go-acme/lego/releases/download/v{v}/lego_v{v}_linux_arm64.tar.gz",
    }),
    "wstunnel": ("WSTUNNEL", "erebe/wstunnel", {
        "LINUX_AMD64": "https://github.com/erebe/wstunnel/releases/download/v{v}/wstunnel_{v}_linux_amd64.tar.gz",
        "LINUX_ARM64": "https://github.com/erebe/wstunnel/releases/download/v{v}/wstunnel_{v}_linux_arm64.tar.gz",
        "WINDOWS_AMD64": "https://github.com/erebe/wstunnel/releases/download/v{v}/wstunnel_{v}_windows_amd64.tar.gz",
    }),
    "adguard": ("ADGUARD", "AdguardTeam/AdGuardHome", {
        "LINUX_AMD64": "https://github.com/AdguardTeam/AdGuardHome/releases/download/v{v}/AdGuardHome_linux_amd64.tar.gz",
        "LINUX_ARM64": "https://github.com/AdguardTeam/AdGuardHome/releases/download/v{v}/AdGuardHome_linux_arm64.tar.gz",
    }),
    "winsw": ("WINSW", "winsw/winsw", {
        "NET461": "https://github.com/winsw/winsw/releases/download/v{v}/WinSW.NET461.exe",
    }),
}


def read_lock(path: pathlib.Path = LOCK) -> dict[str, str]:
    out = {}
    for ln in path.read_text(encoding="utf-8").splitlines():
        if ln.strip() and not ln.lstrip().startswith("#"):
            k, _, v = ln.partition("=")
            out[k.strip()] = v.strip()
    return out


def write_lock(values: dict[str, str], path: pathlib.Path = LOCK) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    seen = set()
    for i, ln in enumerate(lines):
        k = ln.partition("=")[0].strip()
        if k in values and not ln.lstrip().startswith("#"):
            lines[i] = f"{k}={values[k]}"
            seen.add(k)
    missing = [k for k in values if k not in seen]
    if missing:
        raise SystemExit(f"binaries.lock has no line for {missing}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def _ctx() -> ssl.SSLContext:
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return ssl.create_default_context()


def _get(url: str, timeout: int = 300) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "sovereign-fortress-bump/1"})
    with urllib.request.urlopen(req, context=_ctx(), timeout=timeout) as r:
        return r.read()


def sha256_of(url: str) -> str:
    h = hashlib.sha256()
    req = urllib.request.Request(url, headers={"User-Agent": "sovereign-fortress-bump/1"})
    with urllib.request.urlopen(req, context=_ctx(), timeout=300) as r:
        while chunk := r.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def latest_patch(repo: str, current: str) -> str:
    major_minor = ".".join(current.split(".")[:2])
    rels = json.loads(_get(f"https://api.github.com/repos/{repo}/releases?per_page=100", timeout=60))
    pat = re.compile(rf"v{re.escape(major_minor)}\.(\d+)")
    best = None
    for r in rels:
        m = pat.fullmatch(r.get("tag_name", ""))
        if m and not r.get("prerelease") and not r.get("draft"):
            patch = int(m.group(1))
            best = patch if best is None or patch > best else best
    if best is None:
        raise SystemExit(f"no stable {major_minor}.x release found for {repo}")
    return f"{major_minor}.{best}"


def pin(component: str, version: str, only_missing: bool = False) -> dict[str, str]:
    prefix, _repo, assets = COMPONENTS[component]
    lock = read_lock()
    out = {f"{prefix}_VER": version}
    for suffix, tmpl in assets.items():
        key = f"{prefix}_{suffix}_SHA256"
        if only_missing and lock.get(key) and lock.get(f"{prefix}_VER") == version:
            continue
        url = tmpl.format(v=version)
        print(f"  {component} {version} {suffix}: downloading {url.rsplit('/', 1)[-1]}...", flush=True)
        out[key] = sha256_of(url)
        print(f"    sha256 {out[key]}")
    return out


def run_tests() -> int:
    print("Running the offline suite...", flush=True)
    return subprocess.run([sys.executable, "-m", "unittest", "tests.test_offline_suite"], cwd=ROOT).returncode


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("component", choices=[*COMPONENTS, "all", "list"])
    ap.add_argument("--version", default="")
    ap.add_argument("--latest-patch", action="store_true", help="newest release with the same major.minor")
    ap.add_argument("--fill-missing", action="store_true", help="only checksums that are not recorded yet")
    ap.add_argument("--no-tests", action="store_true")
    args = ap.parse_args(argv)
    lock = read_lock()
    if args.component == "list":
        for k, v in lock.items():
            print(f"{k}={v or '(missing)'}")
        return 0
    names = list(COMPONENTS) if args.component == "all" else [args.component]
    updates: dict[str, str] = {}
    for name in names:
        prefix, repo, _ = COMPONENTS[name]
        current = lock[f"{prefix}_VER"]
        version = args.version or (latest_patch(repo, current) if args.latest_patch else current)
        if not re.fullmatch(r"\d+\.\d+\.\d+", version):
            raise SystemExit(f"bad version {version!r}")
        print(f"{name}: {current} -> {version}" if version != current else f"{name}: {version}")
        updates.update(pin(name, version, only_missing=args.fill_missing and version == current))
    write_lock(updates)
    print(f"Wrote {LOCK.relative_to(ROOT)}")
    return 0 if args.no_tests else run_tests()


if __name__ == "__main__":
    sys.exit(main())
