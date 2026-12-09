#!/usr/bin/env python3
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
"""Pin or bump a binary release (P3, P11).

Downloads every platform asset of a release (Linux amd64 + arm64, and Windows amd64 where the
client uses it), records its SHA-256 and SHA-512 in server/binaries.lock, then runs the offline
suite. Before anything is recorded, each download must match:
  - the digest GitHub keeps for the release asset;
  - GitHub's signed statement about the file (Sigstore): the build provenance of sing-box and
    lego (`gh attestation verify`), the immutable-release statement of wstunnel
    (`gh release verify-asset`);
  - for AdGuard Home (no attestations), the checksums on AdGuard's own site while it serves that
    version, as fortress-agh-update.py requires;
  - an existing SHA-256 pin of the same version (filling in SHA-512 never re-trusts a download).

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
import tempfile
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


def _https_only(url: str) -> str:
    """Every download is HTTPS: never plain http://, file:// or another scheme urllib knows."""
    if not url.lower().startswith("https://"):
        raise ValueError(f"refusing a non-HTTPS URL: {url[:80]}")
    return url


class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    """A redirect may not leave HTTPS either."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ANN201
        _https_only(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open_https(req: urllib.request.Request, timeout: int):  # noqa: ANN202
    opener = urllib.request.build_opener(_HttpsOnlyRedirects(), urllib.request.HTTPSHandler(context=_ctx()))
    return opener.open(req, timeout=timeout)


def _get(url: str, timeout: int = 300) -> bytes:
    req = urllib.request.Request(_https_only(url), headers={"User-Agent": "sovereign-fortress-bump/1"})
    with _open_https(req, timeout=timeout) as r:
        return r.read()


# Signed statements GitHub keeps for a release asset (Sigstore), measured for the pinned releases:
#   provenance  the project's own build workflow made this file (sing-box, lego);
#   release     the file is the one published in that immutable release (wstunnel).
# AdGuard Home and WinSW have neither.
ATTESTED = {"singbox": "provenance", "lego": "provenance", "wstunnel": "release"}
ADGUARD_SITE = "https://static.adtidy.org/adguardhome/release/"


def download(url: str, dest: pathlib.Path) -> tuple[str, str]:
    """Save `url` to dest; return its (sha256, sha512)."""
    h256, h512 = hashlib.sha256(), hashlib.sha512()
    req = urllib.request.Request(_https_only(url), headers={"User-Agent": "sovereign-fortress-bump/1"})
    with _open_https(req, timeout=300) as r, dest.open("wb") as f:
        while chunk := r.read(1 << 20):
            h256.update(chunk)
            h512.update(chunk)
            f.write(chunk)
    return h256.hexdigest(), h512.hexdigest()


def github_digests(repo: str, version: str) -> dict[str, str]:
    """{asset name: sha256} as GitHub records them for the release."""
    rel = json.loads(_get(f"https://api.github.com/repos/{repo}/releases/tags/v{version}", timeout=60))
    return {a["name"]: a["digest"].split(":", 1)[1].lower() for a in rel.get("assets", [])
            if str(a.get("digest", "")).startswith("sha256:")}


def verify_attestation(path: pathlib.Path, repo: str, kind: str, version: str) -> None:
    """Check GitHub's signed statement for the file (see ATTESTED), or stop."""
    if kind == "provenance":
        cmd = ["gh", "attestation", "verify", str(path), "--repo", repo]
    else:
        cmd = ["gh", "release", "verify-asset", f"v{version}", str(path), "-R", repo]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        raise SystemExit(f"{path.name}: GitHub's signed {kind} statement does not check out "
                         f"({' '.join(cmd[:3])}): {(r.stderr or r.stdout).strip()[-300:]}")


def adguard_site_sha256(version: str, name: str) -> str:
    """AdGuard's own site's checksum for `name`, if the site still serves this version; else ''."""
    site_ver = json.loads(_get(ADGUARD_SITE + "version.json", timeout=60))["version"].lstrip("v")
    if site_ver != version:
        return ""
    for line in _get(ADGUARD_SITE + "checksums.txt", timeout=60).decode().splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("./") == name:
            return parts[0].lower()
    raise SystemExit(f"AdGuard's site serves {version} but lists no checksum for {name}")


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
    prefix, repo, assets = COMPONENTS[component]
    lock = read_lock()
    same_version = lock.get(f"{prefix}_VER") == version
    out = {f"{prefix}_VER": version}
    gh = github_digests(repo, version)
    with tempfile.TemporaryDirectory() as td:
        for suffix, tmpl in assets.items():
            k256, k512 = f"{prefix}_{suffix}_SHA256", f"{prefix}_{suffix}_SHA512"
            if only_missing and same_version and lock.get(k256) and lock.get(k512):
                continue
            url = tmpl.format(v=version)
            name = url.rsplit("/", 1)[-1]
            print(f"  {component} {version} {suffix}: downloading {name}...", flush=True)
            sha256, sha512 = download(url, pathlib.Path(td) / name)
            if same_version and lock.get(k256) and lock[k256] != sha256:
                raise SystemExit(f"{name}: SHA-256 {sha256} differs from the pinned {lock[k256]}; not recording anything")
            if gh.get(name) and gh[name] != sha256:
                raise SystemExit(f"{name}: SHA-256 differs from the digest GitHub records for the release")
            print(f"    GitHub's release digest: {'agrees' if gh.get(name) else 'none recorded (not compared)'}")
            if component in ATTESTED:
                verify_attestation(pathlib.Path(td) / name, repo, ATTESTED[component], version)
                print(f"    GitHub's signed {ATTESTED[component]} statement: verified")
            if component == "adguard":
                site = adguard_site_sha256(version, name)
                if site and site != sha256:
                    raise SystemExit(f"{name}: AdGuard's site lists another checksum; not recording anything")
                print(f"    AdGuard's site: {'agrees' if site else 'serves a newer version (not compared)'}")
            out[k256], out[k512] = sha256, sha512
            print(f"    sha256 {sha256}\n    sha512 {sha512}")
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
