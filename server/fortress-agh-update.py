#!/usr/bin/env python3
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
"""Keeps AdGuard Home up to date on its own (fortress-agh-update.timer, daily, run as root).

AdGuard's own updater stays off (--no-check-update): it trusts one download source and would
replace the program while it runs. This one installs a new stable release only when
  - GitHub and AdGuard's own site (two separate places) both name the same newest version,
    in the same major version as the installed one (a major release may change the config);
  - the download's SHA-256 matches the checksum on BOTH places;
  - the new program accepts the current config (--check-config on a copy);
  - after the restart it answers DNS with DNSSEC working within two minutes.
Otherwise the previous program is put back and restarted, and that version is not tried
again for 7 days. Nothing is installed while the vault is locked.

  fortress-agh-update.py           check and update if a newer release qualifies
  fortress-agh-update.py --check   only say what would happen
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request

BIN_DIR = os.environ.get("FORTRESS_BIN_DIR", "/opt/fortress/bin")
RAM_DIR = os.environ.get("FORTRESS_RAM_DIR", "/mnt/fortress-ram")
STATE = os.environ.get("FORTRESS_AGH_UPDATE_STATE", "/var/lib/fortress/agh-update.json")
BIN = os.path.join(BIN_DIR, "AdGuardHome")
STAMP = os.path.join(BIN_DIR, ".pins", "AdGuardHome")
GH_API = "https://api.github.com/repos/AdguardTeam/AdGuardHome/releases/latest"
SITE = "https://static.adtidy.org/adguardhome/release/"
RETRY_BAD_AFTER = 7 * 86400


def log(msg: str) -> None:
    print(msg, flush=True)


def warn(msg: str) -> None:
    # "<4>" makes journald store the line as a warning: the server keeps warnings and errors only.
    print("<4>" + msg, flush=True)


def binary_member(tf: tarfile.TarFile) -> tarfile.TarInfo:
    """The program in the release archive: AdGuardHome/AdGuardHome, with or without a leading ./
    (1.0.2 added it)."""
    for m in tf.getmembers():
        if m.name.removeprefix("./") == "AdGuardHome/AdGuardHome":
            if not m.isfile():
                raise ValueError("unexpected archive layout")
            return m
    raise ValueError("the archive has no AdGuardHome/AdGuardHome")


def arch() -> str:
    m = os.uname().machine
    return {"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(m) or sys.exit(f"unsupported CPU {m}")


def vtuple(v: str) -> tuple[int, ...]:
    v = v.lstrip("v")
    if not all(p.isdigit() for p in v.split(".")) or v.count(".") != 2:
        raise ValueError(f"not a stable version: {v!r}")
    return tuple(int(p) for p in v.split("."))


def _https_only(url: str) -> str:
    if not url.lower().startswith("https://"):   # never plain http://, file:// or another scheme
        raise ValueError(f"refusing a non-HTTPS URL: {url[:80]}")
    return url


class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    """A redirect may not leave HTTPS either."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ANN201
        _https_only(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url: str, limit: int = 2 << 20) -> bytes:
    req = urllib.request.Request(_https_only(url), headers={"User-Agent": "fortress-agh-update", "Accept": "*/*"})
    opener = urllib.request.build_opener(_HttpsOnlyRedirects(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    with opener.open(req, timeout=60) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{url}: larger than expected")
    return data


def installed() -> tuple[str, str]:
    try:
        with open(STAMP, encoding="utf-8") as f:
            ver, sha = f.read().split()
        return ver, sha
    except (OSError, ValueError):
        return "", ""


def load_state() -> dict:
    try:
        with open(STATE, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_state(st: dict) -> None:
    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    tmp = STATE + ".new"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, indent=1)
    os.replace(tmp, STATE)


def newest(a: str) -> tuple[str, str, str]:
    """(version, sha256, download url) agreed on by GitHub and AdGuard's site, or an error."""
    name = f"AdGuardHome_linux_{a}.tar.gz"
    rel = json.loads(fetch(GH_API))
    if rel.get("prerelease") or rel.get("draft"):
        raise ValueError("GitHub's latest release is not a stable one")
    gh_ver = rel["tag_name"].lstrip("v")
    asset = next((x for x in rel["assets"] if x["name"] == name), None)
    if not asset or not str(asset.get("digest", "")).startswith("sha256:"):
        raise ValueError(f"GitHub has no checksum for {name}")
    gh_sha = asset["digest"].split(":", 1)[1].lower()
    site_ver = json.loads(fetch(SITE + "version.json"))["version"].lstrip("v")
    site_sha = ""
    for line in fetch(SITE + "checksums.txt").decode().splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("./") == name:
            site_sha = parts[0].lower()
    vtuple(gh_ver)
    if gh_ver != site_ver:
        raise ValueError(f"GitHub says {gh_ver}, AdGuard's site says {site_ver}; waiting until they agree")
    if not site_sha or site_sha != gh_sha:
        raise ValueError("the checksums on GitHub and on AdGuard's site differ; not installing")
    url = f"https://github.com/AdguardTeam/AdGuardHome/releases/download/v{gh_ver}/{name}"
    return gh_ver, gh_sha, url


def dns_ok(timeout: float = 120) -> bool:
    """AdGuard answers on 127.0.0.1 with DNSSEC working (signed name: AD; broken name: SERVFAIL)."""
    def ask(name: str) -> tuple[int, bool]:
        q = struct.pack("!HHHHHH", secrets.randbits(16), 0x0100, 1, 0, 0, 1)
        q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
        q += b"\0" + struct.pack("!HHIH", 41, 1232, 0x8000, 0)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(5)
        try:
            s.sendto(q, ("127.0.0.1", 53))
            f = struct.unpack("!H", s.recv(4096)[2:4])[0]
        finally:
            s.close()
        return f & 0xF, bool(f & 0x20)
    end = time.time() + timeout
    while time.time() < end:
        try:
            rc, ad = ask("isc.org")
            if rc == 0 and ad and ask("dnssec-failed.org")[0] == 2:
                return True
        except OSError:
            pass
        time.sleep(3)
    return False


def restart() -> bool:
    return subprocess.run(["systemctl", "restart", "adguardhome"]).returncode == 0 and dns_ok()


def main() -> int:
    check_only = "--check" in sys.argv[1:]
    if not os.path.exists(os.path.join(RAM_DIR, ".unlocked")):
        log("Vault locked: AdGuard is not running; nothing to do.")
        return 0
    a = arch()
    cur, _ = installed()
    if not cur:
        log("No installed AdGuard record (deploy has not run); nothing to do.")
        return 0
    try:
        ver, sha, url = newest(a)
    except Exception as e:  # noqa: BLE001
        log(f"No update: {e}")
        return 0
    if vtuple(ver) <= vtuple(cur):
        log(f"AdGuard {cur} is the newest stable release.")
        return 0
    if vtuple(ver)[0] != vtuple(cur)[0]:
        log(f"AdGuard {ver} is a new major version: left for a Fortress update (tools/bump_versions.py).")
        return 0
    st = load_state()
    bad = st.get("bad", {})
    if ver in bad and time.time() - bad[ver] < RETRY_BAD_AFTER:
        log(f"AdGuard {ver} failed its checks recently; trying again after 7 days.")
        return 0
    if check_only:
        log(f"Would update AdGuard {cur} -> {ver} (checksum {sha[:16]}..., agreed by GitHub and AdGuard's site).")
        return 0

    log(f"Updating AdGuard {cur} -> {ver}")
    work = tempfile.mkdtemp(prefix="agh-update-", dir="/var/tmp")
    cfgdir = tempfile.mkdtemp(prefix=".agh-check-", dir=RAM_DIR)   # the config holds secrets: RAM only
    swapped = None
    try:
        data = fetch(url, limit=200 << 20)
        got = hashlib.sha256(data).hexdigest()
        if got != sha:
            warn(f"Download checksum {got[:16]}... does not match {sha[:16]}...; not installing.")
            return 1
        tgz = os.path.join(work, "agh.tgz")
        with open(tgz, "wb") as f:
            f.write(data)
        with tarfile.open(tgz) as tf:
            m = binary_member(tf)
            src = tf.extractfile(m)
            new = BIN + ".new"
            with open(new, "wb") as out:
                shutil.copyfileobj(src, out)
        os.chmod(new, 0o755)
        out = subprocess.run([new, "--version"], capture_output=True, text=True, timeout=30).stdout
        if ver not in out:
            raise ValueError(f"the new program reports {out.strip()!r}, not {ver}")
        running = os.path.join(RAM_DIR, "adguard", "AdGuardHome.yaml")
        if os.path.islink(running):   # AdGuard owns that folder: root never follows a link there
            raise ValueError("the running AdGuard config is a symbolic link; not installing")
        shutil.copy2(running, os.path.join(cfgdir, "AdGuardHome.yaml"), follow_symlinks=False)
        chk = subprocess.run([new, "--no-check-update", "--check-config", "-c", os.path.join(cfgdir, "AdGuardHome.yaml"),
                              "-w", cfgdir], capture_output=True, text=True, timeout=120)
        if chk.returncode != 0:
            warn("The new AdGuard rejects the current config; not installing:\n" + chk.stdout[-800:] + chk.stderr[-800:])
            bad[ver] = time.time()
            st["bad"] = bad
            save_state(st)
            os.unlink(new)
            return 1
        subprocess.run(["setcap", "cap_net_bind_service=+ep", new], check=False)
        prev = BIN + ".prev"
        shutil.copy2(BIN, prev)
        subprocess.run(["setcap", "cap_net_bind_service=+ep", prev], check=False)
        with open(STAMP, encoding="utf-8") as f:
            old_stamp = f.read()
        os.replace(new, BIN)
        swapped = old_stamp
        with open(STAMP, "w", encoding="utf-8") as f:
            f.write(f"{ver} {sha}")
        if restart():
            st.update({"version": ver, "sha256": sha, "previous": cur, "updated": int(time.time())})
            save_state(st)
            log(f"AdGuard {ver} installed and answering with DNSSEC; {cur} kept as {prev}.")
            return 0
        warn(f"AdGuard {ver} did not answer properly after the restart; putting {cur} back.")
        os.replace(prev, BIN)
        with open(STAMP, "w", encoding="utf-8") as f:
            f.write(old_stamp)
        bad[ver] = time.time()
        st["bad"] = bad
        save_state(st)
        log("Previous AdGuard restored and answering." if restart() else
            "WARNING: the previous AdGuard does not answer either; check: journalctl -u adguardhome -n 30")
        return 1
    except Exception as e:  # noqa: BLE001
        warn(f"Update stopped: {type(e).__name__}: {e}")
        try:
            os.unlink(BIN + ".new")
        except OSError:
            pass
        if swapped is not None and os.path.exists(BIN + ".prev"):
            os.replace(BIN + ".prev", BIN)
            with open(STAMP, "w", encoding="utf-8") as f:
                f.write(swapped)
            log("Previous AdGuard put back." + ("" if restart() else " WARNING: it does not answer; check the journal."))
        return 1
    finally:
        shutil.rmtree(work, ignore_errors=True)
        shutil.rmtree(cfgdir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
