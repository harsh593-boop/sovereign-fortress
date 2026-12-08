# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
"""Sovereign Fortress window (F8): see and control the VPN without a command line.

Status (mode, kill switch, protocol, backup route), the four modes, the protocol choice and a
connection test. Everything goes through the installed fortress.ps1, whose fixed SYSTEM tasks
do the work, so this window never needs admin rights and never asks for UAC. The protocol in
use and the per-protocol delays come from sing-box's local status API (127.0.0.1 only), whose
secret only SYSTEM, Administrators and the user who installed Fortress can read.

Start it with pythonw.exe (the Start-menu shortcut "Sovereign Fortress" does that).
"""
from __future__ import annotations

import json
import os
import pathlib
import re
import ssl
import subprocess
import threading
import urllib.parse
import urllib.request

PROGRAM_DIR = pathlib.Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "SovereignFortress"
DATA_DIR = pathlib.Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "SovereignFortress"
PS1 = PROGRAM_DIR / "fortress.ps1"
STATUS_FILE = DATA_DIR / "public" / "status.json"
SECRET_FILE = DATA_DIR / "ui" / "clash-secret.txt"
DEFAULT_CONTROLLER = "127.0.0.1:19190"
TEST_URL = "https://www.gstatic.com/generate_204"
TRACE_URL = "https://cloudflare.com/cdn-cgi/trace"

MODES = (("full", "Full"), ("traffic", "Traffic"), ("dns-only", "DNS only"), ("off", "Off"))
PROTOCOLS = ("vless-reality", "hy2-std", "tuic-v5", "ss2022", "hy2-sal", "anytls", "cdn-vmess")
# WireGuard is picked by hand (or by quantum-safe as its last resort); its profile has only the
# chosen one ("wg-tcp" runs wstunnel).
WIREGUARD = ("wg", "wg-tcp")
CHOICES = ("auto", "stealth", "quantum-safe", *PROTOCOLS, *WIREGUARD)
GROUPS = ("auto", "stealth", "quantum-safe")   # pickers whose member changes by itself
# Groups inside those groups: "pq-fastest" is the fastest post-quantum protocol that works.
INNER_GROUPS = ("pq-fastest",)
LABELS = {
    "auto": "Automatic (post-quantum first)",
    "stealth": "Stealth (VLESS-Reality, then the backup route)",
    "quantum-safe": "Quantum-safe (only post-quantum routes)",
    "vless-reality": "VLESS-Reality only",   # not "Stealth": that one adds the backup route

    "hy2-std": "Hysteria 2",
    "tuic-v5": "TUIC v5",
    "ss2022": "Shadowsocks-2022",
    "hy2-sal": "Hysteria 2 Salamander",
    "anytls": "AnyTLS (TCP 443, post-quantum)",
    "cdn-vmess": "Backup route (through the CDN)",
    "wg": "WireGuard (UDP)",
    "wg-tcp": "WireGuard over TCP (wstunnel)",
}
# What each choice is for; the same texts as the portal page (a test keeps them equal).
HELP = {
    "auto": ("Post-quantum first: the fastest of Hysteria 2, TUIC, Salamander (UDP) and AnyTLS (TCP 443) that works "
             "on this network, checked every minute. Only when none of them gets through: VLESS-Reality, then the "
             "backup route. Best for everyday use. Never Shadowsocks-2022 (no forward secrecy)."),
    "stealth": ("Only the two that look like an ordinary HTTPS website: VLESS-Reality, and the backup route "
                "when the server's address is blocked. For networks that watch or block VPNs (campus, work, "
                "censored countries). It never falls back to the others, so if both are blocked, pick Automatic."),
    "quantum-safe": ("Only routes that are safe against future quantum computers: the fastest of Hysteria 2, TUIC, "
                     "Salamander (UDP) and AnyTLS (TCP 443) that works on this network, so it also works where UDP is "
                     "blocked; WireGuard (post-quantum through its pre-shared key) only when none of them gets through. "
                     "Never falls back to anything that is not post-quantum."),
    "vless-reality": ("TCP 443. Looks like a visit to a real, well-known website, so it is the hardest to spot. "
                      "Fast. The first choice on filtered networks."),
    "hy2-std": ("UDP 8443 (QUIC). The fastest on slow, lossy or far-away connections such as mobile data or weak "
                "Wi-Fi. Some networks block or slow down QUIC."),
    "tuic-v5": "UDP 443 (QUIC). Another fast QUIC protocol on the HTTP/3 port; a spare when Hysteria 2 is blocked.",
    "ss2022": ("TCP and UDP 10443. Simple and light on battery and CPU. Its traffic is random-looking bytes, which "
               "strict firewalls notice, so it suits networks that only block known VPN apps. Picked by hand only, "
               "never by Automatic: one fixed key, so no forward secrecy."),
    "hy2-sal": ("UDP 9444. Hysteria 2 with scrambled packets, for networks that recognise and block QUIC but let "
                "other UDP through."),
    "anytls": ("TCP 443. An ordinary TLS 1.3 connection to your server's own name, post-quantum (the server "
               "accepts nothing else), for networks that block UDP. Easier to spot than VLESS-Reality, which "
               "borrows another website's name."),
    "cdn-vmess": ("TCP 443 through Amazon CloudFront. You connect to Amazon, not to your server, so it still works "
                  "when the server's address is blocked. The slowest, and the free plan has a monthly allowance "
                  "(1 million requests, 100 GB); going over can make it slower, never costs money."),
    "wg": ("UDP 51820. Plain WireGuard: simple, fast and light on the battery, but the easiest to recognise and "
           "block. Picked by hand only, never by Automatic. Works in Full and Traffic like the others."),
    "wg-tcp": ("WireGuard inside an HTTPS WebSocket on TCP 8080 (wstunnel), for networks that block UDP. "
               "Windows only: Fortress starts wstunnel for it. Slower than plain WireGuard."),
}
# How well the protocol in use protects traffic someone records today: post-quantum key
# exchange (safe from a future quantum computer) and forward secrecy (new keys per connection,
# so one stolen key does not open old traffic). Measured; README "Cryptography".
PROTECTION = {
    "hy2-std": "Post-quantum + forward secrecy",
    "tuic-v5": "Post-quantum + forward secrecy",
    "hy2-sal": "Post-quantum + forward secrecy",
    "anytls": "Post-quantum + forward secrecy",
    "wg":"Post-quantum (pre-shared key) + forward secrecy",
    "wg-tcp": "Post-quantum (pre-shared key) + forward secrecy",
    "vless-reality": "Forward secrecy, not post-quantum",
    "cdn-vmess": "Forward secrecy + post-quantum to Amazon; inside, one fixed key",
    "ss2022": "One fixed key: no forward secrecy",
}
CREATE_NO_WINDOW = 0x08000000


# --------------------------------------------------------------------------- data, no UI

def read_status(path: pathlib.Path = STATUS_FILE) -> dict:
    """The client's public status file (no secrets in it); {} if Fortress is not installed."""
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}


def read_secret(path: pathlib.Path = SECRET_FILE) -> str:
    try:
        s = path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""
    return s if re.fullmatch(r"[0-9a-f]{64}", s) else ""


def controller(status: dict) -> str:
    c = str(status.get("clash_controller") or DEFAULT_CONTROLLER)
    return c if re.fullmatch(r"127\.0\.0\.1:\d{2,5}", c) else DEFAULT_CONTROLLER


def api_get(status: dict, secret: str, path: str, timeout: float = 8.0) -> dict | None:
    """GET on sing-box's local status API, never through a proxy; None when it is not there."""
    if not secret:
        return None
    req = urllib.request.Request(f"http://{controller(status)}{path}", headers={"Authorization": f"Bearer {secret}"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except (OSError, ValueError):
        return None


def in_use(status: dict, secret: str) -> str:
    """The protocol carrying traffic now: the picker's member, and inside a group its member."""
    proxy = api_get(status, secret, "/proxies/proxy", 3) or {}
    now = str(proxy.get("now") or "")
    for _ in range(3):   # a group, a group inside it ("pq-fastest"), then the protocol
        if now not in GROUPS and now not in INNER_GROUPS:
            break
        inner = str((api_get(status, secret, f"/proxies/{now}", 3) or {}).get("now") or "")
        if not inner:
            break
        now = inner
    return now


def delay_ms(status: dict, secret: str, name: str) -> int | None:
    if name not in CHOICES:
        raise ValueError(name)
    q = urllib.parse.urlencode({"timeout": 5000, "url": TEST_URL})
    d = api_get(status, secret, f"/proxies/{urllib.parse.quote(name)}/delay?{q}", 8)
    return int(d["delay"]) if d and isinstance(d.get("delay"), int) and d["delay"] > 0 else None


def parse_trace(body: str) -> str:
    """The 'ip=' line of a Cloudflare trace page."""
    return next((ln[3:].strip() for ln in body.splitlines() if ln.startswith("ip=")), "")


def exit_address() -> str:
    """The address the internet sees for this PC right now (through the VPN when it is on)."""
    try:
        import certifi
        ctx = ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(urllib.request.Request(TRACE_URL, headers={"User-Agent": "fortress-app"}),
                                    context=ctx, timeout=12) as r:
            return parse_trace(r.read().decode("utf-8", "replace"))
    except OSError:
        return ""


def fortress_command(action: str, value: str = "") -> list[str]:
    """The fortress.ps1 command line for one fixed action; nothing free-form gets through."""
    if action == "protocol":
        if value not in CHOICES:
            raise ValueError(value)
        args = ["protocol", value]
    elif action in dict(MODES) or action == "status":
        if value:
            raise ValueError(value)
        args = [action]
    else:
        raise ValueError(action)
    return ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(PS1), *args]


def run_fortress(action: str, value: str = "") -> tuple[int, str]:
    try:
        r = subprocess.run(fortress_command(action, value), stdin=subprocess.DEVNULL, capture_output=True,
                           text=True, timeout=300, creationflags=CREATE_NO_WINDOW if os.name == "nt" else 0)
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, str(e)
    return r.returncode, (r.stdout + r.stderr).strip()


def describe(status: dict, now: str) -> list[tuple[str, str]]:
    """The status lines the window shows, from the public status and the protocol in use."""
    if not status:
        return [("Fortress", "not installed (run fortress.ps1 install as administrator)")]
    mode = str(status.get("mode") or "off")
    choice = str(status.get("protocol") or "quantum-safe")
    startup = str(status.get("startup_mode") or "off")   # F9
    rows = [("Mode", {"dns-only": "DNS only"}.get(mode, mode.capitalize())),
            ("Starts with Windows", "no (Off ends it)" if startup == "off"
             else f"yes, {'DNS only' if startup == 'dns-only' else startup.capitalize()}"),
            ("Kill switch", "on" if status.get("kill_switch") == "on" else "off"),
            ("Protocol choice", LABELS.get(choice, choice))]
    if mode in ("full", "traffic"):
        rows.append(("In use now", LABELS.get(now, now) if now else "unknown (status API not reachable)"))
        if now in PROTECTION:
            rows.append(("Protection", PROTECTION[now]))
    rows.append(("Backup route", "on" if status.get("backup_route") else "off"))
    if status.get("error"):
        rows.append(("Last problem", str(status["error"])))
    return rows


# --------------------------------------------------------------------------- window

def main() -> None:
    import tkinter as tk
    from tkinter import ttk

    root = tk.Tk()
    root.title("Sovereign Fortress")
    root.minsize(480, 600)
    pad = {"padx": 10, "pady": 4}
    # The status API's secret is read again for every use, never kept: each install makes a new
    # one, and a window opened before a reinstall showed every protocol as "no answer" (live).
    state = {"busy": False, "status": {}}

    status_box = ttk.LabelFrame(root, text="Status")
    status_box.pack(fill="x", **pad)
    status_rows = ttk.Frame(status_box)
    status_rows.pack(fill="x", padx=8, pady=6)

    mode_box = ttk.LabelFrame(root, text="Mode")
    mode_box.pack(fill="x", **pad)
    mode_buttons = []
    for i, (action, text) in enumerate(MODES):
        b = ttk.Button(mode_box, text=text, command=lambda a=action: do(a))
        b.grid(row=0, column=i, padx=4, pady=6, sticky="ew")
        mode_box.columnconfigure(i, weight=1)
        mode_buttons.append(b)

    proto_box = ttk.LabelFrame(root, text="Protocol")
    proto_box.pack(fill="x", **pad)
    proto_var = tk.StringVar()
    proto_menu = ttk.Combobox(proto_box, textvariable=proto_var, state="readonly", width=34)
    proto_menu.grid(row=0, column=0, padx=6, pady=6, sticky="ew")
    proto_btn = ttk.Button(proto_box, text="Use", command=lambda: do("protocol", label_to_choice(proto_var.get())))
    proto_btn.grid(row=0, column=1, padx=6, pady=6)
    proto_help = ttk.Label(proto_box, wraplength=420, justify="left")
    proto_help.grid(row=1, column=0, columnspan=2, padx=6, pady=(0, 6), sticky="w")
    proto_box.columnconfigure(0, weight=1)
    proto_var.trace_add("write", lambda *_: proto_help.configure(text=HELP.get(label_to_choice(proto_var.get()), "")))

    test_btn = ttk.Button(root, text="Test connection", command=lambda: test())
    test_btn.pack(fill="x", **pad)

    log = tk.Text(root, height=12, wrap="word", state="disabled", relief="flat", background=root.cget("background"))
    log.pack(fill="both", expand=True, **pad)

    def label_to_choice(label: str) -> str:
        return next((k for k, v in LABELS.items() if v == label), "")

    def say(text: str) -> None:
        log.configure(state="normal")
        log.insert("end", text.rstrip() + "\n")
        log.see("end")
        log.configure(state="disabled")

    def set_busy(busy: bool) -> None:
        state["busy"] = busy
        for w in (*mode_buttons, proto_btn, test_btn):
            w.configure(state="disabled" if busy else "normal")

    def show(now: str) -> None:
        for child in status_rows.winfo_children():
            child.destroy()
        for r, (k, v) in enumerate(describe(state["status"], now)):
            ttk.Label(status_rows, text=k + ":").grid(row=r, column=0, sticky="w", padx=(0, 12))
            ttk.Label(status_rows, text=v, wraplength=300).grid(row=r, column=1, sticky="w")
        choices = [c for c in CHOICES if c != "cdn-vmess" or state["status"].get("backup_route")]
        proto_menu.configure(values=[LABELS[c] for c in choices])
        # DNS-only and Off use no VPN, so the protocol choice does nothing there (live feedback).
        vpn_on = str(state["status"].get("mode") or "off") in ("full", "traffic")
        proto_box.configure(text="Protocol" if vpn_on else "Protocol (used when Full or Traffic is on)")
        try:
            choosing = root.focus_get() == proto_menu   # leave a pick alone until "Use"
        except (KeyError, tk.TclError):
            choosing = False
        if not choosing:
            proto_var.set(LABELS.get(str(state["status"].get("protocol") or "quantum-safe"), LABELS["quantum-safe"]))

    def refresh() -> None:
        def work() -> None:
            st = read_status()
            now = in_use(st, read_secret()) if st.get("mode") in ("full", "traffic") else ""
            root.after(0, lambda: (state.update(status=st), show(now)))
        threading.Thread(target=work, daemon=True).start()
        root.after(5000, refresh)

    def do(action: str, value: str = "") -> None:
        if state["busy"] or (action == "protocol" and not value):
            return
        set_busy(True)
        say(f"> {LABELS.get(value, value) if action == 'protocol' else dict(MODES).get(action, action)}...")

        def work() -> None:
            rc, out = run_fortress(action, value)
            keep = [ln for ln in out.splitlines() if ln.strip() and not ln.startswith(("Mode ", "Core service", "sing-box ",
                                                                                     "TUN ", "YogaDNS", "Firewall"))]
            root.after(0, lambda: (say("\n".join(keep[-6:]) or ("done" if rc == 0 else f"failed ({rc})")), set_busy(False)))
        threading.Thread(target=work, daemon=True).start()

    def test() -> None:
        if state["busy"]:
            return
        set_busy(True)
        say("> Testing the connection...")

        def work() -> None:
            st, secret = read_status(), read_secret()
            lines = []
            ip = exit_address()
            server = str(st.get("server_ipv4") or "")
            if not ip:
                lines.append("Internet: no answer from the test site.")
            elif st.get("mode") in ("full", "traffic"):
                lines.append(f"Internet: works; it sees {'your server' if ip == server else ip}"
                             + ("" if ip == server else " (not your server!)"))
            else:
                lines.append(f"Internet: works, directly (VPN {st.get('mode', 'off')}).")
            if st.get("mode") in ("full", "traffic") and secret and api_get(st, secret, "/version", 3) is None:
                lines.append("  (the per-protocol test got no answer from sing-box's status API; try again in a moment)")
            elif st.get("mode") in ("full", "traffic") and secret:
                names = [p for p in PROTOCOLS if p != "cdn-vmess" or st.get("backup_route")]
                if st.get("protocol") in WIREGUARD:   # only the chosen WireGuard is in the profile
                    names.append(str(st["protocol"]))
                elif st.get("protocol") == "quantum-safe":   # its last resort
                    names.append("wg")
                for name in names:
                    ms = delay_ms(st, secret, name)
                    lines.append(f"  {LABELS[name].removesuffix(' only')}: {f'{ms} ms' if ms else 'no answer'}")
            elif st.get("mode") in ("full", "traffic"):
                lines.append("  (per-protocol test needs the status API; reinstall Fortress to get it)")
            root.after(0, lambda: (say("\n".join(lines)), set_busy(False)))
        threading.Thread(target=work, daemon=True).start()

    if not PS1.is_file():
        say(f"Fortress is not installed ({PS1} is missing).")
    refresh()
    root.mainloop()


if __name__ == "__main__":
    main()
