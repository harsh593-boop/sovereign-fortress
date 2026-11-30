#!/usr/bin/env python3
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
"""Generate an offline HTML + terminal preview of NekoBox / Sing-box / WireGuard profiles and URIs."""

from __future__ import annotations

import argparse
import base64
import html
import importlib.util
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _load_portal():
    spec = importlib.util.spec_from_file_location("fortress_portal", str(ROOT / "server" / "fortress-portal.py"))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    ap = argparse.ArgumentParser(description="Render offline mobile setup summary & links from params.json")
    ap.add_argument("--params", required=True)
    ap.add_argument("--out-html", default="")
    args = ap.parse_args()

    p = json.loads(pathlib.Path(args.params).read_text(encoding="utf-8"))
    portal = _load_portal()
    uris = portal.build_uris(p)
    wg_direct = portal.build_wireguard_conf(p, wstunnel=False)
    wg_ws = portal.build_wireguard_conf(p, wstunnel=True)
    sub_base = f"https://{p['domain']}:{p['portal_port']}/sub/{p['sub_token']}"
    portal_url = f"https://{p['domain']}:{p['portal_port']}/portal/{p['sub_token']}"
    doh_url = f"https://{p['domain']}:{p['doh_port']}/{p['doh_token']}/dns-query"

    print(f"Portal Dashboard : {portal_url}")
    print(f"NekoBox Sub URL  : {sub_base}?format=nekobox")
    print(f"Sing-box Full    : {sub_base}?mode=full&format=singbox")
    print(f"Sing-box Traffic : {sub_base}?mode=traffic&format=singbox")
    print(f"Protected DoH    : {doh_url}")
    print(f"WSTunnel client  : {portal.wstunnel_client_command(p)}")
    print(f"Protocols ({len(uris)})  : VLESS-Reality, Hysteria2, TUICv5, SS-2022, Hysteria2-Salamander")

    if args.out_html:
        doc = f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Sovereign Fortress Mobile Import</title>
<style>body{{font-family:system-ui,sans-serif;background:#0f1419;color:#e6edf3;max-width:860px;margin:2rem auto;padding:0 1rem}}
pre,code{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:.75rem;display:block;overflow-x:auto}}
a{{color:#58a6ff}}</style></head><body>
<h1>Sovereign Fortress Mobile &amp; Multi-Protocol Links</h1>
<p><strong>Authenticated Portal (contains live SVG QR codes):</strong><br>
<a href="{html.escape(portal_url)}">{html.escape(portal_url)}</a></p>
<p><strong>NekoBox / Sing-box Subscription URL:</strong></p>
<code>{html.escape(sub_base)}?format=nekobox</code>
<p><strong>Protected DoH Endpoint:</strong></p>
<code>{html.escape(doh_url)}</code>
<h3>Individual URIs</h3>
<pre>{html.escape(chr(10).join(uris))}</pre>
<h3>WireGuard Direct (UDP 51820)</h3>
<pre>{html.escape(wg_direct)}</pre>
<h3>WireGuard over WSTunnel (TCP 8080 -> 127.0.0.1:51820)</h3>
<p>Start the tunnel first:</p>
<code>{html.escape(portal.wstunnel_client_command(p))}</code>
<pre>{html.escape(wg_ws)}</pre>
</body></html>"""
        pathlib.Path(args.out_html).write_text(doc, encoding="utf-8")
        print(f"Wrote offline summary HTML: {args.out_html}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
