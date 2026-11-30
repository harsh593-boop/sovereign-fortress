# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
"""P8 lab (python tests/lab_p8_logins.py <sing-box binary>) on localhost with the real sing-box: SS-2022 multi-user ("PSK:userkey"), per-user
auth_user routing, and that a pre-P8 single-key client is refused. No network beyond 127.0.0.1."""
import base64
import http.server
import json
import os
import socket
import pathlib
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

SB = sys.argv[1]
key = lambda: base64.b64encode(os.urandom(32)).decode()  # noqa: E731
PSK, K_PC, K_TR = key(), key(), key()


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "5"); self.end_headers(); self.wfile.write(b"hello")

    def log_message(self, *a):
        pass


web = http.server.ThreadingHTTPServer(("127.0.0.1", 18080), H)
threading.Thread(target=web.serve_forever, daemon=True).start()

server = {"log": {"level": "error"},
          "inbounds": [{"type": "shadowsocks", "tag": "ss-in", "listen": "127.0.0.1", "listen_port": 18443,
                        "method": "2022-blake3-aes-256-gcm", "password": PSK,
                        "users": [{"name": "pc", "password": K_PC}, {"name": "pc-traffic", "password": K_TR}]}],
          "outbounds": [{"type": "direct", "tag": "direct"}],
          "route": {"rules": [{"auth_user": ["pc-traffic"], "action": "reject"}], "final": "direct"}}


def client(port, password):
    return {"log": {"level": "error"},
            "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": port}],
            "outbounds": [{"type": "shadowsocks", "tag": "ss", "server": "127.0.0.1", "server_port": 18443,
                           "method": "2022-blake3-aes-256-gcm", "password": password}]}


cases = [("pc login (PSK:key)", 18101, f"{PSK}:{K_PC}", True),
         ("pc-traffic login, rejected by auth_user", 18102, f"{PSK}:{K_TR}", False),
         ("pre-P8 client (PSK only)", 18103, PSK, False),
         ("unknown user key", 18104, f"{PSK}:{key()}", False)]
procs = []
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td)
    for name, cfg in [("server", server)] + [(f"c{p}", client(p, pw)) for _, p, pw, _ in cases]:
        (tdp / f"{name}.json").write_text(json.dumps(cfg), encoding="utf-8")
        chk = subprocess.run([SB, "check", "-c", str(tdp / f"{name}.json")], capture_output=True, text=True)
        if chk.returncode:
            print("CHECK FAILED", name, chk.stderr.strip()[:300]); sys.exit(1)
        procs.append(subprocess.Popen([SB, "run", "-c", str(tdp / f"{name}.json")],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    time.sleep(2)
    ok = True
    try:
        for label, port, _, want in cases:
            data = b""
            try:
                s = socket.create_connection(("127.0.0.1", port), timeout=5)
                s.sendall(b"GET http://127.0.0.1:18080/ HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nConnection: close\r\n\r\n")
                while True:
                    chunk = s.recv(4096)
                    if not chunk:
                        break
                    data += chunk
            except Exception:  # noqa: BLE001
                pass
            got = data.endswith(b"hello")
            good = got == want
            ok &= good
            print(f"  [{'PASS' if good else 'FAIL'}] {label}: {'reached the web server' if got else 'refused'}")
    finally:
        for p in procs:
            p.kill()
        web.shutdown()
print("LAB P8: ALL PASS" if ok else "LAB P8: SOME FAILED")
sys.exit(0 if ok else 1)
