#!/usr/bin/env bash
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
# S14: check that a VLESS-Reality handshake target looks like a real, modern site from this
# server: TLS 1.3 with X25519, HTTP/2 (ALPN h2) and a certificate trusted for that name.
# Run it on the VPS (Reality dials the target from there). Pick candidates near the VPS
# (same provider or region if possible) with XTLS RealiTLScanner; see README.
#
# Usage: check-reality-target.sh <hostname> [port]
set -euo pipefail

HOST="${1:?Usage: check-reality-target.sh <hostname> [port]}"
PORT="${2:-443}"
if [[ ! "$HOST" =~ ^[A-Za-z0-9.-]+$ || ! "$PORT" =~ ^[0-9]+$ ]]; then
  echo "ERROR: invalid target '${HOST}:${PORT}'" >&2
  exit 2
fi

if ! out="$(timeout 15 openssl s_client -connect "${HOST}:${PORT}" -servername "$HOST" \
  -verify_hostname "$HOST" -verify_return_error -tls1_3 -groups X25519 -alpn h2 </dev/null 2>&1)"; then
  echo "FAIL: ${HOST}:${PORT} did not complete a verified TLS 1.3 + X25519 handshake" >&2
  grep -Ei 'error|alert|verify' <<<"$out" | sed -n '1,5p' >&2 || true
  exit 1
fi

fails=0
grep -q 'Verify return code: 0 (ok)' <<<"$out" || { echo "FAIL: certificate not trusted for ${HOST}" >&2; fails=1; }
grep -Eq 'TLSv1\.3' <<<"$out" || { echo "FAIL: TLS 1.3 not negotiated" >&2; fails=1; }
grep -q 'ALPN protocol: h2' <<<"$out" || { echo "FAIL: HTTP/2 (ALPN h2) not offered" >&2; fails=1; }
[[ $fails -eq 0 ]] || exit 1
echo "OK: ${HOST}:${PORT} offers TLS 1.3, X25519, HTTP/2 and a trusted certificate"

# Reality contacts the target for every new client connection, so its distance from this server
# is added to each one. Advice only: never fails the check.
ms="$(python3 - "$HOST" "$PORT" <<'PY' 2>/dev/null || true
import socket, sys, time
best = None
for _ in range(3):
    t = time.monotonic()
    try:
        socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=4).close()
        best = min(best or 1e9, (time.monotonic() - t) * 1000)
    except OSError:
        pass
print(round(best) if best is not None else "")
PY
)"
if [[ "$ms" =~ ^[0-9]+$ ]]; then
  echo "  ${ms} ms from this server"
  if (( ms > 50 )); then
    echo "NOTE: ${HOST} is ${ms} ms away; every new connection waits that long once. A target that answers within a few ms from this server is faster (see README)." >&2
  fi
fi
exit 0
