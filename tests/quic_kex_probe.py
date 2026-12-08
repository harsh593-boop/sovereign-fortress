#!/usr/bin/env python3
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
"""Which key exchange a QUIC connection (Hysteria 2, TUIC, HTTP/3) really agrees on.

A UDP relay between a client and a server reads the QUIC v1 Initial packets passing through.
Their keys come from the client's first connection ID, which travels in the clear (RFC 9001,
section 5.2), so anyone on the path can read the TLS ClientHello and ServerHello inside; this
does the same and reports the key-share groups offered and the one the server picked. Nothing
after the handshake can be read this way (the Handshake and 1-RTT keys come from the key exchange).

  relay = QuicKexRelay(("server", 443)); relay.start()   # point the client at relay.port
  ...; relay.stop(); relay.client_groups, relay.server_group

Needs the `cryptography` package. Used by the offline suite and tests/verify_live.py."""
from __future__ import annotations

import socket
import struct
import threading

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives import hmac

GROUP_NAMES = {0x11EC: "X25519MLKEM768", 0x001D: "X25519", 0x0017: "secp256r1", 0x0018: "secp384r1",
               0x6399: "X25519Kyber768Draft00"}
_V1_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")


def _expand_label(secret: bytes, label: str, length: int) -> bytes:
    full = b"tls13 " + label.encode()
    info = struct.pack("!H", length) + bytes([len(full)]) + full + b"\x00"
    return HKDFExpand(hashes.SHA256(), length, info).derive(secret)


def initial_keys(dcid: bytes, side: str) -> tuple[bytes, bytes, bytes]:
    """(key, iv, header-protection key) of the client's or server's Initial packets."""
    h = hmac.HMAC(_V1_SALT, hashes.SHA256())
    h.update(dcid)
    secret = _expand_label(h.finalize(), f"{side} in", 32)
    return _expand_label(secret, "quic key", 16), _expand_label(secret, "quic iv", 12), _expand_label(secret, "quic hp", 16)


def _varint(b: bytes, p: int) -> tuple[int, int]:
    first = b[p]
    n = 1 << (first >> 6)
    v = first & 0x3F
    for i in range(1, n):
        v = (v << 8) | b[p + i]
    return v, p + n


def initial_crypto(datagram: bytes, dcid: bytes, side: str) -> list[tuple[int, bytes]]:
    """CRYPTO frames (offset, data) of every QUIC v1 Initial packet in one datagram."""
    key, iv, hp = initial_keys(dcid, side)
    out, p = [], 0
    while p + 7 <= len(datagram):
        start, first = p, datagram[p]
        if not first & 0x80 or struct.unpack("!I", datagram[p + 1:p + 5])[0] != 1:
            break   # short header or not QUIC v1: nothing more to read with Initial keys
        p += 5
        dl = datagram[p]; p += 1 + dl
        sl = datagram[p]; p += 1 + sl
        ptype = (first >> 4) & 0x03
        if ptype == 0:   # Initial: a token
            tl, p = _varint(datagram, p)
            p += tl
        length, p = _varint(datagram, p)
        end = p + length
        if ptype != 0:
            p = end
            continue
        sample = datagram[p + 4:p + 20]
        mask = Cipher(algorithms.AES(hp), modes.ECB()).encryptor().update(sample)
        f = first ^ (mask[0] & 0x0F)
        pn_len = (f & 0x03) + 1
        pn = bytes(a ^ b for a, b in zip(datagram[p:p + pn_len], mask[1:1 + pn_len], strict=False))
        header = bytes([f]) + datagram[start + 1:p] + pn
        nonce = (int.from_bytes(iv, "big") ^ int.from_bytes(pn, "big")).to_bytes(12, "big")
        try:
            plain = AESGCM(key).decrypt(nonce, datagram[p + pn_len:end], header)
        except Exception:  # noqa: BLE001  not decryptable with these keys (another connection)
            p = end
            continue
        q = 0
        while q < len(plain):
            t = plain[q]
            if t in (0x00, 0x01):   # PADDING, PING
                q += 1
            elif t in (0x02, 0x03):   # ACK
                _, q = _varint(plain, q + 1)
                _, q = _varint(plain, q)
                count, q = _varint(plain, q)
                _, q = _varint(plain, q)
                for _ in range(count):
                    _, q = _varint(plain, q)
                    _, q = _varint(plain, q)
                if t == 0x03:
                    for _ in range(3):
                        _, q = _varint(plain, q)
            elif t == 0x06:   # CRYPTO
                off, q = _varint(plain, q + 1)
                ln, q = _varint(plain, q)
                out.append((off, plain[q:q + ln]))
                q += ln
            elif t == 0x1C:   # CONNECTION_CLOSE (transport): the end of what can be read
                break
            else:
                break
        p = end
    return out


def _assemble(frames: list[tuple[int, bytes]]) -> bytes:
    buf = bytearray()
    for off, data in sorted(frames):
        if off <= len(buf):
            buf[off:off + len(data)] = data
    return bytes(buf)


def _hello_groups(msg: bytes) -> tuple[str, list[str]]:
    """('client'|'server', groups) from a ClientHello's or ServerHello's key_share."""
    if len(msg) < 4 or msg[0] not in (1, 2):
        return "", []
    kind = "client" if msg[0] == 1 else "server"
    body = msg[4:4 + int.from_bytes(msg[1:4], "big")]
    p = 2 + 32
    p += 1 + body[p]   # session id
    if kind == "client":
        p += 2 + struct.unpack("!H", body[p:p + 2])[0]
        p += 1 + body[p]
    else:
        p += 3
    end = p + 2 + struct.unpack("!H", body[p:p + 2])[0]
    p += 2
    groups: list[str] = []
    while p + 4 <= min(end, len(body)):
        t, ln = struct.unpack("!HH", body[p:p + 4])
        d = body[p + 4:p + 4 + ln]
        if t == 0x0033:
            if kind == "server":
                g = struct.unpack("!H", d[:2])[0]
                return kind, [GROUP_NAMES.get(g, f"0x{g:04x}")]
            q = 2
            while q + 4 <= len(d):
                g, gl = struct.unpack("!HH", d[q:q + 4])
                if (g & 0x0F0F) != 0x0A0A:   # not GREASE
                    groups.append(GROUP_NAMES.get(g, f"0x{g:04x}"))
                q += 4 + gl
        p += 4 + ln
    return kind, groups


class QuicKexRelay:
    """One client, one server: relays UDP both ways and reads the Initial packets."""

    def __init__(self, target: tuple[str, int], listen: str = "127.0.0.1") -> None:
        self.target = (socket.gethostbyname(target[0]), target[1])
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((listen, 0))
        self.port = self.sock.getsockname()[1]
        self.up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.up.connect(self.target)
        self.client_addr = None
        self.dcid = b""
        self._c: list[tuple[int, bytes]] = []
        self._s: list[tuple[int, bytes]] = []
        self._stop = False
        self.client_groups: list[str] = []
        self.server_group = ""

    def _read(self, data: bytes, side: str) -> None:
        if not self.dcid and side == "client" and data and data[0] & 0x80:
            self.dcid = data[6:6 + data[5]]
        if not self.dcid or (self.client_groups and self.server_group):
            return
        if side == "server" and len(data) > 6 and data[0] & 0x80 and (data[0] >> 4) & 3 == 3 \
                and data[1:5] == b"\x00\x00\x00\x01":
            # Retry (QUIC v1, RFC 9000 17.2.5): the client starts again with the server's new
            # connection ID, which also changes the Initial keys (RFC 9001 5.2). Large public
            # resolvers send one; without this the server's choice could not be read. Version 1
            # only: scrambled packets (Salamander) look random and must never be taken for one.
            d = 6 + data[5]
            if d < len(data) and data[d] <= 20 and d + 1 + data[d] <= len(data):
                self.dcid, self._c, self._s = data[d + 1:d + 1 + data[d]], [], []
            return
        try:
            frames = initial_crypto(data, self.dcid, side)
        except (IndexError, ValueError, struct.error):
            return
        (self._c if side == "client" else self._s).extend(frames)
        for frames_, is_client in ((self._c, True), (self._s, False)):
            kind, groups = _hello_groups(_assemble(frames_))
            if kind == "client" and groups and is_client:
                self.client_groups = groups
            elif kind == "server" and groups and not is_client:
                self.server_group = groups[0]

    def _safe_read(self, data: bytes, side: str) -> None:
        # Reading is best effort; relaying must never stop because a packet could not be read.
        try:
            self._read(data, side)
        except Exception:  # noqa: BLE001
            pass

    def _down(self) -> None:
        while not self._stop:
            try:
                data = self.up.recv(65536)
            except OSError:
                return
            self._safe_read(data, "server")
            if self.client_addr:
                self.sock.sendto(data, self.client_addr)

    def _upward(self) -> None:
        while not self._stop:
            try:
                data, addr = self.sock.recvfrom(65536)
            except OSError:
                return
            self.client_addr = addr
            self._safe_read(data, "client")
            try:
                self.up.send(data)
            except OSError:
                pass

    def start(self) -> "QuicKexRelay":
        for f in (self._upward, self._down):
            threading.Thread(target=f, daemon=True).start()
        return self

    def stop(self) -> None:
        self._stop = True
        for s in (self.sock, self.up):
            try:
                s.close()
            except OSError:
                pass
