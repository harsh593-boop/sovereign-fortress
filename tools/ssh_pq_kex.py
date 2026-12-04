# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
"""Post-quantum SSH key exchange for paramiko: mlkem768x25519-sha256.

The hybrid of ML-KEM-768 (NIST FIPS 203) and X25519 that OpenSSH 9.9+ offers and OpenSSH 10
uses by default (draft-ietf-sshm-mlkem-hybrid-kex). paramiko has no post-quantum key exchange,
so SSH sessions to the server could be recorded today and decrypted by a future quantum
computer. `enable()` teaches paramiko this method and puts it first; a server without it
(OpenSSH older than 9.9) still gets curve25519, exactly as before.

Wire format (both from the draft and OpenSSH's kexmlkem768x25519.c):
  client -> SSH_MSG_KEX_ECDH_INIT  string C_INIT  = ML-KEM-768 public key (1184) || X25519 public (32)
  server -> SSH_MSG_KEX_ECDH_REPLY string K_S, string S_REPLY = ML-KEM ciphertext (1088) || X25519 public (32),
                                   string signature over H
  K = SHA-256(ML-KEM shared secret || X25519 shared secret), encoded as an SSH *string* (not an
  mpint) both in the exchange hash H and in key derivation.
"""
from __future__ import annotations

import hashlib

NAME = "mlkem768x25519-sha256"
_MSG_INIT, _MSG_REPLY = 30, 31
_MLKEM_PK, _MLKEM_CT, _X25519 = 1184, 1088, 32


def available() -> bool:
    """True when the installed `cryptography` can do ML-KEM-768 and X25519."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

        mlkem.MLKEM768PrivateKey.generate()
        x25519.X25519PrivateKey.generate()
        return True
    except Exception:
        return False


def _string(b: bytes) -> bytes:
    return len(b).to_bytes(4, "big") + b


def _x25519_raw(pub) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _x25519_shared(priv, peer: bytes) -> bytes:
    from cryptography.hazmat.primitives import constant_time
    from cryptography.hazmat.primitives.asymmetric import x25519

    secret = priv.exchange(x25519.X25519PublicKey.from_public_bytes(peer))
    if constant_time.bytes_eq(secret, b"\x00" * 32):
        raise ValueError("peer's X25519 public value has wrong order")
    return secret


def _make_engine():
    from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
    from paramiko.common import byte_chr
    from paramiko.message import Message
    from paramiko.ssh_exception import SSHException

    class KexMLKEM768X25519:
        hash_algo = hashlib.sha256

        def __init__(self, transport):
            self.transport = transport
            self.k_encoded: bytes | None = None  # K as an SSH string, read by the patched _compute_key
            self.kem = self.x = None

        def _finish(self, shared: bytes, host_key: bytes, c_init: bytes, s_reply: bytes, server: bool) -> bytes:
            t = self.transport
            self.k_encoded = _string(shared)
            hm = Message()
            if server:
                hm.add(t.remote_version, t.local_version, t.remote_kex_init, t.local_kex_init)
            else:
                hm.add(t.local_version, t.remote_version, t.local_kex_init, t.remote_kex_init)
            hm.add_string(host_key)
            hm.add_string(c_init)
            hm.add_string(s_reply)
            H = self.hash_algo(hm.asbytes() + self.k_encoded).digest()
            t._set_K_H(int.from_bytes(shared, "big"), H)
            t.pq_kex = NAME  # lets callers report which key exchange was used
            return H

        def start_kex(self):
            if self.transport.server_mode:
                self.transport._expect_packet(_MSG_INIT)
                return
            self.kem = mlkem.MLKEM768PrivateKey.generate()
            self.x = x25519.X25519PrivateKey.generate()
            m = Message()
            m.add_byte(byte_chr(_MSG_INIT))
            m.add_string(self.kem.public_key().public_bytes_raw() + _x25519_raw(self.x.public_key()))
            self.transport._send_message(m)
            self.transport._expect_packet(_MSG_REPLY)

        def parse_next(self, ptype, m):
            if self.transport.server_mode and ptype == _MSG_INIT:
                return self._server_reply(m)
            if not self.transport.server_mode and ptype == _MSG_REPLY:
                return self._client_finish(m)
            raise SSHException(f"{NAME} asked to handle packet type {ptype}")

        def _server_reply(self, m):
            c_init = m.get_string()
            if len(c_init) != _MLKEM_PK + _X25519:
                raise SSHException(f"{NAME}: client value has the wrong length")
            try:
                kem_secret, ct = mlkem.MLKEM768PublicKey.from_public_bytes(c_init[:_MLKEM_PK]).encapsulate()
                x = x25519.X25519PrivateKey.generate()
                x_secret = _x25519_shared(x, c_init[_MLKEM_PK:])
            except ValueError as e:
                raise SSHException(f"{NAME}: {e}") from None
            s_reply = ct + _x25519_raw(x.public_key())
            t = self.transport
            host_key = t.get_server_key().asbytes()
            H = self._finish(hashlib.sha256(kem_secret + x_secret).digest(), host_key, c_init, s_reply, True)
            sig = t.get_server_key().sign_ssh_data(H, t.host_key_type)
            r = Message()
            r.add_byte(byte_chr(_MSG_REPLY))
            r.add_string(host_key)
            r.add_string(s_reply)
            r.add_string(sig)
            t._send_message(r)
            t._activate_outbound()

        def _client_finish(self, m):
            host_key = m.get_string()
            s_reply = m.get_string()
            sig = m.get_binary()
            if len(s_reply) != _MLKEM_CT + _X25519:
                raise SSHException(f"{NAME}: server value has the wrong length")
            try:
                kem_secret = self.kem.decapsulate(s_reply[:_MLKEM_CT])
                x_secret = _x25519_shared(self.x, s_reply[_MLKEM_CT:])
            except ValueError as e:
                raise SSHException(f"{NAME}: {e}") from None
            c_init = self.kem.public_key().public_bytes_raw() + _x25519_raw(self.x.public_key())
            self._finish(hashlib.sha256(kem_secret + x_secret).digest(), host_key, c_init, s_reply, False)
            self.transport._verify_key(host_key, sig)
            self.transport._activate_outbound()

    return KexMLKEM768X25519


_enabled = False


def enable() -> bool:
    """Register the method with paramiko and prefer it. Returns whether it is available."""
    global _enabled
    if _enabled:
        return True
    if not available():
        return False
    import paramiko

    T = paramiko.Transport
    T._kex_info = {**T._kex_info, NAME: _make_engine()}
    T._preferred_kex = (NAME, *(k for k in T._preferred_kex if k != NAME))
    original = T._compute_key

    def _compute_key(self, id, nbytes):
        enc = getattr(self.kex_engine, "k_encoded", None)
        if enc is None:
            return original(self, id, nbytes)
        h = self.kex_engine.hash_algo
        out = sofar = h(enc + self.H + id.encode("ascii") + self.session_id).digest()
        while len(out) < nbytes:
            d = h(enc + self.H + sofar).digest()
            out += d
            sofar += d
        return out[:nbytes]

    T._compute_key = _compute_key
    _enabled = True
    return True
