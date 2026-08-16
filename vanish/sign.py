"""Vanish — public-verifiable issuer signatures (Ed25519).

We sign receipts and signed-tree-heads so a verifier can confirm WHO issued them without trusting
the claimer.

Two interoperable backends, identical RFC 8032 Ed25519 (a signature from one verifies under the
other — see tests/test_sign.py::test_backend_interop):
  - **pure-python** (vendored, zero-dependency): the well-known public-domain reference
    (Bernstein et al., https://ed25519.cr.yp.to/python/ed25519.py). Keeps the core install
    dependency-free and offline. It is NOT constant-time — fine for verification (public data) but a
    timing/side-channel risk for *signing* a long-lived issuer key.
  - **cryptography** (optional, auto-selected when installed): OpenSSL-backed, **constant-time**
    signing. Preferred for production issuers. Install via `pip install vanish[secure]`.

The fast backend is used automatically when `cryptography` is importable; set
`VANISH_PURE_ED25519=1` to force the pure path (e.g. to reproduce in a zero-dep environment).
Correctness of the pure math is pinned by RFC 8032 vectors in tests/test_sign.py — do not edit it.

Public API:
    keygen(seed: bytes|None) -> (sk_hex, pk_hex)   # sk = 32-byte seed, pk = 32-byte public key
    sign(sk_hex, msg: bytes) -> sig_hex            # 64-byte signature
    verify(pk_hex, msg: bytes, sig_hex) -> bool
    backend() -> str                               # "cryptography" | "pure-python"
"""
from __future__ import annotations

import hashlib
import os

# Optional constant-time backend. Absence is fine — we fall back to the vendored pure-Python math.
try:
    from cryptography.hazmat.primitives import serialization as _ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey as _Ed25519Priv, Ed25519PublicKey as _Ed25519Pub)
    _HAVE_CRYPTOGRAPHY = True
except Exception:
    _HAVE_CRYPTOGRAPHY = False

# ---------------------------------------------------------------------------------------
# Vendored Ed25519 reference (public domain). Curve25519 / Edwards form, SHA-512 hash.
# ---------------------------------------------------------------------------------------
_b = 256
_q = 2 ** 255 - 19
_l = 2 ** 252 + 27742317777372353535851937790883648493


def _H(m: bytes) -> bytes:
    return hashlib.sha512(m).digest()


def _expmod(b: int, e: int, m: int) -> int:
    return pow(b, e, m)          # Python's pow is fast + constant-enough for our offline use


def _inv(x: int) -> int:
    return _expmod(x, _q - 2, _q)


_d = -121665 * _inv(121666) % _q
_I = _expmod(2, (_q - 1) // 4, _q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_d * y * y + 1)
    x = _expmod(xx, (_q + 3) // 8, _q)
    if (x * x - xx) % _q != 0:
        x = (x * _I) % _q
    if x % 2 != 0:
        x = _q - x
    return x


_By = 4 * _inv(5) % _q
_Bx = _xrecover(_By)
_B = [_Bx % _q, _By % _q]


def _edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    x3 = (x1 * y2 + x2 * y1) * _inv(1 + _d * x1 * x2 * y1 * y2)
    y3 = (y1 * y2 + x1 * x2) * _inv(1 - _d * x1 * x2 * y1 * y2)
    return [x3 % _q, y3 % _q]


def _scalarmult(P, e):
    if e == 0:
        return [0, 1]
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    if e & 1:
        Q = _edwards(Q, P)
    return Q


def _encodeint(y: int) -> bytes:
    bits = [(y >> i) & 1 for i in range(_b)]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(_b // 8))


def _encodepoint(P) -> bytes:
    x, y = P
    bits = [(y >> i) & 1 for i in range(_b - 1)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(_b // 8))


def _bit(h: bytes, i: int) -> int:
    return (h[i // 8] >> (i % 8)) & 1


def _publickey(sk: bytes) -> bytes:
    h = _H(sk)
    a = 2 ** (_b - 2) + sum(2 ** i * _bit(h, i) for i in range(3, _b - 2))
    A = _scalarmult(_B, a)
    return _encodepoint(A)


def _Hint(m: bytes) -> int:
    h = _H(m)
    return sum(2 ** i * _bit(h, i) for i in range(2 * _b))


def _signature(m: bytes, sk: bytes, pk: bytes) -> bytes:
    h = _H(sk)
    a = 2 ** (_b - 2) + sum(2 ** i * _bit(h, i) for i in range(3, _b - 2))
    r = _Hint(bytes(h[_b // 8:_b // 4]) + m)
    R = _scalarmult(_B, r)
    S = (r + _Hint(_encodepoint(R) + pk + m) * a) % _l
    return _encodepoint(R) + _encodeint(S)


def _isoncurve(P) -> bool:
    x, y = P
    return (-x * x + y * y - 1 - _d * x * x * y * y) % _q == 0


def _decodeint(s: bytes) -> int:
    return sum(2 ** i * _bit(s, i) for i in range(0, _b))


def _decodepoint(s: bytes):
    y = sum(2 ** i * _bit(s, i) for i in range(0, _b - 1))
    x = _xrecover(y)
    if x & 1 != _bit(s, _b - 1):
        x = _q - x
    P = [x, y]
    if not _isoncurve(P):
        raise ValueError("decoding point that is not on curve")
    return P


def _checkvalid(sig: bytes, m: bytes, pk: bytes) -> bool:
    if len(sig) != _b // 4:
        return False
    if len(pk) != _b // 8:
        return False
    try:
        R = _decodepoint(sig[0:_b // 8])
        A = _decodepoint(pk)
    except ValueError:
        return False
    S = _decodeint(sig[_b // 8:_b // 4])
    h = _Hint(_encodepoint(R) + pk + m)
    return _scalarmult(_B, S) == _edwards(R, _scalarmult(A, h))


# ---------------------------------------------------------------------------------------
# Backend selection + explicit pure / fast helpers (the latter exposed for interop tests)
# ---------------------------------------------------------------------------------------
def _use_fast() -> bool:
    return _HAVE_CRYPTOGRAPHY and os.environ.get("VANISH_PURE_ED25519") != "1"


def backend() -> str:
    """Which Ed25519 backend is active: 'cryptography' (constant-time) or 'pure-python'."""
    return "cryptography" if _use_fast() else "pure-python"


def _py_keygen(sk: bytes) -> tuple[str, str]:
    return sk.hex(), _publickey(sk).hex()


def _py_sign(sk: bytes, msg: bytes) -> str:
    return _signature(msg, sk, _publickey(sk)).hex()


def _py_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    return _checkvalid(sig, msg, pk)


def _fast_keygen(sk: bytes) -> tuple[str, str]:
    pub = _Ed25519Priv.from_private_bytes(sk).public_key().public_bytes(
        _ser.Encoding.Raw, _ser.PublicFormat.Raw)
    return sk.hex(), pub.hex()


def _fast_sign(sk: bytes, msg: bytes) -> str:
    return _Ed25519Priv.from_private_bytes(sk).sign(msg).hex()


def _fast_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        _Ed25519Pub.from_public_bytes(pk).verify(sig, msg)
        return True
    except Exception:
        return False


# ---------------------------------------------------------------------------------------
# Clean public API (hex in/out) — dispatches to the constant-time backend when available
# ---------------------------------------------------------------------------------------
def keygen(seed: bytes | None = None) -> tuple[str, str]:
    """Return (sk_hex, pk_hex). sk is a 32-byte seed; pk is the 32-byte Ed25519 public key.
    Both backends derive the identical RFC 8032 public key from the same seed."""
    sk = seed if seed is not None else os.urandom(32)
    if len(sk) != 32:
        raise ValueError("seed must be 32 bytes")
    return _fast_keygen(sk) if _use_fast() else _py_keygen(sk)


def sign(sk_hex: str, msg: bytes) -> str:
    sk = bytes.fromhex(sk_hex)
    return _fast_sign(sk, msg) if _use_fast() else _py_sign(sk, msg)


def verify(pk_hex: str, msg: bytes, sig_hex: str) -> bool:
    try:
        pk, sig = bytes.fromhex(pk_hex), bytes.fromhex(sig_hex)
    except Exception:
        return False
    try:
        return _fast_verify(pk, msg, sig) if _use_fast() else _py_verify(pk, msg, sig)
    except Exception:
        return False
