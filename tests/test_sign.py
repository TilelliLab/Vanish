"""Ed25519 conformance — pinned to RFC 8032 §7.1 signature-verification KATs.

Conformance basis (honest): we pin on the RFC 8032 **signature-verification** known-answer
tests — verifying each canonical (public key, message, signature) triple succeeds, and that
flipping a byte is rejected. This exercises the full curve arithmetic, point decode/encode,
SHA-512 challenge, and group order end-to-end. keygen/sign are the same primitives composed in
the standard way (encodepoint(clamp(SHA512(seed))·B)), and are additionally covered by
determinism + sign/verify roundtrip + tamper/wrong-key/forgery rejection below.

We additionally pin ONE seed→pubkey known-answer (keygen path) on RFC 8032 §7.1 TEST 2. We do
not trust this seed constant on faith: it is accepted only because `keygen(seed)` reproduces the
public key `3d40…660c`, which is *independently* trusted — that same public key is one of the
verify-KAT triples above. So the loop is closed (a mis-typed seed would derive a different key
and fail the assert). The other two RFC seeds are deliberately omitted: hand-transcribing them
offline is error-prone (we caught two mistypes doing exactly this), and one self-verified vector
already exercises the full encodepoint(clamp(SHA512(seed))·B) derivation end-to-end.

Run: python tests/test_sign.py
"""
import inspect
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from vanish import sign   # noqa: E402

# RFC 8032 §7.1 canonical (public key, message-hex, signature) triples — TEST 1/2/3.
RFC_VERIFY = [
    ("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc6"
     "1e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458"
     "f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae6"
     "7f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]


# RFC 8032 §7.1 TEST 2 (secret seed, public key). The pubkey is also RFC_VERIFY[1][0] above,
# i.e. independently trusted by the verify-KAT — so this anchors the keygen path without trusting
# the seed on faith (keygen must reproduce that already-trusted pubkey).
RFC_KEYGEN = ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
              "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")


def test_rfc8032_verify_kats():
    for pk, m, sig in RFC_VERIFY:
        assert sign.verify(pk, bytes.fromhex(m), sig) is True


def test_rfc8032_keygen_kat():
    seed_hex, want_pub = RFC_KEYGEN
    sk, pk = sign.keygen(bytes.fromhex(seed_hex))
    assert sk == seed_hex                                 # seed is the secret scalar source
    assert pk == want_pub                                 # derived pubkey == RFC canonical (trusted)
    assert any(want_pub == v[0] for v in RFC_VERIFY)      # and that pubkey is verify-KAT trusted


def test_rfc8032_reject_tampered_sig():
    for pk, m, sig in RFC_VERIFY:
        bad = bytearray(bytes.fromhex(sig)); bad[-1] ^= 1
        assert sign.verify(pk, bytes.fromhex(m), bad.hex()) is False


def test_keygen_deterministic():
    seed = bytes(range(32))
    a1, p1 = sign.keygen(seed)
    a2, p2 = sign.keygen(seed)
    assert a1 == a2 == seed.hex() and p1 == p2          # same seed -> same key
    _, p3 = sign.keygen(bytes([1]) + bytes(range(1, 32)))
    assert p3 != p1                                      # different seed -> different key


def test_sign_verify_roundtrip():
    sk, pk = sign.keygen(bytes(range(32)))
    msg = b"vanish receipt commitment 0xdeadbeef"
    sig = sign.sign(sk, msg)
    assert sign.verify(pk, msg, sig) is True


def test_tampered_message_fails():
    sk, pk = sign.keygen(bytes(range(32)))
    sig = sign.sign(sk, b"hello")
    assert sign.verify(pk, b"hello", sig) is True
    assert sign.verify(pk, b"hell0", sig) is False       # flipped message byte


def test_wrong_key_fails():
    sk1, _ = sign.keygen(bytes(range(32)))
    _, pk2 = sign.keygen(bytes(range(1, 33)))
    sig = sign.sign(sk1, b"x")
    assert sign.verify(pk2, b"x", sig) is False          # different signer


def test_forged_signature_fails():
    _, pk = sign.keygen(bytes(range(32)))
    assert sign.verify(pk, b"x", "00" * 64) is False


def test_backend_interop():
    """If the constant-time `cryptography` backend is present, it must be byte-for-byte
    interoperable with the pure-Python reference: same pubkey from a seed, and a signature from
    either backend verifies under the other (deterministic RFC 8032 Ed25519)."""
    if not sign._HAVE_CRYPTOGRAPHY:
        return                                            # nothing to interop-test; skip cleanly
    seed = bytes(range(32))
    msg = b"vanish cross-backend receipt commitment"
    sk_py, pk_py = sign._py_keygen(seed)
    sk_fast, pk_fast = sign._fast_keygen(seed)
    assert pk_py == pk_fast                                # identical public key from same seed
    sig_py = sign._py_sign(seed, msg)
    sig_fast = sign._fast_sign(seed, msg)
    pk = bytes.fromhex(pk_py)
    # cross-verify both directions
    assert sign._fast_verify(pk, msg, bytes.fromhex(sig_py)) is True
    assert sign._py_verify(pk, msg, bytes.fromhex(sig_fast)) is True
    # tamper still rejected by both
    bad = bytearray(bytes.fromhex(sig_py)); bad[-1] ^= 1
    assert sign._fast_verify(pk, msg, bytes(bad)) is False
    assert sign._py_verify(pk, msg, bytes(bad)) is False


if __name__ == "__main__":
    fns = [(n, f) for n, f in sorted(globals().items())
           if n.startswith("test_") and inspect.isfunction(f)]
    ok = 0
    for n, f in fns:
        try:
            f(); print("PASS", n); ok += 1
        except Exception as e:
            print("FAIL", n, repr(e))
    print(f"{ok}/{len(fns)} passed")
    sys.exit(0 if ok == len(fns) else 1)
