"""Vanish transparency log — inclusion + consistency proofs; tamper breaks both.
Run: python tests/test_log.py"""
import inspect
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from vanish import log as L, sign   # noqa: E402


def _fresh():
    d = tempfile.mkdtemp()
    return L.TransparencyLog(str(Path(d) / "log.jsonl"), log_key=sign.keygen(bytes(range(32))))


def test_inclusion_all_indices_various_sizes():
    for size in range(1, 18):
        log = _fresh()
        for i in range(size):
            log.append(f"entry-{i}".encode())
        root = log.root()
        for i in range(size):
            proof = [bytes.fromhex(h) for h in log.inclusion_proof(i)]
            assert L.verify_inclusion(log.leaf_hash(i), i, size, proof, root), (size, i)


def test_inclusion_rejects_wrong_leaf():
    log = _fresh()
    for i in range(8):
        log.append(f"e{i}".encode())
    root = log.root()
    proof = [bytes.fromhex(h) for h in log.inclusion_proof(3)]
    bad_leaf = L._lh(b"forged")
    assert L.verify_inclusion(bad_leaf, 3, 8, proof, root) is False


def test_consistency_all_prefix_pairs():
    for n in range(1, 16):
        log = _fresh()
        for i in range(n):
            log.append(f"x{i}".encode())
        second_root = log.root()
        for m in range(1, n + 1):
            first_root = log.root(m)
            proof = [bytes.fromhex(h) for h in log.consistency_proof(m, n)]
            assert L.verify_consistency(m, n, first_root, second_root, proof), (m, n)


def test_consistency_detects_history_rewrite():
    # build a log of 6, snapshot STH(4), then APPEND legitimately -> consistency holds...
    log = _fresh()
    for i in range(4):
        log.append(f"r{i}".encode())
    old_size, old_root = 4, log.root(4)
    for i in range(4, 7):
        log.append(f"r{i}".encode())
    new_root = log.root()
    good = [bytes.fromhex(h) for h in log.consistency_proof(old_size, log.size)]
    assert L.verify_consistency(old_size, log.size, old_root, new_root, good) is True
    # ...but if someone REWROTE an early entry, the old_root no longer reconciles.
    log._entries[1] = b"TAMPERED"
    tampered_new_root = log.root()
    proof2 = [bytes.fromhex(h) for h in log.consistency_proof(old_size, log.size)]
    assert L.verify_consistency(old_size, log.size, old_root, tampered_new_root, proof2) is False


def test_sth_signature_verifies_and_tamper_fails():
    log = _fresh()
    log.append(b"a"); _, sth = log.append(b"b")
    assert L.verify_sth(sth) is True
    sth.root = sth.root[:-2] + ("00" if sth.root[-2:] != "00" else "11")
    assert L.verify_sth(sth) is False


def test_persistence_reload():
    d = tempfile.mkdtemp(); p = str(Path(d) / "log.jsonl")
    log = L.TransparencyLog(p)
    for i in range(5):
        log.append(f"p{i}".encode())
    root = log.root()
    reloaded = L.TransparencyLog(p)
    assert reloaded.size == 5 and reloaded.root() == root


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
