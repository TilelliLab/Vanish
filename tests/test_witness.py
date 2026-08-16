"""Witness co-signing catches a forking (equivocating) log operator."""
import inspect
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from vanish import sign                                           # noqa: E402
from vanish.log import TransparencyLog                            # noqa: E402
from vanish.witness import (Witness, EquivocationError,           # noqa: E402
                            verify_witness_cosignature)


def _log(name, log_key, entries):
    p = Path(tempfile.mkdtemp()) / name
    tl = TransparencyLog(str(p), log_key=log_key)
    for e in entries:
        tl.append(e)
    return tl


def test_happy_path_cosign_growing_log():
    lk = sign.keygen(bytes(range(32)))
    tl = _log("a.jsonl", lk, [b"r0"])
    w = Witness(key=sign.keygen(bytes(range(1, 33))))
    sth1 = tl.signed_tree_head()
    sig1 = w.cosign(sth1)
    assert verify_witness_cosignature(sth1, w.pubkey, sig1) is True

    tl.append(b"r1")                                              # log grows 1 -> 2 (append-only)
    sth2 = tl.signed_tree_head()
    proof = [bytes.fromhex(h) for h in tl.consistency_proof(1, 2)]
    sig2 = w.cosign(sth2, proof)
    assert verify_witness_cosignature(sth2, w.pubkey, sig2) is True
    assert w.last_size == 2


def test_fork_at_same_size_is_refused():
    """Operator forks: two different size-1 logs. Witness cosigns branch A, REFUSES branch B."""
    lk = sign.keygen(bytes(range(32)))
    a = _log("a.jsonl", lk, [b"branchA"])
    b = _log("b.jsonl", lk, [b"branchB"])                         # same size, different root
    sthA, sthB = a.signed_tree_head(), b.signed_tree_head()
    assert sthA.size == sthB.size == 1 and sthA.root != sthB.root

    w = Witness(key=sign.keygen(bytes(range(1, 33))))
    w.cosign(sthA)                                                # commits to branch A
    try:
        w.cosign(sthB)                                            # split-view attempt
        raised = False
    except EquivocationError as e:
        raised = "FORK" in str(e)
    assert raised
    assert w.last_root == sthA.root                               # state did not advance to the fork


def test_non_append_only_head_refused():
    lk = sign.keygen(bytes(range(32)))
    a = _log("a.jsonl", lk, [b"r0", b"r1"])                       # witness sees size 2 of branch A
    w = Witness(key=sign.keygen(bytes(range(1, 33))))
    w.cosign(a.signed_tree_head())
    # a DIFFERENT (forked) branch grown to size 3, inconsistent with A@2
    forked = _log("c.jsonl", lk, [b"x0", b"x1", b"x2"])
    bad_proof = [bytes.fromhex(h) for h in forked.consistency_proof(2, 3)]
    try:
        w.cosign(forked.signed_tree_head(), bad_proof)
        raised = False
    except EquivocationError:
        raised = True
    assert raised


def test_tampered_cosignature_rejected():
    lk = sign.keygen(bytes(range(32)))
    tl = _log("a.jsonl", lk, [b"r0"])
    w = Witness(key=sign.keygen(bytes(range(1, 33))))
    sth = tl.signed_tree_head()
    sig = w.cosign(sth)
    bad = bytearray(bytes.fromhex(sig)); bad[-1] ^= 1
    assert verify_witness_cosignature(sth, w.pubkey, bad.hex()) is False
    sth.root = sth.root[:-1] + ("0" if sth.root[-1] != "0" else "1")   # alter the head
    assert verify_witness_cosignature(sth, w.pubkey, sig) is False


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
