"""SPEC v0 conformance — the reference impl reproduces the committed test vectors.
Run: python tests/test_spec.py"""
import inspect
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from vanish import core, log as L, sign   # noqa: E402

VEC = json.loads((ROOT / "tests" / "vectors" / "receipt_v0.json").read_text())


def test_commitment_reproduces():
    r = core.Receipt(**VEC["receipt"])
    recomputed = core._sha(json.dumps(r.body(), sort_keys=True).encode("utf-8"))
    assert recomputed == VEC["expected"]["commitment"] == r.commitment


def test_signature_verifies():
    r = core.Receipt(**VEC["receipt"])
    assert sign.verify(r.pubkey, bytes.fromhex(r.commitment), r.signature) is True


def test_hashes_match_spec():
    assert core.eval_set_hash(["forget alpha", "forget beta", "retain gamma", "retain delta"]) \
        == VEC["expected"]["eval_set_hash"]


def test_log_inclusion_vector():
    lg = VEC["log"]
    proof = [bytes.fromhex(h) for h in lg["inclusion_proof_0"]]
    assert L.verify_inclusion(bytes.fromhex(lg["leaf0_hash"]), 0, lg["size"], proof,
                              bytes.fromhex(lg["root"]))


def test_log_consistency_vector():
    lg = VEC["log"]
    proof = [bytes.fromhex(h) for h in lg["consistency_1_2"]]
    assert L.verify_consistency(1, 2, bytes.fromhex(lg["root_1"]), bytes.fromhex(lg["root"]), proof)


def test_sth_signature_vector():
    assert L.verify_sth(L.STH(**VEC["log"]["sth"])) is True


def test_tampered_vector_fails():
    r = core.Receipt(**VEC["receipt"])
    r.effect_after = dict(r.effect_after); r.effect_after["heldout_ce"] = 0.0   # tamper
    recomputed = core._sha(json.dumps(r.body(), sort_keys=True).encode("utf-8"))
    assert recomputed != VEC["expected"]["commitment"]                          # commitment breaks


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
