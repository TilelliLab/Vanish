"""Vanish core attestation — happy path + every tamper variant rejected. Run: python tests/test_core.py"""
import inspect
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from vanish import core, sign   # noqa: E402

# A toy "model" = a dict of bytes tensors; a toy metric = mean byte value scaled by the model scalar.
M0 = {"w": (5).to_bytes(4, "big")}
M1 = {"w": (9).to_bytes(4, "big")}
EVAL = ["clin one", "clin two", "ret a"]


def _metric(state, items):
    scale = int.from_bytes(state["w"], "big")
    return {"forget_ce": float(len(items)) + scale, "retain_ce": float(len(items[0])) + scale}


def _make(signer=None, state=M1):
    eff_b = _metric(M0, EVAL)
    eff_a = _metric(state, EVAL)
    return core.attest("unlearn clinical", "mean_byte_ce",
                       core.model_hash(M0), core.model_hash(state), EVAL,
                       eff_b, eff_a, protocol={"seed": 2026}, signer=signer)


def test_model_hash_deterministic_and_sensitive():
    assert core.model_hash(M1) == core.model_hash(M1)
    assert core.model_hash(M0) != core.model_hash(M1)


def test_eval_set_hash_order_independent():
    assert core.eval_set_hash(["a", "b", "c"]) == core.eval_set_hash(["c", "a", "b"])
    assert core.eval_set_hash(["a", "b"]) != core.eval_set_hash(["a", "b", "c"])


def test_honest_receipt_full_verify():
    r = _make()
    v = core.verify(r, post_model_state=M1, eval_items=EVAL, recompute_fn=_metric)
    assert v["ok"] is True
    assert v["effect_abs_err"] == {"forget_ce": 0.0, "retain_ce": 0.0}


def test_signed_receipt_verifies():
    sk, pk = sign.keygen(bytes(range(32)))
    r = _make(signer=(sk, pk))
    v = core.verify(r, post_model_state=M1, eval_items=EVAL, recompute_fn=_metric, require_signature=True)
    assert v["ok"] is True and v["signature_ok"] is True


def test_lie_about_effect_rejected():
    r = _make()
    r.effect_after["forget_ce"] += 2.0                      # tamper the reported number...
    r.commitment = core._sha(__import__("json").dumps(r.body(), sort_keys=True).encode())  # ...re-commit
    v = core.verify(r, post_model_state=M1, eval_items=EVAL, recompute_fn=_metric)
    assert v["ok"] is False and v["effect_reproduced_ok"] is False


def test_altered_body_breaks_commitment():
    r = _make()
    r.effect_after["forget_ce"] += 2.0                      # tamper WITHOUT re-committing
    v = core.verify(r)                                      # offline check, no model needed
    assert v["commitment_ok"] is False and v["ok"] is False


def test_forged_signature_rejected():
    sk, pk = sign.keygen(bytes(range(32)))
    r = _make(signer=(sk, pk))
    r.signature = "00" * 64
    v = core.verify(r, require_signature=True)
    assert v["signature_ok"] is False and v["ok"] is False


def test_posthoc_eval_swap_rejected():
    r = _make()
    v = core.verify(r, post_model_state=M1, eval_items=["different", "eval", "set"], recompute_fn=_metric)
    assert v["evalset_pinned_ok"] is False and v["ok"] is False


def test_wrong_model_rejected():
    r = _make()
    v = core.verify(r, post_model_state=M0, eval_items=EVAL, recompute_fn=_metric)  # present M0 not M1
    assert v["model_pinned_ok"] is False and v["ok"] is False


def test_roundtrip_json():
    r = _make(signer=sign.keygen(bytes(range(32))))
    r2 = core.Receipt.from_json(r.to_json())
    v = core.verify(r2, post_model_state=M1, eval_items=EVAL, recompute_fn=_metric)
    assert v["ok"] is True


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
