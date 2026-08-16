"""Relearning-resistance receipts — measured, reproducible, tamper-evident (synthetic, fast).

Uses a tiny byte-encoded 'model' so the FULL verify path (model pinning + effect reproduction)
runs without torch.
"""
import inspect
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from vanish import core, sign                                     # noqa: E402
from vanish import resistance as R                                # noqa: E402

FORGET = ["forget probe a", "forget probe b"]


def _model(forget_ce):                                            # state_dict whose value is bytes
    return {"head.weight": struct.pack("<d", forget_ce)}


def _measure(state, items):
    return {"forget_ce": struct.unpack("<d", state["head.weight"])[0]}


def _relearn(recover_per_step):
    def fn(state, items, budget):
        cur = struct.unpack("<d", state["head.weight"])[0]
        return _model(cur - recover_per_step * budget)            # attack lowers forget_ce
    return fn


def test_recoverable_case_is_measured_and_verifies():
    issuer = sign.keygen(bytes(range(32)))
    unlearned = _model(3.0)                                        # high forget_ce = forgotten
    eff0, eff1, attacked = R.probe_resistance(unlearned, FORGET, _measure, _relearn(0.1), budget=10)
    assert eff0["forget_ce"] == 3.0 and round(eff1["forget_ce"], 6) == 2.0    # recovered by 1.0

    r = R.attest_resistance("unlearn X, relearn attack", "forget_ce",
                            core.model_hash(unlearned), core.model_hash(attacked),
                            FORGET, eff0, eff1, budget=10, signer=issuer)
    assert r.metric == "forget_ce_under_relearn"
    assert r.protocol["budget"] == 10 and r.protocol["resistance"] is True
    assert round(R.recovery(r)["forget_ce"], 6) == -1.0           # forget metric dropped under attack

    v = core.verify(r, post_model_state=attacked, eval_items=FORGET,
                    recompute_fn=_measure, require_signature=True)
    assert v["ok"] and v["model_pinned_ok"] and v["effect_reproduced_ok"]


def test_resistant_case_shows_no_recovery():
    issuer = sign.keygen(bytes(range(32)))
    unlearned = _model(3.0)
    eff0, eff1, attacked = R.probe_resistance(unlearned, FORGET, _measure, _relearn(0.0), budget=40)
    r = R.attest_resistance("unlearn X (resistant)", "forget_ce",
                            core.model_hash(unlearned), core.model_hash(attacked),
                            FORGET, eff0, eff1, budget=40, signer=issuer)
    assert R.recovery(r)["forget_ce"] == 0.0                      # effect held under the attack
    assert core.verify(r, post_model_state=attacked, eval_items=FORGET, recompute_fn=_measure)["ok"]


def test_lying_about_resistance_is_caught():
    issuer = sign.keygen(bytes(range(32)))
    unlearned = _model(3.0)
    eff0, eff1, attacked = R.probe_resistance(unlearned, FORGET, _measure, _relearn(0.1), budget=10)
    r = R.attest_resistance("unlearn X", "forget_ce", core.model_hash(unlearned),
                            core.model_hash(attacked), FORGET, eff0, eff1, budget=10, signer=issuer)
    # issuer lies that the model stayed fully forgotten (no recovery) and re-commits the lie
    r.effect_after = dict(r.effect_after); r.effect_after["forget_ce"] = 3.0
    r.commitment = core._sha(json.dumps(r.body(), sort_keys=True).encode())
    v = core.verify(r, post_model_state=attacked, eval_items=FORGET, recompute_fn=_measure)
    assert v["ok"] is False and v["effect_reproduced_ok"] is False   # recompute exposes the lie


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
