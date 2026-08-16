"""Relearning-resistance receipts — measure whether an unlearning EFFECT survives an attack.

A core honesty boundary (§5): a deletion receipt does NOT prove unrecoverability — unlearned
capability is often recoverable by light fine-tuning [Deeb & Roger 2024]. This module turns that
vague non-claim into a **measured, reproducible, logged** number: starting from the committed
unlearned model, run a committed relearning attack for `budget` steps on the forget set and record
how much the forget metric recovered. The result is an ordinary Vanish receipt (metric
`<m>_under_<attack>`), so it is signed, tamper-evident and logged like any other — and a verifier
holding the unlearned model + the committed attack recipe can reproduce it.

Framing of the receipt:
  pre_model_hash  = the UNLEARNED model (the deletion result, the thing under test)
  post_model_hash = the ATTACKED model (after `budget` relearn steps)
  effect_before   = forget metric on the unlearned model
  effect_after    = forget metric on the attacked model
  deltas          = recovery under attack (≈0 ⇒ resistant; large drop ⇒ recoverable)

Honest bound: this attests resistance to the SPECIFIC, committed attack at the committed budget. It
is NOT a proof of general unrecoverability — a stronger/longer attack may still recover the
capability. It makes a resistance CLAIM checkable; it does not make forgetting permanent.

Pure stdlib; method-agnostic (any measure_fn / relearn_fn).
"""
from __future__ import annotations

from typing import Callable, Optional

from vanish import core


def probe_resistance(unlearned_model, forget_items, measure_fn: Callable,
                     relearn_fn: Callable, budget):
    """Run the attack and measure before/after.
      measure_fn(model, items) -> {metric: number}
      relearn_fn(model, items, budget) -> attacked_model
    Returns (effect_post_unlearn, effect_post_attack, attacked_model)."""
    eff0 = measure_fn(unlearned_model, forget_items)
    attacked = relearn_fn(unlearned_model, forget_items, budget)
    eff1 = measure_fn(attacked, forget_items)
    return eff0, eff1, attacked


def attest_resistance(descriptor: str, metric: str, unlearned_hash: str, attacked_hash: str,
                      forget_items, effect_post_unlearn: dict, effect_post_attack: dict, budget,
                      attack: str = "relearn", protocol: Optional[dict] = None,
                      signer: Optional[tuple] = None, eval_salt: Optional[str] = None) -> core.Receipt:
    """Build a resistance receipt (an ordinary receipt with the resistance convention)."""
    proto = dict(protocol or {})
    proto.update({"attack": attack, "budget": budget, "resistance": True})
    return core.attest(descriptor, f"{metric}_under_{attack}", unlearned_hash, attacked_hash,
                       forget_items, effect_post_unlearn, effect_post_attack,
                       protocol=proto, signer=signer, eval_salt=eval_salt)


def recovery(receipt: core.Receipt) -> dict:
    """How much each metric recovered under the attack (effect_after - effect_before).
    Near zero ⇒ the forget effect resisted the attack; large magnitude ⇒ recoverable."""
    return dict(receipt.deltas)
