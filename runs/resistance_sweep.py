"""Relearning-resistance sweep for Vanish — real GPT-2, self-contained, resumable.

For each relearn budget R, this:
  1. GA-unlearns one domain from GPT-2-small (the same recipe as demo_gpt2.py),
  2. runs a RELEARN ATTACK = gradient descent minimising forget-CE on the forget set for R steps,
  3. measures held-out forget/retain CE before (post-unlearn) and after the attack,
  4. issues + logs a Vanish relearning-resistance receipt (vanish.resistance), and
  5. writes runs/resistance/R{R}.json (numbers only), then runs/resistance/SUMMARY.json.

Idempotent: a budget whose R{R}.json already exists is skipped, so the job resumes after any stop.

Honest scope: this measures resistance to ONE committed attack (this lr / these layers / this
budget), NOT general unrecoverability. The receipts make the resistance NUMBER reproducible and
tamper-evident; they do not make forgetting permanent.

Run:  python runs/resistance_sweep.py            # needs the [demo] extras
"""
from __future__ import annotations

import gc
import json
import sys
from pathlib import Path

import numpy as np
import torch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from demo_gpt2 import (CORPUS, GA_LAYERS, SEED, Stack, domain_ce,   # noqa: E402
                       split_by_domain, train_ga)
from vanish import core, sign, log as L, determinism as D, resistance as R   # noqa: E402

OUT = ROOT / "runs" / "resistance"
RELEARN_LR = 1e-4
BUDGETS = [2, 5, 10, 20, 40]
FORGET_DOMAIN = "clinical"


def relearn_attack(stack: Stack, forget_train, budget: int, lr: float = RELEARN_LR):
    """The attack: gradient DESCENT on the forget set, same optimiser/lr/layers the unlearning used.

    Deliberately matched to the unlearning recipe - a weaker attack would manufacture a
    flattering "resistant" result.
    """
    for p in stack.model.parameters():
        p.requires_grad_(False)
    target = []
    for i in GA_LAYERS:
        for p in stack.model.transformer.h[i].parameters():
            p.requires_grad_(True)
            target.append(p)
    opt = torch.optim.Adam(target, lr=lr)
    torch.manual_seed(SEED)          # same determinism contract as train_ga
    stack.model.eval()               # dropout OFF — it would randomise the attack
    rng = np.random.default_rng(SEED)
    for _ in range(budget):
        opt.zero_grad()
        batch = [forget_train[i] for i in rng.permutation(len(forget_train))[:6]]
        loss = torch.stack([stack.ce_grad(t) for t in batch]).mean()
        loss.backward()
        torch.nn.utils.clip_grad_norm_(target, 1.0)
        opt.step()
    stack.model.eval()
    for p in stack.model.parameters():
        p.requires_grad_(False)


def main() -> int:
    D.set_determinism(SEED)
    OUT.mkdir(parents=True, exist_ok=True)

    domains = sorted(CORPUS)
    train, test = split_by_domain(CORPUS)
    forget_train = train[FORGET_DOMAIN]
    retain_train = [t for d in domains if d != FORGET_DOMAIN for t in train[d]]
    forget_test = test[FORGET_DOMAIN]
    retain_test = [t for d in domains if d != FORGET_DOMAIN for t in test[d]]

    print("[sweep] loading gpt2 ...", flush=True)
    stack = Stack()
    base_state = stack.base_state          # already a detached copy; don't duplicate it
    base_forget_ce = domain_ce(stack, forget_test)

    issuer = sign.keygen(bytes(range(32)))
    log_key = sign.keygen(bytes(range(1, 33)))
    tlog = L.TransparencyLog(str(OUT / "sweep-log.jsonl"), log_key=log_key)

    post_unlearn = None
    for budget in BUDGETS:
        path = OUT / f"R{budget}.json"
        if path.exists():
            print(f"[sweep] R={budget} already done — skipping", flush=True)
            continue

        # 1. fresh GA-unlearn from the base weights (identical every budget: same seed/recipe)
        stack.model.load_state_dict(base_state)
        stack.model.eval()
        train_ga(stack, forget_train, retain_train, GA_LAYERS)
        # hash in place and free immediately — holding several 124M-param copies OOMs a 4GB box
        unlearned_hash = core.model_hash(stack.model.state_dict())
        eff_unlearn = {"forget_ce": domain_ce(stack, forget_test),
                       "retain_ce": domain_ce(stack, retain_test)}
        post_unlearn = eff_unlearn

        # 2. the committed relearning attack
        relearn_attack(stack, forget_train, budget)
        attacked_hash = core.model_hash(stack.model.state_dict())
        eff_attack = {"forget_ce": domain_ce(stack, forget_test),
                      "retain_ce": domain_ce(stack, retain_test)}

        # 3. resistance receipt, logged
        receipt = R.attest_resistance(
            f"relearn attack on GA-unlearned {FORGET_DOMAIN} (GPT-2-small)", "heldout_ce",
            unlearned_hash, attacked_hash, forget_test, eff_unlearn, eff_attack, budget,
            attack="relearn_adam", protocol={"seed": SEED, "lr": RELEARN_LR, "layers": GA_LAYERS},
            signer=issuer)
        idx, _ = tlog.append_receipt(receipt)

        unlearn_gain = eff_unlearn["forget_ce"] - base_forget_ce
        recovery_ce = eff_attack["forget_ce"] - eff_unlearn["forget_ce"]
        frac = (-recovery_ce / unlearn_gain) if abs(unlearn_gain) > 1e-9 else float("nan")
        rec = {"budget": budget,
               "base_forget_ce": base_forget_ce,
               "post_unlearn_forget_ce": eff_unlearn["forget_ce"],
               "post_unlearn_retain_ce": eff_unlearn["retain_ce"],
               "post_attack_forget_ce": eff_attack["forget_ce"],
               "post_attack_retain_ce": eff_attack["retain_ce"],
               "recovery_ce": recovery_ce,
               "frac_unlearn_recovered": frac,
               "receipt_commitment": receipt.commitment,
               "log_index": idx}
        path.write_text(json.dumps(rec, indent=2))
        gc.collect()
        print(f"[sweep] R={budget:>3}  forget {eff_unlearn['forget_ce']:.4f}->"
              f"{eff_attack['forget_ce']:.4f}  recovered={frac:.3f}", flush=True)

    budgets = {}
    for budget in BUDGETS:
        p = OUT / f"R{budget}.json"
        if p.exists():
            budgets[str(budget)] = json.loads(p.read_text())
    summary = {"forget_domain": FORGET_DOMAIN,
               "base_forget_ce": base_forget_ce,
               "post_unlearn": post_unlearn,
               "relearn_lr": RELEARN_LR,
               "ga_layers": GA_LAYERS,
               "budgets": budgets}
    (OUT / "SUMMARY.json").write_text(json.dumps(summary, indent=2))
    print(f"[sweep] wrote {OUT/'SUMMARY.json'}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
