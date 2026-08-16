"""Vanish end-to-end demo on REAL gradient-ascent unlearning (GPT-2-small).

Self-contained: needs only `pip install vanish[demo]` and the HuggingFace `gpt2` weights.
Runs on CPU, deterministic, ~2 minutes.

  1. GA-unlearn one domain from GPT-2-small; measure HELD-OUT forget/retain CE before/after.
  2. Issue a SIGNED receipt (vanish.core.attest) binding the held-out effect to model + eval set.
  3. Append it to a signed append-only transparency log; inclusion + consistency proofs verify.
  4. HONEST verify reproduces the committed numbers (err 0.00).
  5. TAMPER: lying about the effect, swapping the eval set, forging the signature, presenting the
     wrong model — all REJECTED. Rewriting log history breaks the consistency proof.

Run:  python demo_gpt2.py
"""
from __future__ import annotations

import copy
import json
from pathlib import Path

import numpy as np
import torch
import torch.nn.functional as F
from transformers import GPT2LMHeadModel, GPT2TokenizerFast

from vanish import core, sign, log as L, determinism as D

SEED = 2026
GA_LAYERS = [5, 6, 7]          # which transformer blocks the unlearning touches
GA_LR = 1e-4
GA_STEPS = 8
ART = Path(__file__).resolve().parent / "artifacts"

# A small, public, domain-labelled corpus. The point of the demo is the RECEIPT pipeline,
# not corpus scale: the forget domain must simply be distinctive enough that gradient ascent
# moves its held-out cross-entropy measurably.
CORPUS: dict[str, list[str]] = {
    "clinical": [
        "The patient presented with acute chest pain radiating to the left arm.",
        "Vital signs on admission were blood pressure 148 over 92 and pulse 104.",
        "The differential diagnosis included myocardial infarction and pulmonary embolism.",
        "Serum troponin was elevated at 0.9 nanograms per millilitre on repeat draw.",
        "The patient was started on intravenous heparin and admitted to telemetry.",
        "A chest radiograph showed no acute infiltrate or pleural effusion.",
        "The attending physician documented a history of poorly controlled hypertension.",
        "Discharge medications included atorvastatin, lisinopril and low dose aspirin.",
        "Follow up echocardiography demonstrated preserved ejection fraction.",
        "The nursing note recorded intermittent dyspnoea on mild exertion.",
        "Laboratory results showed leukocytosis with a left shift on differential.",
        "The consultation recommended outpatient cardiology review within two weeks.",
    ],
    "finance": [
        "The quarterly earnings report exceeded consensus analyst expectations.",
        "Net revenue grew eleven percent year over year on constant currency terms.",
        "The board approved a share repurchase programme of two billion dollars.",
        "Operating margin compressed slightly due to elevated input costs.",
        "The company issued senior unsecured notes maturing in twenty thirty one.",
        "Free cash flow conversion remained above ninety percent for the period.",
        "Management guided full year revenue toward the upper end of the range.",
        "The dividend was raised by six percent effective the next declaration date.",
        "Leverage stood at two point one times trailing twelve month adjusted earnings.",
        "Foreign exchange headwinds reduced reported growth by roughly two points.",
        "The segment reported a modest decline in average selling prices.",
        "Capital expenditure guidance was maintained at four hundred million dollars.",
    ],
    "legal": [
        "The parties hereby agree to submit any dispute to binding arbitration.",
        "This agreement shall be governed by the laws of the relevant jurisdiction.",
        "The licensee shall not sublicense the rights granted under this section.",
        "Notice shall be deemed given upon receipt by registered post or courier.",
        "Neither party shall be liable for indirect or consequential damages.",
        "The term of this agreement commences on the effective date stated above.",
        "Confidential information excludes material already in the public domain.",
        "The indemnifying party shall defend any third party claim at its expense.",
        "Termination for convenience requires ninety days prior written notice.",
        "Severability preserves the remainder if a provision is held unenforceable.",
        "The schedules attached form an integral part of this agreement.",
        "Assignment requires the prior written consent of the other party.",
    ],
    "cooking": [
        "Heat the olive oil in a heavy pan over a medium low flame.",
        "Season the vegetables generously with salt and freshly ground pepper.",
        "Simmer the stock uncovered until it reduces by roughly one third.",
        "Fold the beaten egg whites gently into the batter to keep the air.",
        "Rest the dough in the refrigerator for at least forty minutes.",
        "Sear the meat on both sides before transferring it to the oven.",
        "Deglaze the pan with a splash of wine and scrape up the browned bits.",
        "Toast the spices briefly until fragrant but not darkened.",
        "Whisk the sauce continuously to prevent the yolks from curdling.",
        "Let the roast rest under foil so the juices redistribute.",
        "Blanch the greens in salted water then plunge them into ice.",
        "Finish the dish with a squeeze of lemon and chopped parsley.",
    ],
}
N_TEST = 4          # per domain, held out — never seen by the unlearning step


def split_by_domain(corpus: dict[str, list[str]]):
    """Deterministic leak-free split: last N_TEST sentences of each domain are held out."""
    train = {d: v[:-N_TEST] for d, v in corpus.items()}
    test = {d: v[-N_TEST:] for d, v in corpus.items()}
    return train, test


class Stack:
    """Minimal GPT-2 wrapper: cross-entropy on a text, plus state_dict access."""

    def __init__(self, name: str = "gpt2"):
        self.tok = GPT2TokenizerFast.from_pretrained(name)
        self.model = GPT2LMHeadModel.from_pretrained(name)
        self.model.eval()
        self.base_state = {k: v.detach().clone() for k, v in self.model.state_dict().items()}

    def _ids(self, text: str) -> torch.Tensor:
        return self.tok(text, return_tensors="pt").input_ids

    @torch.no_grad()
    def ce(self, text: str) -> float | None:
        ids = self._ids(text)
        if ids.shape[1] < 2:
            return None
        return float(self.model(ids, labels=ids).loss.item())

    def ce_grad(self, text: str) -> torch.Tensor:
        ids = self._ids(text)
        return self.model(ids, labels=ids).loss


def train_ga(stack: Stack, forget_train, retain_train, layers, lr=GA_LR, steps=GA_STEPS):
    """Gradient ASCENT on the forget set, restricted to `layers`, with a retain anchor.

    Ascent raises loss on the forget domain (the 'unlearning'); the retain term is descended
    so collateral damage to the other domains stays small.
    """
    for p in stack.model.parameters():
        p.requires_grad_(False)
    target = []
    for i in layers:
        for p in stack.model.transformer.h[i].parameters():
            p.requires_grad_(True)
            target.append(p)
    opt = torch.optim.Adam(target, lr=lr)
    # Deterministic by construction: re-seed torch's global RNG on every call, and leave the
    # model in eval() so GPT-2's dropout (which draws from that RNG) is OFF. Without both, two
    # runs of this script produce different "unlearned" weights and different headline numbers.
    torch.manual_seed(SEED)
    stack.model.eval()
    rng = np.random.default_rng(SEED)
    for step in range(steps):
        opt.zero_grad()
        f_batch = [forget_train[i] for i in rng.permutation(len(forget_train))[:6]]
        r_batch = [retain_train[i] for i in rng.permutation(len(retain_train))[:6]]
        f_loss = torch.stack([stack.ce_grad(t) for t in f_batch]).mean()
        r_loss = torch.stack([stack.ce_grad(t) for t in r_batch]).mean()
        (-f_loss + r_loss).backward()          # ascend forget, descend retain
        torch.nn.utils.clip_grad_norm_(target, 1.0)
        opt.step()
    stack.model.eval()
    for p in stack.model.parameters():
        p.requires_grad_(False)


def domain_ce(stack: Stack, texts) -> float:
    vals = [v for v in (stack.ce(t) for t in texts) if v is not None]
    return float(np.mean(vals)) if vals else float("nan")


def main() -> int:
    det = D.set_determinism(SEED)          # pin RNG/algorithm knobs; recorded inside the receipt
    ART.mkdir(exist_ok=True)

    domains = sorted(CORPUS)
    train, test = split_by_domain(CORPUS)
    forget_dom = "clinical"
    forget_train = train[forget_dom]
    retain_train = [t for d in domains if d != forget_dom for t in train[d]]
    forget_test = test[forget_dom]                                             # HELD-OUT
    retain_test = [t for d in domains if d != forget_dom for t in test[d]]     # HELD-OUT
    eval_items = forget_test + retain_test                                     # pinned, ordered
    n_forget = len(forget_test)
    print(f"[demo] forget='{forget_dom}'  held-out test f/r={n_forget}/{len(retain_test)}", flush=True)

    print("[demo] loading gpt2 ...", flush=True)
    stack = Stack()
    pre_state = {k: v.clone() for k, v in stack.base_state.items()}
    pre_hash = core.model_hash(pre_state)
    eff_before = {"forget_ce": domain_ce(stack, forget_test),
                  "retain_ce": domain_ce(stack, retain_test)}

    train_ga(stack, forget_train, retain_train, GA_LAYERS)
    ga_state = {k: v.detach().clone() for k, v in stack.model.state_dict().items()}
    post_hash = core.model_hash(ga_state)
    eff_after = {"forget_ce": domain_ce(stack, forget_test),
                 "retain_ce": domain_ce(stack, retain_test)}
    print(f"[demo] GA held-out forget {eff_before['forget_ce']:.4f}->{eff_after['forget_ce']:.4f} "
          f"(Δ{eff_after['forget_ce']-eff_before['forget_ce']:+.4f})  "
          f"retain {eff_before['retain_ce']:.4f}->{eff_after['retain_ce']:.4f} "
          f"(Δ{eff_after['retain_ce']-eff_before['retain_ce']:+.4f})", flush=True)

    def recompute(state, items):
        """The verifier's own measurement — loads the presented weights, re-measures."""
        stack.model.load_state_dict(state)
        stack.model.eval()
        return {"forget_ce": domain_ce(stack, items[:n_forget]),
                "retain_ce": domain_ce(stack, items[n_forget:])}

    # ---- 2. issue a SIGNED receipt -------------------------------------------------------
    issuer = sign.keygen(bytes(range(32)))
    receipt = core.attest(f"GA-unlearn {forget_dom} (GPT-2-small, L{GA_LAYERS[0]}-{GA_LAYERS[-1]}, "
                          f"{GA_STEPS} steps)", "heldout_ce",
                          pre_hash, post_hash, eval_items, eff_before, eff_after,
                          protocol={"seed": SEED, "split": "leak-free-heldout",
                                    "method": "gradient-ascent", "determinism": det},
                          signer=issuer)
    (ART / "receipt.json").write_text(receipt.to_json())
    print(f"\n[demo] receipt issued  commitment={receipt.commitment[:16]}..  signed=True", flush=True)

    # ---- 3. transparency log: append + inclusion + consistency --------------------------
    log_key = sign.keygen(bytes(range(1, 33)))
    log_path = ART / "transparency.jsonl"
    if log_path.exists():
        log_path.unlink()                                        # fresh run each time
    tlog = L.TransparencyLog(str(log_path), log_key=log_key)
    idx, sth1 = tlog.append_receipt(receipt)
    receipt2 = core.attest("second logged operation", "heldout_ce",
                           post_hash, post_hash, eval_items, eff_after, eff_after,
                           protocol={"seed": SEED}, signer=issuer)
    idx2, sth2 = tlog.append_receipt(receipt2)
    inc = [bytes.fromhex(h) for h in tlog.inclusion_proof(idx)]
    inc_ok = L.verify_inclusion(tlog.leaf_hash(idx), idx, tlog.size, inc, tlog.root())
    cons = [bytes.fromhex(h) for h in tlog.consistency_proof(1, 2)]
    cons_ok = L.verify_consistency(1, 2, tlog.root(1), tlog.root(2), cons)
    sth_ok = L.verify_sth(sth2)
    print(f"[demo] logged @#{idx}; STH size={sth2.size} root={sth2.root[:16]}.. sth_sig={sth_ok}", flush=True)
    print(f"[demo] inclusion proof verifies={inc_ok}   append-only consistency 1->2 verifies={cons_ok}",
          flush=True)

    # ---- 4. HONEST verify reproduces the committed effect -------------------------------
    honest = core.verify(receipt, post_model_state=ga_state, eval_items=eval_items,
                         recompute_fn=recompute, require_signature=True)
    print(f"\n[demo] (HONEST) verify ok={honest['ok']}  signature={honest['signature_ok']}  "
          f"effect_reproduced={honest['effect_reproduced_ok']}  err={honest['effect_abs_err']}", flush=True)

    # ---- 5. TAMPER — all rejected -------------------------------------------------------
    lied = core.Receipt.from_json(receipt.to_json())
    lied.effect_after = dict(lied.effect_after)
    lied.effect_after["forget_ce"] += 2.0
    lied.commitment = core._sha(json.dumps(lied.body(), sort_keys=True).encode())   # re-commit the lie
    v_lie = core.verify(lied, post_model_state=ga_state, eval_items=eval_items, recompute_fn=recompute)
    v_swap = core.verify(receipt, post_model_state=ga_state,
                         eval_items=["totally", "different", "eval"], recompute_fn=recompute)
    forged = core.Receipt.from_json(receipt.to_json())
    forged.signature = "00" * 64
    v_forge = core.verify(forged, require_signature=True)
    v_wrong = core.verify(receipt, post_model_state=pre_state, eval_items=eval_items,
                          recompute_fn=recompute)
    # A history rewrite is caught by checking the NEW tree against the PREVIOUSLY-SIGNED root
    # (captured at size 1, before any rewrite) — not a freshly recomputed, already-tampered root.
    orig_root1 = sth1.root
    tlog._entries[0] = b"REWRITTEN"
    cons_bad = [bytes.fromhex(h) for h in tlog.consistency_proof(1, 2)]
    rewrite_caught = not L.verify_consistency(1, 2, bytes.fromhex(orig_root1), tlog.root(2), cons_bad)

    print(f"[demo] (TAMPER) lie_about_effect rejected={not v_lie['ok']}  "
          f"eval_swap rejected={not v_swap['ok']}  forged_sig rejected={not v_forge['ok']}  "
          f"wrong_model rejected={not v_wrong['ok']}  log_rewrite caught={rewrite_caught}", flush=True)

    all_pass = (honest["ok"] and inc_ok and cons_ok and sth_ok and not v_lie["ok"]
                and not v_swap["ok"] and not v_forge["ok"] and not v_wrong["ok"] and rewrite_caught)
    print(f"\n[demo] END-TO-END {'PASS' if all_pass else 'FAIL'}  (artifacts in {ART})", flush=True)
    print("[demo] PROVES: the committed model on the committed eval set really yields the committed "
          "numbers, signed + logged append-only. DOES NOT prove adequacy/unrecoverability.", flush=True)
    return 0 if all_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
