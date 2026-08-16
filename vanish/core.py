"""Vanish core — signed, tamper-evident, independently-reproducible unlearning receipts.

A **receipt** binds, into one sha256
commitment, everything a verifier must independently re-check:
  - pre/post model hashes (the edit is pinned to specific weights),
  - eval_set_hash (the measurement set is pinned — no post-hoc swap),
  - protocol (metric name, seed, notes),
  - the measured effect before/after (e.g. forget_CE / retain_CE on the held-out set).
Optionally the issuer signs the commitment (Ed25519, vanish.sign) for non-repudiation.

WHAT A VERIFIED RECEIPT PROVES (100%, the honest core):
  the committed model, run on the committed eval set, really produces the committed numbers, and
  nobody altered the numbers / model / eval set / signature after issuance.
WHAT IT DOES NOT PROVE:
  adequacy (a weak eval set still "reproduces"), unrecoverability, or that forgetting is complete.

Method-agnostic: `attest` takes any before/after hashes + any metric dict; it is not tied to a
particular unlearning method (gradient-ascent, RMU, SAE-feature deletion, retrain-from-scratch...).

Pure stdlib (hashlib/json/dataclasses); no torch import here — model hashing takes any object
exposing a deterministic byte view (see `model_hash`).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Optional

DEFAULT_TOL = 1e-4          # effect-reproduction tolerance (deterministic recompute -> ~exact)


# ---- hashing helpers -------------------------------------------------------------------
def _sha(*parts: bytes) -> str:
    m = hashlib.sha256()
    for p in parts:
        m.update(len(p).to_bytes(8, "big")); m.update(p)
    return m.hexdigest()


def _tensor_bytes(t: Any) -> bytes:
    """Deterministic raw bytes for a tensor/ndarray/bytes-like. Avoids importing torch/numpy."""
    if isinstance(t, (bytes, bytearray, memoryview)):
        return bytes(t)
    # torch.Tensor / numpy.ndarray both expose .detach()/.cpu()/.numpy()/.tobytes() chains
    obj = t
    for attr in ("detach", "cpu", "contiguous"):
        if hasattr(obj, attr):
            obj = getattr(obj, attr)()
    if hasattr(obj, "numpy"):
        obj = obj.numpy()
    if hasattr(obj, "tobytes"):
        return obj.tobytes()
    raise TypeError(f"cannot hash object of type {type(t)!r}")


def model_hash(state: dict) -> str:
    """Single sha256 over a model state_dict (tensor-by-tensor; O(largest tensor) memory).
    Pins the model so a verifier can confirm it was handed the committed weights."""
    m = hashlib.sha256()
    for k in sorted(state):
        b = _tensor_bytes(state[k])
        m.update(len(k).to_bytes(8, "big")); m.update(k.encode("utf-8"))
        m.update(len(b).to_bytes(8, "big")); m.update(b)
    return m.hexdigest()


def new_salt(n: int = 16) -> str:
    """A fresh random hex salt for a *hiding* eval-set commitment (see `eval_set_hash`)."""
    import os
    return os.urandom(n).hex()


def eval_set_hash(items, salt: Optional[str] = None) -> str:
    """Order-independent hash of the eval set (list of str OR bytes). Pins the measurement set.

    When `salt` (hex) is given, the commitment is **hiding**: a third party cannot brute-force a
    small/guessable eval set (e.g. the very PII being deleted) without the salt. The salt is NOT
    stored in the receipt — the issuer reveals (items, salt) only to a *designated verifier* (e.g.
    the data subject who already holds the records, or an auditor under NDA), who reproduces the
    same hash. `salt=None` is the public, non-hiding default and preserves the v0 conformance
    vectors. The committed `eval_set_hash` is preimage-bound either way, so the eval set cannot be
    swapped after commit."""
    enc = [(x.encode("utf-8") if isinstance(x, str) else bytes(x)) for x in items]
    parts = sorted(enc)
    if salt is not None:
        parts = [b"vanish-eval-salt", bytes.fromhex(salt)] + parts
    return _sha(*parts)


# ---- receipt ---------------------------------------------------------------------------
@dataclass
class Receipt:
    descriptor: str
    metric: str
    pre_model_hash: str
    post_model_hash: str
    eval_set_hash: str
    n_eval: int
    protocol: dict
    effect_before: dict
    effect_after: dict
    deltas: dict
    commitment: str = ""
    pubkey: Optional[str] = None
    signature: Optional[str] = None

    def body(self) -> dict:
        """Canonical signed/committed body — everything except commitment & signature."""
        d = asdict(self)
        d.pop("commitment"); d.pop("signature")
        return d

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True, indent=2)

    @staticmethod
    def from_json(s: str) -> "Receipt":
        return Receipt(**json.loads(s))


def attest(descriptor: str, metric: str, pre_model_hash: str, post_model_hash: str,
           eval_items, effect_before: dict, effect_after: dict,
           protocol: Optional[dict] = None, signer: Optional[tuple] = None,
           eval_salt: Optional[str] = None) -> Receipt:
    """Build a receipt. `signer` = (sk_hex, pk_hex) to attach an Ed25519 signature over the
    commitment. `effect_before/after` are arbitrary metric dicts (same keys), e.g.
    {'forget_ce':.., 'retain_ce':..}. `eval_salt` (hex) makes the eval-set commitment *hiding* for
    a private eval set — keep it secret and share it only with the designated verifier."""
    deltas = {k: effect_after[k] - effect_before[k] for k in effect_after if k in effect_before}
    r = Receipt(descriptor=descriptor, metric=metric,
                pre_model_hash=pre_model_hash, post_model_hash=post_model_hash,
                eval_set_hash=eval_set_hash(eval_items, eval_salt), n_eval=len(eval_items),
                protocol=protocol or {}, effect_before=effect_before, effect_after=effect_after,
                deltas=deltas)
    if signer is not None:
        r.pubkey = signer[1]                # bind issuer identity INTO the committed body
    r.commitment = _sha(json.dumps(r.body(), sort_keys=True).encode("utf-8"))
    if signer is not None:
        from vanish import sign as _sign
        r.signature = _sign.sign(signer[0], bytes.fromhex(r.commitment))
    return r


def verify(receipt: Receipt, post_model_state=None, eval_items=None,
           recompute_fn: Optional[Callable] = None, require_signature: bool = False,
           tol: float = DEFAULT_TOL, eval_salt: Optional[str] = None) -> dict:
    """Independent verifier. Trusts NOTHING the issuer reported. Checks, in order:
      (a) commitment integrity (body re-hashes to the stored commitment),
      (b) signature (if present / required) verifies against the embedded pubkey,
      (c) model pinning  — model_hash(post_model_state) == committed post_model_hash  [if given],
      (d) eval-set pinning — eval_set_hash(eval_items) == committed eval_set_hash       [if given],
      (e) effect reproduction — recompute_fn(post_model_state, eval_items) matches effect_after
          within `tol`                                                                  [if given].
    Returns a dict of per-check booleans + overall `ok` (+ reasons). Checks whose inputs are not
    provided are reported as None (skipped) and don't fail `ok`."""
    reasons: list[str] = []

    # (a) commitment integrity
    commit_ok = _sha(json.dumps(receipt.body(), sort_keys=True).encode("utf-8")) == receipt.commitment
    if not commit_ok:
        reasons.append("commitment hash mismatch (receipt body was altered)")

    # (b) signature
    if receipt.signature is not None or require_signature:
        if receipt.signature is None or receipt.pubkey is None:
            sig_ok = False; reasons.append("signature required but missing")
        else:
            from vanish import sign as _sign
            sig_ok = _sign.verify(receipt.pubkey, bytes.fromhex(receipt.commitment), receipt.signature)
            if not sig_ok:
                reasons.append("signature does not verify against embedded pubkey")
    else:
        sig_ok = None

    # (c) model pinning
    if post_model_state is not None:
        model_ok = model_hash(post_model_state) == receipt.post_model_hash
        if not model_ok:
            reasons.append("post_model_hash mismatch (a different model was presented)")
    else:
        model_ok = None

    # (d) eval-set pinning (with the designated verifier's salt, if the commitment is hiding)
    if eval_items is not None:
        evalset_ok = eval_set_hash(eval_items, eval_salt) == receipt.eval_set_hash
        if not evalset_ok:
            reasons.append("eval_set_hash mismatch (eval set was swapped after commit)")
    else:
        evalset_ok = None

    # (e) effect reproduction (the part that makes lying about the number detectable)
    if recompute_fn is not None and post_model_state is not None and eval_items is not None:
        recomputed = recompute_fn(post_model_state, eval_items)
        errs = {k: abs(recomputed[k] - receipt.effect_after[k]) for k in receipt.effect_after}
        effect_ok = all(e <= tol for e in errs.values())
        if not effect_ok:
            reasons.append(f"effect mismatch {errs} > tol={tol} "
                           f"(reported numbers not reproducible -> issuer lied or model differs)")
    else:
        recomputed = None; errs = None; effect_ok = None

    checks = {"commitment_ok": commit_ok, "signature_ok": sig_ok, "model_pinned_ok": model_ok,
              "evalset_pinned_ok": evalset_ok, "effect_reproduced_ok": effect_ok}
    ok = all(v for v in checks.values() if v is not None)
    return {**checks, "ok": ok, "recomputed_effect": recomputed, "effect_abs_err": errs,
            "reasons": reasons}
