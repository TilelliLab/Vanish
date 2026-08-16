# Vanish — Verifiable Capabilities

What a third party can **independently check** (trusting nothing the issuer said), and the proof
backing each claim. v0.2.0 · stdlib-only test suite (optional `cryptography` for constant-time
signing). Each row is exercised by the cited test / demo / sweep.

## A. Receipt integrity & reproduction (the core)
| # | Verifiable claim | How it's checked | Proof |
|---|---|---|---|
| A1 | The receipt body was not altered after issuance | recompute `SHA256(canonical_body)` == `commitment` | `test_core`, `demo_gpt2` |
| A2 | The committed model really yields the committed numbers | re-run the metric; `|recomputed − effect_after| ≤ tol` | `test_core`, `demo_gpt2` (err 0.00) |
| A3 | A lie about the measured effect is detected | tampered `effect_after` fails A2 | `test_core`, `test_resistance`, `demo_gpt2` |
| A4 | The model wasn't swapped after commit | `model_hash(post) == post_model_hash` | `test_core`, `demo_gpt2` |
| A5 | The eval set wasn't swapped after commit | `eval_set_hash(items) == eval_set_hash` | `test_core`, `demo_gpt2` |
| A6 | Method-agnostic (any before/after model + any metric dict) | `attest`/`verify` take arbitrary hashes + metrics | `test_core` |

## B. Issuer authenticity (Ed25519, RFC 8032)
| # | Verifiable claim | How | Proof |
|---|---|---|---|
| B1 | The receipt was signed by the holder of the embedded pubkey | `Ed25519_verify(pubkey, commitment, sig)` | `test_sign`, `test_core` |
| B2 | A forged / wrong-key / tampered signature is rejected | verify returns False | `test_sign` (forged/wrong-key/tamper) |
| B3 | Key-derivation matches RFC 8032 (seed→pubkey) | self-verified keygen KAT vs verify-KAT pubkey | `test_sign::test_rfc8032_keygen_kat` |
| B4 | Constant-time backend is interoperable with the pure one | cross-verify both directions, same pubkey | `test_sign::test_backend_interop` |

## C. Transparency log (append-only, RFC 6962)
| # | Verifiable claim | How | Proof |
|---|---|---|---|
| C1 | A receipt is included at index *i* under a signed tree head | inclusion proof verifies | `test_log`, `demo_gpt2` |
| C2 | The log is append-only between two sizes (no history rewrite) | consistency proof verifies | `test_log`, `demo_gpt2` |
| C3 | A rewritten/deleted log entry is detected | consistency vs a previously-seen STH breaks | `test_log`, `demo_gpt2` |
| C4 | The tree head is signed by the log operator | `verify_sth` | `test_log` |
| C5 | The HTTP log service serves & verifies the same proofs | submit / STH / proof endpoints | `test_server` |

## D. Anti-equivocation (witness cosigning)
| # | Verifiable claim | How | Proof |
|---|---|---|---|
| D1 | A witness cosignature pins exactly one (size, root) | `verify_witness_cosignature` | `test_witness` |
| D2 | A forking operator (split-view: two roots at one size) is caught | witness refuses to cosign the conflicting head | `test_witness::test_fork_at_same_size_is_refused` |
| D3 | A non-append-only head is refused by a witness | consistency check vs last cosigned head | `test_witness::test_non_append_only_head_refused` |

## E. Adequacy — challenge eval sets
| # | Verifiable claim | How | Proof |
|---|---|---|---|
| E1 | The eval set was chosen by an independent challenger, not the issuer | challenger signs `eval_set_hash`; receipt's hash must equal it | `test_challenge` |
| E2 | An issuer swapping to its own weak eval set is caught | `receipt_honours_challenge` fails on hash mismatch | `test_challenge::test_issuer_swapping…` |

## F. Eval-set privacy — salted (hiding) commitment
| # | Verifiable claim | How | Proof |
|---|---|---|---|
| F1 | A small/guessable eval set can't be brute-forced from the receipt | salted commitment hides items | `test_privacy` |
| F2 | A designated verifier (with items+salt) can still reproduce it | `verify(eval_salt=…)` pins; others can't | `test_privacy::test_designated_verifier…` |
| F3 | The default (no salt) is unchanged / v0-conformant | `eval_set_hash(items, None) == eval_set_hash(items)` | `test_privacy`, `test_spec` |

## G. Relearning-resistance (unrecoverability measurement)
| # | Verifiable claim | How | Proof |
|---|---|---|---|
| G1 | How much a forget effect survives a committed relearning attack, reproducibly | resistance receipt (A1–A5 apply) | `test_resistance`, `runs/resistance_sweep.py` |
| G2 | A lie about resistance is detected | recompute exposes inflated `effect_after` | `test_resistance::test_lying…` |
| G3 | **Measured on real GPT-2:** GA-unlearning is trivially reversible | 5 relearn steps recover 83% of the unlearning; 10–20 steps over-recover *below* the original baseline (1.40×, 1.85×). At 40 steps the attack destabilises the model (retain CE 4.78→6.24), so its low recovery figure means collapse, not resistance | `runs/resistance_sweep.py` → `runs/resistance/SUMMARY.json` |

## H. Determinism & cross-language conformance
| # | Verifiable claim | How | Proof |
|---|---|---|---|
| H1 | Effect-reproduction is robust (RNG/algorithm config recorded) | `protocol.determinism` + `set_determinism` | `test_determinism` |
| H2 | Any implementation can reproduce the wire format | open v0 spec + conformance vectors | `test_spec`, `tests/vectors/` |

---

## What Vanish does NOT verify (the honesty boundary, §5)
These are stated up front and are **not** claimed:
- **Adequacy in the absolute** — a receipt over a weak eval set still verifies. Challenge eval sets
  (E) shift *who chooses* the set; they do not certify it is representative.
- **Completeness / general unrecoverability of forgetting** — resistance receipts (G) attest survival
  against a *specific committed attack/budget*, not all attacks. Indeed G3 shows the opposite for GA.
- **That deletion is permanent or that data is gone from the weights** — an open, partly impossible
  problem; a verified receipt MUST NOT be advertised as proof of erasure.

## Honest framing
Every primitive is public (SHA-256, Ed25519/RFC 8032, RFC 6962 Merkle proofs). Vanish's
contribution is the honest assembly of them plus the open receipt format — not a new
cryptographic result.
