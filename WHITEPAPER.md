# Vanish: Tamper-Evident, Reproducible Receipts for Deletion and Unlearning

**Tilelli LAB · v0.2 · 2026**
*Status: working draft accompanying the reference implementation in this repository.*

## Abstract
Organizations are increasingly obligated to **delete** personal data and to **unlearn** it from
trained models (GDPR Art. 17; EU AI Act). Today these obligations are discharged by assertion:
"we deleted it." Vanish replaces the assertion with an **independently checkable artifact** — a
signed receipt that binds a model, an evaluation set, and a *measured* before/after effect into a
single commitment, recorded in an append-only transparency log. A third party can recompute the
effect, check the signature, and prove the receipt was logged and never altered. Vanish makes
**lying about the measured effect detectable**; it does **not** claim that forgetting is complete or
irreversible, and it says so explicitly. The system is ~600 lines of pure-Python over standard
primitives (SHA-256, Ed25519/RFC 8032, RFC 6962 Merkle proofs).

## 1. Problem
A deletion/unlearning claim has three failure modes that assertions cannot rule out:
1. **Fabrication** — the reported numbers were never produced by the stated model on the stated data.
2. **Substitution** — the model or the evaluation set was quietly swapped after the fact.
3. **Repudiation / history edits** — the issuer denies having made a claim, or an operator rewrites
   the record of who claimed what, when.

These are *integrity* problems. They are solvable with commitments, signatures, and an append-only
log — independent of whether the underlying unlearning method is any good.

## 2. What Vanish is
A **receipt** is a JSON object committing (SHA-256 over a canonical body):
`descriptor, pre/post model hash, eval_set_hash, protocol{seed,split,method}, effect_before,
effect_after, deltas`, optionally **Ed25519-signed** by the issuer (the public key is inside the
committed body, so issuer identity is bound). Receipts are anchored by appending their commitment as
a leaf in an **RFC 6962** Merkle log that emits inclusion and consistency proofs and signed tree
heads. The format is specified in `SPEC.md` with conformance vectors.

## 3. Verification (trust nothing the issuer said)
Given the committed model and eval set, a verifier checks, independently:
1. **commitment** recomputes from the body;
2. **signature** verifies against the embedded public key;
3. **model pinning** — `model_hash(post) == post_model_hash`;
4. **eval-set pinning** — `eval_set_hash(items) == eval_set_hash`;
5. **effect reproduction** — re-running the metric yields the committed numbers within tolerance.

In the reference implementation on GPT-2-small with gradient-ascent unlearning, an honest receipt
reproduces with **absolute error 0.00**; inflating the reported effect, swapping the eval set,
presenting a different model, and forging the signature are each rejected; rewriting a logged entry
breaks the consistency proof against a previously observed signed tree head.

## 4. What is provable (and why it holds)
A verified, logged receipt establishes — under standard assumptions (SHA-256 collision/preimage
resistance; Ed25519 unforgeability; RFC 6962 soundness):

> The model committed as `post_model_hash`, evaluated on the set committed as `eval_set_hash`,
> produces the committed metrics; the receipt was issued by the holder of `pubkey`, has not been
> altered, and is included in an append-only log.

This is a **reproducibility and integrity** guarantee. It is strictly more than a logged
self-report, and it is method-agnostic: it certifies the *effect of whatever operation you ran*,
not a particular algorithm.

## 5. What is NOT provable (stated up front)
Vanish deliberately does not certify:
- **Adequacy.** A receipt over a weak or unrepresentative eval set still verifies. Vanish attests
  *reproducibility, not sufficiency*. The reference implementation ships **challenge eval sets**
  (`vanish/challenge.py`): an independent party signs the eval set the issuer must measure on, so
  the issuer cannot cherry-pick it. This narrows the gap — it shifts *who chooses* the eval set —
  but does not certify the set is representative.
- **Completeness / unrecoverability of forgetting.** This is an open and partly *impossible*
  problem: forgetting is only well-defined at the algorithmic level [Thudi 2022], verification of
  unlearning is fragile [Zhang 2024], and "unlearned" capability is often **recoverable** by light
  fine-tuning [Deeb & Roger 2024]. Certifying erasure from weights alone is not achievable today
  [Eisenhofer 2025]. An implementation **MUST NOT** advertise a verified receipt as proof of erasure.
  *Partial measurement:* `vanish/resistance.py` issues a **relearning-resistance receipt** — run a
  committed relearning attack for `budget` steps on the forget set and record, reproducibly, how
  much the forget metric recovered. This makes a resistance claim *checkable against a specific
  attack*; it is not a proof of general unrecoverability (a stronger attack may still recover).

This honesty is the design, not a caveat bolted on. A deletion claim you can independently check
beats a black-box promise only if it never overstates what it checks.

## 6. Relation to prior art
The verifiable-unlearning literature attacks the operation cryptographically (SNARKs / proofs about
the training-and-deletion computation) and largely concludes that weight inspection cannot certify
forgetting [Eisenhofer 2025; Thudi 2022]. Transparency logs (RFC 6962; Sigstore/Rekor) make
attestations publicly auditable and append-only. Vanish occupies the practical middle: it does not
prove the operation or erasure; it makes the **measured effect** of a deletion/unlearning run
**non-repudiable, reproducible, and logged** — using the same RFC-6962/Ed25519 machinery the
ecosystem already trusts. Every primitive is public; Vanish's contribution is the honest assembly
and the open receipt format, not a new cryptographic result.

## 7. Security & operational notes
- Ed25519 has two interoperable backends: the zero-dependency pure-Python reference (correct but
  **non-constant-time** — safe for verification, a side-channel risk for signing a long-lived key)
  and an optional OpenSSL-backed **constant-time** backend (`pip install vanish[secure]`),
  auto-selected when present. Signatures are byte-for-byte interchangeable. Production issuers
  should use the constant-time backend (or a KMS/HSM); `VANISH_PURE_ED25519=1` forces the pure path
  for zero-dependency reproduction.
- The reference log server is single-operator; a real deployment terminates TLS in front, persists
  and backs up the log, and **publishes/gossips signed tree heads** so monitors can detect
  equivocation (a forked log). The reference implementation ships **witness cosigning**
  (`vanish/witness.py`): independent witnesses cosign STHs and refuse to cosign a conflicting head
  at a size they have already seen, so a split-view fork cannot collect honest cosignatures on both
  branches (detection, not prevention — see SPEC §8.1).

## 8. Limitations & future work
Single reference metric family (held-out CE) in the demo; the format is metric-agnostic. Future:
federation of independent logs and monitors, a hosted public log, conformance suites in additional
languages, and richer effect descriptors (per-domain, per-record). None of these change the core
honesty boundary in §5.

## References
See [`REFERENCES.md`](REFERENCES.md).
