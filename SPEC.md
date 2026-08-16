# Vanish Receipt Format — v0 (DRAFT)

An open, implementation-independent format for **verifiable unlearning / deletion receipts**.
The goal is a format simple enough that anyone can implement and verify it in any language, so a
receipt issued by one party can be checked by any other — and anchored in any compatible
append-only log.

Status: **draft v0**. Stable enough to build against; field names may still change before v1.
Reference implementation: this repository (`vanish/core.py`, `vanish/log.py`, `vanish/sign.py`).

---

## 1. What a receipt asserts

> The model committed as `post_model_hash`, run on the eval set committed as `eval_set_hash`,
> produces the metrics in `effect_after`; the same applies to `pre_model_hash`/`effect_before`.

A receipt is a **reproducible measurement attestation**. It proves the numbers are real and were
not altered. It does **not** assert adequacy of the eval set, completeness of forgetting, or
unrecoverability of the data. (See §7.)

## 2. Canonical encoding

- Receipts are JSON objects.
- **Canonical form** for hashing/signing = `json.dumps(obj, sort_keys=True)` with no extra
  whitespace control beyond Python's defaults (`", "` / `": "` separators), UTF-8 encoded.
- All hashes are SHA-256, lowercase hex.
- Length-prefixed hashing helper `H(*parts)`: for each byte-string part, feed its length as an
  unsigned 64-bit big-endian integer, then the part:
  ```
  H(p1, p2, ...) = SHA256( len(p1)|u64be | p1 | len(p2)|u64be | p2 | ... )
  ```

## 3. Receipt fields

| field | type | meaning |
|---|---|---|
| `descriptor` | string | human label for the operation (e.g. "GA-unlearn clinical") |
| `metric` | string | name/units of the measured effect (e.g. "heldout_ce") |
| `pre_model_hash` | hex | `model_hash` of the model BEFORE the operation (§4) |
| `post_model_hash` | hex | `model_hash` of the model AFTER the operation (§4) |
| `eval_set_hash` | hex | `eval_set_hash` of the held-out eval set (§4) |
| `n_eval` | int | number of eval items |
| `protocol` | object | free-form: `{seed, split, method, ...}`. SHOULD include a `determinism` sub-object (seed, library versions, device, deterministic-algorithm flags) so a verifier reproduces the issuer's numerical setup — see §6. |
| `effect_before` | object | `{metric_key: number, ...}` measured on the eval set, pre-op |
| `effect_after` | object | same keys, post-op |
| `deltas` | object | `effect_after[k] - effect_before[k]` for shared keys |
| `commitment` | hex | SHA-256 over the canonical **body** (§5) |
| `pubkey` | hex / null | issuer Ed25519 public key (32 bytes) if signed |
| `signature` | hex / null | issuer Ed25519 signature over `commitment` bytes (64 bytes) |

**Body** = the receipt object with `commitment` and `signature` removed (so `pubkey` IS bound by
the commitment — the issuer identity is part of what's committed).

## 4. Hashing model & eval set

- `model_hash(state_dict)`: iterate keys in sorted order; for each, update a single SHA-256 with
  `len(key)|u64be | key_utf8 | len(bytes)|u64be | tensor_bytes`. `tensor_bytes` = the parameter's
  raw little-endian contiguous bytes (CPU). Any serialization that yields identical bytes for
  identical models is conformant. Non-tensor artifacts (datasets, DB dumps) MAY be hashed as
  `{name: bytes}` the same way.
- `eval_set_hash(items[, salt])`: `H(*sorted(item_bytes))`, order-independent. When a hex `salt`
  is supplied the inputs are prefixed with `"vanish-eval-salt" || salt_bytes`, yielding a **hiding**
  commitment so a small/guessable eval set (e.g. the personal data being deleted) cannot be
  brute-forced. The salt is NOT part of the receipt; the issuer reveals `(items, salt)` only to a
  **designated verifier** (the data subject, who already holds the records, or an auditor under
  NDA), who reproduces the hash. `salt` omitted = the public, non-hiding default. Either way the
  committed `eval_set_hash` is preimage-bound, so the eval set cannot be swapped after commit.

## 5. Commitment & signature

```
body        = receipt without {commitment, signature}
commitment  = SHA256( canonical_json(body) )           # lowercase hex
signature   = Ed25519_sign(issuer_sk, bytes.fromhex(commitment))   # optional
```
Ed25519 per RFC 8032. `pubkey` is the 32-byte public key, hex.

## 6. Verification algorithm

A verifier, trusting nothing the issuer said, checks (skipping any check whose inputs it lacks):

1. **commitment** — recompute `SHA256(canonical_json(body))`, compare to `commitment`.
2. **signature** — if `signature` present (or required), `Ed25519_verify(pubkey, commitment, signature)`.
3. **model pinning** — if given the post-model, `model_hash(post) == post_model_hash`.
4. **eval-set pinning** — if given the eval set, `eval_set_hash(items) == eval_set_hash`.
5. **effect reproduction** — if given the post-model + eval set + a metric fn, recompute the
   metrics and require `|recomputed[k] - effect_after[k]| <= tol` (default 1e-4). The verifier
   SHOULD first apply the determinism settings committed in `protocol.determinism` (same seed,
   deterministic algorithms). `tol` absorbs residual cross-hardware float drift; for
   adversarial-grade checking, recompute on the committed device class.

The receipt **verifies** iff every attempted check passes.

## 7. What v0 deliberately does NOT prove

- **Adequacy.** A receipt over a weak eval set still verifies (it attests reproducibility, not
  sufficiency). *Partial mitigation:* **challenge eval sets** — an independent challenger signs an
  `eval_set_hash` and the issuer measures on exactly that set, embedding the signed challenge in
  `protocol.challenge`; a verifier confirms the receipt's `eval_set_hash` equals the challenger's
  (the issuer did not pick the set). This shifts *who chooses* the set; it does not certify
  representativeness.
- **Completeness / unrecoverability of forgetting.** Out of scope; an open research problem
  (parameter inspection cannot certify erasure).
Implementations MUST NOT advertise a verified receipt as a proof of erasure.

## 8. Transparency-log anchoring (RFC 6962)

A receipt is anchored by appending its `commitment` bytes as a log leaf:
- leaf hash `= SHA256(0x00 || commitment_bytes)`
- node hash `= SHA256(0x01 || left || right)`
- Merkle Tree Hash, inclusion proofs, and consistency proofs follow **RFC 6962** exactly.
- A Signed Tree Head (STH) = `{size, root}` optionally Ed25519-signed over `bytes.fromhex(root)`.

Inclusion proves the receipt was logged at index *i*; consistency between sizes *m≤n* proves the
log is append-only (no history rewrite).

### 8.1 Witness cosignatures (anti-equivocation)

A single operator can still **fork** the log: sign two different roots for the same size and show
them to different parties (split-view). To detect this, independent **witnesses** cosign STHs.
A witness cosignature is `Ed25519_sign(witness_sk, SHA256("vanish-witness-sth\x00" || size|u64be ||
root_bytes))`. A witness MUST refuse to cosign (a) a head whose size is below one it already
cosigned, (b) a *different* root at a size it already cosigned, or (c) a larger head that fails the
consistency proof from its last cosigned head. A verifier SHOULD require ≥K independent witness
cosignatures on the STH it trusts; a fork cannot obtain an honest witness's cosignature on both
branches, so equivocation becomes observable and non-repudiable.

## 9. Conformance

Test vectors live in `tests/vectors/`. An implementation is v0-conformant if, for each vector, it
reproduces the `commitment`, verifies the `signature` and STH, and verifies the included
inclusion/consistency proofs. `tests/test_spec.py` checks the reference implementation against them.
