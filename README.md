# Vanish — verifiable unlearning & deletion receipts

[![ci](https://github.com/TilelliLab/Vanish/actions/workflows/ci.yml/badge.svg)](https://github.com/TilelliLab/Vanish/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](pyproject.toml)
[![deps](https://img.shields.io/badge/core%20deps-zero-brightgreen.svg)](pyproject.toml)
[![spec](https://img.shields.io/badge/receipt%20format-v0-555.svg)](SPEC.md)

When you delete data, or unlearn it from a model, Vanish issues a signed, tamper-evident
**receipt** that an independent party can verify — and records it in an append-only log
nobody can rewrite.

Pure Python, zero dependencies (stdlib only). Built for the right-to-be-forgotten era
(GDPR Art. 17, EU AI Act, CCPA), where "we deleted it" is asserted but almost never
*verifiable*.

---

## What a receipt proves — and what it doesn't

**Proves** — cryptographically, plus by independent recompute:

- The committed model (pinned by hash), run on the committed evaluation set (pinned by
  hash), **really produces the committed numbers.** A verifier recomputes them; you cannot
  lie about the measured effect.
- The receipt was **issued by a specific key** (Ed25519) and **cannot be altered** after
  the fact (sha256 commitment).
- The receipt is **recorded in an append-only log**: anyone can demand an *inclusion*
  proof ("you logged this") and a *consistency* proof ("the log was never rewritten").

**Does not prove** — stated plainly, by design:

- **Adequacy.** A receipt over a *weak* eval set still verifies. Vanish attests
  reproducibility, not sufficiency: it proves the numbers are real, not that the test was
  hard enough. (`challenge.py` narrows this — a third party signs the eval set so the
  issuer cannot cherry-pick.)
- **Unrecoverability.** Whether the information can be recovered is a separate open
  research problem; parameter inspection cannot certify erasure. Vanish certifies the
  **measured effect**, not erasure.

That honesty is the point: a deletion claim you can independently check beats a black-box
promise — but only if it doesn't overstate what it checks.

---

## Install

```bash
pip install -e .              # core, stdlib-only — works offline
pip install -e '.[model]'     # + hash/load PyTorch & safetensors checkpoints
pip install -e '.[hf]'        # + load HuggingFace models by name/dir
pip install -e '.[secure]'    # + OpenSSL constant-time Ed25519 backend
```

Then:

```bash
vanish doctor      # environment & capability checkup
vanish selftest    # proves the install works in ~1s (attest -> verify -> log + tamper rejection)
```

## What can it certify?

Vanish is method- and framework-agnostic. A "model" is anything you can turn into
deterministic bytes and measure a metric on:

| Source | How | Needs |
|---|---|---|
| HuggingFace LMs/encoders (GPT-2, Llama, Mistral, Qwen, Gemma, BERT, T5, …) | `vanish hash-model <name-or-dir>` | `[hf]` |
| Raw PyTorch checkpoints `.pt` / `.bin` / `.pth` | `vanish hash-model model.pt` | `[model]` |
| `.safetensors` checkpoints | `vanish hash-model model.safetensors` | `[model]` |
| Anything else (a deleted DB table, a JSON snapshot, a dataset) | pass `{name: bytes}` to `vanish.core.model_hash` | nothing |

The unlearning or deletion *method* is equally open — gradient ascent, RMU, feature
deletion, retrain-from-scratch, or a plain data-deletion job. Vanish certifies the
measured effect of whatever you ran; it doesn't prescribe the method.

## Quickstart

```bash
printf 'record one\nrecord two\nretain sample\n' > eval.txt
vanish keygen --out issuer.key
vanish attest \
    --pre <pre_model_hash> --post <post_model_hash> --eval eval.txt \
    --metric forget_ce --before 4.6387 --after 5.1477 \
    --desc "unlearn run" --seed 2026 --key issuer.key --out receipt.json
vanish verify receipt.json --eval eval.txt
vanish log-append receipt.json --log log.jsonl --key issuer.key
vanish log-verify-consistency --log log.jsonl --old 1     # append-only proof
```

Model hashes come from your own pipeline via `vanish.core.model_hash(state_dict)`.

## Transparency-log service

An append-only public log that anyone can submit receipts to and audit, without trusting
the operator.

```bash
# operator
vanish keygen --out log.key
vanish serve --log vanish-log.jsonl --key log.key --port 8088

# issuer — the client verifies the returned inclusion proof itself
vanish log-submit http://localhost:8088 receipt.json

# auditor — confirm the log is append-only since you last checked
vanish log-audit http://localhost:8088 --save sth.json     # ...later...
vanish log-audit http://localhost:8088 --since sth.json    # -> append_only_since_last: true
```

JSON API: `GET /sth`, `POST /receipts`, `GET /receipts/{i}`, `GET /proof/inclusion/{i}`,
`GET /proof/consistency?old=M&new=N`. Proofs follow RFC 6962; see [`SPEC.md`](SPEC.md) §8.

## Layout

| File | What |
|---|---|
| `vanish/core.py` | `attest()` / `verify()` — signed, tamper-evident effect receipts; optional salted (hiding) eval-set commitment for private eval sets |
| `vanish/sign.py` | Ed25519: zero-dep pure Python (RFC 8032 KAT-conformant) + optional OpenSSL constant-time backend, interchangeable |
| `vanish/log.py` | append-only Merkle transparency log: inclusion + consistency proofs (RFC 6962) |
| `vanish/witness.py` | witness cosigning — independent monitors detect a forking/equivocating log |
| `vanish/challenge.py` | challenge eval sets — a third party signs the eval set so the issuer can't cherry-pick |
| `vanish/resistance.py` | relearning-resistance receipts — measure reproducibly how much a forget effect survives an attack |
| `vanish/determinism.py` | pin RNG/algorithm knobs and record them so effect-reproduction is robust across hardware |
| `vanish/server.py` | reference HTTP transparency-log service (stdlib `http.server`) |
| `vanish/models.py` | load + hash PyTorch / safetensors / HuggingFace checkpoints (optional) |
| `vanish/env.py` | capability detection for `vanish doctor` |
| `vanish/cli.py` | `doctor / selftest / keygen / attest / verify / hash-model / serve / log-*` |
| `SPEC.md` | open receipt-format v0 + conformance vectors |
| `demo_gpt2.py` | end-to-end demo on **real** GPT-2 unlearning: issue -> log -> verify -> tamper rejection |
| `runs/resistance_sweep.py` | relearning-resistance sweep (how much a forget effect survives an attack) |
| `tests/` | stdlib-only test suite, no external deps |

## End-to-end demo (real model)

```bash
pip install -e '.[demo]'
python demo_gpt2.py
```

Gradient-ascent unlearns one domain from GPT-2-small, then runs the full receipt pipeline. On a
held-out split the forget metric moves **5.7565 -> 6.7429** while retain stays flat (-0.0385);
the honest receipt reproduces with error **0.00**, and lying about the effect, swapping the eval
set, forging the signature, presenting the wrong model, and rewriting log history are each
rejected.

### Relearning resistance

```bash
python runs/resistance_sweep.py
```

Runs a committed relearn attack against the unlearned model at several budgets. On this setup the
result is unflattering and that is the point — gradient-ascent unlearning is **trivially
reversible**: 5 attack steps recover 85% of the unlearning, and 10-20 steps push the forget metric
*below* where it started. Vanish makes that number reproducible and tamper-evident; it does not
make it good.

## Tests

```bash
for t in tests/test_*.py; do python "$t"; done
```

## Standard

The receipt format in [`SPEC.md`](SPEC.md) is open and implementation-independent, so a
receipt issued by one party can be checked by any other, in any language, against any
compatible append-only log.

## License

Apache-2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
