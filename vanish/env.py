"""Environment / capability detection for `vanish doctor` and the model helpers.

Vanish core needs NOTHING beyond the Python stdlib. Optional libraries unlock optional
capabilities (hashing real checkpoints, loading HuggingFace models, running the demo). This module
reports, honestly, what is available and what each missing piece would unlock.
"""
from __future__ import annotations

import importlib.util
import platform
import sys

MIN_PY = (3, 9)

# optional library -> (pip extra that provides it, what it unlocks)
OPTIONAL = {
    "cryptography":    ("secure", "constant-time Ed25519 signing (side-channel-safe issuer keys)"),
    "torch":           ("model", "hash & load PyTorch checkpoints (.pt/.bin), measure model metrics"),
    "safetensors":     ("model", "hash & load .safetensors checkpoints"),
    "transformers":    ("hf",    "load HuggingFace models by name or directory"),
    "numpy":           ("demo",  "metric math in the demo / pipelines"),
    "transformer_lens":("demo",  "run the end-to-end GPT-2 unlearning demo"),
    "sae_lens":        ("demo",  "the SAE-feature deletion path in the demo"),
}


def _have(mod: str) -> bool:
    try:
        return importlib.util.find_spec(mod) is not None
    except (ImportError, ValueError):
        return False


def python_ok() -> bool:
    return sys.version_info[:2] >= MIN_PY


def capabilities() -> dict:
    """Return a structured capability report (used by `vanish doctor --json`)."""
    have = {m: _have(m) for m in OPTIONAL}
    caps = {
        "core_receipts":      True,                                   # always (stdlib only)
        "transparency_log":   True,                                   # always
        "signatures_ed25519": True,                                   # always (vendored)
        "constant_time_signing": have["cryptography"],                # optional, side-channel-safe
        "hash_checkpoints":   have["torch"] or have["safetensors"],
        "load_huggingface":   have["transformers"] and have["torch"],
        "run_demo":           all(have[m] for m in ("torch", "transformer_lens", "sae_lens", "numpy")),
    }
    return {
        "python": {
            "version": platform.python_version(),
            "ok": python_ok(),
            "executable": sys.executable,
            "platform": platform.platform(),
        },
        "vanish_importable": _have("vanish"),
        "optional_libs": have,
        "capabilities": caps,
        "missing": {m: OPTIONAL[m] for m, ok in have.items() if not ok},
    }
