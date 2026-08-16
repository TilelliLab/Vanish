"""Determinism helpers — make effect-reproduction robust, not luck.

A Vanish receipt's strongest check is **effect reproduction**: a verifier re-runs the metric and
must get the committed number within `tol`. That only works if the computation is deterministic.
On CPU with `model.eval()` and no dropout this is usually exact; on GPU (cuDNN autotune, atomic
reductions) an *honest* recompute can drift past a tight tolerance and a true receipt would falsely
fail. This module gives both sides the same knobs and, crucially, a JSON-serializable **record** of
the settings to embed in `protocol["determinism"]` so the verifier reproduces the issuer's setup.

Honesty: this reduces drift, it does not abolish it. Bit-exactness is only guaranteed within the
same library/hardware class; across device classes a small residual remains, which is what `tol`
absorbs. For adversarial-grade verification, recompute on the committed device class. None of this
changes the §5 honesty boundary (adequacy / unrecoverability are out of scope here).

Pure stdlib at import time. torch / numpy are imported lazily and only if already installed, so the
zero-dependency core is unaffected.
"""
from __future__ import annotations

import os
import random
from typing import Any, Optional

DEFAULT_SEED = 2026


def _try_import(name: str):
    try:
        return __import__(name)
    except Exception:
        return None


def set_determinism(seed: int = DEFAULT_SEED) -> dict:
    """Pin every RNG/algorithm knob we can reach and return a report of what was set.

    Safe to call when numpy/torch are absent (those steps are skipped). Call this on BOTH the
    issuer side (before measuring effect_before/after) and the verifier side (before recompute),
    with the SAME seed taken from the committed `protocol["determinism"]["seed"]`."""
    os.environ.setdefault("PYTHONHASHSEED", str(seed))
    os.environ.setdefault("CUBLAS_WORKSPACE_CONFIG", ":4096:8")   # required for deterministic cuBLAS
    random.seed(seed)

    np = _try_import("numpy")
    if np is not None:
        np.random.seed(seed)

    torch = _try_import("torch")
    if torch is not None:
        torch.manual_seed(seed)
        try:
            torch.cuda.manual_seed_all(seed)
        except Exception:
            pass
        # Best-effort deterministic algorithms; warn_only so a kernel without a deterministic
        # implementation degrades to a warning rather than crashing the verifier.
        try:
            torch.use_deterministic_algorithms(True, warn_only=True)
        except Exception:
            pass
        for mod, attr, val in (("backends.cudnn", "deterministic", True),
                               ("backends.cudnn", "benchmark", False)):
            try:
                obj = torch
                for p in mod.split("."):
                    obj = getattr(obj, p)
                setattr(obj, attr, val)
            except Exception:
                pass
    return determinism_report(seed)


def determinism_report(seed: int = DEFAULT_SEED) -> dict:
    """JSON-serializable snapshot of the determinism-relevant environment. Embed in the receipt
    `protocol` so a verifier can reproduce (and audit) the exact numerical setup."""
    report: dict[str, Any] = {
        "seed": seed,
        "pythonhashseed": os.environ.get("PYTHONHASHSEED"),
        "cublas_workspace_config": os.environ.get("CUBLAS_WORKSPACE_CONFIG"),
        "numpy": None,
        "torch": None,
    }
    np = _try_import("numpy")
    if np is not None:
        report["numpy"] = {"version": getattr(np, "__version__", "?")}
    torch = _try_import("torch")
    if torch is not None:
        t: dict[str, Any] = {"version": getattr(torch, "__version__", "?")}
        try:
            t["cuda"] = bool(torch.cuda.is_available())
            t["device"] = "cuda" if t["cuda"] else "cpu"
        except Exception:
            t["device"] = "cpu"
        try:
            t["deterministic_algorithms"] = bool(torch.are_deterministic_algorithms_enabled())
        except Exception:
            pass
        try:
            t["cudnn_deterministic"] = bool(torch.backends.cudnn.deterministic)
        except Exception:
            pass
        report["torch"] = t
    return report
