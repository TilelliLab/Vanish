"""Model loading + hashing helpers (optional — needs torch/safetensors/transformers).

Vanish is method- and framework-agnostic: a "model" is anything you can turn into a deterministic
byte view and measure a metric on. In practice that's **any PyTorch state_dict**, which covers
essentially every modern model:

  - HuggingFace causal LMs / encoders: GPT-2, Llama, Mistral, Qwen, Gemma, Phi, Falcon, BERT, T5 ...
  - Raw PyTorch checkpoints: `.pt`, `.bin`
  - `.safetensors` checkpoints
  - HuggingFace model directories or hub names (needs `transformers`)

For non-PyTorch artifacts you can still attest: pass `{name: bytes}` dicts to
`vanish.core.model_hash` directly (e.g. a deleted DB table dump, a JSON snapshot).

These helpers are import-guarded so `import vanish` never requires torch.
"""
from __future__ import annotations

import sys
from pathlib import Path

from vanish.core import model_hash


def _need(mod: str):
    try:
        return __import__(mod)
    except ImportError as e:
        raise RuntimeError(
            f"'{mod}' is required for this operation but is not installed.\n"
            f"Install model support with:  pip install 'vanish[model]'   (or [hf] for HuggingFace)"
        ) from e


def load_state_dict(source: str) -> dict:
    """Load a model's parameter dict from a path or HuggingFace name.

    Dispatch by what `source` is:
      *.safetensors           -> safetensors load
      *.pt / *.bin / *.pth    -> torch.load (weights_only=True)
      a directory             -> HF from_pretrained(dir)   (or a single safetensors/bin inside)
      otherwise               -> HF hub name via transformers
    Returns a plain {name: tensor} dict suitable for vanish.core.model_hash.
    """
    p = Path(source)
    if p.suffix == ".safetensors":
        st = _need("safetensors")
        from safetensors.torch import load_file
        return dict(load_file(str(p)))
    if p.suffix in (".pt", ".bin", ".pth"):
        torch = _need("torch")
        obj = torch.load(str(p), map_location="cpu", weights_only=True)
        return obj.get("state_dict", obj) if isinstance(obj, dict) else obj
    # directory or hub name -> transformers
    _need("torch"); _need("transformers")
    from transformers import AutoModel
    model = AutoModel.from_pretrained(source)
    return model.state_dict()


def hash_model(source: str) -> str:
    """One-shot: load `source` and return its vanish model hash (sha256 over the state_dict)."""
    return model_hash(load_state_dict(source))
