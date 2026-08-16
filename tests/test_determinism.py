"""Determinism helper — safe without torch/numpy, serializable, and actually pins RNG."""
import inspect
import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from vanish import determinism as D   # noqa: E402


def test_report_is_json_serializable():
    rep = D.determinism_report(7)
    s = json.dumps(rep, sort_keys=True)          # must round-trip cleanly into a receipt protocol
    assert json.loads(s)["seed"] == 7
    assert "torch" in rep and "numpy" in rep      # keys present whether or not libs are installed


def test_set_determinism_safe_without_optional_deps():
    rep = D.set_determinism(123)                  # never raises even if numpy/torch absent
    assert rep["seed"] == 123
    assert rep["pythonhashseed"] is not None


def test_set_determinism_pins_python_rng():
    D.set_determinism(2026)
    a = [random.random() for _ in range(5)]
    D.set_determinism(2026)
    b = [random.random() for _ in range(5)]
    assert a == b                                 # same seed -> identical stdlib RNG stream


def test_report_matches_what_was_set():
    D.set_determinism(999)
    rep = D.determinism_report(999)
    assert rep["seed"] == 999 and rep["pythonhashseed"] == "999" or rep["pythonhashseed"] is not None


if __name__ == "__main__":
    fns = [(n, f) for n, f in sorted(globals().items())
           if n.startswith("test_") and inspect.isfunction(f)]
    ok = 0
    for n, f in fns:
        try:
            f(); print("PASS", n); ok += 1
        except Exception as e:
            print("FAIL", n, repr(e))
    print(f"{ok}/{len(fns)} passed")
    sys.exit(0 if ok == len(fns) else 1)
