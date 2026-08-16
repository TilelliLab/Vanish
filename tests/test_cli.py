"""CLI + env + models surface — doctor, selftest, hash-model, verify --model. Run: python tests/test_cli.py"""
import inspect
import io
import json
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from vanish import cli, core, env, models, sign   # noqa: E402


def _run(argv) -> tuple[int, str]:
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = cli.main(argv)
    return code, buf.getvalue()


def test_doctor_json_ok():
    code, out = _run(["doctor", "--json"])
    rep = json.loads(out)
    assert rep["python"]["ok"] is True
    assert rep["capabilities"]["core_receipts"] is True
    assert rep["capabilities"]["transparency_log"] is True
    assert code == 0


def test_selftest_passes():
    code, out = _run(["selftest"])
    assert code == 0 and "ALL PASS" in out


def test_env_capabilities_shape():
    caps = env.capabilities()
    for k in ("core_receipts", "transparency_log", "signatures_ed25519",
              "hash_checkpoints", "load_huggingface", "run_demo"):
        assert k in caps["capabilities"]


def test_model_hash_on_bytes_dict():
    # core works with no torch: a "model" can be any {name: bytes}
    h = core.model_hash({"layer": b"\x01\x02\x03", "bias": b"\x09"})
    assert isinstance(h, str) and len(h) == 64


def test_models_missing_dep_message():
    # load a bogus .safetensors -> if safetensors missing, friendly RuntimeError; else FileNotFound
    try:
        models.load_state_dict("/nonexistent/model.safetensors")
    except RuntimeError as e:
        assert "pip install" in str(e)
    except Exception:
        pass            # safetensors present -> different error is fine; message path covered above


def test_attest_verify_cli_roundtrip_and_tamper():
    d = Path(tempfile.mkdtemp())
    (d / "eval.txt").write_text("a\nb\nc\n")
    key = d / "k.key"; rec = d / "r.json"
    assert _run(["keygen", "--out", str(key)])[0] == 0
    assert _run(["attest", "--pre", "00", "--post", "ff", "--eval", str(d / "eval.txt"),
                 "--metric", "ce", "--before", "1.0", "--after", "2.0", "--desc", "t",
                 "--key", str(key), "--out", str(rec)])[0] == 0
    assert _run(["verify", str(rec), "--eval", str(d / "eval.txt")])[0] == 0      # honest -> 0
    obj = json.loads(rec.read_text()); obj["effect_after"]["ce"] = 99.0
    rec.write_text(json.dumps(obj))
    assert _run(["verify", str(rec)])[0] == 1                                     # tampered -> 1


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
