"""Vanish CLI — issue, verify, and log verifiable unlearning/deletion receipts.

    vanish keygen --out issuer.key
    vanish attest --pre <hash> --post <hash> --eval eval.txt \
        --metric forget_ce --before 4.6387 --after 5.1477 \
        --desc "GA-unlearn clinical" --key issuer.key --out receipt.json
    vanish verify receipt.json [--eval eval.txt]
    vanish log-append receipt.json --log log.jsonl --key log.key
    vanish log-prove --log log.jsonl --index 0
    vanish log-verify-inclusion --log log.jsonl --index 0
    vanish log-verify-consistency --log log.jsonl --old M [--new N]

Pure stdlib. `--eval` is a UTF-8 text file, one eval item per line. Model hashes are taken as
given here (compute them with vanish.core.model_hash in your training pipeline).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from vanish import core, log as L, sign   # noqa: E402


def _read_eval(path):
    return [ln for ln in Path(path).read_text().splitlines() if ln.strip()] if path else None


def _load_key(path):
    d = json.loads(Path(path).read_text())
    return d["sk"], d["pk"]


def cmd_keygen(a):
    sk, pk = sign.keygen()
    Path(a.out).write_text(json.dumps({"sk": sk, "pk": pk}))
    print(f"wrote {a.out}  pubkey={pk}")
    return 0


def cmd_attest(a):
    eval_items = _read_eval(a.eval)
    if eval_items is None:
        print("error: --eval file is required (one eval item per line)", file=sys.stderr); return 2
    signer = _load_key(a.key) if a.key else None
    r = core.attest(descriptor=a.desc, metric=a.metric, pre_model_hash=a.pre, post_model_hash=a.post,
                    eval_items=eval_items,
                    effect_before={a.metric: a.before}, effect_after={a.metric: a.after},
                    protocol={"seed": a.seed} if a.seed is not None else {}, signer=signer)
    Path(a.out).write_text(r.to_json())
    print(f"wrote {a.out}  commitment={r.commitment[:16]}..  "
          f"{a.metric} Δ={r.deltas[a.metric]:+.4f}  signed={bool(signer)}")
    return 0


def cmd_verify(a):
    r = core.Receipt.from_json(Path(a.receipt).read_text())
    eval_items = _read_eval(a.eval)
    post_state = None
    if a.model:                                          # pin a real checkpoint's hash
        from vanish import models
        post_state = models.load_state_dict(a.model)
    # CLI verify checks commitment, signature, eval-set pinning, and (with --model) model pinning.
    # Full effect reproduction needs your metric fn in-pipeline.
    v = core.verify(r, post_model_state=post_state, eval_items=eval_items)
    print(json.dumps({k: v[k] for k in ("commitment_ok", "signature_ok", "model_pinned_ok",
                                         "evalset_pinned_ok", "ok", "reasons")}, indent=2))
    if v["effect_reproduced_ok"] is None:
        print("note: effect not recomputed here. CLI confirms integrity/signature/model+eval-set "
              "pinning; reproduce the measured numbers with your metric fn.")
    return 0 if v["ok"] else 1


def cmd_doctor(a):
    from vanish import env
    rep = env.capabilities()
    if a.json:
        print(json.dumps(rep, indent=2)); return 0 if rep["python"]["ok"] else 1
    py = rep["python"]
    tick = lambda b: "\033[32m✔\033[0m" if b else "\033[31m✗\033[0m"
    print("Vanish doctor — environment checkup\n" + "-" * 40)
    print(f"{tick(py['ok'])} Python {py['version']}  (need >= 3.9)   {py['executable']}")
    print(f"{tick(rep['vanish_importable'])} vanish importable")
    print("\nCapabilities:")
    labels = {"core_receipts": "issue/verify receipts (stdlib only)",
              "transparency_log": "append-only transparency log",
              "signatures_ed25519": "Ed25519 signatures",
              "hash_checkpoints": "hash real PyTorch/safetensors checkpoints",
              "load_huggingface": "load HuggingFace models by name/dir",
              "run_demo": "run the end-to-end GPT-2 demo"}
    for k, lbl in labels.items():
        print(f"  {tick(rep['capabilities'][k])} {lbl}")
    if rep["missing"]:
        print("\nOptional — install to unlock more:")
        seen = set()
        for mod, (extra, unlocks) in rep["missing"].items():
            if extra in seen:
                continue
            seen.add(extra)
            print(f"  pip install 'vanish[{extra}]'   -> {unlocks}")
    print("\nNext:  vanish selftest   (prove it works in 1 second)")
    return 0 if py["ok"] and rep["vanish_importable"] else 1


def cmd_hash_model(a):
    from vanish import models
    print(models.hash_model(a.source))
    return 0


def cmd_selftest(a):
    """In-process attest -> verify -> log roundtrip + tamper rejection. Zero deps, ~instant."""
    import tempfile
    m0 = {"w": (5).to_bytes(4, "big")}
    m1 = {"w": (9).to_bytes(4, "big")}
    evals = ["forget a", "forget b", "retain c"]
    metric = lambda st, it: {"x": float(len(it)) + int.from_bytes(st["w"], "big")}
    issuer = sign.keygen(bytes(range(32)))
    r = core.attest("selftest", "x", core.model_hash(m0), core.model_hash(m1), evals,
                    metric(m0, evals), metric(m1, evals), signer=issuer)
    honest = core.verify(r, post_model_state=m1, eval_items=evals, recompute_fn=metric,
                         require_signature=True)
    lied = core.Receipt.from_json(r.to_json()); lied.effect_after = {"x": 999.0}
    lied.commitment = core._sha(json.dumps(lied.body(), sort_keys=True).encode())
    rej = core.verify(lied, post_model_state=m1, eval_items=evals, recompute_fn=metric)
    log = L.TransparencyLog(str(Path(tempfile.mkdtemp()) / "l.jsonl"), log_key=issuer)
    i0, _ = log.append_receipt(r); i1, sth = log.append_receipt(r)
    inc = [bytes.fromhex(h) for h in log.inclusion_proof(i0)]
    inc_ok = L.verify_inclusion(log.leaf_hash(i0), i0, log.size, inc, log.root())
    cons = [bytes.fromhex(h) for h in log.consistency_proof(1, 2)]
    cons_ok = L.verify_consistency(1, 2, log.root(1), log.root(2), cons)
    checks = {"honest_verify": honest["ok"], "signature": honest["signature_ok"],
              "effect_reproduced": honest["effect_reproduced_ok"], "lie_rejected": not rej["ok"],
              "log_inclusion": inc_ok, "log_consistency": cons_ok, "sth_signed": L.verify_sth(sth)}
    ok = all(checks.values())
    for k, v in checks.items():
        print(f"  {'PASS' if v else 'FAIL'}  {k}")
    print(f"\nselftest: {'ALL PASS — Vanish is working' if ok else 'FAILED'}")
    return 0 if ok else 1


def cmd_log_append(a):
    r = core.Receipt.from_json(Path(a.receipt).read_text())
    log = L.TransparencyLog(a.log, log_key=_load_key(a.key) if a.key else None)
    idx, sth = log.append_receipt(r)
    print(json.dumps({"index": idx, "sth": sth.to_dict(),
                      "inclusion_proof": log.inclusion_proof(idx)}, indent=2))
    return 0


def cmd_log_prove(a):
    log = L.TransparencyLog(a.log)
    print(json.dumps({"index": a.index, "size": log.size, "root": log.root().hex(),
                      "leaf_hash": log.leaf_hash(a.index).hex(),
                      "inclusion_proof": log.inclusion_proof(a.index)}, indent=2))
    return 0


def cmd_log_verify_inclusion(a):
    log = L.TransparencyLog(a.log)
    proof = [bytes.fromhex(h) for h in log.inclusion_proof(a.index)]
    ok = L.verify_inclusion(log.leaf_hash(a.index), a.index, log.size, proof, log.root())
    print(f"inclusion of entry {a.index} in log size {log.size}: {'VERIFIED' if ok else 'FAILED'}")
    return 0 if ok else 1


def cmd_log_verify_consistency(a):
    log = L.TransparencyLog(a.log)
    new = a.new if a.new is not None else log.size
    proof = [bytes.fromhex(h) for h in log.consistency_proof(a.old, new)]
    ok = L.verify_consistency(a.old, new, log.root(a.old), log.root(new), proof)
    print(f"append-only consistency {a.old}->{new}: {'VERIFIED' if ok else 'FAILED'}")
    return 0 if ok else 1


def _http(url, data=None):
    """Tiny stdlib HTTP JSON client. data=dict -> POST json; else GET. Returns (status, json)."""
    import urllib.error
    import urllib.request
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body,
                                 headers={"Content-Type": "application/json"} if body else {},
                                 method="POST" if body else "GET")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")


def cmd_serve(a):
    from vanish import server
    log_key = _load_key(a.key) if a.key else None
    return server.serve(a.log, host=a.host, port=a.port, log_key=log_key)


def cmd_log_submit(a):
    r = core.Receipt.from_json(Path(a.receipt).read_text())
    status, resp = _http(a.url.rstrip("/") + "/receipts", data=json.loads(r.to_json()))
    if status != 201:
        print(f"submit failed ({status}): {resp}"); return 1
    # CLIENT-SIDE verify the inclusion proof the server returned (don't trust the server)
    idx, sth = resp["index"], resp["sth"]
    proof = [bytes.fromhex(h) for h in resp["inclusion_proof"]]
    leaf = L._lh(bytes.fromhex(r.commitment))              # RFC 6962 leaf hash of our commitment
    ok = L.verify_inclusion(leaf, idx, sth["size"], proof, bytes.fromhex(sth["root"]))
    sth_ok = L.verify_sth(L.STH(**sth))
    print(json.dumps({"index": idx, "sth_size": sth["size"], "root": sth["root"][:16] + "..",
                      "inclusion_verified": ok, "sth_signature_ok": sth_ok}, indent=2))
    return 0 if ok else 1


def cmd_log_get_proof(a):
    status, resp = _http(f"{a.url.rstrip('/')}/proof/inclusion/{a.index}")
    if status != 200:
        print(f"failed ({status}): {resp}"); return 1
    proof = [bytes.fromhex(h) for h in resp["proof"]]
    ok = L.verify_inclusion(bytes.fromhex(resp["leaf_hash"]), resp["index"], resp["size"],
                            proof, bytes.fromhex(resp["root"]))
    print(f"inclusion of entry {a.index} (size {resp['size']}): {'VERIFIED' if ok else 'FAILED'}")
    return 0 if ok else 1


def cmd_log_audit(a):
    """Fetch current STH; if --since <sth.json> given, demand a consistency proof from that older
    head and verify the log is append-only (no history rewrite) since you last checked."""
    status, cur = _http(a.url.rstrip("/") + "/sth")
    if status != 200:
        print(f"failed to get STH ({status}): {cur}"); return 1
    sth_ok = L.verify_sth(L.STH(**cur))
    out = {"size": cur["size"], "root": cur["root"][:16] + "..", "sth_signature_ok": sth_ok}
    rc = 0
    if a.since:
        old = json.loads(Path(a.since).read_text())
        st, pr = _http(f"{a.url.rstrip('/')}/proof/consistency?old={old['size']}&new={cur['size']}")
        if st == 200:
            cons = [bytes.fromhex(h) for h in pr["proof"]]
            append_only = L.verify_consistency(old["size"], cur["size"],
                                               bytes.fromhex(old["root"]), bytes.fromhex(cur["root"]), cons)
            out["append_only_since_last"] = append_only
            rc = 0 if (append_only and sth_ok) else 1
        else:
            out["consistency_error"] = pr; rc = 1
    if a.save:
        Path(a.save).write_text(json.dumps(cur))
        out["saved_sth"] = a.save
    print(json.dumps(out, indent=2))
    return rc


def build_parser():
    p = argparse.ArgumentParser(prog="vanish", description="Verifiable unlearning/deletion receipts.")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("keygen"); s.add_argument("--out", required=True); s.set_defaults(fn=cmd_keygen)

    s = sub.add_parser("attest")
    for name in ("pre", "post", "metric", "desc"):
        s.add_argument(f"--{name}", required=True)
    s.add_argument("--eval", required=True)
    s.add_argument("--before", type=float, required=True)
    s.add_argument("--after", type=float, required=True)
    s.add_argument("--seed", type=int, default=None)
    s.add_argument("--key", default=None)
    s.add_argument("--out", required=True); s.set_defaults(fn=cmd_attest)

    s = sub.add_parser("verify"); s.add_argument("receipt"); s.add_argument("--eval", default=None)
    s.add_argument("--model", default=None, help="checkpoint/HF name to pin against post_model_hash")
    s.set_defaults(fn=cmd_verify)

    s = sub.add_parser("doctor", help="environment / capability checkup")
    s.add_argument("--json", action="store_true"); s.set_defaults(fn=cmd_doctor)

    s = sub.add_parser("hash-model", help="compute a model hash from a checkpoint/HF name")
    s.add_argument("source"); s.set_defaults(fn=cmd_hash_model)

    s = sub.add_parser("selftest", help="prove the install works (in-process, zero deps)")
    s.set_defaults(fn=cmd_selftest)

    # ---- transparency-log service + client ----------------------------------------------
    s = sub.add_parser("serve", help="run the HTTP transparency-log service")
    s.add_argument("--log", required=True); s.add_argument("--key", default=None)
    s.add_argument("--host", default="127.0.0.1"); s.add_argument("--port", type=int, default=8088)
    s.set_defaults(fn=cmd_serve)

    s = sub.add_parser("log-submit", help="submit a receipt to a log server + verify inclusion")
    s.add_argument("url"); s.add_argument("receipt"); s.set_defaults(fn=cmd_log_submit)

    s = sub.add_parser("log-get-proof", help="fetch + verify an inclusion proof from a log server")
    s.add_argument("url"); s.add_argument("--index", type=int, required=True)
    s.set_defaults(fn=cmd_log_get_proof)

    s = sub.add_parser("log-audit", help="verify a log server's STH (+ append-only since --since)")
    s.add_argument("url"); s.add_argument("--since", default=None, help="saved STH json to check against")
    s.add_argument("--save", default=None, help="save the current STH to this file")
    s.set_defaults(fn=cmd_log_audit)

    s = sub.add_parser("log-append"); s.add_argument("receipt")
    s.add_argument("--log", required=True); s.add_argument("--key", default=None)
    s.set_defaults(fn=cmd_log_append)

    s = sub.add_parser("log-prove"); s.add_argument("--log", required=True)
    s.add_argument("--index", type=int, required=True); s.set_defaults(fn=cmd_log_prove)

    s = sub.add_parser("log-verify-inclusion"); s.add_argument("--log", required=True)
    s.add_argument("--index", type=int, required=True); s.set_defaults(fn=cmd_log_verify_inclusion)

    s = sub.add_parser("log-verify-consistency"); s.add_argument("--log", required=True)
    s.add_argument("--old", type=int, required=True); s.add_argument("--new", type=int, default=None)
    s.set_defaults(fn=cmd_log_verify_consistency)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
