"""Vanish transparency-log HTTP server — live submit + proofs + tamper rejection. Run: python tests/test_server.py"""
import inspect
import json
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from vanish import core, log as L, server, sign   # noqa: E402

PORT = 8231


def _start():
    d = Path(tempfile.mkdtemp())
    tlog = L.TransparencyLog(str(d / "log.jsonl"), log_key=sign.keygen(bytes(range(32))))
    httpd = ThreadingHTTPServer(("127.0.0.1", PORT), server.make_handler(tlog))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    time.sleep(0.15)
    return httpd


def _get(path):
    with urllib.request.urlopen(f"http://127.0.0.1:{PORT}{path}", timeout=10) as r:
        return r.status, json.loads(r.read())


def _post(path, obj):
    import urllib.error
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}",
                                 data=json.dumps(obj).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def _receipt(tag="x"):
    issuer = sign.keygen(bytes(range(32)))
    return core.attest(f"unlearn {tag}", "ce", core.model_hash({"w": b"0"}),
                       core.model_hash({"w": b"1"}), ["a", "b"],
                       {"ce": 1.0}, {"ce": 2.0}, signer=issuer)


def test_server_end_to_end():
    httpd = _start()
    try:
        # submit two receipts
        s1, r1 = _post("/receipts", json.loads(_receipt("one").to_json()))
        s2, r2 = _post("/receipts", json.loads(_receipt("two").to_json()))
        assert s1 == 201 and s2 == 201 and r1["index"] == 0 and r2["index"] == 1

        # client-side verify the inclusion proof the server returned
        rec0 = _receipt("one")            # same deterministic content -> same commitment
        leaf = L._lh(bytes.fromhex(rec0.commitment))
        proof = [bytes.fromhex(h) for h in r1["inclusion_proof"]]
        assert L.verify_inclusion(leaf, 0, r1["sth"]["size"], proof, bytes.fromhex(r1["sth"]["root"]))

        # STH is signed and verifies
        _, sth = _get("/sth")
        assert L.verify_sth(L.STH(**sth)) is True and sth["size"] == 2

        # inclusion proof endpoint verifies
        _, p = _get("/proof/inclusion/0")
        pr = [bytes.fromhex(h) for h in p["proof"]]
        assert L.verify_inclusion(bytes.fromhex(p["leaf_hash"]), 0, p["size"], pr, bytes.fromhex(p["root"]))

        # consistency 1->2 verifies (append-only)
        _, c = _get("/proof/consistency?old=1&new=2")
        cp = [bytes.fromhex(h) for h in c["proof"]]
        assert L.verify_consistency(1, 2, bytes.fromhex(c["old_root"]), bytes.fromhex(c["new_root"]), cp)

        # server returns the stored receipt
        _, got = _get("/receipts/0")
        assert got["commitment"] == rec0.commitment
    finally:
        httpd.shutdown(); httpd.server_close()


def test_server_rejects_forged_receipt():
    httpd = _start()
    try:
        r = _receipt("evil")
        bad = json.loads(r.to_json()); bad["effect_after"] = {"ce": 999.0}   # break commitment
        status, resp = _post("/receipts", bad)
        assert status == 400 and "integrity" in json.dumps(resp)
        # forged signature also rejected
        bad2 = json.loads(r.to_json()); bad2["signature"] = "00" * 64
        status2, _ = _post("/receipts", bad2)
        assert status2 == 400
    finally:
        httpd.shutdown(); httpd.server_close()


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
