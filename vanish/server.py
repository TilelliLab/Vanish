"""Vanish transparency-log server — a neutral, append-only public log over HTTP (stdlib only).

This is the durable piece: a service others can submit deletion/unlearning receipts to and audit,
without trusting the operator. It exposes the `vanish.log.TransparencyLog` over a tiny JSON HTTP
API (no web framework — `http.server`).

Endpoints (all JSON):
  GET  /                        -> service info
  GET  /sth                     -> current signed tree head {size, root, pubkey, signature}
  POST /receipts                -> body = a receipt JSON; appends it, returns {index, sth, inclusion_proof}
  GET  /receipts/{i}            -> the i-th receipt
  GET  /proof/inclusion/{i}     -> {leaf_hash, index, size, proof, root}
  GET  /proof/consistency?old=M&new=N  -> {old_root, new_root, proof}

Submitted receipts are verified for self-integrity (commitment + signature) before being logged;
malformed/forged receipts are rejected with 400. The log is append-only and persisted to disk.
"""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from vanish import core
from vanish.log import TransparencyLog


def make_handler(log: TransparencyLog):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        # ---- helpers --------------------------------------------------------------------
        def _send(self, code: int, obj: dict):
            body = json.dumps(obj, indent=2).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):            # quiet by default
            pass

        # ---- routes ---------------------------------------------------------------------
        def do_GET(self):
            u = urlparse(self.path)
            path, qs = u.path, parse_qs(u.query)
            try:
                if path == "/":
                    sth = log.signed_tree_head()
                    return self._send(200, {"service": "vanish-transparency-log", "version": "0.1.0",
                                            "size": log.size, "sth": sth.to_dict(),
                                            "endpoints": ["/sth", "/receipts", "/receipts/{i}",
                                                          "/proof/inclusion/{i}",
                                                          "/proof/consistency?old=&new="]})
                if path == "/sth":
                    return self._send(200, log.signed_tree_head().to_dict())
                if path.startswith("/receipts/"):
                    i = int(path.rsplit("/", 1)[1])
                    if not (0 <= i < log.size):
                        return self._send(404, {"error": "no such entry"})
                    return self._send(200, json.loads(log.entry_json(i)))
                if path.startswith("/proof/inclusion/"):
                    i = int(path.rsplit("/", 1)[1])
                    if not (0 <= i < log.size):
                        return self._send(404, {"error": "no such entry"})
                    return self._send(200, {"index": i, "size": log.size,
                                            "leaf_hash": log.leaf_hash(i).hex(),
                                            "root": log.root().hex(),
                                            "proof": log.inclusion_proof(i)})
                if path == "/proof/consistency":
                    old = int(qs.get("old", ["0"])[0]); new = int(qs.get("new", [str(log.size)])[0])
                    if not (0 < old <= new <= log.size):
                        return self._send(400, {"error": "require 0 < old <= new <= size"})
                    return self._send(200, {"old": old, "new": new, "old_root": log.root(old).hex(),
                                            "new_root": log.root(new).hex(),
                                            "proof": log.consistency_proof(old, new)})
                return self._send(404, {"error": "not found"})
            except (ValueError, KeyError) as e:
                return self._send(400, {"error": str(e)})

        def do_POST(self):
            u = urlparse(self.path)
            if u.path != "/receipts":
                return self._send(404, {"error": "not found"})
            n = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(n).decode("utf-8")
            try:
                receipt = core.Receipt.from_json(raw)
            except Exception as e:
                return self._send(400, {"error": f"invalid receipt json: {e}"})
            # reject self-inconsistent / forged receipts before logging
            v = core.verify(receipt)
            if not v["commitment_ok"] or v["signature_ok"] is False:
                return self._send(400, {"error": "receipt failed integrity/signature check",
                                        "reasons": v["reasons"]})
            index, sth = log.append_receipt(receipt, payload_json=raw)
            return self._send(201, {"index": index, "sth": sth.to_dict(),
                                    "inclusion_proof": log.inclusion_proof(index)})
    return Handler


def serve(log_path: str, host: str = "127.0.0.1", port: int = 8088, log_key=None):
    log = TransparencyLog(log_path, log_key=log_key)
    httpd = ThreadingHTTPServer((host, port), make_handler(log))
    print(f"[vanish] transparency log serving http://{host}:{port}  (log={log_path}, size={log.size})",
          flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[vanish] shutting down", flush=True)
    finally:
        httpd.server_close()
    return 0
