"""Vanish transparency log — append-only Merkle log of receipts (RFC 6962 / Certificate-
Transparency style).

This is the part of Vanish that is meant to be *durable*: a neutral, append-only public log.
Anyone who issues a deletion/unlearning receipt appends its commitment here; anyone auditing can
demand:
  - an INCLUSION proof: "receipt X is the i-th entry under signed tree head STH" (the issuer can't
    later deny having logged it), and
  - a CONSISTENCY proof: "the log of size m is a prefix of the log of size n" (the operator can't
    rewrite or delete history — the append-only guarantee).
A signed tree head (STH) = (size, root) optionally signed by the log's Ed25519 key, so a monitor
can gossip STHs and detect a forked/equivocating log.

Hashing follows RFC 6962: leaf = H(0x00 || entry), node = H(0x01 || left || right). Pure stdlib.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


def _lh(entry: bytes) -> bytes:        # RFC 6962 leaf hash
    return hashlib.sha256(b"\x00" + entry).digest()


def _nh(left: bytes, right: bytes) -> bytes:    # RFC 6962 node hash
    return hashlib.sha256(b"\x01" + left + right).digest()


def _root(leaves: list[bytes]) -> bytes:
    """Merkle Tree Hash (RFC 6962 §2.1): split at the largest power of two < n."""
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaves[0]
    k = 1 << (n - 1).bit_length() - 1          # largest power of two strictly < n
    return _nh(_root(leaves[:k]), _root(leaves[k:]))


def _inclusion(leaves: list[bytes], i: int) -> list[bytes]:
    """RFC 6962 §2.1.1 audit path for leaf i within leaves."""
    n = len(leaves)
    if n <= 1:
        return []
    k = 1 << (n - 1).bit_length() - 1
    if i < k:
        return _inclusion(leaves[:k], i) + [_root(leaves[k:])]
    return _inclusion(leaves[k:], i - k) + [_root(leaves[:k])]


def _consistency(leaves: list[bytes], m: int, n: int) -> list[bytes]:
    """RFC 6962 §2.1.2 consistency proof between tree sizes m (<= n) and n."""
    return _consist_sub(leaves[:n], m, True)


def _consist_sub(leaves: list[bytes], m: int, full: bool) -> list[bytes]:
    n = len(leaves)
    if m == n:
        return [] if full else [_root(leaves)]
    k = 1 << (n - 1).bit_length() - 1
    if m <= k:
        return _consist_sub(leaves[:k], m, full) + [_root(leaves[k:])]
    return _consist_sub(leaves[k:], m - k, False) + [_root(leaves[:k])]


# ---- proof verification (no access to the whole log) -----------------------------------
def verify_inclusion(leaf_hash: bytes, index: int, size: int, proof: list[bytes],
                     root: bytes) -> bool:
    if index >= size:
        return False
    fn, sn = index, size - 1
    h = leaf_hash
    for sib in proof:
        if sn == 0:
            return False
        if fn % 2 == 1 or fn == sn:
            h = _nh(sib, h)
            if not (fn % 2):
                while fn % 2 == 0 and sn != 0:
                    fn >>= 1; sn >>= 1
        else:
            h = _nh(h, sib)
        fn >>= 1; sn >>= 1
    return sn == 0 and h == root


def verify_consistency(first_size: int, second_size: int, first_root: bytes, second_root: bytes,
                       proof: list[bytes]) -> bool:
    """RFC 6962 §2.1.2 verification algorithm."""
    if first_size == 0:
        return True
    if first_size == second_size:
        return first_root == second_root and proof == []
    if first_size > second_size:
        return False
    p = list(proof)
    if first_size & (first_size - 1) == 0:        # first_size is a power of two
        p = [first_root] + p
    fn, sn = first_size - 1, second_size - 1
    while fn % 2 == 1:
        fn >>= 1; sn >>= 1
    if not p:
        return False
    fr = sr = p[0]
    for c in p[1:]:
        if sn == 0:
            return False
        if fn % 2 == 1 or fn == sn:
            fr = _nh(c, fr)
            sr = _nh(c, sr)
            while fn % 2 == 0 and fn != 0:
                fn >>= 1; sn >>= 1
        else:
            sr = _nh(sr, c)
        fn >>= 1; sn >>= 1
    return sn == 0 and fr == first_root and sr == second_root


@dataclass
class STH:
    """Signed Tree Head."""
    size: int
    root: str            # hex
    pubkey: Optional[str] = None
    signature: Optional[str] = None

    def to_dict(self) -> dict:
        return {"size": self.size, "root": self.root, "pubkey": self.pubkey,
                "signature": self.signature}


class TransparencyLog:
    """Append-only Merkle log persisted as a JSONL file of entry payloads (one per line)."""

    def __init__(self, path: str, log_key: Optional[tuple] = None):
        self.path = Path(path)
        self.log_key = log_key                       # (sk_hex, pk_hex) to sign STHs, or None
        self._entries: list[bytes] = []
        self._payloads: list[Optional[str]] = []     # full receipt JSON per entry, if provided
        if self.path.exists():
            for line in self.path.read_text().splitlines():
                if line.strip():
                    rec = json.loads(line)
                    self._entries.append(bytes.fromhex(rec["entry"]))
                    self._payloads.append(rec.get("payload"))

    # ---- mutation -----------------------------------------------------------------------
    def append(self, entry: bytes, payload: Optional[str] = None) -> tuple[int, STH]:
        """Append an entry (e.g. a receipt commitment's bytes), optionally with the full receipt
        JSON `payload`. Returns (index, new STH)."""
        index = len(self._entries)
        self._entries.append(entry)
        self._payloads.append(payload)
        with self.path.open("a") as f:
            f.write(json.dumps({"entry": entry.hex(), "payload": payload}) + "\n")
        return index, self.signed_tree_head()

    def append_receipt(self, receipt, payload_json: Optional[str] = None) -> tuple[int, STH]:
        """Append a receipt: leaf = its commitment; payload = its full JSON (so the log can serve
        the receipt back). `payload_json` lets a server store the exact submitted bytes."""
        return self.append(bytes.fromhex(receipt.commitment), payload_json or receipt.to_json())

    def entry_json(self, index: int) -> str:
        """The full receipt JSON stored at `index` (or '{}' if only a bare entry was appended)."""
        return self._payloads[index] or "{}"

    # ---- heads / proofs -----------------------------------------------------------------
    @property
    def size(self) -> int:
        return len(self._entries)

    def root(self, size: Optional[int] = None) -> bytes:
        size = self.size if size is None else size
        return _root([_lh(e) for e in self._entries[:size]])

    def signed_tree_head(self) -> STH:
        root_hex = self.root().hex()
        sth = STH(size=self.size, root=root_hex)
        if self.log_key is not None:
            from vanish import sign as _sign
            sth.pubkey = self.log_key[1]
            sth.signature = _sign.sign(self.log_key[0], bytes.fromhex(root_hex))
        return sth

    def inclusion_proof(self, index: int) -> list[str]:
        return [h.hex() for h in _inclusion([_lh(e) for e in self._entries], index)]

    def consistency_proof(self, first_size: int, second_size: Optional[int] = None) -> list[str]:
        second_size = self.size if second_size is None else second_size
        return [h.hex() for h in _consistency([_lh(e) for e in self._entries], first_size, second_size)]

    def leaf_hash(self, index: int) -> bytes:
        return _lh(self._entries[index])


# ---- STH signature check (for monitors) ------------------------------------------------
def verify_sth(sth: STH) -> Optional[bool]:
    if sth.signature is None or sth.pubkey is None:
        return None
    from vanish import sign as _sign
    return _sign.verify(sth.pubkey, bytes.fromhex(sth.root), sth.signature)
