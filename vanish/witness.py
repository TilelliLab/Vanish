"""Witness co-signing — defence against a forking / equivocating log operator.

A single-operator transparency log can mount a **split-view** attack: sign two *different* tree
heads for the same size and show them to different parties, so each party believes a different
history. RFC 6962's answer is gossip + witnesses: independent parties that

  (a) verify the operator's STH signature,
  (b) verify the new head is **consistent** (append-only) with the last head the witness cosigned,
  (c) **refuse** to cosign a second, conflicting head at a size they have already seen.

A fork then cannot collect an honest witness's cosignature on both branches. Any verifier that
requires >=K independent witness cosignatures on the STH it trusts detects the equivocation: the
other branch simply has no honest cosignature.

This adds *detection*, not prevention — it makes equivocation **observable and non-repudiable**,
which is exactly the property the "neutral log" needs. Pure stdlib; Ed25519 via vanish.sign.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Optional

from vanish.log import STH, verify_consistency, verify_sth


class EquivocationError(Exception):
    """Raised when a witness is asked to cosign a head that conflicts with what it has seen."""


def sth_signing_bytes(size: int, root_hex: str) -> bytes:
    """Witness cosignature payload: binds BOTH size and root (the operator's own STH signature
    covers only the root, so the witness pins the pair to make split-view non-repudiable)."""
    return hashlib.sha256(b"vanish-witness-sth\x00"
                          + size.to_bytes(8, "big") + bytes.fromhex(root_hex)).digest()


@dataclass
class Witness:
    """An independent monitor that cosigns STHs only while the log stays append-only and fork-free.

    `key` = (sk_hex, pk_hex). Holds the last (size, root) it cosigned; pass a consistency proof
    from that size to the new size when the log has grown."""
    key: tuple
    last_size: int = 0
    last_root: Optional[str] = None

    @property
    def pubkey(self) -> str:
        return self.key[1]

    def cosign(self, sth: STH, consistency_proof: Optional[list] = None) -> str:
        """Check the head against everything this witness knows, then return a cosignature.
        Raises EquivocationError (and does NOT advance state) if the head conflicts."""
        # (a) operator signature, when present, must verify.
        if verify_sth(sth) is False:
            raise EquivocationError("operator STH signature does not verify")

        # (b)/(c) reconcile against the last head this witness cosigned.
        if self.last_root is not None:
            if sth.size < self.last_size:
                raise EquivocationError(
                    f"STH size went backwards ({sth.size} < {self.last_size})")
            if sth.size == self.last_size:
                if sth.root != self.last_root:
                    raise EquivocationError(
                        "FORK: different root at a size already cosigned (split-view)")
                # identical head re-presented: fine, cosign again idempotently.
            else:
                proof = list(consistency_proof or [])
                if not verify_consistency(self.last_size, sth.size,
                                          bytes.fromhex(self.last_root),
                                          bytes.fromhex(sth.root), proof):
                    raise EquivocationError(
                        "new head is not append-only vs the last cosigned head")

        self.last_size, self.last_root = sth.size, sth.root
        from vanish import sign as _sign
        return _sign.sign(self.key[0], sth_signing_bytes(sth.size, sth.root))


def verify_witness_cosignature(sth: STH, witness_pubkey: str, witness_sig: str) -> bool:
    """A verifier checks that `witness_pubkey` cosigned exactly this (size, root)."""
    from vanish import sign as _sign
    return _sign.verify(witness_pubkey, sth_signing_bytes(sth.size, sth.root), witness_sig)
