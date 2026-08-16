"""Challenge eval sets — partial defence against the *adequacy* gap.

A Vanish receipt over a weak/cherry-picked eval set still verifies (it attests reproducibility, not
sufficiency). One practical mitigation: let an independent **challenger** supply the eval set the
issuer must measure on, so the issuer demonstrably did NOT pick it.

A `Challenge` is the challenger's Ed25519 signature over `eval_set_hash(items[, salt])`. The issuer
measures the effect on exactly those items and embeds the challenge in `protocol["challenge"]`. A
verifier then confirms (a) the challenger's signature, and (b) that the receipt's committed
`eval_set_hash` equals the challenge's — i.e. the measured set is the third party's, not the
issuer's choice. Combine with several independent challengers for stronger adequacy.

Honest bound: this shifts *who chooses* the eval set; it does not certify the set is *representative*
in any absolute sense (a colluding or naive challenger can still pick a weak set). It narrows the
adequacy gap of §5; it does not close it. Pure stdlib; Ed25519 via vanish.sign.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from vanish.core import eval_set_hash


@dataclass
class Challenge:
    challenger_pubkey: str        # hex Ed25519 public key of the independent challenger
    eval_set_hash: str            # eval_set_hash(items[, salt]) the issuer must measure on
    signature: str                # challenger's Ed25519 signature over bytes.fromhex(eval_set_hash)

    def to_dict(self) -> dict:
        return {"challenger_pubkey": self.challenger_pubkey,
                "eval_set_hash": self.eval_set_hash, "signature": self.signature}

    @staticmethod
    def from_dict(d: dict) -> "Challenge":
        return Challenge(d["challenger_pubkey"], d["eval_set_hash"], d["signature"])


def make_challenge(eval_items, challenger_signer: tuple, salt: Optional[str] = None) -> Challenge:
    """Challenger commits to an eval set: sign its (optionally salted) hash.
    `challenger_signer` = (sk_hex, pk_hex)."""
    from vanish import sign as _sign
    esh = eval_set_hash(eval_items, salt)
    sig = _sign.sign(challenger_signer[0], bytes.fromhex(esh))
    return Challenge(challenger_pubkey=challenger_signer[1], eval_set_hash=esh, signature=sig)


def verify_challenge(challenge, eval_items=None, salt: Optional[str] = None) -> bool:
    """The challenger really signed this eval-set hash (and, if `eval_items` given, those items
    actually hash to it)."""
    c = challenge if isinstance(challenge, Challenge) else Challenge.from_dict(challenge)
    from vanish import sign as _sign
    if not _sign.verify(c.challenger_pubkey, bytes.fromhex(c.eval_set_hash), c.signature):
        return False
    if eval_items is not None and eval_set_hash(eval_items, salt) != c.eval_set_hash:
        return False
    return True


def receipt_honours_challenge(receipt, challenge) -> bool:
    """True iff the receipt was measured on the challenger's set: the challenge signature is valid
    AND the receipt's committed eval_set_hash equals the challenge's. (Run the normal receipt
    verification separately for commitment/signature/effect.)"""
    c = challenge if isinstance(challenge, Challenge) else Challenge.from_dict(challenge)
    return verify_challenge(c) and receipt.eval_set_hash == c.eval_set_hash


def bind_challenge(protocol: Optional[dict], challenge) -> dict:
    """Embed a challenge into a receipt `protocol` dict (returns a new dict)."""
    c = challenge if isinstance(challenge, Challenge) else Challenge.from_dict(challenge)
    out = dict(protocol or {})
    out["challenge"] = c.to_dict()
    return out
