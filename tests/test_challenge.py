"""Challenge eval sets — a third party picks the eval set so the issuer can't cherry-pick."""
import inspect
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from vanish import core, sign                                     # noqa: E402
from vanish import challenge as C                                 # noqa: E402

CHALLENGE_ITEMS = ["probe: did the model forget X?", "probe: paraphrase of X", "probe: X in context"]


def _issue_on(items, protocol, issuer):
    return core.attest("unlearn X", "heldout_ce", "pre", "post", items,
                       {"forget_ce": 1.0}, {"forget_ce": 3.0}, protocol=protocol, signer=issuer)


def test_issuer_measures_on_challengers_set():
    challenger = sign.keygen(bytes(range(1, 33)))
    issuer = sign.keygen(bytes(range(32)))
    ch = C.make_challenge(CHALLENGE_ITEMS, challenger)
    assert C.verify_challenge(ch, eval_items=CHALLENGE_ITEMS) is True

    receipt = _issue_on(CHALLENGE_ITEMS, C.bind_challenge({"method": "ga"}, ch), issuer)
    assert C.receipt_honours_challenge(receipt, ch) is True          # measured on the third party's set
    assert receipt.protocol["challenge"]["challenger_pubkey"] == challenger[1]


def test_issuer_swapping_to_own_eval_set_is_caught():
    challenger = sign.keygen(bytes(range(1, 33)))
    issuer = sign.keygen(bytes(range(32)))
    ch = C.make_challenge(CHALLENGE_ITEMS, challenger)
    # issuer keeps the challenge in protocol but measures on a WEAK self-picked set
    cheat = _issue_on(["easy unrelated item"], C.bind_challenge(None, ch), issuer)
    assert C.receipt_honours_challenge(cheat, ch) is False           # eval_set_hash mismatch -> caught


def test_tampered_challenge_signature_rejected():
    challenger = sign.keygen(bytes(range(1, 33)))
    ch = C.make_challenge(CHALLENGE_ITEMS, challenger)
    bad = bytearray(bytes.fromhex(ch.signature)); bad[-1] ^= 1
    ch.signature = bad.hex()
    assert C.verify_challenge(ch) is False


def test_challenge_supports_private_salt():
    challenger = sign.keygen(bytes(range(1, 33)))
    salt = core.new_salt()
    ch = C.make_challenge(CHALLENGE_ITEMS, challenger, salt=salt)
    assert C.verify_challenge(ch, eval_items=CHALLENGE_ITEMS, salt=salt) is True
    assert C.verify_challenge(ch, eval_items=CHALLENGE_ITEMS) is False   # wrong/no salt -> items don't match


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
