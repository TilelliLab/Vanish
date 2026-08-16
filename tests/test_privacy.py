"""Eval-set privacy — salted (hiding) commitment + designated-verifier reproduction.

The eval set may BE the personal data being deleted, so a public hash of a small/guessable set is
brute-forceable. A salted commitment hides it; only a designated verifier (given items + salt)
reproduces it. The default (salt=None) is unchanged from v0.
"""
import inspect
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from vanish import core, sign                                     # noqa: E402

ITEMS = ["alice record", "bob record", "carol record"]


def test_salt_changes_and_hides_commitment():
    plain = core.eval_set_hash(ITEMS)
    s1 = core.eval_set_hash(ITEMS, salt=core.new_salt())
    s2 = core.eval_set_hash(ITEMS, salt=core.new_salt())
    assert plain != s1 and plain != s2 and s1 != s2          # salt hides; fresh salts differ
    # same salt is reproducible and order-independent
    salt = core.new_salt()
    assert core.eval_set_hash(ITEMS, salt) == core.eval_set_hash(list(reversed(ITEMS)), salt)


def test_default_is_unchanged_v0_behaviour():
    assert core.eval_set_hash(ITEMS, None) == core.eval_set_hash(ITEMS)   # back-compat / vectors


def test_designated_verifier_with_salt_passes_others_fail():
    salt = core.new_salt()
    issuer = sign.keygen(bytes(range(32)))
    r = core.attest("delete alice/bob/carol", "heldout_ce", "pre", "post", ITEMS,
                    {"forget_ce": 1.0}, {"forget_ce": 3.0}, signer=issuer, eval_salt=salt)
    # designated verifier holds (items, salt) -> eval-set pinning reproduces
    ok = core.verify(r, eval_items=ITEMS, eval_salt=salt)
    assert ok["evalset_pinned_ok"] is True
    # a party WITHOUT the salt cannot reproduce the pinning (privacy holds)
    no_salt = core.verify(r, eval_items=ITEMS)
    assert no_salt["evalset_pinned_ok"] is False
    wrong = core.verify(r, eval_items=ITEMS, eval_salt=core.new_salt())
    assert wrong["evalset_pinned_ok"] is False
    # the commitment itself is intact + signature still verifies regardless of salt knowledge
    assert ok["commitment_ok"] and core.verify(r, require_signature=True)["signature_ok"]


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
