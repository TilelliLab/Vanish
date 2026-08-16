"""Vanish — verifiable unlearning / deletion receipts. 'Vanish — provably.'

Pure-Python, zero-dependency core (stdlib only). Public API:
    from vanish.core import attest, verify, model_hash, eval_set_hash, new_salt, Receipt
    from vanish.sign import keygen, sign, verify as sig_verify
    from vanish.log  import TransparencyLog
    from vanish.determinism import set_determinism, determinism_report
    from vanish.witness import Witness, verify_witness_cosignature
    from vanish.challenge import make_challenge, verify_challenge, receipt_honours_challenge
    from vanish.resistance import probe_resistance, attest_resistance, recovery
"""
__version__ = "0.2.0"
