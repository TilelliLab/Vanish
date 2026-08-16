# Contributing to Vanish

Thanks for your interest! Vanish aims to stay **small, honest, and zero-dependency** at its core.

## Principles
- **Core stays stdlib-only.** `vanish/core.py`, `sign.py`, `log.py`, `server.py` must not add
  third-party runtime dependencies. Model/ML libraries belong behind the optional extras
  (`[model]`, `[hf]`, `[demo]`).
- **No overclaiming.** Vanish proves a *measured effect is real, tamper-evident, and logged* — not
  adequacy or unrecoverability. PRs must not blur that line in code, docs, or the website.
- **Every behavior is tested.** New functionality ships with a test in `tests/` (script-runnable:
  `python tests/test_x.py`).

## Dev setup
```bash
./install.sh --venv      # or: pip install -e .
vanish doctor && vanish selftest
for t in tests/test_*.py; do python "$t"; done
```

## Pull requests
1. Branch from `main`.
2. Keep changes focused.
3. Ensure all tests pass and `vanish selftest` is green.
4. If you touch the receipt format, update `SPEC.md` **and** regenerate/extend the conformance
   vectors in `tests/vectors/`.

## Reporting issues
Use the issue templates. For anything security-sensitive, see `SECURITY.md` (do not open a public
issue).
