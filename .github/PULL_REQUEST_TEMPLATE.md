## Summary
<!-- what does this PR change and why -->

## Checklist
- [ ] Core stays zero-dependency (no new third-party runtime deps in `core/sign/log/server`)
- [ ] Tests added/updated; `for t in tests/test_*.py; do python "$t"; done` passes
- [ ] `vanish selftest` is green
- [ ] If the receipt format changed: `SPEC.md` + `tests/vectors/` updated
- [ ] No overclaiming (adequacy / unrecoverability) introduced in code or docs
