# Security Policy

## Scope & threat model

Vanish issues and verifies **tamper-evident, independently-reproducible** receipts and maintains an
**append-only** transparency log. The security claims it makes:

- A verified receipt's `commitment`, `signature`, and pinned model/eval hashes cannot be altered
  without detection (SHA-256 + Ed25519).
- The transparency log is append-only: a rewritten or truncated history fails the RFC 6962
  consistency proof against any previously observed Signed Tree Head.

Explicit **non-claims** (not vulnerabilities): Vanish does not prove a model actually forgot
anything (adequacy), nor that information is unrecoverable. A receipt over a weak eval set verifying
is **expected behavior**, documented in `SPEC.md` §7.

### Notes for operators
- The bundled Ed25519 is a pure-Python reference (correct, but **not** constant-time); for a
  production signing service, run behind a real KMS / HSM.
- The HTTP log server (`vanish serve`) is a reference service: terminate TLS in front of it,
  persist + back up the log, and publish/gossip STHs so monitors can detect equivocation.

## Reporting a vulnerability

Email **hello@tilelli.tech** with details and a reproduction. Please do **not** open a public
issue for security reports. We aim to acknowledge within a few business days.
