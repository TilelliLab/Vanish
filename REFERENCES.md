# References

Vanish assembles well-established public primitives. These are the works it builds on or relates
to. arXiv identifiers were checked against public sources; standards/landmark papers are cited by
venue.

## Transparency logs & signatures (what Vanish reuses)
- **RFC 6962** — B. Laurie, A. Langley, E. Kasper. *Certificate Transparency.* IETF, June 2013.
  (Append-only Merkle log, inclusion & consistency proofs, signed tree heads.) Obsoleted by
  **RFC 9162** (CT v2.0). https://www.rfc-editor.org/rfc/rfc6962
- **RFC 8032** — S. Josefsson, I. Liusvaara. *Edwards-Curve Digital Signature Algorithm (EdDSA).*
  IRTF, January 2017. (Ed25519; the verify KATs Vanish's signer is pinned to.)
  https://www.rfc-editor.org/rfc/rfc8032
- D. J. Bernstein, N. Duif, T. Lange, P. Schwabe, B.-Y. Yang. *High-speed high-security signatures.*
  J. Cryptographic Engineering, 2012. (Ed25519 construction.) https://ed25519.cr.yp.to/
- R. C. Merkle. *A Digital Signature Based on a Conventional Encryption Function.* CRYPTO 1987.
  (Merkle trees.)
- Sigstore / **Rekor** — a transparency log for software artifacts; the closest production analogue
  to "a public log of attestations." https://www.sigstore.dev/

## Machine unlearning (the operation Vanish certifies the *effect* of)
- Y. Cao, J. Yang. *Towards Making Systems Forget with Machine Unlearning.* IEEE S&P 2015.
- L. Bourtoule, V. Chandrasekaran, C. A. Choquette-Choo, H. Jia, A. Travers, B. Zhang, D. Lie,
  N. Papernot. *Machine Unlearning (SISA).* IEEE S&P 2021. arXiv:1912.03817

## Why "proof of erasure from weights" is hard — and Vanish does NOT claim it
- T. Eisenhofer, D. Riepel, V. Chandrasekaran, E. Ghosh, O. Ohrimenko, N. Papernot.
  *Verifiable and Provably Secure Machine Unlearning.* IEEE SaTML 2025. arXiv:2210.09126.
  (Verification of unlearning as a cryptographic/security problem; parameter inspection alone
  cannot certify forgetting.)
- A. Thudi, H. Jia, I. Shumailov, N. Papernot. *On the Necessity of Auditable Algorithmic
  Definitions for Machine Unlearning.* USENIX Security 2022. arXiv:2110.11891. (Forgetting is only
  well-defined at the algorithmic level — identical models can arise from different datasets.)
- B. Zhang et al. *Verification of Machine Unlearning is Fragile.* ICML 2024. arXiv:2408.00929.
- A. Deeb, F. Roger. *Do Unlearning Methods Remove Information from Language Model Weights?*
  arXiv:2410.08827. (Fine-tuning can recover a large fraction of "unlearned" capability →
  unlearning ≠ deletion.)
- *A Framework for Cryptographic Verifiability of End-to-End AI Pipelines.* arXiv:2503.22573.

## Regulatory context (why verifiable deletion matters)
- **GDPR**, Regulation (EU) 2016/679, **Article 17** — Right to erasure ("right to be forgotten").
- **EU AI Act**, Regulation (EU) 2024/1689.

---
*Honest framing:* the verifiable-unlearning literature above proves (or proves the impossibility of
proving) properties of the unlearning **operation** from model weights. Vanish does something
narrower and orthogonal: it makes a **measured effect** on a held-out set **tamper-evident,
reproducible, and publicly logged**. It deliberately does not claim erasure or unrecoverability —
see `SPEC.md` §7 and `WHITEPAPER.md` §5.
