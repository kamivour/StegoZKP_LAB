# Security model and proofs

The security sections of the removed manuscript (`docs/paper/`, deleted on
2026-10-28), kept as a standalone LaTeX document. The text is Vietnamese and is
unchanged, except for two cross-references to manuscript sections, which now
point to files.

```bash
cd docs/proofs && latexmk -pdf proofs.tex   # pdfLaTeX + vntex T5 fonts, 26 pages
```

`proofs.pdf` is a build output and is not committed.

| File | Contents | Code it covers |
|---|---|---|
| `security.tex` | Notation and assumptions, syntax of the composed scheme, adversary model, theorems: zero-knowledge of the Fiat–Shamir-with-aborts proof, knowledge soundness bound to the video statement, relaxed binding, payload hiding, replay resistance, registered-mode authenticity, linkage, video integrity, quantum adversaries (ROM only, no QROM claim) | `src/lattice_zk/opening_proof.py`, `equality_proof.py`, `linkage.py`, `video_proof.py`, `video_pipeline.py`, `src/registry/` |
| `security_appendix.tex` | Full proofs of the theorems above; spec/code cross-check; discrepancies D1–D11 and their status | as above; tests in `src/runtest/test_hardening_d5_d7_d8.py` and the other hardening tests |
| `binary_proof.tex` | Binary-message proof (completeness, round-by-round soundness, knowledge soundness, honest-verifier ZK) and the payload range proof (draft) | `src/lattice_zk/binary_proof.py`, `payload_range_proof.py` |
| `proofs.tex` | Standalone wrapper: preamble, theorem environments, bibliography | |
| `references.bib` | Bibliography of the former manuscript | |

The protocol itself is specified in `docs/LATTICE_ZK_BDLOP_SPEC.md`; the
binary and range proofs are designed in `docs/PROOF_NHI_PHAN_VA_KHOANG.md`.
Code references inside `security.tex` are to commit `ea96d60` of
`feature/lattice-pq-stack`.
