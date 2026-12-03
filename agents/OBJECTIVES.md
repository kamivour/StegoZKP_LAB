# Objectives: acceptance report for the professor (2026-11-20)

Working notes for agents and people continuing this task. `PROGRESS.md` tracks the state.

## Goal

Report the progress of the lattice-ZKP-in-H.264 work to a non-expert professor. The professor cares about
how reliable the results are and what was gained, and most of all about the comparison with deployed
methods and with research on the same (lattice / LWE) foundation. Post-quantum security is the point
of the project; keep it in front.

## Objectives

1. **Verify the project.** Methods are complete and correct; no shortcuts, no skipped checks, no cheating
   in benchmarks.
2. **Run end to end.** Full v3 sweep on real Xiph clips; stego quality against the cover (PSNR, SSIM,
   VMAF, size, bitrate).
3. **Compare.** Feasibility, performance, quality and security assumptions against
   - deployed methods: C2PA, Video Seal, ML-DSA sidecar, Groth16 (earlier project, re-run on this machine
     with a CPU/GPU cost analysis);
   - same-foundation research: LNP22, LaBRADOR, Greyhound, Hachi, ISW21, STARKs;
   - lattice security levels: ML-KEM, ML-DSA (core-SVP), with LWE explained plainly.
4. **Explainer website.** Vietnamese acceptance report as the landing page (`explainer/js/chapters/report.js`).
   Clear, no filler. Terms without a Vietnamese equivalent stay untranslated. The user hosts it on their own
   repo and domain; do not publish it anywhere else.
5. **Clean up.** Delete outdated or redundant files outright. Never touch legacy (`src/legacy/`,
   `benchmark/legacy/`, `legacy/`, `docs/legacy/`).
6. **One version.** Unify every number and document on `bdlop-open-128-v3`; `benchmark/results/v3` is the only
   result set.

## Constraints and decisions

- Commits go to `feature/lattice-pq-stack`, in logical units, with the trailer
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
- Every number on the site is badged: measured (`real`), cited, or earlier project (`prior`). Missing data shows
  as "chưa đo", never a stale value.
- Report weak points honestly: worst-frame PSNR, robust mode failing at CRF 28, classical-ROM-only proof, relaxed
  soundness, not constant time, unaudited, pure Python.
- Core-SVP is the yardstick for all lattice rows, so they compare directly with the NIST tables.
- Deliverable for the meeting: the site plus a one-page Vietnamese talking-points note.
