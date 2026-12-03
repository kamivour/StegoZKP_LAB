# Update patch notes

> Note (2026-11-20): `benchmark/results/q2/` and `benchmark/results/q2_v3/`, cited below, were
> replaced by one full re-run under `bdlop-open-128-v3` in `benchmark/results/v3/` (see
> `ARTIFACT.md`). This record keeps its original paths.

Range: `861bc54` (2026-10-26, "lattice-ZK v3 production set, CABAC + robust
modes, CLI, explainer site") to `5648977` (2026-10-28), on branch
`feature/lattice-pq-stack`.

## Summary

- The protocol did not change. The production parameter set is still
  `bdlop-open-128-v3`, and every hashed id, domain string and KAT is
  unchanged. Envelopes are 8 741 B (registered) and 16 421 B (in-band), as
  before. Old stego videos still verify.
- Most of the work hardens the verifier and makes risky modes explicit. It
  closes the security review findings R1–R8, R10 and R11, with R3 only in
  part.
- New: a security review, a survey of alternative designs, an explainer
  website, and a re-run of the main results under v3.
- The manuscript (`docs/paper/`) is removed. Its security proofs are kept in
  `docs/proofs/`.

## Breaking changes

Check these before you update code that calls the library or the CLI.

| Change | Before | After | What to do |
|---|---|---|---|
| Stateless verify (R2) | `verify_video_proof(..., expected_session=c)` verified with no replay protection, and did not say so | It raises `ValueError` unless you also pass `allow_replay=True`. The same applies to `verify_robust_proof`. Only `True` is accepted: `1` and `"yes"` raise. | Use `session_store=` (one-use sessions). If you need the old behaviour, add `allow_replay=True`. |
| Offline verify | `verify_video_proof_offline` passed extra keyword arguments to the inner verify | It raises `ValueError` if you pass `session_store`, `expected_session` or `allow_replay` | Pass none of them. The ledger gives the replay protection. |
| CLI sync key (R8) | `ZKSTEGO_LATTICEZK_SYNC_KEY_HEX` accepted 16 bytes or more | It must be exactly 64 hex characters (32 bytes) | Use a 32-byte key. The library already required one. |
| Legacy receipt code (R11) | `src.registry.lattice_pq` exported `LatticeZkProof`, `LatticeZkReceipt`, `LatticeKem`, `LatticeReceipt`, `pack_lattice_reference`, `unpack_lattice_reference` | These moved to `src.legacy.lattice_receipts`. `lattice_pq` keeps only `LatticeSigner` and `LATTICE_SIGNATURE_ALGORITHM`. | Change the import. The current proof path did not use these names. |
| Session store limit (R6) | No limit on live challenges | `SessionChallengeStore(max_live_sessions=10_000)` raises `SessionLimitExceeded`. The HTTP issuer answers `429` and takes `--max-live-sessions`. | Raise the limit if one verifier must hold more than 10 000 open challenges. |
| ffmpeg version | Any ffmpeg or ffprobe | Embed and verify raise `ValueError` if the tools are missing, have no release number, or are older than major version 6 | Install ffmpeg 6 or later (tested with 9.0.2). |
| Video input limits (R3) | No limits | See the table under "Verifier hardening". A malformed variable raises `ValueError`. A video over a limit gives `valid=False`. | Set `ZKSTEGO_VIDEO_*` for very long or very large videos. |
| Install | `pip install -r requirements.lock` without hashes | `requirements.lock` is generated from `requirements.in` with hashes. CI installs with `--require-hashes`. | Install with `pip install --require-hashes -r requirements.lock`. |
| CLI verify report (R1) | `{"mode": "in-band", ...}` | New field `prover_authenticated` (`false` in-band, `true` registered). In-band verify also writes a warning to stderr. | Scripts that parse stdout keep working. Scripts that treat any stderr output as a failure must allow the warning. |

## Verifier hardening

### R3: ffmpeg and ffprobe on untrusted video (partly fixed)

Each ffmpeg or ffprobe run on a received video now goes through
`src/core/video_tools.run_video_tool`. Each run gets:

- a timeout and a per-process memory cap (`RLIMIT_AS` on POSIX, a Job Object
  on Windows);
- bounded output;
- `-protocol_whitelist file -f h264` before `-i`, so the input cannot be read
  as a playlist that opens other files.

| Variable | Default | Limit |
|---|---|---|
| `ZKSTEGO_VIDEO_TOOL_TIMEOUT_SECONDS` | 600 | wall time per run |
| `ZKSTEGO_VIDEO_TOOL_MAX_MEMORY_BYTES` | 8 GiB | memory per tool process (0 = off) |
| `ZKSTEGO_VIDEO_MAX_INPUT_BYTES` | 4 GiB | size of the video file |
| `ZKSTEGO_VIDEO_MAX_FRAMES` | 100 000 | decoded frames |
| `ZKSTEGO_VIDEO_MAX_FRAME_PIXELS` | 9 437 184 | width × height (4096 × 2304) |

Still open: no OS sandbox (container, seccomp or AppContainer) around the
tools.

### Other findings

| ID | Finding | Status |
|---|---|---|
| R1 | In-band mode does not authenticate the prover | The CLI warns on stderr and reports `prover_authenticated`. The library is unchanged: use registered mode for provenance. |
| R2 | Stateless verify has no replay protection | Fixed: it now needs `allow_replay=True`. |
| R4 | Dependency lock has no hashes | Fixed: the lock now has hashes. GitHub Actions are still pinned by tag, not by commit SHA. |
| R5 | `repro.py` and the results still used v1/v2 | `repro.py` checks v3, with small-run chunks of 8 800 B (T1) and 4 400 B (magnitude). The main results were re-run under v3 into `benchmark/results/q2_v3`. `benchmark/results/q2` is still v1. |
| R6 | No limit on outstanding sessions | Fixed (see "Breaking changes"). |
| R7 | Private files relied on POSIX mode bits | Fixed: `src/core/private_files.open_new` creates secret files on Windows with an owner-only, protected DACL. POSIX keeps `O_EXCL` and mode `0o600`. |
| R8 | Sync key length differed between code and docs | Fixed: exactly 32 bytes everywhere. |
| R9 | ML-DSA signs a message prefix, not the FIPS 204 context string | Open on purpose: the fix changes the signed bytes, so old registries would not verify. |
| R10 | Small numeric margins | Now tested: `test_latticezk_numeric_margins.py`. The float64 term limit is 4 194 560 terms against at most 15 104 used (about 270×). The challenge space is 257.0 bits against the required 256. |
| R11 | Unused proof code in the registry module | Fixed (see "Breaking changes"). |
| R12–R14 | Credential linkage, per-verifier offline replay, not constant time | Information only. No change. |

## Tests

New test files, all in the CI lists in `scripts/repro.py`:

- `src/runtest/test_video_tool_limits.py` checks the tool limits and fuzzes the
  full `verify_video_proof` path: real ffmpeg segmentation, TOY registered
  stego, 7 mutation kinds. CI runs 4 cases; `ZKSTEGO_FUZZ_CASES` sets more.
  A 100-case run passed: every case gave `valid=False` with a reason, and none
  raised.
- `src/runtest/test_latticezk_numeric_margins.py` covers R10.

Extended test files:

- `test_blind_sync_streaming.py`: ffmpeg version check.
- `test_zkp_sessions.py` and `test_zkp_session_http.py`: session limit and
  `429`.
- `test_latticezk_cli.py`: sync key length, the in-band warning and
  `prover_authenticated`.
- `test_latticezk_video_pipeline.py`: the replay opt-in.
- `test_latticezk_pipeline_attach_offline.py`: offline misuse.

Other test runs:

- Fuzz of the CAVLC analysis: 123 cases. Fuzz of the CABAC analysis: 124
  cases. No exception type other than the expected one escaped.
- Last full `repro.py unit-tests` run (2026-10-28): 478 passed, 2 skipped. The
  5 tests in `test_zkp_session_http.py` could not run because the sandbox
  blocked the localhost socket (`WinError 10013`). Run that file again outside
  the sandbox before you rely on the `429` change.

## Results (v3 re-run, `benchmark/results/q2_v3`)

- 23 of 24 E2E runs embedded and verified from the stego video alone. Replay
  and one-bit tamper were rejected on the 4 cases checked.
- City CIF with magnitude carriers no longer fits: 7 956 B of capacity in 300
  frames against an 8 741 B envelope.
- Magnitude carriers stay undetected by the classical tests (p ≥ 0.99).
  One-segment T1 is now detectable on Container (p = 0.015) as well as on
  Hall Monitor.
- Learned steganalysis: P_E 0.39–0.42. Median prove time 98 ms, median verify
  time 18 ms (crypto only).
- Not re-run under v3: CNN steganalysis, GOP > 1, HD, the density variants and
  the capacity scans.

## Documentation

- `explainer/`: a 21-chapter static site for readers new to post-quantum
  cryptography. Its browser lattice code is checked against `kat_v3.json`.
- `docs/review/SECURITY_REVIEW.md`: findings R1–R14 and the status of each.
- `docs/review/ALTERNATIVES.md`: comparison with other post-quantum ZK
  schemes, classical ZK, provenance and steganography options.
- `WORK_CHECKLIST.md`, `CLAUDE.md`.
- `docs/proofs/`: the security sections of the removed manuscript.
  `latexmk -pdf proofs.tex` builds them (26 pages).
- `latticezk_q2_report --results DIR` now writes the tables and figures into
  `DIR` instead of `docs/paper`.
- The handoff docs, the spec and `ARTIFACT.md` now point to the moved files,
  and they describe `allow_replay`.

## Known open items

- R9: the FIPS 204 context string (it changes the signed bytes).
- R3: no OS sandbox around ffmpeg.
- Envelope fit: City CIF with magnitude carriers. Speed: embed takes about
  100–580 s and verify about 70–390 s per clip. Most of this time is video
  analysis, not the proof.
- CNN, GOP and HD results are still from v1.
- The 300-frame Foreman cover has no download URL in
  `scripts/data_manifest.json`.

---

## Appendix: review of the parameter rationale (pre-update note)

A colleague wrote a rationale for the parameters and methods. Each point
below was checked against `params.py`, `research/bdlop_params/CROSSCHECK.md`
and the v1/v3 results. Values marked "computed" come from `BdlopParams` in
`src/lattice_zk/params.py`.

### Correct

- The choice of module lattices (BDLOP over M-SIS and M-LWE), and the reason
  for it: the rank can be tuned without changing the ring.
- N = 256, q = 2^30 − 35, and q ≡ 5 (mod 8). `ring.validate_modulus` enforces
  this, so X^N + 1 splits into two factors of degree N/2.
- v3: n = 7, λ = 7, k = n + λ + 1 = 15, κ = 60, γ = 2^17.
- Binding 172 / 156 bits and hiding 164 / 150 bits (dual hybrid), from
  CROSSCHECK v3.
- B = γ − κ − 1 = 131 011. The binding bound is 8κB = 62 885 280, so
  q / β ≈ 17.07.
- Acceptance probability 0.170, about 5.9 attempts on average (computed).
- Uniform masking instead of Gaussian masking. Fiat–Shamir with aborts.
- v1 and v2 keep their own ids and KATs.
- The robust mode: QIM with dither on 10 low-frequency DCT coefficients of
  16×16 luma blocks, a convolutional code with K = 7 and soft Viterbi
  decoding, and a content fingerprint. It survives x264 CRF 18/23 and x265
  CRF 23.

### Needs correction

1. **v2 binding.** v2 binding is 140 / 127 bits. 127 quantum bits is *below*
   128, not "above but thin". `params.py` says it is one bit short. This is
   the reason v3 exists.
2. **Cost of v3.** v3 adds one ring element to the commitment (960 B). It also
   adds one more response polynomial to the proof (576 B). In registered mode
   only the proof is in the video, so the envelope grew from 8 165 B to
   8 741 B. That growth is why City CIF with magnitude carriers no longer fits.
3. **Challenge space.** The space is C(256, 60) · 2^60 ≈ 2^257.0, not 2^κ. The
   code requires at least 2^256 (`MIN_CHALLENGE_SPACE_BITS`), not 2^128.
   κ = 60 is the smallest weight that reaches it; κ = 50 gives 2^228. The
   margin is 1 bit.
4. **Why not N = 128.** N = 128 tops out at about 2^199 for the challenge
   space, so it cannot reach 2^256 at all. That is the real limit, not
   "margin".
5. **Why not fully split rings.** With q ≡ 1 (mod 2N), X^N + 1 splits fully.
   Small challenge differences can then be non-invertible, and the extractor
   needs them invertible. So full splitting would hurt this proof, not help
   its soundness. The two-slot choice follows Lyubashevsky–Seiler 2018: with
   two factors, every nonzero y with ‖y‖∞ < √(q/2) is invertible. It is not a
   defence against algebraic attacks.
6. **No NTT.** With q ≡ 5 (mod 8) a full NTT is not possible, and the code
   does not use one. `fast_ring.py` multiplies with exact float64 matrix
   products over 15-bit limbs, which needs q ≤ 2^30. That limit, and the
   wrap-free binding bound, set q ≈ 2^30.
7. **Constant time.** Uniform masking avoids a Gaussian sampler. The Python
   implementation is still not constant time (R14), so treat this as a
   design benefit only, not an implementation property.
8. **Verifier "not online".** Fiat–Shamir removes the interactive rounds, but
   replay protection still needs a verifier-issued one-use session or a
   signed epoch beacon with a per-verifier ledger. Stateless verify has no
   replay protection, and since this update it needs `allow_replay=True`.
9. **ML-KEM.** The current system does not use ML-KEM. Its only primitives
   are ML-DSA-65 (registry and beacons), BDLOP and SHA-3/SHAKE. The ML-KEM
   wrapper moved to `src/legacy/` (R11). The ML-DSA signatures also use a
   message prefix instead of the FIPS 204 context string (R9).
10. **Codec policy v2.** v2 is not a re-encode. It hashes the full RBSP of the
    carrier IDR NAL units after carrier normalization
    (`carrier-normalized-full-rbsp-v2`), with tagged raw segments. It fixes D5:
    v1 left the bits after the stop bit unhashed. For CABAC the stego must be
    canonical, so the canonical syntax fixes every byte that is hashed.
11. **Carrier numbers.** The CNN P_E values 0.47 (magnitude) and 0.27 (T1)
    are frame-level means from the leave-one-clip-out and paired runs, under
    v1. Other results in the same set are lower:
    - Magnitude, video-level pooled: P_E 0.2–0.41 (clip and segment level,
      paired and leave-one-clip-out).
    - Magnitude, run `cnn_magnitude_paired_margin_a2`: frame P_E 0.18,
      video P_E 0.0.
    - T1, paired: frame P_E 0.14–0.17.

    "Near undetectable" holds for the classical tests (p ≥ 0.99) and for
    frame-level CNN on the default setting. It does not hold for every
    setting.
12. **Verify speed and PSNR.** "Magnitude verifies 4–8× faster than T1" does
    not hold under v3. On the same clip, magnitude verify is 1.05–1.13× faster
    than one-segment T1, and about 3.1–3.6× faster than spread T1:
    - Container: 98 s (magnitude), 103 s (one-segment T1), 305 s (spread T1).
    - Coastguard: 120 s, 136 s, 388 s.
    - Hall: 70 s (magnitude), 252 s (spread T1).

    PSNR depends on the density, not only on the carrier. One-segment T1 gives
    40.2–43.5 dB, spread T1 44.7–46.7 dB and magnitude 40.9–44.0 dB.

### Verdict

The parameter choices are sound, and the main numbers match the code. Six
statements in the rationale are wrong: the v2 binding margin, the
challenge-space formula and its threshold, the reason against full
splitting, the NTT, ML-KEM, and the codec v2 description. The carrier speed
and detectability figures need the v3 numbers and their qualifiers.
