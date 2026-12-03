# Engineering security review (2026-10-27)

> Note (2026-11-20): `benchmark/results/q2/` and `benchmark/results/q2_v3/`, cited below, were
> replaced by one full re-run under `bdlop-open-128-v3` in `benchmark/results/v3/` (see
> `ARTIFACT.md`). This record keeps its original paths.

This review covers the code and tests on branch `feature/lattice-pq-stack` at
commit `861bc54`. It looks for implementation errors and unsafe techniques. It
is not a review of the security proofs: those are covered by
`INTERNAL_REVIEW_SOUNDNESS.md` and the open questions in `QUESTIONS.md`.
Findings already tracked there (D5, D7, D9, D10, D11, Q1–Q16) are referenced,
not repeated.

All paths are relative to `VideoLevel/`. Line numbers refer to commit
`861bc54`.

## Summary

No critical or high-severity implementation defect was found. The crypto core
uses sound techniques: rejection sampling without modulo bias, a correct abort
condition, a hedged mask key, a full Fiat–Shamir transcript, canonical
decoding, and constant-time comparison of challenge seeds. The verify path
keeps the rule that verifier misconfiguration raises `ValueError` and that
malformed video gives `valid=False`. A fuzz run of the H.264 analysis with 123
mutated clips confirmed this rule for the CAVLC parser.

The main risks are about deployment and evidence, not code:

- The in-band (`ZKLB`) mode does not authenticate who made the proof
  (the CLI now warns about this).
- The stateless verify mode has no replay protection (it now needs
  `allow_replay=True`).
- The verifier runs ffmpeg on untrusted video.
- The dependency lock has no hashes.
- The published end-to-end result tables use parameter set v1, not the
  production v3. A targeted v3 re-run (2026-10-28, `benchmark/results/q2_v3`)
  verified 23 of 24 runs; City CIF with magnitude carriers no longer fits.

Update 2026-10-28: ffmpeg was installed (9.0.2, libx264) and the checks that
need it were run. The results are in the table below. No new defect was found.

## What was run

| Check | Result |
|---|---|
| `scripts/repro.py unit-tests` (`.venv312`, Python 3.12) | PASS, exit 0. Syntax check, pytest on 27 files, 5 script suites. About 25 tests skipped because ffmpeg is not installed. One test skipped because Windows has no POSIX permission bits. |
| KATs (`test_latticezk_kat.py`, inside the run above) | PASS for TOY, v1, v2, v3 |
| CABAC and robust tests (`test_cabac_*`, `test_robust_*`, run by hand) | 84 passed, 38 skipped (ffmpeg, or `data/raw/*.y4m` not present) |
| H.264 analysis fuzz (see below) | 123 cases: each one parsed or raised `RuntimeError`. No other exception type. Slowest case 10.6 s. |
| OSV vulnerability query for every package in `requirements.lock` | No known advisories for the pinned versions |
| `scripts/repro.py small` (registered end-to-end) | First run (2026-10-27): not run, because ffmpeg was missing. See the 2026-10-28 rows. |
| CI workflow `../.github/workflows/videolevel-latticezk.yml` | Tracked in git, but the skip-worktree flag is set, so the file is not in this working tree. It was reviewed from `git show HEAD:` and not run. See R3 and R4. |

Second run, 2026-10-28, with ffmpeg 9.0.2 (gyan.dev full build, libx264):

| Check | Result |
|---|---|
| `scripts/prepare_data.sh` inputs | akiyo, coastguard, container and football Y4M match the manifest SHA-256. The four `*_cif_q22_g1.h264` covers encoded with ffmpeg 9.0.2 are byte-identical to the reference hashes, so the newer ffmpeg does not change the covers. `foreman_cif_300f.y4m` has no download URL in the manifest and could not be rebuilt with the expected hash. |
| `scripts/repro.py unit-tests` | PASS. 439 passed, 2 skipped (the POSIX permission-bits test, and `test_video_only_blind_sync_integration.py`, which needs the Foreman GOP-8 cover). All 5 script suites passed. 490 s. |
| CABAC and robust tests, plus the blind-sync integration test, with a stand-in Foreman cover | 126 passed, 0 skipped, 1 299 s. The stand-in Foreman was rebuilt from the Xiph source to the manifest's frame count and size, but its hash differs from the manifest, so these results show that the code paths work, not that the reference figures reproduce. The stand-in and the CABAC covers made from it were deleted afterwards. |
| CABAC analysis fuzz (see below) | 124 cases: 19 parsed, 105 raised `ValueError`. No other exception type. Slowest case 2.0 s. |
| `repro.py small --security-checks`, T1 carriers, `container` 100 frames, chunk 8 800 B | PASS. v3, registered (`ZKLR`) envelope 8 741 B, 1 segment, 70 224 carriers. Verified from the video alone; replay and 1-bit tamper rejected; no payload in the outputs. Embed 84.8 s, verify 64.2 s, peak RSS 2 042 MiB. PSNR 42.23 dB on modified frames (37.43 dB worst), SSIM 0.995125. |
| `repro.py small --security-checks --carrier magnitude`, 200 frames, chunk 4 400 B | PASS. 2 segments, 70 520 carriers. Embed 94.4 s, verify 37.3 s. PSNR 40.76 dB (32.08 dB worst), SSIM 0.999559. |
| `benchmark.latticezk_video_e2e`, STC (`--carrier adaptive`), registered, 200 frames, chunk 4 400 B | PASS, with replay and tamper checks. Embed 87.4 s, verify 36.5 s. PSNR 42.64 dB (33.18 dB worst). |
| `benchmark.latticezk_video_e2e`, in-band (`ZKLB`), magnitude, 300 frames, chunk 5 500 B | PASS, with replay and tamper checks. Envelope 16 421 B, 3 segments. Embed 155.1 s, verify 57.4 s. PSNR 39.46 dB (30.90 dB worst). |

These are the first end-to-end runs with `bdlop-open-128-v3`. They are single
runs on one cover (`container`), so they confirm that v3 works end to end. They
do not replace the result tables.

### Fuzz method

The script loaded `data/external/trust_corpus/mdn_friday_cif_q22_g1_30f.h264`
(30 CIF frames, tracked in git). It made 120 mutated copies, in four kinds:

- 1 to 50 random bit flips
- truncation at a random offset
- a 512-byte random burst
- a 64-byte zero run

It added three edge cases: a 40-byte header only, a bare start code, and 4 KiB
of random bytes. For each case it called
`src.core.analysis_cache.load_or_build_video_analysis(path, use_cache=False,
stable_blind_only=True)` with `ZKSTEGO_ANALYSIS_WORKERS=1` and recorded the
exception type.

Every failing case raised `RuntimeError` from `src/core/pipeline.py:55`, `:90`
or `:189`. `verify_video_proof` catches `RuntimeError`
(`src/lattice_zk/video_pipeline.py:565`) and returns `valid=False`. Three
truncated or zeroed copies parsed without error. That is expected, because the
change hit a frame boundary or a skipped area.

### CABAC fuzz (2026-10-28)

The fixture was 6 frames of `container`, encoded with libx264 Main profile,
all-intra, QP 22. The cases were the clean clip, 120 mutated copies with the
same four kinds of mutation, and three edge cases: the first 40 bytes, a bare
start code, and 4 KiB of random bytes.
For each case it called `src.transport.cabac_sync._analyze(data,
CabacMagnitudeContract(), "all-intra")`.

19 cases parsed. 105 raised `ValueError`, which includes
`UnsupportedStream`. `_reject_malformed` turns `struct.error`, `IndexError`,
`KeyError`, `OverflowError`, `ZeroDivisionError` and `CabacError` into
`ValueError`, and no other exception type escaped. The slowest case took 2.0 s.

### Full verify fuzz (2026-10-28)

The fixture was a registered TOY proof embedded in a 30-frame all-intra CIF
clip, split into three 10-frame segments by the streaming transport. Each case
mutated the stego file once with a seeded generator (seed `0x5EED`): flipped
bits, an overwritten run, truncation, a deleted range, a duplicated range, an
inserted random NAL unit, or a changed NAL header byte. Each case then ran the
whole `verify_video_proof` path, including ffprobe, ffmpeg segmentation and
the `src/core/video_tools.py` limits.

100 cases ran (`ZKSTEGO_FUZZ_CASES=100 pytest
src/runtest/test_video_tool_limits.py -k mutated`). Every case returned
`valid=False` with a reason string. None verified and none raised. The run took
1 032 s, about 10 s per case. CI runs the first 4 cases of the same sequence.

Not covered by any fuzz:

- the parallel analysis workers

## Findings

Severity is the impact on a deployment that uses the system as documented.

| ID | Severity | Finding | Location |
|---|---|---|---|
| R1 | Medium | In-band mode does not authenticate the prover (CLI now warns) | `src/lattice_zk/video_proof.py:389`, `src/lattice_zk/cli.py` |
| R2 | Medium | Stateless verify mode has no replay protection (now opt-in) | `src/lattice_zk/video_pipeline.py` (`STATELESS_REPLAY_ERROR`) |
| R3 | Medium | Verifier runs ffmpeg and ffprobe on untrusted input (version check, resource limits and input caps added; no OS sandbox) | `src/core/video_tools.py`, `src/transport/blind_sync_streaming.py` |
| R4 | Medium | Dependency lock has no hashes (fixed, except action pins) | `requirements.lock` |
| R5 | Medium | Video results and the size check in `repro.py` still use v1/v2 | `scripts/repro.py:37`, `benchmark/results/q2/e2e_*.json` |
| R6 | Low | No limit on outstanding sessions in the issuer (fixed) | `src/registry/zkp_sessions.py:119`, `src/registry/zkp_session_http.py:139` |
| R7 | Low | Private files rely on POSIX mode bits (fixed) | `src/core/private_files.py` |
| R8 | Low | Sync key length differs between code and docs (fixed) | `src/lattice_zk/cli.py:110` |
| R9 | Low | ML-DSA signatures use a message prefix, not the FIPS 204 context string | `src/registry/lattice_pq.py:24-41` |
| R10 | Low | Small margin in the challenge space (now tested) | `src/lattice_zk/fast_ring.py:23`, `src/lattice_zk/params.py:22` |
| R11 | Low | Unused proof code in the registry module (fixed) | `src/legacy/lattice_receipts.py` |
| R12 | Info | Registered mode links all videos of one credential | `src/lattice_zk/video_pipeline.py:297` |
| R13 | Info | Offline epoch mode accepts each distinct video once per verifier | `src/registry/epoch_challenges.py:263-310` |
| R14 | Info | Not constant time; classical ROM proof; relaxed soundness | spec §7 |

### R1. In-band mode does not authenticate the prover (Medium)

In `ZKLB` mode the video carries the commitment and the proof. The proof shows
that someone knows an opening of that commitment. Anyone can make a fresh
commitment, so a valid `ZKLB` video only shows that its maker knew some opening
of some value. It does not show who made it. Spec §4.8 says this.

The risk is a deployment that treats a valid `ZKLB` video as provenance.

Recommendation: use registered mode (`ZKLR`) wherever the question is "who
made this". Make the CLI print a warning when it verifies in-band.

Status 2026-10-28: `cli verify` without `--credential` writes a warning to
stderr (`cli.IN_BAND_WARNING`): the result shows only that the maker knew an
opening, not who made the video. The JSON report has a new field
`prover_authenticated` (`false` in-band, `true` registered). The library API is
unchanged; in-band mode is still a valid mode for a payload commitment, not
for provenance. Tested in `test_latticezk_cli.py`.

### R2. Stateless verify mode has no replay protection (Medium)

When `session_store` is `None`, verify checks the proof against
`expected_session` and consumes nothing. A copy of the same stego video
verifies again under the same challenge.

This is a documented mode, but the name does not show the difference.

Recommendation: require an explicit flag, such as `allow_replay=True`, for the
stateless path, or rename it.

Status 2026-10-28: fixed. `verify_video_proof` and `verify_robust_proof` take
a keyword `allow_replay: bool = False`. A call with `expected_session` and
without `allow_replay=True` raises `ValueError` (`STATELESS_REPLAY_ERROR`);
only the value `True` is accepted, so `1` or `"yes"` also raise. The CLI never
uses the stateless path. `verify_video_proof_offline` sets the flag itself,
because its ledger gives the replay protection, and refuses `session_store`,
`expected_session` and `allow_replay` from the caller. Tests and benchmarks
that use the stateless path now pass the flag. Tested in
`test_latticezk_video_pipeline.py::test_stateless_verify_needs_an_explicit_replay_opt_in`
and `test_latticezk_pipeline_attach_offline.py`.

### R3. Verifier runs ffmpeg and ffprobe on untrusted input (Medium)

Extraction splits the received video with ffmpeg and counts frames with
ffprobe. Both run on attacker-controlled bytes. The calls pass an argument
list with no shell and a 1800 s timeout (`_run`, line 94), so command injection
is not possible.

The remaining risks are:

- memory-safety bugs in ffmpeg's demuxers and decoders
- long or large decodes, because the timeout is per call and has no memory
  limit

The project requires ffmpeg 8.x but does not check the version at run time.
The CI workflow installs ffmpeg from the Ubuntu 24.04 archive, which is 6.1, so
CI does not test the pinned version either. In this review ffmpeg 9.0.2 gave
byte-identical covers and passing tests, so the pin may be stricter than
needed, but nothing enforces it in either direction.

Recommendation:

- Run verification in a sandbox (container or job object) with CPU, memory and
  file-system limits.
- Check `ffmpeg -version` against the pinned major version and fail closed.
- Cap the input size and frame count before calling ffmpeg.

Status 2026-10-28: version check added. `embed_video_proof` and
`verify_video_proof` call `require_supported_video_tools()`
(`src/transport/blind_sync_streaming.py`) when they use the default transport.
It raises `ValueError` (a verifier configuration error, not `valid=False`)
when ffmpeg or ffprobe cannot run, prints no release number (git snapshot
builds), or is older than major version 6 (`MIN_FFMPEG_MAJOR`). The floor is 6,
not 8, because CI runs Ubuntu's 6.1 and the evaluation used 8.0.1; 9.0.2 also
passes. Tests: `src/runtest/test_blind_sync_streaming.py`. The sandbox and the
input caps are still open.

Status 2026-10-28 (later): resource limits and input caps added. Every
ffmpeg/ffprobe run of the transports and of `strict_validate_h264_decode` now
goes through `run_video_tool` in the new module `src/core/video_tools.py`:

- Wall-clock timeout, default 600 s (was 1800 s and none for the strict
  decode check). The tool is killed when the timeout passes.
- Memory limit per tool process, default 8 GiB. It uses `RLIMIT_AS` on POSIX
  except macOS, and a Job Object on Windows. The Job Object also kills the
  tool when the verifier process dies.
- stdout and stderr go to temporary files. Only the first 1 MiB of stdout and
  the last 8 KiB of stderr are read back, so an error flood cannot fill the
  verifier's memory.
- Every untrusted input is opened with `-protocol_whitelist file -f h264`, so
  the demuxer cannot be steered to a network protocol or a playlist format.
  (ffmpeg 9.0.2 already refuses an HLS playlist named `.h264`; the forced
  format keeps that true on older versions.)
- File size is checked before any tool runs, default limit 4 GiB.
- Frame count and frame size are checked after the first ffprobe, default
  limits 100 000 frames and 4096 x 2304 pixels.

Each limit is set by an environment variable (`ZKSTEGO_VIDEO_TOOL_TIMEOUT_SECONDS`,
`ZKSTEGO_VIDEO_TOOL_MAX_MEMORY_BYTES`, `ZKSTEGO_VIDEO_MAX_INPUT_BYTES`,
`ZKSTEGO_VIDEO_MAX_FRAMES`, `ZKSTEGO_VIDEO_MAX_FRAME_PIXELS`). The error split
is kept. A malformed setting raises `ValueError` before the video is read,
because `_require_video_tools` parses the settings. A video above a limit
gives `valid=False`, with the variable name in the reason.

Tests: `src/runtest/test_video_tool_limits.py` (in the CI list). It covers
timeout kill, memory cap, bounded output, the caps through
`verify_video_proof`, and a fuzz of the full verify path (see below).

Still open:

- There is no OS sandbox (seccomp, AppContainer, container) and no
  file-system isolation. A memory-safety bug in an ffmpeg demuxer or decoder
  could still run code as the verifier user. Run the verifier as a separate
  low-privilege user, or in a container, where that matters.
- On Windows the tool starts a few milliseconds before it is placed in its
  Job Object.
- No CPU-time limit; the wall-clock timeout bounds each run.
- The Python carrier analysis and its worker processes
  (`src/core/parallel_analysis.py`) have no memory limit. Only the frame and
  resolution caps bound them.
- The embed-side ffmpeg validators in `src/bitstream/bitstream_ops.py` read
  the issuer's own cover and are not limited.

### R4. Dependency lock has no hashes (Medium)

`requirements.lock` pins exact versions but has no `--hash` lines, so
`pip install --require-hashes` cannot be used. `pqcrypto==1.0.0` provides
ML-DSA-65. It wraps C reference code from PQClean, which is not FIPS 140
validated.

Recommendation:

- Regenerate the lock with hashes (`pip-compile --generate-hashes` or
  `uv pip compile --generate-hashes`).
- Install with `--require-hashes` in CI.
- Record which PQClean commit `pqcrypto` 1.0.0 builds.

The CI workflow has the same gap: it runs `pip install --requirement
requirements.lock` without `--require-hashes`, and pins `actions/checkout@v4`,
`actions/setup-python@v5` and `actions/upload-artifact@v4` by tag, not by
commit SHA. Its `permissions` block is `contents: read`, which limits what a
compromised action could do.

Status 2026-10-28: fixed except the action pins and the PQClean commit. The
direct pins moved to `requirements.in`; `requirements.lock` is generated from it
with `uv pip compile --generate-hashes` (31 packages, the same versions as the
benchmark environment). CI installs with `--require-hashes`. A clean
`--require-hashes` install into a new venv passed the KAT, BDLOP and ML-DSA
tests.

### R5. Results and checks lag the production parameter set (Medium)

Production is `bdlop-open-128-v3` (`src/lattice_zk/params.py`). Every
`benchmark/results/q2/e2e_*.json` run used v1. v1 is below the 128-bit
quantum target: binding 127 and primal hiding 125 quantum bits
(`research/bdlop_params/bdlop_open_128.estimate.json`), and 123 bits under the
dual-hybrid attack (`README.md` in this folder). `scripts/repro.py:37` still checks
`PRODUCTION_PARAMETER_NAME = "bdlop-open-128-v2"`. `ARTIFACT.md` and parts of
`docs/handoff/` also name v2.

The v3 envelope is 8 741 bytes, against 7 589 bytes for v1. A clip that fit the
v1 envelope may not fit v3.

Recommendation:

- Re-run the end-to-end sweep with v3.
- Set `PRODUCTION_PARAMETER_NAME` from `params.BDLOP_OPEN_128.name` instead of
  a literal.

Status 2026-10-28 (working tree, not committed):

- `scripts/repro.py` now checks `bdlop-open-128-v3`. Its default chunk size
  for `small` is 8 800 B for T1 and 4 400 B for magnitude, so the 8 741-byte
  envelope fits one segment of 100 frames (T1) or two of 100 frames
  (magnitude).
- Four v3 runs passed (T1, magnitude, STC and in-band; see "What was run").
- Still open: the result tables in `benchmark/results/q2/` are v1, and
  `scripts/ops/system_e2e.sh` and `scripts/ops/rerun_v2_eval.sh` still name v2
  with chunk sizes 4 200 and 8 200 B.

Status 2026-10-28, later (committed):

- The v2 ops scripts are marked superseded.
- `scripts/ops/rerun_v3_eval.sh` re-ran the paper's CIF and 4CIF main rows
  with v3 into `benchmark/results/q2_v3` (see its `README.md`). 23 of 24 runs
  embedded and verified from the stego video alone. Replay and one-bit tamper
  were rejected on all four cases that check them.
- City CIF with magnitude carriers no longer fits: 300 frames hold 7 956
  payload bytes, less than the 8 741-byte envelope.
- With the larger envelope, T1 sign carriers packed into one segment are
  detectable on Container as well as on Hall Monitor (min p 0.015 and
  3.7e-05). Magnitude carriers stay at p >= 0.99.
- The manuscript was removed. `latticezk_q2_report --results
  benchmark/results/q2_v3` writes the v3 `SUMMARY.md` and tables.

### R6. No limit on outstanding sessions in the issuer (Low)

`SessionChallengeStore.issue` inserts a row on every call. Expired rows are
deleted (`src/registry/zkp_sessions.py:141`), but nothing limits how many live
rows exist. The development HTTP issuer binds to loopback only and says it has
no authentication or rate limit (`src/registry/zkp_session_http.py:139-161`).
A local process can therefore grow the database until the TTL expires.

The HTTP handler is otherwise careful:

- It rejects `Transfer-Encoding`, duplicate `Content-Length` and bodies over
  64 KiB.
- It does not log requests.
- It sends `no-store` and a restrictive CSP.

Recommendation: add a maximum number of live sessions, and rate-limit in front
of any non-development issuer.

Status 2026-10-28: fixed. `SessionChallengeStore` takes `max_live_sessions`
(default 10 000). `issue` counts unexpired rows after deleting expired ones and
raises `SessionLimitExceeded` when the store is full. Consumed rows still count,
because they are the replay tombstones until they expire. The HTTP issuer
answers 429 `too_many_live_sessions` and has a `--max-live-sessions` flag.
Tests: `test_live_session_cap_refuses_until_rows_expire`,
`test_full_session_store_returns_429`. A rate limit in front of a
non-development issuer is still the deployment's job.

### R7. Private files rely on POSIX mode bits (Low)

The CLI writes secret files (credential randomness, signing keys) with
`os.open(..., O_EXCL, 0o600)` (`src/lattice_zk/cli.py:76`). On Windows the mode
has no effect, so the file inherits the directory ACL. The one test that checks
the mode is skipped on Windows.

Recommendation: on Windows, set an owner-only ACL, or document that key
directories must already be private.

Status 2026-10-28: fixed. `src/core/private_files.open_new` creates secret
files on Windows with `CreateFileW(CREATE_NEW)` and the security descriptor
`D:P(A;;FA;;;<current user SID>)`: a protected DACL with one full-access entry
for the current user. The DACL is set when the file is created, so there is no
window with the inherited ACL. POSIX keeps `O_EXCL` with mode `0o600`.
`test_secret_files_have_a_protected_owner_only_dacl` checks the `icacls` output
on Windows. Administrators can still take ownership.

### R8. Sync key length differs between code and docs (Low)

`CLAUDE.md` says the sync key is 64 hex characters (32 bytes). The CLI accepts
16 bytes or more (`src/lattice_zk/cli.py:110`). A 16-byte key still gives
128-bit security for carrier order. It conflicts with the 32-byte keys used
everywhere else.

Recommendation: require 32 bytes, or change the docs to say "at least 16
bytes".

Status 2026-10-28: fixed. The CLI requires exactly 64 hex characters, the same
as the verifier. `docs/CABAC_SUPPORT.md` and `docs/LATTICE_ZK_BDLOP_PLAN.md`
now say 32 bytes.

### R9. ML-DSA uses a prefix instead of the FIPS 204 context string (Low)

Registry and beacon signatures separate domains by prefixing the message
before `LatticeSigner.sign` (`src/registry/lattice_pq.py:24-41`). FIPS 204 gives
the same separation with its context string. The prefix approach is sound
while every signer under the key uses unique prefixes. It is not
interoperable with other FIPS 204 signers that use a context string.

Recommendation: keep the current format, and record it in the spec. Use the
context string if the format changes again.

### R10. Small margins in two numeric limits (Low)

- `fast_ring` computes exact products in float64 from 15-bit limbs.
  `MAX_TERMS` (`src/lattice_zk/fast_ring.py:23`) is
  2^53 / (2 · (2^15 − 1)^2) = 4 194 560 terms. (An earlier draft of this
  review said about 4 096; that was wrong.) The largest sum in v3 BDLOP uses
  15 × 256 = 3 840 terms. The widest registered proof,
  `bdlop-payload-range-128-v2`, bounds its sums at 15 104 terms. The margin
  is about 270×. Line 75 raises an error
  when a sum exceeds the limit, so the code does not fail silently.
- The v3 challenge space is about 2^257. The required minimum is 2^256
  (`src/lattice_zk/params.py:22`, checked at line 143). A small change to κ
  or N would fall below it.

Recommendation: add a test that asserts both margins for every registered
parameter set, so a new set fails in CI and not at run time.

Status 2026-10-28: tested. `src/runtest/test_latticezk_numeric_margins.py`
collects every parameter set from the module namespaces and checks that the
float64 limit is exact, that each binary and range set fits under it, that
the TOY binary and range proofs stay within the computed bound, that
production BDLOP sets reach 2^256 challenges and that production binary and
range sets reach 128-bit soundness. The challenge-space margin is still about
one bit; the test only makes a set that loses it fail in CI.

### R11. Unused proof code in the registry module (Low)

`src/registry/lattice_pq.py` still holds `LatticeZkProof`, `LatticeZkReceipt`,
`LatticeKem` and `LatticeReceipt`. These come from the earlier sidecar design.
The production path imports only `LatticeSigner` (`cli.py:39`,
`zkp_registry.py:18`, `epoch_challenges.py:43`). The old proof does use
rejection sampling, but it is a separate, unreviewed protocol.

Recommendation: move the unused classes to `src/legacy/`.

Status 2026-10-28: fixed. `LatticeZkProof`, `LatticeZkReceipt`, `LatticeKem`,
`LatticeReceipt` and the reference packing helpers moved to
`src/legacy/lattice_receipts.py`. `src/registry/lattice_pq.py` now holds only
`LatticeSigner` and `LATTICE_SIGNATURE_ALGORITHM`.

### R12. Registered mode links all videos of one credential (Info)

In registered mode the commitment is a registry entry. Its relation id includes
the holder id digest. Every video from one credential therefore verifies
against the same registry record, so a verifier can link them. The proof hides
the committed payload, not which credential was used. This is by design.

Recommendation: state it in the user-facing docs. Unlinkable credentials would
need a different proof, for example a set-membership proof over a group of
commitments.

### R13. Offline epoch mode accepts each distinct video once per verifier (Info)

`OfflineReplayLedger` records `(challenge digest, statement id)` under
`BEGIN IMMEDIATE` and `INSERT OR IGNORE`, so concurrent verifiers cannot both
accept one statement (`src/registry/epoch_challenges.py:263-278`). Two limits
remain:

- The ledger is local. Two verifiers each accept the same video once.
- The statement id includes the video digest, so a holder can make many
  distinct videos under one beacon, and each one is accepted.

The module docstring states the first limit.

### R14. Known limits from the spec (Info)

From spec §7 and `QUESTIONS.md`:

- Ring arithmetic, sampling and rejection loops are not constant time. Timing
  of the prover can leak the abort count and the secret randomness.
- The zero-knowledge and soundness arguments are in the classical random
  oracle model. Post-quantum security of Fiat–Shamir with aborts is argued,
  not proven (Q10).
- Extraction gives a relaxed opening with ℓ∞ bound 8κB (Q2).
- The code is unaudited.

T1 sign carriers are detected by the CNN steganalysis in
`benchmark/results/q2/`. Use magnitude carriers where hiding matters.

## Checked and found correct

- **Sampling** (`src/lattice_zk/sampling.py`): uniform and bounded draws use
  rejection, not modulo reduction. The ternary sampler and SampleInBall read
  from a SHAKE stream.
- **Opening proof** (`src/lattice_zk/opening_proof.py`):
  - The mask is uniform on [−γ+1, γ].
  - The abort bound is B = γ − κ − 1, which makes z uniform on [−B, B].
  - Attempts stop at 512.
  - The transcript hashes the domain, parameter id, length-prefixed statement,
    commitment and w (lines 55-61).
  - The seed compare uses `hmac.compare_digest`.
- **Hedged mask key**: the key mixes 32 bytes from `os.urandom` with the
  statement, commitment and witness. It is domain-tagged by protocol and
  parameter id, except for the frozen v1 derivation (D7). The same holds for
  `equality_proof.py:126`, `binary_proof.py:509` and
  `payload_range_proof.py:534`. Their transcripts are domain-separated and
  their verifiers use `hmac.compare_digest`.
- **Commitment randomness** (`src/lattice_zk/bdlop.py:159`) uses
  `os.urandom(32)` unless a test passes a seed.
- **Decoding** (`codec.py`, `bdlop.py`, `video_proof.py`): fixed lengths,
  padding and coefficient bounds are checked. Non-canonical input is rejected.
- **Parameter checks**: the invertibility condition, binding 8κB < q/2, and
  the 2^256 challenge-space floor are checked when a set is constructed.
- **Session store** (`src/registry/zkp_sessions.py`):
  - Challenges come from `secrets.token_bytes`.
  - Consume is one atomic `UPDATE` under `BEGIN IMMEDIATE`.
  - Expiry is checked again after verification.
  - `:memory:` is refused.
  - A failed verification leaves the session unspent, by design.
- **Registry** (`src/lattice_zk/video_pipeline.py:297-330`):
  - The signature is verified before any record is used.
  - `minimum_epoch` is a required keyword argument, and the CLI requires
    `--minimum-epoch`.
  - Exactly one record must match the descriptor.
  - The `minimum_epoch=0` default in `verify_statement_binding` applies only to
    the `lazer-v1` path (D10).
- **ML-DSA wrapper**: key and signature lengths are checked.
  `InvalidSignatureError` is caught and returns `False`. A manual test returned
  `False` for a bad signature, a changed message and another key.
- **Verify pipeline** (`src/lattice_zk/video_pipeline.py:515-611`):
  - Extraction errors become `valid=False`.
  - Extracted chunks must equal the canonical chunking of the envelope.
  - The statement is rebuilt from verifier pins and the received video.
  - The session is consumed only after the proof verifies.
- **Analysis cache** (`src/core/analysis_cache.py`): in memory only, keyed by
  the SHA-256 of the file content. The old persistent pickle cache was
  removed.

## Recommended next steps

Done on 2026-10-28: the skipped tests, `repro.py small --security-checks`, the
CABAC fuzz, and the `repro.py` parameter-name fix.

Also done on 2026-10-28: the hashed lock with `--require-hashes` in CI (R4)
and the ffmpeg/ffprobe version check (R3).

Also done on 2026-10-28: resource limits and input caps for ffmpeg/ffprobe,
and a fuzz of the full `verify_video_proof` path (R3).

1. Run the verifier under an OS sandbox or as a separate low-privilege user
   (R3, residual).
2. Pin the CI actions by commit SHA and record the PQClean commit behind
   `pqcrypto` 1.0.0 (R4).
3. Publish or archive the Foreman source with a URL in
   `scripts/data_manifest.json`, so the blind-sync integration test can run on
   a clean machine.
