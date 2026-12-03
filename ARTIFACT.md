# Artifact: lattice-ZK proofs carried inside H.264 video

This file tells a reviewer how to rerun the evaluation of the lattice
zero-knowledge video system (`src/lattice_zk/`, production parameter set
`bdlop-open-128-v3`). It covers the unit tests (about 90 s), one short
end-to-end run (10-15 min) and the full sweep (tens of hours).
Run every command from `VideoLevel/`. Each step has a PowerShell (`.ps1`) and a
POSIX (`.sh`) wrapper in `scripts/`. Both call `scripts/repro.py`, which needs
only the standard library.

Status: research prototype. The authors implemented the protocol from
published papers, and nobody has audited it (see `docs/LATTICE_ZK_BDLOP_SPEC.md`).

All quoted results are in `benchmark/results/v3/`. They come from one host and
one commit (section 2). Every report records the commit, the parameter set and
the SHA-256 of its input cover.

## 1. Contents

| Path | What it is |
|---|---|
| `src/lattice_zk/` | BDLOP commitment, opening / equality / linkage / binary / range proofs, video statement and envelope, embed/verify pipeline, role-separated CLI |
| `src/transport/`, `src/core/`, `src/bitstream/` | Carrier analysis, chunk framing (ZKBC v1/v2), GOP policy, canonical video digest, CAVLC patching |
| `src/registry/` | ML-DSA-signed relation registry, one-use verifier sessions (SQLite), ML-DSA-65 signer |
| `research/bdlop_params/` | Core-SVP estimate (`estimate.py`, output `bdlop_open_128_v3.estimate.json`), lattice-estimator cross-check (`lattice_estimator_crosscheck_v3.json`, `CROSSCHECK.md`), known-answer vectors (`kat.py`, `kat_v3.json`; `kat_v1.json` and `kat_v2.json` keep old stego videos verifiable) |
| `benchmark/latticezk_*.py` | Evaluation drivers: capacity scan, E2E, sweep, steganalysis, benchmarks, attack suite, Groth16 re-run, reports |
| `benchmark/latticezk_v3_cases.json` | The 23 E2E cases of the sweep |
| `benchmark/latticezk_gop_cases.json` | GOP > 1 cases |
| `benchmark/results/v3/` | Every quoted result (JSON, `SUMMARY.md`, `report/`) |
| `benchmark/results/cnn_v1/` | CNN steganalysis, needs a GPU, not re-run for v3 (README inside) |
| `benchmark/results/hd_v2/` | 720p/1080p carrier order and memory profile; the HD sources are not in the manifest (README inside) |
| `scripts/ops/run_v3_eval.sh`, `scripts/ops/run_v3_extras.sh` | The two scripts that produced `benchmark/results/v3/` |
| `docs/proofs/` | Security model and proofs (LaTeX, `latexmk -pdf proofs.tex`) |
| `explainer/` | Static site that presents the results; `explainer/tools/export_data.py` generates its data from `benchmark/results/v3/` |
| `scripts/` | Reproduction wrappers, `repro.py`, `data_manifest.json` (URLs and SHA-256 of all inputs) |
| `conftest.py`, `pytest.ini` | Skip tests whose gitignored local data is missing |
| `../.github/workflows/videolevel-latticezk.yml` | CI: the unit-test step on Ubuntu, Python 3.12 |

The video data is not in git (`data/` is ignored). Section 3 explains how to
get it.

## 2. Environment used for the reported numbers

| | |
|---|---|
| CPU | AMD Ryzen 5 5625U, 6 cores / 12 threads |
| RAM | 32 GB (31.4 GiB visible to the OS) |
| GPU | NVIDIA RTX 3050 Laptop (not used by any step below) |
| OS | Windows 11 Pro 10.0.26200 |
| Python | 3.12.13 (CPython, `.venv312`) |
| FFmpeg | 9.0.2, gyan.dev "full" build, with libx264 and libvmaf |

The covers in `data/encoded/` were encoded earlier with FFmpeg 8.0.1 (section
3.2). Their hashes match `scripts/data_manifest.json`, so the v3 runs used the
same cover bytes as the earlier runs.

Python packages: `requirements.lock` pins the direct dependencies. The full
environment was:

```text
cffi==2.1.1  cloudpickle==3.1.2  colorama==0.4.6  contourpy==1.4.0  cryptography==50.0.1
cycler==0.12.1  fonttools==4.67.0  ImageIO==2.38.1  iniconfig==2.3.1  joblib==1.6.0
kiwisolver==1.5.1  lazy-loader==0.6  matplotlib==3.11.2  networkx==3.7  numpy==2.5.3
packaging==26.3  pillow==13.0.0  pluggy==1.7.0  pqcrypto==1.0.0  psutil==7.2.2
pycparser==3.12  Pygments==2.21.0  pyparsing==3.3.3  pytest==9.1.1  python-dateutil==3.0.0
scikit-image==0.26.0  scikit-learn==1.7.2  scipy==1.18.1  six==1.17.0  threadpoolctl==3.7.0
tifffile==2026.10.15  tzdata==2026.5
```

Install:

```bash
python -m venv .venv312                      # Python 3.12
.venv312/bin/python -m pip install -r requirements.lock     # Windows: .venv312\Scripts\python.exe
```

The wrappers use `.venv312` if it exists, otherwise `python3`/`python` (or
`py -3.12` on Windows). Set `PYTHON` (`$env:PYTHON` in PowerShell) to choose
another interpreter. `ffmpeg` and `ffprobe` must be on `PATH`. Encoding needs
an FFmpeg build with libx264, and the VMAF step needs libvmaf.

Timings depend on the machine. Most of the embed and verify time is the CAVLC
analysis, which is single-threaded pure Python. The proof itself is small in
comparison: see `crypto_bench.json` for prove and verify times. The sweep ran
one case at a time (`--workers 1`) with 2 analysis workers
(`ZKSTEGO_ANALYSIS_WORKERS=2`), so its timings are not inflated by parallel
cases.

## 3. Data

### 3.1 Sources

All sequences come from the Xiph.org "derf" collection,
`https://media.xiph.org/video/derf/y4m/<file>`. Put them in `data/raw/`.

| File | URL | Frames | Bytes | SHA-256 |
|---|---|---:|---:|---|
| `akiyo_cif.y4m` | https://media.xiph.org/video/derf/y4m/akiyo_cif.y4m | 300 | 45 621 044 | `0f7a1f997930217d601ab324b1428859fdb599dde8d33772a24bfe2803a9b067` |
| `city_cif.y4m` | https://media.xiph.org/video/derf/y4m/city_cif.y4m | 300 | 45 621 038 | `2f99e08e66376c0a0acc9c7349aef7f61020be8fbfe6440bdb0c7ec7d05bb30f` |
| `coastguard_cif.y4m` | https://media.xiph.org/video/derf/y4m/coastguard_cif.y4m | 300 | 45 621 044 | `ae4052051ee9d77236ced5b231239dec97831c66faea3d7b70694e222ce00c43` |
| `container_cif.y4m` | https://media.xiph.org/video/derf/y4m/container_cif.y4m | 300 | 45 621 044 | `45abe3a99a0e2914742b3eecf474335362e31921bc0b30eef1dd45bb42df82be` |
| `deadline_cif.y4m` | https://media.xiph.org/video/derf/y4m/deadline_cif.y4m | 1374 | 208 944 224 | `4498852bf8f18d0c56957a4eff9611e3a851bfa9087e6ac8efffdadf2d02b964` |
| `football_cif.y4m` | https://media.xiph.org/video/derf/y4m/football_cif.y4m | 260 | 39 538 238 | `941d255821a877a4ed476cbeb8b9a2c0c6f72cfab86927afb5e355eb46a99956` |
| `hall_monitor_cif.y4m` | https://media.xiph.org/video/derf/y4m/hall_monitor_cif.y4m | 300 | 45 621 044 | `d0d4d6ebd137378bb5a7448c04d0cb73c20458a91d41d0f00cb090bd84bedd93` |
| `city_4cif.y4m` | https://media.xiph.org/video/derf/y4m/city_4cif.y4m | 600 | 364 957 238 | `06f9c001df816babf514a5713e8d4618233a217a39335e0810421a1519fd248e` |
| `crew_4cif.y4m` | https://media.xiph.org/video/derf/y4m/crew_4cif.y4m | 600 | 364 957 238 | `5faf4fc764a683ac1b97b5016ec940f61afa20c7a914fb80b5da82f6e9b04de1` |
| `harbour_4cif.y4m` | https://media.xiph.org/video/derf/y4m/harbour_4cif.y4m | 600 | 364 957 238 | `704c23e818baba916e28b83c193918c8e70ccc63ccf20d012017278402527950` |
| `soccer_4cif.y4m` | https://media.xiph.org/video/derf/y4m/soccer_4cif.y4m | 600 | 364 957 238 | `fb7f392cb7b4eb8bd3bc1de5b40b927237a98ca1a25aea509238ac949106438f` |
| `foreman_cif_300f.y4m` | none (see note) | 300 | 45 621 058 | `8594d27de626d4ed6d76883247796b185ab31c7695bf174eedab55bd0de1adb9` |

`foreman_cif_300f.y4m` is not a byte copy of the derf `foreman_cif.y4m` (its
header is `F10:1 A1:1 C420jpeg`), and nobody recorded the command that
converted it. Only one capacity row depends on it
(`capacity_seg0_foreman_q22.json`, Foreman "cannot carry the envelope"), and
the scripts treat it as optional.

### 3.2 Encoding

All covers are x264 Baseline (CAVLC), all-intra, fixed QP:

```bash
ffmpeg -i data/raw/<clip>.y4m [-frames:v N] -c:v libx264 -profile:v baseline \
       -g 1 -bf 0 -qp <QP> -threads <T> -f h264 data/encoded/<clip>_q<QP>_g1.h264
```

`-threads` is 9 for CIF and 18 for 4CIF. x264 writes its option string, thread
count included, into an SEI NAL unit. With FFmpeg 8.0.1 / x264 core 165 r3223
and these thread counts, the command reproduces the reference files byte for
byte. A different x264 build or thread count gives the same decoded pixels for
these all-intra encodes (checked for Container with 4 and 9 threads), but the
SEI bytes change, and so do the SHA-256 and the statement IDs. Carrier
positions and the measured quantities should not change, but this has not been
tested.

Derived covers:

| Cover | Command difference |
|---|---|
| `coastguard_cif_q22_g1_3000f.h264` | `-stream_loop 9` before `-i` (the 300-frame clip looped 10 times; say so when you quote it) |
| `deadline_cif_q22_g1_1000f.h264` | `-frames:v 1000` |

`scripts/data_manifest.json` lists every cover, its source, QP, thread count
and full SHA-256. To check or create everything:

```bash
sh scripts/prepare_data.sh               # verify data/raw, encode missing covers, verify hashes
sh scripts/prepare_data.sh --download    # also fetch missing Y4M files (about 2.0 GB)
sh scripts/prepare_data.sh --strict-encoded   # fail instead of warn on a cover hash mismatch
```

```powershell
powershell -ExecutionPolicy Bypass -File scripts\prepare_data.ps1 --download
```

A wrong Y4M hash is always an error. A wrong cover hash is a warning unless
you give `--strict-encoded`. The Foreman cover is never an error, because its
mismatch is known.

## 4. How to run

### 4.1 Unit tests (about 90 s, no data needed)

```bash
sh scripts/run_unit_tests.sh                     # POSIX
powershell -ExecutionPolicy Bypass -File scripts\run_unit_tests.ps1   # Windows
python scripts/repro.py unit-tests --junit-xml tmp/unit_tests.junit.xml
```

The script first checks that every file in `src/lattice_zk`,
`research/bdlop_params`, `benchmark` and `scripts` compiles. It then runs 29
pytest files and five script-style suites:

- 12 lattice-ZK test files (`LATTICE_ZK_PYTEST` in `scripts/repro.py`);
- 17 test files of modules the pipeline uses (`TOUCHED_MODULE_PYTEST`: carrier
  analysis and its cache, RBSP patching, chunk framing, blind transport,
  sessions, session HTTP);
- 5 script-style suites (`SCRIPT_SUITES`: lattice PQ stack, relation registry,
  video ZKP statement contract, context relation, fail-closed SIS prototype).

It exits non-zero if any of them fails. Some fixtures are synthesised with
`ffmpeg` (libx264) at run time. Tests that read a gitignored cover are skipped
with a reason when the file is absent (`conftest.py`, marker `needs_data`). CI
runs the same script.

The reference run on the v3 host is `benchmark/results/v3/unit_tests.junit.xml`.

### 4.2 Known-answer vectors (about 10 s)

`src/runtest/test_latticezk_kat.py` (part of 4.1) regenerates the vectors for
v1, v2 and v3 and compares them with the committed files. To do it by hand
for the production set:

```bash
mkdir -p tmp
python research/bdlop_params/kat.py --parameter-set BDLOP_OPEN_128_V3 --output tmp/kat_check.json
cmp tmp/kat_check.json research/bdlop_params/kat_v3.json      # Windows: fc /b; no output = identical
```

### 4.3 Parameter estimation

`estimate.py` uses the CRYSTALS security-estimates scripts at a pinned commit:

```bash
git clone https://github.com/pq-crystals/security-estimates
git -C security-estimates checkout 75c26949a902ca297b181375bfb7cfaf22cce784
python research/bdlop_params/estimate.py --estimator security-estimates \
       --parameter-set BDLOP_OPEN_128_V3 --output tmp/bdlop_open_128_v3.estimate.json
```

Compare the result with `research/bdlop_params/bdlop_open_128_v3.estimate.json`:

| Problem | Classical / quantum bits (core-SVP) |
|---|---|
| M-SIS, binding | 172 / 156 |
| M-LWE, hiding, primal | 169 / 153 |
| M-LWE, hiding, dual-hybrid (lattice-estimator) | 164.9 / 150.3 |

The dual-hybrid row is the weakest attack and the claimed hiding level. It
comes from the independent lattice-estimator run
(`research/bdlop_params/lattice_estimator_crosscheck_v3.json`; the procedure
and container are in `CROSSCHECK.md`).

### 4.4 Short end-to-end reproduction (10-15 min, < 2 GB RAM)

```bash
sh scripts/reproduce_small.sh            # default: first 100 frames of data/encoded/container_cif_q22_g1.h264
powershell -ExecutionPolicy Bypass -File scripts\reproduce_small.ps1
```

The script cuts the first 100 pictures of the cover at access-unit
boundaries. The cut is a byte prefix of the cover, so there is no re-encoding.
It then runs `benchmark.latticezk_video_e2e` with the production parameter
set (`BDLOP_OPEN_128`, which is `bdlop-open-128-v3`) in registered mode. That
run does these steps:

1. It creates an issuer key, a signed registry, a credential and a one-use session.
2. It embeds the 8 741-byte envelope.
3. It verifies from the stego video alone.

Finally the script checks the report: production parameters, registered mode,
expected envelope size, verification succeeded, payload absent from the
output. The report, log and cut go to `tmp/repro_small/run-<timestamp>/`.

Carrier choice: the registered envelope needs about 70 kbit. A 100-frame CIF
cut at QP 22 has 10-51 kbit of magnitude-LSB carriers but 470-550 kbit of
trailing-one sign carriers. The short run therefore uses `--carrier t1` with
an 8 800-byte chunk (one segment). To exercise the default magnitude carrier,
use 200 frames: `--carrier magnitude --frames 200` (chunk 4 400 B; about
15 min). `--security-checks` also replays the consumed session and verifies a
copy with one flipped bit. Both must be rejected, and each check costs one
more full verification.

Reference run on the v3 host: section 7.

### 4.5 Full reproduction (tens of hours)

`benchmark/results/v3/` was produced by two scripts, run one after the other
on an otherwise idle host:

```bash
bash scripts/ops/run_v3_eval.sh      # sweep, in-band linkage, learned steganalysis, benchmarks, VMAF, report
bash scripts/ops/run_v3_extras.sh    # Groth16 re-run, GOP, adaptive carriers and chunks, unit tests,
                                     # short reproduction, system E2E check, report
```

Both scripts log each step to `tmp/v3/logs/`, record the commit and FFmpeg
version in `tmp/v3/logs/progress.txt`, and skip steps whose output exists. A
restart therefore resumes where the run stopped.

| Step | Driver | Output in `benchmark/results/v3/` |
|---|---|---|
| Sweep, 23 cases (11 with replay and one-bit tamper checks) | `benchmark.latticezk_q2_sweep --cases benchmark/latticezk_v3_cases.json --workers 1` | `e2e_*.json`, `steg_*.json`, `capacity_*_reg*.json`; stego videos and ML features in `tmp/v3/` |
| In-band + linkage on the 3 000-frame Coastguard loop | `benchmark.latticezk_video_e2e` | `e2e_coastguard3000f_q22_inband_link.json` |
| Learned steganalysis (leave-one-clip-out, 5 CIF clips) | `benchmark.latticezk_ml_steganalysis evaluate` | `ml_eval.json` |
| Proof benchmarks | `latticezk_crypto_bench --runs 30`, `latticezk_binary_proof_bench`, `latticezk_payload_range_proof_bench` | `crypto_bench.json`, `binary_proof_bench.json`, `payload_range_proof_bench.json` |
| ML-DSA-44/65 on the same host | `benchmark.latticezk_baselines --groth16-runs 0` | `baselines.json` |
| Size, bitrate, VMAF against cover and source | `benchmark.latticezk_lay_metrics --with-source` | `lay_metrics.json` |
| Per-frame PSNR and the cause of the worst frames (8 stego/cover pairs from `tmp/v3/`) | `benchmark.latticezk_frame_quality --pair NAME COVER STEGO ...` | `frame_quality.json` |
| Attack suite (45 tampering and misconfiguration cases) | `benchmark.latticezk_attack_suite` | `attack_suite.json` |
| Groth16 / PLONK of the earlier project, same host | `benchmark.latticezk_groth16_rerun` | `groth16_rerun.json` |
| GOP > 1 | `benchmark.latticezk_gop_eval --cases benchmark/latticezk_gop_cases.json` | `gop_*.json` |
| Syndrome-trellis (adaptive) carriers, 200-frame cuts | `latticezk_adaptive_sim`, `latticezk_adaptive_e2e` | `adaptive_sim.json`, `adaptive_e2e.json` |
| Adaptive chunking (ZKBC v2) | `latticezk_video_e2e --adaptive-chunks`, `latticezk_adaptive_chunk_plan` | `adaptive_chunk_e2e_uneven_cif_q22_reg.json`, `adaptive_chunk_plan_4cif.json` |
| Unit tests | `scripts/repro.py unit-tests --junit-xml` | `unit_tests.junit.xml` |
| Short reproduction | `scripts/repro.py small --security-checks` | `repro_small.json` |
| Every system mode, end to end | `scripts/ops/system_e2e_v3.sh`, `system_e2e_summary.py` | `system_e2e_check.json` |
| Reports | `benchmark.latticezk_q2_report --results benchmark/results/v3` | `SUMMARY.md`, `report/tables/*.tex`, `report/figures/*.pdf` |

The capacity scans do not depend on the parameter set. The scans of the
hash-checked covers were copied into `benchmark/results/v3/` before the run.

`scripts/repro.py all` (wrappers `reproduce_all.sh` / `.ps1`) runs the same
evaluation steps as `run_v3_eval.sh`. It also runs the capacity scans, two
embedding simulations and two extra reports, and it can download and encode
the data first:

```bash
sh scripts/reproduce_all.sh --workers 1            # resumable; add --download on a fresh machine
```

Resource limits: one CIF E2E run uses 1-3 GB RAM. A 4CIF run peaks near 7 GB
with 8 analysis workers, so the scripts set `ZKSTEGO_ANALYSIS_WORKERS=2`.
`--fresh` first moves `benchmark/results/v3` and `tmp/v3` aside (to
`*.bak-<timestamp>`; nothing is deleted), so that every step reruns.

Each report records the SHA-256 of its input cover (`input_video_sha256`) and
of the stego output. Compare them with `scripts/data_manifest.json` to see
whether a rerun used the same covers. Stego bytes, statement IDs and timings
differ from run to run, because every run draws fresh keys, a fresh session
and a fresh sync key.

## 5. Where each result is used

The manuscript was removed on 2026-10-28. The explainer site (`explainer/`)
presents the results. `explainer/tools/export_data.py` reads
`benchmark/results/v3/` and writes `explainer/data/results.js`. Never edit that
file by hand; regenerate it after a rerun.

| Result | Result file(s) in `benchmark/results/v3/` |
|---|---|
| Parameters and security bits | `research/bdlop_params/bdlop_open_128_v3.estimate.json`, `lattice_estimator_crosscheck_v3.json` |
| Capacity per clip | `capacity_*.json` |
| End-to-end runs (sizes, timings, PSNR, SSIM, replay and tamper checks) | `e2e_*.json` (`.skipped.json`: the envelope did not fit) |
| VMAF, file size, bitrate | `lay_metrics.json` |
| Why some frames fall below 40 dB (error propagation, changed coefficients per frame) | `frame_quality.json` |
| Classical steganalysis | `steg_*.json` |
| Learned steganalysis | `ml_eval.json`; CNN in `../cnn_v1/` |
| Proof sizes and timings | `crypto_bench.json`, `binary_proof_bench.json`, `payload_range_proof_bench.json` |
| Comparison with ML-DSA and Groth16 / PLONK | `baselines.json`, `groth16_rerun.json` |
| Attack suite | `attack_suite.json` |
| GOP > 1, adaptive carriers, adaptive chunks | `gop_*.json`, `adaptive_*.json` |
| Functional check of every mode | `system_e2e_check.json` |
| Unit tests, short reproduction | `unit_tests.junit.xml`, `repro_small.json` |
| Tables and figures | `SUMMARY.md`, `report/` |
| Known-answer vectors | `research/bdlop_params/kat_v3.json` |

## 6. Tests that need local data

The CI subset runs on a clean checkout. Tests in it that read gitignored data
are skipped when the file is absent (marker `needs_data`). The older phase
suites (`src/runtest/run_all.py`, most of `src/runtest/legacy/`) target the
pre-lattice system, need the covers in `data/encoded/`, and are not part of
this artifact.

## 7. Reference run of `reproduce_small`

`benchmark/results/v3/repro_small.json` is the report of
`scripts/repro.py small --security-checks` on the v3 host: the first 100
frames of `container_cif_q22_g1.h264`, T1 carrier, chunk 8 800 B, with the
replay and one-bit tamper checks.

Result of the reference run (2026-11-20): verified from the stego video alone
(`verify_reason: ok`), envelope 8 741 B (`bdlop-open-128-v3`), consumed-session
replay rejected, one-bit tamper rejected. All 100 frames carry bits; decoded
PSNR 43.79 dB, SSIM 0.9951, luma worst frame 39.29 dB. Embed 109 s, verify
93 s, about 6 minutes for the whole command including the cut and the checks.

The unit-test reference run (`benchmark/results/v3/unit_tests.junit.xml`, same
host, Windows 11, CPython 3.12) gives 483 passed and 2 skipped pytest cases
(485 in total, 632 s) and every script-style suite passing. The two skips are
the POSIX file-mode test, which cannot run on Windows, and a test that needs
the gitignored cover `foreman_cif_g8_300f_b800k.h264`.

The CABAC and robust tests are not in the CI lists and were run by hand on the
same host (`pytest src/runtest/test_cabac_*.py src/runtest/test_robust_*.py`):
92 passed, 30 skipped. Every skip is a test that needs
`data/raw/foreman_cif_300f.y4m`, which is not in `scripts/data_manifest.json`.

`benchmark/results/v3/system_e2e_check.json` is the summary of
`scripts/ops/system_e2e_v3.sh`: one end-to-end run of each of 8 system modes
(registered magnitude, in-band magnitude with credential linkage, T1, STC,
adaptive chunks, codec policy v1, GOP 8, in-band with a 32-byte payload range
proof). All 8 verify from the stego video alone and reject the consumed-session
replay and the one-bit tamper (`all_verified`, `all_replay_rejected`,
`all_tamper_rejected` true, `missing_reports` empty). The range-proof mode
carries a 63 094 B envelope over 3 000 frames: embed 898 s, verify 387 s. Its
first run hit the old 60-minute limit during the tamper check, after verify and
replay had passed; it was re-run alone with the current 2-hour limit.
