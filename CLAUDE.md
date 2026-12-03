# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

Research prototype (unaudited): a post-quantum lattice zero-knowledge proof (BDLOP commitment + Fiat–Shamir-with-aborts opening proof, Baum et al. SCN 2018, self-implemented) embedded inside an H.264 video and verified **from the stego video alone** — no sidecar, no cover. The proof is bound to a canonical video digest, the carrier positions, a one-use verifier session challenge, and an ML-DSA-65-signed relation registry.

This directory (`VideoLevel/`) is the project root for all commands: `pytest.ini` sets `pythonpath = .`, imports are `from src...`, modules run as `python -m src.lattice_zk.cli`, `python -m benchmark.latticezk_video_e2e`. The parent repo also has an older image-level README; ignore it for video work.

Runtime: Python 3.12, `ffmpeg`/`ffprobe` 8.x with libx264 on `PATH`, packages from `requirements.lock`. Wrappers pick `.venv312` if present; override with `PYTHON=` / `$env:PYTHON`.

## Commands

```bash
# Unit tests: syntax check + pytest on a curated file list + 5 script-style suites (~90 s, no data needed)
sh scripts/run_unit_tests.sh
powershell -ExecutionPolicy Bypass -File scripts\run_unit_tests.ps1
python scripts/repro.py unit-tests [--junit-xml FILE]

# Single test file / single test
python -m pytest -q src/runtest/test_latticezk_bdlop.py
python -m pytest -q "src/runtest/test_latticezk_video_proof.py::test_name"

# Script-style suites are run directly, not via pytest
python src/runtest/test_lattice_pq_stack.py

# Data + end-to-end
sh scripts/prepare_data.sh          # verify/download Xiph Y4M (scripts/data_manifest.json), encode covers into data/encoded/
sh scripts/reproduce_small.sh       # one registered E2E on a 100-frame cut (~10-15 min, <2 GB RAM)
sh scripts/reproduce_all.sh         # full evaluation sweep (tens of hours)

# Production CLI (issuer / holder / verifier roles)
python -m src.lattice_zk.cli --help   # issuer-keygen, credential-new, registry-sign, session-issue, embed, verify, disclose, disclosure-verify
python -m src.robust.cli --help       # semi-fragile, survive-transcode mode

# Security model and proofs (the manuscript was removed)
cd docs/proofs && latexmk -pdf proofs.tex
```

Test conventions:
- The unit-test set is the explicit lists `LATTICE_ZK_PYTEST`, `TOUCHED_MODULE_PYTEST`, `SCRIPT_SUITES` in `scripts/repro.py`, not "everything under `src/runtest/`". When you add a test that must run in CI, add it there. CABAC (`test_cabac_*`) and robust (`test_robust_*`) tests are not in those lists; run them by hand.
- Script-style suites print `[PASS]/[FAIL]/[SKIP]` and exit `0` pass, `1` fail, `2` incomplete (a case was skipped; counted as OK by `repro.py`).
- Tests that read gitignored covers under `data/` must use `@pytest.mark.needs_data("data/encoded/<file>")` (see `conftest.py`); they skip on a clean checkout. Many fixtures are synthesized with ffmpeg at test time.
- `src/runtest/run_all.py` and most `src/runtest/legacy/` tests target the pre-lattice-ZK system and need local data.
- CI: `.github/workflows/videolevel-latticezk.yml` runs `scripts/run_unit_tests.sh` on Ubuntu, Python 3.12.

## Architecture

Read `docs/handoff/` (Vietnamese; `02_kien_truc.md` has the exact step-by-step embed/verify call chain) and `docs/LATTICE_ZK_BDLOP_SPEC.md` (authoritative protocol spec) before changing protocol code.

Layering, top to bottom:
- `src/lattice_zk/` — crypto and orchestration. `params.py` (parameter sets; `BDLOP_OPEN_128` aliases the current production set, `TOY` for fast tests), `ring.py`/`fast_ring.py` (R_q = Z_q[X]/(X^N+1)), `bdlop.py`, `opening_proof.py`, `equality_proof.py`, `linkage.py`, `binary_proof.py`, `payload_range_proof.py`, `codec.py` (payload encoding), `video_proof.py` (`VideoStatement`, envelopes `ZKLB` in-band / `ZKLR` registered), `video_pipeline.py` (`embed_video_proof` / `verify_video_proof` — the top-level entry points), `cli.py`.
- `src/transport/` — blind carrier sync and framing: `blind_sync*.py` (fixed / streaming / adaptive), `blind_payload_chunks.py` (ZKBC v1), `adaptive_chunks.py` (ZKBC v2), `gop_policy.py` (`all-intra` default, `idr-carriers-inter-raw-v1` for GOP>1), `video_canonicalization.py` (digest v1/v2), `cabac_sync.py`.
- `src/registry/` — `zkp_registry.py` (ML-DSA-signed relation registry, `pins_from_registry`), `zkp_sessions.py` (SQLite one-use challenge store; atomic consume), `zkp_session_http.py`, `epoch_challenges.py` (offline epoch beacons), `lattice_pq.py` (`LatticeSigner` ML-DSA-65).
- `src/core/` — carrier analysis, ordering, cost model, matrix embedding, CAVLC coefficient patching (`stego.py`), `analysis_cache.py`, `parallel_analysis.py`, `video_tools.py` (limited ffmpeg/ffprobe runner), `private_files.py` (owner-only secret files, Windows DACL).
- `src/bitstream/` — H.264 parsing/patching: CAVLC (`cavlc.py`, `rbsp_patch.py`) and CABAC (`cabac/`, Main/High profile).
- `src/robust/` — separate semi-fragile watermark + ECC mode that survives transcoding (`docs/ROBUST_MODE.md`).

Key flow invariants (from the handoff docs):
- Embed builds a same-length **placeholder envelope** first so carrier layout is fixed before the proof exists; the real envelope must not change chunk framing.
- Verify recomputes `positions_hash` and `canonical_video_sha256` from the stego video, requires extracted chunks to equal the canonical chunking, rebuilds the statement, verifies the proof, then consumes the session.
- Verifier misconfiguration raises `ValueError`; anything about video content only yields `valid=False` with a reason string. Keep that split.
- Stateless verify (`expected_session` instead of `session_store`) has no replay protection and needs `allow_replay=True`, else `ValueError`. Tests and benchmarks that use it pass the flag.
- All ids (`relation_id`, `parameter_id`, `profile_id`, `codec_policy_id`, `plan_id`, `statement_id`) hash fixed domain constants plus canonical JSON (`sort_keys`, no whitespace) or fixed-width `struct` of pinned values — never module paths or class names. Changing any hashed field, domain string or serialization breaks the KATs (`research/bdlop_params/kat_v*.json`, checked by `test_latticezk_kat.py`) and byte-identity tests. Moving or renaming modules is safe.
- The verifier reads the sync key from `ZKSTEGO_LATTICEZK_SYNC_KEY_HEX` (64 hex chars).
- Every ffmpeg/ffprobe run on a video the verifier did not make goes through `src/core/video_tools.run_video_tool` (timeout, per-process memory cap, bounded output) with `RAW_H264_INPUT` (`-protocol_whitelist file -f h264`) before `-i`. Limits come from `ZKSTEGO_VIDEO_*` environment variables; a malformed one raises `ValueError`, a video above a limit gives `valid=False`. Route new tool calls through it.

## Legacy code

`src/legacy/`, `benchmark/legacy/`, `legacy/` (Groth16 circuits, native x264 fork/C relay, LaZer container), `docs/legacy/`, and the "Historical" half of `README.md` describe the earlier ML-DSA-sidecar system. They are kept for traceability only and are not on the current code path. Do not use them to understand or extend the current system.

## Benchmarks and results

- Drivers are `benchmark/latticezk_*.py`; results go to `benchmark/results/v3/` (prefixes `capacity_*`, `e2e_*`, `steg_*`, `ml_eval*`, `gop_*`, `adaptive_*`, plus `system_e2e_check.json`, `attack_suite.json`, `groth16_rerun.json`; `.skipped.json` = envelope did not fit). Full re-run: `scripts/ops/run_v3_eval.sh` then `scripts/ops/run_v3_extras.sh`. Results that cannot be re-run on the v3 host live apart with a README: `benchmark/results/cnn_v1/` (needs a GPU) and `benchmark/results/hd_v2/` (HD sources not in the manifest). `ARTIFACT.md` maps each table/figure to its driver and result file.
- The explainer site (`explainer/`) reads `explainer/data/results.js`, generated by `explainer/tools/export_data.py` from `benchmark/results/v3/`; regenerate it after a re-run, never hand-edit it.
- `.gitignore` ignores `*.json` globally with explicit exceptions. New result JSON must be force-added or whitelisted.
- `benchmark.latticezk_video_e2e` requires `--video --output --report` and refuses to overwrite. Its security checks (replay + 1-bit tamper) run by default (`--skip-security-checks` to disable). `repro.py small` is the opposite: pass `--security-checks` to enable them.
- Carrier sizing: magnitude-LSB carriers give ~10-51 kbit per 100 CIF frames at QP 22, T1 sign carriers ~470-550 kbit. Short clips need `--carrier t1`, or ~200 frames for magnitude.
- Memory: one CIF E2E uses 1-3 GB; 4CIF with the default 8 analysis workers peaks near 7 GB. Set `ZKSTEGO_ANALYSIS_WORKERS=2` and sweep `--workers 1` for 4CIF. `ZKSTEGO_SKIP_LEARNED=1` skips ML/CNN steganalysis steps.
- `scripts/ops/*` use `.venv312/Scripts/python.exe` when present (override with `PY=`) and run from `VideoLevel/`; they skip steps whose output exists, so a restart resumes.

## Parameter versions

Production is `bdlop-open-128-v3` (`params.BDLOP_OPEN_128 = BDLOP_OPEN_128_V3`; registered envelope 8 741 B, in-band 16 421 B). v1 and v2 stay in `params.py` with their KATs so old stego videos still verify; no current result, doc or driver quotes them. `params.py` is the source of truth.
