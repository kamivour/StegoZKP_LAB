#!/usr/bin/env bash
# Full evaluation under the production parameter set bdlop-open-128-v3
# (registered envelope 8 741 B, in-band 16 421 B), on one commit, into
# benchmark/results/v3.  This is the only results set the docs and the
# explainer quote.
#
# Cases: benchmark/latticezk_v3_cases.json (23 E2E runs; replay + one-bit
# tamper checks on 11 of them).  Then: in-band linkage on the 3 000-frame
# Coastguard loop, learned steganalysis, crypto benchmarks, baselines and
# viewer-facing metrics (size, bitrate, VMAF).
#
# Capacity scans do not depend on the parameter set; the scans of the
# hash-checked covers are copied into benchmark/results/v3 before the run.
#
# Each step logs to tmp/v3/logs/<step>.log; a failing step does not stop the
# run, and the sweep resumes from existing reports if restarted.
#
#   bash scripts/ops/run_v3_eval.sh
set -u
cd "$(dirname "$0")/../.." || exit 1
export ZKSTEGO_ANALYSIS_WORKERS="${ZKSTEGO_ANALYSIS_WORKERS:-2}"
PY=${PY:-.venv312/Scripts/python.exe}
[ -x "$PY" ] || PY=python
R=benchmark/results/v3
W=tmp/v3
LOG=$W/logs
mkdir -p "$R" "$LOG"

say() { echo "$(date '+%F %H:%M:%S') $*" | tee -a "$LOG/progress.txt"; }
step() {
  local name=$1; shift
  say "start $name"
  local t0=$(date +%s)
  "$@" > "$LOG/$name.log" 2>&1
  local code=$?
  say "end   $name exit=$code $(( ($(date +%s) - t0) / 60 )) min"
}

command -v ffmpeg > /dev/null || { say "ffmpeg not on PATH"; exit 1; }
say "commit $(git rev-parse --short HEAD) $(ffmpeg -version | head -1)"

step sweep $PY -B -m benchmark.latticezk_q2_sweep --cases benchmark/latticezk_v3_cases.json \
  --work "$W" --results "$R" --workers 1

[ -e "$R/e2e_coastguard3000f_q22_inband_link.json" ] || step inband_link $PY -B -m benchmark.latticezk_video_e2e \
  --video data/encoded/coastguard_cif_q22_g1_3000f.h264 --output "$W/coastguard3000f_q22_inband_link.h264" \
  --report "$R/e2e_coastguard3000f_q22_inband_link.json"

features=$(ls "$W"/mlfeat_{city,coastguard,container,deadline,hall}_cif_q22_reg.npz 2> /dev/null)
if [ -n "$features" ]; then
  step ml_eval $PY -B -m benchmark.latticezk_ml_steganalysis evaluate $features --output "$R/ml_eval.json"
fi

step crypto_bench $PY -B -m benchmark.latticezk_crypto_bench --runs 30 --output "$R/crypto_bench.json"
step binary_proof_bench $PY -B -m benchmark.latticezk_binary_proof_bench --output "$R/binary_proof_bench.json"
step range_proof_bench $PY -B -m benchmark.latticezk_payload_range_proof_bench --output "$R/payload_range_proof_bench.json"
step baselines $PY -B -m benchmark.latticezk_baselines --groth16-runs 0 --output "$R/baselines.json"
step lay_metrics $PY -B -m benchmark.latticezk_lay_metrics --results "$R" --stego-dir "$W" \
  --with-source --output "$R/lay_metrics.json"
step report $PY -B -m benchmark.latticezk_q2_report --results "$R"
say "ALL DONE"
