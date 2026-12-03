#!/usr/bin/env bash
# Runs that complete the v3 results set after scripts/ops/run_v3_eval.sh, on the same host and
# commit, into benchmark/results/v3:
#
#   1. Groth16 / PLONK re-run of the earlier project (needs its checkout next to this one,
#      GROTH16_PROJECT overrides the path);
#   2. GOP > 1 cases (benchmark/latticezk_gop_cases.json; BDLOP_OPEN_128 is v3 now);
#   3. syndrome-trellis (adaptive) carriers against direct magnitude carriers, 300-frame cuts, 3 000-byte chunks
#      (simulation, then real E2E with feature steganalysis);
#   4. adaptive chunking (ZKBC v2) on a cut with uneven segment capacity, plus the planning dry run
#      on the capacity scans;
#   5. unit tests with a JUnit report, and the short reproduction (scripts/repro.py small);
#   6. the functional check of every system mode (scripts/ops/system_e2e_v3.sh: in-band, T1,
#      syndrome-trellis, adaptive chunks, codec policy v1, GOP 8, in-band with range proof);
#   7. the summary report again, so SUMMARY.md lists the new files.
#
# Run it when the main sweep has finished; timings are only comparable on an otherwise idle host.
# Each step logs to tmp/v3/logs/extra_<step>.log; a failing step does not stop the run, and
# steps whose output already exists are skipped.
#
#   bash scripts/ops/run_v3_extras.sh
set -u
cd "$(dirname "$0")/../.." || exit 1
export ZKSTEGO_ANALYSIS_WORKERS="${ZKSTEGO_ANALYSIS_WORKERS:-2}"
PY=${PY:-.venv312/Scripts/python.exe}
[ -x "$PY" ] || PY=python
R=benchmark/results/v3
W=tmp/v3
LOG=$W/logs
GROTH16_PROJECT=${GROTH16_PROJECT:-../../../StegoZKP_Video/VideoLevel}
mkdir -p "$R" "$LOG" "$W/cuts"

say() { echo "$(date '+%F %H:%M:%S') $*" | tee -a "$LOG/progress.txt"; }
step() {
  local name=$1; shift
  say "start extra_$name"
  local t0=$(date +%s)
  "$@" > "$LOG/extra_$name.log" 2>&1
  local code=$?
  say "end   extra_$name exit=$code $(( ($(date +%s) - t0) / 60 )) min"
}

[ -e "$R/groth16_rerun.json" ] || step groth16 $PY -B -m benchmark.latticezk_groth16_rerun \
  --project "$GROTH16_PROJECT" --output "$R/groth16_rerun.json"

[ -e "$R/gop_summary.json" ] || step gop $PY -B -m benchmark.latticezk_gop_eval \
  --cases benchmark/latticezk_gop_cases.json --work "$W/gop" --results "$R"

for clip in container coastguard deadline; do
  [ -e "$W/cuts/${clip}_300.h264" ] || ffmpeg -hide_banner -loglevel error -y \
    -i "data/encoded/${clip}_cif_q22_g1.h264" -frames:v 300 -c copy "$W/cuts/${clip}_300.h264"
done
[ -e "$R/adaptive_sim.json" ] || step adaptive_sim $PY -B -m benchmark.latticezk_adaptive_sim \
  --videos "$W/cuts/container_300.h264" "$W/cuts/coastguard_300.h264" "$W/cuts/deadline_300.h264" \
  --chunk-bytes 3000 --work "$W/adaptive_sim" --output "$R/adaptive_sim.json"
[ -e "$R/adaptive_e2e.json" ] || step adaptive_e2e $PY -B -m benchmark.latticezk_adaptive_e2e \
  --covers "$W/cuts/container_300.h264" "$W/cuts/coastguard_300.h264" "$W/cuts/deadline_300.h264" \
  --chunk-bytes 3000 --work "$W/adaptive" --output "$R/adaptive_e2e.json"

uneven=$W/cuts/uneven_cif_q22_g1_300f.h264
[ -e "$uneven" ] || ffmpeg -hide_banner -loglevel error -y \
  -i data/raw/coastguard_cif.y4m -i data/raw/akiyo_cif.y4m -i data/raw/container_cif.y4m -filter_complex \
  "[0:v]trim=end_frame=100,setpts=PTS-STARTPTS[a];[1:v]trim=end_frame=100,setpts=PTS-STARTPTS[b];[2:v]trim=end_frame=100,setpts=PTS-STARTPTS[c];[a][b][c]concat=n=3:v=1[v]" \
  -map "[v]" -c:v libx264 -profile:v baseline -g 1 -bf 0 -qp 22 -f h264 "$uneven"
[ -e "$R/adaptive_chunk_e2e_uneven_cif_q22_reg.json" ] || step adaptive_chunk_e2e $PY -B -m benchmark.latticezk_video_e2e \
  --video "$uneven" --output "$W/uneven_stego.h264" --report "$R/adaptive_chunk_e2e_uneven_cif_q22_reg.json" \
  --registered --carrier magnitude --adaptive-chunks --min-chunk-bytes 2048
[ -e "$R/adaptive_chunk_plan_4cif.json" ] || step adaptive_chunk_plan $PY -B -m benchmark.latticezk_adaptive_chunk_plan \
  --results "$R" --output "$R/adaptive_chunk_plan_4cif.json"

[ -e "$R/unit_tests.junit.xml" ] || step unit_tests $PY -B scripts/repro.py unit-tests --junit-xml "$R/unit_tests.junit.xml"

# Reference run of the short reproduction (ARTIFACT.md section 7), with replay and tamper checks.
[ -e "$R/repro_small.json" ] || {
  step repro_small $PY -B scripts/repro.py small --security-checks
  latest=$(ls -d tmp/repro_small/run-* 2> /dev/null | tail -1)
  [ -n "$latest" ] && cp "$latest/e2e_report.json" "$R/repro_small.json"
}

[ -e "$R/system_e2e_check.json" ] || {
  step system_e2e env SKIP_UNIT_TESTS=1 bash scripts/ops/system_e2e_v3.sh
  step system_e2e_summary $PY -B scripts/ops/system_e2e_summary.py --work tmp/system_e2e_v3     --output "$R/system_e2e_check.json"     --description "functional end-to-end check of every system mode under bdlop-open-128-v3"
}

step report $PY -B -m benchmark.latticezk_q2_report --results "$R"
say "EXTRAS DONE"
