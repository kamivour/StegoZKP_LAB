"""Re-run the earlier Groth16 project's proof benchmark on this host and summarise it.

The earlier design (a separate checkout, ``StegoZKP_Video/VideoLevel``) proves camera-registry
membership plus a video binding with Groth16 and PLONK over BN254 using Node.js and snarkjs.
This driver runs that project's own ``benchmark/zkp_benchmark_new.run_zkp_benchmark`` in a
child process (so its ``src`` package does not clash with this one), then writes a summary
next to the v3 results:

    python -m benchmark.latticezk_groth16_rerun --project ../../StegoZKP_Video/VideoLevel \\
        --output benchmark/results/v3/groth16_rerun.json

Requirements: the earlier project's built circuit (``circuits/build/camera_video.zkey``),
``npm ci`` in its ``circuits/``, Node.js on PATH, and psutil.

The summary records, per proof system, median and p95 wall times, CPU seconds, how many cores
the prover kept busy on average (``cpu_utilisation`` = CPU seconds / wall seconds), sampled peak
RSS and sizes. snarkjs runs on the CPU only (WebAssembly plus worker threads); the GPU of the host
is recorded so the page can say it was present but unused.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from benchmark.latticezk_baselines import cpu_name  # noqa: E402

CHILD = """
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from benchmark.zkp_benchmark_new import run_zkp_benchmark
record = run_zkp_benchmark(Path(sys.argv[2]), trials=int(sys.argv[3]), plonk_trials=int(sys.argv[4]))
Path(sys.argv[5]).write_text(json.dumps(record, default=str), encoding="utf-8")
"""


def _percentile(values: list[float], fraction: float) -> float:
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(fraction * len(ordered)))]


def _tool_version(args: list[str], cwd: Path | None = None) -> str | None:
    try:
        result = subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = (result.stdout or result.stderr).strip().splitlines()
    return text[0] if text else None


def _summarise(rows: list[dict[str, Any]]) -> dict[str, Any]:
    prove = [row["prove_ms"] for row in rows]
    verify = [row["verify_ms"] for row in rows]
    cpu = [row["prove_cpu_seconds_sampled"] for row in rows]
    utilisation = [c / (p / 1000) for c, p in zip(cpu, prove) if p > 0]
    first = rows[0]
    return {
        "trials": len(rows),
        "witness_ms_median": round(statistics.median(row["witness_ms"] for row in rows), 1),
        "prove_ms_median": round(statistics.median(prove), 1),
        "prove_ms_p95": round(_percentile(prove, 0.95), 1),
        "verify_ms_median": round(statistics.median(verify), 1),
        "verify_ms_p95": round(_percentile(verify, 0.95), 1),
        "prove_cpu_seconds_median": round(statistics.median(cpu), 2),
        "cpu_utilisation": round(statistics.median(utilisation), 2),
        "prove_peak_rss_mib": round(max(row["prove_peak_rss_bytes_sampled"] for row in rows) / 2**20, 1),
        "verify_peak_rss_mib": round(max(row["verify_peak_rss_bytes_sampled"] for row in rows) / 2**20, 1),
        "compact_proof_bytes": first.get("compact_proof_bytes"),
        "proof_json_bytes": first["serialized_proof_json_bytes"],
        "all_valid": all(row["proof_valid"] for row in rows),
        "all_tamper_rejected": all(row["tampered_public_input_rejected"] for row in rows),
        "trusted_setup": first["trusted_setup"],
    }


def _gpu() -> str | None:
    if not shutil.which("nvidia-smi"):
        return None
    return _tool_version(["nvidia-smi", "--query-gpu=name", "--format=csv,noheader"])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--project", type=Path, required=True, help="earlier project's VideoLevel directory")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--trials", type=int, default=10)
    parser.add_argument("--plonk-trials", type=int, default=3)
    arguments = parser.parse_args()
    project = arguments.project.resolve()
    if arguments.output.exists():
        parser.error(f"{arguments.output} exists; refusing to overwrite")

    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    with tempfile.TemporaryDirectory(prefix="groth16_rerun_") as work:
        raw_path = Path(work) / "raw.json"
        subprocess.run([sys.executable, "-B", "-c", CHILD, str(project), work,
                        str(arguments.trials), str(arguments.plonk_trials), str(raw_path)],
                       cwd=project, env=env, check=True)
        raw = json.loads(raw_path.read_text(encoding="utf-8"))

    groth = [row for row in raw["results"] if row["algorithm"].startswith("Groth16")]
    plonk = [row for row in raw["results"] if row["algorithm"].startswith("PLONK")]
    summary = {
        "schema": "latticezk-groth16-rerun-v1",
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": "earlier project StegoZKP_Video/VideoLevel, benchmark/zkp_benchmark_new.run_zkp_benchmark",
        "statement": raw["statement"],
        "circuit_constraints": raw["circuit_constraints"],
        "public_inputs": raw["public_inputs"],
        "host": {
            "cpu": cpu_name(), "logical_cores": os.cpu_count(), "system": platform.platform(),
            "gpu": _gpu(), "gpu_used": False,
            "node": _tool_version(["node", "--version"]),
            "snarkjs": json.loads((project / "circuits" / "node_modules" / "snarkjs" / "package.json")
                                  .read_text(encoding="utf-8"))["version"],
        },
        "groth16": dict(_summarise(groth), zkey_bytes=raw["groth16_proving_key_bytes"]),
        "plonk": dict(_summarise(plonk), zkey_bytes=raw["plonk_proving_key_bytes"],
                      setup_ms=round(raw["plonk_setup_ms"], 1)) if plonk else None,
        "methodology": raw["methodology"],
        "limitations": raw.get("limitations", []),
        "raw_run_id": raw["run_id"],
    }
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: summary[k] for k in ("groth16", "plonk")}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
