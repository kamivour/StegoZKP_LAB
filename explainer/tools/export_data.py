"""Export the measured results the explainer shows into explainer/data/results.js.

Run from VideoLevel/:

    python explainer/tools/export_data.py [--results benchmark/results/v3]

Every measured number comes from one results set, ``benchmark/results/v3``,
produced on one commit and one host by ``scripts/ops/run_v3_eval.sh`` under the
production parameter set ``bdlop-open-128-v3``:

- SUMMARY.md                 end-to-end, capacity, steganalysis and baseline tables
- e2e_*.json, capacity_*.json, steg_*.json   per-case reports
- crypto_bench.json          proof sizes and timings
- baselines.json             ML-DSA-44/65 measured on the same host
- lay_metrics.json           file size, bitrate and VMAF per run
- ml_eval.json               learned steganalysis
- attack_suite.json          adversarial verifier checks (benchmark/latticezk_attack_suite.py)
- system_e2e_check.json      one E2E run of every system mode (scripts/ops/system_e2e_v3.sh)
- frame_quality.json         per-frame error of stego vs cover (benchmark/latticezk_frame_quality.py)
- groth16_rerun.json         the earlier Groth16 project re-run on the same host
- unit_tests.junit.xml       last unit-test run (scripts/repro.py unit-tests)

Also read: research/bdlop_params/*.estimate.json (lattice security estimates),
benchmark/results/robust/ (robust mode), benchmark/results/cnn_v1/ (CNN steganalysis,
earlier v1 measurement, shown with its own label), explainer/img/frames/manifest.json
(frame comparison images, explainer/tools/export_frames.py).

Published reference figures (ML-KEM, ML-DSA, RSA, ...) are constants below,
each with its source.  A missing input file gives ``null`` in the output, so the
page shows "not measured" rather than an old number.

The output is an ES module (``export default {...}``) that the chapters import.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ESTIMATES = ROOT / "research" / "bdlop_params"
ROBUST = ROOT / "benchmark" / "results" / "robust" / "robust_transcode_20261026_fp2.json"
CNN_V1 = ROOT / "benchmark" / "results" / "cnn_v1"
FRAMES = ROOT / "explainer" / "img" / "frames" / "manifest.json"
OUTPUT = ROOT / "explainer" / "data" / "results.js"
PRODUCTION = "bdlop-open-128-v3"

# Figures of the earlier Groth16 project that groth16_rerun.json does not cover (whole-system
# times, picture quality, classical signatures). Recorded in October 2026 on the earlier laptop
# (Intel Core i7-12700H), not on the v3 host, and not re-run. Proof times and sizes come from
# groth16_rerun.json instead.
PRIOR_GROTH16 = {
    "source": "earlier Groth16 project, StegoZKP_Video/VideoLevel/benchmark/results, runs "
              "20261004T142215Z_6d009e (end to end) and 20261004T142448Z_1db00a (media); "
              "Intel Core i7-12700H; not re-run",
    "host": "Intel Core i7-12700H",
    "payload_bytes": "201-204",
    "e2e_foreman_cif_300f": {"sender_s": 2.78, "receiver_s": 1.99, "bits_per_idr_cap": 64},
    "quality_akiyo_cif_30f": {"psnr_cover_to_stego_db": 57.27, "psnr_worst_frame_db": 51.07, "ssim": 0.9995},
    "other_primitives": {"ed25519": {"sign_ms": 0.057, "verify_ms": 0.158, "signature_bytes": 64},
                         "rsa_pss_2048": {"sign_ms": 2.97, "verify_ms": 0.19, "signature_bytes": 256}},
}

# Published security levels in bits (log2 of the attack cost). quantum None
# means Shor's algorithm breaks the scheme in polynomial time.
SECURITY_REFERENCES = [
    {"name": "RSA-2048", "classical": 112, "quantum": None, "family": "signature",
     "source": "NIST SP 800-57 Part 1 Rev. 5, Table 2"},
    {"name": "ECDSA P-256 / Ed25519", "classical": 128, "quantum": None, "family": "signature",
     "source": "NIST SP 800-57 Part 1 Rev. 5, Table 2"},
    {"name": "Groth16 on BN254 (earlier project)", "classical": 100, "quantum": None, "family": "proof",
     "source": "about 100-110 bits after the exTNFS attack (Kim and Barbulescu, CRYPTO 2016; "
               "Barbulescu and Duquesne, J. Cryptology 2019)"},
    {"name": "ML-DSA-44", "classical": 123, "quantum": 112, "family": "signature",
     "source": "CRYSTALS-Dilithium round-3 specification, Table 1, core-SVP"},
    {"name": "ML-DSA-65", "classical": 182, "quantum": 165, "family": "signature",
     "source": "CRYSTALS-Dilithium round-3 specification, Table 1, core-SVP"},
    {"name": "AES-128 key", "classical": 128, "quantum": 64, "family": "key",
     "source": "exhaustive key search; Grover halves the exponent"},
    {"name": "AES-256 key", "classical": 256, "quantum": 128, "family": "key",
     "source": "exhaustive key search; Grover halves the exponent"},
    {"name": "SHA-256 collision", "classical": 128, "quantum": 85, "family": "hash",
     "source": "birthday bound; Brassard-Hoyer-Tapp is 2^85 but needs 2^85 quantum memory"},
]

# Core-SVP hardness (classical / quantum bits) of the underlying lattice
# problems, from the round-3 specifications.  Same cost model as the v3
# estimates in research/bdlop_params, so the rows compare directly.
LATTICE_LEVELS = [
    {"name": "ML-KEM-512 (Kyber512)", "problem": "M-LWE", "classical": 118, "quantum": 107,
     "nist_category": 1, "source": "NIST IR 8413 (round-3 report), Table 10"},
    {"name": "ML-KEM-768 (Kyber768)", "problem": "M-LWE", "classical": 183, "quantum": 166,
     "nist_category": 3, "source": "NIST IR 8413, Table 10"},
    {"name": "ML-KEM-1024 (Kyber1024)", "problem": "M-LWE", "classical": 256, "quantum": 232,
     "nist_category": 5, "source": "NIST IR 8413, Table 10"},
    {"name": "ML-DSA-44 (Dilithium2)", "problem": "M-LWE / M-SIS", "classical": 123, "quantum": 112,
     "sis_classical": 123, "sis_quantum": 112, "nist_category": 2,
     "source": "Dilithium round-3 specification (2021-02-08), Table 1"},
    {"name": "ML-DSA-65 (Dilithium3)", "problem": "M-LWE / M-SIS", "classical": 182, "quantum": 165,
     "sis_classical": 186, "sis_quantum": 169, "nist_category": 3,
     "source": "Dilithium round-3 specification, Table 1"},
    {"name": "ML-DSA-87 (Dilithium5)", "problem": "M-LWE / M-SIS", "classical": 252, "quantum": 229,
     "sis_classical": 265, "sis_quantum": 241, "nist_category": 5,
     "source": "Dilithium round-3 specification, Table 1"},
]

# Sizes from FIPS 204 Table 2 and FIPS 203 Table 3 (bytes).
STANDARD_SIZES = {
    "ML-DSA-44": {"public_key": 1312, "signature": 2420},
    "ML-DSA-65": {"public_key": 1952, "signature": 3309},
    "ML-DSA-87": {"public_key": 2592, "signature": 4627},
    "ML-KEM-768": {"encapsulation_key": 1184, "ciphertext": 1088},
}


# Error details can quote a temporary file under the host user's home directory; the
# site is public, so the user name is replaced with "~".
HOME_PATH = re.compile(r"[A-Za-z]:\\(?:Users|Documents and Settings)\\[^\\\"]+|/(?:home|Users)/[^/\"]+")


def scrub(value):
    if isinstance(value, str):
        return HOME_PATH.sub("~", value)
    if isinstance(value, list):
        return [scrub(item) for item in value]
    if isinstance(value, dict):
        return {key: scrub(item) for key, item in value.items()}
    return value


def frame_quality(results: Path):
    """Per-case summaries of frame_quality.json; the per-frame rows stay in the result file."""
    report = load_json(results / "frame_quality.json")
    if report is None:
        return None
    cases = [{key: value for key, value in case.items() if key != "per_frame"} for case in report.get("cases", [])]
    return {**{key: value for key, value in report.items() if key != "cases"}, "cases": cases}


def load_json(path: Path):
    return scrub(json.loads(path.read_text(encoding="utf-8"))) if path.is_file() else None


def summary_tables(path: Path) -> dict[str, dict]:
    """Every markdown table in SUMMARY.md, keyed by the heading above it."""
    tables: dict[str, dict] = {}
    if not path.is_file():
        return tables
    heading = None
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("## "):
            heading = line[3:].strip()
            continue
        if not line.startswith("|") or heading is None:
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if all(re.fullmatch(r"-+", cell) for cell in cells):
            continue
        table = tables.setdefault(heading, {"header": None, "rows": []})
        if table["header"] is None:
            table["header"] = cells
        else:
            table["rows"].append(cells)
    return tables


def estimates() -> dict[str, dict]:
    """Security estimates of the three candidate sets (chapter 11 shows why v3 was chosen)."""
    out = {}
    for name in ("bdlop_open_128", "bdlop_open_128_v2", "bdlop_open_128_v3"):
        report = load_json(ESTIMATES / f"{name}.estimate.json")
        if report is None:
            continue
        out[report["parameter_set"]] = {
            "challenge_space_bits": report["challenge_space_bits"],
            "acceptance_probability": report["acceptance_probability"],
            "sizes_bytes": report["sizes_bytes"],
            "msis_binding": report["msis_binding"],
            "mlwe_hiding": report["mlwe_hiding"],
        }
    return out


def crosscheck_v3() -> dict | None:
    """Independent lattice-estimator (malb) costs for the production set, log2 of the attack cost."""
    report = load_json(ESTIMATES / "lattice_estimator_crosscheck_v3.json")
    if report is None:
        return None
    results = report["results"]

    def bits(attack: str) -> dict:
        def get(model: str) -> dict:
            return results[f"{attack}.{model}"]["result"]
        return {
            "classical": get("core_svp_classical")["rop_log2"],
            "quantum": get("core_svp_quantum")["rop_log2"],
            "matzov": get("matzov")["rop_log2"],
            "block_size": get("core_svp_classical")["beta"],
        }

    return {
        "estimator": report["estimator"],
        "estimator_commit": report["estimator_commit"],
        "msis_linf": bits("msis_linf.lattice"),
        "mlwe_primal_usvp": bits("mlwe.primal_usvp"),
        "mlwe_dual_hybrid": bits("mlwe.dual_hybrid"),
        "instances": {key: {k: v for k, v in value.items() if k in ("n", "m", "q")}
                      for key, value in report["instances"].items() if key in ("mlwe", "msis_linf")},
    }


def cases(results: Path) -> dict[str, dict]:
    out = {}
    for path in sorted(results.glob("e2e_*.json")):
        report = load_json(path)
        if path.name.endswith(".skipped.json"):
            out[path.name.removeprefix("e2e_").removesuffix(".skipped.json")] = {
                "skipped": True, "reason": report.get("reason") or report.get("error")}
            continue
        quality = report.get("frame_quality") or {}
        out[path.stem.removeprefix("e2e_")] = {
            "verified": report.get("verify_reason") == "ok",
            "replay_rejected": report.get("replay_rejected"),
            "tamper_rejected": report.get("tamper_rejected"),
            "carrier": report.get("carrier"),
            "mode": report.get("mode"),
            "parameter_set": report.get("parameter_set"),
            "parameter_id": report.get("parameter_id"),
            "envelope_bytes": report.get("envelope_bytes"),
            "frames": quality.get("frames"),
            "frames_modified": quality.get("frames_modified"),
            "psnr_modified_db": quality.get("luma_psnr_modified_frames_db"),
            "psnr_worst_db": quality.get("luma_psnr_worst_frame_db"),
            "ssim": (report.get("decoded_quality") or {}).get("ssim_all"),
            "embed_s": (report.get("timings_s") or {}).get("embed_s"),
            "verify_s": (report.get("timings_s") or {}).get("verify_s"),
            "payload_absent_from_output": report.get("payload_absent_from_output"),
        }
    return out


def capacity_scans(results: Path) -> list[dict]:
    out = []
    for path in sorted(results.glob("capacity_*.json")):
        scan = load_json(path)[0]
        out.append({"scan": path.stem.removeprefix("capacity_"), "video": scan["video"],
                    "carrier": scan.get("carrier", "magnitude"), "frames": scan["frames"]})
    return out


def consistency(results: Path, crypto: dict | None, all_cases: dict) -> dict:
    """Which parameter set each measured file names; the report flags any mismatch."""
    names = {name: case.get("parameter_set") for name, case in all_cases.items() if not case.get("skipped")}
    if crypto:
        names["crypto_bench"] = crypto.get("parameter_set")
    attack = load_json(results / "attack_suite.json")
    if attack:
        names["attack_suite"] = attack.get("parameter_set")
    ids = {case.get("parameter_id") for case in all_cases.values() if not case.get("skipped")}
    return {"production": PRODUCTION, "files": names,
            "all_production": all(value == PRODUCTION for value in names.values()),
            "parameter_ids": sorted(i for i in ids if i)}


def robust_runs() -> list[dict]:
    report = load_json(ROBUST)
    if report is None:
        return []
    return [{
        "clip": run["clip"], "mode": run["mode"], "frames": run["frames"],
        "stego_psnr_db": run["stego_psnr_db"], "stego_ssim": run["stego_ssim"],
        "embed_s": run["embed_seconds"], "verify_s": run["cases"]["stego"]["verify_seconds"],
        "cases": {name: {"expected": case["expected"], "valid": case["valid"],
                         "as_expected": case["outcome_as_expected"]}
                  for name, case in run["cases"].items()},
    } for run in report["runs"]]


def cnn_v1() -> list[dict]:
    """CNN steganalysis from the v1 sweep (GPU run; see benchmark/results/cnn_v1/README.md)."""
    rows = []
    for path in sorted(CNN_V1.glob("*.json")):
        report = load_json(path)
        summary = report["summary"]
        rows.append({
            "file": path.name, "carrier": report["case_set"], "protocol": report["protocol"],
            "amplify": report["config"].get("amplify", 1.0), "seed": report["config"].get("seed"),
            "frame_pairs": report["frame_pairs"],
            "frame_p_e": summary["frame_p_e_mean"], "frame_auc": summary["frame_auc_mean"],
            "segment_p_e": summary["video_segment_pooled"]["p_e"],
            "gpu": report.get("gpu"),
        })
    return rows


def unit_tests(results: Path) -> dict:
    """The test lists in scripts/repro.py, test functions per file, and the last JUnit run."""
    repro = (ROOT / "scripts" / "repro.py").read_text(encoding="utf-8")
    groups = {}
    for name in ("LATTICE_ZK_PYTEST", "TOUCHED_MODULE_PYTEST", "SCRIPT_SUITES"):
        block = re.search(rf"^{name} = \((.*?)^\)", repro, re.S | re.M).group(1)
        groups[name] = re.findall(r'"([^"]+\.py)"', block)
    files = []
    for group, names in groups.items():
        for name in names:
            text = (ROOT / "src" / "runtest" / name).read_text(encoding="utf-8")
            docstring = ast.get_docstring(ast.parse(text)) or ""
            files.append({"file": name, "group": group,
                          "about": " ".join(docstring.split("\n\n")[0].split()),
                          "tests": len(re.findall(r"^\s*(?:async\s+)?def test_", text, re.M))})
    junit = results / "unit_tests.junit.xml"
    run = None
    if junit.is_file():
        root = ET.parse(junit).getroot()
        suites = [root] if root.tag == "testsuite" else list(root)
        per_file: dict[str, dict] = {}
        for suite in suites:
            for case in suite.iter("testcase"):
                key = case.get("classname", "").split(".")[-1] + ".py"
                entry = per_file.setdefault(key, {"passed": 0, "failed": 0, "skipped": 0, "error": 0})
                outcome = "passed"
                for child in case:
                    if child.tag in ("failure", "error", "skipped"):
                        outcome = "failed" if child.tag == "failure" else child.tag
                        entry.setdefault("messages", []).append((child.get("message") or "")[:200])
                entry[outcome] += 1
        run = {
            "timestamp": suites[0].get("timestamp"),
            "seconds": round(sum(float(s.get("time", 0)) for s in suites), 1),
            "tests": sum(int(s.get("tests", 0)) for s in suites),
            "failures": sum(int(s.get("failures", 0)) for s in suites),
            "errors": sum(int(s.get("errors", 0)) for s in suites),
            "skipped": sum(int(s.get("skipped", 0)) for s in suites),
            "per_file": per_file,
        }
    return {"groups": groups, "files": files, "last_run": run}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--results", type=Path, default=ROOT / "benchmark" / "results" / "v3")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    arguments = parser.parse_args()
    results = arguments.results.resolve()

    crypto = load_json(results / "crypto_bench.json")
    baselines = load_json(results / "baselines.json") or {}
    all_cases = cases(results)
    tables = summary_tables(results / "SUMMARY.md")
    try:
        source = results.relative_to(ROOT).as_posix()
    except ValueError:
        source = results.name
    data = {
        "source": source,
        "production": PRODUCTION,
        "consistency": consistency(results, crypto, all_cases),
        "crypto_v3": crypto,
        "ml_dsa": baselines.get("ml_dsa"),
        "host": baselines.get("host") or (crypto or {}).get("host"),
        "estimates": estimates(),
        "crosscheck_v3": crosscheck_v3(),
        "v3": {
            "tables": tables,
            "cases": all_cases,
            "capacity_scans": capacity_scans(results),
            "lay_metrics": load_json(results / "lay_metrics.json"),
            "baselines": baselines or None,
            "ml_eval": load_json(results / "ml_eval.json"),
            "attack_suite": load_json(results / "attack_suite.json"),
            "system_e2e": load_json(results / "system_e2e_check.json"),
            "frame_quality": frame_quality(results),
        },
        "groth16": load_json(results / "groth16_rerun.json"),
        "robust": robust_runs(),
        "cnn_v1": cnn_v1(),
        "prior_groth16": PRIOR_GROTH16,
        "frames": load_json(FRAMES),
        "security_references": SECURITY_REFERENCES,
        "lattice_levels": LATTICE_LEVELS,
        "standard_sizes": STANDARD_SIZES,
        "unit_tests": unit_tests(results),
    }
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    body = json.dumps(data, indent=1, ensure_ascii=False)
    arguments.output.write_text(
        f"// Generated by explainer/tools/export_data.py. Do not edit.\nexport default {body};\n", encoding="utf-8")
    missing = [name for name, value in (("crypto_bench", crypto), ("baselines", baselines or None),
                                         ("lay_metrics", data["v3"]["lay_metrics"]),
                                         ("attack_suite", data["v3"]["attack_suite"]),
                                         ("system_e2e_check", data["v3"]["system_e2e"]),
                                         ("frame_quality", data["v3"]["frame_quality"]),
                                         ("groth16_rerun", data["groth16"]), ("frames", data["frames"]))
               if value is None]
    print(f"wrote {arguments.output} ({arguments.output.stat().st_size} bytes, {len(all_cases)} cases, "
          f"{len(tables)} tables); missing: {', '.join(missing) or 'none'}; "
          f"all production: {data['consistency']['all_production']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
