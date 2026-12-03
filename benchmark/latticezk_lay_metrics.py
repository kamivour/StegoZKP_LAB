"""Viewer-facing metrics of finished stego videos: file size, bitrate and VMAF.

Reads the E2E reports in ``--results`` to pair each stego video in ``--stego-dir``
with its cover in ``--covers``, then measures what the E2E driver does not record:
cover and stego file size, bitrate at the source frame rate, and VMAF of the stego
against the cover. With ``--with-source`` it also scores the cover and the stego
against the raw Y4M source when the frame counts match, which separates the loss
from compression from the loss from embedding. PSNR, SSIM and timings are copied
from the E2E report so one file holds every per-case figure.

    python -m benchmark.latticezk_lay_metrics --results benchmark/results/v3 \
        --stego-dir tmp/v3 --output benchmark/results/v3/lay_metrics.json
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from fractions import Fraction
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
_STEM = re.compile(r"^(?P<source>.+?)_q\d+_g\d+(?:_\d+f)?\.h264$")
_RAW_H264 = ("-f", "h264")


def _y4m_header(path: Path) -> dict[str, Any]:
    with path.open("rb") as handle:
        fields = handle.readline().decode("ascii").split()
    if not fields or fields[0] != "YUV4MPEG2":
        raise ValueError(f"not a Y4M file: {path}")
    header = {field[0]: field[1:] for field in fields[1:]}
    frame_bytes = int(header["W"]) * int(header["H"]) * 3 // 2
    with path.open("rb") as handle:
        header_bytes = len(handle.readline())
    frames = (path.stat().st_size - header_bytes) // (frame_bytes + len(b"FRAME\n"))
    numerator, denominator = header["F"].split(":")
    return {
        "width": int(header["W"]),
        "height": int(header["H"]),
        "fps": Fraction(int(numerator), int(denominator)),
        "frames": frames,
    }


def _vmaf(distorted: list[str], reference: list[str], *, threads: int) -> dict[str, Any]:
    """VMAF of ``distorted`` against ``reference``; each is ffmpeg input arguments."""
    with tempfile.TemporaryDirectory(prefix="latticezk-vmaf-") as directory:
        log = Path(directory) / "vmaf.json"
        escaped = str(log).replace("\\", "/").replace(":", "\\:")
        started = time.perf_counter()
        completed = subprocess.run(
            ["ffmpeg", "-hide_banner", "-nostdin", *distorted, *reference,
             "-lavfi", f"[0:v][1:v]libvmaf=log_fmt=json:log_path='{escaped}':n_threads={threads}",
             "-f", "null", "-"],
            capture_output=True, text=True, timeout=7200, check=False,
        )
        if completed.returncode != 0 or not log.is_file():
            raise RuntimeError(f"ffmpeg libvmaf failed: {completed.stderr[-400:]}")
        report = json.loads(log.read_text(encoding="utf-8"))
    pooled = report["pooled_metrics"]["vmaf"]
    return {
        "frames": len(report["frames"]),
        "vmaf_mean": round(pooled["mean"], 4),
        "vmaf_min": round(pooled["min"], 4),
        "vmaf_harmonic_mean": round(pooled["harmonic_mean"], 4),
        "seconds": round(time.perf_counter() - started, 1),
    }


def _case(report_path: Path, stego_dir: Path, covers: Path, raw: Path, *,
          with_source: bool, threads: int, source_cache: dict[str, Any]) -> dict[str, Any] | None:
    case = report_path.stem.removeprefix("e2e_")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    stego = stego_dir / f"{case}.h264"
    if not report.get("input_video") or not stego.is_file():
        return None
    cover = covers / report["input_video"]
    match = _STEM.match(cover.name)
    if match is None:
        raise ValueError(f"cannot find the source of {cover.name}")
    source = raw / f"{match['source']}.y4m"
    header = _y4m_header(source)
    frames = report["frame_quality"]["frames"]
    seconds = frames / header["fps"]
    cover_bytes = cover.stat().st_size
    stego_bytes = stego.stat().st_size
    result: dict[str, Any] = {
        "case": case,
        "cover": cover.name,
        "source": source.name,
        "resolution": f"{header['width']}x{header['height']}",
        "fps": f"{header['fps'].numerator}/{header['fps'].denominator}",
        "frames": frames,
        "duration_s": round(float(seconds), 3),
        "carrier": report.get("carrier"),
        "mode": report.get("mode"),
        "envelope_bytes": report.get("envelope_bytes"),
        "carriers_used": report.get("carriers_used"),
        "cover_bytes": cover_bytes,
        "stego_bytes": stego_bytes,
        "size_delta_bytes": stego_bytes - cover_bytes,
        "size_delta_percent": round(100 * (stego_bytes - cover_bytes) / cover_bytes, 4),
        "cover_bitrate_kbps": round(float(cover_bytes * 8 / seconds / 1000), 2),
        "stego_bitrate_kbps": round(float(stego_bytes * 8 / seconds / 1000), 2),
        "envelope_bits_per_second": round(float(report["envelope_bytes"] * 8 / seconds), 1),
        "psnr_average_db": report.get("decoded_quality", {}).get("psnr_average_db"),
        "ssim_all": report.get("decoded_quality", {}).get("ssim_all"),
        "luma_psnr_modified_frames_db": report["frame_quality"].get("luma_psnr_modified_frames_db"),
        "luma_psnr_worst_frame_db": report["frame_quality"].get("luma_psnr_worst_frame_db"),
        "frames_modified": report["frame_quality"].get("frames_modified"),
        "embed_s": report.get("timings_s", {}).get("embed_s"),
        "verify_s": report.get("timings_s", {}).get("verify_s"),
        "replay_rejected": report.get("replay_rejected"),
        "tamper_rejected": report.get("tamper_rejected"),
        "verify_reason": report.get("verify_reason"),
    }
    print(f"[{case}] VMAF stego vs cover", flush=True)
    result["vmaf_stego_vs_cover"] = _vmaf(
        [*_RAW_H264, "-i", str(stego)], [*_RAW_H264, "-i", str(cover)], threads=threads)
    if with_source and header["frames"] == frames:
        if cover.name not in source_cache:
            print(f"[{case}] VMAF cover vs source", flush=True)
            source_cache[cover.name] = _vmaf(
                [*_RAW_H264, "-i", str(cover)], ["-i", str(source)], threads=threads)
        print(f"[{case}] VMAF stego vs source", flush=True)
        result["vmaf_cover_vs_source"] = source_cache[cover.name]
        result["vmaf_stego_vs_source"] = _vmaf(
            [*_RAW_H264, "-i", str(stego)], ["-i", str(source)], threads=threads)
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--stego-dir", type=Path, required=True)
    parser.add_argument("--covers", type=Path, default=ROOT / "data" / "encoded")
    parser.add_argument("--raw", type=Path, default=ROOT / "data" / "raw")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--with-source", action="store_true")
    parser.add_argument("--threads", type=int, default=max(1, (os.cpu_count() or 2) // 2))
    arguments = parser.parse_args()
    if arguments.output.exists():
        parser.error(f"refusing to overwrite {arguments.output}")
    started = time.perf_counter()
    source_cache: dict[str, Any] = {}
    cases = []
    for report_path in sorted(arguments.results.glob("e2e_*.json")):
        if report_path.name.endswith(".skipped.json"):
            continue
        case = _case(report_path, arguments.stego_dir, arguments.covers, arguments.raw,
                     with_source=arguments.with_source, threads=arguments.threads,
                     source_cache=source_cache)
        if case is not None:
            cases.append(case)
    output = {
        "driver": "benchmark.latticezk_lay_metrics",
        "vmaf_model": "libvmaf default (vmaf_v0.6.1)",
        "ffmpeg": subprocess.run(["ffmpeg", "-hide_banner", "-version"], capture_output=True,
                                 text=True, check=False).stdout.splitlines()[0],
        "elapsed_s": round(time.perf_counter() - started, 1),
        "cases": cases,
    }
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {len(cases)} cases to {arguments.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
