"""Frame comparison images for the explainer: cover, stego and amplified difference.

For each chosen end-to-end case it decodes the cover (the report's ``input_video``, looked up
in ``--covers``) and the
stego video (``<stego-dir>/<case>.h264``, case = report name without ``e2e_``), finds the frame with the largest luma error (lowest
PSNR), and writes three PNGs of that frame plus ``manifest.json``:

    explainer/img/frames/<case>_cover.png
    explainer/img/frames/<case>_stego.png
    explainer/img/frames/<case>_diff.png     |stego - cover| on luma, times --gain
    explainer/img/frames/manifest.json       read by export_data.py as data.frames

The worst frame is shown on purpose: every other frame of that run differs less.

    python explainer/tools/export_frames.py --results benchmark/results/v3 --stego-dir tmp/v3 \
        --cases e2e_container_cif_q22_reg e2e_coastguard_cif_q22_reg_t1
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

import numpy as np
from PIL import Image

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "explainer" / "img" / "frames"
RAW_H264 = ["-protocol_whitelist", "file", "-f", "h264"]


def _probe_size(video: Path) -> tuple[int, int]:
    out = subprocess.run(
        ["ffprobe", "-v", "error", *RAW_H264, "-i", str(video), "-select_streams", "v:0",
         "-show_entries", "stream=width,height", "-of", "csv=p=0"],
        check=True, capture_output=True, text=True, timeout=120).stdout.strip()
    width, height = (int(x) for x in out.split(",")[:2])
    return width, height


def _luma_frames(video: Path, width: int, height: int) -> np.ndarray:
    """Decoded Y planes as stored (no range conversion), like ffmpeg's psnr filter compares them."""
    raw = subprocess.run(
        ["ffmpeg", "-v", "error", *RAW_H264, "-i", str(video), "-f", "rawvideo", "-pix_fmt", "yuv420p", "-"],
        check=True, capture_output=True, timeout=1800).stdout
    luma = width * height
    frame = luma + 2 * ((width + 1) // 2) * ((height + 1) // 2)
    if len(raw) % frame:
        raise ValueError(f"{video}: decoded size is not a whole number of frames")
    frames = np.frombuffer(raw, dtype=np.uint8).reshape(-1, frame)
    return frames[:, :luma].reshape(-1, height, width)


def _rgb_frame(video: Path, index: int, path: Path) -> None:
    subprocess.run(
        ["ffmpeg", "-v", "error", "-y", *RAW_H264, "-i", str(video), "-vf", f"select=eq(n\\,{index})",
         "-frames:v", "1", "-update", "1", str(path)],
        check=True, capture_output=True, timeout=600)


def _psnr(a: np.ndarray, b: np.ndarray) -> float:
    mse = float(np.mean((a.astype(np.float64) - b.astype(np.float64)) ** 2))
    return float("inf") if mse == 0 else 10 * np.log10(255.0 ** 2 / mse)


def export_case(report_path: Path, stego_dir: Path, covers: Path, gain: int) -> dict:
    report = json.loads(report_path.read_text(encoding="utf-8"))
    case = report_path.stem.removeprefix("e2e_")
    cover = covers / Path(report["input_video"]).name
    stego = stego_dir / f"{case}.h264"
    if not cover.is_file() or not stego.is_file():
        raise FileNotFoundError(f"{case}: need {cover} and {stego}")
    width, height = _probe_size(cover)
    a = _luma_frames(cover, width, height)
    b = _luma_frames(stego, width, height)
    if a.shape != b.shape:
        raise ValueError(f"{case}: cover {a.shape} and stego {b.shape} differ in shape")
    psnrs = [_psnr(a[i], b[i]) for i in range(len(a))]
    worst = int(np.argmin(psnrs))
    changed = sum(1 for p in psnrs if p != float("inf"))
    OUT.mkdir(parents=True, exist_ok=True)
    _rgb_frame(cover, worst, OUT / f"{case}_cover.png")
    _rgb_frame(stego, worst, OUT / f"{case}_stego.png")
    diff = np.abs(a[worst].astype(np.int16) - b[worst].astype(np.int16)) * gain
    Image.fromarray(np.clip(diff, 0, 255).astype(np.uint8), mode="L").save(OUT / f"{case}_diff.png", optimize=True)
    print(f"[{case}] frame {worst}: PSNR {psnrs[worst]:.2f} dB, {changed}/{len(a)} frames changed", flush=True)
    rel = "img/frames"
    return {
        "case": case,
        "frame": worst,
        "resolution": f"{width}x{height}",
        "psnr_db": round(psnrs[worst], 3),
        "frames_changed": changed,
        "frames": len(a),
        "max_abs_luma_diff": int(np.abs(a[worst].astype(np.int16) - b[worst].astype(np.int16)).max()),
        "cover": f"{rel}/{case}_cover.png",
        "stego": f"{rel}/{case}_stego.png",
        "diff": f"{rel}/{case}_diff.png",
        "input_video_sha256": report.get("input_video_sha256"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--results", type=Path, default=ROOT / "benchmark" / "results" / "v3")
    parser.add_argument("--stego-dir", type=Path, default=ROOT / "tmp" / "v3")
    parser.add_argument("--covers", type=Path, default=ROOT / "data" / "encoded")
    parser.add_argument("--cases", nargs="+", required=True, help="E2E report names without .json")
    parser.add_argument("--gain", type=int, default=10)
    args = parser.parse_args()
    items = [export_case(args.results / f"{case}.json", args.stego_dir, args.covers, args.gain) for case in args.cases]
    manifest = {
        "description": "worst-PSNR frame of each case: cover, stego and |stego - cover| luma times gain",
        "gain": args.gain,
        "items": items,
    }
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {OUT / 'manifest.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
