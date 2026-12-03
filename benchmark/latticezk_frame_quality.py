"""Per-frame quality analysis: why some stego frames fall below 40 dB PSNR.

    python -m benchmark.latticezk_frame_quality \
        --pair container_cif_q22_inband data/encoded/container_cif_q22_g1.h264 tmp/v3/container_cif_q22_inband.h264 \
        --output benchmark/results/v3/frame_quality.json

For every frame of an all-intra cover/stego pair this measures

* luma PSNR and MSE of stego against cover;
* the coefficient changes the embedder made (cover and stego CAVLC residuals parsed
  and compared): changed coefficients, changed 4x4 blocks, changed macroblocks;
* how far the error travels: the share of squared error that lies outside the 4x4
  blocks and outside the macroblocks whose coefficients changed. The stego stream is
  not re-encoded, so a changed residual changes the reconstructed pixels of its block,
  and intra prediction copies those pixels into the blocks to the right and below;
* how flat the cover is where the changes land: mean standard deviation of the cover
  luma in the changed 4x4 blocks, against the frame average.

The per-video summary gives Spearman correlations of frame MSE with each factor and
the worst frame next to the median frame.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path
from typing import Any

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmark.latticezk_ml_steganalysis import decode_luma_native  # noqa: E402


def _block_origin(block: int) -> tuple[int, int]:
    """Top-left (x, y) of luma 4x4 block ``block`` inside its macroblock (H.264 luma4x4BlkIdx)."""
    x = (block // 4 % 2) * 8 + (block % 4 % 2) * 4
    y = (block // 4 // 2) * 8 + (block % 4 // 2) * 4
    return x, y


def _blocks(video: Path) -> dict[tuple[int, int], tuple[int, ...]]:
    from src.bitstream.bitstream_ops import BitstreamReconstructor
    from src.core.pipeline import extract_all_idr_blocks

    coefficients = extract_all_idr_blocks(str(video), BitstreamReconstructor())[0]
    return {(mb, block): tuple(int(v) for v in coeffs) for mb, block, coeffs in coefficients if block < 16}


def _spearman(a: np.ndarray, b: np.ndarray) -> float | None:
    if len(a) < 3 or np.all(a == a[0]) or np.all(b == b[0]):
        return None
    ra = np.argsort(np.argsort(a)).astype(float)
    rb = np.argsort(np.argsort(b)).astype(float)
    return round(float(np.corrcoef(ra, rb)[0, 1]), 3)


GROUP_FIELDS = ("changed_coefficients", "changed_macroblocks", "pixels_changed_per_changed_block",
                "error_outside_changed_blocks", "error_outside_changed_macroblocks", "cover_std_at_changed_blocks",
                "mean_changed_coefficient_scan_index", "low_frequency_share_of_changes", "max_abs_pixel_error",
                "error_from_pixels_off_by_4_or_more", "error_in_top_1pct_blocks", "error_in_flat_cover_blocks")


def _group_means(rows: list[dict[str, Any]]) -> dict[str, Any] | None:
    if not rows:
        return None
    out: dict[str, Any] = {"frames": len(rows)}
    for field in GROUP_FIELDS:
        values = [r[field] for r in rows if r[field] is not None]
        out[field] = None if not values else round(float(np.mean(values)), 4)
    return out


def analyse(name: str, cover: Path, stego: Path) -> dict[str, Any]:
    cover_luma = decode_luma_native(cover)
    stego_luma = decode_luma_native(stego)
    frames = min(len(cover_luma), len(stego_luma))
    height, width = cover_luma.shape[1:]
    mbs_x, mbs_y = width // 16, height // 16
    per_frame_mbs = mbs_x * mbs_y

    cover_blocks = _blocks(cover)
    stego_blocks = _blocks(stego)
    changed_coeffs = np.zeros(frames, dtype=np.int64)
    changed_index_sum = np.zeros(frames, dtype=np.int64)
    changed_low = np.zeros(frames, dtype=np.int64)
    seed_block_mask = np.zeros((frames, height, width), dtype=bool)
    seed_mb_mask = np.zeros((frames, height, width), dtype=bool)
    seed_blocks = np.zeros(frames, dtype=np.int64)
    seed_mbs: list[set[int]] = [set() for _ in range(frames)]
    for key, cover_coeffs in cover_blocks.items():
        stego_coeffs = stego_blocks.get(key)
        if stego_coeffs is None or stego_coeffs == cover_coeffs:
            continue
        mb, block = key
        frame = mb // per_frame_mbs
        if frame >= frames:
            continue
        local = mb % per_frame_mbs
        mx, my = (local % mbs_x) * 16, (local // mbs_x) * 16
        bx, by = _block_origin(block)
        n = max(len(cover_coeffs), len(stego_coeffs))
        a = np.pad(np.asarray(cover_coeffs), (0, n - len(cover_coeffs)))
        b = np.pad(np.asarray(stego_coeffs), (0, n - len(stego_coeffs)))
        where = np.flatnonzero(a != b)
        changed_coeffs[frame] += len(where)
        changed_index_sum[frame] += int(where.sum())
        changed_low[frame] += int(np.count_nonzero(where < 3))
        seed_blocks[frame] += 1
        seed_block_mask[frame, my + by: my + by + 4, mx + bx: mx + bx + 4] = True
        if local not in seed_mbs[frame]:
            seed_mbs[frame].add(local)
            seed_mb_mask[frame, my: my + 16, mx: mx + 16] = True

    rows = []
    for f in range(frames):
        cover_frame = cover_luma[f].astype(np.float64)
        diff = stego_luma[f].astype(np.float64) - cover_frame
        sq = diff * diff
        mse = float(sq.mean())
        energy = float(sq.sum())
        psnr = None if mse == 0 else 10 * np.log10(255.0 ** 2 / mse)
        # Cover texture: standard deviation of each 4x4 block of the cover frame.
        tiles = cover_frame.reshape(height // 4, 4, width // 4, 4).std(axis=(1, 3))
        seeds = seed_block_mask[f][::4, ::4]
        # Mapping check: a changed 4x4 block should show changed pixels at its own position.
        touched = (diff != 0).reshape(height // 4, 4, width // 4, 4).any(axis=(1, 3))
        tile_energy = sq.reshape(height // 4, 4, width // 4, 4).sum(axis=(1, 3)).ravel()
        top = np.sort(tile_energy)[::-1][: max(1, len(tile_energy) // 100)]
        rows.append({
            "frame": f,
            "psnr_db": None if psnr is None else round(psnr, 3),
            "mse": round(mse, 5),
            "changed_coefficients": int(changed_coeffs[f]),
            "changed_blocks": int(seed_blocks[f]),
            "changed_macroblocks": len(seed_mbs[f]),
            "changed_pixels": int(np.count_nonzero(diff)),
            "error_outside_changed_blocks": None if energy == 0 else round(float(sq[~seed_block_mask[f]].sum() / energy), 4),
            "error_outside_changed_macroblocks": None if energy == 0 else round(float(sq[~seed_mb_mask[f]].sum() / energy), 4),
            "pixels_changed_per_changed_block": None if not seed_blocks[f] else round(int(np.count_nonzero(diff)) / (16 * int(seed_blocks[f])), 2),
            "cover_std_at_changed_blocks": None if not seeds.any() else round(float(tiles[seeds].mean()), 3),
            "cover_std_frame": round(float(tiles.mean()), 3),
            "flat_share_at_changed_blocks": None if not seeds.any() else round(float((tiles[seeds] < 2.0).mean()), 4),
            "flat_share_frame": round(float((tiles < 2.0).mean()), 4),
            "changed_blocks_with_pixel_change": None if not seeds.any() else round(float(touched[seeds].mean()), 4),
            "mean_changed_coefficient_scan_index": None if not changed_coeffs[f] else round(int(changed_index_sum[f]) / int(changed_coeffs[f]), 2),
            "low_frequency_share_of_changes": None if not changed_coeffs[f] else round(int(changed_low[f]) / int(changed_coeffs[f]), 4),
            "max_abs_pixel_error": int(np.abs(diff).max()),
            "error_from_pixels_off_by_4_or_more": None if energy == 0 else round(float(sq[np.abs(diff) >= 4].sum() / energy), 4),
            "error_in_top_1pct_blocks": None if energy == 0 else round(float(top.sum() / energy), 4),
            "error_in_flat_cover_blocks": None if energy == 0 else round(float(tile_energy[(tiles < 2.0).ravel()].sum() / energy), 4),
        })

    modified = [r for r in rows if r["changed_blocks"] > 0 and r["mse"] > 0]
    untouched_but_different = [r["frame"] for r in rows if r["changed_blocks"] == 0 and r["mse"] > 0]
    summary: dict[str, Any] = {"case": name, "cover": str(cover).replace("\\", "/"), "stego": str(stego).replace("\\", "/"),
                               "resolution": f"{width}x{height}", "frames": frames, "frames_modified": len(modified),
                               "frames_different_without_coefficient_change": untouched_but_different}
    if modified:
        mse = np.array([r["mse"] for r in modified])
        key = {name: np.array([r[name] for r in modified], dtype=float) for name in (
            "changed_coefficients", "changed_blocks", "error_outside_changed_blocks",
            "pixels_changed_per_changed_block", "cover_std_at_changed_blocks", "mean_changed_coefficient_scan_index",
            "low_frequency_share_of_changes", "max_abs_pixel_error", "error_from_pixels_off_by_4_or_more",
            "error_in_top_1pct_blocks", "error_in_flat_cover_blocks")}
        worst = min(modified, key=lambda r: r["psnr_db"])
        median_index = np.argsort(mse)[len(mse) // 2]
        under40 = [r for r in modified if r["psnr_db"] < 40]
        summary.update({
            "psnr_worst_db": worst["psnr_db"],
            "psnr_median_modified_db": modified[median_index]["psnr_db"],
            "frames_below_40_db": len(under40),
            "frames_below_35_db": sum(1 for r in modified if r["psnr_db"] < 35),
            "worst_frame": worst,
            "median_frame": modified[median_index],
            "spearman_mse_vs": {k: _spearman(mse, v) for k, v in key.items()},
            "mean_error_outside_changed_blocks": round(float(key["error_outside_changed_blocks"].mean()), 4),
            "mean_error_outside_changed_macroblocks": round(float(np.mean([r["error_outside_changed_macroblocks"] for r in modified])), 4),
            "mean_pixels_changed_per_changed_block": round(float(key["pixels_changed_per_changed_block"].mean()), 2),
            "mean_changed_blocks_with_pixel_change": round(float(np.mean([r["changed_blocks_with_pixel_change"] for r in modified])), 4),
            "below_40": _group_means(under40),
            "at_or_above_40": _group_means([r for r in modified if r["psnr_db"] >= 40]),
        })
    summary["per_frame"] = rows
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--pair", nargs=3, action="append", metavar=("NAME", "COVER", "STEGO"), required=True)
    parser.add_argument("--output", type=Path, required=True)
    arguments = parser.parse_args()
    cases = []
    for name, cover, stego in arguments.pair:
        result = analyse(name, Path(cover), Path(stego))
        cases.append(result)
        print(f"{name}: worst {result.get('psnr_worst_db')} dB, below 40 dB {result.get('frames_below_40_db')}"
              f"/{result['frames_modified']}, error outside changed blocks {result.get('mean_error_outside_changed_blocks')}, "
              f"spearman {result.get('spearman_mse_vs')}", flush=True)
    report = {
        "description": "per-frame luma error of stego vs cover, with the coefficient changes and cover texture behind it",
        "date": date.today().isoformat(),
        "flat_block_threshold_std": 2.0,
        "cases": cases,
    }
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
