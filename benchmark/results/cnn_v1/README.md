# CNN steganalysis, earlier measurement (not re-run for v3)

These files are the CNN steganalysis runs of the first evaluation sweep (October 2026,
parameter set `bdlop-open-128-v1`, registered envelope 7 589 B), made with
`benchmark/latticezk_cnn_steganalysis.py` on an NVIDIA GeForce RTX 3060 Laptop GPU
(torch 2.11.0+cu128).

They are kept apart from `benchmark/results/v3/` on purpose:

- The CNN needs PyTorch with CUDA. The v3 host (AMD Ryzen 5 5625U, NVIDIA RTX 3050 Laptop GPU)
  has no PyTorch install, and the CNN training was not repeated there, so the v3 sweep ran only
  the feature-based learned steganalysis (`v3/ml_eval.json`).
- The carriers, their order and the embedding code did not change between v1 and v3. Only the
  envelope grew from 7 589 B to 8 741 B (+15 %), so v3 changes about 15 % more carriers.
  Detection can only get slightly easier, never harder, so treat these numbers as an upper
  bound on how well v3 hides.

Files:

| File | Carrier | Split | Note |
|---|---|---|---|
| `cnn_magnitude_{loco,paired}[_seed2].json` | magnitude-LSB | leave-one-clip-out / paired | real strength |
| `cnn_t1_spread_{loco,paired}[_seed2].json` | T1 sign, spread | leave-one-clip-out / paired | real strength |
| `*_margin_a2.json` | as above | paired | change amplified 2x (stress test, not real strength) |
| `adaptive_cnn_*.json` | adaptive B1 | leave-one-clip-out / paired | 600 frame pairs |

`P_E` = 0.5 means the detector is guessing; 0 means perfect detection.

To re-run for v3 on a CUDA machine:

```bash
python -m benchmark.latticezk_cnn_steganalysis --stego-dir tmp/v3 --reports-dir benchmark/results/v3 dataset --set magnitude
python -m benchmark.latticezk_cnn_steganalysis --stego-dir tmp/v3 --reports-dir benchmark/results/v3 train --set magnitude --protocol paired --output benchmark/results/v3/cnn_magnitude_paired.json
```
