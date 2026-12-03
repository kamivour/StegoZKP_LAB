# HD carrier order and memory profile (not re-run for v3)

These files measure how the carrier analysis behaves on 720p and 1080p pictures: carrier
capacity per picture, whether the embedding order is identical across runs and keys, and the
peak memory and time per frame of analysis, embedding and extraction. They were made with
`benchmark/latticezk_hd_order.py` and `benchmark/latticezk_hd_profile.py` in October 2026.

They are kept apart from `benchmark/results/v3/` on purpose:

- The HD sources (`park_joy_720p`, `riverbed_1080p` cuts and the synthetic `up720`, `up1080`,
  `noise1080` clips) are not in `scripts/data_manifest.json`, so the v3 host cannot rebuild them
  from a clean checkout.
- What they measure does not depend on the proof parameters: capacity, order and memory come from
  the H.264 carrier analysis, which did not change between v2 and v3.
- The only parameter-dependent field is `frames_needed_at_mean_capacity`, computed for the
  8 165-byte v2 envelope. For the 8 741-byte v3 envelope multiply by 8 741 / 8 165 ≈ 1.07.
- `hd_order_e2e_parkjoy720p_toy_*.json` are end-to-end runs with the `TOY` parameter set, which
  is unchanged since v1; they show the HD path verifies, not production sizes.

| File | What it shows |
|---|---|
| `hd_order_parkjoy720p*.json`, `hd_order_riverbed1080p.json` | capacity per picture, order stability across fills and keys |
| `hd_order_compat.json` | the original carrier contracts give the same transport digests before and after the SPS-geometry order was added (`all_identical: true`) |
| `hd_order_e2e_parkjoy720p_toy_{cif,geo}.json` | 720p embed and verify with the `TOY` set |
| `hd_profile_*.json` | peak memory and seconds per frame, with extrapolation by segment length |

Commands are in `docs/GOP_HD_SUPPORT.md`.
