# Lattice-ZK evaluation summary (generated)

## End-to-end runs

| Case | Mode | Envelope (B) | Carriers | Verified | Replay rej. | Tamper rej. | PSNR mod. (dB) | Worst (dB) | Frames mod. | SSIM | Embed (s) | Verify (s) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| city4cif_q18_reg | registered | 8741 | 70224 | yes | -- | -- | 46.47 | 42.03 | 100/600 | 0.99997 | 211 | 183 |
| city4cif_q22_reg | registered | 8741 | 70520 | yes | yes | yes | 45.94 | 37.74 | 199/600 | 0.99994 | 515 | 248 |
| city_cif_q22_reg_t1 | registered | 8741 | 70224 | yes | -- | -- | 43.40 | 39.43 | 100/300 | 0.99928 | 137 | 118 |
| coastguard3000f_q22_inband_link | in-band | 16421 | 135512 | yes | yes | yes | 44.81 | 34.56 | 1400/3000 | 0.99990 | 1049 | 500 |
| coastguard3000f_q22_reg | registered | 8741 | 72000 | yes | -- | -- | 44.63 | 35.88 | 700/3000 | 0.99995 | 554 | 264 |
| coastguard_cif_q22_reg | registered | 8741 | 70816 | yes | yes | yes | 41.18 | 32.82 | 300/300 | 0.99952 | 430 | 217 |
| coastguard_cif_q22_reg_t1 | registered | 8741 | 70224 | yes | -- | -- | 40.19 | 36.16 | 100/300 | 0.99855 | 140 | 123 |
| coastguard_cif_q22_reg_t1_spread | registered | 8741 | 70816 | yes | -- | -- | 44.75 | 38.70 | 300/300 | 0.99765 | 489 | 358 |
| container_cif_q18_inband | in-band | 16421 | 132256 | yes | yes | yes | 45.28 | 34.50 | 300/300 | 0.99978 | 253 | 110 |
| container_cif_q18_reg | registered | 8741 | 70520 | yes | yes | yes | 46.69 | 36.83 | 200/300 | 0.99988 | 166 | 75 |
| container_cif_q22_inband | in-band | 16421 | 132256 | yes | yes | yes | 39.38 | 31.32 | 300/300 | 0.99940 | 203 | 87 |
| container_cif_q22_reg | registered | 8741 | 70816 | yes | yes | yes | 44.09 | 33.69 | 300/300 | 0.99975 | 234 | 129 |
| container_cif_q22_reg_t1 | registered | 8741 | 70224 | yes | yes | yes | 41.76 | 37.94 | 100/300 | 0.99835 | 131 | 106 |
| container_cif_q22_reg_t1_spread | registered | 8741 | 70816 | yes | -- | -- | 46.42 | 40.41 | 300/300 | 0.99821 | 387 | 278 |
| container_cif_q22_reg_t1v2_spread | registered | 8741 | 70816 | yes | -- | -- | 46.54 | 40.82 | 300/300 | 0.99821 | 386 | 278 |
| crew4cif_q18_reg | registered | 8741 | 71112 | yes | -- | -- | 47.91 | 36.40 | 400/600 | 0.99988 | 788 | 380 |
| deadline_cif_q22_reg | registered | 8741 | 72000 | yes | yes | yes | 43.90 | 32.96 | 700/1000 | 0.99980 | 447 | 215 |
| hall_cif_q22_reg | registered | 8741 | 70816 | yes | yes | yes | 41.39 | 34.38 | 300/300 | 0.99903 | 179 | 81 |
| hall_cif_q22_reg_t1_spread | registered | 8741 | 70816 | yes | -- | -- | 46.62 | 40.36 | 300/300 | 0.99716 | 329 | 231 |
| hall_monitor_cif_q22_reg_t1 | registered | 8741 | 70224 | yes | -- | -- | 41.50 | 37.39 | 100/300 | 0.99756 | 96 | 78 |
| harbour4cif_q22_inband | in-band | 16421 | 132256 | yes | yes | yes | 40.60 | 33.50 | 300/600 | 0.99985 | 768 | 363 |
| harbour4cif_q22_reg | registered | 8741 | 70520 | yes | yes | yes | 42.20 | 34.82 | 200/600 | 0.99992 | 515 | 244 |
| soccer4cif_q22_reg_s2 | registered | 8741 | 70520 | yes | -- | -- | 44.01 | 36.53 | 200/600 | 0.99990 | 458 | 217 |

## Carrier capacity

| Video | Frames | Min bits/100 fr. | Mean bits/100 fr. | Total bits | Registered fits | In-band fits |
|---|---|---|---|---|---|---|
| city_4cif_q18_g1.h264 | 600 | 208761 | 248063 | 744190 | yes | yes |
| city_4cif_q22_g1.h264 | 600 | 68084 | 82265 | 246794 | yes | yes |
| city_4cif_q28_g1.h264 | 600 | 4405 | 5387 | 16162 | no | no |
| city_cif_q22_g1.h264 | 300 | 537034 | 537034 | 537034 | yes | yes |
| city_cif_q22_g1.h264 | 300 | 21697 | 23836 | 71508 | no | no |
| coastguard_cif_q22_g1.h264 | 300 | 549737 | 549737 | 549737 | yes | yes |
| coastguard_cif_q22_g1.h264 | 300 | 31404 | 36331 | 108994 | yes | no |
| container_cif_q18_g1.h264 | 300 | 86320 | 88305 | 264914 | yes | yes |
| container_cif_q22_g1.h264 | 300 | 467583 | 467583 | 467583 | yes | yes |
| container_cif_q18_g1.h264 | 300 | 86320 | 88305 | 264914 | yes | yes |
| container_cif_q22_g1.h264 | 300 | 47866 | 49768 | 149305 | yes | yes |
| container_cif_q28_g1.h264 | 300 | 9110 | 10015 | 30044 | no | no |
| crew_4cif_q18_g1.h264 | 600 | 19605 | 34710 | 208259 | yes | yes |
| crew_4cif_q22_g1.h264 | 600 | 11093 | 13236 | 39707 | no | no |
| crew_4cif_q22_g1.h264 | 600 | 5613 | 10626 | 63756 | no | no |
| football_cif_q22_g1.h264 | 260 | 14295 | 21554 | 64663 | no | no |
| hall_monitor_cif_q22_g1.h264 | 300 | 468519 | 468519 | 468519 | yes | yes |
| hall_monitor_cif_q22_g1.h264 | 300 | 27065 | 27611 | 82832 | yes | no |
| harbour_4cif_q22_g1.h264 | 600 | 48816 | 49976 | 199905 | yes | yes |
| harbour_4cif_q22_g1.h264 | 600 | 48816 | 49357 | 148072 | yes | yes |
| akiyo_cif_q22_g1.h264 | 300 | 10501 | 10501 | 10501 | no | no |
| deadline_cif_q22_g1.h264 | 1374 | 46589 | 46589 | 46589 | no | no |
| foreman_cif_q22_g1.h264 | 300 | 14071 | 14071 | 14071 | no | no |
| soccer_4cif_q22_g1.h264 | 600 | 3501 | 30010 | 90030 | yes | no |
| soccer_4cif_q22_g1.h264 | 600 | 38552 | 43264 | 86529 | yes | no |

## Targeted classical steganalysis

| Case | PoV P(embed) cover | PoV P(embed) stego | Magnitude hist. p | T1 sign p | SPA cover | SPA stego |
|---|---|---|---|---|---|---|
| city4cif_q18_reg | 0.000 | 0.000 | 1.000 | 1.000 | 0.41693 | 0.41702 |
| city4cif_q22_reg | 0.000 | 0.000 | 0.996 | 1.000 | 0.39448 | 0.39462 |
| city_cif_q22_reg_t1 | 0.000 | 0.000 | 1.000 | 0.131 | 0.40765 | 0.40869 |
| coastguard3000f_q22_reg | 0.000 | 0.000 | 1.000 | 1.000 | 0.40661 | 0.40656 |
| coastguard_cif_q22_reg | 0.000 | 0.000 | 1.000 | 1.000 | 0.40661 | 0.40681 |
| coastguard_cif_q22_reg_t1 | 0.000 | 0.000 | 1.000 | 0.113 | 0.40661 | 0.40708 |
| coastguard_cif_q22_reg_t1_spread | 0.000 | 0.000 | 1.000 | 0.598 | 0.40661 | 0.40689 |
| container_cif_q18_inband | 0.000 | 0.000 | 1.000 | 1.000 | 0.33144 | 0.33161 |
| container_cif_q18_reg | 0.000 | 0.000 | 1.000 | 1.000 | 0.33144 | 0.33157 |
| container_cif_q22_inband | 0.000 | 0.000 | 1.000 | 1.000 | 0.27711 | 0.27746 |
| container_cif_q22_reg | 0.000 | 0.000 | 1.000 | 1.000 | 0.27711 | 0.27733 |
| container_cif_q22_reg_t1 | 0.000 | 0.000 | 1.000 | 0.004 | 0.27711 | 0.27802 |
| container_cif_q22_reg_t1_spread | 0.000 | 0.000 | 1.000 | 0.090 | 0.27711 | 0.27753 |
| container_cif_q22_reg_t1v2_spread | 0.000 | 0.000 | 1.000 | 0.229 | 0.27711 | 0.27750 |
| crew4cif_q18_reg | 0.000 | 0.000 | 1.000 | 1.000 | 0.31194 | 0.31199 |
| deadline_cif_q22_reg | 0.000 | 0.000 | 1.000 | 1.000 | 0.28793 | 0.28821 |
| hall_cif_q22_reg | 0.000 | 0.000 | 1.000 | 1.000 | 0.25033 | 0.25118 |
| hall_cif_q22_reg_t1_spread | 0.000 | 0.000 | 1.000 | 0.524 | 0.25033 | 0.25220 |
| hall_monitor_cif_q22_reg_t1 | 0.000 | 0.000 | 1.000 | 0.013 | 0.25033 | 0.25457 |
| harbour4cif_q22_inband | 0.000 | 0.000 | 1.000 | 1.000 | 0.42423 | 0.42426 |
| harbour4cif_q22_reg | 0.000 | 0.000 | 1.000 | 1.000 | 0.42423 | 0.42427 |
| soccer4cif_q22_reg_s2 | 0.000 | 0.000 | 0.997 | 1.000 | 0.30408 | 0.30416 |

## Learned steganalysis (1200 frame pairs, clips: coastguard, container, deadline, hall_monitor)

| Protocol | Features / detector | P_E | AUC |
|---|---|---|---|
| paired_half_split | coefficient/logistic | 0.422 | 0.599 |
| paired_half_split | coefficient/fld_ensemble | 0.406 | 0.623 |
| paired_half_split | pixel/logistic | 0.410 | 0.619 |
| paired_half_split | pixel/fld_ensemble | 0.411 | 0.636 |
| paired_half_split | combined/logistic | 0.405 | 0.619 |
| paired_half_split | combined/fld_ensemble | 0.370 | 0.675 |
| leave_one_clip_out | coefficient/logistic | 0.439 | 0.568 |
| leave_one_clip_out | coefficient/fld_ensemble | 0.423 | 0.594 |
| leave_one_clip_out | pixel/logistic | 0.448 | 0.549 |
| leave_one_clip_out | pixel/fld_ensemble | 0.443 | 0.556 |
| leave_one_clip_out | combined/logistic | 0.451 | 0.551 |
| leave_one_clip_out | combined/fld_ensemble | 0.422 | 0.593 |

## Syndrome-trellis coded carriers

| Clip | Coding | Carriers | Changes | Changes/bit | PSNR mod. (dB) | Worst (dB) | Embed (s) | Verify (s) |
|---|---|---|---|---|---|---|---|---|
| coastguard | direct | 70816 | 35480 | 0.507 | 41.26 | 33.16 | 227 | 106 |
| coastguard | STC uniform | 108994 | 19798 | 0.283 | 43.70 | 35.22 | 224 | 105 |
| coastguard | STC texture | 108994 | 22195 | 0.317 | 42.92 | 34.29 | 231 | 106 |
| container | direct | 70816 | 35505 | 0.508 | 44.37 | 35.40 | 179 | 81 |
| container | STC uniform | 149305 | 16587 | 0.237 | 45.83 | 36.56 | 175 | 82 |
| container | STC texture | 149305 | 20473 | 0.293 | 44.65 | 34.53 | 185 | 83 |
| deadline | direct | 70816 | 35521 | 0.508 | 39.38 | 31.28 | 186 | 85 |
| deadline | STC uniform | 142661 | 16911 | 0.242 | 41.64 | 33.32 | 184 | 86 |
| deadline | STC texture | 142661 | 20487 | 0.293 | 39.61 | 30.73 | 190 | 86 |

## Learned steganalysis, direct vs. STC

| Protocol | Features / detector | direct | STC uniform | STC texture |
|---|---|---|---|---|
| leave-one-clip-out | coefficient/logistic | 0.445 | 0.479 | 0.461 |
| leave-one-clip-out | coefficient/fld_ensemble | 0.405 | 0.457 | 0.437 |
| leave-one-clip-out | pixel/logistic | 0.459 | 0.466 | 0.471 |
| leave-one-clip-out | pixel/fld_ensemble | 0.445 | 0.453 | 0.450 |
| leave-one-clip-out | combined/logistic | 0.449 | 0.473 | 0.462 |
| leave-one-clip-out | combined/fld_ensemble | 0.413 | 0.457 | 0.439 |
| paired split | coefficient/logistic | 0.408 | 0.457 | 0.426 |
| paired split | coefficient/fld_ensemble | 0.369 | 0.449 | 0.418 |
| paired split | pixel/logistic | 0.423 | 0.433 | 0.422 |
| paired split | pixel/fld_ensemble | 0.407 | 0.432 | 0.416 |
| paired split | combined/logistic | 0.389 | 0.436 | 0.424 |
| paired split | combined/fld_ensemble | 0.347 | 0.419 | 0.404 |
| leave-one-clip-out | worst case | 0.405 | 0.453 | 0.437 |
| paired split | worst case | 0.347 | 0.419 | 0.404 |

## GOP > 1 (IDR carriers, P slices bound raw)

| Clip | GOP | Frames | Envelope (B) | kbit/100 fr. | P-slice tamper rej. | Frames mod. | PSNR all (dB) | PSNR mod. (dB) | Worst (dB) | Embed (s) | Verify (s) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| coastguard | 1 | 300 | 413 | 31.4 | -- | 100 | 54.84 | 50.07 | 39.13 | 41 | 36 |
| coastguard | 8 | 300 | 413 | 4.6 | yes | 152 | 43.86 | 40.91 | 36.76 | 10 | 8 |
| container | 1 | 200 | 413 | 50.8 | -- | 100 | 64.00 | 60.99 | 56.37 | 31 | 28 |
| container | 8 | 200 | 413 | 6.4 | yes | 104 | 44.93 | 42.09 | 37.52 | 6 | 4 |
| container | 25 | 200 | 413 | 2.0 | yes | 200 | 41.24 | 41.24 | 36.44 | 7 | 3 |

## Baselines

| Scheme | PQ | ZK | In-video bytes | Prove (ms) | Verify (ms) | Setup |
|---|---|---|---|---|---|---|
| BDLOP (this work, registered) | yes | yes | 8741 | 137 | 18.1 | transparent |
| BDLOP (this work, in-band) | yes | yes | 16421 | 137 | 18.1 | transparent |
| Groth16 (BN254, re-run, snarkjs CPU) | no | yes | 129 | 767 | 392 | trusted, per circuit |
| ML-DSA-44 (signature) | yes | no | 2420 | 5.7 | 0.10 | none |
| ISW21 (recorded) | broken KS assumption | stat. 2^-40 | 23907 | 328 | 0.6 | trusted, designated verifier |
