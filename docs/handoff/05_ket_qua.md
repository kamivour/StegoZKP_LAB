# Kết quả đánh giá

Mục đích: tổng hợp kết quả đo của bộ tham số sản xuất `bdlop-open-128-v3`.
Cập nhật: 2026-11-20.

Mọi số ở đây lấy từ `benchmark/results/v3/` (một commit, một máy: AMD Ryzen 5 5625U,
Windows 11, Python 3.12; chạy bằng `scripts/ops/run_v3_eval.sh` và `run_v3_extras.sh`).
Bảng chi tiết: `benchmark/results/v3/SUMMARY.md`. Bảng/hình nào lấy từ file nào: `ARTIFACT.md`.
Số v1/v2 cũ đã bị xoá khỏi repo; chỉ còn hai bộ không chạy lại được trên máy v3, mỗi bộ có README riêng:
`benchmark/results/cnn_v1/` (cần GPU) và `benchmark/results/hd_v2/` (nguồn HD không có trong manifest).

## 0. Kiểm tra toàn hệ (mọi chế độ)

Driver `scripts/ops/system_e2e_v3.sh`, tổng hợp `scripts/ops/system_e2e_summary.py`, kết quả
`benchmark/results/v3/system_e2e_check.json`. Mọi case dùng `bdlop-open-128-v3`, codec policy v2 (trừ
`reg_codec_v1`). Mỗi case: embed, verify chỉ từ video stego, rồi verify lại với phiên đã tiêu thụ (replay)
và với một bản bị lật một bit (tamper); hai lần sau phải bị từ chối.

| Case | Chế độ | Clip (khung) | Envelope (B) | Segment | Verify | Replay bị từ chối | Tamper bị từ chối | PSNR khung sửa / tệ nhất (dB) | SSIM | Embed / verify (s) |
|---|---|---|---|---|---|---|---|---|---|---|
| reg_magnitude | registered, magnitude | container (200) | 8 741 | 2 | có | có | có | 40.58 / 31.57 | 0.9996 | 126 / 55 |
| inband_magnitude | in-band, magnitude, liên kết credential | container (300) | 16 421 | 3 | có | có | có | 39.44 / 29.57 | 0.9994 | 193 / 83 |
| reg_t1 | registered, T1 | container (100) | 8 741 | 1 | có | có | có | 41.86 / 39.44 | 0.9950 | 109 / 92 |
| reg_stc | registered, STC uniform | container (200) | 8 741 | 2 | có | có | có | 43.30 / 36.06 | 0.9997 | 122 / 55 |
| reg_adaptive_chunk | registered, ZKBC v2 | coastguard (300) | 8 741 | 2 | có | có | có | 39.35 / 31.82 | 0.9995 | 159 / 72 |
| reg_codec_v1 | registered, codec policy v1 | container (200) | 8 741 | 2 | có | có | có | 40.61 / 32.19 | 0.9995 | 126 / 55 |
| reg_gop8 | registered, GOP 8 (`idr-carriers-inter-raw-v1`) | container lặp (3 000) | 8 741 | 7 | có | có | có | 39.65 / 32.36 | 0.9997 | 120 / 52 |
| inband_range32 | in-band + payload range proof L = 32, ZKBC v2 | coastguard (3 000) | 63 094 | 15 | có | có | có | 39.61 / 31.67 | 0.9997 | 898 / 387 |

Kiểm tra phụ: `reg_magnitude` từ chối bản thêm byte 0 vào cuối RBSP; `reg_gop8` từ chối tamper trên P slice
(1 400 / 3 000 khung đổi, P slice giống hệt từng byte); `reg_adaptive_chunk` từ chối verify dưới một plan
khác; `inband_magnitude` tạo disclosure liên kết credential (17 414 B) verify được, credential khác bị từ chối.
`reg_gop8` là case GOP > 1 chạy với tham số v3 thật (§6 dùng TOY). `inband_range32` đổi 1 500 / 3 000 khung (PSNR toàn video 42.62 dB), từ chối verify dưới plan khác, và disclosure liên kết credential (17 383 B) verify được. Lần chạy đầu của nó bị giới hạn 60 phút dừng ở bước tamper (verify và replay đã pass); chạy lại một mình với giới hạn 2 giờ mất 41 phút. Kết quả: 8/8 case verify từ video một mình, 8/8 từ chối replay và tamper.

## 1. E2E trên clip Xiph

23 ca chạy, **23/23 verify ok chỉ từ video stego** (`verify_reason: ok`). Một cấu hình bị ghi
`skipped` vì envelope không vừa: city CIF QP 22 với carrier magnitude
(`e2e_city_cif_q22_reg.skipped.json`). 12 ca có bật kiểm tra bảo mật: **cả 12 từ chối phát lại
(replay) và sửa 1 bit**.

| Ca | Chế độ | Carrier | PSNR khung sửa (dB) | Tệ nhất (dB) | Nhúng (s) | Verify (s) | Replay + tamper |
|---|---|---|---:|---:|---:|---:|---|
| city4cif_q18_reg | registered | magnitude | 46.47 | 42.03 | 211 | 183 | – |
| city4cif_q22_reg | registered | magnitude | 45.94 | 37.74 | 515 | 248 | từ chối |
| city_cif_q22_reg_t1 | registered | T1 | 43.40 | 39.43 | 137 | 118 | – |
| coastguard3000f_q22_inband_link | in-band + linkage | magnitude | 44.81 | 34.56 | 1049 | 500 | từ chối |
| coastguard3000f_q22_reg | registered | magnitude | 44.63 | 35.88 | 554 | 264 | – |
| coastguard_cif_q22_reg | registered | magnitude | 41.18 | 32.82 | 430 | 217 | từ chối |
| coastguard_cif_q22_reg_t1 | registered | T1 | 40.19 | 36.16 | 140 | 123 | – |
| coastguard_cif_q22_reg_t1_spread | registered | T1 spread | 44.75 | 38.70 | 489 | 358 | – |
| container_cif_q18_inband | in-band | magnitude | 45.28 | 34.50 | 253 | 110 | từ chối |
| container_cif_q18_reg | registered | magnitude | 46.69 | 36.83 | 166 | 75 | từ chối |
| container_cif_q22_inband | in-band | magnitude | 39.38 | 31.32 | 203 | 87 | từ chối |
| container_cif_q22_reg | registered | magnitude | 44.09 | 33.69 | 234 | 129 | từ chối |
| container_cif_q22_reg_t1 | registered | T1 | 41.76 | 37.94 | 131 | 106 | từ chối |
| container_cif_q22_reg_t1_spread | registered | T1 spread | 46.42 | 40.41 | 387 | 278 | – |
| container_cif_q22_reg_t1v2_spread | registered | T1 spread v2 | 46.54 | 40.82 | 386 | 278 | – |
| crew4cif_q18_reg | registered | magnitude | 47.91 | 36.40 | 788 | 380 | – |
| deadline_cif_q22_reg | registered | magnitude | 43.90 | 32.96 | 447 | 215 | từ chối |
| hall_cif_q22_reg | registered | magnitude | 41.39 | 34.38 | 179 | 81 | từ chối |
| hall_cif_q22_reg_t1_spread | registered | T1 spread | 46.62 | 40.36 | 329 | 231 | – |
| hall_monitor_cif_q22_reg_t1 | registered | T1 | 41.50 | 37.39 | 96 | 78 | – |
| harbour4cif_q22_inband | in-band | magnitude | 40.60 | 33.50 | 768 | 363 | từ chối |
| harbour4cif_q22_reg | registered | magnitude | 42.20 | 34.82 | 515 | 244 | từ chối |
| soccer4cif_q22_reg_s2 | registered | magnitude | 44.01 | 36.53 | 458 | 217 | – |

CIF là 300 khung, 4CIF là 600 khung. Thời gian nhúng phần lớn là phân tích carrier CAVLC
bằng Python thuần, không phải mật mã.

## 2. Chất lượng so với cover

Nguồn: `lay_metrics.json` (stego so với cover, tức video gốc đã mã hoá trước khi nhúng).

- PSNR luma trung bình cả video **41.1–56.0 dB**; chỉ tính khung bị sửa **39.4–47.9 dB**;
  khung tệ nhất **31.3–42.0 dB** (thấp nhất: container in-band QP 22).
- SSIM ≥ **0.997** ở mọi ca (T1 thấp hơn một chút; magnitude ≥ 0.999).
- VMAF (libvmaf `vmaf_v0.6.1`) trung bình **95.2–99.99**, khung thấp nhất 89.1. Thấp nhất là container,
  nơi chính cover cũng chỉ đạt 97.2 so với nguồn Y4M.
- Kích thước file đổi **0–4 byte**, bitrate giữ nguyên.

### Vì sao khung tệ nhất dưới 40 dB (đã đo)

Nguồn: `frame_quality.json` (`benchmark/latticezk_frame_quality.py`). Script so từng khung stego với khung
cover tương ứng, đồng thời parse hệ số của cả hai để biết chính xác khối 4×4 nào bị sửa.

- **Không phải do nhúng nhiều bit hơn.** Ở đa số video, khung tệ nhất nhận số thay đổi hệ số gần bằng khung
  trung vị (container in-band: 209 so với 211; harbour 4CIF: 250 so với 220; ngoại lệ coastguard: 95 so với 54).
  Tương quan Spearman giữa MSE của khung và số hệ số bị sửa yếu và không ổn định giữa các video (0.05–0.69).
- **Lỗi lan theo intra prediction.** Stego không được mã hoá lại; decoder dự đoán mỗi khối từ điểm ảnh đã
  giải mã bên trái và bên trên, nên lỗi của khối bị sửa truyền sang khối bên phải và bên dưới. Với carrier
  magnitude, 90–99 % năng lượng lỗi nằm ngoài các khối 4×4 bị sửa (T1 68–82 %) và 58–87 % nằm ngoài
  các macroblock bị sửa.
- **Khung tệ là khung mà lỗi lan bị khuếch đại.** MSE tương quan mạnh với phần lỗi từ điểm ảnh lệch ≥ 4 mức
  xám (Spearman 0.49–0.85 với magnitude, 0.93–0.99 với T1) và tương quan âm với phần lỗi của 1 % khối tệ nhất
  (−0.45 đến −0.91): lỗi lan rộng, không tập trung.
- **Thay đổi magnitude nằm ở vùng có kết cấu, không phải vùng phẳng.** Trong khung tệ nhất, độ lệch chuẩn
  cover tại khối bị sửa 30–43, so với 10–14 của cả khung (T1 rải đều hơn). Ghi chú cũ "lỗi ở vùng phẳng" là sai.
- Rải thay đổi dấu T1 ra nhiều khung (`container_cif_q22_reg_t1_spread`) giữ khung tệ nhất ở 40.4 dB.
  Hướng cải thiện (chưa cài): chọn carrier có tính mức lan của thay đổi, hoặc bù sai lệch ở khối lân cận.

## 3. Mật mã: kích thước, bảo mật, thời gian

Nguồn: `src/lattice_zk/params.py`, `docs/LATTICE_ZK_BDLOP_SPEC.md` §2, `research/bdlop_params/`,
`crypto_bench.json`, `binary_proof_bench.json`, `payload_range_proof_bench.json`.

- Commitment **7 680 B**, opening proof **8 672 B**, equality proof **17 312 B**; envelope registered
  **8 741 B**, in-band **16 421 B**; binary proof 45 134 B; payload range proof 46 670 B (L ≤ 32),
  55 886 B (L = 64).
- Core-SVP (cổ điển / lượng tử): M-SIS binding **172 / 156**; M-LWE hiding **164 / 150** (dual hybrid;
  primal 169 / 153). lattice-estimator độc lập: yếu nhất 164.85 / 150.31
  (`lattice_estimator_crosscheck_v3.json`).
- Thời gian (một luồng, Python thuần): commit 17.5 ms; prove median 144 ms (p95 330 ms, rejection
  sampling); verify 17.8 ms; equality prove 1.11 s / verify 37 ms; binary proof prove median 2.6 s /
  verify 53 ms; range proof L = 32 prove 2.2 s / verify 64 ms, L = 64 3.9 s / 84 ms.

## 4. Dung lượng carrier

Nguồn: `capacity_*.json`, `SUMMARY.md` §"Carrier capacity" (bit trên 100 khung, trung bình).

| Clip | QP | Magnitude | T1 sign | Registered vừa | In-band vừa |
|---|---|---:|---:|---|---|
| container_cif | 22 | 49 768 | 467 583 | có | có |
| coastguard_cif | 22 | 36 331 | 549 737 | có | magnitude: không |
| hall_monitor_cif | 22 | 27 611 | 468 519 | có | magnitude: không |
| city_cif | 22 | 23 836 | 537 034 | magnitude: không | magnitude: không |
| city_4cif | 18 / 22 / 28 | 248 063 / 82 265 / 5 387 | – | có / có / không | có / có / không |
| crew_4cif | 18 / 22 | 34 710 / 13 236 | – | có / không | có / không |
| harbour_4cif | 22 | 49 976 | – | có | có |

T1 sign cho dung lượng lớn hơn magnitude khoảng một bậc. QP cao (28) hoặc clip nhiều chuyển động
(crew, football) có thể không đủ chỗ cho envelope.

## 5. Steganalysis

Cổ điển (`steg_*.json`): Pairs-of-Values P(embed) = 0 cho cả cover và stego; SPA cover và stego lệch
dưới 0.005; histogram magnitude p ≥ 0.996. T1 sign dễ lộ hơn: p thấp tới 0.004 (container T1), 0.013
(hall_monitor T1); bản "spread" đưa p lên 0.09–0.60.

Học máy (`ml_eval.json`, 1 200 cặp khung, clip coastguard, container, deadline, hall_monitor):

- Leave-one-clip-out: P_E **0.42–0.45** (AUC 0.55–0.59), gần đoán ngẫu nhiên (0.5).
- Paired half split: P_E 0.37–0.42; tốt nhất cho người tấn công là FLD ensemble đặc trưng kết hợp
  (P_E 0.370, AUC 0.675).

CNN vẫn là số v1 (`benchmark/results/cnn_v1/`, cần GPU để chạy lại).

## 6. GOP > 1

Nguồn: `gop_*.json`, `gop_summary.json`; chi tiết trong `docs/GOP_HD_SUPPORT.md`. Ca chuyển động nay
là coastguard thay cho foreman, vì nguồn foreman không tái lập được từ manifest.

Lưu ý: lượt E2E của các ca GOP này dùng bộ tham số **TOY** (envelope 413 B), vì envelope v3 8 741 B
không vừa clip CIF GOP > 1 dài 200–300 khung. Số khung cần cho v3 là ước tính từ dung lượng đo được.
Lượt GOP > 1 với envelope v3 thật nằm ở §0 (ca `reg_gop8`, container 3 000 khung, GOP 8).

| Clip | GOP | Bit carrier / 100 khung | Khung cần (v3 registered) | Verify | Lật 1 bit slice P | PSNR khung đổi / tệ nhất (dB) |
|---|---:|---:|---:|---|---|---|
| container | 1 | 50 757 | 138 | ok | – | 60.99 / 56.37 |
| container | 8 | 6 376 | 1 097 | ok | từ chối | 42.09 / 37.52 |
| container | 25 | 2 030 | 3 446 | ok | từ chối | 41.24 / 36.44 |
| coastguard | 1 | 31 404 | 223 | ok | – | 50.07 / 39.13 |
| coastguard | 8 | 4 557 | 1 535 | ok | từ chối | 40.91 / 36.76 |
| coastguard | 25 | 1 472 | 4 752 | không vừa (clip 300 khung, TOY cần 4 segment) | – | – |

Slice P giữ nguyên từng byte (175/175, 192/192, 262/262). Dung lượng mỗi khung giảm theo độ dài GOP
vì chỉ IDR mang carrier; drift trong một GOP nhỏ (0.03–0.14 dB qua các khung P). Chi phí chất lượng đến
từ mật độ: cùng envelope dồn vào ít ảnh IDR hơn.

## 7. So sánh baseline (đo trên cùng máy)

| Scheme | Hậu lượng tử | ZK | Byte trong video | Prove | Verify | Setup |
|---|---|---|---:|---:|---:|---|
| BDLOP (dự án này, registered) | có | có | 8 741 | 137 ms | 18.1 ms | minh bạch |
| BDLOP (dự án này, in-band) | có | có | 16 421 | 137 ms | 18.1 ms | minh bạch |
| Groth16 BN254 (dự án trước, chạy lại) | không | có | 129 | 767 ms | 393 ms | trusted, mỗi circuit |
| PLONK (cùng circuit, chạy lại) | không | có | 2 254 (JSON) | 6.93 s | 395 ms | universal trusted |
| ML-DSA-44 (chữ ký) | có | không | 2 420 | 5.7 ms | 0.10 ms | không |
| ML-DSA-65 (chữ ký) | có | không | 3 309 | 7.8 ms | 0.16 ms | không |
| ISW21 (ghi nhận) | giả định KS bị phá | thống kê 2^-40 | 23 907 | 328 ms | 0.6 ms | trusted, designated verifier |

Groth16/PLONK đo bằng snarkjs 0.7.6 trên CPU, tính cả thời gian khởi động Node, nên là cận trên
(`groth16_rerun.json`). So sánh chi tiết với hệ đã triển khai và nghiên cứu cùng nền tảng:
`docs/review/ALTERNATIVES.md`.

## 8. Tóm tắt trạng thái

- E2E v3: 23/23 ca verify từ video; 12/12 ca từ chối replay và sửa 1 bit; bộ tấn công 45/45 đúng kỳ vọng.
- Bảo mật v3 đã chốt và kiểm chéo (yếu nhất 150 bit lượng tử).
- Còn hoãn: CNN steganalysis dưới v3 (cần GPU); sweep HD đầy đủ; kiểm toán độc lập.
