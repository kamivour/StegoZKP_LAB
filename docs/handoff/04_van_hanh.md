# Hướng dẫn vận hành

Mục đích: môi trường, các lệnh chính xác (unit test, E2E, CLI, chạy lại đánh giá v3), cách đọc kết quả JSON, và hướng dẫn bộ nhớ.
cập nhật: 2026-10-22

Mọi lệnh chạy từ thư mục `VideoLevel/`. Tài liệu tái lập đầy đủ:
`ARTIFACT.md` (dữ liệu Xiph + SHA-256, mã hóa cover, bảng kết quả).

## 1. Môi trường

- Python **3.12** (đã kiểm: 3.12.10), venv `.venv312`.
- `ffmpeg`/`ffprobe` 8.x (bản có libx264) trên `PATH`.
- Gói Python ghim ở `requirements.lock`.

```bash
python -m venv .venv312
.venv312/bin/python -m pip install -r requirements.lock         # POSIX
# Windows: .venv312\Scripts\python.exe -m pip install -r requirements.lock
```

Các wrapper tự chọn interpreter (`.venv312` nếu có, nếu không `python3`/`python`
hoặc `py -3.12`); đặt `PYTHON` / `$env:PYTHON` để ép. Interpreter đã kiểm:
`D:/Code/SourceCode/Project/zk-snark-X-Steganography/VideoLevel/.venv312/Scripts/python.exe`.

## 2. Unit test (không cần dữ liệu video, ~1–2 phút)

```bash
sh scripts/run_unit_tests.sh                                    # POSIX
powershell -ExecutionPolicy Bypass -File scripts\run_unit_tests.ps1   # Windows
python scripts/repro.py unit-tests                              # trực tiếp
```

`scripts/repro.py unit-tests` chạy: (1) kiểm cú pháp mọi `.py` trong
`src/lattice_zk, src/transport, src/registry, src/core, src/bitstream,
research/bdlop_params, benchmark, scripts`; (2) một lần `pytest` trên 27 file
(11 `test_latticezk_*` + 16 test module liên quan); (3) 5 suite dạng script
(`test_lattice_pq_stack`, `test_zkp_registry`, và 3 suite legacy). Kỳ vọng:
`RESULT: PASS`. Mã thoát mỗi suite: `0`=OK, `2`=INCOMPLETE (có case bị skip,
vẫn tính đạt), khác=FAIL. Con số case cụ thể tùy phạm vi/môi trường
(đợt dọn dẹp 10/2026 ghi "434 passed, 1 skipped" cho phần pytest sau dọn
dẹp; `ARTIFACT.md` ghi "174 passed, 1 skipped" cho wrapper, có chú thích "v2
measurement pending"; `docs/review/README.md` ghi "209 passed" cho riêng
`test_latticezk_*`) — **con số chính xác cần xác nhận lại khi chạy**.

## 3. Một E2E trên clip CIF (registered và in-band)

Module: `benchmark/latticezk_video_e2e.py`. Bắt buộc `--video --output --report`
(không ghi đè file sẵn có). Chọn chế độ bằng cờ `--registered` (có = registered,
không có = in-band). Kiểm tra bảo mật (phát lại + sửa 1 bit) **chạy mặc định**;
tắt bằng `--skip-security-checks`.

```bash
# REGISTERED (video chỉ mang bằng chứng 8741 B, v3) — dùng carrier t1 cho CIF 100 khung
python -m benchmark.latticezk_video_e2e \
  --video <cif_cut>.h264 --output tmp/reg.h264 --report tmp/reg.json \
  --parameter-set BDLOP_OPEN_128 --registered --carrier t1 --chunk-bytes 8200

# IN-BAND (video mang cam kết + bằng chứng 16421 B, v3) — carrier magnitude mặc định
# (thêm --payload-range-bytes 32 để đính kèm range proof: +46 673 B, cần clip dài)
python -m benchmark.latticezk_video_e2e \
  --video <cif_cut>.h264 --output tmp/inband.h264 --report tmp/inband.json \
  --chunk-bytes 5000
```

Ghi chú: module **không** có `--frames`; độ dài segment là `--frames-per-segment`
(mặc định 100). Carrier magnitude cần nhiều khung hơn (dùng ~200 khung,
`--chunk-bytes 4200`). Lệnh gói sẵn một E2E nhỏ registered (cắt 100 khung
`container_cif_q22_g1`, ~10–15 phút, < 2 GB RAM):

```bash
sh scripts/reproduce_small.sh        # repro.py small; báo cáo vào tmp/repro_small/
```

Lưu ý: trong `scripts/repro.py small`, cờ bảo mật **ngược lại** — phải thêm
`--security-checks` để bật (mặc định tắt).

## 4. CLI tách vai trò

`src/lattice_zk/cli.py` (`python -m src.lattice_zk.cli <subcommand>`):
`issuer-keygen`, `registry-sign`, `credential-new`, `embed`, `disclose`,
`session-issue`, `verify`, `disclosure-verify`. Verifier nhận **sync key** qua
biến môi trường `ZKSTEGO_LATTICEZK_SYNC_KEY_HEX` (64 hex); nó không đọc sidecar,
video gốc hay bí mật holder. Chuỗi lệnh mẫu (keygen → credential → registry →
session → embed → verify → disclose):

Khóa đồng bộ carrier dùng chung giữa holder và verifier, đặt qua biến môi
trường `ZKSTEGO_LATTICEZK_SYNC_KEY_HEX` (đúng 64 ký tự hex = 32 byte).

```bash
# issuer
python -m src.lattice_zk.cli issuer-keygen --public issuer.pub --private issuer.key
# holder (chế độ registered): tạo credential, gửi phần public cho issuer
python -m src.lattice_zk.cli credential-new --payload-file device.bin \
    --public holder.pub.json --private holder.key.json
# issuer ký registry (bỏ --credential để dùng chế độ in-band)
python -m src.lattice_zk.cli registry-sign --issuer-private issuer.key --epoch 1 \
    --credential holder.pub.json --out registry.json
# verifier phát challenge một lần
python -m src.lattice_zk.cli session-issue --database sessions.sqlite3 \
    --registry registry.json --issuer-public issuer.pub --minimum-epoch 1 \
    --credential holder.pub.json
# holder nhúng proof vào video
python -m src.lattice_zk.cli embed --video cover.h264 --output stego.h264 \
    --session <challenge-hex> --credential-private holder.key.json \
    --registry registry.json --issuer-public issuer.pub --minimum-epoch 1
# verifier kiểm tra chỉ từ video
python -m src.lattice_zk.cli verify --video stego.h264 --database sessions.sqlite3 \
    --registry registry.json --issuer-public issuer.pub --minimum-epoch 1 \
    --credential holder.pub.json
```

Chế độ in-band: bỏ mọi `--credential*`, thêm `--payload-file` và
`--opening-out` ở lệnh `embed`.

Gắn danh tính holder: thêm `--holder-id <id>` vào `registry-sign` và vào mọi
lệnh resolve pins (`session-issue`, `embed`, `verify`). Công bố payload cho
một bên nhận:

```bash
# verifier giữ envelope đã kiểm (chỉ in-band)
python -m src.lattice_zk.cli verify ... --envelope-out envelope.bin
# holder tạo disclosure với nonce do bên nhận chọn (randomness không rời holder)
python -m src.lattice_zk.cli disclose --opening opening.json \
    --statement-id <statement-id-hex> --nonce <nonce-hex> --out disclosure.bin
# bên nhận kiểm (--credential holder.pub.json cho credential đã đăng ký)
python -m src.lattice_zk.cli disclosure-verify --envelope envelope.bin \
    --statement-id <statement-id-hex> --nonce <nonce-hex> --disclosure disclosure.bin
```

## 5. Chạy lại đánh giá v3 — `scripts/ops/`

Các script này dùng `.venv312/Scripts/python.exe` nếu có (ghi đè bằng `PY=`), chạy từ
thư mục `VideoLevel/`, ghi log từng bước và bỏ qua bước đã có kết quả nên chạy lại được
sau khi ngắt.

- `scripts/ops/run_v3_eval.sh` — **đánh giá chính** dưới `bdlop-open-128-v3` vào
  `benchmark/results/v3/`: sweep 23 case E2E (`benchmark/latticezk_v3_cases.json`, kiểm tra
  phát lại + sửa 1 bit trên 11 case), in-band linkage trên Coastguard 3 000 khung,
  steganalysis học máy, benchmark mật mã, baselines, chỉ số cho người xem (kích thước,
  bitrate, VMAF), rồi `SUMMARY.md`. Log: `tmp/v3/logs/<bước>.log`, tiến độ
  `tmp/v3/logs/progress.txt` (`ALL DONE` là mốc kết thúc).
- `scripts/ops/run_v3_extras.sh` — chạy **sau** `run_v3_eval.sh`, cùng máy và commit:
  Groth16/PLONK của dự án cũ, GOP > 1, carrier syndrome-trellis, adaptive chunk,
  unit test (JUnit), và `system_e2e_v3.sh`. Kết thúc bằng `EXTRAS DONE`.
- `scripts/ops/system_e2e_v3.sh` — **kiểm tra chức năng mọi chế độ** (registered
  magnitude, in-band, T1, syndrome-trellis, adaptive chunk, codec policy v1, GOP 8, in-band
  kèm range proof). Mỗi kịch bản nhúng, verify chỉ từ video, rồi phải từ chối phiên phát lại
  và bản sửa 1 bit. Tổng hợp bằng `scripts/ops/system_e2e_summary.py` vào
  `benchmark/results/v3/system_e2e_check.json`.

## 6. Hướng dẫn bộ nhớ và biến môi trường

- **`ZKSTEGO_ANALYSIS_WORKERS`** (`src/core/parallel_analysis.py`): giới hạn số
  tiến trình worker phân tích carrier. Mặc định `max(1, min(8, cpu_count))`;
  `0`/`1` = tuần tự. Nhiều worker = nhiều buffer đồng thời = RSS đỉnh cao hơn.
- **`ZKSTEGO_SKIP_LEARNED=1`**: hoãn/bỏ các bước steganalysis học máy (ML/CNN).
- **`ZKSTEGO_LATTICEZK_SYNC_KEY_HEX`**: sync key verifier (64 hex) cho đường CLI.

Ước lượng RAM (trích tài liệu):

| Tình huống | RAM | Nguồn |
|---|---|---|
| Một E2E CIF | 1–3 GB mỗi lượt | `ARTIFACT.md:263` |
| `reproduce_small` (100 khung) | < 2 GB; đỉnh ~1 736 MiB | `ARTIFACT.md:212, 324` |
| 4CIF với 8 worker (mặc định) | đỉnh ~7 GB | đo trong đợt chạy 2026-10 |
| 4CIF, 2 case nặng cạnh IDE | **vượt 24 GB** → chạy `--workers 1` | đo trong đợt chạy 2026-10 |
| HD 720p / 1080p | ~80 MB / ~180 MB mỗi khung; segment đỉnh ~2 GB | `docs/GOP_HD_SUPPORT.md` |

**Bẫy RAM đã biết**: 8 worker mặc định trên 4CIF (~7 GB) là quá nhiều khi mở IDE
+ agent — đặt `ZKSTEGO_ANALYSIS_WORKERS=2` và chạy sweep `--workers 1` cho 4CIF
(`run_v3_eval.sh` đã đặt sẵn cả hai).

## 7. Đọc file kết quả JSON (`benchmark/results/v3/`)

Tiền tố file: `capacity_*` (quét dung lượng), `e2e_*` (báo cáo E2E mỗi case,
hậu tố `_reg`/`_inband`/`_t1`/`_d25`/`_d50`; `.skipped.json` = envelope không
vừa), `steg_*` (steganalysis cổ điển), `ml_eval*.json` (steganalysis học máy
FLD), `cnn_*` (CNN), `adaptive_*` (carrier/chunk thích nghi), `gop_*` (GOP>1),
`binary_proof_bench.json`, `payload_range_proof_bench.json`, `baselines.json`,
`attack_suite.json`, `groth16_rerun.json`, `system_e2e_check.json`, `SUMMARY.md` (bảng gộp).
Kết quả không chạy lại được trên máy v3 nằm riêng, có README giải thích:
`benchmark/results/cnn_v1/` (CNN, cần GPU) và `benchmark/results/hd_v2/` (HD, nguồn không có
trong manifest).
Trường then chốt trong báo cáo E2E/system: `verified_from_video_alone`,
`replay_rejected`, `tamper_rejected`, `payload_absent_from_output`,
`envelope_bytes`, `psnr_modified_db`, `psnr_worst_db`.

### Chế độ offline theo epoch và đính kèm range proof (CLI, 2026-10-26)

```bash
# ISSUER: phát một thử thách cho cửa sổ giờ hiện tại (ký ML-DSA-65)
python -m src.lattice_zk.cli epoch-issue --issuer-private issuer.key --out epoch.json --window-seconds 3600

# HOLDER: nhúng không cần phiên tương tác
python -m src.lattice_zk.cli embed --video cover.h264 --output stego.h264 --epoch-beacon epoch.json   --payload-file payload.bin --opening-out opening.json   --registry registry.json --issuer-public issuer.pub --minimum-epoch 1

# VERIFIER: --database giữ sổ chống phát lại của riêng verifier này
python -m src.lattice_zk.cli verify --video stego.h264 --database ledger.sqlite --epoch-beacon epoch.json   --registry registry.json --issuer-public issuer.pub --minimum-epoch 1

# IN-BAND + range proof: ghim độ dài 32 byte ở mọi phía (registry-sign, embed, verify,
# disclosure-verify); payload ngắn hơn được đệm tự động (0x80 rồi 0x00).
python -m src.lattice_zk.cli registry-sign --issuer-private issuer.key --epoch 1 --out registry.json --payload-range-bytes 32
```

Mặc định codec policy nay là `v2`; video/registry cũ dùng `--codec-policy v1`;
video H.264 Main/High (CABAC) dùng `--codec-policy cabac` (carrier ở lát I/IDR,
hợp đồng CABAC tự chọn; `docs/CABAC_SUPPORT.md` §6). `--gop-policy
idr-carriers-inter-raw-v1` cho luồng GOP>1 (CAVLC hoặc CABAC).
`--adaptive-chunks` bật ZKBC v2 thích nghi dung lượng (thay `--chunk-bytes`).
E2E toàn hệ dưới v3: `bash scripts/ops/system_e2e_v3.sh` (mục 5).
