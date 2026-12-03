# Checklist bàn giao

Mục đích: các bước xác nhận hệ thống khỏe mạnh, nơi tài liệu/gói review chính thức, phần hoãn, và các quyết định mở cho chủ mới.
cập nhật: 2026-11-20

## 1. Xác nhận hệ thống khỏe mạnh

- [ ] **Clone + nhánh**: làm việc trong `VideoLevel/`, nhánh
  `feature/lattice-pq-stack`.
- [ ] **venv**: `python -m venv .venv312` rồi
  `.venv312\Scripts\python.exe -m pip install -r requirements.lock`
  (POSIX: `.venv312/bin/python -m pip install -r requirements.lock`).
  `ffmpeg`/`ffprobe` (có libx264) trên `PATH`.
- [ ] **Unit test PASS**: `sh scripts/run_unit_tests.sh` (hoặc
  `python scripts/repro.py unit-tests`) → `RESULT: PASS`. Con số case cụ thể
  tùy phạm vi/môi trường (xem `04_van_hanh.md` §2) — **cần xác nhận lại khi chạy**.
- [ ] **KAT khớp**: `test_latticezk_kat.py` (nằm trong unit test) sinh lại và so
  KAT; hoặc thủ công cho set sản xuất:
  ```bash
  python research/bdlop_params/kat.py --parameter-set BDLOP_OPEN_128_V3 --output tmp/kat_check.json
  cmp tmp/kat_check.json research/bdlop_params/kat_v3.json    # Windows: fc /b; không output = giống
  ```
  (v1, v2: `--parameter-set BDLOP_OPEN_128_V1`/`_V2` so với `kat_v1.json`/`kat_v2.json`).
- [ ] **Một E2E verify + chống phát lại + chống sửa**: `sh scripts/reproduce_small.sh`
  (registered, ~10–15 phút) → báo cáo `tmp/repro_small/.../` có
  `verified_from_video_alone`, payload vắng mặt; để kiểm phát lại + sửa 1 bit,
  chạy trực tiếp `benchmark/latticezk_video_e2e.py` **không** `--skip-security-checks`
  (xem `04_van_hanh.md` §3) và xác nhận `replay_rejected`/`tamper_rejected = true`.
  Bằng chứng v3 cho mọi chế độ: `benchmark/results/v3/system_e2e_check.json`
  (`scripts/ops/system_e2e_v3.sh`).
- [ ] **Không rò bí mật**: verifier không cần video gốc/sidecar/khóa holder; chỉ
  cần cấu hình pin + sync key + session store.

## 2. Tài liệu chính thức ở đâu

- Đặc tả + lập luận bảo mật: `docs/LATTICE_ZK_BDLOP_SPEC.md`.
- Mô hình an toàn và chứng minh: `docs/proofs/` (`security.tex`,
  `security_appendix.tex`, `binary_proof.tex`; `latexmk -pdf proofs.tex`).
- Gói review mật mã bên ngoài: `docs/review/` — `README.md` (phạm vi + bản đồ
  code), `CLAIMS.md` (claim↔code↔test), `QUESTIONS.md` (câu hỏi mở xếp theo
  mức độ), `CHECKLIST.md`.
- Tái lập: `ARTIFACT.md`; driver `scripts/repro.py`; tham số/KAT
  `research/bdlop_params/` (+ `CROSSCHECK.md`).
- Thiết kế bổ trợ: `docs/CARRIERS_VA_CHUNKING.md`,
  `docs/GOP_HD_SUPPORT.md`, `docs/PROOF_NHI_PHAN_VA_KHOANG.md`,
  `docs/CNN_STEGANALYSIS.md`, `docs/LATTICE_BACKEND_SURVEY.md`.
- Bản đồ di dời/xóa file (dọn dẹp 10/2026): git history; phần dọn dẹp còn lại:
  `docs/handoff/08_don_dep_con_lai.md`.
- Kế hoạch/trạng thái (tiếng Việt): `docs/ROADMAP.md`.

## 3. Phần đang hoãn (deferred)

Mọi kết quả phụ thuộc tham số đã chạy lại dưới `bdlop-open-128-v3` vào
`benchmark/results/v3/` (2026-11, `scripts/ops/run_v3_eval.sh` và `run_v3_extras.sh`). Hai
nhóm không chạy lại được trên máy v3 và nằm riêng, có README:

- **CNN steganalysis** (`benchmark/results/cnn_v1/`): cần GPU; số đo với envelope v1. Cách
  chạy lại trong `docs/CNN_STEGANALYSIS.md`.
- **HD 720p/1080p** (`benchmark/results/hd_v2/`): nguồn HD không có trong
  `scripts/data_manifest.json`. Dung lượng, thứ tự carrier và bộ nhớ không phụ thuộc tham
  số; `frames_needed` nhân 1,07 cho envelope v3.

## 4. Quyết định mở cho chủ mới

1. **Đặt review mật mã bên ngoài?** Một chuyên gia lattice đọc lại
   FS-with-aborts, relaxed-soundness, khóa toàn cục (QUESTIONS Q1/Q2/Q9); gói
   sẵn ở `docs/review/` (ROADMAP B4). Đây là điều kiện trước khi gọi hệ thống là an toàn.
2. **Mở rộng phạm vi?** CABAC, profile cao hơn, bền vững trước transcode (`src/robust/`)
   đã có bản thử; chưa có đánh giá đầy đủ như luồng CAVLC chính.
3. **Hiệu năng.** Mật mã và phân tích carrier đang viết bằng Python thuần; một bản C/Rust
   cho vòng NTT và phân tích carrier sẽ rút ngắn thời gian embed/verify.

## 5. Lưu ý vận hành khi nhận máy

- E2E nặng (1–3 GB/lượt, 4CIF tới ~7 GB với 8 worker): đặt
  `ZKSTEGO_ANALYSIS_WORKERS=2`, sweep `--workers 1` cho 4CIF. Xem `04_van_hanh.md`
  §6.
- Các script `scripts/ops/*` dùng `.venv312` nếu có (ghi đè bằng `PY=`) và chạy từ
  thư mục `VideoLevel/`.
