# Ghi chú trình bày: báo cáo tiến độ ngày 2026-11-20

Một trang cho buổi gặp. Mọi con số lấy từ `benchmark/results/v3/` (một commit, một máy, một bộ tham số
`bdlop-open-128-v3`); trang explainer (`#report`) có bảng và nguồn chi tiết.

## 0. Flow trình bày (khoảng 25 phút, bỏ phần stego)

Phần stego (carrier, nhúng hệ số) giống dự án Groth16 trước nên không trình bày lại. Mở trang `#report`
song song; mỗi bước ghi anchor cần cuộn tới. Bản tóm tắt có link nằm ở cuối trang report ("Lộ trình trình bày").

1. **Mở đầu, 1 phút** (`#report-bottom`). Một câu: bằng chứng zero-knowledge hậu lượng tử (lattice, BDLOP)
   nằm trong video H.264, verify chỉ từ video stego. Đọc 4 kết luận chính để prof biết chỗ cần nhìn.
2. **Khác dự án Groth16, 2 phút.** Groth16 dựa trên pairing nên Shor phá được, và cần trusted setup theo từng
   mạch. Hệ cũ còn phải kèm file chữ ký ML-DSA; hệ mới đưa bằng chứng vào trong video. Cái giá: 129 B lên 8,7 kB
   (khoảng 67 lần), vẫn vừa dung lượng carrier.
3. **Survey, 5 phút** (`#report-survey`, phần chính). Đọc bảng theo 4 cột: hậu lượng tử, ZK, nằm trong video,
   sống qua nén lại. C2PA không có cột nào (manifest trong metadata, bị xóa); Video Seal sống qua nén lại nhưng
   không có mật mã; file chữ ký ML-DSA lộ payload và cần file kèm; Groth16 không hậu lượng tử; LNP22, LaBRADOR,
   Greyhound, STARK là hệ tổng quát, không gắn với video. Nghiên cứu gần nhất là Eva (S&P 2025) và zk-Cinema
   (2026): ZK cho nguồn gốc video H.264, nhưng không hậu lượng tử và bằng chứng nằm ngoài video; nhóm ảnh
   (PhotoProof, ZK-IMG, VerITAS, VIMz) cũng vậy. Trong phạm vi khảo sát, chỉ dự án này có đủ ba tính chất đầu
   (không khẳng định là chưa ai làm). Biểu đồ kích
   thước: 8,7 kB so với 45–110 kB, vì chỉ chứng minh một quan hệ tuyến tính. Nói luôn cái giá: không sống qua
   nén lại, chỉ một mệnh đề cố định. Với C2PA: bổ sung (soft binding), không thay thế.
4. **Cơ chế mật mã, 5 phút** (`#report-what`). BDLOP commitment `t0 = B0·r`, `t1 = <b1,r> + m`: hiding dựa trên
   M-LWE, binding dựa trên M-SIS. Opening proof (Baum et al. SCN 2018), Fiat–Shamir with aborts: chọn `y`,
   `w = B0·y`, `c = H(params, statement, t, w)`, `z = y + c·r`, rejection sampling để `z` không lộ `r`. Verifier
   kiểm `‖z‖ ≤ bound` và `B0·z = w + c·t0`.
5. **Gắn bằng chứng với video, 2 phút.** Statement băm digest chuẩn hoá của video, hash vị trí carrier,
   challenge phiên dùng một lần và relation registry ký ML-DSA-65. Chép bằng chứng sang video khác thì fail;
   phát lại thì bị từ chối vì session bị consume nguyên tử.
6. **Bảo mật và tham số, 3 phút** (`#report-lwe`, `#report-trust`). `bdlop-open-128-v3`: M-SIS 172/156,
   M-LWE 164/150 bit (cổ điển/lượng tử); yếu nhất dual-hybrid 164,85/150,31, kiểm chéo bằng lattice-estimator
   độc lập. Cao hơn ML-KEM-512 / ML-DSA-44 (107/112), thấp hơn ML-KEM-768 / ML-DSA-65 (166/165). Một commit,
   một máy, script tái lập; 483 test pass, 2 skip.
7. **Số đo, 3 phút** (`#report-verdict`, `#report-perf`, `#report-quality`). 23/23 E2E verify; 8/8 chế độ;
   45/45 tấn công; replay và sửa 1 bit bị từ chối ở cả 12 ca có kiểm tra. Prove 0,14 s, verify 18 ms; E2E mất
   vài phút chủ yếu do phân tích carrier bằng Python. Chất lượng một câu: khung bị sửa 39–48 dB, VMAF ≥ 95,
   file lệch ≤ 4 B.
8. **Hạn chế và bước tiếp, 2 phút** (`#report-limits`). Fragile với nén lại (robust sống ở CRF ≤ 23); chưa
   kiểm toán, chưa constant-time; chứng minh chỉ trong ROM cổ điển, soundness relaxed; GOP > 1 phần lớn dùng
   TOY. Bước tiếp: LNP22 qua LaZer, port sang C/Rust, QROM, chọn carrier có tính mức lan lỗi.

Dự phòng: câu hỏi khung tệ nhất dưới 40 dB xem mục 5 và `#report-quality`.

## 1. Dự án làm gì (một câu)

Nhúng một bằng chứng zero-knowledge hậu lượng tử (lattice, M-LWE / M-SIS) vào bên trong video H.264, và
xác minh bằng chứng đó **chỉ từ video stego**: không cần file đi kèm, không cần video gốc. Bằng chứng gắn
với nội dung video, vị trí nhúng, một thử thách phiên dùng một lần và một relation registry ký bằng ML-DSA-65.

## 2. Đã đạt được gì

- **Chạy thật từ đầu đến cuối** trên clip chuẩn Xiph (CIF và 4CIF): 23/23 ca chạy được xác minh hợp lệ chỉ từ video stego;
  một cấu hình không vừa dung lượng được ghi là "skipped" chứ không bị bỏ đi (city CIF với carrier magnitude).
- **Mức bảo mật lượng tử:** mắt xích yếu nhất 150 bit lượng tử (165 bit cổ điển), đo bằng lattice-estimator
  độc lập. Cao hơn ML-KEM-512 / ML-DSA-44 (107 / 112), thấp hơn ML-KEM-768 / ML-DSA-65 (166 / 165).
- **Kích thước:** bằng chứng 8 672 B, envelope 8 741 B. Nhỏ hơn 5–10 lần so với LaBRADOR, Greyhound, STARK,
  vì chỉ chứng minh một quan hệ tuyến tính.
- **Chất lượng ảnh** (so với video cover trước khi nhúng): PSNR luma trung bình cả video 41–56 dB (39–48 dB
  nếu chỉ tính các khung bị sửa), SSIM ≥ 0,997, VMAF trung bình 95,2–99,99 (khung thấp nhất 89,1).
  Kích thước file đổi 0–4 byte, bitrate giữ nguyên.
- **Chống tấn công:** bộ tấn công 45/45 đúng kỳ vọng; 27/27 lần lật bit bị từ chối; phát lại (replay) và sửa
  1 bit bị từ chối ở cả 12 ca có kiểm tra.
- **Mọi chế độ của hệ thống** (`benchmark/results/v3/system_e2e_check.json`): 8/8 chế độ (registered, in-band,
  T1, STC, chunk thích ứng, codec policy v1, GOP 8, range proof payload 32 B) xác minh chỉ từ video, 8/8 từ
  chối replay và sửa 1 bit. Lớn nhất là range proof: envelope 63 094 B trên 3 000 khung, nhúng 15 phút,
  xác minh 6,5 phút.

## 3. Vì sao tin được các con số

- Chạy lại toàn bộ trên một commit và một máy (Ryzen 5 5625U), script tái lập trong `scripts/ops/`.
- Known-answer test cho cả ba bộ tham số; 483 unit test pytest pass, 2 skip (một test quyền file POSIX trên Windows, một test cần cover không có), 5 bộ test script đều pass. Test CABAC và robust (chạy tay): 92 pass, 30 skip, tất cả skip vì thiếu `data/raw/foreman_cif_300f.y4m` (không có trong manifest dữ liệu).
- Mức bit lattice kiểm chéo bằng công cụ độc lập; dùng con số thấp nhất (dual-hybrid), không dùng con số đẹp hơn.
- Mỗi số trên trang có nhãn: đo trên máy này, trích dẫn, hoặc từ dự án trước.

## 4. So sánh (phần chính)

| So với | Điểm mạnh của dự án | Cái giá |
|---|---|---|
| C2PA (chuẩn công nghiệp) | sống trong chính video, không bị mất khi bóc metadata; hậu lượng tử | C2PA chưa có thuật toán hậu lượng tử, nhưng có hệ sinh thái lớn |
| Chữ ký ML-DSA kèm file | payload ẩn (zero-knowledge), không cần file kèm | bằng chứng lớn hơn chữ ký (8,7 kB so với 3,3 kB) |
| Groth16 (dự án trước) | an toàn trước máy tính lượng tử, không cần trusted setup | lớn hơn khoảng 60 lần (129 B); Groth16 đo lại trên cùng máy: prove 0,77 s, verify 0,39 s (snarkjs, tính cả khởi động Node), BDLOP prove 0,14 s, verify 18 ms |
| Video Seal (Meta, watermark học máy) | bảo mật chứng minh được bằng mật mã; chở 8 741 B | Video Seal chịu được nén lại, dự án này thì không |
| LaBRADOR, Greyhound, LNP22 | nhỏ hơn 5–10 lần, đã chạy trong video | chỉ chứng minh mệnh đề đơn giản |
| Eva (S&P 2025), zk-Cinema (2026): ZK cho nguồn gốc video H.264 | hậu lượng tử; bằng chứng nằm trong video; chứng minh vài phần mười giây thay vì hàng giờ | mệnh đề của họ phong phú hơn nhiều (cả chuỗi chỉnh sửa từ bản gốc C2PA); bằng chứng Eva chỉ 448 B |
| PhotoProof, ZK-IMG, VerITAS, VIMz: ZK cho ảnh đã chỉnh sửa | hậu lượng tử; nằm trong dữ liệu; dùng cho video | chứng minh được phép chỉnh sửa tùy ý; họ không nhúng, bằng chứng đi kèm |
| Phát hiện watermark ZK (Adelsbach & Sadeghi, 2001) | không tương tác; chứng minh mệnh đề về nội dung; hậu lượng tử | watermark trải phổ của họ bền hơn |

Nguồn: [Eva](https://eprint.iacr.org/2024/1436), [zk-Cinema](https://eprint.iacr.org/2026/1598),
[PhotoProof](https://www.tau.ac.il/~tromer/papers/photoproof-oakland16.pdf), [ZK-IMG](https://arxiv.org/abs/2211.04775),
[VerITAS](https://eprint.iacr.org/2024/1066), [VIMz](https://petsymposium.org/popets/2025/popets-2025-0065.php),
[ZK watermark detection](https://www.researchgate.net/publication/220722275_Zero-Knowledge_Watermark_Detection_and_Proof_of_Ownership).

## 5. Điểm yếu (nói thẳng)

- Khung tệ nhất: PSNR 31–42 dB tuỳ ca, thấp nhất 31,3 dB (container in-band QP 22); mắt thường khó thấy
  nhưng đo được. Container cũng có VMAF thấp nhất (95,2). Đã đo nguyên nhân: không phải do nhiều bit (ở đa số video
  khung tệ nhất sửa số hệ số gần bằng khung trung vị), mà do stego không mã hoá lại nên intra prediction chép lỗi
  sang khối bên phải và bên dưới: 90–99 % lỗi nằm ngoài khối bị sửa. Thay đổi magnitude nằm ở vùng có kết cấu,
  không phải vùng phẳng. Rải T1 ra
  nhiều khung giữ khung tệ nhất ở 40,4 dB; hướng sửa là chọn carrier có tính mức lan lỗi.
- Video không chịu được nén lại (fragile); chế độ robust riêng thì hỏng ở CRF 28.
- Mật mã tự cài đặt, chưa kiểm toán, chưa constant-time; Python thuần nên embed mất 1,5–8 phút cho 300 khung CIF
  và 3,5–13 phút cho 600 khung 4CIF (phần lớn là phân tích carrier, không phải mật mã); verify 1,3–6 phút.
- Chứng minh bảo mật chỉ trong ROM cổ điển; soundness dạng relaxed.

## 6. Bước tiếp theo

LNP22 qua LaZer cho mệnh đề phức tạp hơn; port phần nóng sang C/Rust; chứng minh trong QROM; kiểm toán độc lập.

## Câu hỏi có thể gặp

- **LWE là gì?** Cho *A* và *b = A·s + e* với sai số nhỏ *e*, tìm *s*. Không có *e* thì giải ngay; có *e* thì mọi
  thuật toán đã biết, kể cả lượng tử, đều tốn thời gian mũ. ML-KEM và ML-DSA của NIST dựa trên đúng bài toán này.
- **150 bit có đủ không?** NIST xếp ML-KEM-512 (107 bit cùng thước đo) vào mức 1, khó ngang AES-128.
- **Có ai làm giống chưa?** Trong phạm vi đã khảo sát thì chưa thấy công trình nào có đủ ba tính chất. Gần nhất là
  Eva (S&P 2025) và zk-Cinema (2026): chứng minh zero-knowledge rằng video H.264 được tạo từ bản gốc có chữ ký
  camera qua các chỉnh sửa hợp lệ. Họ dùng folding trên đường cong elliptic (không hậu lượng tử), bằng chứng đi
  kèm bên cạnh video, chứng minh mất hàng giờ. Hai hướng bổ sung nhau; bản hậu lượng tử của họ cần lattice folding
  (ví dụ LatticeFold). Đây là khảo sát có giới hạn, không khẳng định là chưa ai làm.
- **Sao không chỉ ký ML-DSA?** Chữ ký lộ nội dung được ký và cần file kèm; bằng chứng ở đây giữ payload kín và
  nằm trong video.
