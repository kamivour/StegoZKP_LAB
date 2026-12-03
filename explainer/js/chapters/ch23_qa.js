// Chapter 23: questions and answers. Short, direct answers to the questions a reviewer,
// mentor or new reader asks first, each linking to the chapter with the details.

import { el, html, chapterHeader, idea, takeaway, callout, widget, badge, codeRef, withTerms, dataTable } from "../lib/ui.js";
import { t } from "../lib/i18n.js";
import data from "../../data/results.js";

// Proof timings of the v3 crypto benchmark on the v3 host (median, ms).
const TM = data.crypto_v3.timings_ms;
const PROVE_MS = Math.round(TM.prove.median), VERIFY_MS = Math.round(TM.verify.median);
const CPU = (data.host && (data.host.cpu || data.host.processor)) || "laptop";
const secs = (ms) => { const s = (ms / 1000).toFixed(2); return t(s, s.replace(".", ",")); };

// [question, short answer, long answer] in both languages; text may use [[term]] links.
const QA = [
  {
    id: "contribution",
    q: t("Is this a research contribution, and what exactly is new?", "Đây có phải là đóng góp nghiên cứu không, và cái gì thật sự mới?"),
    short: t("Yes, as a systems and multimedia-security contribution. The cryptographic primitive itself is not new.",
      "Có, ở dạng đóng góp hệ thống và an ninh đa phương tiện. Bản thân primitive mật mã thì không mới."),
    long: t(`<p><b>New:</b> the combination. A post-quantum [[zkp|zero-knowledge proof]] lives inside an ordinary H.264 file and is checked from the [[stego video]] alone, with no [[sidecar]] and no [[cover]]. The proof is bound to the [[canonical digest|canonical video digest]], the carrier positions, a one-use [[session challenge]] and an [[ml-dsa|ML-DSA]]-signed [[registry]]. None of the surveyed works do all of this.</p>
      <p><b>Not new:</b> the [[bdlop|BDLOP]] commitment (2018) and the [[fiat-shamir|Fiat–Shamir]]-with-aborts opening proof (Lyubashevsky 2009/2012). The project re-implements them and picks its own parameters (v3).</p>
      <p><b>What backs the claim:</b> working code, known-answer tests, a written security model with proofs (<code>docs/proofs/</code>), reproducible benchmarks and steganalysis results (chapters 16, 17, 21, 22).</p>
      <p><b>Questions a reviewer will ask:</b> "why not just sign?" (next question); the proven relation is simple (knowing an opening, not a general circuit); the proof is in the classical [[random oracle|random-oracle model]] only; the code is unaudited and not [[constant time]]; the scheme is fragile by design.</p>
      <p>Fitting venues are applied-security and multimedia-security ones (for example IH&amp;MMSec, IEEE TIFS, IEEE TCSVT, MTAP, JISA), not pure cryptography venues, because the primitive is not new.</p>`,
    `<p><b>Mới:</b> sự kết hợp. Một [[zkp|bằng chứng zero-knowledge]] hậu lượng tử nằm bên trong một file H.264 bình thường và được kiểm tra chỉ từ [[stego video|video stego]], không cần [[sidecar|file đi kèm]], không cần [[cover|video gốc]]. Bằng chứng ràng buộc vào [[canonical digest|digest video chuẩn hóa]], vị trí carrier, một [[session challenge]] dùng một lần và một [[registry]] ký bằng [[ml-dsa|ML-DSA]]. Không công trình nào trong khảo sát làm được tất cả những điều này.</p>
      <p><b>Không mới:</b> cam kết [[bdlop|BDLOP]] (2018) và opening proof [[fiat-shamir|Fiat–Shamir]]-with-aborts (Lyubashevsky 2009/2012). Dự án tự cài đặt lại chúng và tự chọn bộ tham số (v3).</p>
      <p><b>Cơ sở cho khẳng định:</b> code chạy được, known-answer test, mô hình an toàn có chứng minh (<code>docs/proofs/</code>), benchmark tái lập được và kết quả steganalysis (chương 16, 17, 21, 22).</p>
      <p><b>Câu hỏi phản biện sẽ hỏi:</b> "sao không ký luôn?" (câu tiếp theo); quan hệ được chứng minh đơn giản (biết một opening, không phải mạch tổng quát); chứng minh chỉ trong [[random oracle|mô hình random oracle]] cổ điển; code chưa được audit và không chạy [[constant time|thời gian hằng]]; lược đồ dễ vỡ theo thiết kế.</p>
      <p>Nơi công bố phù hợp là hội nghị/tạp chí an ninh ứng dụng và an ninh đa phương tiện (ví dụ IH&amp;MMSec, IEEE TIFS, IEEE TCSVT, MTAP, JISA), không phải hội nghị mật mã thuần túy, vì primitive không mới.</p>`),
    links: [8, 16, 22],
  },
  {
    id: "why-not-sign",
    q: t("Why not just sign the video with ML-DSA?", "Sao không ký luôn video bằng ML-DSA?"),
    short: t("A signature shows what was signed. The proof shows only that the holder knows a secret, without revealing it.",
      "Chữ ký cho thấy nội dung đã ký. Bằng chứng chỉ cho thấy holder biết một bí mật, mà không tiết lộ bí mật đó."),
    long: t(`<p>An ML-DSA signature (3 309 B) is smaller and faster, and the project does use ML-DSA-65 to sign the registry. But a signature reveals the signed message and the signer's public key to everyone. The opening proof is [[zero-knowledge]]: the verifier learns that the holder of a registered [[credential]] made this video for this session, and nothing about the secret [[randomness]] or the committed message. In [[in-band]] mode the committed payload stays hidden and can be disclosed later to one chosen party. A signature cannot do that.</p>`,
    `<p>Chữ ký ML-DSA (3 309 B) nhỏ hơn và nhanh hơn, và dự án có dùng ML-DSA-65 để ký registry. Nhưng chữ ký để lộ thông điệp đã ký và khóa công khai của người ký cho mọi người. Opening proof thì [[zero-knowledge]]: người xác minh biết rằng người giữ một [[credential]] đã đăng ký đã tạo video này cho phiên này, và không biết gì về [[randomness]] bí mật hay thông điệp đã cam kết. Ở chế độ [[in-band]], payload đã cam kết vẫn ẩn và có thể tiết lộ sau cho một bên được chọn. Chữ ký không làm được việc đó.</p>`),
    links: [8, 13],
  },
  {
    id: "performance",
    q: t("Is it fast and small compared with other systems?", "So với các hệ thống khác thì nó có nhanh và nhỏ không?"),
    short: t(`Yes for a post-quantum proof: 8.7 KB, about ${secs(PROVE_MS)} s to prove and ${secs(VERIFY_MS)} s to verify in pure Python. Only quantum-broken Groth16 is much smaller.`,
      `Có, đối với một bằng chứng hậu lượng tử: 8,7 KB, khoảng ${secs(PROVE_MS)} s để tạo và ${secs(VERIFY_MS)} s để kiểm tra bằng Python thuần. Chỉ Groth16 (bị máy lượng tử phá) là nhỏ hơn nhiều.`),
    long: t(`<p>The table below compares the proof object with common alternatives. Be fair when quoting it: the general lattice systems prove <em>arbitrary</em> relations, while this project proves one fixed, simple relation. That narrow scope is why the proof is so small.</p>
      <p>End to end, the video work dominates, not the cryptography: a 600-frame 4CIF clip takes about 230 s to embed and 210 s to verify, almost all of it H.264 parsing and carrier analysis in Python (chapter 21).</p>`,
    `<p>Bảng dưới so sánh bằng chứng với các lựa chọn phổ biến. Khi trích dẫn cần công bằng: các hệ thống lattice tổng quát chứng minh quan hệ <em>bất kỳ</em>, còn dự án này chứng minh một quan hệ cố định, đơn giản. Phạm vi hẹp đó là lý do bằng chứng nhỏ như vậy.</p>
      <p>Tính từ đầu đến cuối, phần xử lý video chiếm phần lớn thời gian, không phải phần mật mã: một clip 4CIF 600 khung mất khoảng 230 s để nhúng và 210 s để xác minh, gần như toàn bộ là phân tích H.264 và carrier bằng Python (chương 21).</p>`),
    table: true,
    links: [21, 18, 8],
  },
  {
    id: "quantum",
    q: t("Can a quantum computer break it? Why not?", "Máy tính lượng tử có phá được không? Vì sao không?"),
    short: t("No known quantum algorithm breaks it. It rests on Module-SIS and Module-LWE, the same problems as the NIST standards ML-DSA and ML-KEM, at 150–156 bits of quantum security.",
      "Không có thuật toán lượng tử nào đã biết phá được nó. Nó dựa trên Module-SIS và Module-LWE, cùng các bài toán của chuẩn NIST ML-DSA và ML-KEM, với 150–156 bit an toàn lượng tử."),
    long: t(`<p>[[shor|Shor's algorithm]] breaks RSA, elliptic curves and pairings (so also [[groth16|Groth16]]) because those problems hide a <em>period</em> in a group, and a quantum computer finds periods fast. Lattice problems such as [[msis|Module-SIS]] and [[mlwe|Module-LWE]] have no such period to find. The best known quantum attacks on them are lattice reduction with quantum sieving, which is only a little faster than the classical version, and [[grover|Grover]]-type search, which halves an exponent at most. Both are already counted in the estimates: binding 156 quantum bits, hiding 150 quantum bits, against a 128-bit target.</p>
      <p>Honest caveat: the security proof of Fiat–Shamir here is in the classical random-oracle model. A proof in the quantum model ([[qrom|QROM]]) exists for similar schemes (such as Dilithium) but has not been written for this exact protocol. Details are in chapter 4.</p>`,
    `<p>[[shor|Thuật toán Shor]] phá RSA, đường cong elliptic và pairing (nên phá luôn [[groth16|Groth16]]) vì các bài toán đó giấu một <em>chu kỳ</em> trong một nhóm, và máy tính lượng tử tìm chu kỳ rất nhanh. Các bài toán lattice như [[msis|Module-SIS]] và [[mlwe|Module-LWE]] không có chu kỳ nào như vậy để tìm. Tấn công lượng tử tốt nhất đã biết là rút gọn lattice với quantum sieving, chỉ nhanh hơn bản cổ điển một chút, và tìm kiếm kiểu [[grover|Grover]], tối đa chỉ giảm một nửa số mũ. Cả hai đã được tính vào ước lượng: binding 156 bit lượng tử, hiding 150 bit lượng tử, so với mục tiêu 128 bit.</p>
      <p>Lưu ý trung thực: chứng minh an toàn của Fiat–Shamir ở đây nằm trong mô hình random oracle cổ điển. Chứng minh trong mô hình lượng tử ([[qrom|QROM]]) đã có cho các lược đồ tương tự (như Dilithium) nhưng chưa được viết cho đúng giao thức này. Chi tiết ở chương 4.</p>`),
    links: [4, 11],
  },
  {
    id: "videos",
    q: t("Which videos cannot carry a proof?", "Những video nào không mang được bằng chứng?"),
    short: t("Non-H.264 codecs, some H.264 features (interlaced, 10-bit, 4:2:2/4:4:4), clips too short or too compressed to fit about 70 kbit, and any video that is re-encoded afterwards.",
      "Codec không phải H.264, một số tính năng H.264 (interlaced, 10-bit, 4:2:2/4:4:4), clip quá ngắn hoặc nén quá mạnh để chứa khoảng 70 kbit, và mọi video bị mã hóa lại sau đó."),
    long: t(`<p>The full list, with the reason for each case, is in chapter 17 ("Videos this system cannot use").</p>`,
      `<p>Danh sách đầy đủ, kèm lý do cho từng trường hợp, nằm ở chương 17 ("Video hệ thống không dùng được").</p>`),
    links: [17, 2],
  },
  {
    id: "edge",
    q: t("Can it run on a Raspberry Pi 5 or a microcontroller (STM32, ESP32-S3)?", "Có chạy được trên Raspberry Pi 5 hay vi điều khiển (STM32, ESP32-S3) không?"),
    short: t("Raspberry Pi 5: very likely, but not measured yet. Microcontroller: not the full system; only the cryptographic core after a port to C.",
      "Raspberry Pi 5: rất có thể được, nhưng chưa đo. Vi điều khiển: không chạy được toàn bộ hệ thống; chỉ phần lõi mật mã sau khi chuyển sang C."),
    long: t(`<p><b>Raspberry Pi 5</b> (4 to 8 GB RAM, 64-bit Linux): Python, numpy and ffmpeg all run on it. The proof itself takes about ${secs(PROVE_MS)} s on a laptop core, so a few times that on the Pi. The heavy part is video analysis, which needs 1 to 3 GB of RAM for a CIF clip; use the 8 GB model and set <code>ZKSTEGO_ANALYSIS_WORKERS=2</code>. Expect the whole embed or verify to take several times longer than on a laptop. Nobody has measured it yet, so do not quote a number before running it.</p>
      <p><b>STM32 or ESP32-S3</b> (hundreds of kB to a few MB of RAM, no Linux): the full pipeline cannot run. There is no Python or numpy, and decoding H.264 and hashing a whole video do not fit. The cryptographic core alone could be ported to C. It has the same shape and scale as ML-DSA, which already runs on Cortex-M4 chips (the pqm4 project): tens of kB of working memory, with the public key regenerated from a seed when needed. A realistic device design is a split: the microcontroller keeps the secret and computes the proof, and a bigger device (a Pi, a phone, a server) handles the video. That port does not exist yet; it is future work.</p>`,
    `<p><b>Raspberry Pi 5</b> (RAM 4 đến 8 GB, Linux 64-bit): Python, numpy và ffmpeg đều chạy được. Bản thân bằng chứng mất khoảng ${secs(PROVE_MS)} s trên một nhân laptop, nên trên Pi sẽ gấp vài lần. Phần nặng là phân tích video, cần 1 đến 3 GB RAM cho một clip CIF; hãy dùng bản 8 GB và đặt <code>ZKSTEGO_ANALYSIS_WORKERS=2</code>. Toàn bộ quá trình nhúng hoặc xác minh sẽ lâu hơn trên laptop vài lần. Chưa ai đo thật, nên đừng đưa ra con số trước khi chạy thử.</p>
      <p><b>STM32 hoặc ESP32-S3</b> (RAM vài trăm kB đến vài MB, không có Linux): không chạy được toàn bộ pipeline. Không có Python hay numpy, và việc giải mã H.264 cũng như hash cả video không vừa. Riêng phần lõi mật mã có thể chuyển sang C. Nó có dạng và quy mô giống ML-DSA, vốn đã chạy trên chip Cortex-M4 (dự án pqm4): vài chục kB bộ nhớ làm việc, khóa công khai được sinh lại từ seed khi cần. Thiết kế thực tế là chia đôi: vi điều khiển giữ bí mật và tính bằng chứng, còn một thiết bị lớn hơn (Pi, điện thoại, server) xử lý video. Bản chuyển đó chưa có; đây là hướng phát triển.</p>`),
    links: [21, 17],
  },
  {
    id: "reencode",
    q: t("Does the proof survive YouTube, WhatsApp or any re-encoding?", "Bằng chứng có sống sót qua YouTube, WhatsApp hay khi mã hóa lại không?"),
    short: t("No, by design. Any re-encode changes the coefficients, so the video simply fails to verify.",
      "Không, theo thiết kế. Mọi lần mã hóa lại đều làm đổi các hệ số, nên video đơn giản là không qua được kiểm tra."),
    long: t(`<p>The default mode is fragile on purpose: the proof says "this exact bitstream". A copy that keeps the H.264 bytes (download, copy, remux into a container without re-encoding) still verifies. A separate robust mode (<code>docs/ROBUST_MODE.md</code>) survives some re-encodes (x264 crf 18 and 23, x265 crf 23) but not strong ones (x264 crf 28), and it is a watermark, not a zero-knowledge proof.</p>`,
    `<p>Chế độ mặc định cố ý dễ vỡ: bằng chứng khẳng định "đúng bitstream này". Một bản sao giữ nguyên byte H.264 (tải về, sao chép, remux vào container mà không mã hóa lại) vẫn qua kiểm tra. Một robust mode riêng (<code>docs/ROBUST_MODE.md</code>) sống sót qua một số lần mã hóa lại (x264 crf 18 và 23, x265 crf 23) nhưng không qua được mức nén mạnh (x264 crf 28), và đó là watermark, không phải bằng chứng zero-knowledge.</p>`),
    links: [17],
  },
  {
    id: "detect",
    q: t("Can someone tell that a video carries a proof?", "Có ai nhận ra được video đang mang bằng chứng không?"),
    short: t("With the default magnitude carrier, barely: a trained CNN is close to guessing (P_E 0.47, AUC 0.53). With the T1 carrier, yes.",
      "Với carrier magnitude mặc định thì gần như không: một CNN đã huấn luyện gần như đoán mò (P_E 0,47, AUC 0,53). Với carrier T1 thì có."),
    long: t(`<p>[[p_e|P_E]] 0.5 is a coin flip. For magnitude carriers at real strength the CNN reaches 0.466 per frame (leave-one-clip-out). For T1-spread carriers it reaches 0.14 to 0.28, so T1 is a capacity option, not a hiding option. Note that hiding the proof is a bonus: forging it is impossible either way, even for someone who knows it is there.</p>`,
    `<p>[[p_e|P_E]] 0,5 là tung đồng xu. Với carrier magnitude ở cường độ thật, CNN đạt 0,466 mỗi khung (leave-one-clip-out). Với carrier T1-spread, CNN đạt 0,14 đến 0,28, nên T1 là lựa chọn để tăng dung lượng, không phải để che giấu. Lưu ý việc giấu bằng chứng chỉ là phần thêm: dù ai biết bằng chứng ở đó thì cũng không giả mạo được.</p>`),
    links: [17, 21],
  },
  {
    id: "production",
    q: t("Is it ready for production use?", "Đã dùng được cho sản phẩm thật chưa?"),
    short: t("No. It is an unaudited research prototype in pure Python, not constant time.",
      "Chưa. Đây là prototype nghiên cứu chưa audit, viết bằng Python thuần, không chạy thời gian hằng."),
    long: t(`<p>Before real use it needs an independent audit, a constant-time implementation (C or Rust) to stop timing [[side channel|side channels]], a QROM security argument, and a faster video path. The protocol design and the test suite are the parts meant to carry over.</p>`,
      `<p>Trước khi dùng thật cần: audit độc lập, một bản cài đặt thời gian hằng (C hoặc Rust) để chặn [[side channel|kênh kề]] về thời gian, một lập luận an toàn trong QROM, và đường xử lý video nhanh hơn. Thiết kế giao thức và bộ kiểm thử là những phần dự kiến giữ lại.</p>`),
    links: [17, 22],
  },
];

function comparisonTable() {
  const rows = [
    [t("This project: BDLOP opening proof (v3)", "Dự án này: opening proof BDLOP (v3)"), "8 672 B (envelope 8 741 B)", t("yes", "có"), t("none (transparent)", "không (minh bạch)"), t(`prove ~${PROVE_MS} ms, verify ~${VERIFY_MS} ms, pure Python`, `tạo ~${PROVE_MS} ms, kiểm ~${VERIFY_MS} ms, Python thuần`), badge("real")],
    [t("ML-DSA-65 signature (FIPS 204)", "Chữ ký ML-DSA-65 (FIPS 204)"), "3 309 B", t("yes", "có"), t("none", "không"), t("not zero-knowledge: shows the signed message", "không zero-knowledge: lộ thông điệp đã ký"), badge("real")],
    [t("ISW21 lattice zkSNARK", "zkSNARK lattice ISW21"), "23 907 B", t("assumption broken", "giả định đã bị phá"), t("designated verifier, 2.4 MB key", "verifier chỉ định, khóa 2,4 MB"), t("knowledge assumption broken by quantum oblivious sampling", "giả định tri thức bị phá bởi quantum oblivious sampling"), badge("real")],
    [t("General lattice proof systems (RoKoko, Jolt+Akita, SALSAA, Ringo)", "Hệ chứng minh lattice tổng quát (RoKoko, Jolt+Akita, SALSAA, Ringo)"), "65 KB – 1.65 MB", t("yes", "có"), t("varies", "tùy hệ"), t("arbitrary relations; several are not zero-knowledge", "quan hệ bất kỳ; vài hệ không zero-knowledge"), badge("cited")],
    [t("Hash-based STARKs", "STARK dựa trên hash"), t("tens to hundreds of kB", "vài chục đến vài trăm kB"), t("yes", "có"), t("none", "không"), t("arbitrary computations", "tính toán bất kỳ"), badge("cited")],
    ["Groth16 (BN254)", data.groth16 && data.groth16.groth16 ? `${data.groth16.groth16.compact_proof_bytes} B` : "~128 B", t("no (Shor)", "không (Shor)"), t("trusted setup per circuit", "trusted setup cho mỗi mạch"), t("tiny and fast, broken by a quantum computer", "rất nhỏ và nhanh, bị máy lượng tử phá"), badge("prior")],
  ];
  return widget(el("span", {}, t("Proof size and properties", "Kích thước bằng chứng và tính chất"), " "),
    dataTable([t("System", "Hệ thống"), t("Proof size", "Kích thước"), t("Post-quantum", "Hậu lượng tử"), t("Setup", "Thiết lập"), t("Notes", "Ghi chú"), t("Source", "Nguồn")], rows,
      { hl: (r, i) => i === 0 }),
    el("p", { class: "small muted" }, t("Sizes of the general systems come from their papers and repositories (chapter 8 lists them); they prove much more general statements.",
      "Kích thước của các hệ tổng quát lấy từ bài báo và repository của chúng (chương 8 liệt kê); chúng chứng minh các mệnh đề tổng quát hơn nhiều.")));
}

export default {
  async render(root, ctx) {
    root.append(
      ...chapterHeader(23, t("Questions and answers", "Hỏi và đáp"),
        withTerms(t("Short, direct answers to the questions people ask first. Each answer links to the chapter with the details.",
          "Câu trả lời ngắn, thẳng cho những câu hỏi người đọc hay hỏi đầu tiên. Mỗi câu trả lời trỏ tới chương có chi tiết."))),
      idea(t("In one paragraph", "Tóm tắt trong một đoạn"), withTerms(t(
        `A post-quantum lattice proof of 8.7 KB, hidden in H.264 and checked from the video alone. Proving takes about ${secs(PROVE_MS)} s and verifying about ${secs(VERIFY_MS)} s. Security is 150–156 quantum bits from Module-SIS and Module-LWE, the problems behind the NIST standards. With the default carrier, a trained detector is close to guessing. Limits: H.264 only, fragile to re-encoding, unaudited, and a classical (not quantum) random-oracle proof.`,
        `Một bằng chứng lattice hậu lượng tử 8,7 KB, giấu trong H.264 và kiểm tra chỉ từ video. Tạo bằng chứng mất khoảng ${secs(PROVE_MS)} s, kiểm tra khoảng ${secs(VERIFY_MS)} s. Độ an toàn 150–156 bit lượng tử dựa trên Module-SIS và Module-LWE, các bài toán đứng sau chuẩn NIST. Với carrier mặc định, bộ phát hiện đã huấn luyện gần như đoán mò. Giới hạn: chỉ H.264, dễ vỡ khi mã hóa lại, chưa audit, và chứng minh random oracle cổ điển (chưa phải lượng tử).`))),
    );

    // A ready-to-quote statement for a supervisor or reviewer, kept to defensible claims.
    root.append(widget(el("span", {}, t("Summary statement for a reviewer or supervisor ", "Phát biểu tóm tắt cho người phản biện hoặc người hướng dẫn "), badge("real")),
      html(withTerms(t(`<p><b>Performance.</b> The lattice proof is 8 672 B (envelope 8 741 B). It takes about ${PROVE_MS} ms to prove and ${VERIFY_MS} ms to verify, in pure Python on one laptop core (${CPU}). That is about 2.6 times an ML-DSA-65 signature (3 309 B) and 2.7 times smaller than the closest prior lattice proof (ISW21, 23 907 B, designated verifier). General lattice proof systems are 65 KB to 1.65 MB, but they prove arbitrary relations, so the gain comes from this project's narrower scope. Groth16 is smaller (129 B) but a quantum computer breaks it, and it needs a trusted setup.</p>
        <p><b>Security.</b> Binding rests on [[msis|Module-SIS]]: 172 classical and 156 quantum bits. Hiding rests on [[mlwe|Module-LWE]]: 164 classical and 150 quantum bits. Both were estimated with the lattice estimator and cross-checked with the MATZOV model, and both are above the 128-bit quantum target. The registry is signed with ML-DSA-65 (FIPS 204). Tests check that forged, moved, replayed and tampered proofs are rejected.</p>
        <p><b>Quantum.</b> Shor's algorithm needs a hidden period in a group; lattice problems have none. The best known quantum attacks on lattices give only small speed-ups, which are already counted in the 150 and 156 quantum bits. No known quantum algorithm solves Module-SIS or Module-LWE efficiently, which is why NIST standardised ML-KEM and ML-DSA on them. Caveat: the Fiat–Shamir security proof is in the classical random-oracle model, not yet the quantum one (QROM).</p>
        <p><b>Hiding the data.</b> With the default magnitude carrier, a trained CNN detector reached P<sub>E</sub> 0.466 per frame (AUC 0.53) in the earlier v1 sweep, close to guessing (0.5); v3 changes about 15 % more carriers and the CNN was not re-run (no CUDA on the v3 host). The T1 carrier is detectable (P<sub>E</sub> 0.14–0.28) and is only a capacity option.</p>`,
      `<p><b>Hiệu năng.</b> Bằng chứng lattice dài 8 672 B (envelope 8 741 B). Tạo bằng chứng mất khoảng ${PROVE_MS} ms và kiểm tra ${VERIFY_MS} ms, bằng Python thuần trên một nhân laptop (${CPU}). Như vậy bằng khoảng 2,6 lần một chữ ký ML-DSA-65 (3 309 B) và nhỏ hơn 2,7 lần so với bằng chứng lattice gần nhất trước đây (ISW21, 23 907 B, verifier chỉ định). Các hệ chứng minh lattice tổng quát có kích thước 65 KB đến 1,65 MB, nhưng chúng chứng minh quan hệ bất kỳ, nên lợi thế đến từ phạm vi hẹp hơn của dự án. Groth16 nhỏ hơn (129 B) nhưng bị máy tính lượng tử phá và cần trusted setup.</p>
        <p><b>An toàn.</b> Tính binding dựa trên [[msis|Module-SIS]]: 172 bit cổ điển và 156 bit lượng tử. Tính hiding dựa trên [[mlwe|Module-LWE]]: 164 bit cổ điển và 150 bit lượng tử. Cả hai được ước lượng bằng lattice estimator và kiểm chéo với mô hình MATZOV, và đều cao hơn mục tiêu 128 bit lượng tử. Registry được ký bằng ML-DSA-65 (FIPS 204). Các test kiểm tra rằng bằng chứng bị giả mạo, bị chuyển sang video khác, bị phát lại hay bị sửa đều bị từ chối.</p>
        <p><b>Lượng tử.</b> Thuật toán Shor cần một chu kỳ ẩn trong một nhóm; bài toán lattice không có. Các tấn công lượng tử tốt nhất đã biết lên lattice chỉ tăng tốc ít, và phần đó đã được tính vào 150 và 156 bit lượng tử. Không có thuật toán lượng tử nào đã biết giải hiệu quả Module-SIS hay Module-LWE, đó là lý do NIST chuẩn hóa ML-KEM và ML-DSA trên chúng. Lưu ý: chứng minh an toàn Fiat–Shamir nằm trong mô hình random oracle cổ điển, chưa phải mô hình lượng tử (QROM).</p>
        <p><b>Che giấu dữ liệu.</b> Với carrier magnitude mặc định, một bộ phát hiện CNN đã huấn luyện đạt P<sub>E</sub> 0,466 mỗi khung (AUC 0,53) trong đợt v1, gần với đoán mò (0,5); v3 sửa nhiều hơn khoảng 15 % carrier và CNN chưa chạy lại (máy v3 không có CUDA). Carrier T1 thì bị phát hiện (P<sub>E</sub> 0,14–0,28) và chỉ là lựa chọn để tăng dung lượng.</p>`)))));

    for (const item of QA) {
      const node = el("details", { class: "qa", id: `ch-23-${item.id}` },
        el("summary", {}, item.q),
        el("p", { class: "short" }, html(withTerms(item.short))),
        html(withTerms(item.long)),
        item.table ? comparisonTable() : null,
        el("p", { class: "small" }, t("More: ", "Xem thêm: "),
          ...item.links.flatMap((n, i) => [i ? " · " : "", el("a", { href: `#ch-${n}` }, t(`chapter ${n}`, `chương ${n}`))])));
      root.append(node);
    }

    // Open the question a deep link points at (#ch-23-<id>).
    const target = decodeURIComponent(location.hash.slice(1));
    const open = target && root.querySelector(`details[id="${CSS.escape(target)}"]`);
    if (open) open.open = true;

    root.append(
      callout("note", t("Missing a question? The glossary explains every dotted word, and chapter 19 lists papers to read.",
        "Thiếu câu hỏi nào? Trang thuật ngữ giải thích mọi từ gạch chấm, và chương 19 liệt kê bài báo nên đọc.")),
      codeRef([
        { file: "research/bdlop_params/CROSSCHECK.md", what: t("security estimates for v3 and how they were cross-checked", "ước lượng an toàn cho v3 và cách kiểm chéo") },
        { file: "docs/proofs/", what: t("security model and proofs (LaTeX)", "mô hình an toàn và chứng minh (LaTeX)") },
        { file: "docs/LATTICE_BACKEND_SURVEY.md", what: t("survey of other lattice proof systems", "khảo sát các hệ chứng minh lattice khác") },
        { file: "benchmark/results/v3/", what: t("v3 end-to-end and viewer metrics", "số liệu end-to-end và chất lượng hình của v3") },
        { file: "docs/CABAC_SUPPORT.md, docs/GOP_HD_SUPPORT.md", what: t("which H.264 streams are supported", "những luồng H.264 nào được hỗ trợ") },
      ]),
      takeaway(t("Small and fast for a post-quantum proof, safe against known quantum attacks, hard to detect with the default carrier. Limits: H.264 only, fragile, unaudited, classical random-oracle proof.",
        "Nhỏ và nhanh đối với một bằng chứng hậu lượng tử, an toàn trước các tấn công lượng tử đã biết, khó phát hiện với carrier mặc định. Giới hạn: chỉ H.264, dễ vỡ, chưa audit, chứng minh random oracle cổ điển.")),
    );
  },
};
