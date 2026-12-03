// Chapter 17: steganalysis results (P_E meters), the videos the system cannot use, and an
// honest list of limits.

import { el, html, chapterHeader, idea, takeaway, callout, widget, badge, codeRef, withTerms, bar, dataTable } from "../lib/ui.js";
import { t } from "../lib/i18n.js";
import data from "../../data/results.js";

export default {
  async render(root) {
    root.append(
      ...chapterHeader(17, t("Attacks and limits", "Tấn công và giới hạn"),
        withTerms(t("Two different questions: can someone <em>forge</em> a valid video (cryptography), and can someone <em>tell</em> that a video carries a proof ([[steganalysis]])? The first is well protected. The second depends on the carrier.",
          "Hai câu hỏi khác nhau: có ai <em>giả mạo</em> được một video hợp lệ không (mật mã), và có ai <em>nhận ra</em> được video đang mang bằng chứng không ([[steganalysis]])? Câu thứ nhất được bảo vệ tốt. Câu thứ hai phụ thuộc vào carrier."))),
      idea(t("Idea in one sentence", "Ý chính trong một câu"), t("The proof cannot be forged or moved, but its presence can sometimes be detected, and the whole scheme breaks on re-encoding by design.",
        "Bằng chứng không thể bị giả mạo hay chuyển sang video khác, nhưng đôi khi có thể bị phát hiện là đang tồn tại, và toàn bộ lược đồ cố ý vỡ khi video bị mã hóa lại.")),
      html(withTerms(t(`<h2>Detecting the hidden data</h2>
      <p>A detector looks at a frame and guesses "cover" or "stego". Its error rate [[p_e|P<sub>E</sub>]] is the average of false alarms and misses. P<sub>E</sub> = 0.5 is a coin flip (perfect hiding); P<sub>E</sub> = 0 is perfect detection.</p>`,
      `<h2>Phát hiện dữ liệu ẩn</h2>
      <p>Bộ phát hiện nhìn một khung hình và đoán "cover" hay "stego". Tỉ lệ lỗi [[p_e|P<sub>E</sub>]] là trung bình của báo nhầm và bỏ sót. P<sub>E</sub> = 0,5 là tung đồng xu (giấu hoàn hảo); P<sub>E</sub> = 0 là phát hiện hoàn hảo.</p>`))),
    );

    const learnedName = Object.keys(data.v3.tables).find((n) => n.startsWith("Learned steganalysis"));
    const learned = learnedName ? data.v3.tables[learnedName].rows : [];
    const bestLearned = learned.length ? Math.min(...learned.map((r) => Number(r[2]))) : null;
    const meter = (label, pe, note) => [
      el("div", { class: "small" }, `${label}: ${note}`),
      pe == null ? el("p", { class: "small muted" }, t("not measured", "chưa đo"))
        : bar(pe / 0.5, { kind: pe >= 0.4 ? "good" : pe >= 0.3 ? "warn" : "bad", label: `P_E ${pe.toFixed(3)}` }),
    ];
    root.append(widget(el("span", {}, t("How well detectors do on v3 videos (frame level, real embedding strength) ", "Bộ phát hiện làm tốt đến đâu trên video v3 (mức khung, cường độ nhúng thật) "), badge("real")),
      ...meter(t("Classical LSB tests (PoV, SPA)", "Kiểm định LSB cổ điển (PoV, SPA)"), 0.5, t("no signal: p-values ≈ 1", "không có tín hiệu: p-value ≈ 1")),
      ...meter(t(`Hand-made features + classifier (best of ${learned.length})`, `Đặc trưng thủ công + bộ phân loại (tốt nhất trong ${learned.length})`), bestLearned, t("weak signal", "tín hiệu yếu")),
      el("p", { class: "small muted" }, t("Full bar = P_E 0.5 (detector is guessing). Paired split = the detector saw frames of the same clips in training, which is the attacker's best case.",
        "Thanh đầy = P_E 0,5 (bộ phát hiện đang đoán mò). Paired split = bộ phát hiện đã thấy khung của cùng các clip khi huấn luyện, là trường hợp có lợi nhất cho kẻ tấn công."))));

    // CNN runs need a CUDA GPU; they were made in the v1 sweep and are labelled as such.
    const cnn = (data.cnn_v1 || []).filter((r) => r.amplify === 1 && (r.carrier === "magnitude" || r.carrier === "t1_spread"));
    const groups = new Map();
    for (const r of cnn) {
      const key = `${r.carrier}|${r.protocol}`;
      groups.set(key, [...(groups.get(key) || []), r]);
    }
    if (groups.size) {
      root.append(widget(el("span", {}, t("CNN detector (earlier v1 sweep, GPU) ", "Bộ phát hiện CNN (đợt chạy v1 trước, GPU) "), badge("prior", t("v1 sweep", "đợt v1"))),
        ...[...groups.entries()].flatMap(([key, runs]) => {
          const [carrier, protocol] = key.split("|");
          const pes = runs.map((r) => r.frame_p_e), aucs = runs.map((r) => r.frame_auc);
          const range = (xs) => xs.length > 1 ? `${Math.min(...xs).toFixed(3)}–${Math.max(...xs).toFixed(3)}` : xs[0].toFixed(3);
          return meter(`CNN, ${carrier === "t1_spread" ? "T1-spread" : "magnitude"}, ${protocol}`, Math.min(...pes),
            `P_E ${range(pes)}, AUC ${range(aucs)} (${runs.length} seed${runs.length > 1 ? "s" : ""})`);
        }),
        el("p", { class: "small muted" }, t("Measured on an RTX 3060 GPU with the v1 envelope (7,589 B). The carriers and embedding code are the same in v3, but the v3 envelope is 15 % longer, so v3 changes about 15 % more carriers and can only be slightly easier to detect. Not re-run: the v3 host has no CUDA GPU (benchmark/results/cnn_v1/README.md).",
          "Đo trên GPU RTX 3060 với envelope v1 (7 589 B). Carrier và mã nhúng ở v3 giống hệt, nhưng envelope v3 dài hơn 15 %, nên v3 đổi nhiều hơn khoảng 15 % carrier và chỉ có thể dễ phát hiện hơn một chút. Chưa chạy lại: máy v3 không có GPU CUDA (benchmark/results/cnn_v1/README.md)."))));
    }

    root.append(
      callout("bad", withTerms(t("<b>T1-sign carriers are detectable.</b> In the v1 sweep a CNN reached P<sub>E</sub> 0.14–0.28 on T1-spread, and near 0 on whole segments. Use the default magnitude carrier when hiding matters, and treat T1 as a capacity option only.",
        "<b>Carrier T1-sign bị phát hiện được.</b> Trong đợt v1, CNN đạt P<sub>E</sub> 0,14–0,28 với T1-spread, và gần 0 khi xét cả segment. Khi cần che giấu, hãy dùng carrier magnitude mặc định, và chỉ coi T1 là lựa chọn để tăng dung lượng."))),
    );

    // Which inputs the pipeline refuses or cannot fit; the reasons come from the parsers
    // (src/bitstream/), the GOP policy (src/transport/gop_policy.py) and the capacity runs.
    root.append(
      html(withTerms(t(`<h2 id="ch-17-unsupported">Videos this system cannot use</h2>
      <p>The embedder edits coefficients inside an existing [[h.264|H.264]] bitstream and must find about 70 kbit of [[carrier|carriers]] for a registered [[envelope]] (8 741 B). A video fails if the parser does not support its format, if its layout does not match the segment rules, or if it is too small to hold the envelope. A short failure is reported as "does not fit" (<code>.skipped.json</code> in the benchmarks); nothing is half-embedded.</p>`,
      `<h2 id="ch-17-unsupported">Video hệ thống không dùng được</h2>
      <p>Bộ nhúng sửa hệ số bên trong một bitstream [[h.264|H.264]] có sẵn và cần tìm khoảng 70 kbit [[carrier]] cho một [[envelope]] registered (8 741 B). Video sẽ thất bại nếu parser không hỗ trợ định dạng của nó, nếu bố cục của nó không khớp quy tắc segment, hoặc nếu nó quá nhỏ để chứa envelope. Thất bại được báo là "không vừa" (<code>.skipped.json</code> trong benchmark); không có trường hợp nhúng dở dang.</p>`))),
      dataTable([t("Case", "Trường hợp"), t("Why it fails", "Vì sao thất bại"), t("What to do", "Cách xử lý")], [
        [t("Other codecs: HEVC (H.265), AV1, VP9, MPEG-2", "Codec khác: HEVC (H.265), AV1, VP9, MPEG-2"),
          t("The carriers are H.264 [[coefficient|coefficients]] and the parsers read only H.264.", "Carrier là các [[coefficient|hệ số]] H.264 và parser chỉ đọc H.264."),
          t("Re-encode to H.264 <em>before</em> embedding (the cover may be re-encoded; the stego video may not).", "Mã hóa lại sang H.264 <em>trước</em> khi nhúng (cover được phép mã hóa lại; video stego thì không).")],
        [t("MP4, MKV, MOV containers", "Container MP4, MKV, MOV"),
          t("The tools read raw Annex B H.264 (<code>-f h264</code>).", "Công cụ đọc H.264 Annex B thô (<code>-f h264</code>)."),
          t("Remux without re-encoding (<code>ffmpeg -c copy -bsf h264_mp4toannexb</code>). A re-encode would destroy the carriers.", "Remux không mã hóa lại (<code>ffmpeg -c copy -bsf h264_mp4toannexb</code>). Mã hóa lại sẽ phá carrier.")],
        [t("[[cabac|CABAC]] with interlaced coding (field pictures, MBAFF/PAFF)", "[[cabac|CABAC]] với mã hóa interlaced (field picture, MBAFF/PAFF)"),
          t("The CABAC parser supports progressive frames only.", "Parser CABAC chỉ hỗ trợ khung progressive."),
          t("Use progressive H.264.", "Dùng H.264 progressive.")],
        [t("4:2:2 or 4:4:4 colour, more than 8 bits per sample, lossless mode", "Màu 4:2:2 hoặc 4:4:4, hơn 8 bit mỗi mẫu, chế độ lossless"),
          t("Outside the supported High-profile subset (8-bit 4:2:0).", "Nằm ngoài tập con High profile được hỗ trợ (8-bit 4:2:0)."),
          t("Encode as 8-bit 4:2:0 (<code>yuv420p</code>).", "Mã hóa thành 8-bit 4:2:0 (<code>yuv420p</code>).")],
        [t("Rare Baseline/Extended tools: FMO, redundant pictures, SP/SI slices, data partitioning", "Công cụ ít gặp của Baseline/Extended: FMO, redundant picture, slice SP/SI, data partitioning"),
          t("The [[cavlc|CAVLC]] patcher does not handle these slice layouts.", "Bộ vá [[cavlc|CAVLC]] không xử lý các bố cục slice này."),
          t("Normal encoders (x264, hardware encoders) do not produce them.", "Bộ mã hóa thông thường (x264, bộ mã hóa phần cứng) không tạo ra chúng.")],
        [t("Segments that do not start with an [[idr|IDR]] frame, or a [[gop|GOP]] that does not line up with the segments", "Segment không bắt đầu bằng khung [[idr|IDR]], hoặc [[gop|GOP]] không khớp với segment"),
          t("Carriers are taken from IDR frames in GOP mode, and each segment must be decodable on its own. GOP 8 with 100-frame segments failed; GOP 25 works.", "Ở chế độ GOP, carrier lấy từ khung IDR, và mỗi segment phải tự giải mã được. GOP 8 với segment 100 khung đã thất bại; GOP 25 chạy được."),
          t("Use all-intra, or a GOP length that divides the segment length.", "Dùng all-intra, hoặc độ dài GOP chia hết độ dài segment.")],
        [t("Too little [[capacity]]: short clips, high [[qp|QP]], flat or static content, long GOPs", "[[capacity|Dung lượng]] quá ít: clip ngắn, [[qp|QP]] cao, nội dung phẳng hoặc tĩnh, GOP dài"),
          t("Magnitude carriers give about 10–51 kbit per 100 CIF frames at QP 22; the envelope needs about 70 kbit. Strong compression leaves few non-zero coefficients.", "Carrier magnitude cho khoảng 10–51 kbit mỗi 100 khung CIF ở QP 22; envelope cần khoảng 70 kbit. Nén mạnh để lại ít hệ số khác 0."),
          t("Use about 200 frames or more, a lower QP, or the T1 carrier (more capacity, easier to detect).", "Dùng khoảng 200 khung trở lên, QP thấp hơn, hoặc carrier T1 (nhiều dung lượng hơn, dễ bị phát hiện hơn).")],
        [t("Any processing after embedding: platform upload, re-encode, crop, scale, trim", "Mọi xử lý sau khi nhúng: tải lên nền tảng, mã hóa lại, cắt khung, đổi kích thước, cắt ngắn"),
          t("The proof is bound to the exact bitstream and carrier positions.", "Bằng chứng ràng buộc vào đúng bitstream và vị trí carrier."),
          t("Share the file itself. Robust mode (<code>src/robust/</code>) survives x264 crf 18/23, x265 crf 23 and CABAC crf 23 but not x264 crf 28, and is a watermark, not a ZK proof.", "Chia sẻ chính file đó. Robust mode (<code>src/robust/</code>) sống sót qua x264 crf 18/23, x265 crf 23 và CABAC crf 23 nhưng không qua x264 crf 28, và đó là watermark, không phải bằng chứng ZK.")],
      ].map((r) => r.map((c) => html(withTerms(c))))),
      callout("good", withTerms(t("<b>What works:</b> H.264 CAVLC (Baseline) and CABAC (Main/High), 8-bit 4:2:0 progressive, all-intra or IDR + P frames, from CIF up to 1080p, in a raw <code>.264</code> stream.",
        "<b>Những gì chạy được:</b> H.264 CAVLC (Baseline) và CABAC (Main/High), 8-bit 4:2:0 progressive, all-intra hoặc khung IDR + P, từ CIF đến 1080p, trong luồng <code>.264</code> thô."))),
    );

    root.append(
      html(withTerms(t("<h2>Known limits</h2>", "<h2>Các giới hạn đã biết</h2>"))),
      dataTable([t("Limit", "Giới hạn"), t("What it means", "Ý nghĩa"), t("Status", "Trạng thái")], [
        [t("Fragile by design", "Dễ vỡ theo thiết kế"), t("Any [[transcoding|re-encoding]], crop or upload to a platform destroys the carriers; the video then simply fails to verify.", "Mọi lần [[transcoding|mã hóa lại]], cắt khung hay tải lên nền tảng đều phá carrier; video khi đó đơn giản là không qua kiểm tra."), t("Robust mode (src/robust/) is a separate, non-ZK option", "Robust mode (src/robust/) là lựa chọn riêng, không ZK")],
        [t("Not [[constant time]]", "Không [[constant time|thời gian hằng]]"), t("Python big-integer maths and the abort loop leak timing about secrets.", "Phép toán số nguyên lớn của Python và vòng lặp abort để lộ thông tin thời gian về bí mật."), t("Research code; needs a constant-time port", "Code nghiên cứu; cần bản chuyển thời gian hằng")],
        [t("Classical ROM proof", "Chứng minh ROM cổ điển"), t("Fiat–Shamir with aborts is proven in the random-oracle model; full [[qrom|QROM]] proofs exist for related signatures, not for this exact protocol.", "Fiat–Shamir with aborts được chứng minh trong mô hình random oracle; chứng minh [[qrom|QROM]] đầy đủ đã có cho các chữ ký liên quan, chưa có cho đúng giao thức này."), t("\"Plausibly post-quantum\"", "\"Có cơ sở để coi là hậu lượng tử\"")],
        [t("[[relaxed opening|Relaxed soundness]]", "[[relaxed opening|Soundness nới lỏng]]"), t("Extraction gives a short r̄ and small c̄, not exactly r. Standard for lattice proofs.", "Việc trích xuất cho ra r̄ ngắn và c̄ nhỏ, không đúng bằng r. Đây là chuẩn thông thường của bằng chứng lattice."), t("Accounted for in the binding estimate", "Đã tính vào ước lượng binding")],
        [t("Self-implemented crypto", "Mật mã tự cài đặt"), t("No independent audit. KATs check consistency, not security.", "Chưa có audit độc lập. KAT chỉ kiểm tra tính nhất quán, không kiểm tra độ an toàn."), t("Unaudited prototype", "Prototype chưa audit")],
        [t("Small test set", "Bộ video thử nhỏ"), t("The v3 results come from 24 cases on Xiph CIF and 4CIF all-intra clips, one run each. No phone, screen or HD footage.", "Kết quả v3 đến từ 24 trường hợp trên clip Xiph CIF và 4CIF all-intra, mỗi trường hợp chạy một lần. Không có video điện thoại, quay màn hình hay HD."), t("Widen the clip set; repeat runs", "Mở rộng bộ clip; chạy lặp lại")],
        [t("Sync key = location secret", "Sync key = bí mật về vị trí"), t("Whoever has the sync key can find and strip the carriers. It does not protect the proof.", "Ai có sync key thì tìm và xóa được carrier. Nó không bảo vệ bằng chứng."), t("By design", "Theo thiết kế")],
        [t("Pure-Python speed", "Tốc độ Python thuần"), t("Embed and verify take minutes per clip.", "Nhúng và xác minh mất vài phút mỗi clip."), t("Engineering, not protocol", "Vấn đề kỹ thuật, không phải giao thức")],
      ].map((r) => r.map((c) => html(withTerms(c))))),
      html(withTerms(t(`<h2>What an attacker cannot do</h2>
      <ul>
        <li>Forge a proof for a credential without its r: would break [[msis|Module-SIS]] (binding) or the hash.</li>
        <li>Move a proof to another video or carrier set: the statement hashes both (chapter 12).</li>
        <li>Replay a video: the session challenge is consumed (chapter 14).</li>
        <li>Learn r or the credential message from the proof: zero-knowledge, with [[hiding]] by [[mlwe|Module-LWE]].</li>
      </ul>`,
      `<h2>Những gì kẻ tấn công không làm được</h2>
      <ul>
        <li>Giả mạo bằng chứng cho một credential mà không có r của nó: việc đó sẽ phá [[msis|Module-SIS]] (binding) hoặc hash.</li>
        <li>Chuyển bằng chứng sang video khác hoặc tập carrier khác: statement hash cả hai (chương 12).</li>
        <li>Phát lại video: session challenge đã bị tiêu thụ (chương 14).</li>
        <li>Biết được r hoặc thông điệp credential từ bằng chứng: zero-knowledge, với [[hiding]] dựa trên [[mlwe|Module-LWE]].</li>
      </ul>`))),
      codeRef([
        { file: "benchmark/results/v3/SUMMARY.md", what: t("steganalysis tables", "các bảng steganalysis") },
        { file: "benchmark/results/cnn_v1/README.md", what: t("CNN runs of the v1 sweep", "các lần chạy CNN của đợt v1") },
        { file: "docs/LATTICE_ZK_BDLOP_SPEC.md", what: t("security claims and their assumptions", "các khẳng định an toàn và giả định của chúng") },
        { file: "docs/CABAC_SUPPORT.md", what: t("which CABAC streams are supported", "những luồng CABAC nào được hỗ trợ") },
        { file: "docs/GOP_HD_SUPPORT.md", what: t("GOP and HD rules (IDR carriers, segment alignment)", "quy tắc GOP và HD (carrier IDR, căn segment)") },
        { file: "docs/ROBUST_MODE.md", what: t("the transcoding-resistant mode and what it gives up", "chế độ chịu được mã hóa lại và những gì nó phải đánh đổi") },
      ]),
      takeaway(t("Forgery, transfer and replay are blocked by the proof, the statement and the session. Detection is weak for magnitude carriers and strong for T1-spread. Only progressive 8-bit 4:2:0 H.264 with enough carriers works, and the scheme is fragile, not constant time, and unaudited.",
        "Giả mạo, chuyển và phát lại bị chặn bởi bằng chứng, statement và phiên. Phát hiện yếu với carrier magnitude và mạnh với T1-spread. Chỉ H.264 progressive 8-bit 4:2:0 có đủ carrier mới dùng được, và lược đồ dễ vỡ, không chạy thời gian hằng, chưa audit.")),
    );
  },
};
