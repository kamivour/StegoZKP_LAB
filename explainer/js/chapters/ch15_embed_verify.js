// Chapter 15: the full embed and verify chain, step by step, with what each tamper breaks.

import { el, html, chapterHeader, idea, takeaway, callout, widget, badge, codeRef, withTerms, flow, select, dataTable } from "../lib/ui.js";
import { t } from "../lib/i18n.js";

const EMBED = [
  [t("Placeholder", "Placeholder"), t("Build an all-zero envelope of the final length (8,741 B registered, v3).", "Dựng một envelope toàn số 0 có đúng độ dài cuối cùng (8 741 B registered, v3).")],
  [t("Chunk", "Chia chunk"), t("Cut it into ZKBC chunks of 1,250 bytes, each with a 23-byte header.", "Cắt nó thành các chunk ZKBC 1 250 byte, mỗi chunk có một header 23 byte.")],
  [t("Find carriers", "Tìm carrier"), t("Decode the cover, apply the stable carrier rule, order positions with the sync key.", "Giải mã video gốc, áp quy tắc carrier ổn định, sắp xếp vị trí bằng sync key.")],
  [t("Digests", "Digest"), t("Hash the carrier positions and the canonical video (carrier bits fixed).", "Hash các vị trí carrier và video chuẩn hóa (bit carrier cố định).")],
  [t("Statement", "Statement"), t("274 bytes: pins + session challenge + carrier count + both hashes.", "274 byte: các pin + thử thách phiên + số carrier + cả hai hash.")],
  [t("Prove", "Chứng minh"), t("Opening proof of the credential for this statement (about 6 tries).", "Bằng chứng mở credential cho statement này (khoảng 6 lần thử).")],
  [t("Real envelope", "Envelope thật"), t("Same length as the placeholder, so the chunk layout cannot move.", "Cùng độ dài với placeholder, nên bố cục chunk không thể dịch chuyển.")],
  [t("Write bits", "Ghi bit"), t("Patch the carrier coefficients in the H.264 bitstream: the stego video.", "Vá các hệ số carrier trong bitstream H.264: ra video stego.")],
];
const VERIFY = [
  [t("Check config", "Kiểm tra cấu hình"), t("Pins, parameter strength, credential, session source. Wrong: ValueError.", "Các pin, độ mạnh tham số, credential, nguồn phiên. Sai: ValueError.")],
  [t("Extract", "Trích xuất"), t("Re-derive the carriers with the sync key and read the chunks back.", "Tính lại các carrier bằng sync key và đọc lại các chunk.")],
  [t("Canonical?", "Chuẩn hóa?"), t("The chunks must be exactly the canonical chunking of the envelope.", "Các chunk phải đúng là cách chia chunk chuẩn hóa của envelope.")],
  [t("Rebuild", "Dựng lại"), t("Recompute positions hash and canonical digest from the stego video; build the statement.", "Tính lại positions hash và digest chuẩn hóa từ video stego; dựng statement.")],
  [t("Verify proof", "Xác minh bằng chứng"), t("Bound check, w' = B₁z − c·t₁, hash seed comparison.", "Kiểm tra cận, w' = B₁z − c·t₁, so sánh seed của hash.")],
  [t("Consume", "Đánh dấu đã dùng"), t("Session challenge must be live; it is marked used atomically.", "Thử thách phiên phải còn hiệu lực; nó được đánh dấu đã dùng một cách nguyên tử.")],
];

// Tamper -> [verify step index that fails, reason string as returned by verify_video_proof]
const TAMPER = {
  none: [-1, "valid=True, reason \"ok\""],
  pin: [0, "ValueError: pins.relation_id is not the relation of (params, profile, credential, holder_id)"],
  toy: [0, "ValueError: parameter set below production strength (allow_toy_parameters not set)"],
  key: [1, "valid=False: \"extraction or envelope rejected: ValueError: …\" (wrong sync key: chunk headers do not parse)"],
  header: [2, "valid=False: \"carrier framing is not the canonical chunking of the envelope\""],
  pixel: [4, "valid=False: \"proof, statement binding, or session challenge rejected\" (canonical digest changed)"],
  proofbit: [4, "valid=False: \"proof, statement binding, or session challenge rejected\""],
  transcode: [1, "valid=False: \"extraction or envelope rejected: …\" (carriers gone after re-encoding)"],
  replay: [5, "valid=False: \"proof, statement binding, or session challenge rejected\" (challenge already consumed)"],
  other: [4, "valid=False: \"proof, statement binding, or session challenge rejected\" (proof made for another credential)"],
};
const TAMPER_LABEL = {
  none: t("Nothing: honest video", "Không gì: video trung thực"), pin: t("Verifier pinned the wrong relation", "Người xác minh pin sai relation"),
  toy: t("Verifier configured toy parameters", "Người xác minh cấu hình tham số đồ chơi"),
  key: t("Verifier uses the wrong sync key", "Người xác minh dùng sai sync key"), header: t("Attacker rewrites a chunk header", "Kẻ tấn công viết lại một header chunk"),
  pixel: t("Attacker edits pixels in a frame", "Kẻ tấn công sửa pixel trong một khung"),
  proofbit: t("Attacker flips one proof bit in the video", "Kẻ tấn công lật một bit bằng chứng trong video"),
  transcode: t("Video re-encoded (e.g. uploaded to a platform)", "Video bị mã hóa lại (ví dụ tải lên một nền tảng)"),
  replay: t("Same video shown a second time", "Cùng video được đưa ra lần thứ hai"), other: t("Proof copied from another holder's video", "Bằng chứng chép từ video của holder khác"),
};

export default {
  async render(root) {
    root.append(
      ...chapterHeader(15, t("Embed and verify, end to end", "Nhúng và xác minh, từ đầu đến cuối"),
        withTerms(t("This chapter joins the pieces. Embedding needs the carrier positions inside the statement, but the positions depend on the envelope length. The [[placeholder envelope]] breaks that loop.",
          "Chương này ghép các mảnh lại. Việc nhúng cần các vị trí carrier nằm trong statement, nhưng các vị trí lại phụ thuộc độ dài envelope. [[placeholder envelope]] phá vòng lặp đó."))),
      idea(t("Idea in one sentence", "Ý chính trong một câu"), t("Fix the layout with a dummy envelope of the right length, prove over that layout, then write the real envelope into exactly the same places; the verifier redoes every step from the stego video alone.",
        "Cố định bố cục bằng một envelope giả có đúng độ dài, chứng minh trên bố cục đó, rồi ghi envelope thật vào đúng các chỗ đó; người xác minh làm lại mọi bước chỉ từ video stego.")),
    );

    let current = 0;
    const detail = el("div", { class: "card" });
    const embedFlow = el("div");
    const drawEmbed = () => {
      embedFlow.replaceChildren(flow(EMBED.map(([title], i) => ({ title: `${i + 1}. ${title}`, state: i === current ? "on" : i < current ? "pass" : "", onclick: () => { current = i; drawEmbed(); } }))));
      detail.replaceChildren(html(`<b>${current + 1}. ${EMBED[current][0]}</b><p class="small">${EMBED[current][1]}</p>`));
    };
    root.append(widget(el("span", {}, t("Embed, step by step ", "Nhúng, từng bước "), badge("model")), embedFlow, detail,
      el("div", { class: "controls" },
        el("button", { class: "btn", type: "button", onclick: () => { current = Math.max(0, current - 1); drawEmbed(); } }, t("Back", "Lùi")),
        el("button", { class: "btn primary", type: "button", onclick: () => { current = Math.min(EMBED.length - 1, current + 1); drawEmbed(); } }, t("Next", "Tiếp")))));
    drawEmbed();

    let tamper = "none";
    const verifyFlow = el("div");
    const reason = el("div");
    const drawVerify = () => {
      const [fail, msg] = TAMPER[tamper];
      verifyFlow.replaceChildren(flow(VERIFY.map(([title, text], i) => ({
        title: `${i + 1}. ${title}`, text: `<span class="small">${text}</span>`,
        state: fail === -1 || i < fail ? "pass" : i === fail ? "fail" : "",
      }))));
      const isConfig = msg.startsWith("ValueError");
      reason.replaceChildren(el("div", { class: `callout ${fail === -1 ? "good" : isConfig ? "warn" : "bad"}` },
        html(`<b>${t("Result", "Kết quả")}:</b> <span class="mono small">${msg}</span>${isConfig ? `<br><span class="small">${t("Raised before the video is read: the verifier is misconfigured, not the video.", "Ném ra trước khi đọc video: người xác minh cấu hình sai, không phải video sai.")}</span>` : ""}`)));
    };
    root.append(widget(el("span", {}, t("Verify: what each attack breaks ", "Xác minh: mỗi tấn công làm hỏng bước nào "), badge("model")),
      el("div", { class: "controls" }, el("label", {}, t("Scenario ", "Tình huống "), select(Object.keys(TAMPER).map((k) => ({ value: k, label: TAMPER_LABEL[k] })), tamper, (v) => { tamper = v; drawVerify(); }))),
      verifyFlow, reason,
      el("p", { class: "small muted" }, t("Reason strings are copied from verify_video_proof. The end-to-end benchmark runs the replay and one-bit tamper cases on real video (chapters 16 and 21).",
        "Các chuỗi lý do được chép nguyên từ verify_video_proof (giữ tiếng Anh). Benchmark end-to-end chạy các trường hợp phát lại và sửa một bit trên video thật (chương 16 và 21)."))));
    drawVerify();

    root.append(
      html(withTerms(t(`<h2>Two kinds of failure</h2>
      <p>The verifier keeps a strict split, so that operators can tell "my setup is wrong" from "this video is bad":</p>`,
      `<h2>Hai loại thất bại</h2>
      <p>Người xác minh tách bạch nghiêm ngặt, để người vận hành phân biệt được "cấu hình của tôi sai" với "video này xấu":</p>`))),
      dataTable([t("Cause", "Nguyên nhân"), t("Result", "Kết quả"), t("Examples", "Ví dụ")], [
        [t("Verifier [[misconfiguration]]", "[[misconfiguration|Cấu hình sai]] ở người xác minh"), el("code", {}, "raise ValueError"),
          t("pins for another relation, in-band pins with a registered profile, toy parameters, both or neither session source", "pin cho relation khác, pin in-band với profile registered, tham số đồ chơi, có cả hai hoặc không có nguồn phiên nào")],
        [t("Anything in the video", "Bất cứ gì trong video"), el("code", {}, "valid=False, reason"),
          t("wrong carriers, bad chunk framing, edited frames, bad proof, replayed or expired session", "sai carrier, đóng khung chunk sai, khung bị sửa, bằng chứng sai, phiên bị phát lại hoặc hết hạn")],
      ].map((r) => r.map((c) => (typeof c === "string" ? html(withTerms(c)) : c)))),
      callout("note", withTerms(t("Why check that chunks are <em>canonical</em>: a chunk header has a few free fields. Without the check, an attacker could change those carrier bits while the envelope, and so the proof, stayed the same. The check makes the carrier bits a unique function of the envelope.",
        "Vì sao kiểm tra chunk có <em>chuẩn hóa</em> không: header của chunk có vài trường tự do. Không có phép kiểm tra này, kẻ tấn công có thể đổi các bit carrier đó trong khi envelope, và do đó bằng chứng, vẫn giữ nguyên. Phép kiểm tra làm cho các bit carrier là một hàm duy nhất của envelope."))),
      codeRef([
        { file: "src/lattice_zk/video_pipeline.py", line: 398, what: t("<code>embed_video_proof</code>: placeholder, context, statement, envelope, embed", "<code>embed_video_proof</code>: placeholder, context, statement, envelope, nhúng") },
        { file: "src/lattice_zk/video_pipeline.py", line: 515, what: t("<code>verify_video_proof</code>; configuration checks in <code>_require_verifier_configuration</code> (line 479)", "<code>verify_video_proof</code>; kiểm tra cấu hình trong <code>_require_verifier_configuration</code> (dòng 479)") },
        { file: "src/lattice_zk/video_proof.py", line: 354, what: "<code>placeholder_envelope</code>" },
        { file: "docs/handoff/02_kien_truc.md", what: t("full call chain (Vietnamese)", "chuỗi lời gọi đầy đủ (tiếng Việt)") },
      ]),
      takeaway(t("Embed: placeholder, carriers, digests, statement, proof, real envelope, write. Verify redoes everything from the stego video and accepts only if the chunks are canonical, the proof checks, and the session is fresh.",
        "Nhúng: placeholder, carrier, digest, statement, bằng chứng, envelope thật, ghi. Xác minh làm lại mọi thứ từ video stego và chỉ chấp nhận khi các chunk chuẩn hóa, bằng chứng đúng, và phiên còn mới.")),
    );
  },
};
