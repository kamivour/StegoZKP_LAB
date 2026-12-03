// Chapter 2: magnitude-LSB and T1-sign carriers, the stable-candidate rule, capacity table.

import { el, html, chapterHeader, idea, takeaway, callout, widget, badge, codeRef, withTerms, matrix, buttons, dataTable } from "../lib/ui.js";
import { t } from "../lib/i18n.js";
import data from "../../data/results.js";

// Zig-zag scan order of a 4x4 block (index into row-major).
const ZIGZAG = [0, 1, 4, 8, 5, 2, 3, 6, 9, 12, 13, 10, 7, 11, 14, 15];

// Mirrors core/stego.py stable_blind_candidate_index: first AC coefficient in scan order
// that is non-zero, not a trailing +-1, and has |level| >= 4.
function candidate(block) {
  const scan = ZIGZAG.map((i) => block[i]);
  let last = -1;
  scan.forEach((v, i) => { if (v) last = i; });
  let trailing = new Set();
  for (let i = last, n = 0; i >= 0 && n < 3; i--) {
    if (!scan[i]) continue;
    if (Math.abs(scan[i]) !== 1) break;
    trailing.add(i); n++;
  }
  for (let i = 1; i < 16; i++) {
    if (scan[i] && !trailing.has(i) && Math.abs(scan[i]) >= 4) return { scanIndex: i, pos: ZIGZAG[i] };
  }
  return null;
}

export default {
  async render(root) {
    root.append(
      ...chapterHeader(2, t("Carriers: where the bits hide", "Carrier: bit được giấu ở đâu"),
        withTerms(t("A [[carrier]] is one coefficient that can hold one hidden bit. It must survive two tests: changing it keeps the file valid, and the verifier can find it again <em>after</em> the change, without the original.",
          "[[carrier|Carrier]] là một hệ số có thể chứa một bit ẩn. Nó phải qua hai phép thử: đổi nó thì file vẫn hợp lệ, và người xác minh tìm lại được nó <em>sau</em> khi đổi, mà không cần bản gốc."))),
      idea(t("Idea in one sentence", "Ý chính trong một câu"), t("Pick at most one big coefficient per 4x4 block and use the lowest bit of its size: 4 and 5 differ by one, 6 and 7 differ by one, and both stay big.",
        "Chọn tối đa một hệ số lớn trong mỗi khối 4x4 và dùng bit thấp nhất của độ lớn của nó: 4 và 5 chênh nhau 1, 6 và 7 chênh nhau 1, và cả hai vẫn lớn.")),
      html(withTerms(t(`<h2>Two kinds of carrier</h2>
      <ul>
        <li><b>[[magnitude-lsb|Magnitude-LSB]]</b> (default). The first suitable AC coefficient with |level| ≥ 4. The bit is |level| mod 2: writing a bit moves 4↔5, 6↔7, and so on. The value stays ≥ 4, so the verifier picks the same coefficient again. Few carriers, hard to detect.</li>
        <li><b>[[t1 sign|T1 sign]]</b>. The sign of a trailing ±1. CAVLC writes it as one raw bit, so flipping it keeps the file length. About 10–50x more carriers, but easier to detect (chapter 17).</li>
      </ul>`,
      `<h2>Hai loại carrier</h2>
      <ul>
        <li><b>[[magnitude-lsb|Magnitude-LSB]]</b> (mặc định). Hệ số AC phù hợp đầu tiên có |level| ≥ 4. Bit là |level| mod 2: ghi một bit sẽ đổi 4↔5, 6↔7, v.v. Giá trị vẫn ≥ 4, nên người xác minh chọn lại đúng hệ số đó. Ít carrier, khó phát hiện.</li>
        <li><b>[[t1 sign|T1 sign]]</b>. Dấu của một ±1 ở cuối (trailing ±1). CAVLC ghi nó thành một bit thô, nên đảo dấu không đổi độ dài file. Nhiều carrier hơn khoảng 10–50 lần, nhưng dễ bị phát hiện hơn (chương 17).</li>
      </ul>`))),
    );

    // ---------------------------------------------- candidate widget
    let block = [9, -5, 3, 0, 6, 1, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0];
    let bit = 0;
    const view = el("div", { class: "grid2" });
    const msg = el("p", { class: "small" });
    const draw = () => {
      const c = candidate(block);
      const after = block.slice();
      if (c) {
        const v = after[c.pos], mag = Math.abs(v);
        const want = (mag & ~1) | bit;
        after[c.pos] = Math.sign(v) * want;
      }
      const grid = (b) => [0, 1, 2, 3].map((r) => b.slice(4 * r, 4 * r + 4));
      const c2 = candidate(after);
      view.replaceChildren(
        el("div", {}, el("div", { class: "small muted" }, t("Cover block (quantised levels)", "Khối cover (level đã lượng tử hóa)")), matrix(grid(block), { heat: 10, highlight: (r, k) => c && 4 * r + k === c.pos })),
        el("div", {}, el("div", { class: "small muted" }, t(`Stego block, hidden bit ${bit}`, `Khối stego, bit ẩn ${bit}`)), matrix(grid(after), { heat: 10, highlight: (r, k) => c && 4 * r + k === c.pos })));
      msg.innerHTML = !c ? t("No coefficient qualifies: this block carries nothing.", "Không hệ số nào đạt: khối này không mang gì.")
        : t(`Carrier = scan position ${c.scanIndex}, level ${block[c.pos]} → ${after[c.pos]}. `, `Carrier = vị trí quét ${c.scanIndex}, level ${block[c.pos]} → ${after[c.pos]}. `)
          + (c2 && c2.pos === c.pos
            ? t("The verifier re-derives the <b>same</b> position from the stego block. ✓", "Người xác minh suy lại được <b>đúng</b> vị trí đó từ khối stego. ✓")
            : t("<b>Position moved</b>: the encoder would skip this block.", "<b>Vị trí bị dịch</b>: bộ nhúng sẽ bỏ qua khối này."));
    };
    const blocks = [
      { value: "typical", label: t("Typical", "Điển hình"), block: [9, -5, 3, 0, 6, 1, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0] },
      { value: "small", label: t("Only small values", "Chỉ có giá trị nhỏ"), block: [3, 2, -1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] },
      { value: "dc", label: t("Big DC only", "Chỉ DC lớn"), block: [40, 1, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] },
      { value: "texture", label: t("Strong texture", "Vân mạnh"), block: [12, -8, 7, 4, -6, 5, 2, 0, 4, -3, 1, 0, 0, 0, 0, 0] },
    ];
    root.append(widget(el("span", {}, t("Pick the carrier of one block ", "Chọn carrier của một khối "), badge("model")),
      el("div", { class: "controls" },
        buttons(blocks, "typical", (k) => { block = blocks.find((b) => b.value === k).block; draw(); }),
        buttons([{ value: 0, label: t("hide 0", "giấu 0") }, { value: 1, label: t("hide 1", "giấu 1") }], 0, (v) => { bit = v; draw(); })),
      view, msg,
      el("p", { class: "small muted" }, t("Same rule as stable_blind_candidate_index: skip DC, skip trailing ±1, need |level| ≥ 4. The real code also checks that the CAVLC code still fits (CAVLCSafetyFilter).",
        "Cùng quy tắc với stable_blind_candidate_index: bỏ DC, bỏ trailing ±1, cần |level| ≥ 4. Code thật còn kiểm tra mã CAVLC vẫn hợp lệ (CAVLCSafetyFilter)."))));
    draw();

    root.append(
      html(withTerms(t(`<h2>Changing fewer carriers: STC</h2>
      <p>Writing bits one by one changes about half the carriers (a random bit already matches half the time). A [[stc|syndrome-trellis code]] chooses <em>which</em> carriers to change so the same message needs fewer changes: about 0.37 changes per bit instead of 0.50 in the measurements. It is optional.</p>
      <h2>How much fits</h2>
      <p>The registered envelope is 8,741 B (about 70 kbit); the in-band one is 16,421 B (about 131 kbit). The [[capacity]] per 100 frames depends on the clip and the [[qp|QP]]:</p>`,
      `<h2>Đổi ít carrier hơn: STC</h2>
      <p>Ghi từng bit một sẽ đổi khoảng một nửa số carrier (một bit ngẫu nhiên đã trùng sẵn một nửa số lần). [[stc|Syndrome-trellis code]] chọn <em>những</em> carrier nào cần đổi để cùng một thông điệp cần ít thay đổi hơn: khoảng 0,37 lần đổi mỗi bit thay vì 0,50 trong các phép đo. Đây là tùy chọn.</p>
      <h2>Chứa được bao nhiêu</h2>
      <p>Envelope registered dài 8 741 B (khoảng 70 kbit); envelope in-band dài 16 421 B (khoảng 131 kbit). [[capacity|Dung lượng]] mỗi 100 khung tùy vào clip và [[qp|QP]]:</p>`))),
    );
    const cap = data.v3.tables["Carrier capacity"];
    root.append(widget(el("span", {}, t("Carrier capacity, measured in the v3 sweep ", "Dung lượng carrier, đo trong đợt chạy v3 "), badge("real")),
      dataTable(cap.header, cap.rows, { num: [1, 2, 3, 4], hl: (r) => r[5] === "no" }),
      el("p", { class: "small muted" }, t("Highlighted rows: the registered envelope (8,741 B) does not fit. Rows with about 470–550 thousand bits use the T1 sign carrier, the rest magnitude-LSB. City CIF with magnitude is too small for the envelope; the same clip with T1 fits easily.",
        "Dòng được tô: envelope registered (8 741 B) không vừa. Các dòng khoảng 470–550 nghìn bit dùng carrier dấu T1, còn lại là magnitude-LSB. City CIF với magnitude quá nhỏ cho envelope; cùng clip đó với T1 thì vừa thoải mái."))));

    // Quality range over all v3 runs (lay_metrics.json).
    const lay = (data.v3.lay_metrics && data.v3.lay_metrics.cases) || [];
    const psnr = lay.map((c) => c.luma_psnr_modified_frames_db).filter(Number.isFinite);
    const ssim = lay.map((c) => c.ssim_all).filter(Number.isFinite);
    const vmaf = lay.map((c) => c.vmaf_stego_vs_cover && c.vmaf_stego_vs_cover.vmaf_mean).filter(Number.isFinite);
    const fx = (x, d) => t(x.toFixed(d), x.toFixed(d).replace(".", ","));
    const span = (xs, d) => `${fx(Math.min(...xs), d)}–${fx(Math.max(...xs), d)}`;
    root.append(
      psnr.length ? callout("note", withTerms(t(`Quality over ${lay.length} runs: [[psnr|PSNR]] of modified frames ${span(psnr, 1)} dB, [[ssim|SSIM]] at least ${fx(Math.min(...ssim), 4)}${vmaf.length ? `, VMAF at least ${fx(Math.min(...vmaf), 2)} of 100` : ""} (chapter 21). The change is invisible.`,
        `Chất lượng qua ${lay.length} lần chạy: [[psnr|PSNR]] trên các khung bị sửa ${span(psnr, 1)} dB, [[ssim|SSIM]] thấp nhất ${fx(Math.min(...ssim), 4)}${vmaf.length ? `, VMAF thấp nhất ${fx(Math.min(...vmaf), 2)}/100` : ""} (chương 21). Mắt không thấy thay đổi.`))) : "",
      codeRef([
        { file: "src/core/stego.py", line: 118, what: t("<code>stable_blind_candidate_index</code>: the magnitude-LSB rule", "<code>stable_blind_candidate_index</code>: quy tắc magnitude-LSB") },
        { file: "src/core/stego.py", line: 132, what: t("<code>select_rederivable_stable_candidate</code>: checks that the verifier finds the same position", "<code>select_rederivable_stable_candidate</code>: kiểm tra người xác minh tìm được đúng vị trí đó") },
        { file: "src/core/stego.py", line: 165, what: t("<code>CAVLCSafetyFilter</code>: rejects changes that break the code tables", "<code>CAVLCSafetyFilter</code>: từ chối thay đổi làm hỏng bảng mã") },
        { file: "src/core/", what: t("carrier analysis, cost model, matrix embedding / STC", "phân tích carrier, mô hình chi phí, matrix embedding / STC") },
      ]),
      takeaway(t("One carrier per 4x4 block at most: the lowest bit of a coefficient with |level| ≥ 4. The rule is stable under its own change, so blind extraction finds the same carriers.",
        "Mỗi khối 4x4 tối đa một carrier: bit thấp nhất của một hệ số có |level| ≥ 4. Quy tắc này ổn định với chính thay đổi của nó, nên trích xuất mù tìm lại được đúng các carrier.")),
    );
  },
};
