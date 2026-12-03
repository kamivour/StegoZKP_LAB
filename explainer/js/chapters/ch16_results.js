// Chapter 16: measured results: crypto benchmark and the result tables of the v3 sweep.

import { el, html, chapterHeader, idea, takeaway, callout, widget, badge, codeRef, withTerms, select, dataTable, stat, fmtInt } from "../lib/ui.js";
import { t } from "../lib/i18n.js";
import data from "../../data/results.js";

const NOTES = {
  "End-to-end runs": t("One row per full embed + verify on a real Xiph clip. PSNR mod. = average over modified frames only.",
    "Mỗi hàng là một lần nhúng + xác minh đầy đủ trên một clip Xiph thật. PSNR mod. = trung bình chỉ trên các khung bị sửa."),
  "Carrier capacity": t("Bits available per 100 frames with the default magnitude carrier. Low-quality encodes (QP 28) have too few non-zero coefficients.",
    "Số bit có sẵn trên 100 khung với carrier magnitude mặc định. Bản mã hóa chất lượng thấp (QP 28) có quá ít hệ số khác 0."),
  "Targeted classical steganalysis": t("Classical tests for LSB-style changes: p-values near 1 and SPA close to the cover mean no detection.",
    "Các phép thử cổ điển cho kiểu thay đổi LSB: p-value gần 1 và SPA gần với video gốc nghĩa là không phát hiện được."),
  "Baselines": t("Prove/verify times of the lattice rows are single-threaded pure Python. ISW21 is a recorded earlier design whose KS assumption is broken.",
    "Thời gian chứng minh/xác minh của các hàng lattice là Python thuần, một luồng. ISW21 là một thiết kế cũ được ghi lại, có giả định KS đã bị phá."),
};
const noteFor = (name) => NOTES[name] ?? (name.startsWith("Learned steganalysis") ? t("Learned detectors trained on cover/stego frame pairs. P_E = 0.5 or AUC = 0.5 means guessing.", "Các bộ phát hiện học máy huấn luyện trên cặp khung gốc/stego. P_E = 0,5 hoặc AUC = 0,5 nghĩa là đoán mò.") : "");

export default {
  async render(root) {
    const c = data.crypto_v3;
    const cases = Object.values(data.v3.cases);
    const ran = cases.filter((x) => !x.skipped), verified = ran.filter((x) => x.verified).length;
    const psnr = data.v3.tables["End-to-end runs"].rows.map((r) => Number(r[7]));
    const [lo, hi] = [Math.floor(Math.min(...psnr)), Math.ceil(Math.max(...psnr))];
    root.append(
      ...chapterHeader(16, t("Measured results", "Kết quả đo"),
        withTerms(t("Every number here comes from the project's benchmarks (<code>benchmark/results/v3/</code>), exported by <code>explainer/tools/export_data.py</code>. Quality is measured with [[psnr|PSNR]] and [[ssim|SSIM]], hiding with [[steganalysis]] (chapter 17).",
          "Mọi con số ở đây đều lấy từ các benchmark của dự án (<code>benchmark/results/v3/</code>), xuất ra bằng <code>explainer/tools/export_data.py</code>. Chất lượng đo bằng [[psnr|PSNR]] và [[ssim|SSIM]], khả năng ẩn đo bằng [[steganalysis]] (chương 17)."))),
      idea(t("Idea in one sentence", "Ý chính trong một câu"), t("The proof is about 10 kB and takes a quarter of a second; the video work (decoding, carrier analysis, patching) takes minutes and dominates the total time.",
        "Bằng chứng khoảng 10 kB và mất khoảng một phần tư giây; phần xử lý video (giải mã, phân tích carrier, vá bitstream) mất vài phút và chiếm gần hết tổng thời gian.")),
      el("div", { class: "grid3" },
        stat(t("Prove (v3)", "Chứng minh (v3)"), `${c.timings_ms.prove.median.toFixed(0)} ms`, t(`median of ${c.runs}; mean ${c.mean_attempts.prove} tries`, `trung vị của ${c.runs} lần; trung bình ${String(c.mean_attempts.prove).replace(".", ",")} lần thử`)),
        stat(t("Verify (v3)", "Xác minh (v3)"), `${c.timings_ms.verify.median.toFixed(0)} ms`, t("median; pure Python", "trung vị; Python thuần")),
        stat(t("In-band envelope (v3)", "Envelope in-band (v3)"), `${fmtInt(c.sizes_bytes.in_band_envelope)} B`, t(`commitment ${fmtInt(c.sizes_bytes.commitment)} + proof ${fmtInt(c.sizes_bytes.opening_proof)}`, `cam kết ${fmtInt(c.sizes_bytes.commitment)} + bằng chứng ${fmtInt(c.sizes_bytes.opening_proof)}`))),
      el("p", { class: "small muted" }, t(c.note, "bản cài đặt tham chiếu bằng Python thuần, một luồng; không chạy thời gian hằng (not constant time)")),
      callout("note", withTerms(t(`All tables come from one sweep with the production set <b>v3</b> (8,741-byte registered envelope): ${verified} of ${ran.length} runs verified, and ${cases.length - ran.length} case(s) did not fit their video. Chapter 21 explains the sweep in detail.`,
        `Mọi bảng lấy từ một đợt chạy duy nhất với bộ tham số production <b>v3</b> (envelope registered 8 741 byte): ${verified} / ${ran.length} lần chạy xác minh thành công, ${cases.length - ran.length} trường hợp không vừa video. Chương 21 giải thích chi tiết đợt chạy.`))),
    );

    const options = Object.keys(data.v3.tables).map((n) => ({ value: n, label: n }));
    let choice = options[0].value;
    const out = el("div");
    const draw = () => {
      const name = choice;
      const table = data.v3.tables[name];
      const num = table.header.map((_, i) => i).filter((i) => table.rows.every((r) => /^[-\d.,/ ]+$|^--$/.test(r[i])));
      out.replaceChildren(
        el("p", { class: "small" }, noteFor(name)),
        dataTable(table.header, table.rows, { num }),
        el("p", { class: "small muted" }, t(`${table.rows.length} rows, parameter set v3.`, `${table.rows.length} hàng, bộ tham số v3.`)));
    };
    root.append(widget(el("span", {}, t("Result tables ", "Bảng kết quả "), badge("real")),
      el("div", { class: "controls" }, el("label", {}, t("Table ", "Bảng "), select(options, choice, (v) => { choice = v; draw(); }))),
      out,
      el("p", { class: "small muted" }, t("Column headers and case names are kept as in the result files.", "Tiêu đề cột và tên trường hợp được giữ nguyên như trong file kết quả."))));
    draw();

    root.append(
      html(withTerms(t(`<h2>How to read the end-to-end table</h2>
      <ul>
        <li><b>Verified</b>: the clean stego video passed. Every run that fitted did.</li>
        <li><b>Replay rej. / Tamper rej.</b>: the second verification and a one-bit change were both rejected. "--" means the check was not run for that case.</li>
        <li><b>PSNR mod.</b>: 40–50 dB is visually lossless. <b>Worst</b> is the single worst frame.</li>
        <li><b>Embed / Verify (s)</b>: wall time, almost all spent in pure-Python H.264 parsing and carrier analysis, not in the proof.</li>
      </ul>`,
      `<h2>Cách đọc bảng end-to-end</h2>
      <ul>
        <li><b>Verified</b>: video stego sạch đã qua xác minh. Mọi lần chạy vừa video đều qua.</li>
        <li><b>Replay rej. / Tamper rej.</b>: lần xác minh thứ hai và một thay đổi một bit đều bị từ chối. "--" nghĩa là trường hợp đó không chạy phép kiểm tra này.</li>
        <li><b>PSNR mod.</b>: 40–50 dB là không thấy khác bằng mắt. <b>Worst</b> là khung tệ nhất.</li>
        <li><b>Embed / Verify (s)</b>: thời gian thực, gần như toàn bộ dành cho phân tích H.264 và phân tích carrier bằng Python thuần, không phải cho bằng chứng.</li>
      </ul>`))),
      codeRef([
        { file: "benchmark/latticezk_video_e2e.py", what: t("end-to-end driver (embed, verify, replay, tamper)", "driver end-to-end (nhúng, xác minh, phát lại, sửa bit)") },
        { file: "benchmark/results/v3/SUMMARY.md", what: t("all tables in one file", "mọi bảng trong một file") },
        { file: "ARTIFACT.md", what: t("which driver produced which result table", "driver nào tạo ra bảng kết quả nào") },
        { file: "explainer/tools/export_data.py", what: t("copies the numbers into explainer/data/results.js", "chép các con số vào explainer/data/results.js") },
      ]),
      takeaway(t(`The v3 proof takes about ${c.timings_ms.prove.median.toFixed(0)} ms to make and ${c.timings_ms.verify.median.toFixed(0)} ms to check in Python. Every v3 video run that fitted verified (${verified} of ${ran.length}), with ${lo}–${hi} dB PSNR on modified frames.`,
        `Bằng chứng v3 mất khoảng ${c.timings_ms.prove.median.toFixed(0)} ms để tạo và ${c.timings_ms.verify.median.toFixed(0)} ms để kiểm tra bằng Python. Mọi lần chạy video v3 vừa video đều xác minh thành công (${verified} / ${ran.length}), PSNR ${lo}–${hi} dB trên các khung bị sửa.`)),
    );
  },
};
