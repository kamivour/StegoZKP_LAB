// Chapter 1: frames, YUV, macroblocks, 4x4 transform and quantisation, entropy coding, GOP.

import { el, html, chapterHeader, idea, takeaway, callout, widget, badge, codeRef, withTerms, matrix, slider, buttons } from "../lib/ui.js";
import { t } from "../lib/i18n.js";

// H.264 4x4 forward core transform Cf X Cf^T (without the scaling, which quantisation absorbs).
const CF = [[1, 1, 1, 1], [2, 1, -1, -2], [1, -1, -1, 1], [1, -2, 2, -1]];
const mul = (A, B) => A.map((row) => B[0].map((_, j) => row.reduce((s, v, k) => s + v * B[k][j], 0)));
const T = (A) => A[0].map((_, j) => A.map((row) => row[j]));
// Scaling of the core transform per position (a^2, ab/2, b^2/4 pattern), as in the textbook.
const SCALE = [[0.25, 0.158, 0.25, 0.158], [0.158, 0.1, 0.158, 0.1], [0.25, 0.158, 0.25, 0.158], [0.158, 0.1, 0.158, 0.1]];
const qstep = (qp) => 0.625 * 2 ** (qp / 6);

const BLOCKS = {
  flat: [[2, 1, 0, 1], [1, 2, 1, 0], [0, 1, 2, 1], [1, 0, 1, 2]],
  edge: [[-30, -28, 26, 31], [-29, -30, 28, 30], [-31, -27, 29, 32], [-28, -30, 27, 29]],
  texture: [[18, -22, 15, -9], [-20, 24, -11, 13], [12, -16, 21, -18], [-7, 14, -19, 23]],
};

export default {
  async render(root) {
    root.append(
      ...chapterHeader(1, t("From pixels to H.264", "Từ điểm ảnh đến H.264"),
        withTerms(t("A video is a stack of pictures. [[h.264|H.264]] shrinks it about 100 times by predicting each block, transforming the error and rounding it away. The numbers that survive the rounding are where this project hides bits.",
          "Video là một chồng ảnh. [[h.264|H.264]] thu nhỏ nó khoảng 100 lần bằng cách dự đoán từng khối, biến đổi phần sai số và làm tròn bớt. Những con số còn lại sau khi làm tròn là nơi dự án giấu bit."))),
      idea(t("Idea in one sentence", "Ý chính trong một câu"), t("Compressed video is mostly small integers called coefficients; changing one of them by 1 changes the picture almost invisibly.",
        "Video nén phần lớn là các số nguyên nhỏ gọi là hệ số; đổi một hệ số đi 1 thì hình gần như không thay đổi khi nhìn.")),
      html(withTerms(t(`<h2>Five steps from a camera to a file</h2>
      <ol>
        <li><b>[[frame|Frames]].</b> A CIF clip has 352 x 288 pixels per frame and 30 frames per second.</li>
        <li><b>[[yuv|YUV]].</b> Each pixel becomes brightness ([[luma]], Y) plus colour (U, V). The eye is sharp for brightness, so colour is stored at quarter size. All carriers of this project are in luma.</li>
        <li><b>[[macroblock|Macroblocks]] and prediction.</b> The frame is cut into 16 x 16 squares. Each is predicted from pixels already coded (its neighbours, or an earlier frame). Only the prediction error, the <em>residual</em>, is coded.</li>
        <li><b>Transform and [[quantisation]].</b> Each [[4x4 block]] of residual is turned into 16 frequency [[coefficient|coefficients]], then divided by a step size set by the [[qp|QP]] and rounded. Most become 0.</li>
        <li><b>Entropy coding.</b> The few non-zero numbers are written as bits with [[cavlc|CAVLC]] (Baseline profile) or [[cabac|CABAC]] (Main/High).</li>
      </ol>`,
      `<h2>Năm bước từ camera đến file</h2>
      <ol>
        <li><b>[[frame|Khung hình]].</b> Một clip CIF có 352 x 288 điểm ảnh mỗi khung và 30 khung mỗi giây.</li>
        <li><b>[[yuv|YUV]].</b> Mỗi điểm ảnh tách thành độ sáng ([[luma]], Y) và màu (U, V). Mắt nhạy với độ sáng, nên màu được lưu ở một phần tư kích thước. Mọi carrier của dự án đều nằm trong luma.</li>
        <li><b>[[macroblock|Macroblock]] và dự đoán.</b> Khung được cắt thành các ô 16 x 16. Mỗi ô được dự đoán từ các điểm ảnh đã mã hóa (ô bên cạnh, hoặc một khung trước đó). Chỉ phần sai số dự đoán, gọi là <em>residual</em>, được mã hóa.</li>
        <li><b>Biến đổi và [[quantisation|lượng tử hóa]].</b> Mỗi [[4x4 block|khối 4x4]] residual được biến thành 16 [[coefficient|hệ số]] tần số, rồi chia cho một bước lượng tử do [[qp|QP]] quy định và làm tròn. Phần lớn thành 0.</li>
        <li><b>Mã hóa entropy.</b> Vài số khác 0 còn lại được ghi thành bit bằng [[cavlc|CAVLC]] (Baseline profile) hoặc [[cabac|CABAC]] (Main/High).</li>
      </ol>`))),
    );

    // ---------------------------------------------------- transform widget
    let kind = "texture", qp = 22;
    const out = el("div", { class: "grid3" });
    const note = el("p", { class: "small" });
    const draw = () => {
      const X = BLOCKS[kind];
      const Y = mul(mul(CF, X), T(CF));
      const step = qstep(qp);
      const Z = Y.map((row, i) => row.map((v, j) => Math.trunc((v * SCALE[i][j]) / step + Math.sign(v) / 3)));
      const nz = Z.flat().filter((v) => v !== 0).length;
      const big = Z.flat().filter((v, i) => i > 0 && Math.abs(v) >= 4).length;
      out.replaceChildren(
        el("div", {}, el("div", { class: "small muted" }, t("Residual (pixels)", "Residual (điểm ảnh)")), matrix(X, { heat: 32 })),
        el("div", {}, el("div", { class: "small muted" }, t("Transform", "Sau biến đổi")), matrix(Y.map((r) => r.map((v) => Math.round(v))), { heat: 400 })),
        el("div", {}, el("div", { class: "small muted" }, t(`Quantised (QP ${qp}, step ${step.toFixed(1)})`, `Sau lượng tử hóa (QP ${qp}, bước ${step.toFixed(1)})`)), matrix(Z, { heat: 8, highlight: (r, c) => (r || c) && Math.abs(Z[r][c]) >= 4 })));
      note.innerHTML = withTerms(big
        ? t(`${nz} of 16 coefficients survive. <b>${big}</b> AC coefficient(s) have |level| ≥ 4 (highlighted): those are possible [[magnitude-lsb|magnitude-LSB carriers]] (chapter 2).`,
          `${nz} trên 16 hệ số còn lại. <b>${big}</b> hệ số AC có |level| ≥ 4 (được tô): đó là các [[magnitude-lsb|carrier magnitude-LSB]] khả dĩ (chương 2).`)
        : t(`${nz} of 16 coefficients survive. None has |level| ≥ 4, so this block offers no magnitude carrier.`,
          `${nz} trên 16 hệ số còn lại. Không hệ số nào có |level| ≥ 4, nên khối này không có carrier magnitude.`));
    };
    root.append(widget(el("span", {}, t("4x4 transform and quantisation ", "Biến đổi 4x4 và lượng tử hóa "), badge("model")),
      el("div", { class: "controls" },
        buttons([{ value: "flat", label: t("Flat area", "Vùng phẳng") }, { value: "edge", label: t("Edge", "Cạnh") }, { value: "texture", label: t("Texture", "Vân") }], kind, (v) => { kind = v; draw(); }),
        slider({ label: "QP ", min: 10, max: 40, value: qp, onInput: (v) => { qp = v; draw(); } })),
      out, note,
      el("p", { class: "small muted" }, t("Integer core transform of H.264 with textbook scaling; the real encoder adds rate-distortion rounding.",
        "Biến đổi lõi số nguyên của H.264 với hệ số co giãn theo sách giáo khoa; bộ mã hóa thật còn thêm làm tròn theo rate-distortion."))));
    draw();

    root.append(
      html(withTerms(t(`<h2>Two things to remember for later</h2>
      <p><b>Lower QP means more carriers.</b> At QP 18 many coefficients stay large; at QP 28 almost none do. The capacity table in chapter 2 shows a 15x drop from QP 22 to QP 28.</p>
      <p><b>Key frames and the [[gop|GOP]].</b> An [[idr|IDR frame]] is coded from itself only; a [[p-frame|P-frame]] is coded from earlier frames. If you change a coefficient in a frame that later frames copy from, the error spreads (drift). The default policy is therefore <b>all-intra</b> (GOP 1): every frame is an IDR. With GOP &gt; 1 the policy <code>idr-carriers-inter-raw-v1</code> hides bits only in IDR frames and binds the P-slices byte for byte.</p>`,
      `<h2>Hai điều cần nhớ cho các chương sau</h2>
      <p><b>QP thấp hơn thì nhiều carrier hơn.</b> Ở QP 18 nhiều hệ số vẫn lớn; ở QP 28 gần như không còn. Bảng dung lượng ở chương 2 cho thấy giảm 15 lần từ QP 22 xuống QP 28.</p>
      <p><b>Khung khóa và [[gop|GOP]].</b> [[idr|Khung IDR]] chỉ được mã hóa từ chính nó; [[p-frame|khung P]] được mã hóa từ các khung trước. Nếu đổi một hệ số trong khung mà các khung sau sao chép lại, sai số sẽ lan ra (drift). Vì vậy chính sách mặc định là <b>all-intra</b> (GOP 1): mọi khung đều là IDR. Với GOP &gt; 1, chính sách <code>idr-carriers-inter-raw-v1</code> chỉ giấu bit trong khung IDR và ràng buộc các P-slice đúng từng byte.</p>`))),
      callout("note", withTerms(t("The project never decodes and re-encodes. It parses the bitstream, changes a few coefficient codes, and writes the file back. A [[nal unit]] keeps its structure; only some bits inside it change.",
        "Dự án không bao giờ giải mã rồi mã hóa lại. Nó phân tích bitstream, đổi mã của vài hệ số, rồi ghi file lại. Một [[nal unit]] giữ nguyên cấu trúc; chỉ một số bit bên trong thay đổi."))),
      codeRef([
        { file: "src/bitstream/cavlc.py", what: t("CAVLC residual parser and writer (Baseline profile)", "bộ đọc và ghi residual CAVLC (Baseline profile)") },
        { file: "src/bitstream/rbsp_patch.py", what: t("patching coefficient codes inside a NAL unit", "vá mã hệ số bên trong một NAL unit") },
        { file: "src/bitstream/cabac/", what: t("CABAC path for Main/High profile", "đường xử lý CABAC cho Main/High profile") },
        { file: "src/transport/gop_policy.py", line: 218, what: t("<code>inspect_segment</code>: checks the GOP policy of each segment", "<code>inspect_segment</code>: kiểm tra chính sách GOP của từng segment") },
      ]),
      takeaway(t("H.264 turns each 4x4 block into a few small integers. The larger ones can carry a hidden bit in their lowest bit; how many there are depends on the content and on the QP.",
        "H.264 biến mỗi khối 4x4 thành vài số nguyên nhỏ. Những số lớn hơn có thể mang một bit ẩn ở bit thấp nhất; có bao nhiêu số như vậy tùy vào nội dung và QP.")),
    );
  },
};
