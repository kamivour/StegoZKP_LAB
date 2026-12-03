// Chapter 7: SIS and LWE in toy form; why noise makes linear algebra hard.

import { el, html, chapterHeader, idea, takeaway, callout, widget, badge, codeRef, withTerms, buttons, matrix } from "../lib/ui.js";
import { t } from "../lib/i18n.js";
import * as L from "../lib/lattice.js";

const Q = 97;
const n = 4, m = 6;

// Small deterministic generator so the page is the same on every load.
function rng(seed) { let s = seed >>> 0; return () => (s = (s * 1103515245 + 12345) >>> 0) / 2 ** 32; }

// Solve A s = b mod Q with Gaussian elimination on the first n rows (A is m x n).
function solve(A, b) {
  const M = A.slice(0, n).map((row, i) => [...row, b[i]]);
  const inv = (x) => { for (let y = 1; y < Q; y++) if ((x * y) % Q === 1) return y; return 0; };
  for (let c = 0; c < n; c++) {
    let p = c; while (p < n && M[p][c] % Q === 0) p++;
    if (p === n) return null;
    [M[c], M[p]] = [M[p], M[c]];
    const iv = inv(L.mod(M[c][c], Q));
    M[c] = M[c].map((v) => L.mod(v * iv, Q));
    for (let r = 0; r < n; r++) if (r !== c) { const f = M[r][c]; M[r] = M[r].map((v, k) => L.mod(v - f * M[c][k], Q)); }
  }
  return M.map((row) => row[n]);
}

export default {
  async render(root) {
    root.append(
      ...chapterHeader(7, t("SIS and LWE: the hard problems", "SIS và LWE: các bài toán khó"),
        withTerms(t("Two lattice problems carry all the security of this project. [[sis|SIS]] makes the commitment <em>binding</em> (you cannot change your mind). [[lwe|LWE]] makes it <em>hiding</em> (nobody learns your secret).",
          "Hai bài toán lattice gánh toàn bộ độ an toàn của dự án. [[sis|SIS]] làm cho cam kết có tính <em>ràng buộc</em> (binding: bạn không đổi ý được). [[lwe|LWE]] làm cho nó có tính <em>che giấu</em> (hiding: không ai biết bí mật của bạn)."))),
      idea(t("Idea in one sentence", "Ý chính trong một câu"), t("Linear equations are easy to solve, until you add a little noise or demand a short answer; then they become lattice problems with no known fast solution, classical or quantum.",
        "Hệ phương trình tuyến tính thì dễ giải, cho đến khi thêm một chút nhiễu hoặc đòi nghiệm ngắn; lúc đó chúng thành bài toán lattice chưa có cách giải nhanh nào, cả cổ điển lẫn lượng tử.")),
      html(withTerms(t(`<h2>LWE: Learning With Errors</h2>
      <p>Pick a secret vector s. Publish a random matrix A and b = A·s + e mod q, where e is small noise (here −2…2). Find s.</p>
      <ul><li>Without the noise this is school algebra: Gaussian elimination solves it instantly.</li>
      <li>With the noise every elimination step multiplies the error, and the answer becomes garbage. The best attacks turn it into a lattice problem (chapter 5).</li></ul>`,
      `<h2>LWE: Learning With Errors (học với lỗi)</h2>
      <p>Chọn một vector bí mật s. Công bố một ma trận ngẫu nhiên A và b = A·s + e mod q, trong đó e là nhiễu nhỏ (ở đây −2…2). Hãy tìm s.</p>
      <ul><li>Không có nhiễu thì đây là đại số phổ thông: khử Gauss giải ngay lập tức.</li>
      <li>Có nhiễu thì mỗi bước khử lại nhân sai số lên, và kết quả thành vô nghĩa. Các tấn công tốt nhất biến nó thành bài toán lattice (chương 5).</li></ul>`))),
    );

    const r = rng(7);
    const A = Array.from({ length: m }, () => Array.from({ length: n }, () => Math.floor(r() * Q)));
    const s = [5, 61, 18, 40];
    const e = Array.from({ length: m }, () => Math.floor(r() * 5) - 2);
    let noisy = true;
    const out = el("div");
    const draw = () => {
      const b = A.map((row, i) => L.mod(row.reduce((acc, v, k) => acc + v * s[k], 0) + (noisy ? e[i] : 0), Q));
      const guess = solve(A, b);
      const ok = guess && guess.every((v, i) => v === s[i]);
      const g = `<span class="mono">[${guess ? guess.join(", ") : "?"}]</span>`, sv = `<span class="mono">[${s.join(", ")}]</span>`;
      out.replaceChildren(
        el("div", { class: "grid3" },
          el("div", {}, el("div", { class: "small muted" }, t(`Public A (${m}×${n}, mod ${Q})`, `A công khai (${m}×${n}, mod ${Q})`)), matrix(A)),
          el("div", {}, el("div", { class: "small muted" }, t("Public b = A·s + e", "b công khai = A·s + e")), matrix(b.map((v) => [v]))),
          el("div", {}, el("div", { class: "small muted" }, t("Noise e (secret)", "Nhiễu e (bí mật)")), matrix(e.map((v) => [noisy ? v : 0])))),
        html(`<p class="small">${t(`Gaussian elimination gives s = ${g}. The real secret is ${sv}. `, `Khử Gauss cho s = ${g}. Bí mật thật là ${sv}. `)}${ok
          ? t("<b>Recovered.</b> Without noise the problem is easy.", "<b>Tìm lại được.</b> Không có nhiễu thì bài toán dễ.")
          : t("<b>Wrong.</b> A noise of ±2 is enough to throw elimination off completely.", "<b>Sai.</b> Nhiễu ±2 là đủ làm phép khử lệch hoàn toàn.")}</p>`));
    };
    root.append(widget(el("span", {}, t("Toy LWE: try to recover s ", "LWE đồ chơi: thử tìm lại s "), badge("model")),
      buttons([{ value: true, label: t("With noise (LWE)", "Có nhiễu (LWE)") }, { value: false, label: t("No noise", "Không nhiễu") }], noisy, (v) => { noisy = v; draw(); }),
      out,
      el("p", { class: "small muted" }, t("Toy size (n = 4, q = 97): a brute-force search would still find s here. Production uses vectors of 7 ring elements = 1,792 numbers mod 2^30.",
        "Kích thước đồ chơi (n = 4, q = 97): ở đây vét cạn vẫn tìm ra s. Production dùng vector gồm 7 phần tử của vành = 1 792 số mod 2^30."))));
    draw();

    root.append(
      html(withTerms(t(`<h2>SIS: Short Integer Solution</h2>
      <p>Given a random wide matrix A, find a <em>short</em> non-zero x with A·x = 0 mod q. Any x is easy (linear algebra). A short one, whose largest entry ([[infinity norm]]) is small, is a lattice problem.</p>
      <p>Why it matters: if two different openings gave the same commitment, their difference would be a short solution to SIS. So breaking [[binding]] is at least as hard as SIS.</p>
      <h2>The module versions</h2>
      <p>The project uses [[msis|Module-SIS]] and [[mlwe|Module-LWE]]: the same problems with ring elements (chapter 6) in place of numbers. They are smaller to store and faster to compute, and are the same problems as in ML-KEM and ML-DSA.</p>`,
      `<h2>SIS: Short Integer Solution (nghiệm nguyên ngắn)</h2>
      <p>Cho một ma trận ngẫu nhiên A nằm ngang, tìm một x khác 0 và <em>ngắn</em> sao cho A·x = 0 mod q. Tìm x bất kỳ thì dễ (đại số tuyến tính). Tìm x ngắn, tức phần tử lớn nhất ([[infinity norm|chuẩn vô cùng]]) nhỏ, là bài toán lattice.</p>
      <p>Vì sao quan trọng: nếu hai cách mở khác nhau cho ra cùng một cam kết, hiệu của chúng sẽ là một nghiệm ngắn của SIS. Vậy phá [[binding|tính ràng buộc]] ít nhất cũng khó như SIS.</p>
      <h2>Phiên bản module</h2>
      <p>Dự án dùng [[msis|Module-SIS]] và [[mlwe|Module-LWE]]: cùng các bài toán đó nhưng với phần tử của vành (chương 6) thay cho số. Chúng nhỏ hơn khi lưu, nhanh hơn khi tính, và là cùng các bài toán trong ML-KEM và ML-DSA.</p>`))),
      el("div", { class: "grid2" },
        el("div", { class: "card", style: { margin: 0 } }, html(withTerms(t("<h3>Module-SIS → binding</h3><p>Opening one commitment two ways = a short vector x with B<sub>1</sub>·x = 0. Production v3: best attack β = 589, about 2<sup>156</sup> quantum.</p>",
          "<h3>Module-SIS → ràng buộc</h3><p>Mở một cam kết theo hai cách = một vector ngắn x với B<sub>1</sub>·x = 0. Production v3: tấn công tốt nhất β = 589, khoảng 2<sup>156</sup> lượng tử.</p>")))),
        el("div", { class: "card", style: { margin: 0 } }, html(withTerms(t("<h3>Module-LWE → hiding</h3><p>A commitment looks like A·r + noise, indistinguishable from random. Production v3: best attack (dual-hybrid) β = 567, about 2<sup>150</sup> quantum.</p>",
          "<h3>Module-LWE → che giấu</h3><p>Cam kết trông như A·r + nhiễu, không phân biệt được với ngẫu nhiên. Production v3: tấn công tốt nhất (dual-hybrid) β = 567, khoảng 2<sup>150</sup> lượng tử.</p>"))))),
      callout("note", t("Both are worst-case-to-average-case problems: Ajtai (1996) and Regev (2005) showed that solving random instances would solve hard lattice problems in every lattice of a given size. This is why cryptographers trust random instances.",
        "Cả hai đều có quy dẫn từ trường hợp xấu nhất về trường hợp trung bình: Ajtai (1996) và Regev (2005) chứng minh rằng giải được các thể hiện ngẫu nhiên thì sẽ giải được bài toán lattice khó trên mọi lattice cùng kích thước. Vì vậy giới mật mã tin vào các thể hiện ngẫu nhiên.")),
      codeRef([
        { file: "research/bdlop_params/bdlop_open_128_v3.estimate.json", what: t("MSIS and MLWE attack estimates for production", "ước lượng tấn công MSIS và MLWE cho production") },
        { file: "docs/LATTICE_ZK_BDLOP_SPEC.md", what: t("assumptions: MSIS for binding, MLWE for hiding", "giả định: MSIS cho ràng buộc, MLWE cho che giấu") },
      ]),
      takeaway(t("LWE: noisy linear equations, hard to solve. SIS: short solutions of linear equations, hard to find. The commitment hides by LWE and binds by SIS, both in their module form.",
        "LWE: phương trình tuyến tính có nhiễu, khó giải. SIS: nghiệm ngắn của phương trình tuyến tính, khó tìm. Cam kết che giấu nhờ LWE và ràng buộc nhờ SIS, cả hai ở dạng module.")),
    );
  },
};
