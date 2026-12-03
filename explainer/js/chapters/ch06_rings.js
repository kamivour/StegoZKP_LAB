// Chapter 6: the polynomial ring Z_q[X]/(X^N+1), negacyclic wrap-around, modules.

import { el, html, chapterHeader, idea, takeaway, callout, widget, badge, codeRef, withTerms, buttons } from "../lib/ui.js";
import { t } from "../lib/i18n.js";
import * as L from "../lib/lattice.js";

const N = 8, Q = 17;

function schoolbook(a, b) {
  const full = new Array(2 * N - 1).fill(0);
  for (let i = 0; i < N; i++) for (let j = 0; j < N; j++) full[i + j] += a[i] * b[j];
  return full;
}

const fmtPoly = (p) => {
  const terms = [];
  p.forEach((v, i) => { if (v) terms.push(`${v < 0 ? "−" : terms.length ? "+" : ""}${Math.abs(v) === 1 && i ? "" : Math.abs(v)}${i ? (i === 1 ? "X" : `X<sup>${i}</sup>`) : ""}`); });
  return terms.length ? terms.join(" ").replace(/ \+/g, " + ").replace(/ −/g, " − ") : "0";
};

export default {
  async render(root) {
    root.append(
      ...chapterHeader(6, t("Polynomial rings", "Vành đa thức"),
        withTerms(t("A plain lattice needs huge random matrices. Lattice schemes save space by using a [[polynomial ring]]: one ring element is a polynomial with N = 256 coefficients, and multiplying two of them mixes all coefficients at once.",
          "Một lattice thường cần các ma trận ngẫu nhiên rất lớn. Các lược đồ lattice tiết kiệm chỗ bằng [[polynomial ring|vành đa thức]]: một phần tử của vành là một đa thức có N = 256 hệ số, và nhân hai phần tử sẽ trộn mọi hệ số cùng lúc."))),
      idea(t("Idea in one sentence", "Ý chính trong một câu"), t("Multiply polynomials as usual, but replace X^N by −1 and reduce every coefficient mod q; that one rule turns 256 numbers into a single algebraic object.",
        "Nhân đa thức như bình thường, nhưng thay X^N bằng −1 và lấy mọi hệ số mod q; chỉ một quy tắc đó biến 256 con số thành một đối tượng đại số duy nhất.")),
      html(withTerms(t(`<h2>The rule</h2>
      <p>The ring is <b>R<sub>q</sub> = Z<sub>q</sub>[X] / (X<sup>N</sup> + 1)</b>. In words:</p>
      <ul>
        <li>An element is a polynomial a<sub>0</sub> + a<sub>1</sub>X + … + a<sub>N−1</sub>X<sup>N−1</sup>.</li>
        <li>Coefficients are numbers mod the [[modulus]] q. Production uses q = 2<sup>30</sup> − 35, a prime.</li>
        <li>X<sup>N</sup> = −1. A term that runs past X<sup>N−1</sup> comes back at the start with its sign flipped. This is [[negacyclic|negacyclic]] wrap-around.</li>
      </ul>`,
      `<h2>Quy tắc</h2>
      <p>Vành là <b>R<sub>q</sub> = Z<sub>q</sub>[X] / (X<sup>N</sup> + 1)</b>. Nói cách khác:</p>
      <ul>
        <li>Một phần tử là một đa thức a<sub>0</sub> + a<sub>1</sub>X + … + a<sub>N−1</sub>X<sup>N−1</sup>.</li>
        <li>Hệ số là các số mod [[modulus|mô-đun]] q. Production dùng q = 2<sup>30</sup> − 35, một số nguyên tố.</li>
        <li>X<sup>N</sup> = −1. Một số hạng vượt quá X<sup>N−1</sup> sẽ quay về đầu và đổi dấu. Đây là phép quay vòng [[negacyclic|negacyclic]].</li>
      </ul>`))),
    );

    let a = [3, 0, 1, 0, 0, 0, 0, 2];
    let b = [0, 1, 0, 0, 0, 0, 1, 0];
    const out = el("div");
    const draw = () => {
      const full = schoolbook(a, b);
      const wrapped = new Array(N).fill(0);
      full.forEach((v, k) => { if (k < N) wrapped[k] += v; else wrapped[k - N] -= v; });
      const lib = L.polyMul(Int32Array.from(a), Int32Array.from(b), Q);
      const reduced = Array.from(lib, (v) => L.center(v, Q));
      out.replaceChildren(html(`
        <p class="mono small">a(X) = ${fmtPoly(a)}<br>b(X) = ${fmtPoly(b)}</p>
        <p class="small"><b>${t("1. Normal product", "1. Tích thông thường")}</b> (${t("degree up to", "bậc tối đa")} ${2 * N - 2}):<br><span class="mono">${fmtPoly(full)}</span></p>
        <p class="small"><b>${t(`2. Replace X<sup>${N}</sup> by −1`, `2. Thay X<sup>${N}</sup> bằng −1`)}</b> (${t("high terms wrap with a minus", "số hạng bậc cao quay vòng với dấu trừ")}):<br><span class="mono">${fmtPoly(wrapped)}</span></p>
        <p class="small"><b>${t(`3. Reduce mod ${Q}`, `3. Lấy mod ${Q}`)}</b> (${t("centred in −8…8", "căn giữa trong −8…8")}):<br><span class="mono">${fmtPoly(reduced)}</span></p>`));
    };
    const presets = {
      "x7x": { label: "X⁷ · X", v: [[0, 0, 0, 0, 0, 0, 0, 1], [0, 1, 0, 0, 0, 0, 0, 0]] },
      mixed: { label: t("Mixed", "Hỗn hợp"), v: [[3, 0, 1, 0, 0, 0, 0, 2], [0, 1, 0, 0, 0, 0, 1, 0]] },
      big: { label: t("Big values", "Giá trị lớn"), v: [[9, 12, 5, 0, 7, 0, 3, 16], [5, 0, 0, 11, 0, 2, 0, 1]] },
    };
    root.append(widget(el("span", {}, t(`Multiply in Z_${Q}[X]/(X^${N}+1) `, `Phép nhân trong Z_${Q}[X]/(X^${N}+1) `), badge("live")),
      buttons(Object.keys(presets).map((k) => ({ value: k, label: presets[k].label })), "mixed", (k) => { [a, b] = presets[k].v; draw(); }),
      out,
      el("p", { class: "small muted" }, t("Step 3 is computed by polyMul in js/lib/lattice.js, the same function the live proofs use with N = 256. Try X⁷ · X: the answer is −1.",
        "Bước 3 được tính bằng polyMul trong js/lib/lattice.js, cũng là hàm mà các bằng chứng chạy thật dùng với N = 256. Thử X⁷ · X: kết quả là −1."))));
    draw();

    root.append(
      html(withTerms(t(`<h2>From rings to modules</h2>
      <p>A [[module]] is a short vector of ring elements, and a matrix of them. The BDLOP key B<sub>1</sub> is a 7 × 15 matrix of ring elements in production. Written out as plain numbers, that is a 1,792 × 3,840 matrix, but its left 7 × 7 part is the identity and the other 56 polynomials are generated from a hash, so nothing large is stored or sent.</p>
      <p>"Module-SIS" and "Module-LWE" (chapter 7) are the lattice problems for such vectors. Their hardness is assumed, like the hardness of factoring was for RSA, and it is the same assumption behind ML-KEM and ML-DSA.</p>`,
      `<h2>Từ vành đến module</h2>
      <p>[[module|Module]] là một vector ngắn gồm các phần tử của vành, và ma trận của chúng. Khóa BDLOP B<sub>1</sub> trong production là ma trận 7 × 15 phần tử của vành. Viết ra thành số thường thì đó là ma trận 1 792 × 3 840, nhưng phần 7 × 7 bên trái là ma trận đơn vị và 56 đa thức còn lại được sinh từ một hash, nên không có gì lớn phải lưu hay gửi đi.</p>
      <p>"Module-SIS" và "Module-LWE" (chương 7) là các bài toán lattice cho những vector như vậy. Độ khó của chúng là một giả định, giống như độ khó của bài toán phân tích thừa số với RSA, và đó cũng là giả định đứng sau ML-KEM và ML-DSA.</p>`))),
      callout("note", t("Why X^N + 1 with N a power of 2: multiplication is cheap (it can use the number-theoretic transform, a fast Fourier transform mod q), and the ring has good algebraic structure. Kyber and Dilithium use the same shape with N = 256.",
        "Vì sao X^N + 1 với N là lũy thừa của 2: phép nhân rẻ (có thể dùng number-theoretic transform, tức biến đổi Fourier nhanh mod q), và vành có cấu trúc đại số tốt. Kyber và Dilithium dùng cùng dạng này với N = 256.")),
      codeRef([
        { file: "src/lattice_zk/ring.py", line: 76, what: t("<code>poly_mul</code>: negacyclic multiplication; <code>mat_vec</code> (line 94)", "<code>poly_mul</code>: phép nhân negacyclic; <code>mat_vec</code> (dòng 94)") },
        { file: "src/lattice_zk/fast_ring.py", what: t("faster multiplication used by default", "phép nhân nhanh hơn, dùng mặc định") },
        { file: "src/lattice_zk/params.py", line: 189, what: t("production degree N = 256 and modulus q = 2^30 − 35", "bậc production N = 256 và mô-đun q = 2^30 − 35") },
      ]),
      takeaway(t("R_q = Z_q[X]/(X^256 + 1): polynomials whose high terms wrap around with a minus sign. Vectors and matrices of them (modules) are the building blocks of every lattice scheme in this project.",
        "R_q = Z_q[X]/(X^256 + 1): các đa thức mà số hạng bậc cao quay vòng với dấu trừ. Vector và ma trận của chúng (module) là viên gạch của mọi lược đồ lattice trong dự án.")),
    );
  },
};
