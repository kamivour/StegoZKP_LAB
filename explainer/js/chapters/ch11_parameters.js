// Chapter 11: parameter sets v1/v2/v3, security estimates against the 128-bit line.

import { el, html, chapterHeader, idea, takeaway, callout, widget, badge, codeRef, withTerms, buttons, dataTable, bar, fmtInt } from "../lib/ui.js";
import { t } from "../lib/i18n.js";
import * as L from "../lib/lattice.js";
import data from "../../data/results.js";

const NAMES = ["bdlop-open-128-v1", "bdlop-open-128-v2", "bdlop-open-128-v3"];

// The cheapest M-LWE attack is dual-hybrid, which estimate.py does not model. Numbers from the
// lattice-estimator cross-check (research/bdlop_params/CROSSCHECK.md, core-SVP).
const DUAL_HYBRID = {
  "bdlop-open-128-v1": { classicalBeta: 463, classical: 135, quantumBeta: 465, quantum: 123 },
  "bdlop-open-128-v2": { classicalBeta: 564, classical: 164, quantumBeta: 567, quantum: 150 },
  "bdlop-open-128-v3": { classicalBeta: 564, classical: 164, quantumBeta: 567, quantum: 150 },
};

export default {
  async render(root) {
    const est = data.estimates;
    const v3 = L.PRODUCTION;
    const cases = Object.values(data.v3.cases);
    const ran = cases.filter((c) => !c.skipped), verified = ran.filter((c) => c.verified).length;
    root.append(
      ...chapterHeader(11, t("Choosing the parameters", "Chọn tham số"),
        withTerms(t("A [[parameter set]] fixes every number: ring degree N, modulus q, matrix sizes, challenge weight, mask size. Each choice trades size and speed against security. The [[lattice estimator]] turns the numbers into [[security bits]].",
          "Một [[parameter set|bộ tham số]] cố định mọi con số: bậc vành N, mô-đun q, kích thước ma trận, trọng số thử thách, kích thước mặt nạ. Mỗi lựa chọn đánh đổi kích thước và tốc độ lấy độ an toàn. [[lattice estimator]] biến các con số thành [[security bits|số bit an toàn]]."))),
      idea(t("Idea in one sentence", "Ý chính trong một câu"), t("Make the matrices bigger and the attacks need a larger BKZ block size β; bits of security are roughly 0.292·β (classical) and 0.265·β (quantum).",
        "Ma trận lớn hơn thì tấn công cần kích thước khối BKZ β lớn hơn; số bit an toàn xấp xỉ 0,292·β (cổ điển) và 0,265·β (lượng tử).")),
      html(withTerms(t(`<h2>What each knob does</h2>
      <ul>
        <li><b>N = 256, q ≈ 2<sup>30</sup></b>: ring size and modulus. Bigger q makes room for the mask, but makes the lattice problems easier.</li>
        <li><b>n (MSIS rank)</b>: rows of B<sub>1</sub>. More rows = harder to find a second opening = stronger binding.</li>
        <li><b>λ (MLWE rank)</b>: extra columns of randomness. More = commitment looks more random = stronger hiding.</li>
        <li><b>κ = 60</b>: ±1 entries in the challenge. Sets the 2<sup>257</sup> challenge space.</li>
        <li><b>γ = 2<sup>17</sup></b>: mask size. Bigger γ = fewer aborts, larger proof, weaker binding.</li>
      </ul>`,
      `<h2>Mỗi núm vặn làm gì</h2>
      <ul>
        <li><b>N = 256, q ≈ 2<sup>30</sup></b>: kích thước vành và mô-đun. q lớn hơn thì có chỗ cho mặt nạ, nhưng làm bài toán lattice dễ hơn.</li>
        <li><b>n (hạng MSIS)</b>: số hàng của B<sub>1</sub>. Nhiều hàng hơn = khó tìm cách mở thứ hai hơn = ràng buộc mạnh hơn.</li>
        <li><b>λ (hạng MLWE)</b>: số cột ngẫu nhiên thêm. Nhiều hơn = cam kết trông ngẫu nhiên hơn = che giấu mạnh hơn.</li>
        <li><b>κ = 60</b>: số phần tử ±1 trong thử thách. Quyết định không gian thử thách 2<sup>257</sup>.</li>
        <li><b>γ = 2<sup>17</sup></b>: kích thước mặt nạ. γ lớn hơn = ít lần hủy hơn, bằng chứng lớn hơn, ràng buộc yếu hơn.</li>
      </ul>`))),
    );

    const rows = NAMES.map((name) => {
      const e = est[name]; const p = L.PARAMS[name.slice(-2)]; const dh = DUAL_HYBRID[name];
      return [name.replace("bdlop-open-128-", ""), `n=${p.msisRank}, λ=${p.mlweRank}`, fmtInt(e.sizes_bytes.commitment), fmtInt(e.sizes_bytes.proof),
        `β ${e.msis_binding.block_size} · ${e.msis_binding.quantum_bits}`, `β ${dh.quantumBeta} · ${dh.quantum}`,
        `β ${e.mlwe_hiding.primal_block_size} · ${e.mlwe_hiding.primal_quantum_bits}`,
        (1 / e.acceptance_probability).toFixed(2)];
    });
    root.append(widget(el("span", {}, t("The three production candidates ", "Ba ứng viên production "), badge("real")),
      dataTable([t("Set", "Bộ"), t("Ranks", "Hạng"), t("Commitment (B)", "Cam kết (B)"), t("Proof (B)", "Bằng chứng (B)"),
        t("Binding: β · quantum bits", "Ràng buộc: β · bit lượng tử"), t("Hiding, dual-hybrid (cheapest): β · quantum bits", "Che giấu, dual-hybrid (rẻ nhất): β · bit lượng tử"),
        t("Hiding, primal: β · quantum bits", "Che giấu, primal: β · bit lượng tử"), t("Tries", "Lần thử")], rows, { num: [2, 3, 7], hl: (r) => r[0] === "v3" }),
      el("p", { class: "small muted" }, t("Sources: research/bdlop_params/*.estimate.json (binding, primal hiding) and the lattice-estimator cross-check in research/bdlop_params/CROSSCHECK.md (dual-hybrid), core-SVP model. The security level is the cheapest attack, so hiding counts the dual-hybrid column. v3 is production.",
        "Nguồn: research/bdlop_params/*.estimate.json (ràng buộc, che giấu primal) và kiểm tra chéo bằng lattice-estimator trong research/bdlop_params/CROSSCHECK.md (dual-hybrid), mô hình core-SVP. Mức an toàn là tấn công rẻ nhất, nên che giấu tính theo cột dual-hybrid. v3 là production."))));

    let kind = "quantum";
    const meters = el("div");
    const draw = () => {
      const max = 200, line = 128 / max;
      meters.replaceChildren(...NAMES.flatMap((name) => {
        const e = est[name], dh = DUAL_HYBRID[name];
        const b = kind === "quantum" ? e.msis_binding.quantum_bits : e.msis_binding.classical_bits;
        const h = kind === "quantum" ? dh.quantum : dh.classical;
        const short = name.slice(-2);
        const bits = t("bits", "bit");
        return [
          el("div", { class: "small" }, t(`${short} binding (MSIS)`, `${short} ràng buộc (MSIS)`)), bar(b / max, { kind: b < 128 ? "bad" : "good", label: `${b} ${bits}`, mark: line }),
          el("div", { class: "small" }, t(`${short} hiding (MLWE, dual-hybrid)`, `${short} che giấu (MLWE, dual-hybrid)`)), bar(h / max, { kind: h < 128 ? "bad" : "good", label: `${h} ${bits}`, mark: line }),
        ];
      }));
    };
    root.append(widget(el("span", {}, t("Against the 128-bit line ", "So với mốc 128 bit "), badge("real")),
      buttons([{ value: "quantum", label: t("Quantum (0.265 β)", "Lượng tử (0,265 β)") }, { value: "classical", label: t("Classical (0.292 β)", "Cổ điển (0,292 β)") }], kind, (v) => { kind = v; draw(); }),
      meters,
      el("p", { class: "small muted" }, t("The mark is 128 bits. Red bars miss it: v1 hiding and v1/v2 binding fall below 128 quantum bits. v3 clears both.",
        "Vạch mốc là 128 bit. Thanh đỏ là chưa đạt: che giấu của v1 và ràng buộc của v1/v2 dưới 128 bit lượng tử. v3 vượt cả hai."))));
    draw();

    root.append(
      callout("note", withTerms(t(`The video results were first made with <b>v1</b> (7,589-byte registered envelope). The full sweep was then repeated with v3 (8,741 bytes registered, 16,421 in-band): ${verified} of ${ran.length} cases verified, and ${cases.length - ran.length} did not fit its video and was not run. All result tables on this site come from the v3 sweep; the v1 numbers are no longer quoted, except the CNN detector (chapter 17), which needs a GPU the v3 host lacks.`,
        `Kết quả video ban đầu được tạo với <b>v1</b> (envelope registered 7 589 byte). Sau đó toàn bộ đợt chạy được lặp lại với v3 (registered 8 741 byte, in-band 16 421 byte): ${verified} / ${ran.length} trường hợp xác minh thành công, và ${cases.length - ran.length} trường hợp không vừa video nên không chạy. Mọi bảng kết quả trên trang này lấy từ đợt chạy v3; số v1 không còn được trích, trừ bộ phát hiện CNN (chương 17), vốn cần GPU mà máy v3 không có.`))),
      html(withTerms(t(`<h2>How the estimate works</h2>
      <p>The estimator finds the cheapest known attack: turn the problem into a lattice, then run BKZ with block size β until it finds a short enough vector. The [[core-svp|core-SVP]] model charges 2<sup>0.292β</sup> classical or 2<sup>0.265β</sup> quantum operations for one SVP call in dimension β, and ignores everything else. That is deliberately pessimistic for the defender.</p>
      <p>For hiding there are two attack families. The primal attack (uSVP) needs β = 580. The dual-hybrid attack guesses part of the secret and needs only β = 567, so it sets the level: about 2<sup>150</sup> quantum. Both are far above 128.</p>
      <p>The [[parameter id]] is SHA3-256 of a domain string plus all these numbers in fixed-width form. Change one number and the id, the key and every known-answer test change.</p>`,
      `<h2>Cách ước lượng hoạt động</h2>
      <p>Estimator tìm tấn công rẻ nhất đã biết: biến bài toán thành một lattice, rồi chạy BKZ với kích thước khối β cho đến khi tìm được vector đủ ngắn. Mô hình [[core-svp|core-SVP]] tính 2<sup>0,292β</sup> phép tính cổ điển hoặc 2<sup>0,265β</sup> phép tính lượng tử cho một lần gọi SVP trong số chiều β, và bỏ qua mọi thứ khác. Cách tính này cố ý bi quan cho phía phòng thủ.</p>
      <p>Với tính che giấu có hai họ tấn công. Tấn công primal (uSVP) cần β = 580. Tấn công dual-hybrid đoán một phần bí mật và chỉ cần β = 567, nên nó quyết định mức an toàn: khoảng 2<sup>150</sup> lượng tử. Cả hai đều cao hơn 128 rất nhiều.</p>
      <p>[[parameter id|Parameter id]] là SHA3-256 của một chuỗi domain cộng tất cả các con số này ở dạng độ dài cố định. Đổi một con số thì id, khóa và mọi known-answer test đều đổi.</p>`))),
      codeRef([
        { file: "src/lattice_zk/params.py", line: 189, what: t("<code>BDLOP_OPEN_128_V3</code>; v1 line 156, v2 line 173, alias line 200, TOY line 203", "<code>BDLOP_OPEN_128_V3</code>; v1 dòng 156, v2 dòng 173, alias dòng 200, TOY dòng 203") },
        { file: "research/bdlop_params/", what: t("estimator scripts, <code>*.estimate.json</code>, <code>kat_v*.json</code>", "script estimator, <code>*.estimate.json</code>, <code>kat_v*.json</code>") },
        { file: "research/bdlop_params/CROSSCHECK.md", what: t("lattice-estimator cross-check, including the dual-hybrid attack", "kiểm tra chéo bằng lattice-estimator, gồm cả tấn công dual-hybrid") },
        { file: "src/runtest/test_latticezk_kat.py", what: t("checks parameter ids, key digests and proofs against the KAT files", "kiểm tra parameter id, digest khóa và bằng chứng với các file KAT") },
      ]),
      takeaway(t(`v3 (N = 256, q = 2^30 − 35, n = λ = 7) gives about 156 quantum bits for binding and 150 for hiding (cheapest attack, dual-hybrid), with a ${fmtInt(v3.commitmentBytes)}-byte commitment and an ${fmtInt(v3.proofBytes)}-byte proof. The video sweep has been repeated with v3.`,
        `v3 (N = 256, q = 2^30 − 35, n = λ = 7) cho khoảng 156 bit lượng tử cho ràng buộc và 150 cho che giấu (tấn công rẻ nhất, dual-hybrid), với cam kết ${fmtInt(v3.commitmentBytes)} byte và bằng chứng ${fmtInt(v3.proofBytes)} byte. Đợt chạy video đã được lặp lại với v3.`)),
    );
  },
};
