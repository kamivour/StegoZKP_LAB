// Chapter 9: the BDLOP commitment, live: commit, hiding (fresh r), binding, transparent key.

import { el, html, chapterHeader, idea, takeaway, callout, widget, badge, codeRef, withTerms, buttons, stat, fmtInt, shortHex } from "../lib/ui.js";
import { t } from "../lib/i18n.js";
import * as L from "../lib/lattice.js";
import { sha256, utf8, toHex } from "../lib/hash.js";

export default {
  async render(root) {
    root.append(
      ...chapterHeader(9, t("The BDLOP commitment", "Cam kết BDLOP"),
        withTerms(t("A [[commitment]] is a sealed envelope for a value. [[bdlop|BDLOP]] (Baum, Damgård, Lyubashevsky, Oechsner, Peikert, 2018) builds one from lattices. In this project the holder's credential is a BDLOP commitment, and the proof shows that the holder can open it.",
          "[[commitment|Cam kết]] giống một phong bì dán kín chứa một giá trị. [[bdlop|BDLOP]] (Baum, Damgård, Lyubashevsky, Oechsner, Peikert, 2018) dựng cam kết từ lattice. Trong dự án này, credential của holder là một cam kết BDLOP, và bằng chứng cho thấy holder mở được nó."))),
      idea(t("Idea in one sentence", "Ý chính trong một câu"), t("Multiply a short secret vector r by a public random matrix, and add the message on top: the result looks random (hiding), and no one can find a second short r that gives the same result (binding).",
        "Nhân một vector bí mật ngắn r với một ma trận ngẫu nhiên công khai, rồi cộng thông điệp lên trên: kết quả trông ngẫu nhiên (che giấu), và không ai tìm được một r ngắn thứ hai cho cùng kết quả (ràng buộc).")),
      html(withTerms(t(`<h2>The formula</h2>
      <p>Public key (from a hash, chapter 6): a matrix B<sub>1</sub> = [I | B<sub>1</sub>'] and a row b<sub>2</sub> = [0 | 1 | b<sub>2</sub>'] of ring elements.<br>
      Secret: the message m (a polynomial) and the [[randomness]] r, a vector of 15 polynomials whose coefficients are only −1, 0 or +1.</p>
      <p class="mono" style="font-size:1.05rem">t<sub>1</sub> = B<sub>1</sub>·r &nbsp;&nbsp;&nbsp; t<sub>2</sub> = ⟨b<sub>2</sub>, r⟩ + m</p>
      <ul>
        <li><b>[[hiding|Hiding]]</b>: (t<sub>1</sub>, t<sub>2</sub>) looks like random noise. Telling it apart from random would solve [[mlwe|Module-LWE]].</li>
        <li><b>[[binding|Binding]]</b>: t<sub>1</sub> fixes r. Two short r with the same t<sub>1</sub> give a short solution to [[msis|Module-SIS]].</li>
      </ul>`,
      `<h2>Công thức</h2>
      <p>Khóa công khai (sinh từ hash, chương 6): ma trận B<sub>1</sub> = [I | B<sub>1</sub>'] và hàng b<sub>2</sub> = [0 | 1 | b<sub>2</sub>'] gồm các phần tử của vành.<br>
      Bí mật: thông điệp m (một đa thức) và [[randomness|độ ngẫu nhiên]] r, một vector 15 đa thức có hệ số chỉ là −1, 0 hoặc +1.</p>
      <p class="mono" style="font-size:1.05rem">t<sub>1</sub> = B<sub>1</sub>·r &nbsp;&nbsp;&nbsp; t<sub>2</sub> = ⟨b<sub>2</sub>, r⟩ + m</p>
      <ul>
        <li><b>[[hiding|Che giấu]]</b>: (t<sub>1</sub>, t<sub>2</sub>) trông như nhiễu ngẫu nhiên. Phân biệt được nó với ngẫu nhiên nghĩa là giải được [[mlwe|Module-LWE]].</li>
        <li><b>[[binding|Ràng buộc]]</b>: t<sub>1</sub> cố định r. Hai r ngắn có cùng t<sub>1</sub> cho ra một nghiệm ngắn của [[msis|Module-SIS]].</li>
      </ul>`))),
    );

    let params = L.PARAMS.toy;
    let text = "camera-42 credential";
    let r = L.sampleRandomness(params);
    const out = el("div");
    const draw = () => {
      const t0 = performance.now();
      const payload = utf8(text).slice(0, params.maxPayloadBytes);
      const m = L.encodePayload(params, payload);
      const c = L.commit(params, m, r);
      const bytes = L.commitmentToBytes(params, c);
      const ms = performance.now() - t0;
      const rSample = Array.from(r[0].slice(0, 24)).map((v) => (v > 0 ? "+1" : v < 0 ? "−1" : " 0")).join(" ");
      out.replaceChildren(
        el("div", { class: "grid3" },
          stat(t("Commitment size", "Kích thước cam kết"), `${fmtInt(bytes.length)} B`,
            t(`${params.msisRank + 1} ring elements × ${params.degree} coefficients × ${params.modulusBits} bits`, `${params.msisRank + 1} phần tử vành × ${params.degree} hệ số × ${params.modulusBits} bit`)),
          stat(t("Randomness r", "Độ ngẫu nhiên r"), `${params.width} × ${params.degree}`, t("coefficients in {−1, 0, +1}", "hệ số trong {−1, 0, +1}")),
          stat(t("Time", "Thời gian"), `${ms.toFixed(1)} ms`, t("in your browser", "trong trình duyệt của bạn"))),
        html(`<p class="small">${t("r<sub>0</sub>, first 24 coefficients", "r<sub>0</sub>, 24 hệ số đầu")}: <span class="mono">${rSample} …</span></p>
          <p class="small">${t("t<sub>2</sub>, first 6 coefficients", "t<sub>2</sub>, 6 hệ số đầu")}: <span class="mono">${Array.from(c.t2.slice(0, 6)).join(", ")} …</span></p>
          <p class="small">SHA-256(commitment) = <span class="mono">${shortHex(toHex(sha256(bytes)), 12)}</span></p>`));
    };
    const input = el("input", { type: "text", value: text, size: 30, oninput: () => { text = input.value; draw(); } });
    root.append(widget(el("span", {}, t("Commit in your browser ", "Cam kết ngay trong trình duyệt "), badge("live")),
      el("div", { class: "controls" },
        buttons([{ value: "toy", label: t("Toy (N = 64)", "Đồ chơi (N = 64)") }, { value: "v3", label: "Production v3 (N = 256)" }], "toy", (v) => { params = L.PARAMS[v]; r = L.sampleRandomness(params); draw(); }),
        el("label", {}, t("Message ", "Thông điệp "), input),
        el("button", { class: "btn primary", type: "button", onclick: () => { r = L.sampleRandomness(params); draw(); } }, t("New randomness r", "r ngẫu nhiên mới"))),
      out,
      el("p", { class: "small muted" }, t("Same message, new r: a completely different commitment. That is hiding. Change one letter with the same r: t₂ changes, t₁ does not (t₁ depends only on r).",
        "Cùng thông điệp, r mới: một cam kết hoàn toàn khác. Đó là tính che giấu. Đổi một chữ mà giữ nguyên r: t₂ đổi, t₁ không đổi (t₁ chỉ phụ thuộc r)."))));
    draw();

    const v3 = L.PRODUCTION;
    root.append(
      html(withTerms(t(`<h2>No trusted setup</h2>
      <p>The key B<sub>1</sub>, b<sub>2</sub> is expanded with SHAKE-256 from the [[parameter id]], a hash of the public parameter values. Anyone can recompute it and nobody ever knew a trapdoor. This is a [[transparent setup]]. Groth16, in contrast, needs a ceremony whose secret must be destroyed (chapter 18).</p>
      <p>Production parameter id: <span class="mono">${shortHex(v3.parameterIdHex, 12)}</span>; SHA-256 of the expanded key: <span class="mono">${shortHex(toHex(L.keyDigest(v3)), 12)}</span> (same as <code>kat_v3.json</code>).</p>
      <h2>What the message is</h2>
      <p>In registered mode the commitment is the holder's credential: the message is an identifier, and only the holder knows r. The issuer lists the commitment in the registry. The holder never shows r; it proves it knows r (chapter 10). In in-band mode the envelope carries a fresh commitment together with the proof.</p>`,
      `<h2>Không cần trusted setup</h2>
      <p>Khóa B<sub>1</sub>, b<sub>2</sub> được sinh bằng SHAKE-256 từ [[parameter id]], một hash của các giá trị tham số công khai. Ai cũng tính lại được và không ai từng biết cửa sau (trapdoor). Đây là [[transparent setup]]. Ngược lại, Groth16 cần một nghi thức mà bí mật của nó phải bị hủy (chương 18).</p>
      <p>Parameter id của production: <span class="mono">${shortHex(v3.parameterIdHex, 12)}</span>; SHA-256 của khóa đã sinh: <span class="mono">${shortHex(toHex(L.keyDigest(v3)), 12)}</span> (giống <code>kat_v3.json</code>).</p>
      <h2>Thông điệp là gì</h2>
      <p>Ở chế độ registered, cam kết chính là credential của holder: thông điệp là một định danh, và chỉ holder biết r. Issuer liệt kê cam kết trong registry. Holder không bao giờ đưa ra r; holder chứng minh mình biết r (chương 10). Ở chế độ in-band, envelope mang một cam kết mới cùng với bằng chứng.</p>`))),
      callout("note", withTerms(t("The message slot holds up to 766 bytes in v3 (3 bytes per coefficient, minus a 2-byte length). The basic opening proof says nothing about what the message is; an optional range proof and <code>disclose</code> command can show parts of it.",
        "Chỗ chứa thông điệp ở v3 chứa được tối đa 766 byte (3 byte mỗi hệ số, trừ 2 byte độ dài). Bằng chứng mở cơ bản không nói gì về nội dung thông điệp; một range proof tùy chọn và lệnh <code>disclose</code> có thể cho thấy một phần của nó."))),
      codeRef([
        { file: "src/lattice_zk/bdlop.py", line: 141, what: t("<code>derive_key</code>: B₁' and b₂' from SHAKE-256(domain ‖ parameter id)", "<code>derive_key</code>: B₁' và b₂' từ SHAKE-256(domain ‖ parameter id)") },
        { file: "src/lattice_zk/bdlop.py", line: 155, what: t("<code>sample_randomness</code>: ternary r from 32 bytes of OS entropy", "<code>sample_randomness</code>: r tam phân từ 32 byte entropy của hệ điều hành") },
        { file: "src/lattice_zk/bdlop.py", line: 164, what: t("<code>commit</code>; <code>verify_opening</code> (line 173)", "<code>commit</code>; <code>verify_opening</code> (dòng 173)") },
        { file: "src/lattice_zk/codec.py", line: 36, what: t("<code>encode_payload</code>: bytes to message polynomial", "<code>encode_payload</code>: byte thành đa thức thông điệp") },
        { file: "explainer/js/lib/lattice.js", what: t("the browser port used above", "bản chuyển sang trình duyệt dùng ở trên") },
      ]),
      takeaway(t("BDLOP: t₁ = B₁·r, t₂ = ⟨b₂, r⟩ + m with a short ternary r. Hiding rests on Module-LWE, binding on Module-SIS, and the key comes from a hash, so there is no trusted setup.",
        "BDLOP: t₁ = B₁·r, t₂ = ⟨b₂, r⟩ + m với r tam phân ngắn. Che giấu dựa trên Module-LWE, ràng buộc dựa trên Module-SIS, và khóa sinh từ hash, nên không cần trusted setup.")),
    );
  },
};
