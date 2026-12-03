// Chapter 13: signed relation registry, envelope layouts (ZKLB/ZKLR), verifier pins.

import { el, html, chapterHeader, idea, takeaway, callout, widget, badge, codeRef, withTerms, buttons, dataTable, bar, fmtInt } from "../lib/ui.js";
import { t } from "../lib/i18n.js";
import * as L from "../lib/lattice.js";
import data from "../../data/results.js";

export default {
  async render(root) {
    const v3 = L.PRODUCTION;
    root.append(
      ...chapterHeader(13, t("Registry and envelopes", "Registry và envelope"),
        withTerms(t("The verifier must know <em>which</em> proof to accept: which relation, which parameters, which credential. An issuer publishes that list as a [[registry]] signed with [[ml-dsa|ML-DSA-65]], a post-quantum signature. The proof travels inside the video as an [[envelope]].",
          "Người xác minh phải biết chấp nhận bằng chứng <em>nào</em>: relation nào, tham số nào, credential nào. Issuer công bố danh sách đó dưới dạng một [[registry]] ký bằng [[ml-dsa|ML-DSA-65]], một chữ ký hậu lượng tử. Bằng chứng nằm trong video dưới dạng một [[envelope]]."))),
      idea(t("Idea in one sentence", "Ý chính trong một câu"), t("The issuer signs a short list of allowed relations; the verifier pins one entry from it, and only proofs for that exact entry pass.",
        "Issuer ký một danh sách ngắn các relation được phép; người xác minh pin một mục trong đó, và chỉ bằng chứng cho đúng mục đó mới qua.")),
      html(withTerms(t(`<h2>The signed registry</h2>
      <p>Each record describes one relation: the proof suite, the hash of the parameter set, the verifier key hash and the policy hash. Its [[relation id]] is SHA-256 of a domain label and the record as canonical JSON (sorted keys, no spaces). The registry adds an [[epoch]] number and the signer's id, and the issuer signs it all.</p>
      <p>The verifier turns a registry it trusts into [[verifier pins]]: relation id, parameter id, registry root, epoch, codec policy and carrier profile. Pins are fixed before the video is opened. A wrong pin is a configuration error (an exception), not a bad video.</p>`,
      `<h2>Registry đã ký</h2>
      <p>Mỗi bản ghi mô tả một relation: bộ bằng chứng, hash của bộ tham số, hash khóa của người xác minh và hash của chính sách. [[relation id]] của nó là SHA-256 của một nhãn domain và bản ghi dưới dạng JSON chuẩn hóa (khóa sắp xếp, không có khoảng trắng). Registry thêm một số [[epoch]] và id của người ký, và issuer ký toàn bộ.</p>
      <p>Người xác minh biến một registry mình tin cậy thành [[verifier pins|các giá trị pin]]: relation id, parameter id, gốc registry, epoch, chính sách codec và carrier profile. Các pin được cố định trước khi mở video. Pin sai là lỗi cấu hình (một exception), không phải video xấu.</p>`))),
    );

    const ml = data.ml_dsa;
    root.append(el("div", { class: "grid3" },
      el("div", { class: "card", style: { margin: 0 } }, html(`<h3>ML-DSA-65</h3><p class="small">${t(
        `FIPS 204, the NIST lattice signature (was Dilithium).<br>Signature ${fmtInt(ml.ml_dsa_65.signature_bytes)} B, public key ${fmtInt(ml.ml_dsa_65.public_key_bytes)} B.<br>Sign ${ml.ml_dsa_65.sign.median_ms.toFixed(1)} ms, verify ${ml.ml_dsa_65.verify.median_ms.toFixed(2)} ms (median).`,
        `FIPS 204, chữ ký lattice của NIST (trước gọi là Dilithium).<br>Chữ ký ${fmtInt(ml.ml_dsa_65.signature_bytes)} B, khóa công khai ${fmtInt(ml.ml_dsa_65.public_key_bytes)} B.<br>Ký ${ml.ml_dsa_65.sign.median_ms.toFixed(1).replace(".", ",")} ms, xác minh ${ml.ml_dsa_65.verify.median_ms.toFixed(2).replace(".", ",")} ms (trung vị).`)}</p>`)),
      el("div", { class: "card", style: { margin: 0 } }, html(t("<h3>Who signs what</h3><p class=\"small\">The registry, the credentials and the offline epoch beacons are signed. The video proof itself is <b>not</b> a signature: it is a zero-knowledge proof.</p>",
        "<h3>Ai ký cái gì</h3><p class=\"small\">Registry, các credential và các epoch beacon ngoại tuyến được ký. Bản thân bằng chứng trong video <b>không</b> phải chữ ký: nó là một bằng chứng không tiết lộ tri thức.</p>"))),
      el("div", { class: "card", style: { margin: 0 } }, html(t("<h3>Why sign at all</h3><p class=\"small\">Without the signature anyone could add a relation with their own parameters, for example a toy set with a tiny challenge space, and have it accepted.</p>",
        "<h3>Vì sao phải ký</h3><p class=\"small\">Không có chữ ký thì ai cũng có thể thêm một relation với tham số của riêng mình, ví dụ một bộ đồ chơi có không gian thử thách rất nhỏ, và được chấp nhận.</p>")))));

    // ------------------------------------------- envelope layouts
    const layouts = {
      registered: [[t("magic \"ZKLR\"", "magic \"ZKLR\""), 4], [t("version", "phiên bản"), 1], ["parameter id", 32], [t("session challenge", "thử thách của phiên"), 32], [t("proof π", "bằng chứng π"), v3.proofBytes]],
      inband: [[t("magic \"ZKLB\"", "magic \"ZKLB\""), 4], [t("version", "phiên bản"), 1], ["parameter id", 32], [t("session challenge", "thử thách của phiên"), 32], [t("commitment t", "cam kết t"), v3.commitmentBytes], [t("proof π", "bằng chứng π"), v3.proofBytes]],
    };
    let mode = "registered";
    const out = el("div");
    const draw = () => {
      const parts = layouts[mode];
      const total = parts.reduce((a, [, n]) => a + n, 0);
      out.replaceChildren(
        ...parts.map(([name, n]) => el("div", {}, el("div", { class: "small" }, `${name}: ${fmtInt(n)} B`), bar(n / total, { label: `${t(((n / total) * 100).toFixed(1), ((n / total) * 100).toFixed(1).replace(".", ","))} %` }))),
        html(`<p class="small">${t(`<b>Total ${fmtInt(total)} bytes</b> = ${Math.ceil(total / 1250)} chunks of up to 1,250 bytes, each with a 23-byte ZKBC header (chapter 3).`,
          `<b>Tổng ${fmtInt(total)} byte</b> = ${Math.ceil(total / 1250)} chunk, mỗi chunk tối đa 1 250 byte và có một header ZKBC 23 byte (chương 3).`)}</p>`));
    };
    root.append(widget(el("span", {}, t("Envelope layout, production v3 ", "Bố cục envelope, production v3 "), badge("live")),
      buttons([{ value: "registered", label: "Registered (ZKLR)" }, { value: "inband", label: "In-band (ZKLB)" }], mode, (v) => { mode = v; draw(); }),
      out));
    draw();

    root.append(
      dataTable([t("Mode", "Chế độ"), t("Where the commitment is", "Cam kết nằm ở đâu"), t("Who can produce a valid video", "Ai tạo được video hợp lệ"), t("v3 envelope", "Envelope v3")], [
        [el("b", {}, "Registered"), t("in the registry (the holder's credential)", "trong registry (credential của holder)"), t("only the holder of r for that credential", "chỉ người giữ r của credential đó"), t("8,741 B", "8 741 B")],
        [el("b", {}, "In-band"), t("in the envelope, fresh each time", "trong envelope, mới mỗi lần"), t("anyone with a valid session; proves the video is bound, not who made it", "bất kỳ ai có phiên hợp lệ; chứng minh video được ràng buộc, không chứng minh ai làm ra nó"), t("16,421 B", "16 421 B")],
      ]),
      callout("note", withTerms(t("In-band mode proves that the proof is tied to this video and session, but the commitment is new each time, so it says nothing about identity unless a [[credential]] is linked separately (the <code>linkage</code> and <code>equality_proof</code> modules). Registered mode is the one that answers \"was this made by an authorised holder?\".",
        "Chế độ in-band chứng minh rằng bằng chứng gắn với video và phiên này, nhưng cam kết mới mỗi lần, nên nó không nói gì về danh tính trừ khi một [[credential]] được liên kết riêng (các module <code>linkage</code> và <code>equality_proof</code>). Chế độ registered mới là chế độ trả lời câu hỏi \"video này có phải do một holder được cấp quyền làm ra không?\"."))),
      codeRef([
        { file: "src/registry/zkp_registry.py", line: 57, what: t("<code>RelationRecord</code> and <code>relation_id</code>; <code>SignedZkpRelationRegistry</code> (line 105)", "<code>RelationRecord</code> và <code>relation_id</code>; <code>SignedZkpRelationRegistry</code> (dòng 105)") },
        { file: "src/lattice_zk/video_pipeline.py", line: 297, what: t("<code>pins_from_registry</code>; <code>relation_id</code> (line 288)", "<code>pins_from_registry</code>; <code>relation_id</code> (dòng 288)") },
        { file: "src/lattice_zk/video_proof.py", line: 289, what: t("<code>encode_envelope</code>; <code>create_registered_envelope</code> (line 440)", "<code>encode_envelope</code>; <code>create_registered_envelope</code> (dòng 440)") },
        { file: "src/registry/lattice_pq.py", line: 357, what: t("ML-DSA-65 <code>sign</code> / <code>verify</code> (line 365)", "ML-DSA-65 <code>sign</code> / <code>verify</code> (dòng 365)") },
      ]),
      takeaway(t("An ML-DSA-signed registry lists allowed relations; the verifier pins one. The envelope is 8,741 bytes (registered: proof only) or 16,421 bytes (in-band: commitment plus proof) in v3.",
        "Một registry ký bằng ML-DSA liệt kê các relation được phép; người xác minh pin một relation. Ở v3, envelope dài 8 741 byte (registered: chỉ bằng chứng) hoặc 16 421 byte (in-band: cam kết cộng bằng chứng).")),
    );
  },
};
