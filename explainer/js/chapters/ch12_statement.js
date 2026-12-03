// Chapter 12: the 274-byte video statement; change one field and the proof fails.

import { el, html, chapterHeader, idea, takeaway, callout, widget, badge, codeRef, withTerms, dataTable, shortHex, select } from "../lib/ui.js";
import { t } from "../lib/i18n.js";
import * as L from "../lib/lattice.js";
import { sha256, sha3_256, utf8, toHex, fromHex, concat, beUint } from "../lib/hash.js";

// Field order and width as in VideoStatement.to_bytes (video_proof.py).
const FIELDS = [
  ["version", 2, () => t("statement format version (1)", "phiên bản định dạng statement (1)")],
  ["relation_id", 32, () => t("which relation: parameters, carrier profile, mode, credential", "quan hệ nào: tham số, carrier profile, chế độ, credential")],
  ["parameter_id", 32, () => t("which lattice parameter set", "bộ tham số lattice nào")],
  ["registry_root", 32, () => t("hash of the signed registry the verifier trusts", "hash của registry đã ký mà người xác minh tin cậy")],
  ["registry_epoch", 8, () => t("registry version number", "số phiên bản của registry")],
  ["session_challenge", 32, () => t("the verifier's one-use random challenge", "thử thách ngẫu nhiên dùng một lần của người xác minh")],
  ["codec_policy_id", 32, () => t("which codec rules (all-intra, GOP policy)", "quy tắc codec nào (all-intra, chính sách GOP)")],
  ["carrier_profile_id", 32, () => t("which carrier rule and chunk size", "quy tắc carrier và kích thước chunk nào")],
  ["carrier_count", 8, () => t("how many carriers the envelope uses", "envelope dùng bao nhiêu carrier")],
  ["positions_hash", 32, () => t("hash of the exact carrier positions", "hash của đúng các vị trí carrier")],
  ["video_commitment", 32, () => t("hash of the canonical video digest", "hash của digest chuẩn hóa của video")],
];
const STATEMENT_DOMAIN = utf8("zkstego/lattice-zk/video-statement/v1\0");

export default {
  async render(root) {
    root.append(
      ...chapterHeader(12, t("The statement: what the proof is about", "Statement: bằng chứng nói về điều gì"),
        withTerms(t("A proof on its own only says \"I know r\". The [[statement]] says <em>for what</em>: this video, these carriers, this session, this registry. It is hashed into the Fiat–Shamir challenge, so the proof is valid for exactly one statement.",
          "Tự bản thân bằng chứng chỉ nói \"tôi biết r\". [[statement]] nói <em>cho cái gì</em>: video này, các carrier này, phiên này, registry này. Statement được hash vào thử thách Fiat–Shamir, nên bằng chứng chỉ hợp lệ cho đúng một statement."))),
      idea(t("Idea in one sentence", "Ý chính trong một câu"), t("Pack every fact the verifier cares about into 274 fixed bytes, feed them into the challenge hash, and any change to the video, carriers or session makes the proof fail.",
        "Gói mọi dữ kiện người xác minh quan tâm vào 274 byte cố định, đưa vào hash của thử thách, thì mọi thay đổi ở video, carrier hay phiên đều làm bằng chứng thất bại.")),
      dataTable([t("Field", "Trường"), "Bytes", t("Meaning", "Ý nghĩa")], FIELDS.map(([n, w, m]) => [el("code", {}, n), w, m()]), { num: [1] }),
      el("p", { class: "small muted" }, t("Total 2 + 8 × 32 + 2 × 8 = 274 bytes. Integers are big-endian. The verifier builds every field itself, from its pins and from the stego video; nothing is taken from the envelope on trust.",
        "Tổng 2 + 8 × 32 + 2 × 8 = 274 byte. Số nguyên ở dạng big-endian. Người xác minh tự dựng mọi trường, từ các giá trị pin của mình và từ video stego; không có gì được lấy từ envelope mà tin ngay.")),
    );

    // Build a sample statement from labelled stand-in digests.
    const digest = (label) => sha256(utf8(label));
    const base = {
      version: beUint(1, 2), relation_id: digest("relation"), parameter_id: fromHex(L.PRODUCTION.parameterIdHex),
      registry_root: digest("registry"), registry_epoch: beUint(3, 8), session_challenge: digest("session-1"),
      codec_policy_id: digest("codec"), carrier_profile_id: digest("profile"), carrier_count: beUint(61304, 8),
      positions_hash: digest("positions"), video_commitment: digest("video"),
    };
    const encode = (s) => concat(...FIELDS.map(([n]) => s[n]));

    const params = L.PRODUCTION;
    const r = L.sampleRandomness(params);
    const commitment = L.commit(params, L.encodePayload(params, utf8("credential")), r);
    let proof = null;
    const out = el("div");
    let changed = "none";
    const mutate = (name) => {
      const s = { ...base };
      if (name !== "none") { const b = s[name].slice(); b[b.length - 1] ^= 1; s[name] = b; }
      return s;
    };
    const draw = () => {
      if (!proof) return;
      const s = mutate(changed);
      const bytes = encode(s);
      const t0 = performance.now();
      const res = L.verify(params, bytes, commitment, proof);
      const ms = performance.now() - t0;
      const sid = sha3_256(concat(STATEMENT_DOMAIN, bytes));
      const what = changed === "none" ? t("Unchanged statement", "Statement không đổi") : t(`Last bit of <code>${changed}</code> flipped`, `Đã lật bit cuối của <code>${changed}</code>`);
      out.replaceChildren(
        html(`<p class="small">${t(`Statement: ${bytes.length} bytes, statement id`, `Statement: ${bytes.length} byte, statement id`)} <span class="mono">${shortHex(toHex(sid), 10)}</span>.</p>`),
        el("div", { class: `callout ${res.valid ? "good" : "bad"}` }, html(`<b>${what}:</b> ${res.valid ? t("proof valid ✓", "bằng chứng hợp lệ ✓") : t("proof rejected ✗", "bằng chứng bị từ chối ✗")} (${res.reason}, ${ms.toFixed(0)} ms)`)));
    };
    const picker = select([{ value: "none", label: t("nothing (original)", "không gì (bản gốc)") }, ...FIELDS.map(([n]) => ({ value: n, label: n }))], changed, (v) => { changed = v; draw(); });
    const status = el("p", { class: "small muted" }, t("Proving once with v3…", "Đang tạo bằng chứng một lần với v3…"));
    root.append(widget(el("span", {}, t("Change one field, verify again ", "Đổi một trường, xác minh lại "), badge("live")),
      el("div", { class: "controls" }, el("label", {}, t("Flip one bit in ", "Lật một bit trong "), picker)),
      status, out,
      el("p", { class: "small muted" }, t("Field values are stand-ins (hashes of labels), but the layout, the v3 proof and the verification are real. Each field is covered by the challenge hash, so every change fails.",
        "Giá trị các trường là giá trị thế chỗ (hash của nhãn), nhưng bố cục, bằng chứng v3 và phép xác minh là thật. Mỗi trường đều nằm trong hash của thử thách, nên mọi thay đổi đều thất bại."))));
    setTimeout(() => {
      const p = L.prove(params, encode(base), commitment, r);
      proof = p.proof;
      status.textContent = t(`Proof made for the original statement (${p.attempts} tries, ${proof.length} bytes). Now pick a field.`,
        `Đã tạo bằng chứng cho statement gốc (${p.attempts} lần thử, ${proof.length} byte). Giờ hãy chọn một trường.`);
      draw();
    }, 30);

    root.append(
      html(withTerms(t(`<h2>Where the fields come from</h2>
      <ul>
        <li><b>From the video</b>: <code>positions_hash</code> and <code>carrier_count</code> come from blind extraction (chapter 3). <code>video_commitment</code> hashes the [[canonical digest]]: the video with every carrier bit set to a fixed value, so it is the same before and after embedding.</li>
        <li><b>From the verifier's pins</b>: relation, parameter, registry root and epoch, codec policy, carrier profile (chapter 13).</li>
        <li><b>From the session</b>: the 32-byte challenge the verifier issued (chapter 14).</li>
      </ul>
      <h2>[[domain separation|Domain separation]]</h2>
      <p>Every hash in the system starts with a fixed label, such as <code>zkstego/lattice-zk/video-statement/v1\\0</code>. A hash made for one purpose can then never be mistaken for a hash made for another. The ids hash canonical bytes, never file names or class names, so moving code does not change them.</p>`,
      `<h2>Các trường lấy từ đâu</h2>
      <ul>
        <li><b>Từ video</b>: <code>positions_hash</code> và <code>carrier_count</code> lấy từ trích xuất mù (chương 3). <code>video_commitment</code> hash [[canonical digest|digest chuẩn hóa]]: video với mọi bit carrier đặt về một giá trị cố định, nên nó giống nhau trước và sau khi nhúng.</li>
        <li><b>Từ các giá trị pin của người xác minh</b>: relation, parameter, gốc và epoch của registry, chính sách codec, carrier profile (chương 13).</li>
        <li><b>Từ phiên</b>: thử thách 32 byte mà người xác minh đã cấp (chương 14).</li>
      </ul>
      <h2>[[domain separation|Phân tách domain]]</h2>
      <p>Mọi hash trong hệ thống đều bắt đầu bằng một nhãn cố định, ví dụ <code>zkstego/lattice-zk/video-statement/v1\\0</code>. Nhờ vậy một hash làm cho mục đích này không bao giờ bị nhầm với hash làm cho mục đích khác. Các id hash các byte chuẩn hóa, không bao giờ hash tên file hay tên class, nên di chuyển code không làm đổi id.</p>`))),
      callout("note", withTerms(t("Re-encoding the video changes the [[positions hash]] and the [[video commitment]], so the proof fails. That is the point of a fragile proof. The separate robust mode (<code>src/robust/</code>) trades this for survival under transcoding.",
        "Mã hóa lại video làm đổi [[positions hash]] và [[video commitment]], nên bằng chứng thất bại. Đó chính là mục đích của một bằng chứng dễ vỡ (fragile). Chế độ robust riêng (<code>src/robust/</code>) đánh đổi điều này để sống sót qua chuyển mã."))),
      codeRef([
        { file: "src/lattice_zk/video_proof.py", line: 111, what: t("<code>VideoStatement</code> and <code>to_bytes</code>", "<code>VideoStatement</code> và <code>to_bytes</code>") },
        { file: "src/lattice_zk/video_proof.py", line: 271, what: t("<code>build_statement</code>; <code>video_commitment</code> (line 240)", "<code>build_statement</code>; <code>video_commitment</code> (dòng 240)") },
        { file: "src/transport/video_canonicalization.py", line: 193, what: "<code>canonical_video_sha256</code>" },
      ]),
      takeaway(t("The statement is 274 bytes: ids of the relation, parameters, registry, codec and carrier profile, the session challenge, and hashes of the carrier positions and the video. Change any of it and the proof fails.",
        "Statement dài 274 byte: id của relation, tham số, registry, codec và carrier profile, thử thách của phiên, và hash của vị trí carrier và của video. Đổi bất cứ phần nào thì bằng chứng thất bại.")),
    );
  },
};
