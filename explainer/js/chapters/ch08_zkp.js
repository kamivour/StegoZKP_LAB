// Chapter 8: the proof the system actually runs, step by step, live on bdlop-open-128-v3:
// payload -> m -> r -> t -> statement -> y, w -> c -> z -> abort -> proof -> envelope, then
// the verifier's steps. Ends with why this small proof and a module lattice were chosen.

import { el, html, chapterHeader, idea, takeaway, callout, widget, badge, codeRef, withTerms, flow, stat, dataTable, fmtInt, shortHex } from "../lib/ui.js";
import { t } from "../lib/i18n.js";
import * as L from "../lib/lattice.js";
import { sha256, utf8, toHex, concat, beUint } from "../lib/hash.js";
import data from "../../data/results.js";

// Median proof timings of the v3 crypto benchmark, for the text below.
const PROVE_MS = Math.round(data.crypto_v3.timings_ms.prove.median), VERIFY_MS = Math.round(data.crypto_v3.timings_ms.verify.median);
const secs = (ms) => { const s = (ms / 1000).toFixed(2); return t(s, s.replace(".", ",")); };

const later = () => new Promise((resolve) => setTimeout(resolve, 20));
const nums = (values, count = 6) => `[${Array.from(values).slice(0, count).map((v) => fmtInt(v)).join(", ")}, …]`;
const mono = (text) => `<span class="mono">${text}</span>`;

// Same field order as VideoStatement.to_bytes (video_proof.py); the digests are labelled stand-ins.
function standInStatement(params, session) {
  const digest = (label) => sha256(utf8(label));
  return concat(beUint(1, 2), digest("relation"), params.parameterId, digest("registry"), beUint(3, 8),
    session, digest("codec"), digest("profile"), beUint(61304, 8), digest("positions"), digest("video"));
}

// Everything the steps display, computed with the real v3 parameters.
function run(params, payloadText) {
  const q = params.modulus, N = params.degree;
  const s = { payload: utf8(payloadText) };
  s.m = L.encodePayload(params, s.payload);
  s.r = L.sampleRandomness(params);
  s.key = L.deriveKey(params);
  s.keyDigest = toHex(L.keyDigest(params));
  s.commitment = L.commit(params, s.m, s.r);
  s.tBytes = L.commitmentToBytes(params, s.commitment);
  s.session = L.randomBytes(32);
  s.x = standInStatement(params, s.session);
  s.attempts = [];
  let t0 = performance.now();
  const p = L.prove(params, s.x, s.commitment, s.r, { onAttempt: (a) => s.attempts.push(a) });
  s.proveMs = performance.now() - t0;
  Object.assign(s, { proof: p.proof, c: p.challenge, z: p.z, w: p.w });
  s.cr0 = L.sparseMul(s.c, s.r[0]);
  s.y0 = Array.from(s.z[0], (v, j) => v - s.cr0[j]);
  s.maxShift = s.r.reduce((m, row) => L.sparseMul(s.c, row).reduce((mm, v) => Math.max(mm, Math.abs(v)), m), 0);
  s.maxZ = s.z.reduce((m, row) => row.reduce((mm, v) => Math.max(mm, Math.abs(v)), m), 0);
  s.envelope = concat(utf8("ZKLR"), new Uint8Array([1]), params.parameterId, s.session, s.proof);

  // Verifier side, spelled out (L.verify does the same in one call).
  t0 = performance.now();
  const seed = s.proof.subarray(0, L.CHALLENGE_SEED_BYTES);
  const shifted = L.unpackUints(s.proof.subarray(L.CHALLENGE_SEED_BYTES), params.width * N, params.responseBits, 2 * params.responseBound + 1);
  const zV = Array.from({ length: params.width }, (_, i) => Int32Array.from(shifted.slice(i * N, (i + 1) * N), (v) => v - params.responseBound));
  const cV = L.challengePoly(seed, N, params.challengeWeight);
  s.wPrime = L.applyB1(params, zV.map((row) => L.reduce(row, q))).map((row, i) => {
    const ct = L.sparseMul(cV, s.commitment.t1[i]);
    return Int32Array.from(row, (v, j) => L.mod(v - ct[j], q));
  });
  s.wMatches = s.wPrime.every((row, i) => row.every((v, j) => v === s.w[i][j]));
  s.verdict = L.verify(params, s.x, s.commitment, s.proof);
  s.verifyMs = performance.now() - t0;
  return s;
}

export default {
  async render(root, { go }) {
    const P = L.PRODUCTION;
    const base = data.v3.baselines.bdlop_open_128;
    const ms = base.timings_ms;
    const B = P.responseBound, gamma = P.maskBound, kappa = P.challengeWeight;
    const envelopeBytes = 69 + P.proofBytes;

    root.append(
      ...chapterHeader(8, t("Our proof, step by step", "Bằng chứng của dự án, từng bước"),
        withTerms(t(`The system runs one specific lattice proof: a [[bdlop|BDLOP commitment]] (Baum, Damgård, Lyubashevsky, Oechsner, Peikert, SCN 2018) opened with a <b>Fiat–Shamir-with-aborts</b> proof (Lyubashevsky 2009, 2012). It has the same skeleton as the [[ml-dsa|ML-DSA]] signature standard. This chapter follows one proof from payload bytes to carrier bits, with the real ${P.name} numbers computed in your browser.`,
          `Hệ thống chạy một bằng chứng lattice cụ thể: một [[bdlop|cam kết BDLOP]] (Baum, Damgård, Lyubashevsky, Oechsner, Peikert, SCN 2018) được mở bằng bằng chứng <b>Fiat–Shamir-with-aborts</b> (Lyubashevsky 2009, 2012). Nó có cùng bộ khung với chuẩn chữ ký [[ml-dsa|ML-DSA]]. Chương này đi theo một bằng chứng từ các byte payload đến các bit trong carrier, với số liệu ${P.name} thật được tính ngay trong trình duyệt của bạn.`))),
      idea(t("Idea in one sentence", "Ý chính trong một câu"),
        t("Once, the holder locks a short secret vector r inside a public commitment t. For each video it proves \"I know r\" with one answer z = y + c·r, where the question c is a hash of the video's 274-byte statement, so the answer only fits that video.",
          "Một lần duy nhất, holder khóa một vector bí mật ngắn r bên trong một cam kết công khai t. Với mỗi video, holder chứng minh \"tôi biết r\" bằng một câu trả lời z = y + c·r, trong đó câu hỏi c là hash của statement 274 byte của video, nên câu trả lời chỉ khớp với video đó.")),
      html(withTerms(t(`<h2>The whole chain on one line</h2>
      <p class="mono small" style="line-height:1.9">payload bytes → m (256 numbers) → secret r (15 × 256 numbers in {−1, 0, 1}) → commitment t = B·r + m (${fmtInt(P.commitmentBytes)} B) → statement x (274 B) → random mask y, w = B<sub>1</sub>·y → challenge c = Hash(x, t, w) → z = y + c·r → any |z<sub>i</sub>| &gt; B? retry → proof π = (seed of c, z) (${fmtInt(P.proofBytes)} B) → envelope (${fmtInt(envelopeBytes)} B) → ${fmtInt(envelopeBytes * 8)} bits in the carriers</p>
      <p>Steps 1–4 happen <b>once</b>, when the holder gets its [[credential]]. Steps 5–11 happen <b>for each video</b>. Steps V1–V4 are the [[verifier]]. Click a box; the values are from a real run in this page.</p>`,
      `<h2>Cả chuỗi trên một dòng</h2>
      <p class="mono small" style="line-height:1.9">byte payload → m (256 số) → bí mật r (15 × 256 số trong {−1, 0, 1}) → cam kết t = B·r + m (${fmtInt(P.commitmentBytes)} B) → statement x (274 B) → mặt nạ ngẫu nhiên y, w = B<sub>1</sub>·y → thử thách c = Hash(x, t, w) → z = y + c·r → có |z<sub>i</sub>| &gt; B? thử lại → bằng chứng π = (seed của c, z) (${fmtInt(P.proofBytes)} B) → envelope (${fmtInt(envelopeBytes)} B) → ${fmtInt(envelopeBytes * 8)} bit trong các carrier</p>
      <p>Bước 1–4 diễn ra <b>một lần</b>, khi holder nhận [[credential]]. Bước 5–11 diễn ra <b>cho mỗi video</b>. Bước V1–V4 là của [[verifier|người xác minh]]. Bấm vào một ô; các giá trị lấy từ một lần chạy thật trong trang này.</p>`))),
    );

    // ------------------------------------------------------------- steps
    const live = (f) => (s) => (s ? f(s) : `<span class="muted">${t("computing…", "đang tính…")}</span>`);
    const STEPS = [
      { group: 0, id: "1", title: "Payload → m", text: t("bytes become 256 numbers", "byte thành 256 số"),
        does: t(`Put a 2-byte length in front of the payload, pad with zeros to 768 bytes, cut into 256 pieces of 3 bytes. Each piece is one coefficient of a polynomial m. At most ${P.maxPayloadBytes} payload bytes fit.`,
          `Đặt 2 byte độ dài trước payload, đệm số 0 cho đủ 768 byte, cắt thành 256 mảnh 3 byte. Mỗi mảnh là một hệ số của đa thức m. Chứa tối đa ${P.maxPayloadBytes} byte payload.`),
        out: t("m: 256 numbers below 2<sup>24</sup>", "m: 256 số nhỏ hơn 2<sup>24</sup>"), size: t("256 coefficients", "256 hệ số"),
        value: live((s) => t(`payload "${new TextDecoder().decode(s.payload)}" (${s.payload.length} B) → m = ${mono(nums(s.m, 4))}; ${s.m.filter((v) => v).length} non-zero coefficients`,
          `payload "${new TextDecoder().decode(s.payload)}" (${s.payload.length} B) → m = ${mono(nums(s.m, 4))}; ${s.m.filter((v) => v).length} hệ số khác 0`)),
        code: [{ file: "src/lattice_zk/codec.py", line: 36, what: "<code>encode_payload</code>" }] },
      { group: 0, id: "2", title: t("Secret r", "Bí mật r"), text: t("short random vector", "vector ngẫu nhiên ngắn"),
        does: t("Draw 15 polynomials of 256 coefficients, each −1, 0 or 1, from SHAKE-256 of 32 bytes of OS randomness. Only the holder keeps r. Whoever has r can make proofs for any video.",
          "Rút 15 đa thức 256 hệ số, mỗi hệ số là −1, 0 hoặc 1, từ SHAKE-256 của 32 byte ngẫu nhiên của hệ điều hành. Chỉ holder giữ r. Ai có r thì tạo được bằng chứng cho bất kỳ video nào."),
        out: t("r: 3 840 numbers in {−1, 0, 1}", "r: 3 840 số trong {−1, 0, 1}"), size: t("secret, never sent", "bí mật, không bao giờ gửi đi"),
        value: live((s) => { const f = s.r.flatMap((row) => Array.from(row)); return `r<sub>0</sub> = ${mono(nums(s.r[0], 12))}; ${t("counts", "số lượng")} −1: ${fmtInt(f.filter((v) => v === -1).length)}, 0: ${fmtInt(f.filter((v) => v === 0).length)}, +1: ${fmtInt(f.filter((v) => v === 1).length)}`; }),
        code: [{ file: "src/lattice_zk/bdlop.py", line: 155, what: "<code>sample_randomness</code>" }] },
      { group: 0, id: "3", title: t("Public key B", "Khóa công khai B"), text: t("derived, nobody chooses it", "được suy ra, không ai chọn"),
        does: t(`B<sub>1</sub> = [I<sub>7</sub> | B<sub>1</sub>'] is 7 × 15 polynomials, b<sub>2</sub> = [0<sup>7</sup> | 1 | b<sub>2</sub>'] is 1 × 15. The tails (56 + 7 = 63 random polynomials mod q = 2<sup>30</sup> − 35) are expanded with SHAKE-256 from the parameter_id. No one picks them, so there is no [[trusted setup]].`,
          `B<sub>1</sub> = [I<sub>7</sub> | B<sub>1</sub>'] gồm 7 × 15 đa thức, b<sub>2</sub> = [0<sup>7</sup> | 1 | b<sub>2</sub>'] gồm 1 × 15. Phần đuôi (56 + 7 = 63 đa thức ngẫu nhiên mod q = 2<sup>30</sup> − 35) được sinh bằng SHAKE-256 từ parameter_id. Không ai chọn chúng, nên không có [[trusted setup]].`),
        out: "B<sub>1</sub>, b<sub>2</sub>", size: t("63 × 256 numbers, rebuilt from 32 bytes", "63 × 256 số, dựng lại từ 32 byte"),
        value: live((s) => `parameter_id ${mono(shortHex(P.parameterIdHex, 10))}; B<sub>1</sub>'[0][0] = ${mono(nums(s.key.b1Tail[0][0], 3))}; key digest ${mono(shortHex(s.keyDigest, 10))}`),
        code: [{ file: "src/lattice_zk/bdlop.py", line: 141, what: "<code>derive_key</code>" }] },
      { group: 0, id: "4", title: t("Commitment t", "Cam kết t"), text: t(`${fmtInt(P.commitmentBytes)} B, public`, `${fmtInt(P.commitmentBytes)} B, công khai`),
        does: t("t<sub>1</sub> = B<sub>1</sub>·r (7 polynomials) and t<sub>2</sub> = ⟨b<sub>2</sub>, r⟩ + m (1 polynomial). t looks random, so it hides m ([[mlwe|Module-LWE]]). A second opening of the same t would solve [[msis|Module-SIS]], so it binds. In registered mode the issuer hashes t into the [[ml-dsa|ML-DSA-65]]-signed [[registry]]: t is the holder's credential.",
          "t<sub>1</sub> = B<sub>1</sub>·r (7 đa thức) và t<sub>2</sub> = ⟨b<sub>2</sub>, r⟩ + m (1 đa thức). t trông ngẫu nhiên, nên nó che giấu m ([[mlwe|Module-LWE]]). Mở cùng t theo cách thứ hai sẽ giải được [[msis|Module-SIS]], nên nó ràng buộc. Ở chế độ registered, issuer hash t vào [[registry]] được ký bằng [[ml-dsa|ML-DSA-65]]: t chính là credential của holder."),
        out: t("t = (t<sub>1</sub>, t<sub>2</sub>): 8 × 256 numbers mod q, 30 bits each", "t = (t<sub>1</sub>, t<sub>2</sub>): 8 × 256 số mod q, mỗi số 30 bit"), size: `${fmtInt(P.commitmentBytes)} B`,
        value: live((s) => `t<sub>1</sub>[0] = ${mono(nums(s.commitment.t1[0], 3))}; SHA-256(t) = ${mono(shortHex(toHex(sha256(s.tBytes)), 10))}; ${fmtInt(s.tBytes.length)} B`),
        code: [{ file: "src/lattice_zk/bdlop.py", line: 164, what: "<code>commit</code>" }], chapter: 9 },
      { group: 1, id: "5", title: "Statement x", text: t("274 B about this video", "274 B về video này"),
        does: t("Eleven fixed-width fields: relation, parameter set, registry root and epoch, the verifier's one-use [[session challenge]], codec policy, carrier profile, carrier count, [[positions hash]] and [[video commitment]] (hash of the canonical video digest). x is public; the verifier will rebuild it itself.",
          "Mười một trường độ dài cố định: relation, bộ tham số, gốc và epoch của registry, [[session challenge]] dùng một lần của người xác minh, codec policy, carrier profile, số carrier, [[positions hash]] và [[video commitment]] (hash của digest chuẩn của video). x công khai; người xác minh sẽ tự dựng lại nó."),
        out: "x", size: "274 B",
        value: live((s) => t(`x = ${mono(shortHex(toHex(s.x), 12))} (${s.x.length} B; digests here are labelled stand-ins, the session is fresh)`,
          `x = ${mono(shortHex(toHex(s.x), 12))} (${s.x.length} B; các digest ở đây là giá trị thay thế có nhãn, session thì mới tạo)`)),
        code: [{ file: "src/lattice_zk/video_proof.py", line: 129, what: "<code>VideoStatement.to_bytes</code>" }, { file: "src/lattice_zk/video_proof.py", line: 271, what: "<code>build_statement</code>" }], chapter: 12 },
      { group: 1, id: "6", title: t("Mask y, w = B₁·y", "Mặt nạ y, w = B₁·y"), text: t("big random cover", "lớp phủ ngẫu nhiên lớn"),
        does: t(`Draw y: 15 × 256 numbers uniform in [−γ + 1, γ], γ = 2<sup>17</sup> = ${fmtInt(gamma)}. The seed is a [[hedged mask|hedged]] hash of fresh randomness, x, t and r, so one y never meets two challenges. Compute w = B<sub>1</sub>·y.`,
          `Rút y: 15 × 256 số phân bố đều trong [−γ + 1, γ], γ = 2<sup>17</sup> = ${fmtInt(gamma)}. Seed là hash [[hedged mask|hedged]] của ngẫu nhiên mới, x, t và r, nên một y không bao giờ gặp hai thử thách. Tính w = B<sub>1</sub>·y.`),
        out: t("y (secret), w: 7 × 256 numbers mod q", "y (bí mật), w: 7 × 256 số mod q"), size: t("w is hashed, not sent", "w được hash, không gửi đi"),
        value: live((s) => `y<sub>0</sub> = ${mono(nums(s.y0, 5))}; w<sub>0</sub> = ${mono(nums(s.w[0], 3))}`),
        code: [{ file: "src/lattice_zk/sampling.py", line: 60, what: "<code>mask_vector</code>" }, { file: "src/lattice_zk/opening_proof.py", line: 87, what: "<code>hedged_mask_key</code>" }] },
      { group: 1, id: "7", title: t("Challenge c", "Thử thách c"), text: t("hash of x, t, w", "hash của x, t, w"),
        does: t(`seed = SHAKE-256(domain ‖ parameter_id ‖ len(x) ‖ x ‖ t ‖ w), 32 bytes. c = SampleInBall(seed): a polynomial with exactly ${kappa} coefficients ±1, the rest 0. There are 2<sup>${P.challengeSpaceBits.toFixed(0)}</sup> such c. The hash stands in for the verifier's random question ([[fiat-shamir|Fiat–Shamir]]): c depends on w, so w cannot be chosen after seeing c. And c depends on x, so the proof is tied to this video.`,
          `seed = SHAKE-256(domain ‖ parameter_id ‖ len(x) ‖ x ‖ t ‖ w), 32 byte. c = SampleInBall(seed): một đa thức có đúng ${kappa} hệ số ±1, còn lại là 0. Có 2<sup>${P.challengeSpaceBits.toFixed(0)}</sup> giá trị c như vậy. Hash thay cho câu hỏi ngẫu nhiên của người xác minh ([[fiat-shamir|Fiat–Shamir]]): c phụ thuộc w, nên không thể chọn w sau khi thấy c. Và c phụ thuộc x, nên bằng chứng gắn với đúng video này.`),
        out: t("c (and its 32-byte seed)", "c (và seed 32 byte của nó)"), size: t("32 B seed", "seed 32 B"),
        value: live((s) => { const idx = []; s.c.forEach((v, i) => { if (v) idx.push(`${v > 0 ? "+" : "−"}X<sup>${i}</sup>`); }); return `seed ${mono(shortHex(toHex(s.proof.subarray(0, 32)), 10))}; c = ${idx.slice(0, 6).join(" ")} … (${idx.length} ${t("terms", "số hạng")})`; }),
        code: [{ file: "src/lattice_zk/opening_proof.py", line: 53, what: "<code>_challenge_seed</code>" }, { file: "src/lattice_zk/sampling.py", line: 69, what: "<code>challenge_poly</code>" }] },
      { group: 1, id: "8", title: t("Response z", "Câu trả lời z"), text: "z = y + c·r",
        does: t(`Multiply the secret by the challenge and add the mask. Each coefficient of c·r is a sum of ${kappa} terms that are −1, 0 or 1, so it stays within ±${kappa}: tiny next to y's ±${fmtInt(gamma)}.`,
          `Nhân bí mật với thử thách rồi cộng mặt nạ. Mỗi hệ số của c·r là tổng của ${kappa} số hạng bằng −1, 0 hoặc 1, nên nằm trong ±${kappa}: rất nhỏ so với ±${fmtInt(gamma)} của y.`),
        out: t("z: 3 840 numbers", "z: 3 840 số"), size: "—",
        value: live((s) => t(`(c·r)<sub>0</sub> = ${mono(nums(s.cr0, 6))}, largest |c·r| = ${s.maxShift}; z<sub>0</sub> = ${mono(nums(s.z[0], 5))}`,
          `(c·r)<sub>0</sub> = ${mono(nums(s.cr0, 6))}, |c·r| lớn nhất = ${s.maxShift}; z<sub>0</sub> = ${mono(nums(s.z[0], 5))}`)),
        code: [{ file: "src/lattice_zk/opening_proof.py", line: 134, what: "<code>_respond</code>" }] },
      { group: 1, id: "9", title: t("Abort check", "Kiểm tra hủy"), text: `|z| ≤ ${fmtInt(B)}?`,
        does: t(`If any of the 3 840 coefficients has |z<sub>i</sub>| &gt; B = γ − κ − 1 = ${fmtInt(B)}, throw z away and go back to step 6 with a new y. Inside that bound every value of z is equally likely whatever r is, so z leaks nothing ([[rejection sampling]], chapter 10). A try passes with probability ${(P.acceptanceProbability * 100).toFixed(0)} %: ${(1 / P.acceptanceProbability).toFixed(2)} tries on average, at most 512.`,
          `Nếu một trong 3 840 hệ số có |z<sub>i</sub>| &gt; B = γ − κ − 1 = ${fmtInt(B)}, bỏ z đi và quay lại bước 6 với y mới. Trong giới hạn đó, mọi giá trị của z đều có xác suất như nhau bất kể r là gì, nên z không làm lộ gì ([[rejection sampling]], chương 10). Mỗi lần thử qua với xác suất ${(P.acceptanceProbability * 100).toFixed(0)} %: trung bình ${(1 / P.acceptanceProbability).toFixed(2).replace(".", ",")} lần thử, tối đa 512.`),
        out: t("accepted z", "z được chấp nhận"), size: t(`measured mean ${base.mean_attempts.prove} tries`, `trung bình đo được ${base.mean_attempts.prove} lần thử`),
        value: live((s) => `${s.attempts.length} ${t("tries", "lần thử")}: ${s.attempts.map((a) => `${a.accepted ? `<b>${t("send", "gửi")}</b>` : t("abort", "hủy")} (max ${fmtInt(a.maxAbs)})`).slice(-8).join(", ")}`),
        code: [{ file: "src/lattice_zk/opening_proof.py", line: 149, what: t("<code>prove_with_stats</code>: the abort loop", "<code>prove_with_stats</code>: vòng lặp hủy") }], chapter: 10 },
      { group: 1, id: "10", title: t("Proof π", "Bằng chứng π"), text: `${fmtInt(P.proofBytes)} B`,
        does: t(`π = seed ‖ pack(z + B): each coefficient shifted to 0 … 2B and written in ${P.responseBits} bits. 32 + 3 840 × ${P.responseBits} / 8 = ${fmtInt(P.proofBytes)} bytes. c is not sent, only its seed.`,
          `π = seed ‖ pack(z + B): mỗi hệ số được dịch về 0 … 2B và ghi bằng ${P.responseBits} bit. 32 + 3 840 × ${P.responseBits} / 8 = ${fmtInt(P.proofBytes)} byte. c không được gửi, chỉ gửi seed của nó.`),
        out: "π", size: `${fmtInt(P.proofBytes)} B`,
        value: live((s) => t(`π = ${mono(shortHex(toHex(s.proof), 12))}, ${fmtInt(s.proof.length)} B, made in ${s.proveMs.toFixed(0)} ms here (Python median ${ms.prove.median.toFixed(0)} ms)`,
          `π = ${mono(shortHex(toHex(s.proof), 12))}, ${fmtInt(s.proof.length)} B, tạo trong ${s.proveMs.toFixed(0)} ms ở đây (trung vị Python ${ms.prove.median.toFixed(0)} ms)`)),
        code: [{ file: "src/lattice_zk/codec.py", line: 10, what: "<code>pack_uints</code>" }] },
      { group: 1, id: "11", title: t("Envelope → bits", "Envelope → bit"), text: t(`${fmtInt(envelopeBytes * 8)} bits`, `${fmtInt(envelopeBytes * 8)} bit`),
        does: t(`"ZKLR" ‖ version 1 ‖ parameter_id ‖ session_challenge ‖ π: a 69-byte header plus the proof. The bits are cut into [[chunk|ZKBC chunks]] and written one bit per [[carrier]], in the [[keyed order]] (chapters 2–3). The in-band variant "ZKLB" also carries t: ${fmtInt(base.in_video_envelope_bytes.in_band)} B.`,
          `"ZKLR" ‖ phiên bản 1 ‖ parameter_id ‖ session_challenge ‖ π: header 69 byte cộng bằng chứng. Các bit được cắt thành [[chunk|chunk ZKBC]] và ghi một bit mỗi [[carrier]], theo [[keyed order|thứ tự có khóa]] (chương 2–3). Biến thể in-band "ZKLB" mang thêm t: ${fmtInt(base.in_video_envelope_bytes.in_band)} B.`),
        out: t("carrier bits", "bit carrier"), size: t(`${fmtInt(envelopeBytes)} B = ${fmtInt(envelopeBytes * 8)} bits`, `${fmtInt(envelopeBytes)} B = ${fmtInt(envelopeBytes * 8)} bit`),
        value: live((s) => `envelope = ${mono(shortHex(toHex(s.envelope), 12))}, ${fmtInt(s.envelope.length)} B`),
        code: [{ file: "src/lattice_zk/video_proof.py", line: 440, what: "<code>create_registered_envelope</code>" }, { file: "src/lattice_zk/video_pipeline.py", line: 398, what: "<code>embed_video_proof</code>" }], chapter: 15 },
      { group: 2, id: "V1", title: t("Rebuild x", "Dựng lại x"), text: t("from the video, not the envelope", "từ video, không từ envelope"),
        does: t("Read the envelope bits from the carriers. Then build x without trusting it: the video digest and positions hash come from the stego video, the session and registry from the verifier's own pins, and t from the signed registry.",
          "Đọc các bit envelope từ carrier. Rồi dựng x mà không tin envelope: digest video và positions hash lấy từ video stego, session và registry lấy từ các giá trị ghim của chính người xác minh, còn t lấy từ registry đã ký."),
        out: "x, t, π", size: "—",
        value: live((s) => t(`same 274 bytes: ${mono(shortHex(toHex(s.x), 12))}`, `cùng 274 byte: ${mono(shortHex(toHex(s.x), 12))}`)),
        code: [{ file: "src/lattice_zk/video_pipeline.py", line: 515, what: "<code>verify_video_proof</code>" }], chapter: 12 },
      { group: 2, id: "V2", title: t("Unpack z", "Giải nén z"), text: t("range check", "kiểm tra khoảng"),
        does: t(`Unpack 3 840 numbers of ${P.responseBits} bits. Reject if one is above 2B or the padding bits are not zero. So every |z<sub>i</sub>| ≤ B.`,
          `Giải nén 3 840 số ${P.responseBits} bit. Từ chối nếu có số vượt 2B hoặc các bit đệm khác 0. Như vậy mọi |z<sub>i</sub>| ≤ B.`),
        out: "z", size: "—",
        value: live((s) => t(`largest |z<sub>i</sub>| = ${fmtInt(s.maxZ)} ≤ ${fmtInt(B)} ✓`, `|z<sub>i</sub>| lớn nhất = ${fmtInt(s.maxZ)} ≤ ${fmtInt(B)} ✓`)),
        code: [{ file: "src/lattice_zk/opening_proof.py", line: 184, what: "<code>verify</code>" }] },
      { group: 2, id: "V3", title: "w' = B₁·z − c·t₁", text: t("should equal w", "phải bằng w"),
        does: t("Rebuild c from the seed and compute w' = B<sub>1</sub>·z − c·t<sub>1</sub>. For an honest proof B<sub>1</sub>·z − c·B<sub>1</sub>·r = B<sub>1</sub>·y = w. The verifier never sees y or r.",
          "Dựng lại c từ seed và tính w' = B<sub>1</sub>·z − c·t<sub>1</sub>. Với bằng chứng trung thực, B<sub>1</sub>·z − c·B<sub>1</sub>·r = B<sub>1</sub>·y = w. Người xác minh không bao giờ thấy y hay r."),
        out: "w'", size: "—",
        value: live((s) => t(`w'<sub>0</sub> = ${mono(nums(s.wPrime[0], 3))}; w<sub>0</sub> = ${mono(nums(s.w[0], 3))}; all 1 792 numbers equal: ${s.wMatches ? "yes ✓" : "no ✗"}`,
          `w'<sub>0</sub> = ${mono(nums(s.wPrime[0], 3))}; w<sub>0</sub> = ${mono(nums(s.w[0], 3))}; cả 1 792 số bằng nhau: ${s.wMatches ? "có ✓" : "không ✗"}`)),
        code: [{ file: "src/lattice_zk/opening_proof.py", line: 184, what: "<code>verify</code>" }] },
      { group: 2, id: "V4", title: t("Hash, compare", "Hash, so sánh"), text: t("valid or not", "hợp lệ hay không"),
        does: t("Hash x, t and w' as in step 7. Accept only if the result equals the seed in π. Then consume the session, so the same video is not accepted twice (chapter 14).",
          "Hash x, t và w' như ở bước 7. Chỉ chấp nhận nếu kết quả bằng seed trong π. Sau đó tiêu thụ session, để cùng một video không được chấp nhận hai lần (chương 14)."),
        out: t("valid / invalid", "hợp lệ / không hợp lệ"), size: t(`Python median ${ms.verify.median.toFixed(0)} ms`, `trung vị Python ${ms.verify.median.toFixed(0)} ms`),
        value: live((s) => `${s.verdict.valid ? `<b>${t("valid", "hợp lệ")} ✓</b>` : `<b>${t("rejected", "bị từ chối")} ✗</b>`} (${s.verdict.reason}); verify ${s.verifyMs.toFixed(0)} ms ${t("here", "ở đây")}`),
        code: [{ file: "src/lattice_zk/opening_proof.py", line: 184, what: t("<code>verify</code>: bound check, w', seed comparison", "<code>verify</code>: kiểm tra giới hạn, w', so sánh seed") }], chapter: 14 },
    ];

    let state = null, selected = 0;
    const rows = el("div"), panel = el("div"), status = el("p", { class: "small muted" }, t("Proving…", "Đang chứng minh…"));
    const prevBtn = el("button", { class: "btn", type: "button", onclick: () => { selected--; draw(); } }, t("← Previous step", "← Bước trước"));
    const nextBtn = el("button", { class: "btn", type: "button", onclick: () => { selected++; draw(); } }, t("Next", "Tiếp"));
    const draw = () => {
      const labels = [t("Once, for the credential", "Một lần, cho credential"), t("For each video (holder)", "Cho mỗi video (holder)"), t("Verifier", "Người xác minh")];
      rows.replaceChildren(...labels.flatMap((label, g) => [
        el("div", { class: "small muted", style: { marginTop: g ? "6px" : null } }, label),
        flow(STEPS.map((s, i) => [s, i]).filter(([s]) => s.group === g).map(([s, i]) => ({
          title: `${s.id}. ${s.title}`, text: `<span class="small">${withTerms(s.text)}</span>`,
          state: i === selected ? "on" : state && s.group === 2 ? (state.verdict.valid ? "pass" : "fail") : "",
          onclick: () => { selected = i; draw(); },
        }))),
      ]));
      const s = STEPS[selected];
      panel.replaceChildren(el("div", { class: "callout note" },
        el("b", {}, `${t("Step", "Bước")} ${s.id}: ${s.title}`),
        html(withTerms(`<p><b>${t("Does:", "Làm gì:")}</b> ${s.does}</p><p><b>${t("Out:", "Ra:")}</b> ${s.out}. <b>${t("Size:", "Kích thước:")}</b> ${s.size}.</p><p><b>${t("This run", "Lần chạy này")}</b> ${badge("live").outerHTML}: ${s.value(state)}</p>`)),
        el("ul", { class: "small" }, s.code.map((r) => el("li", {}, el("code", {}, `${r.file}:${r.line}`), " — ", html(r.what)))),
        el("div", { class: "controls" }, prevBtn, nextBtn,
          s.chapter ? el("button", { class: "btn", type: "button", onclick: () => go(s.chapter) }, t(`More in chapter ${s.chapter} →`, `Thêm ở chương ${s.chapter} →`)) : null)));
      prevBtn.disabled = selected === 0;
      nextBtn.disabled = selected === STEPS.length - 1;
    };

    const payloadInput = el("input", { type: "text", value: "credential #0042", size: 28, maxlength: 180 });
    const tamperOut = el("div");
    const againBtn = el("button", { class: "btn primary", type: "button" }, t("Run again", "Chạy lại"));
    const tamperBtn = el("button", { class: "btn", type: "button", disabled: true }, t("Change one byte of the statement, verify", "Đổi một byte của statement, xác minh"));
    const start = async () => {
      againBtn.disabled = tamperBtn.disabled = true;
      state = null; tamperOut.replaceChildren(); status.textContent = t("Proving…", "Đang chứng minh…"); draw();
      await later();
      state = run(P, payloadInput.value);
      status.textContent = t(`Done: ${state.attempts.length} tries, proof ${fmtInt(state.proof.length)} B, prove ${state.proveMs.toFixed(0)} ms, verify ${state.verifyMs.toFixed(0)} ms in this browser.`,
        `Xong: ${state.attempts.length} lần thử, bằng chứng ${fmtInt(state.proof.length)} B, chứng minh ${state.proveMs.toFixed(0)} ms, xác minh ${state.verifyMs.toFixed(0)} ms trong trình duyệt này.`);
      againBtn.disabled = tamperBtn.disabled = false;
      draw();
    };
    againBtn.onclick = start;
    tamperBtn.onclick = () => {
      const x = state.x.slice();
      x[x.length - 1] ^= 1; // last byte of video_commitment: as if one pixel of the video changed
      const res = L.verify(P, x, state.commitment, state.proof);
      const verdict = res.valid ? t("valid ✓", "hợp lệ ✓") : t("rejected ✗", "bị từ chối ✗");
      tamperOut.replaceChildren(callout(res.valid ? "good" : "bad",
        t(`<b>Last byte of video_commitment flipped</b> (as if one pixel outside the carriers changed): ${verdict} (${res.reason}). The new x gives a different hash in step V4.`,
          `<b>Đảo byte cuối của video_commitment</b> (như thể một điểm ảnh ngoài carrier bị đổi): ${verdict} (${res.reason}). x mới cho ra hash khác ở bước V4.`)));
    };
    root.append(widget(el("span", {}, t(`One real proof, ${P.name} `, `Một bằng chứng thật, ${P.name} `), badge("live")),
      el("div", { class: "controls" }, el("label", {}, "Payload ", payloadInput), againBtn, tamperBtn),
      status, rows, panel, tamperOut));
    draw();
    setTimeout(start, 50);

    // ------------------------------------------------------------- why it is a zero-knowledge proof
    root.append(
      html(withTerms(t(`<h2>Why this is a zero-knowledge proof</h2>
      <p>Steps 6–8 are a [[sigma protocol]]: commit (w), challenge (c), response (z). Step 7 replaces the verifier's question by a hash ([[fiat-shamir|Fiat–Shamir]]), so the proof is one message that fits in a video. The three properties map onto the steps:</p>
      <ul>
        <li><b>[[completeness|Completeness]]</b>: an honest z passes V3, because B<sub>1</sub>·z − c·t<sub>1</sub> = w. Step 9 keeps it inside the bound of V2.</li>
        <li><b>[[soundness|Soundness]]</b>: c comes after w, through the hash, from 2<sup>${P.challengeSpaceBits.toFixed(0)}</sup> values. A prover that could answer two different c for the same w would yield a short r̄ with B<sub>1</sub>·r̄ = c̄·t<sub>1</sub> (a [[relaxed opening]]). Finding one without knowing r means solving [[msis|Module-SIS]].</li>
        <li><b>[[zero-knowledge|Zero knowledge]]</b>: thanks to the abort, the sent z is uniform in [−B, B] whatever r is, and t looks random by [[mlwe|Module-LWE]]. Someone without r could produce (c, z) pairs with the same distribution, so π teaches nothing about r or m.</li>
      </ul>`,
      `<h2>Vì sao đây là bằng chứng zero-knowledge</h2>
      <p>Bước 6–8 là một [[sigma protocol]]: cam kết (w), thử thách (c), trả lời (z). Bước 7 thay câu hỏi của người xác minh bằng một hash ([[fiat-shamir|Fiat–Shamir]]), nên bằng chứng chỉ là một thông điệp, vừa với video. Ba tính chất ứng với các bước:</p>
      <ul>
        <li><b>[[completeness|Tính đầy đủ]]</b>: z trung thực qua được V3, vì B<sub>1</sub>·z − c·t<sub>1</sub> = w. Bước 9 giữ nó trong giới hạn của V2.</li>
        <li><b>[[soundness|Tính đúng đắn]]</b>: c đến sau w, qua hash, từ 2<sup>${P.challengeSpaceBits.toFixed(0)}</sup> giá trị. Một prover trả lời được hai c khác nhau cho cùng w sẽ cho ra một r̄ ngắn với B<sub>1</sub>·r̄ = c̄·t<sub>1</sub> (một [[relaxed opening]]). Tìm được r̄ như vậy mà không biết r nghĩa là giải được [[msis|Module-SIS]].</li>
        <li><b>[[zero-knowledge|Zero knowledge]]</b>: nhờ bước hủy, z được gửi phân bố đều trong [−B, B] bất kể r, và t trông ngẫu nhiên theo [[mlwe|Module-LWE]]. Người không có r cũng tạo được các cặp (c, z) cùng phân bố, nên π không tiết lộ gì về r hay m.</li>
      </ul>`))),
    );

    // ------------------------------------------------------------- why lightweight
    const survey = [
      ["LaBRADOR, LaZer toolkit", t("zero knowledge is switched off in the size results; the C code needs AVX-512", "zero knowledge bị tắt trong kết quả kích thước; code C cần AVX-512"), "ePrint 2022/1341, 2026/1289"],
      ["LaZer", t("needs a CPU with AVX-512; the test host has AVX2 only", "cần CPU có AVX-512; máy thử chỉ có AVX2"), "lazer-crypto/lazer"],
      ["ISW21 lattice zkSNARK", t("designated verifier; its knowledge assumption is broken by quantum oblivious sampling; ZK only 2^−40; envelope 23 907 B", "designated verifier; giả định tri thức của nó bị phá bởi quantum oblivious sampling; ZK chỉ 2^−40; envelope 23 907 B"), "ePrint 2024/030"],
      ["LNP22 (Go port)", t("accepted a proof of a false statement: bounds not enforced", "chấp nhận bằng chứng cho một statement sai: không kiểm tra giới hạn"), "KarpelesLab/lnp22"],
      ["SALSAA", t("not zero knowledge; proof 979 KB", "không zero knowledge; bằng chứng 979 KB"), "ePrint 2025/2124"],
      ["RoKoko", t("not zero knowledge; proof 112 KB", "không zero knowledge; bằng chứng 112 KB"), "ePrint 2026/575"],
      ["Jolt + Akita", t("not zero knowledge; 65–80 KB", "không zero knowledge; 65–80 KB"), "a16z/jolt"],
      ["Ringo-SNARK", t("proof about 1.65 MB", "bằng chứng khoảng 1,65 MB"), "sp301415/ringo-snark"],
      ["DV zkSNARK from MSIS", t("reference string 1.3 GB; the code only simulates", "reference string 1,3 GB; code chỉ mô phỏng"), "ePrint 2025/2099"],
      [el("b", {}, t("This system: BDLOP opening", "Hệ thống này: mở BDLOP")), el("b", {}, t(`zero knowledge, binds the statement, pure Python, ${fmtInt(P.proofBytes)} B`, `zero knowledge, ràng buộc statement, Python thuần, ${fmtInt(P.proofBytes)} B`)), "Baum et al. 2018"],
    ];
    const plainKeyEntries = (P.msisRank + 1) * P.degree * P.width * P.degree;
    const moduleKeyEntries = (P.msisRank * (P.mlweRank + 1) + P.mlweRank) * P.degree;
    const plainMB = (plainKeyEntries * P.modulusBits / 8 / 1e6).toFixed(1), plainM = (plainKeyEntries / 1e6).toFixed(1);
    const moduleKB = (moduleKeyEntries * P.modulusBits / 8 / 1e3).toFixed(1);
    root.append(
      html(withTerms(t(`<h2>Why this lightweight method, not a "normal" lattice proof</h2>
      <p>"Normal" can mean two things: a general lattice proof system (a lattice [[snark|SNARK]] that proves any computation), or a plain lattice with integer matrices instead of polynomials. The system avoids both, for one reason each.</p>
      <h3>1. Only one linear equation is secret</h3>
      <p>A general proof system would turn the whole claim into a circuit: "I know r with B<sub>1</sub>·r = t<sub>1</sub>, <em>and</em> SHA-256 of this video is h, <em>and</em> the session is s …". Hashing a video inside a circuit costs millions of gates. This system proves none of the public parts. The verifier recomputes them from the video (V1), and they enter the proof only through the hash in step 7. What stays secret is one linear equation, B<sub>1</sub>·r = t<sub>1</sub> with r short. A sigma protocol proves exactly that in one message: per try the prover does one matrix product, and the verifier does one matrix product and one hash.</p>
      <p>The project also checked the existing lattice proof systems against four gates: zero knowledge, can express the video statement, runs on the test machine, fits the carriers. None passed all four:</p>`,
      `<h2>Vì sao dùng cách nhẹ này, không dùng bằng chứng lattice "thông thường"</h2>
      <p>"Thông thường" có thể hiểu theo hai nghĩa: một hệ chứng minh lattice tổng quát (một [[snark|SNARK]] lattice chứng minh được mọi phép tính), hoặc lattice thường với ma trận số nguyên thay cho đa thức. Hệ thống tránh cả hai, mỗi cái vì một lý do.</p>
      <h3>1. Chỉ một phương trình tuyến tính là bí mật</h3>
      <p>Một hệ chứng minh tổng quát sẽ biến toàn bộ khẳng định thành một mạch: "tôi biết r với B<sub>1</sub>·r = t<sub>1</sub>, <em>và</em> SHA-256 của video này là h, <em>và</em> session là s …". Hash cả video trong một mạch tốn hàng triệu cổng. Hệ thống này không chứng minh phần công khai nào. Người xác minh tự tính lại chúng từ video (V1), và chúng chỉ đi vào bằng chứng qua hash ở bước 7. Phần còn bí mật là một phương trình tuyến tính, B<sub>1</sub>·r = t<sub>1</sub> với r ngắn. Sigma protocol chứng minh đúng điều đó trong một thông điệp: mỗi lần thử, prover làm một phép nhân ma trận, còn người xác minh làm một phép nhân ma trận và một hash.</p>
      <p>Dự án cũng đã kiểm tra các hệ chứng minh lattice hiện có theo bốn điều kiện: zero knowledge, biểu diễn được statement video, chạy được trên máy thử, vừa với carrier. Không hệ nào qua cả bốn:</p>`))),
      widget(el("span", {}, t("Backend survey, Sept–Oct 2026 ", "Khảo sát backend, tháng 9–10/2026 "), badge("cited")),
        dataTable([t("Candidate", "Ứng viên"), t("What blocked it", "Điều cản trở"), t("Source", "Nguồn")], survey, { hl: (row, i) => i === survey.length - 1 }),
        el("p", { class: "small muted" }, t("From docs/LATTICE_BACKEND_SURVEY.md (15 candidates; the main ones are shown).", "Từ docs/LATTICE_BACKEND_SURVEY.md (15 ứng viên; chỉ hiện các ứng viên chính)."))),
      widget(el("span", {}, t("What the small proof costs ", "Chi phí của bằng chứng nhỏ "), badge("real")),
        el("div", { class: "grid3" },
          stat(t("Proof", "Bằng chứng"), `${fmtInt(base.proof_bytes)} B`, t("+69 B header in the video", "+69 B header trong video")),
          stat(t("Prove (median)", "Chứng minh (trung vị)"), `${ms.prove.median.toFixed(0)} ms`, t(`mean ${base.mean_attempts.prove} tries`, `trung bình ${base.mean_attempts.prove} lần thử`)),
          stat(t("Verify (median)", "Xác minh (trung vị)"), `${ms.verify.median.toFixed(0)} ms`, `commit ${ms.commit.median.toFixed(0)} ms`)),
        el("p", { class: "small muted" }, `${data.v3.baselines.host_note}.`)),
      html(withTerms(t(`<h3>2. A module lattice, not a plain lattice</h3>
      <p>The same proof can be written with plain integer matrices, as in Ajtai's and Regev's original schemes. In the [[polynomial ring]] R<sub>q</sub> = Z<sub>q</sub>[X]/(X<sup>256</sup> + 1), one polynomial stands for a 256 × 256 block of a big matrix: every row is a rotated copy of the first ([[negacyclic]]). Two things change:</p>`,
      `<h3>2. Lattice module, không phải lattice thường</h3>
      <p>Cùng bằng chứng này có thể viết bằng ma trận số nguyên thường, như trong các lược đồ gốc của Ajtai và Regev. Trong [[polynomial ring|vành đa thức]] R<sub>q</sub> = Z<sub>q</sub>[X]/(X<sup>256</sup> + 1), một đa thức đại diện cho một khối 256 × 256 của ma trận lớn: mỗi hàng là bản xoay của hàng đầu ([[negacyclic]]). Hai điều thay đổi:</p>`))),
      dataTable(["", t("Plain lattice", "Lattice thường"), t(`Module lattice (${P.name})`, `Lattice module (${P.name})`)], [
        [t("Public key", "Khóa công khai"),
          t(`${fmtInt((P.msisRank + 1) * P.degree)} × ${fmtInt(P.width * P.degree)} numbers ≈ ${plainM} million, ≈ ${plainMB} MB`, `${fmtInt((P.msisRank + 1) * P.degree)} × ${fmtInt(P.width * P.degree)} số ≈ ${plainM.replace(".", ",")} triệu, ≈ ${plainMB.replace(".", ",")} MB`),
          t(`63 polynomials = ${fmtInt(moduleKeyEntries)} numbers ≈ ${moduleKB} kB, rebuilt from the 32-byte parameter_id`, `63 đa thức = ${fmtInt(moduleKeyEntries)} số ≈ ${moduleKB.replace(".", ",")} kB, dựng lại từ parameter_id 32 byte`)],
        [t("Challenge", "Thử thách"),
          t("c·r must stay short, so c is a small integer: only a few values per round. The proof is repeated; Stern-type protocols catch a cheater with 1/3 per round and need 219 rounds for 128 bits",
            "c·r phải ngắn, nên c là số nguyên nhỏ: mỗi vòng chỉ có vài giá trị. Bằng chứng phải lặp lại; giao thức kiểu Stern bắt được kẻ gian với xác suất 1/3 mỗi vòng và cần 219 vòng cho 128 bit"),
          t(`one polynomial with ${kappa} coefficients ±1: 2<sup>${P.challengeSpaceBits.toFixed(0)}</sup> values, one round`, `một đa thức có ${kappa} hệ số ±1: 2<sup>${P.challengeSpaceBits.toFixed(0)}</sup> giá trị, một vòng`)],
        [t("Proof", "Bằng chứng"), t("many rounds of kilobytes each: hundreds of kilobytes or more", "nhiều vòng, mỗi vòng vài kilobyte: hàng trăm kilobyte trở lên"), `${fmtInt(P.proofBytes)} B`],
      ]),
      el("p", { class: "small muted" }, html(t("Plain-lattice row: Ling, Nguyen, Stehlé, Wang, \"Improved zero-knowledge proofs of knowledge for the ISIS problem\", PKC 2013 (Stern-type, soundness error 2/3); 128 / log<sub>2</sub>(3/2) ≈ 219. ",
        "Cột lattice thường: Ling, Nguyen, Stehlé, Wang, \"Improved zero-knowledge proofs of knowledge for the ISIS problem\", PKC 2013 (kiểu Stern, sai số soundness 2/3); 128 / log<sub>2</sub>(3/2) ≈ 219. ") + badge("cited").outerHTML)),
      html(withTerms(t(`<p>Security rests on [[msis|Module-SIS]] and [[mlwe|Module-LWE]], the same assumptions as the NIST standards ML-DSA (FIPS 204) and ML-KEM (FIPS 203). Chapter 11 shows why these sizes give about 128 bits.</p>`,
        `<p>Độ an toàn dựa trên [[msis|Module-SIS]] và [[mlwe|Module-LWE]], cùng giả định với các chuẩn NIST ML-DSA (FIPS 204) và ML-KEM (FIPS 203). Chương 11 cho thấy vì sao các kích thước này cho khoảng 128 bit.</p>`))),
      callout("warn", withTerms(t(`<b>What "lightweight" gives up.</b> The proof shows knowledge of an opening, nothing about what the payload says. Claims about the hidden payload (two commitments hold the same value, bits, a range) need the add-on linear proofs in <code>equality_proof.py</code>, <code>binary_proof.py</code> and <code>payload_range_proof.py</code>; an equality proof takes ${(ms.equality_prove.median / 1000).toFixed(1)} s median. Arbitrary computations would need a general proof system. The code is also not [[constant time]] (chapter 10).`,
        `<b>"Nhẹ" phải đánh đổi gì.</b> Bằng chứng cho thấy biết một cách mở, không nói gì về nội dung payload. Các khẳng định về payload ẩn (hai cam kết chứa cùng giá trị, các bit, một khoảng) cần các bằng chứng tuyến tính bổ sung trong <code>equality_proof.py</code>, <code>binary_proof.py</code> và <code>payload_range_proof.py</code>; một bằng chứng bằng nhau mất trung vị ${(ms.equality_prove.median / 1000).toFixed(1).replace(".", ",")} s. Phép tính tùy ý thì cần hệ chứng minh tổng quát. Code cũng không chạy [[constant time]] (chương 10).`))),
      callout("note", t("Deeper dives: chapter 9 (the commitment), chapter 10 (why aborting hides r, with a histogram of tries), chapter 11 (parameters and security). Chapters 4–7 are optional background on quantum computers, lattices, rings and SIS/LWE.",
        "Đọc sâu hơn: chương 9 (cam kết), chương 10 (vì sao hủy giúp che r, có biểu đồ số lần thử), chương 11 (tham số và độ an toàn). Chương 4–7 là nền tảng tùy chọn về máy tính lượng tử, lattice, vành và SIS/LWE.")),
      codeRef([
        { file: "docs/LATTICE_ZK_BDLOP_SPEC.md", what: t("the authoritative protocol specification", "đặc tả giao thức chính thức") },
        { file: "src/lattice_zk/params.py", what: t("parameter sets; <code>BDLOP_OPEN_128</code> is v3", "các bộ tham số; <code>BDLOP_OPEN_128</code> là v3") },
        { file: "src/lattice_zk/bdlop.py", line: 164, what: t("<code>commit</code> (steps 1–4)", "<code>commit</code> (bước 1–4)") },
        { file: "src/lattice_zk/opening_proof.py", line: 149, what: t("<code>prove_with_stats</code> (steps 6–10) and <code>verify</code> (line 184, V2–V4)", "<code>prove_with_stats</code> (bước 6–10) và <code>verify</code> (dòng 184, V2–V4)") },
        { file: "src/lattice_zk/video_proof.py", line: 440, what: t("<code>create_registered_envelope</code> (step 11)", "<code>create_registered_envelope</code> (bước 11)") },
        { file: "docs/LATTICE_BACKEND_SURVEY.md", what: t("the backend survey (in Vietnamese)", "khảo sát backend (tiếng Việt)") },
      ]),
      takeaway(t(`Commit once (t = B·r + m), then per video: mask y, challenge c = Hash(statement, t, B<sub>1</sub>y), answer z = y + c·r, retry until z is inside the bound. ${fmtInt(P.proofBytes)} bytes, about ${secs(PROVE_MS)} s to prove, ${secs(VERIFY_MS)} s to verify. It stays small because only one linear equation is secret and polynomials give a huge challenge in one round.`,
        `Cam kết một lần (t = B·r + m), rồi với mỗi video: mặt nạ y, thử thách c = Hash(statement, t, B<sub>1</sub>y), trả lời z = y + c·r, thử lại đến khi z nằm trong giới hạn. ${fmtInt(P.proofBytes)} byte, khoảng ${secs(PROVE_MS)} s để chứng minh, ${secs(VERIFY_MS)} s để xác minh. Nó nhỏ vì chỉ một phương trình tuyến tính là bí mật và đa thức cho một không gian thử thách rất lớn trong một vòng.`)),
    );
  },
};
