// Chapter 21: the benchmark in plain numbers: quality, time, size, capacity, security,
// hiding and reliability of the v3 runs, next to the earlier Groth16 project and cited figures.

import { el, html, chapterHeader, idea, takeaway, callout, widget, badge, codeRef, withTerms, select, buttons, dataTable, bar, stat, fmtInt, fmtBytes } from "../lib/ui.js";
import { t } from "../lib/i18n.js";
import data from "../../data/results.js";

// Median proof timings of the v3 crypto benchmark, for the text below.
const PROVE_MS = Math.round(data.crypto_v3.timings_ms.prove.median), VERIFY_MS = Math.round(data.crypto_v3.timings_ms.verify.median);
const secs = (ms) => { const s = (ms / 1000).toFixed(2); return t(s, s.replace(".", ",")); };

const v3 = data.v3;
const cases = v3.lay_metrics.cases;
const prior = data.prior_groth16;
// Groth16 and PLONK re-run on the v3 host (benchmark/latticezk_groth16_rerun.py); null until it runs.
const rerun = data.groth16 && data.groth16.groth16 ? data.groth16 : null;
const cross = data.crosscheck_v3;
const base = v3.baselines;
const est = data.estimates["bdlop-open-128-v3"];

const median = (xs) => { const s = [...xs].sort((a, b) => a - b); const m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };
// Decimal number with a decimal comma in the Vietnamese version.
const dec = (x, digits = 1) => { const s = Number(x).toFixed(digits); return t(s, s.replace(".", ",")); };
const range = (xs, digits = 1) => `${dec(Math.min(...xs), digits)}–${dec(Math.max(...xs), digits)}`;
const signed = (n) => (n > 0 ? `+${n}` : String(n));
const label = (c) => t(`${c.case} (${c.resolution}, ${c.frames} frames, ${c.carrier}, ${c.mode.startsWith("in-band") ? "in-band" : "registered"})`,
  `${c.case} (${c.resolution}, ${c.frames} khung, ${c.carrier}, ${c.mode.startsWith("in-band") ? "in-band" : "registered"})`);
// Ranges quoted in the takeaway: VMAF of stego against cover, and minutes per clip for embed + verify.
const vmafs = cases.map((c) => (c.vmaf_stego_vs_cover ? c.vmaf_stego_vs_cover.vmaf_mean : null)).filter((x) => x !== null);
const VMAF_RANGE = vmafs.length ? range(vmafs, 2) : "?";
const runMinutes = cases.filter((c) => typeof c.embed_s === "number" && typeof c.verify_s === "number").map((c) => (c.embed_s + c.verify_s) / 60);
const RUN_MIN = runMinutes.length ? `${Math.max(1, Math.floor(Math.min(...runMinutes)))}–${Math.ceil(Math.max(...runMinutes))}` : "?";
const carrierName = (c) => (c === "t1" ? t("T1 sign", "dấu T1") : "magnitude");

// Security of each layer of this system, in bits (log2 of the attack cost).
const LAYERS = [
  { part: "proof", name: t("BDLOP binding (M-SIS): change the committed payload", "Ràng buộc BDLOP (M-SIS): đổi payload đã cam kết"), classical: est.msis_binding.classical_bits, quantum: est.msis_binding.quantum_bits,
    note: t(`core-SVP, block size ${est.msis_binding.block_size}, research/bdlop_params/bdlop_open_128_v3.estimate.json`, `core-SVP, kích thước khối ${est.msis_binding.block_size}, research/bdlop_params/bdlop_open_128_v3.estimate.json`) },
  { part: "proof", name: t("BDLOP hiding (M-LWE): read the payload from the commitment", "Che giấu BDLOP (M-LWE): đọc payload từ cam kết"), classical: Math.floor(cross.mlwe_dual_hybrid.classical), quantum: Math.floor(cross.mlwe_dual_hybrid.quantum),
    note: t(`dual hybrid attack, the lowest of the estimators in research/bdlop_params/CROSSCHECK.md (primal gives ${Math.floor(cross.mlwe_primal_usvp.classical)}/${Math.floor(cross.mlwe_primal_usvp.quantum)})`,
      `tấn công dual hybrid, thấp nhất trong các bộ ước lượng ở research/bdlop_params/CROSSCHECK.md (primal cho ${Math.floor(cross.mlwe_primal_usvp.classical)}/${Math.floor(cross.mlwe_primal_usvp.quantum)})`) },
  { part: "proof", name: t("Fiat–Shamir challenge: guess the challenge before proving", "Thử thách Fiat–Shamir: đoán thử thách trước khi chứng minh"), classical: Math.floor(est.challenge_space_bits), quantum: 128,
    note: t(`challenge space 2^${est.challenge_space_bits}; Grover halves the exponent, capped at the 256-bit SHAKE-256 output`,
      `không gian thử thách 2^${String(est.challenge_space_bits).replace(".", ",")}; Grover chia đôi số mũ, tối đa bằng đầu ra 256 bit của SHAKE-256`) },
  { part: "signature", name: t("ML-DSA-65 registry signature: forge the issuer's relation registry", "Chữ ký registry ML-DSA-65: giả mạo relation registry của issuer"), classical: 182, quantum: 165,
    note: t("CRYSTALS-Dilithium round-3 specification, core-SVP", "đặc tả CRYSTALS-Dilithium vòng 3, core-SVP") },
  { part: "hash", name: t("SHA-256 second preimage: make a different video with the same digest", "Tiền ảnh thứ hai SHA-256: làm video khác có cùng digest"), classical: 256, quantum: 128,
    note: t("Grover search over 2^256", "tìm kiếm Grover trên 2^256") },
  { part: "hash", name: t("SHA-256 collision: make two videos with one digest", "Va chạm SHA-256: làm hai video có chung một digest"), classical: 128, quantum: 128,
    note: t("birthday bound 2^128. The quantum BHT algorithm needs 2^85 steps but also 2^85 qubits of memory; counted with that memory it does not beat 2^128 (Bernstein, SHARCS 2009)",
      "cận sinh nhật 2^128. Thuật toán lượng tử BHT cần 2^85 bước nhưng cũng cần 2^85 qubit bộ nhớ; tính cả bộ nhớ đó thì nó không thắng 2^128 (Bernstein, SHARCS 2009)") },
  { part: "key", name: t("Session challenge (32 random bytes): reuse a proof for a new session", "Thử thách phiên (32 byte ngẫu nhiên): dùng lại bằng chứng cho phiên mới"), classical: 256, quantum: 128,
    note: t("the verifier picks it fresh and consumes it once; a guess can only be tested against the live verifier",
      "người xác minh chọn mới và chỉ dùng một lần; một lần đoán chỉ thử được với người xác minh đang chạy") },
  { part: "key", name: t("Sync key (32 bytes): find where the carriers are", "Sync key (32 byte): tìm vị trí các carrier"), classical: 256, quantum: 128,
    note: t("exhaustive key search; Grover halves the exponent", "dò khóa vét cạn; Grover chia đôi số mũ") },
];
const PARTS = [
  { key: "proof", title: t("Proof and commitment: hides and binds the payload", "Bằng chứng và cam kết: che giấu và ràng buộc payload"), refs: ["proof", "commitment"] },
  { key: "signature", title: t("Signature: who issued the relation registry", "Chữ ký: ai đã phát hành relation registry"), refs: ["signature"] },
  { key: "hash", title: t("Hash: fingerprint of the video and the statement", "Hash: dấu vân tay của video và statement"), refs: ["hash"] },
  { key: "key", title: t("Secret keys and one-use challenges", "Khóa bí mật và thử thách dùng một lần"), refs: ["key"] },
];
const SPEEDS = [
  { value: 1e9, label: t("Laptop core (10⁹ tries/s)", "Một nhân laptop (10⁹ lần thử/s)") },
  { value: 1e18, label: t("Exascale supercomputer (10¹⁸/s)", "Siêu máy tính exascale (10¹⁸/s)") },
  { value: 8e20, label: t("Whole Bitcoin network (≈8·10²⁰/s)", "Toàn mạng Bitcoin (≈8·10²⁰/s)") },
];
const UNIVERSE_YEARS = 1.38e10;
const YEAR_S = 31557600;

function bruteForceTime(bits, rate) {
  const log10s = bits * Math.log10(2) - Math.log10(rate);
  const p2 = (x) => t(x.toPrecision(2), x.toPrecision(2).replace(".", ","));
  if (log10s < Math.log10(60)) return t(`${p2(Math.max(10 ** log10s, 0.001))} seconds`, `${p2(Math.max(10 ** log10s, 0.001))} giây`);
  if (log10s < Math.log10(86400)) return t(`${p2(10 ** log10s / 3600)} hours`, `${p2(10 ** log10s / 3600)} giờ`);
  if (log10s < Math.log10(YEAR_S)) return t(`${p2(10 ** log10s / 86400)} days`, `${p2(10 ** log10s / 86400)} ngày`);
  const log10y = log10s - Math.log10(YEAR_S);
  if (log10y < 6) return t(`${fmtInt(Math.round(10 ** log10y))} years`, `${fmtInt(Math.round(10 ** log10y))} năm`);
  const ratio = log10y - Math.log10(UNIVERSE_YEARS);
  return t(`10^${log10y.toFixed(0)} years`, `10^${log10y.toFixed(0)} năm`)
    + (ratio > 0 ? t(` (10^${ratio.toFixed(0)} times the age of the universe)`, ` (gấp 10^${ratio.toFixed(0)} lần tuổi vũ trụ)`) : "");
}

function sectionScorecard(root) {
  const vmafMeans = cases.map((c) => c.vmaf_stego_vs_cover.vmaf_mean);
  const deltas = cases.map((c) => c.size_delta_bytes);
  const cif = cases.filter((c) => c.resolution === "352x288" && c.frames === 300);
  const verified = cases.filter((c) => c.verify_reason === "ok").length;
  const skipped = Object.values(v3.cases).filter((c) => c.skipped).length;
  const weakest = Math.min(...LAYERS.map((l) => l.quantum));
  const env = base.bdlop_open_128.in_video_envelope_bytes;
  const tm = base.bdlop_open_128.timings_ms;
  const minCover = fmtBytes(Math.min(...cases.map((c) => c.cover_bytes))), maxCover = fmtBytes(Math.max(...cases.map((c) => c.cover_bytes)));
  const cifEmbed = Math.round(median(cif.map((c) => c.embed_s))), cifVerify = Math.round(median(cif.map((c) => c.verify_s)));
  root.append(el("div", { class: "grid3 scorecard" },
    stat(t("Picture quality", "Chất lượng hình"), `VMAF ${range(vmafMeans)}`, t("stego against cover, 100 = identical; mean per video", "stego so với video gốc, 100 = giống hệt; trung bình mỗi video")),
    stat(t("File size change", "Thay đổi kích thước file"), t(`${signed(Math.min(...deltas))} to ${signed(Math.max(...deltas))} bytes`, `${signed(Math.min(...deltas))} đến ${signed(Math.max(...deltas))} byte`),
      t(`on files of ${minCover} to ${maxCover}: about 0 %`, `trên file ${minCover} đến ${maxCover}: khoảng 0 %`)),
    stat(t("Hidden proof", "Bằng chứng ẩn"), `${fmtInt(env.registered)} B`, t(`registered envelope; in-band ${fmtInt(env.in_band)} B`, `envelope registered; in-band ${fmtInt(env.in_band)} B`)),
    stat(t("Embed a 10 s CIF clip", "Nhúng một clip CIF 10 s"), `${cifEmbed} s`, t(`median of ${cif.length} runs; verify ${cifVerify} s`, `trung vị của ${cif.length} lần chạy; xác minh ${cifVerify} s`)),
    stat(t("Make / check the proof", "Tạo / kiểm tra bằng chứng"), `${tm.prove.median.toFixed(0)} / ${dec(tm.verify.median)} ms`, t("median; the rest of the time is video work", "trung vị; phần thời gian còn lại là xử lý video")),
    stat(t("Weakest layer", "Lớp yếu nhất"), t(`${weakest} bits`, `${weakest} bit`), t("against a quantum attacker; 2^128 tries", "trước kẻ tấn công lượng tử; 2^128 lần thử")),
    stat(t("Runs verified", "Số lần chạy xác minh được"), `${verified} / ${verified}`, t(`${skipped} more case did not fit the video and was not run`, `thêm ${skipped} trường hợp không vừa video nên không chạy`)),
  ));
}

function sectionQuality(root) {
  root.append(html(withTerms(t(`<h2 id="ch-21-quality">1. Video quality</h2>
    <p>Three scores compare two videos frame by frame. <b>VMAF</b> (Netflix's video quality model, 0–100) predicts what a viewer sees; a change of about 6 points is often quoted as the smallest one people notice. [[psnr|PSNR]] measures pixel error in decibels; above about 40 dB the change is very hard to see. [[ssim|SSIM]] measures kept structure; 1 means identical.</p>
    <p>The cover is already a compressed copy of the camera original (the "source"). So there are two losses: compression (source to cover) and embedding (cover to stego). The widget shows both.</p>`,
    `<h2 id="ch-21-quality">1. Chất lượng video</h2>
    <p>Ba điểm số so sánh hai video từng khung một. <b>VMAF</b> (mô hình chất lượng video của Netflix, 0–100) dự đoán người xem thấy gì; một thay đổi khoảng 6 điểm thường được coi là mức nhỏ nhất người ta nhận ra. [[psnr|PSNR]] đo sai số điểm ảnh theo decibel; trên khoảng 40 dB thì thay đổi rất khó thấy. [[ssim|SSIM]] đo mức giữ cấu trúc; 1 nghĩa là giống hệt.</p>
    <p>Video gốc (cover) vốn đã là bản nén của bản quay gốc từ camera (bản "source"). Vì vậy có hai lần mất mát: nén (source sang cover) và nhúng (cover sang stego). Widget hiển thị cả hai.</p>`))));

  let current = cases[0].case;
  const out = el("div");
  const draw = () => {
    const c = cases.find((x) => x.case === current);
    const v = (m, name) => m ? el("div", {}, el("div", { class: "small" }, name), bar(m.vmaf_mean / 100, { kind: m.vmaf_mean >= 94 ? "good" : "warn",
      label: t(`mean ${m.vmaf_mean.toFixed(2)} · worst frame ${m.vmaf_min.toFixed(1)}`, `trung bình ${dec(m.vmaf_mean, 2)} · khung tệ nhất ${dec(m.vmaf_min)}`) })) : null;
    out.replaceChildren(...[
      v(c.vmaf_cover_vs_source, t("Compression only: cover against source", "Chỉ nén: cover so với source")),
      v(c.vmaf_stego_vs_source, t("Compression + embedding: stego against source", "Nén + nhúng: stego so với source")),
      v(c.vmaf_stego_vs_cover, t("Embedding only: stego against cover", "Chỉ nhúng: stego so với cover")),
      c.vmaf_cover_vs_source ? null : el("p", { class: "small muted" }, t("No source comparison: this cut is shorter than the raw source file, so the frames do not line up.",
        "Không so với source: đoạn cắt này ngắn hơn file source thô, nên các khung không khớp nhau.")),
      el("div", { class: "grid3" },
        stat(t("PSNR, whole video", "PSNR, cả video"), `${dec(c.psnr_average_db)} dB`, t("stego against cover", "stego so với cover")),
        stat(t("PSNR, changed frames", "PSNR, các khung bị sửa"), `${dec(c.luma_psnr_modified_frames_db)} dB`,
          t(`worst frame ${c.luma_psnr_worst_frame_db.toFixed(1)} dB; ${c.frames_modified} of ${c.frames} frames changed`, `khung tệ nhất ${dec(c.luma_psnr_worst_frame_db)} dB; ${c.frames_modified} / ${c.frames} khung bị sửa`)),
        stat("SSIM", dec(c.ssim_all, 5), t("1 = identical", "1 = giống hệt")))].filter(Boolean));
  };
  root.append(widget(el("span", {}, t("Pick a test video ", "Chọn một video thử "), badge("real")),
    el("div", { class: "controls" }, el("label", {}, "Video ", select(cases.map((c) => ({ value: c.case, label: label(c) })), current, (x) => { current = x; draw(); }))),
    out));
  draw();

  root.append(el("details", {}, el("summary", {}, t(`All ${cases.length} videos`, `Cả ${cases.length} video`)),
    dataTable(["Video", "Carrier", t("VMAF mean", "VMAF trung bình"), t("VMAF worst", "VMAF tệ nhất"), "PSNR (dB)", t("PSNR changed (dB)", "PSNR khung sửa (dB)"), "SSIM"],
      cases.map((c) => [c.case, carrierName(c.carrier), dec(c.vmaf_stego_vs_cover.vmaf_mean, 2), dec(c.vmaf_stego_vs_cover.vmaf_min),
        dec(c.psnr_average_db), dec(c.luma_psnr_modified_frames_db), dec(c.ssim_all, 5)]), { num: [2, 3, 4, 5, 6] })));

  const psnrs = cases.map((c) => c.psnr_average_db);
  const robust = data.robust.map((r) => r.stego_psnr_db);
  const priorPsnr = prior.quality_akiyo_cif_30f.psnr_cover_to_stego_db;
  root.append(widget(t("Compared with other modes", "So với các chế độ khác"),
    el("p", { class: "small" }, t("PSNR of the whole stego video against its cover. Higher is closer to the cover. The clips and payloads differ, so read this as a rough comparison.",
      "PSNR của cả video stego so với cover của nó. Càng cao càng gần cover. Clip và payload khác nhau, nên chỉ coi đây là so sánh thô.")),
    el("div", { class: "cmp-row ours" }, el("span", { class: "name" }, t("This work (lattice proof, 8.7–16.4 kB) ", "Dự án này (bằng chứng lattice, 8,7–16,4 kB) "), badge("real")), bar((Math.max(...psnrs) - 30) / 30, { kind: "good", label: `${range(psnrs)} dB` })),
    el("div", { class: "cmp-row" }, el("span", { class: "name" }, t(`Earlier Groth16 project (${prior.payload_bytes} B payload, akiyo, recorded) `, `Dự án Groth16 trước (payload ${prior.payload_bytes} B, akiyo, số ghi lại) `), badge("prior")), bar((priorPsnr - 30) / 30, { label: `${t(String(priorPsnr), String(priorPsnr).replace(".", ","))} dB` })),
    el("div", { class: "cmp-row" }, el("span", { class: "name" }, t("Robust mode, survives re-encoding (chapter 17) ", "Chế độ robust, chịu được mã hóa lại (chương 17) "), badge("real")), bar((Math.max(...robust) - 30) / 30, { kind: "warn", label: `${range(robust)} dB` })),
    el("p", { class: "small muted" }, t("Bars start at 30 dB. The earlier project hid about 40 times less data, so it changed fewer coefficients. Robust mode must change the picture itself so the mark survives re-compression, which costs more quality.",
      "Các thanh bắt đầu từ 30 dB. Dự án trước giấu ít dữ liệu hơn khoảng 40 lần, nên sửa ít hệ số hơn. Chế độ robust phải sửa chính hình ảnh để dấu còn sống sau khi nén lại, nên tốn chất lượng hơn."))));
}

function sectionTime(root) {
  const tm = base.bdlop_open_128.timings_ms;
  root.append(html(t(`<h2 id="ch-21-time">2. How long it takes</h2>
    <p>Wall time on one laptop (${base.host_note}). "Embed" is everything the sender does: analyse the video, build the proof, write it into the file. "Verify" is everything the receiver does with the stego video alone.</p>`,
    `<h2 id="ch-21-time">2. Mất bao lâu</h2>
    <p>Thời gian thực trên một laptop (${base.host_note}). "Nhúng" là mọi việc bên gửi làm: phân tích video, dựng bằng chứng, ghi nó vào file. "Xác minh" là mọi việc bên nhận làm chỉ với video stego.</p>`)));
  const rows = [...cases].sort((a, b) => a.embed_s / a.duration_s - b.embed_s / b.duration_s);
  const maxRate = Math.max(...rows.map((c) => c.embed_s / c.duration_s));
  root.append(widget(el("span", {}, t("Seconds of work per second of video ", "Số giây xử lý cho mỗi giây video "), badge("real")),
    el("div", { class: "legend-row" }, el("span", {}, t("blue = embed", "xanh dương = nhúng")), el("span", {}, t("green = verify", "xanh lá = xác minh"))),
    ...rows.map((c) => el("div", { class: "cmp-row" }, el("span", { class: "name small" }, t(`${c.case} (${c.duration_s.toFixed(0)} s video)`, `${c.case} (video ${c.duration_s.toFixed(0)} s)`)),
      el("div", {},
        bar(c.embed_s / c.duration_s / maxRate, { label: t(`embed ${Math.round(c.embed_s)} s (${(c.embed_s / c.duration_s).toFixed(1)} s/s)`, `nhúng ${Math.round(c.embed_s)} s (${dec(c.embed_s / c.duration_s)} s/s)`) }),
        bar(c.verify_s / c.duration_s / maxRate, { kind: "good", label: t(`verify ${Math.round(c.verify_s)} s (${(c.verify_s / c.duration_s).toFixed(1)} s/s)`, `xác minh ${Math.round(c.verify_s)} s (${dec(c.verify_s / c.duration_s)} s/s)`) })))),
    el("p", { class: "small muted" }, t("4CIF (704×576) videos have four times the pixels of CIF (352×288); T1 spread runs touch many more frames.",
      "Video 4CIF (704×576) có số điểm ảnh gấp bốn lần CIF (352×288); các lần chạy T1 spread chạm vào nhiều khung hơn hẳn."))));

  const crypto = (tm.commit.median + tm.prove.median + tm.verify.median) / 1000;
  const cifRuns = cases.filter((c) => c.resolution === "352x288" && c.frames === 300);
  const cifEmbed = median(cifRuns.map((c) => c.embed_s));
  const share = dec(100 * crypto / cifEmbed, 2);
  root.append(callout("info", t(`<b>Where the time goes.</b> Commit + prove + verify of the lattice proof take ${(crypto * 1000).toFixed(0)} ms together, about ${share} % of a typical ${Math.round(cifEmbed)} s CIF embed. The rest is pure-Python H.264 parsing and carrier analysis. A native parser would remove most of it; the proof itself is not the bottleneck.`,
    `<b>Thời gian đi đâu.</b> Cam kết + chứng minh + xác minh của bằng chứng lattice cộng lại mất ${(crypto * 1000).toFixed(0)} ms, khoảng ${share} % của một lần nhúng CIF điển hình ${Math.round(cifEmbed)} s. Phần còn lại là phân tích H.264 và phân tích carrier bằng Python thuần. Một bộ phân tích native sẽ bỏ được phần lớn chỗ đó; bản thân bằng chứng không phải nút thắt.`)));

  const g = rerun && rerun.groth16, p = rerun && rerun.plonk, e = prior.e2e_foreman_cif_300f;
  const yes = t("yes", "có"), no = t("no", "không");
  const NA = t("not measured", "chưa đo");
  const rowsProof = [
    [t("BDLOP opening proof (this work)", "Bằng chứng mở BDLOP (dự án này)"), badge("real"), tm.prove.median.toFixed(0), dec(tm.verify.median), yes],
    [t("Groth16, snarkjs (earlier project, re-run here)", "Groth16, snarkjs (dự án trước, chạy lại ở đây)"), badge("real"), g ? fmtInt(g.prove_ms_median) : NA, g ? fmtInt(g.verify_ms_median) : NA, no],
    [t("PLONK, snarkjs (earlier project, re-run here)", "PLONK, snarkjs (dự án trước, chạy lại ở đây)"), badge("real"), p ? fmtInt(p.prove_ms_median) : NA, p ? fmtInt(p.verify_ms_median) : NA, no],
    [t("ISW21 lattice proof (recorded)", "Bằng chứng lattice ISW21 (đã ghi lại)"), badge("real"), base.isw21_recorded.prove_ms, base.isw21_recorded.verify_ms, t("assumption broken", "giả định đã bị phá")],
    [t("ML-DSA-65 signature (not a proof)", "Chữ ký ML-DSA-65 (không phải bằng chứng)"), badge("real"), dec(base.ml_dsa.ml_dsa_65.sign.median_ms, 2), dec(base.ml_dsa.ml_dsa_65.verify.median_ms, 3), yes],
    [t("ML-DSA-44 signature (not a proof)", "Chữ ký ML-DSA-44 (không phải bằng chứng)"), badge("real"), dec(base.ml_dsa.ml_dsa_44.sign.median_ms, 2), dec(base.ml_dsa.ml_dsa_44.verify.median_ms, 3), yes],
    [t("Ed25519 signature (earlier project, recorded)", "Chữ ký Ed25519 (dự án trước, số ghi lại)"), badge("prior"), prior.other_primitives.ed25519.sign_ms, prior.other_primitives.ed25519.verify_ms, no],
    [t("RSA-PSS-2048 signature (earlier project, recorded)", "Chữ ký RSA-PSS-2048 (dự án trước, số ghi lại)"), badge("prior"), prior.other_primitives.rsa_pss_2048.sign_ms, prior.other_primitives.rsa_pss_2048.verify_ms, no],
  ];
  const oursName = rowsProof[0][0];
  root.append(widget(t("The cryptography alone, compared", "Riêng phần mật mã, so sánh"),
    dataTable([t("Scheme", "Lược đồ"), t("Source", "Nguồn"), t("Make (ms)", "Tạo (ms)"), t("Check (ms)", "Kiểm tra (ms)"), t("Post-quantum", "Hậu lượng tử")], rowsProof, { num: [2, 3], hl: (r) => r[0] === oursName }),
    el("p", { class: "small muted" }, t(`The snarkjs times include starting Node.js. "Recorded" rows come from the earlier project's own runs on another laptop (${prior.host}). Signatures only say who signed; they do not hide the payload or prove a statement about it.`,
      `Thời gian snarkjs gồm cả khởi động Node.js. Các hàng "số ghi lại" lấy từ lần chạy của dự án trước trên một laptop khác (${prior.host}). Chữ ký chỉ cho biết ai ký; chúng không che giấu payload và không chứng minh statement nào về nó.`))));

  const robust = data.robust;
  root.append(widget(t("Whole system, compared", "Cả hệ thống, so sánh"),
    dataTable([t("System", "Hệ thống"), t("Source", "Nguồn"), "Video", t("Send (s)", "Gửi (s)"), t("Receive (s)", "Nhận (s)"), t("Hidden data", "Dữ liệu ẩn")], [
      [t("This work, lattice proof", "Dự án này, bằng chứng lattice"), badge("real"), t("CIF, 300 frames", "CIF, 300 khung"), String(Math.round(cifEmbed)), String(Math.round(median(cifRuns.map((c) => c.verify_s)))), "8 741 B"],
      [t(`Earlier Groth16 project (recorded, ${prior.host})`, `Dự án Groth16 trước (số ghi lại, ${prior.host})`), badge("prior"), t("foreman CIF, 300 frames", "foreman CIF, 300 khung"), String(e.sender_s), String(e.receiver_s), `${prior.payload_bytes} B`],
      [t("Robust mode (this repository)", "Chế độ robust (repository này)"), badge("real"), t("CIF, 300 frames", "CIF, 300 khung"), range(robust.map((r) => r.embed_s)), range(robust.map((r) => r.verify_s)), t("watermark + ECC", "watermark + ECC")],
    ], { num: [3, 4] }),
    el("p", { class: "small muted" }, t("The earlier project wrote 64 bits per IDR frame from inside a native C encoder and checked a 129-byte proof. This work writes about 70 kbit and parses the video in Python, so it is about 50–100 times slower end to end.",
      "Dự án trước ghi 64 bit mỗi khung IDR từ bên trong một encoder C native và kiểm tra một bằng chứng 129 byte. Dự án này ghi khoảng 70 kbit và phân tích video bằng Python, nên chậm hơn khoảng 50–100 lần tính từ đầu đến cuối."))));
}

function sectionSize(root) {
  root.append(html(t(`<h2 id="ch-21-size">3. Size</h2>
    <p>The proof replaces bits that are already in the video, so the file does not grow. The table shows the change in bytes and how much of the file the hidden envelope occupies.</p>`,
    `<h2 id="ch-21-size">3. Kích thước</h2>
    <p>Bằng chứng thay thế các bit vốn đã có trong video, nên file không lớn lên. Bảng cho thấy thay đổi tính bằng byte và phần trăm file mà envelope ẩn chiếm.</p>`)));
  root.append(el("details", {}, el("summary", {}, t("File size per video", "Kích thước file từng video")),
    dataTable(["Video", "Cover", "Stego", t("Change (B)", "Thay đổi (B)"), "Bitrate", t("Envelope share of file", "Phần envelope trong file")],
      cases.map((c) => [c.case, fmtBytes(c.cover_bytes), fmtBytes(c.stego_bytes), signed(c.size_delta_bytes),
        `${dec(c.cover_bitrate_kbps / 1000)} Mbit/s`, `${dec(100 * c.envelope_bytes / c.cover_bytes, 3)} %`]), { num: [1, 2, 3, 4, 5] }),
    el("p", { class: "small muted" }, t("A change of a few bytes comes from the bitstream writer re-packing a slice whose codes changed length; it is not the payload. Bitrates are high because the covers are all-intra (every frame a key frame).",
      "Thay đổi vài byte đến từ bộ ghi bitstream đóng gói lại một slice có mã đổi độ dài; đó không phải payload. Bitrate cao vì các cover là all-intra (mọi khung đều là khung khóa)."))));

  const max = Math.log10(30000);
  const items = [
    [t("Ed25519 signature (not post-quantum)", "Chữ ký Ed25519 (không hậu lượng tử)"), 64, "prior"],
    ...(rerun ? [[t("Groth16 proof, compact (not post-quantum)", "Bằng chứng Groth16, dạng gọn (không hậu lượng tử)"), rerun.groth16.compact_proof_bytes, "real"]] : []),
    [t("RSA-2048 signature (not post-quantum)", "Chữ ký RSA-2048 (không hậu lượng tử)"), 256, "prior"],
    ...(rerun && rerun.plonk ? [[t("PLONK proof, JSON (not post-quantum)", "Bằng chứng PLONK, JSON (không hậu lượng tử)"), rerun.plonk.proof_json_bytes, "real"]] : []),
    [t("ML-DSA-44 signature", "Chữ ký ML-DSA-44"), base.ml_dsa.ml_dsa_44.signature_bytes, "real"],
    [t("ML-DSA-65 signature", "Chữ ký ML-DSA-65"), base.ml_dsa.ml_dsa_65.signature_bytes, "real"],
    [t("BDLOP opening proof (this work)", "Bằng chứng mở BDLOP (dự án này)"), base.bdlop_open_128.proof_bytes, "real", true],
    [t("Registered envelope in the video (this work)", "Envelope registered trong video (dự án này)"), base.bdlop_open_128.in_video_envelope_bytes.registered, "real", true],
    [t("In-band envelope in the video (this work)", "Envelope in-band trong video (dự án này)"), base.bdlop_open_128.in_video_envelope_bytes.in_band, "real", true],
    [t("ISW21 envelope (recorded; assumption broken)", "Envelope ISW21 (đã ghi lại; giả định đã bị phá)"), base.isw21_recorded.in_video_envelope_bytes, "real"],
  ];
  root.append(widget(t("Proof and signature sizes (log scale)", "Kích thước bằng chứng và chữ ký (thang log)"),
    ...items.map(([name, bytes, kind, ours]) => el("div", { class: `cmp-row${ours ? " ours" : ""}` }, el("span", { class: "name" }, name, " ", badge(kind)),
      bar(Math.log10(bytes) / max, { kind: ours ? "good" : kind === "prior" ? "muted" : "", label: `${fmtInt(bytes)} B` }))),
    el("p", { class: "small" }, t("Other post-quantum proof systems ", "Các hệ bằng chứng hậu lượng tử khác "), badge("cited"),
      t(": hash-based STARKs are typically tens to a few hundred kB; the lattice system LaBRADOR (Beullens and Seiler, CRYPTO 2023) is about 50 kB for large circuits. Not measured here.",
        ": STARK dựa trên hash thường từ hàng chục đến vài trăm kB; hệ lattice LaBRADOR (Beullens và Seiler, CRYPTO 2023) khoảng 50 kB cho mạch lớn. Không đo ở đây.")),
    el("p", { class: "small muted" }, t("Each step on the log scale is 10 times larger. Pairing-based Groth16 is tiny but a quantum computer breaks it; post-quantum objects are kilobytes.",
      "Mỗi bậc trên thang log lớn gấp 10 lần. Groth16 dựa trên pairing rất nhỏ nhưng máy tính lượng tử phá được; các đối tượng hậu lượng tử cỡ kilobyte."))));
}

function sectionCapacity(root) {
  const fpsOf = new Map(cases.map((c) => [c.cover, c.fps.split("/").map(Number).reduce((a, b) => a / b)]));
  const cap = v3.tables["Carrier capacity"];
  const reg = base.bdlop_open_128.in_video_envelope_bytes.registered * 8, inb = base.bdlop_open_128.in_video_envelope_bytes.in_band * 8;
  const rows = cap.rows.map((r, i) => {
    const scan = v3.capacity_scans[i] || {};
    const fps = fpsOf.get(r[0]) || 30000 / 1001;
    const perFrame = Number(r[3]) / 100;
    return [r[0], carrierName(scan.carrier), r[1], fmtInt(Math.round(perFrame)), `${dec(reg / perFrame / fps)} s`, `${dec(inb / perFrame / fps)} s`, r[5], r[6]];
  });
  root.append(html(withTerms(t(`<h2 id="ch-21-capacity">4. Capacity: how much video the proof needs</h2>
    <p>Capacity is the number of [[carrier|carrier]] bits a video offers. Two carrier kinds exist (chapter 2): <b>magnitude</b> (least significant bit of a coefficient level) and <b>T1 sign</b> (the sign of a ±1 trailing coefficient). T1 offers about ten times more bits but is easier to detect (section 6).</p>`,
    `<h2 id="ch-21-capacity">4. Dung lượng: bằng chứng cần bao nhiêu video</h2>
    <p>Dung lượng là số bit [[carrier|carrier]] mà một video cung cấp. Có hai loại carrier (chương 2): <b>magnitude</b> (bit thấp nhất của mức hệ số) và <b>dấu T1</b> (dấu của một hệ số ±1 ở cuối). T1 cho nhiều bit hơn khoảng mười lần nhưng dễ bị phát hiện hơn (mục 6).</p>`))),
    widget(el("span", {}, t("Carrier capacity per video ", "Dung lượng carrier từng video "), badge("real")),
      dataTable(["Video", "Carrier", t("Frames", "Số khung"), t("Bits per frame", "Bit mỗi khung"), t("Video needed (registered)", "Video cần (registered)"), t("Video needed (in-band)", "Video cần (in-band)"), t("Registered fits", "Vừa registered"), t("In-band fits", "Vừa in-band")], rows,
        { num: [2, 3, 4, 5], hl: (r) => r[6] === "no" }),
      el("p", { class: "small muted" }, t(`"Video needed" = envelope bits (${fmtInt(reg)} registered, ${fmtInt(inb)} in-band) ÷ mean bits per frame ÷ frame rate. Real embedding also needs sync and chunk headers and uses the worst stretch, not the mean, so the "fits" columns are the final word. Highlighted: does not fit.`,
        `"Video cần" = số bit envelope (${fmtInt(reg)} registered, ${fmtInt(inb)} in-band) ÷ số bit trung bình mỗi khung ÷ tốc độ khung. Nhúng thật còn cần header sync và chunk, và dùng đoạn tệ nhất chứ không dùng trung bình, nên cột "fits" (yes/no) mới là kết luận cuối. Tô sáng: không vừa.`))),
    callout("info", t("At QP 22 most 10-second CIF clips (coastguard, container, hall) held the registered proof with the magnitude carrier. City did not: it offers 71 508 magnitude bits against 69 928 needed, and the headers and worst stretch tip it over; the T1 carrier gives it over seven times more room. The in-band envelope needs about twice the video. Lower quality settings (higher QP) leave fewer non-zero coefficients and less room.",
      "Ở QP 22, đa số clip CIF 10 giây (coastguard, container, hall) chứa được bằng chứng registered với carrier magnitude. City thì không: nó có 71 508 bit magnitude so với 69 928 bit cần, và phần header cùng đoạn tệ nhất làm nó vượt mức; carrier T1 cho nó chỗ rộng hơn bảy lần. Envelope in-band cần khoảng gấp đôi lượng video. Thiết lập chất lượng thấp hơn (QP cao hơn) để lại ít hệ số khác 0 hơn và ít chỗ hơn.")));
}

function sectionSecurity(root) {
  root.append(html(withTerms(t(`<h2 id="ch-21-security">5. Security: how many tries to break it</h2>
    <p>A security level of <b>n bits</b> means the best known attack needs about 2<sup>n</sup> basic steps. Each extra bit doubles the work. A [[quantum computer]] helps in two ways: [[grover|Grover's algorithm]] halves the exponent of a plain search, and [[shor|Shor's algorithm]] breaks RSA and elliptic curves outright. Lattice problems ([[sis|SIS]], [[lwe|LWE]]) have no known quantum shortcut beyond a small gain.</p>`,
    `<h2 id="ch-21-security">5. Bảo mật: cần bao nhiêu lần thử để phá</h2>
    <p>Mức bảo mật <b>n bit</b> nghĩa là tấn công tốt nhất đã biết cần khoảng 2<sup>n</sup> bước cơ bản. Mỗi bit thêm làm công việc gấp đôi. Một [[quantum computer|máy tính lượng tử]] giúp theo hai cách: [[grover|thuật toán Grover]] chia đôi số mũ của một phép tìm kiếm thường, và [[shor|thuật toán Shor]] phá thẳng RSA và đường cong elliptic. Các bài toán lattice ([[sis|SIS]], [[lwe|LWE]]) chưa có lối tắt lượng tử nào được biết ngoài một mức lợi nhỏ.</p>`))));

  const weakest = Math.min(...LAYERS.map((l) => l.quantum));
  root.append(widget(el("span", {}, t("Each layer of this system ", "Từng lớp của hệ thống này "), badge("real")),
    dataTable([t("What the attacker tries", "Kẻ tấn công thử làm gì"), t("Classical bits", "Bit cổ điển"), t("Quantum bits", "Bit lượng tử"), t("Where the number comes from", "Con số lấy từ đâu")],
      LAYERS.map((l) => [l.name, l.classical, l.quantum, l.note]), { num: [1, 2], hl: (r) => r[2] === weakest }),
    el("p", { class: "small muted" }, t("Highlighted: the weakest layers. A chain is as strong as its weakest link, so the whole system is rated 128 bits against a quantum attacker.",
      "Tô sáng: các lớp yếu nhất. Sợi xích chỉ chắc bằng mắt xích yếu nhất, nên cả hệ thống được xếp mức 128 bit trước kẻ tấn công lượng tử."))));

  const ours = t(" (this work)", " (dự án này)");
  const all = [...LAYERS.map((l) => ({ name: `${l.name}${ours}`, classical: l.classical, quantum: l.quantum })),
    ...data.security_references.map((r) => ({ name: r.name, classical: r.classical, quantum: r.quantum }))];
  let pick = 0, rate = SPEEDS[1].value, quantum = false;
  const out = el("div");
  const draw = () => {
    const item = all[pick];
    const bits = quantum ? item.quantum : item.classical;
    if (bits === null || bits === undefined) {
      out.replaceChildren(el("p", { class: "bad-cell" }, item.classical < 80
        ? t("Already broken: this was done in practice with ordinary computers.", "Đã bị phá: việc này đã được làm trong thực tế bằng máy tính thường.")
        : t("Broken by Shor's algorithm: a large quantum computer solves it in polynomial time (hours, not ages). The number of tries is no longer the limit.",
          "Bị thuật toán Shor phá: một máy tính lượng tử lớn giải nó trong thời gian đa thức (vài giờ, không phải hàng thời đại). Số lần thử không còn là giới hạn nữa.")));
      return;
    }
    out.replaceChildren(el("div", { class: "grid3" },
      stat(t("Tries needed", "Số lần thử cần"), `2^${bits}`, `≈ 10^${(bits * Math.log10(2)).toFixed(0)}`),
      stat(t("Time at this speed", "Thời gian ở tốc độ này"), bruteForceTime(bits, rate), quantum ? t("generous to the attacker: quantum steps are far slower than classical ones", "rộng rãi cho kẻ tấn công: bước lượng tử chậm hơn bước cổ điển rất nhiều") : "")));
  };
  root.append(widget(el("span", {}, t("Brute-force calculator ", "Máy tính vét cạn "), badge("model")),
    el("div", { class: "controls" }, el("label", {}, t("Target ", "Mục tiêu "), select(all.map((a, i) => ({ value: i, label: a.name })), pick, (x) => { pick = Number(x); draw(); }))),
    el("div", { class: "controls" }, buttons(SPEEDS, rate, (x) => { rate = x; draw(); })),
    el("div", { class: "controls" }, buttons([{ value: false, label: t("Classical attacker", "Kẻ tấn công cổ điển") }, { value: true, label: t("Quantum attacker", "Kẻ tấn công lượng tử") }], quantum, (x) => { quantum = x; draw(); })),
    out,
    el("p", { class: "small muted" }, t(`Time = 2^bits ÷ tries per second. The universe is about ${UNIVERSE_YEARS.toExponential(2)} years old. The Bitcoin figure counts SHA-256 hashes on special chips, the largest computing effort that exists.`,
      `Thời gian = 2^bit ÷ số lần thử mỗi giây. Vũ trụ khoảng ${UNIVERSE_YEARS.toExponential(2).replace(".", ",")} năm tuổi. Con số Bitcoin đếm số hash SHA-256 trên chip chuyên dụng, nỗ lực tính toán lớn nhất hiện có.`))));
  draw();

  let q = false;
  const cmp = el("div");
  const drawCmp = () => {
    cmp.replaceChildren(...PARTS.flatMap((part) => {
      const mine = LAYERS.filter((l) => l.part === part.key).map((l) => ({ ...l, ours: true }));
      const refs = data.security_references.filter((r) => part.refs.includes(r.family) && !(part.key === "signature" && r.name === "ML-DSA-65"));
      return [el("div", { class: "cmp-group" }, part.title),
        ...[...mine, ...refs].map((r) => {
          const bits = q ? r.quantum : r.classical;
          const broken = bits === null || bits === undefined;
          return el("div", { class: `cmp-row${r.ours ? " ours" : ""}` }, el("span", { class: "name" }, r.ours ? `${r.name.split(":")[0]}${ours}` : r.name, " ", badge(r.ours ? "real" : "cited")),
            bar(broken ? 0 : bits / 256, { kind: broken ? "bad" : bits >= 128 ? "good" : "warn", mark: 0.5,
              label: broken ? (r.classical < 80 ? t("broken today", "đã bị phá") : t("broken by Shor", "bị Shor phá")) : t(`${bits} bits`, `${bits} bit`) }));
        })];
    }));
  };
  root.append(widget(t("Each part, compared with what others use", "Từng phần, so với những gì nơi khác dùng"),
    el("div", { class: "controls" }, buttons([{ value: false, label: t("Classical", "Cổ điển") }, { value: true, label: t("Quantum", "Lượng tử") }], q, (x) => { q = x; drawCmp(); })),
    el("div", { class: "legend-row" }, el("span", {}, t("black line = 128 bits, the usual target", "vạch đen = 128 bit, mục tiêu thông thường")), el("span", { class: "ok-cell" }, t("green ≥ 128", "xanh ≥ 128")),
      el("span", {}, t("orange < 128", "cam < 128")), el("span", { class: "bad-cell" }, t("red = broken", "đỏ = đã bị phá"))),
    cmp));
  drawCmp();

  root.append(callout("warn", withTerms(t("<b>Read these numbers with care.</b> Lattice bit levels come from the [[core-svp|core-SVP]] cost model (the cost of the best known lattice reduction, one common convention); other models give somewhat higher numbers. The cited figures use each standard's own convention. The cryptography here is self-implemented and has not been audited, so an implementation bug could matter more than any of these numbers.",
    "<b>Đọc các con số này cẩn thận.</b> Mức bit lattice lấy từ mô hình chi phí [[core-svp|core-SVP]] (chi phí của phép rút gọn lattice tốt nhất đã biết, một quy ước phổ biến); các mô hình khác cho số cao hơn một chút. Các con số trích dẫn dùng quy ước riêng của từng chuẩn. Phần mật mã ở đây tự cài đặt và chưa được kiểm toán, nên một lỗi cài đặt có thể quan trọng hơn bất kỳ con số nào ở đây."))));
}

function sectionHiding(root) {
  const cls = v3.tables["Targeted classical steganalysis"];
  const flagged = cls.rows.filter((r) => r.slice(1, 5).some((x, i) => i >= 2 && Number(x) < 0.05));
  const ml = Object.entries(v3.tables).find(([k]) => k.startsWith("Learned"));
  root.append(html(withTerms(t(`<h2 id="ch-21-hiding">6. Can a detector tell?</h2>
    <p>[[steganalysis|Steganalysis]] tries to tell stego videos from clean ones. Two kinds were run. <b>Classical tests</b> look for the statistical traces of bit flipping; a p-value below 0.05 means "probably changed". <b>Learned detectors</b> are trained on pairs of clean and stego frames; their error rate P<sub>E</sub> is 0.5 when they can only guess and 0 when they are always right.</p>`,
    `<h2 id="ch-21-hiding">6. Bộ phát hiện có nhận ra không?</h2>
    <p>[[steganalysis|Steganalysis]] cố phân biệt video stego với video sạch. Đã chạy hai loại. <b>Phép thử cổ điển</b> tìm dấu vết thống kê của việc lật bit; p-value dưới 0,05 nghĩa là "có lẽ đã bị sửa". <b>Bộ phát hiện học máy</b> được huấn luyện trên các cặp khung sạch và stego; tỉ lệ lỗi P<sub>E</sub> của chúng là 0,5 khi chỉ đoán mò và 0 khi luôn đúng.</p>`))));
  const flaggedNames = flagged.map((r) => r[0]).join(", ") || t("none", "không có");
  root.append(widget(el("span", {}, t("Classical tests ", "Phép thử cổ điển "), badge("real")),
    el("p", {}, t(`${cls.rows.length - flagged.length} of ${cls.rows.length} videos pass every test. Flagged (p < 0.05): ${flaggedNames}. These use the T1 sign carrier without spreading; spreading the changes over more frames raises the p-value above 0.05.`,
      `${cls.rows.length - flagged.length} / ${cls.rows.length} video qua mọi phép thử. Bị đánh dấu (p < 0,05): ${flaggedNames}. Các video này dùng carrier dấu T1 không trải đều; trải thay đổi ra nhiều khung hơn nâng p-value lên trên 0,05.`)),
    el("details", {}, el("summary", {}, t("All p-values", "Mọi p-value")), dataTable(cls.header, cls.rows, { num: [1, 2, 3, 4, 5, 6], hl: (r) => flagged.includes(r) }))));
  const mlTitle = t(ml[0].replace(/^Learned steganalysis/, "Trained and tested on"),
    ml[0].replace(/^Learned steganalysis \((\d+) frame pairs, clips: (.*)\)$/, "Huấn luyện và kiểm tra trên $1 cặp khung, clip: $2"));
  root.append(widget(el("span", {}, t("Learned detectors ", "Bộ phát hiện học máy "), badge("real")),
    el("p", { class: "small" }, mlTitle),
    ...ml[1].rows.map((r) => el("div", { class: "cmp-row" }, el("span", { class: "name small" }, `${r[1]} (${r[0].replace(/_/g, " ")})`),
      bar(Number(r[2]) / 0.5, { kind: Number(r[2]) >= 0.4 ? "good" : "warn", mark: 1, label: `P_E ${t(r[2], String(r[2]).replace(".", ","))} · AUC ${t(r[3], String(r[3]).replace(".", ","))}` }))),
    el("p", { class: "small muted" }, t("The full bar is 0.5 (pure guessing). \"Leave one clip out\" tests on a clip the detector never saw, the realistic case; there the best detector errs 42–45 % of the time. With paired training the best reaches 36 %: weak, but better than a coin.",
      "Thanh đầy là 0,5 (đoán mò hoàn toàn). \"Leave one clip out\" kiểm tra trên một clip bộ phát hiện chưa từng thấy, trường hợp thực tế; ở đó bộ phát hiện tốt nhất sai 42–45 % số lần. Khi huấn luyện theo cặp, bộ tốt nhất đạt 36 %: yếu, nhưng tốt hơn tung đồng xu."))));
}

function sectionReliability(root) {
  const checked = cases.filter((c) => c.replay_rejected !== null);
  const robustCols = Object.keys(data.robust[0].cases);
  root.append(html(t(`<h2 id="ch-21-reliability">7. Does it work every time?</h2>`, `<h2 id="ch-21-reliability">7. Lần nào cũng chạy đúng không?</h2>`)),
    el("div", { class: "grid3" },
      stat(t("Clean stego video accepted", "Video stego sạch được chấp nhận"), `${cases.filter((c) => c.verify_reason === "ok").length} / ${cases.length}`, t("every run, from the video alone", "mọi lần chạy, chỉ từ video")),
      stat(t("Replay rejected", "Phát lại bị từ chối"), `${checked.filter((c) => c.replay_rejected).length} / ${checked.length}`, t(`the same proof shown twice; checked on ${checked.length} runs`, `cùng bằng chứng đưa ra hai lần; kiểm tra trên ${checked.length} lần chạy`)),
      stat(t("1-bit tamper rejected", "Sửa 1 bit bị từ chối"), `${checked.filter((c) => c.tamper_rejected).length} / ${checked.length}`, t("one bit of the video flipped", "lật một bit của video"))));
  const accept = t("accept", "chấp nhận"), reject = t("reject", "từ chối");
  root.append(widget(el("span", {}, t("Robust mode after re-encoding and tampering ", "Chế độ robust sau khi mã hóa lại và sửa đổi "), badge("real")),
    el("p", { class: "small" }, t("The lattice proof itself is fragile on purpose: any re-encode breaks it. The separate robust mode (chapter 17) should survive normal re-encoding and still catch edits. ✓ = the expected outcome, ✗ = not.",
      "Bản thân bằng chứng lattice cố ý dễ vỡ: mã hóa lại bất kỳ đều làm hỏng nó. Chế độ robust riêng (chương 17) phải sống sót qua mã hóa lại thông thường mà vẫn bắt được chỉnh sửa. ✓ = kết quả như mong đợi, ✗ = không.")),
    dataTable([t("Run", "Lần chạy"), ...robustCols.map((c) => c.replace(/_/g, " "))],
      data.robust.map((r) => [`${r.clip} ${r.mode}`, ...robustCols.map((c) => {
        const x = r.cases[c];
        return el("span", { class: x.as_expected ? "ok-cell" : "bad-cell", title: t(`expected ${x.expected}, got ${x.valid ? "accept" : "reject"}`, `mong đợi ${x.expected}, nhận ${x.valid ? accept : reject}`) },
          `${x.as_expected ? "✓" : "✗"} ${x.valid ? accept : reject}`);
      })])),
    el("p", { class: "small muted" }, t("Every edit (patch, dropped or swapped frame, recolour, downscale) is caught. Strong compression (x264 CRF 28) removes the mark in most runs, and Main-profile CABAC re-encoding failed once.",
      "Mọi chỉnh sửa (dán vá, bỏ hoặc đổi chỗ khung, đổi màu, thu nhỏ) đều bị bắt. Nén mạnh (x264 CRF 28) xóa mất dấu trong phần lớn các lần chạy, và mã hóa lại CABAC Main profile hỏng một lần."))));
}

function sectionLimits(root) {
  root.append(html(t(`<h2 id="ch-21-needs">8. What the verifier needs</h2>
    <ul>
      <li><b>Memory:</b> 1–3 GB for one CIF video; 4CIF with the default 8 analysis workers peaks near 7 GB (set <code>ZKSTEGO_ANALYSIS_WORKERS=2</code>). These are run notes, not measured per case.</li>
      <li><b>Software:</b> Python 3.12, ffmpeg/ffprobe 8 with libx264. No GPU, no trusted setup file.</li>
      <li><b>Inputs:</b> the stego video, the issuer's ML-DSA public key, the signed registry, the sync key and a fresh session challenge.</li>
      <li><b>Not needed:</b> the original cover video or any file sent beside the video.</li>
    </ul>
    <h2 id="ch-21-not-measured">9. What this benchmark does not show</h2>
    <ul>
      <li>One run per video; no spread over repeated runs for the end-to-end times.</li>
      <li>One host (a laptop, single-threaded crypto). Server CPUs will differ.</li>
      <li>Memory was not recorded per run.</li>
      <li>VMAF uses the default model (v0.6.1), tuned for living-room TV viewing.</li>
      <li>Only all-intra Xiph test clips (CIF and 4CIF). No phone, screen or HD footage in this sweep.</li>
      <li>Earlier-project and cited figures were not re-run here; they come from different clips and settings.</li>
    </ul>`,
    `<h2 id="ch-21-needs">8. Người xác minh cần gì</h2>
    <ul>
      <li><b>Bộ nhớ:</b> 1–3 GB cho một video CIF; 4CIF với 8 worker phân tích mặc định đạt đỉnh gần 7 GB (đặt <code>ZKSTEGO_ANALYSIS_WORKERS=2</code>). Đây là ghi chú khi chạy, không đo riêng từng trường hợp.</li>
      <li><b>Phần mềm:</b> Python 3.12, ffmpeg/ffprobe 8 có libx264. Không cần GPU, không cần file trusted setup.</li>
      <li><b>Đầu vào:</b> video stego, khóa công khai ML-DSA của issuer, registry đã ký, sync key và một thử thách phiên mới.</li>
      <li><b>Không cần:</b> video cover gốc hay bất kỳ file nào gửi kèm video.</li>
    </ul>
    <h2 id="ch-21-not-measured">9. Benchmark này không cho thấy gì</h2>
    <ul>
      <li>Mỗi video chạy một lần; không có độ phân tán qua nhiều lần chạy cho thời gian end-to-end.</li>
      <li>Một máy (một laptop, mật mã chạy một luồng). CPU máy chủ sẽ khác.</li>
      <li>Bộ nhớ không được ghi lại cho từng lần chạy.</li>
      <li>VMAF dùng mô hình mặc định (v0.6.1), tinh chỉnh cho việc xem TV trong phòng khách.</li>
      <li>Chỉ có clip thử Xiph all-intra (CIF và 4CIF). Không có video điện thoại, quay màn hình hay HD trong đợt chạy này.</li>
      <li>Các con số của dự án trước và con số trích dẫn không được chạy lại ở đây; chúng đến từ clip và thiết lập khác.</li>
    </ul>`)));
}

export default {
  async render(root) {
    root.append(
      ...chapterHeader(21, t("Benchmark in plain numbers", "Benchmark bằng con số dễ hiểu"),
        withTerms(t("What a user would ask: does the video still look the same, how long does it take, how big is it, how much video is needed, and how hard is it to break? Numbers come from the v3 sweep (<code>benchmark/results/v3/</code>), one row per real Xiph test clip.",
          "Những điều người dùng sẽ hỏi: video còn trông như cũ không, mất bao lâu, lớn cỡ nào, cần bao nhiêu video, và khó phá đến đâu? Các con số lấy từ đợt chạy v3 (<code>benchmark/results/v3/</code>), mỗi hàng là một clip thử Xiph thật."))),
      idea(t("Idea in one sentence", "Ý chính trong một câu"), t("The hidden proof leaves the picture visually unchanged and the file the same size, and its weakest part would take 2<sup>128</sup> tries even for a quantum attacker; the price is a few minutes of Python work per 10-second clip.",
        "Bằng chứng ẩn giữ hình ảnh như cũ bằng mắt thường và file cùng kích thước, và phần yếu nhất của nó cần 2<sup>128</sup> lần thử ngay cả với kẻ tấn công lượng tử; cái giá là vài phút xử lý Python cho mỗi clip 10 giây.")),
      el("div", { class: "legend-row" }, badge("real"), t("measured in this repository", "đo trong repository này"), badge("prior"), t("measured by the earlier Groth16 project", "đo bởi dự án Groth16 trước"),
        badge("cited"), t("published figure", "con số đã công bố"), badge("model"), t("calculator", "máy tính mô phỏng")),
    );
    sectionScorecard(root);
    sectionQuality(root);
    sectionTime(root);
    sectionSize(root);
    sectionCapacity(root);
    sectionSecurity(root);
    sectionHiding(root);
    sectionReliability(root);
    sectionLimits(root);
    root.append(
      codeRef([
        { file: "benchmark/latticezk_video_e2e.py", what: t("end-to-end runs: embed, verify, replay and tamper checks", "các lần chạy end-to-end: nhúng, xác minh, kiểm tra phát lại và sửa bit") },
        { file: "benchmark/latticezk_lay_metrics.py", what: t("file size, bitrate and VMAF of the finished videos", "kích thước file, bitrate và VMAF của video hoàn chỉnh") },
        { file: "benchmark/results/v3/SUMMARY.md", what: t("the v3 tables (end to end, capacity, steganalysis, baselines)", "các bảng v3 (end-to-end, dung lượng, steganalysis, baseline)") },
        { file: "benchmark/results/v3/lay_metrics.json", what: t("per-video size, bitrate and VMAF", "kích thước, bitrate và VMAF từng video") },
        { file: "research/bdlop_params/CROSSCHECK.md", what: t("lattice security estimates from several estimators", "ước lượng bảo mật lattice từ nhiều bộ ước lượng") },
        { file: "benchmark/results/robust/robust_transcode_20261026_fp2.json", what: t("robust-mode re-encoding and tamper runs", "các lần chạy mã hóa lại và sửa đổi của chế độ robust") },
        { file: "explainer/tools/export_data.py", what: t("copies all of this into explainer/data/results.js, with the sources of the cited numbers", "chép tất cả vào explainer/data/results.js, kèm nguồn của các con số trích dẫn") },
      ]),
      takeaway(t(`Quality: VMAF ${VMAF_RANGE} against the cover. Size: unchanged. Proof: 8.7 kB, made in ${secs(PROVE_MS)} s and checked in ${secs(VERIFY_MS)} s. Whole run (embed + verify): ${RUN_MIN} minutes per clip in pure Python. Security: 128 bits or more at every layer, also against quantum computers. Hidden from classical tests except unspread T1; learned detectors do only a little better than guessing.`,
        `Chất lượng: VMAF ${VMAF_RANGE} so với cover. Kích thước: không đổi. Bằng chứng: 8,7 kB, tạo trong ${secs(PROVE_MS)} s và kiểm tra trong ${secs(VERIFY_MS)} s. Cả lần chạy (nhúng + xác minh): ${RUN_MIN} phút mỗi clip bằng Python thuần. Bảo mật: 128 bit trở lên ở mọi lớp, cả trước máy tính lượng tử. Qua mặt được phép thử cổ điển trừ T1 không trải đều; bộ phát hiện học máy chỉ tốt hơn đoán mò một chút.`)),
    );
  },
};
