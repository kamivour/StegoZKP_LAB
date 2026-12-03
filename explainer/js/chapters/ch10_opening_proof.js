// Chapter 10: Fiat-Shamir with aborts, live: prove with an attempt log, verify, tamper,
// attempt histogram, and a 1-D picture of why rejection sampling hides the secret.

import { el, html, chapterHeader, idea, takeaway, callout, widget, badge, codeRef, withTerms, buttons, dataTable, fmtInt, shortHex } from "../lib/ui.js";
import { t } from "../lib/i18n.js";
import * as L from "../lib/lattice.js";
import { utf8, toHex } from "../lib/hash.js";
import data from "../../data/results.js";

const later = () => new Promise((resolve) => setTimeout(resolve, 20));

export default {
  async render(root) {
    const v3 = L.PRODUCTION;
    const measuredTries = data.v3.baselines.bdlop_open_128.mean_attempts.prove;
    root.append(
      ...chapterHeader(10, t("Opening proof with aborts", "Bằng chứng mở có hủy"),
        withTerms(t("The holder proves it knows the short r behind its commitment, without showing r. The trick, from Lyubashevsky (2009), is to <em>throw away</em> any answer that could leak r and try again. It is the same trick ML-DSA uses.",
          "Holder chứng minh mình biết r ngắn nằm sau cam kết, mà không đưa ra r. Mẹo của Lyubashevsky (2009) là <em>vứt bỏ</em> mọi câu trả lời có thể làm lộ r rồi thử lại. ML-DSA cũng dùng đúng mẹo này."))),
      idea(t("Idea in one sentence", "Ý chính trong một câu"), t("Hide the secret c·r under a much bigger random mask y, and only send z = y + c·r when it lands in a zone where every secret would look the same.",
        "Giấu bí mật c·r dưới một mặt nạ ngẫu nhiên y lớn hơn nhiều, và chỉ gửi z = y + c·r khi nó rơi vào vùng mà mọi bí mật trông như nhau.")),
      html(withTerms(t(`<h2>The protocol</h2>
      <ol>
        <li>Draw a fresh [[mask]] y with coefficients in [−γ+1, γ], γ = 2<sup>17</sup>. Compute w = B<sub>1</sub>·y.</li>
        <li>[[challenge|Challenge]]: c = SampleInBall(Hash(parameters ‖ statement ‖ commitment ‖ w)), 60 coefficients ±1.</li>
        <li>[[response|Response]]: z = y + c·r.</li>
        <li>If any coefficient of z has |z<sub>i</sub>| &gt; B = γ − κ − 1, <b>abort</b> and go back to step 1.</li>
        <li>Proof π = (32-byte seed of c, z packed into ${v3.responseBits}-bit numbers).</li>
      </ol>
      <p><b>Verify:</b> check ‖z‖<sub>∞</sub> ≤ B, compute w' = B<sub>1</sub>·z − c·t<sub>1</sub>, and check Hash(… ‖ w') gives the same seed. It works because B<sub>1</sub>·z − c·B<sub>1</sub>·r = B<sub>1</sub>·y = w.</p>`,
      `<h2>Giao thức</h2>
      <ol>
        <li>Rút một [[mask|mặt nạ]] y mới với hệ số trong [−γ+1, γ], γ = 2<sup>17</sup>. Tính w = B<sub>1</sub>·y.</li>
        <li>[[challenge|Thử thách]]: c = SampleInBall(Hash(tham số ‖ statement ‖ cam kết ‖ w)), 60 hệ số ±1.</li>
        <li>[[response|Trả lời]]: z = y + c·r.</li>
        <li>Nếu có hệ số nào của z với |z<sub>i</sub>| &gt; B = γ − κ − 1, <b>hủy</b> và quay lại bước 1.</li>
        <li>Bằng chứng π = (seed 32 byte của c, z đóng gói thành các số ${v3.responseBits} bit).</li>
      </ol>
      <p><b>Xác minh:</b> kiểm tra ‖z‖<sub>∞</sub> ≤ B, tính w' = B<sub>1</sub>·z − c·t<sub>1</sub>, và kiểm tra Hash(… ‖ w') cho cùng seed. Cách này đúng vì B<sub>1</sub>·z − c·B<sub>1</sub>·r = B<sub>1</sub>·y = w.</p>`))),
    );

    // --------------------------------------------- 1-D rejection picture
    const G = 20, S = 5, W = 460, H = 150;
    const canvas = el("canvas", { class: "plot", width: W, height: H, style: { maxWidth: "100%" } });
    let mode = "raw";
    const drawHist = () => {
      const ctx = canvas.getContext("2d");
      const css = getComputedStyle(document.documentElement);
      const c1 = css.getPropertyValue("--accent").trim() || "#36c";
      const c2 = css.getPropertyValue("--bad").trim() || "#c33";
      const ink = css.getPropertyValue("--ink-3").trim() || "#888";
      ctx.clearRect(0, 0, W, H);
      const lo = -G - S, hi = G + S, span = hi - lo + 1, bw = W / span;
      const bound = G - S;
      for (const [shift, color, off] of [[+S, c1, 0], [-S, c2, bw / 2]]) {
        ctx.fillStyle = color;
        for (let z = lo; z <= hi; z++) {
          const y = z - shift;
          let p = y > -G && y <= G ? 1 : 0;
          if (mode === "reject" && Math.abs(z) > bound) p = 0;
          if (p) ctx.fillRect((z - lo) * bw + off, 20, bw / 2 - 1, H - 40);
        }
      }
      ctx.fillStyle = ink;
      ctx.font = "12px sans-serif";
      ctx.fillText(t(`z = y + c·r, mask y uniform in [−${G - 1}, ${G}], c·r = +${S} (blue) or −${S} (red)`,
        `z = y + c·r, mặt nạ y đều trong [−${G - 1}, ${G}], c·r = +${S} (xanh) hoặc −${S} (đỏ)`), 4, 14);
      if (mode === "reject") {
        ctx.strokeStyle = ink; ctx.setLineDash([4, 3]);
        for (const z of [-bound, bound]) { const x = (z - lo + (z > 0 ? 1 : 0)) * bw; ctx.beginPath(); ctx.moveTo(x, 18); ctx.lineTo(x, H - 18); ctx.stroke(); }
        ctx.setLineDash([]);
      }
      ctx.fillText(String(lo), 2, H - 4); ctx.fillText(String(hi), W - 22, H - 4); ctx.fillText("0", (0 - lo) * bw, H - 4);
    };
    const note = el("p", { class: "small" });
    const setNote = () => {
      note.innerHTML = mode === "raw"
        ? t("Without aborts the two ranges are shifted: a z near the right edge means c·r was positive. <b>That leaks the secret.</b>",
          "Không hủy thì hai khoảng bị lệch nhau: một z gần mép phải nghĩa là c·r dương. <b>Điều đó làm lộ bí mật.</b>")
        : t(`With aborts only |z| ≤ ${G - S} is sent. In that zone both colours are flat and identical: z tells nothing about c·r. The price: some tries are thrown away.`,
          `Có hủy thì chỉ gửi |z| ≤ ${G - S}. Trong vùng đó cả hai màu đều phẳng và giống hệt nhau: z không nói gì về c·r. Cái giá: một số lần thử bị bỏ đi.`);
    };
    root.append(widget(el("span", {}, t("Why aborting hides the secret (one coefficient) ", "Vì sao hủy giúp giấu bí mật (một hệ số) "), badge("model")),
      buttons([{ value: "raw", label: t("Send every z", "Gửi mọi z") }, { value: "reject", label: t("Abort outside the bound", "Hủy khi vượt giới hạn") }], mode, (v) => { mode = v; drawHist(); setNote(); }),
      canvas, note));
    drawHist(); setNote();
    window.addEventListener("themechange", drawHist);

    // --------------------------------------------- live prove / verify
    let params = L.PARAMS.v3;
    let statementText = t("statement bytes (chapter 12 builds the real 274-byte one)", "byte statement (chương 12 dựng statement thật 274 byte)");
    let state = null;
    const log = el("div");
    const result = el("div");
    const stmtInput = el("input", { type: "text", value: statementText, size: 44, oninput: () => { statementText = stmtInput.value; } });
    const proveBtn = el("button", { class: "btn primary", type: "button" }, t("Prove", "Chứng minh"));
    const verifyBtn = el("button", { class: "btn", type: "button", disabled: true }, t("Verify", "Xác minh"));
    const tamperBtn = el("button", { class: "btn", type: "button", disabled: true }, t("Flip 1 bit of the proof, verify", "Đảo 1 bit của bằng chứng, xác minh"));
    const otherBtn = el("button", { class: "btn", type: "button", disabled: true }, t("Verify against another statement", "Xác minh với statement khác"));
    const show = (label, res, ms) => result.replaceChildren(el("div", { class: `callout ${res.valid ? "good" : "bad"}` },
      html(`<b>${label}:</b> ${res.valid ? t("valid ✓", "hợp lệ ✓") : t("rejected ✗", "bị từ chối ✗")} (${res.reason}), ${ms.toFixed(0)} ms`)));

    proveBtn.onclick = async () => {
      proveBtn.disabled = true;
      result.replaceChildren(el("p", { class: "small muted" }, t("Proving…", "Đang chứng minh…")));
      log.replaceChildren();
      await later();
      const r = L.sampleRandomness(params);
      const m = L.encodePayload(params, utf8("credential"));
      const commitment = L.commit(params, m, r);
      const attempts = [];
      const t0 = performance.now();
      const p = L.prove(params, utf8(statementText), commitment, r, { onAttempt: (a) => attempts.push(a) });
      const ms = performance.now() - t0;
      state = { commitment, proof: p.proof, statement: utf8(statementText) };
      const send = t("send", "gửi");
      const rows = attempts.slice(-12).map((a) => [a.attempt, fmtInt(a.maxAbs), fmtInt(params.responseBound), a.accepted ? send : t("abort", "hủy")]);
      log.replaceChildren(
        dataTable([t("Try", "Lần thử"), "max |z_i|", t("bound B", "giới hạn B"), t("result", "kết quả")], rows, { num: [0, 1, 2], hl: (row) => row[3] === send }),
        html(`<p class="small">${t(`${p.attempts} tries, ${ms.toFixed(0)} ms. Proof: <b>${fmtInt(p.proof.length)} B</b>, starts <span class="mono">${shortHex(toHex(p.proof.subarray(0, 32)), 8)}</span>. Expected tries for ${params.name}: ${(1 / params.acceptanceProbability).toFixed(2)}.`,
          `${p.attempts} lần thử, ${ms.toFixed(0)} ms. Bằng chứng: <b>${fmtInt(p.proof.length)} B</b>, bắt đầu bằng <span class="mono">${shortHex(toHex(p.proof.subarray(0, 32)), 8)}</span>. Số lần thử kỳ vọng cho ${params.name}: ${(1 / params.acceptanceProbability).toFixed(2).replace(".", ",")}.`)}</p>`));
      result.replaceChildren();
      for (const b of [verifyBtn, tamperBtn, otherBtn]) b.disabled = false;
      proveBtn.disabled = false;
    };
    verifyBtn.onclick = () => { const t0 = performance.now(); const res = L.verify(params, state.statement, state.commitment, state.proof); show(t("Verify", "Xác minh"), res, performance.now() - t0); };
    tamperBtn.onclick = () => {
      const bad = state.proof.slice(); const i = 40 + Math.floor(Math.random() * (bad.length - 41)); bad[i] ^= 1 << Math.floor(Math.random() * 8);
      const t0 = performance.now(); show(t(`Bit flipped in byte ${i}`, `Đảo bit ở byte ${i}`), L.verify(params, state.statement, state.commitment, bad), performance.now() - t0);
    };
    otherBtn.onclick = () => { const t0 = performance.now(); show(t("Other statement", "Statement khác"), L.verify(params, utf8(statementText + "!"), state.commitment, state.proof), performance.now() - t0); };

    root.append(widget(el("span", {}, t("Prove and verify in your browser ", "Chứng minh và xác minh trong trình duyệt "), badge("live")),
      el("div", { class: "controls" },
        buttons([{ value: "v3", label: "Production v3" }, { value: "toy", label: t("Toy", "Đồ chơi") }], "v3", (v) => { params = L.PARAMS[v]; for (const b of [verifyBtn, tamperBtn, otherBtn]) b.disabled = true; log.replaceChildren(); result.replaceChildren(); }),
        el("label", {}, "Statement ", stmtInput)),
      el("div", { class: "controls" }, proveBtn, verifyBtn, tamperBtn, otherBtn),
      log, result,
      el("p", { class: "small muted" }, t("Same code as the Python reference: it reproduces kat_v3.json byte for byte. A flipped bit either breaks the bound check or changes w', so the hash seed no longer matches.",
        "Cùng code với bản tham chiếu Python: nó tái tạo kat_v3.json đúng từng byte. Một bit bị đảo hoặc làm hỏng kiểm tra giới hạn, hoặc làm đổi w', nên seed hash không còn khớp."))));

    // --------------------------------------------- histogram of attempts
    const histOut = el("div");
    const histBtn = el("button", { class: "btn", type: "button" }, t("Make 20 v3 proofs", "Tạo 20 bằng chứng v3"));
    histBtn.onclick = async () => {
      histBtn.disabled = true;
      const counts = [];
      const p = L.PARAMS.v3;
      const r = L.sampleRandomness(p);
      const c = L.commit(p, L.encodePayload(p, utf8("x")), r);
      for (let i = 0; i < 20; i++) {
        histOut.textContent = t(`proof ${i + 1} of 20…`, `bằng chứng ${i + 1} / 20…`);
        await later();
        counts.push(L.prove(p, utf8(`s${i}`), c, r).attempts);
      }
      const max = Math.max(...counts);
      const mean = counts.reduce((a, b) => a + b, 0) / counts.length;
      const rows = [];
      for (let k = 1; k <= max; k++) rows.push([k, "█".repeat(counts.filter((x) => x === k).length) || "·"]);
      const theory = 1 / p.acceptanceProbability, acc = (p.acceptanceProbability * 100).toFixed(0);
      histOut.replaceChildren(dataTable([t("Tries", "Lần thử"), t("Proofs", "Bằng chứng")], rows, { num: [0] }),
        html(`<p class="small">${t(`Mean ${mean.toFixed(2)} tries; theory ${theory.toFixed(2)} (acceptance ${acc} %). The measured Python benchmark mean for v3 was ${measuredTries}.`,
          `Trung bình ${mean.toFixed(2).replace(".", ",")} lần thử; lý thuyết ${theory.toFixed(2).replace(".", ",")} (tỉ lệ chấp nhận ${acc} %). Benchmark Python đo được trung bình ${String(measuredTries).replace(".", ",")} cho v3.`)}</p>`));
      histBtn.disabled = false;
    };
    root.append(widget(el("span", {}, t("How many tries? ", "Bao nhiêu lần thử? "), badge("live")), histBtn, histOut));

    root.append(
      html(withTerms(t(`<h2>Two safety details</h2>
      <p><b>[[hedged mask|Hedged masks]].</b> If the same mask y were ever used with two different challenges, two responses z, z' would give (c − c')·r, and r would leak. The mask seed is therefore a hash of fresh randomness <em>and</em> the statement, commitment and r. A broken random generator still yields different masks for different statements.</p>
      <p><b>[[relaxed opening|Relaxed opening]].</b> From two proofs with the same w one can extract a short r̄ and a small c̄ with B<sub>1</sub>·r̄ = c̄·t<sub>1</sub>. That is weaker than "the prover knows exactly r", but it is the standard lattice guarantee, and it still binds by Module-SIS with a larger norm (the binding estimate in chapter 11 uses it).</p>`,
      `<h2>Hai chi tiết an toàn</h2>
      <p><b>[[hedged mask|Mặt nạ hedged]].</b> Nếu cùng một mặt nạ y từng được dùng với hai thử thách khác nhau, hai câu trả lời z, z' sẽ cho ra (c − c')·r, và r bị lộ. Vì vậy seed của mặt nạ là hash của ngẫu nhiên mới <em>và</em> statement, cam kết và r. Bộ sinh ngẫu nhiên có hỏng thì vẫn cho mặt nạ khác nhau với các statement khác nhau.</p>
      <p><b>[[relaxed opening|Relaxed opening]].</b> Từ hai bằng chứng có cùng w, ta trích ra được một r̄ ngắn và một c̄ nhỏ với B<sub>1</sub>·r̄ = c̄·t<sub>1</sub>. Điều này yếu hơn "prover biết đúng r", nhưng đó là đảm bảo chuẩn trong lattice, và nó vẫn ràng buộc theo Module-SIS với chuẩn lớn hơn (ước lượng ràng buộc ở chương 11 dùng nó).</p>`))),
      callout("warn", withTerms(t("The Python reference, and this port, are not [[constant time]]. The number of aborts and the timing of each step depend on the secret. That is fine for research, not for a device an attacker can time.",
        "Bản tham chiếu Python, và bản chuyển này, không chạy [[constant time]]. Số lần hủy và thời gian của từng bước phụ thuộc bí mật. Như vậy ổn cho nghiên cứu, nhưng không ổn cho thiết bị mà kẻ tấn công đo được thời gian."))),
      codeRef([
        { file: "src/lattice_zk/opening_proof.py", line: 149, what: t("<code>prove_with_stats</code>: the abort loop (at most 512 tries, line 33)", "<code>prove_with_stats</code>: vòng lặp hủy (tối đa 512 lần thử, dòng 33)") },
        { file: "src/lattice_zk/opening_proof.py", line: 134, what: t("<code>_respond</code>: z = y + c·r and the bound check", "<code>_respond</code>: z = y + c·r và kiểm tra giới hạn") },
        { file: "src/lattice_zk/opening_proof.py", line: 184, what: t("<code>verify</code>: bound check, w' = B₁z − c·t₁, seed comparison", "<code>verify</code>: kiểm tra giới hạn, w' = B₁z − c·t₁, so sánh seed") },
        { file: "src/lattice_zk/opening_proof.py", line: 87, what: "<code>hedged_mask_key</code>" },
        { file: "src/lattice_zk/sampling.py", line: 60, what: t("<code>mask_vector</code> and <code>challenge_poly</code> (line 69)", "<code>mask_vector</code> và <code>challenge_poly</code> (dòng 69)") },
      ]),
      takeaway(t(`Send z = y + c·r only when it falls inside a zone where every secret looks alike; otherwise abort and retry. About 6 tries on average (measured ${measuredTries}), an ${fmtInt(v3.proofBytes)}-byte proof, and verification is one matrix product and one hash.`,
        `Chỉ gửi z = y + c·r khi nó rơi vào vùng mà mọi bí mật trông như nhau; nếu không thì hủy và thử lại. Trung bình khoảng 6 lần thử (đo được ${String(measuredTries).replace(".", ",")}), bằng chứng ${fmtInt(v3.proofBytes)} byte, và xác minh chỉ là một phép nhân ma trận cộng một hash.`)),
    );
  },
};
