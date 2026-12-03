// Chapter 18: the earlier Groth16 design against this lattice design, with log-scale bars.
// BDLOP and ML-DSA numbers come from the v3 baseline run; Groth16 and PLONK numbers come from
// re-running the earlier project on the same host (benchmark/latticezk_groth16_rerun.py).

import { el, html, chapterHeader, idea, takeaway, callout, widget, badge, codeRef, withTerms, buttons, bar, dataTable, fmtInt } from "../lib/ui.js";
import { t } from "../lib/i18n.js";
import data from "../../data/results.js";

export default {
  async render(root) {
    const rerun = data.groth16 && data.groth16.groth16 ? data.groth16 : null;
    const g = rerun && rerun.groth16;
    const p = rerun && rerun.plonk;
    const c = data.crypto_v3.timings_ms;
    const NA = t("not measured", "chưa đo");
    const num = (x, digits = 1) => t(x.toFixed(digits), x.toFixed(digits).replace(".", ","));
    const sec = (ms, digits = 2) => num(ms / 1000, digits);
    const ratio = g ? Math.round(8672 / g.compact_proof_bytes) : 67;

    root.append(
      ...chapterHeader(18, t("Groth16 vs lattice", "Groth16 và lattice"),
        withTerms(t("The earlier version of this project used [[groth16|Groth16]], a pairing-based [[snark|SNARK]]. Its proofs are tiny, but Shor's algorithm breaks pairings, and it needs a [[trusted setup]]. This chapter puts the two side by side, measured on the same computer.",
          "Phiên bản trước của dự án dùng [[groth16|Groth16]], một [[snark|SNARK]] dựa trên pairing. Bằng chứng của nó rất nhỏ, nhưng thuật toán Shor phá được pairing, và nó cần một [[trusted setup]]. Chương này đặt hai thiết kế cạnh nhau, đo trên cùng một máy."))),
      idea(t("Idea in one sentence", "Ý chính trong một câu"), t(`The lattice proof is about ${ratio} times bigger, but post-quantum and without a trusted setup.`,
        `Bằng chứng lattice lớn hơn khoảng ${ratio} lần, nhưng hậu lượng tử và không cần trusted setup.`)),
    );

    // v3 baseline rows. The Groth16 row has no numbers in the v3 baseline table ("--");
    // fill it from the re-run, or drop it if the re-run is missing.
    const rows = data.v3.tables.Baselines.rows
      .map((r) => {
        if (r[3] !== "--") return r;
        return g ? [r[0], r[1], r[2], String(g.compact_proof_bytes), String(g.prove_ms_median), String(g.verify_ms_median), r[6]] : null;
      })
      .filter(Boolean);
    if (p) rows.push(["PLONK (snarkjs, BN254)", "no", "yes", String(p.compact_proof_bytes ?? p.proof_json_bytes), String(p.prove_ms_median), String(p.verify_ms_median), "universal"]);
    let metric = 3;
    const metricName = { 3: t("In-video bytes", "Byte trong video"), 4: t("Prove (ms)", "Chứng minh (ms)"), 5: t("Verify (ms)", "Xác minh (ms)") };
    const out = el("div");
    const draw = () => {
      const vals = rows.map((r) => Number(r[metric]));
      const maxLog = Math.log10(Math.max(...vals)) + 0.3;
      out.replaceChildren(...rows.flatMap((r, i) => [
        el("div", { class: "small" }, `${r[0]}${r[1] === "yes" ? "" : ` (PQ: ${r[1]})`}`),
        bar(Math.max(0.02, Math.log10(Math.max(1, vals[i])) / maxLog), { kind: r[1] === "yes" ? (r[2] === "yes" ? "good" : "") : "bad", label: fmtInt(vals[i]) }),
      ]));
    };
    root.append(widget(el("span", {}, t("Side by side, same computer (log scale) ", "Cạnh nhau, cùng máy (thang log) "), badge("real")),
      buttons(Object.entries(metricName).map(([v, label]) => ({ value: Number(v), label })), metric, (v) => { metric = v; draw(); }),
      out,
      el("p", { class: "small muted" }, g
        ? t("Green: post-quantum and zero-knowledge. Red: not post-quantum. ML-DSA is a signature, not a ZK proof: it shows who signed but reveals the public key. Groth16 and PLONK times are medians and include starting Node.js for each command, as the earlier project ran them.",
          "Xanh: hậu lượng tử và không tiết lộ tri thức. Đỏ: không hậu lượng tử. ML-DSA là chữ ký, không phải bằng chứng ZK: nó cho biết ai ký nhưng lộ khóa công khai. Thời gian Groth16 và PLONK là trung vị và gồm cả thời gian khởi động Node.js cho mỗi lệnh, đúng như dự án trước chạy.")
        : t("Groth16 has not been re-run on this computer yet, so its row is left out.", "Groth16 chưa được chạy lại trên máy này, nên hàng của nó bị bỏ ra."))));
    draw();

    root.append(
      dataTable(["", t("Groth16 (earlier project)", "Groth16 (dự án trước)"), t("BDLOP lattice (this project)", "Lattice BDLOP (dự án này)")], [
        [t("Hard problem", "Bài toán khó"), t("discrete log / pairings on BN254", "logarit rời rạc / pairing trên BN254"), t("Module-SIS and Module-LWE", "Module-SIS và Module-LWE")],
        [t("Quantum computer", "Máy tính lượng tử"), t("broken by Shor", "bị Shor phá"), t("no known quantum attack", "chưa có tấn công lượng tử nào được biết")],
        [t("Setup", "Thiết lập"), t("trusted ceremony per circuit; leaked toxic waste = forged proofs", "nghi thức tin cậy cho mỗi mạch; lộ \"toxic waste\" = giả được bằng chứng"), t("transparent: key from a hash", "minh bạch: khóa sinh từ hash")],
        [t("What it proves", "Chứng minh gì"),
          rerun ? t(`camera registry membership + video binding (${fmtInt(rerun.circuit_constraints)} constraints)`, `thành viên registry camera + ràng buộc video (${fmtInt(rerun.circuit_constraints)} constraint)`)
            : t("camera registry membership + video binding", "thành viên registry camera + ràng buộc video"),
          t("knowledge of a commitment opening, bound to the video statement", "biết cách mở một cam kết, gắn với statement của video")],
        [t("Proof size", "Kích thước bằng chứng"), g ? `${fmtInt(g.compact_proof_bytes)} B` : NA, t("8,672 B proof; 8,741 B registered envelope", "bằng chứng 8 672 B; envelope registered 8 741 B")],
        [t("Proving key", "Khóa chứng minh"), g ? `${num(g.zkey_bytes / 2 ** 20)} MiB` : NA, t("none: public matrix derived from a 32-byte seed", "không có: ma trận công khai sinh từ seed 32 byte")],
        [t("Prove / verify (median, this computer)", "Chứng minh / xác minh (trung vị, máy này)"), g ? `${sec(g.prove_ms_median)} s / ${sec(g.verify_ms_median)} s` : NA,
          `${sec(c.prove.median)} s / ${sec(c.verify.median)} s`],
        [t("CPU cores busy while proving", "Số nhân CPU bận khi chứng minh"), g ? t(`about ${num(g.cpu_utilisation)} of ${rerun.host.logical_cores}`, `khoảng ${num(g.cpu_utilisation)} / ${rerun.host.logical_cores}`) : NA, t("1 (pure Python, one thread)", "1 (Python thuần, một luồng)")],
        [t("Peak memory while proving", "Bộ nhớ đỉnh khi chứng minh"), g ? `${fmtInt(g.prove_peak_rss_mib)} MiB` : NA, t("one Python process", "một tiến trình Python")],
        [t("Carriers needed", "Số carrier cần"), t("about 1–2 kbit", "khoảng 1–2 kbit"), t("about 70 kbit: needs longer or higher-quality clips", "khoảng 70 kbit: cần clip dài hơn hoặc chất lượng cao hơn")],
      ]),
      callout("note", withTerms(t(`<b>CPU and GPU.</b> snarkjs proves on the CPU only (WebAssembly with worker threads)${g ? `; it kept about ${num(g.cpu_utilisation)} cores busy` : ""}. ${rerun && rerun.host.gpu ? `The computer has a GPU (${rerun.host.gpu}); neither prover uses it. ` : ""}In theory a Groth16 prover spends most of its time on multi-scalar multiplication over elliptic-curve points. GPU libraries speed this up well for circuits with millions of constraints; at about ${rerun ? fmtInt(rerun.circuit_constraints) : "9,000"} constraints, copying data to the GPU eats most of the gain. The BDLOP prover spends its time on products of degree-256 polynomials (NTT), the same work as ML-DSA, which optimised CPU code does in microseconds. A GPU does not help at this size either. The lattice time here comes from pure Python, not from the mathematics.`,
        `<b>CPU và GPU.</b> snarkjs chứng minh chỉ trên CPU (WebAssembly với worker thread)${g ? `; nó giữ khoảng ${num(g.cpu_utilisation)} nhân bận` : ""}. ${rerun && rerun.host.gpu ? `Máy có GPU (${rerun.host.gpu}); cả hai prover đều không dùng. ` : ""}Về lý thuyết, prover Groth16 dành phần lớn thời gian cho multi-scalar multiplication trên điểm đường cong elliptic. Thư viện GPU tăng tốc việc này tốt với mạch hàng triệu constraint; ở mức khoảng ${rerun ? fmtInt(rerun.circuit_constraints) : "9 000"} constraint, việc chép dữ liệu sang GPU ăn gần hết lợi ích. Prover BDLOP dành thời gian cho phép nhân đa thức bậc 256 (NTT), cùng loại việc với ML-DSA, mà code CPU tối ưu làm trong vài micro giây. GPU cũng không giúp gì ở kích thước này. Thời gian lattice ở đây là do Python thuần, không phải do toán.`))),
      p ? callout("note", withTerms(t(`<b>PLONK</b> (same circuit, universal setup instead of one ceremony per circuit) takes ${sec(p.prove_ms_median, 1)} s to prove and needs a ${num(p.zkey_bytes / 2 ** 20)} MiB proving key. It removes the per-circuit ceremony but is still broken by Shor.`,
        `<b>PLONK</b> (cùng mạch, setup phổ quát thay vì một nghi thức cho mỗi mạch) mất ${sec(p.prove_ms_median, 1)} s để chứng minh và cần khóa chứng minh ${num(p.zkey_bytes / 2 ** 20)} MiB. Nó bỏ được nghi thức cho từng mạch nhưng vẫn bị Shor phá.`))) : "",
      callout("note", withTerms(t("The size gap is fundamental: lattice proofs carry vectors of thousands of numbers, while Groth16 needs three curve points. The two proofs also prove different statements, so compare cost classes, not exact numbers.",
        "Khoảng cách kích thước là bản chất: bằng chứng lattice mang các vector hàng nghìn số, còn Groth16 chỉ cần ba điểm trên đường cong. Hai bằng chứng cũng chứng minh các statement khác nhau, nên hãy so cấp chi phí, không so từng con số."))),
      html(withTerms(t(`<h2>Other options (short)</h2>
      <ul>
        <li><b>Hash-based STARKs</b>: post-quantum and transparent, but proofs are tens to hundreds of kB.</li>
        <li><b>Newer lattice proofs</b> (LNP22, LaBRADOR): prove richer statements, LaBRADOR gives proofs of about 50–60 kB even for very large statements.</li>
        <li><b>A plain ML-DSA signature</b>: 2.4–3.3 kB and fast, but not zero-knowledge: it reveals which key signed.</li>
      </ul>
      <p>Chapter 19 lists papers for each.</p>`,
      `<h2>Các lựa chọn khác (tóm tắt)</h2>
      <ul>
        <li><b>STARK dựa trên hash</b>: hậu lượng tử và minh bạch, nhưng bằng chứng dài hàng chục đến hàng trăm kB.</li>
        <li><b>Bằng chứng lattice mới hơn</b> (LNP22, LaBRADOR): chứng minh được statement phong phú hơn, LaBRADOR cho bằng chứng khoảng 50–60 kB ngay cả với statement rất lớn.</li>
        <li><b>Một chữ ký ML-DSA thuần</b>: 2,4–3,3 kB và nhanh, nhưng không phải zero-knowledge: nó lộ khóa nào đã ký.</li>
      </ul>
      <p>Chương 19 liệt kê bài báo cho từng lựa chọn.</p>`))),
      codeRef([
        { file: "benchmark/results/v3/baselines.json", what: t("BDLOP and ML-DSA on this computer", "BDLOP và ML-DSA trên máy này") },
        { file: "benchmark/latticezk_groth16_rerun.py", what: t("re-runs the earlier Groth16 project on the same computer", "chạy lại dự án Groth16 cũ trên cùng máy") },
        { file: "benchmark/results/v3/groth16_rerun.json", what: t("Groth16 and PLONK numbers used here", "số Groth16 và PLONK dùng ở đây") },
        { file: "src/legacy/", what: t("the Groth16-era code, kept for traceability only", "code thời Groth16, chỉ giữ để truy vết") },
      ]),
      takeaway(t("Groth16: 129-byte proofs, broken by quantum computers, trusted setup per circuit. BDLOP: about 8.7 kB proofs, post-quantum, no trusted setup, and its speed is in the same range even in pure Python.",
        "Groth16: bằng chứng 129 byte, bị máy tính lượng tử phá, cần trusted setup cho mỗi mạch. BDLOP: bằng chứng khoảng 8,7 kB, hậu lượng tử, không cần trusted setup, và tốc độ cùng cỡ dù viết bằng Python thuần.")),
    );
  },
};
