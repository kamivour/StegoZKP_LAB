// Chapter 22: how the system is tested: the test levels, the unit-test workflow of
// scripts/repro.py, the inventory of test files and the results of the last run.

import { el, html, chapterHeader, idea, takeaway, callout, widget, badge, codeRef, withTerms, buttons, dataTable, flow, stat, fmtInt } from "../lib/ui.js";
import { t } from "../lib/i18n.js";
import data from "../../data/results.js";

const tests = data.unit_tests;
const run = tests.last_run;
const v3cases = data.v3.lay_metrics.cases;

// Script-style suites print [PASS]/[FAIL] and are not in the JUnit file. Counts from
// the same run (tmp/unit_tests.log, 2026-10-30).
const SCRIPT_RESULTS = {
  "test_lattice_pq_stack.py": [6, 6],
  "test_zkp_registry.py": [7, 7],
  "legacy/test_video_zkp_contract.py": [10, 10],
  "legacy/test_video_zkp_context_relation.py": [5, 5],
  "legacy/test_lattice_zkp.py": [9, 9],
};

const THEMES = [
  { key: "math", label: t("Lattice maths and the proof", "Toán lattice và bằng chứng"), match: /ring|bdlop|equality|kat|numeric_margins|linkage/ },
  { key: "binding", label: t("Binding the proof to the video", "Gắn bằng chứng với video"), match: /video_proof|video_pipeline|latticezk_cli|hardening/ },
  { key: "sessions", label: t("Sessions and replay", "Phiên và phát lại"), match: /session/ },
  { key: "signing", label: t("Signatures and registry", "Chữ ký và registry"), match: /pq_stack|registry|legacy\// },
  { key: "limits", label: t("Safety limits and fuzzing", "Giới hạn an toàn và fuzzing"), match: /tool_limits/ },
  { key: "eval", label: t("Benchmark tooling", "Công cụ benchmark"), match: /ml_steganalysis|q2_sweep/ },
  { key: "carriers", label: t("Hiding place: carriers, sync, chunks", "Chỗ giấu: carrier, sync, chunk"), match: /./ },
];
const themeOf = (file) => THEMES.find((theme) => theme.match.test(file));

// Levels of testing, from the smallest piece to the whole system.
function levels() {
  const checked = v3cases.filter((c) => c.replay_rejected !== null);
  const pytestFiles = tests.files.filter((f) => f.group !== "SCRIPT_SUITES").length;
  const scriptChecks = Object.values(SCRIPT_RESULTS).reduce((a, [p]) => a + p, 0);
  const passed = run.tests - run.failures - run.errors - run.skipped, failed = run.failures + run.errors;
  const attacked = checked.filter((c) => c.replay_rejected && c.tamper_rejected).length;
  const nScript = Object.keys(SCRIPT_RESULTS).length;
  const robustCases = Object.keys(data.robust[0].cases).length;
  return [
    { title: t("1. Syntax check", "1. Kiểm tra cú pháp"), what: t("Every Python file of the main code compiles.", "Mọi file Python của code chính đều biên dịch được."),
      size: t("97 files", "97 file"), when: t("every unit run", "mỗi lần chạy unit"), result: t("0 errors", "0 lỗi") },
    { title: t("2. Unit tests (pytest)", "2. Unit test (pytest)"),
      what: t("Each module alone: ring arithmetic, commitment, proof, statement, envelope, carriers, chunking, sessions. Most build tiny videos with ffmpeg on the fly.",
        "Từng module riêng: số học vành, cam kết, bằng chứng, statement, envelope, carrier, chia chunk, phiên. Đa số tự dựng video rất nhỏ bằng ffmpeg ngay khi chạy."),
      size: t(`${pytestFiles} files, ${fmtInt(run.tests)} tests`, `${pytestFiles} file, ${fmtInt(run.tests)} test`), when: t("every unit run and CI", "mỗi lần chạy unit và CI"),
      result: t(`${passed} passed, ${run.skipped} skipped, ${failed} failed`, `${passed} qua, ${run.skipped} bỏ qua, ${failed} lỗi`) },
    { title: t("3. Script suites", "3. Bộ test dạng script"), what: t("Older contract checks for the ML-DSA signer, the signed registry and the frozen legacy interfaces.",
        "Các kiểm tra hợp đồng cũ hơn cho bộ ký ML-DSA, registry đã ký và các giao diện legacy đã đóng băng."),
      size: t(`${nScript} files, ${scriptChecks} checks`, `${nScript} file, ${scriptChecks} kiểm tra`), when: t("every unit run and CI", "mỗi lần chạy unit và CI"), result: t(`${scriptChecks} passed`, `${scriptChecks} qua`) },
    { title: t("4. Known-answer tests", "4. Test đáp án biết trước (KAT)"),
      what: t("Fixed inputs must give byte-identical commitments, proofs and ids (research/bdlop_params/kat_v1–v3.json). Catches any silent change of the wire format. The browser copy of the lattice code in this site is checked against the same files.",
        "Đầu vào cố định phải cho cam kết, bằng chứng và id giống hệt từng byte (research/bdlop_params/kat_v1–v3.json). Bắt được mọi thay đổi ngầm của định dạng truyền. Bản sao code lattice chạy trong trình duyệt của trang này được kiểm tra với cùng các file đó."),
      size: t("3 parameter sets", "3 bộ tham số"), when: t("inside step 2; site: node explainer/tests/run_tests.mjs", "nằm trong bước 2; trang web: node explainer/tests/run_tests.mjs"), result: t("pass", "qua") },
    { title: t("5. Fuzzing", "5. Fuzzing"),
      what: t("Random and broken H.264 input thrown at the parsers and the full verifier. The only allowed outcome is a clean rejection, never a crash or a hang.",
        "Đưa đầu vào H.264 ngẫu nhiên và hỏng vào các bộ phân tích và toàn bộ người xác minh. Kết quả duy nhất được phép là từ chối gọn gàng, không bao giờ crash hay treo."),
      size: t("CAVLC 123 cases, CABAC 124 cases", "CAVLC 123 trường hợp, CABAC 124 trường hợp"), when: t("verifier fuzz in step 2; CABAC by hand", "fuzz người xác minh trong bước 2; CABAC chạy tay"), result: t("no unexpected exception", "không có exception bất ngờ") },
    { title: t("6. End-to-end runs", "6. Chạy end-to-end"),
      what: t("Real Xiph clips: embed, then verify from the stego video alone; then show the same proof twice (replay) and flip one bit of the file (tamper).",
        "Clip Xiph thật: nhúng, rồi xác minh chỉ từ video stego; sau đó đưa cùng bằng chứng hai lần (phát lại) và lật một bit của file (sửa bit)."),
      size: t(`${v3cases.length} runs, attacks on ${checked.length}`, `${v3cases.length} lần chạy, tấn công trên ${checked.length}`), when: t("evaluation sweep (hours)", "đợt chạy đánh giá (hàng giờ)"),
      result: t(`${v3cases.length}/${v3cases.length} verified; replay and tamper ${attacked}/${checked.length} rejected`, `${v3cases.length}/${v3cases.length} xác minh được; phát lại và sửa bit ${attacked}/${checked.length} bị từ chối`) },
    { title: t("7. Detector tests", "7. Test bộ phát hiện"), what: t("Classical and learned steganalysis try to tell stego from clean frames (chapter 21, section 6).", "Steganalysis cổ điển và học máy cố phân biệt khung stego với khung sạch (chương 21, mục 6)."),
      size: t("22 videos; 12 detector set-ups", "22 video; 12 cấu hình bộ phát hiện"), when: t("evaluation sweep", "đợt chạy đánh giá"), result: t("only unspread T1 flagged", "chỉ T1 không trải đều bị đánh dấu") },
    { title: t("8. Robust mode", "8. Chế độ robust"), what: t("Re-encode with x264, x265 and CABAC, or edit the video, and check accept or reject.", "Mã hóa lại bằng x264, x265 và CABAC, hoặc chỉnh sửa video, rồi kiểm tra chấp nhận hay từ chối."),
      size: t(`${data.robust.length} runs × ${robustCases} cases`, `${data.robust.length} lần chạy × ${robustCases} trường hợp`), when: t("by hand", "chạy tay"), result: t("edits all caught; CRF 28 removes the mark", "bắt được mọi chỉnh sửa; CRF 28 xóa mất dấu") },
  ];
}

const STEPS = [
  { title: t("Syntax check", "Kiểm tra cú pháp"), text: t("<code>py_compile</code> on 97 files", "<code>py_compile</code> trên 97 file"),
    detail: t("scripts/repro.py compiles every file under src/lattice_zk, src/transport, src/registry, src/core, src/bitstream, research/bdlop_params, benchmark and scripts. A syntax error anywhere stops the run here.",
      "scripts/repro.py biên dịch mọi file trong src/lattice_zk, src/transport, src/registry, src/core, src/bitstream, research/bdlop_params, benchmark và scripts. Một lỗi cú pháp ở bất kỳ đâu sẽ dừng lần chạy tại đây.") },
  { title: "pytest", text: t("29 files, one process", "29 file, một tiến trình"),
    detail: t("The files in the lists LATTICE_ZK_PYTEST and TOUCHED_MODULE_PYTEST of scripts/repro.py, run together. Tests that need the gitignored Xiph videos are marked needs_data and skip on a clean checkout. With --junit-xml the results go to a file; that file feeds this page.",
      "Các file trong danh sách LATTICE_ZK_PYTEST và TOUCHED_MODULE_PYTEST của scripts/repro.py, chạy chung. Test cần video Xiph (bị gitignore) được đánh dấu needs_data và bỏ qua khi checkout sạch. Với --junit-xml, kết quả ghi ra một file; file đó cấp dữ liệu cho trang này.") },
  { title: t("Script suites", "Bộ test dạng script"), text: t("5 files, each its own process", "5 file, mỗi file một tiến trình riêng"),
    detail: t("Each prints [PASS]/[FAIL]/[SKIP] per check and exits 0 (pass), 1 (fail) or 2 (a check was skipped, counted as OK).",
      "Mỗi file in [PASS]/[FAIL]/[SKIP] cho từng kiểm tra và thoát với mã 0 (qua), 1 (lỗi) hoặc 2 (có kiểm tra bị bỏ qua, vẫn tính là OK).") },
  { title: t("Summary", "Tổng kết"), text: t("one line per step", "một dòng cho mỗi bước"),
    detail: t("repro.py prints OK or FAIL per step and RESULT: PASS only if every step passed. The exit code is 0 or 1, which is what CI looks at.",
      "repro.py in OK hoặc FAIL cho từng bước và chỉ in RESULT: PASS khi mọi bước đều qua. Mã thoát là 0 hoặc 1, đó là thứ CI dựa vào.") },
];

export default {
  async render(root) {
    const passed = run.tests - run.failures - run.errors - run.skipped, failed = run.failures + run.errors;
    root.append(
      ...chapterHeader(22, t("How it is tested", "Hệ thống được kiểm thử thế nào"),
        t("Tests at eight levels, from \"does this file compile\" to \"does a detector notice the change in a real video\". This chapter lists them, shows the workflow that runs the quick ones, and gives the results of the last run.",
          "Kiểm thử ở tám cấp, từ \"file này có biên dịch được không\" đến \"bộ phát hiện có nhận ra thay đổi trong video thật không\". Chương này liệt kê các cấp, cho thấy quy trình chạy các test nhanh, và đưa kết quả của lần chạy gần nhất.")),
      idea(t("Idea in one sentence", "Ý chính trong một câu"), t("Small tests pin every piece of maths and every byte of the format; end-to-end runs then attack the finished video, and each attack must be rejected.",
        "Test nhỏ cố định từng phần toán và từng byte của định dạng; sau đó các lần chạy end-to-end tấn công video hoàn chỉnh, và mọi tấn công đều phải bị từ chối.")),
      el("div", { class: "grid3" },
        stat(t("Last unit run", "Lần chạy unit gần nhất"), t(`${passed} / ${run.tests} passed`, `${passed} / ${run.tests} qua`),
          t(`${run.skipped} skipped, ${failed} failed; ${run.timestamp.slice(0, 10)}`, `${run.skipped} bỏ qua, ${failed} lỗi; ${run.timestamp.slice(0, 10)}`)),
        stat(t("Run time", "Thời gian chạy"), t(`${Math.round(run.seconds / 60)} min`, `${Math.round(run.seconds / 60)} phút`), t("pytest part, one laptop", "phần pytest, một laptop")),
        stat("End-to-end", t(`${v3cases.length} / ${v3cases.length} verified`, `${v3cases.length} / ${v3cases.length} xác minh được`), t("real videos, v3 parameters", "video thật, tham số v3"))),
    );

    const lv = levels();
    root.append(html(t(`<h2 id="ch-22-levels">The eight levels</h2>`, `<h2 id="ch-22-levels">Tám cấp kiểm thử</h2>`)),
      widget(el("span", {}, t("Test levels ", "Các cấp kiểm thử "), badge("real")),
        dataTable([t("Level", "Cấp"), t("What it checks", "Kiểm tra gì"), t("Size", "Quy mô"), t("When it runs", "Khi nào chạy"), t("Last result", "Kết quả gần nhất")], lv.map((l) => [l.title, l.what, l.size, l.when, l.result])),
        el("p", { class: "small muted" }, t("Levels 1–3 are the unit run below (about 10 minutes). Levels 6–8 need the Xiph videos and hours of compute; their numbers are in chapter 21.",
          "Cấp 1–3 là lần chạy unit bên dưới (khoảng 10 phút). Cấp 6–8 cần video Xiph và hàng giờ tính toán; các con số của chúng ở chương 21."))));

    let active = 0;
    const detail = el("div");
    const chain = el("div");
    const draw = () => {
      chain.replaceChildren(flow(STEPS.map((s, i) => ({ title: s.title, text: s.text, state: i === active ? "on" : "pass", onclick: () => { active = i; draw(); } }))));
      detail.replaceChildren(el("p", {}, STEPS[active].detail));
    };
    root.append(html(t(`<h2 id="ch-22-workflow">The unit-test workflow</h2>
      <p>One command runs levels 1–3. CI runs the same command on every push (GitHub Actions, Ubuntu, Python 3.12).</p>`,
      `<h2 id="ch-22-workflow">Quy trình unit test</h2>
      <p>Một lệnh chạy cấp 1–3. CI chạy cùng lệnh đó ở mỗi lần push (GitHub Actions, Ubuntu, Python 3.12).</p>`)),
      el("pre", { class: "cmd" }, "python scripts/repro.py unit-tests --junit-xml benchmark/results/v3/unit_tests.junit.xml"),
      widget(t("Click a step", "Bấm vào một bước"), chain, detail));
    draw();

    let theme = "all";
    const table = el("div");
    const drawTable = () => {
      const rows = tests.files.filter((f) => theme === "all" || themeOf(f.file).key === theme).map((f) => {
        const name = f.file.split("/").pop();
        let result;
        if (f.group === "SCRIPT_SUITES") {
          const [ok, total] = SCRIPT_RESULTS[f.file] || [];
          result = ok === undefined ? "—" : el("span", { class: ok === total ? "ok-cell" : "bad-cell" }, t(`${ok} / ${total} passed`, `${ok} / ${total} qua`));
        } else {
          const r = run.per_file[name];
          if (!r) result = t("not run", "không chạy");
          else {
            const bad = r.failed + r.error;
            result = el("span", { class: bad ? "bad-cell" : "ok-cell", title: (r.messages || []).join("\n") },
              t(`${r.passed} passed${r.skipped ? `, ${r.skipped} skipped` : ""}${bad ? `, ${bad} failed` : ""}`,
                `${r.passed} qua${r.skipped ? `, ${r.skipped} bỏ qua` : ""}${bad ? `, ${bad} lỗi` : ""}`));
          }
        }
        return [el("code", {}, f.file), f.about || "—", themeOf(f.file).label, result];
      });
      table.replaceChildren(dataTable([t("File (src/runtest/)", "File (src/runtest/)"), t("What it tests", "Kiểm tra gì"), t("Area", "Mảng"), t("Last run", "Lần chạy gần nhất")], rows),
        el("p", { class: "small muted" }, t(`${rows.length} files. Hover a result to see skip reasons.`,
          `${rows.length} file. Rê chuột lên kết quả để xem lý do bỏ qua. Mô tả lấy từ docstring của file test nên giữ tiếng Anh.`)));
    };
    root.append(html(t(`<h2 id="ch-22-inventory">Every test file</h2>`, `<h2 id="ch-22-inventory">Mọi file test</h2>`)),
      widget(el("span", {}, t("Test inventory ", "Danh mục test "), badge("real")),
        el("div", { class: "controls" }, buttons([{ value: "all", label: t("All", "Tất cả") }, ...THEMES.map((theme) => ({ value: theme.key, label: theme.label }))], theme, (x) => { theme = x; drawTable(); })),
        table));
    drawTable();

    const skips = Object.entries(run.per_file).flatMap(([file, r]) => (r.messages || []).map((m) => [file, m]));
    const when = run.timestamp.slice(0, 16).replace("T", " ");
    root.append(html(t(`<h2 id="ch-22-results">Results of the last run</h2>`, `<h2 id="ch-22-results">Kết quả lần chạy gần nhất</h2>`)),
      widget(el("span", {}, t(`Run of ${when} `, `Lần chạy lúc ${when} `), badge("real")),
        el("div", { class: "grid3" },
          stat("pytest", t(`${fmtInt(run.tests)} tests`, `${fmtInt(run.tests)} test`), `${run.seconds} s`),
          stat(t("Failed", "Lỗi"), String(failed), failed ? t("see the table above", "xem bảng ở trên") : t("none", "không có")),
          stat(t("Skipped", "Bỏ qua"), String(run.skipped), t("reasons below", "lý do bên dưới"))),
        skips.length ? dataTable([t("File", "File"), t("Skip reason", "Lý do bỏ qua")], skips) : null,
        el("p", { class: "small muted" }, t("Skips are expected: one test checks POSIX file permissions and cannot apply on Windows (Windows uses access-control lists, tested separately); one needs a Xiph video that is not in the repository.",
          "Các lần bỏ qua là bình thường: một test kiểm tra quyền file POSIX và không áp dụng được trên Windows (Windows dùng danh sách kiểm soát truy cập, được test riêng); một test cần một video Xiph không có trong repository."))));

    root.append(html(withTerms(t(`<h2 id="ch-22-attacks">What the end-to-end attacks prove</h2>
      <ul>
        <li><b>[[replay|Replay]]:</b> the verifier accepts a video, then sees the same video again with the same session. The one-use [[session challenge]] is already consumed, so the second check must fail. It did on every run checked.</li>
        <li><b>1-bit tamper:</b> one bit in the middle of the stego file is flipped. The video digest or the extracted proof changes, so the proof no longer matches. Rejected on every run checked.</li>
        <li><b>Verifier mistakes vs bad videos:</b> a wrong key or a missing setting raises an error (the operator must fix it); anything wrong with the video only gives "invalid" with a reason. Tests check both sides of that split.</li>
      </ul>`,
      `<h2 id="ch-22-attacks">Các tấn công end-to-end chứng minh điều gì</h2>
      <ul>
        <li><b>[[replay|Phát lại]]:</b> người xác minh chấp nhận một video, rồi thấy lại cùng video đó với cùng phiên. [[session challenge|Thử thách phiên]] dùng một lần đã bị dùng, nên lần kiểm tra thứ hai phải thất bại. Điều đó đúng ở mọi lần chạy được kiểm tra.</li>
        <li><b>Sửa 1 bit:</b> lật một bit ở giữa file stego. Digest của video hoặc bằng chứng trích ra thay đổi, nên bằng chứng không còn khớp. Bị từ chối ở mọi lần chạy được kiểm tra.</li>
        <li><b>Lỗi của người xác minh và video xấu:</b> sai khóa hoặc thiếu một thiết lập thì ném lỗi (người vận hành phải sửa); mọi vấn đề ở video chỉ cho kết quả "không hợp lệ" kèm lý do. Các test kiểm tra cả hai phía của sự phân tách đó.</li>
      </ul>`))),
      callout("warn", t("What tests cannot show: that the maths is secure. Tests show the code does what the specification says. Security rests on the proofs in <code>docs/proofs/</code> and on the hardness of the lattice problems, and the code has not had an outside audit.",
        "Điều test không chứng minh được: toán học có an toàn hay không. Test cho thấy code làm đúng như đặc tả. Bảo mật dựa vào các chứng minh trong <code>docs/proofs/</code> và độ khó của các bài toán lattice, và code chưa được kiểm toán độc lập.")));

    root.append(html(t(`<h2 id="ch-22-run">Run them yourself</h2>
      <p>From <code>VideoLevel/</code>, with Python 3.12 and ffmpeg 8 on the path:</p>`,
      `<h2 id="ch-22-run">Tự chạy</h2>
      <p>Từ <code>VideoLevel/</code>, với Python 3.12 và ffmpeg 8 trong PATH:</p>`)),
      el("pre", { class: "cmd" }, [
        "# levels 1-3 (about 10 minutes, no data needed)",
        "sh scripts/run_unit_tests.sh            # or: powershell -File scripts\\run_unit_tests.ps1",
        "",
        "# one file, or one test",
        "python -m pytest -q src/runtest/test_latticezk_bdlop.py",
        "",
        "# browser lattice code against the known-answer files",
        "node explainer/tests/run_tests.mjs",
        "",
        "# one real end-to-end run with replay and tamper checks (10-15 minutes)",
        "sh scripts/prepare_data.sh && sh scripts/reproduce_small.sh",
      ].join("\n")),
      codeRef([
        { file: "scripts/repro.py", what: t("the unit-test workflow and the lists of test files", "quy trình unit test và danh sách các file test") },
        { file: "src/runtest/conftest.py", what: t("<code>needs_data</code> marker: skip when a video is missing", "marker <code>needs_data</code>: bỏ qua khi thiếu video") },
        { file: "research/bdlop_params/kat_v3.json", what: t("known-answer vectors of the production parameter set", "vector đáp án biết trước của bộ tham số production") },
        { file: "src/runtest/test_video_tool_limits.py", what: t("resource limits and the verifier fuzz", "giới hạn tài nguyên và fuzz người xác minh") },
        { file: "benchmark/latticezk_video_e2e.py", what: t("end-to-end runs with the replay and tamper attacks", "các lần chạy end-to-end với tấn công phát lại và sửa bit") },
        { file: "../.github/workflows/videolevel-latticezk.yml", what: t("CI job", "job CI") },
      ]),
      takeaway(t(`${fmtInt(run.tests)} unit tests and ${Object.values(SCRIPT_RESULTS).reduce((a, [p]) => a + p, 0)} script checks pass on the last run, with 2 expected skips. Every end-to-end run verified, and every replay and tamper attempt was rejected.`,
        `${fmtInt(run.tests)} unit test và ${Object.values(SCRIPT_RESULTS).reduce((a, [p]) => a + p, 0)} kiểm tra script đều qua ở lần chạy gần nhất, với 2 lần bỏ qua như dự kiến. Mọi lần chạy end-to-end đều xác minh được, và mọi lần thử phát lại và sửa bit đều bị từ chối.`)),
    );
  },
};
