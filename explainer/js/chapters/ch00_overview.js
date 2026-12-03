// Chapter 0: the whole system in one page, with a clickable pipeline and the headline numbers.

import {
  el, html, chapterHeader, idea, takeaway, callout, widget, badge, codeRef, withTerms, flow, stat, fmtInt,
} from "../lib/ui.js";
import { t } from "../lib/i18n.js";
import data from "../../data/results.js";

// Median proof timings of the v3 crypto benchmark, for the text below.
const PROVE_MS = Math.round(data.crypto_v3.timings_ms.prove.median), VERIFY_MS = Math.round(data.crypto_v3.timings_ms.verify.median);
const secs = (ms) => { const s = (ms / 1000).toFixed(2); return t(s, s.replace(".", ",")); };
import * as L from "../lib/lattice.js";

// One box per pipeline step; `n` is the chapter that explains it.
const EMBED = [
  { title: t("Cover video", "Video cover"), n: 1, text: t("A normal H.264 file.", "Một file H.264 bình thường."),
    more: t("The input is an ordinary [[h.264|H.264]] file, for example encoded by ffmpeg/libx264. Every frame is an [[idr|IDR frame]] by default. Nothing secret happens here.",
      "Đầu vào là một file [[h.264|H.264]] bình thường, ví dụ mã hóa bằng ffmpeg/libx264. Mặc định mọi khung đều là [[idr|khung IDR]]. Ở bước này chưa có gì bí mật.") },
  { title: t("Find carriers", "Tìm carrier"), n: 2, text: t("One hiding spot per 4x4 block.", "Mỗi khối 4x4 một chỗ giấu."),
    more: t("The parser walks every [[4x4 block]] of luma and picks at most one [[carrier]]: a coefficient whose lowest bit can change without breaking the file, and that the verifier can find again in the stego video.",
      "Parser duyệt qua mọi [[4x4 block|khối 4x4]] của luma và chọn tối đa một [[carrier]]: một hệ số mà bit thấp nhất có thể đổi mà không làm hỏng file, và người xác minh tìm lại được trong video stego.") },
  { title: t("Keyed order + chunks", "Thứ tự theo khóa + chunk"), n: 3, text: t("Sync key shuffles carriers; data is cut into chunks.", "Sync key xáo trộn carrier; dữ liệu được cắt thành chunk."),
    more: t("The [[sync key]] puts the carriers in a secret [[keyed order]]. The data is cut into [[chunk|ZKBC chunks]], one per segment of 100 frames. A [[placeholder envelope]] of the right length fixes the layout first.",
      "[[sync key|Sync key]] sắp các carrier theo một [[keyed order|thứ tự bí mật theo khóa]]. Dữ liệu được cắt thành [[chunk|chunk ZKBC]], mỗi segment 100 khung một chunk. Một [[placeholder envelope|envelope giữ chỗ]] đúng độ dài cố định bố cục trước.") },
  { title: t("Statement", "Statement"), n: 12, text: t("274 public bytes: video, carriers, session, registry.", "274 byte công khai: video, carrier, phiên, registry."),
    more: t("The [[statement]] names the relation, the [[parameter set]], the [[registry]], the verifier's [[session challenge]], the [[positions hash]] and the [[video commitment]]. The proof will be bound to exactly these bytes.",
      "[[statement|Statement]] ghi rõ quan hệ, [[parameter set|bộ tham số]], [[registry]], [[session challenge]] của người xác minh, [[positions hash]] và [[video commitment]]. Bằng chứng sẽ ràng buộc vào đúng các byte này.") },
  { title: t("Lattice proof", "Bằng chứng lattice"), n: 8, text: t("BDLOP opening proof, ~8.7 kB.", "Opening proof BDLOP, ~8,7 kB."),
    more: t("The holder proves in zero knowledge that it knows the opening of a [[bdlop|BDLOP]] [[commitment]] (its credential). The proof is a Fiat–Shamir-with-aborts [[opening proof]], the same skeleton as ML-DSA. Chapter 8 walks through it step by step.",
      "Holder chứng minh zero-knowledge rằng mình biết opening của một [[commitment|cam kết]] [[bdlop|BDLOP]] (credential của holder). Bằng chứng là một [[opening proof]] Fiat–Shamir-with-aborts, cùng khung với ML-DSA. Chương 8 đi qua từng bước.") },
  { title: t("Write bits", "Ghi bit"), n: 15, text: t("Envelope bits go into the carriers.", "Bit của envelope được ghi vào carrier."),
    more: t("The real [[envelope]] has exactly the placeholder's length, so the layout does not move. Its bits are written into the carriers; the file is patched in place, never re-encoded.",
      "[[envelope|Envelope]] thật có đúng độ dài của envelope giữ chỗ, nên bố cục không đổi. Bit của nó được ghi vào carrier; file được vá tại chỗ, không bao giờ mã hóa lại.") },
];
const VERIFY = [
  { title: t("Extract", "Trích xuất"), n: 3, text: t("Same key, same order, read bits.", "Cùng khóa, cùng thứ tự, đọc bit."),
    more: t("The [[verifier]] finds the same carriers in the stego video, sorts them with the same sync key and reads the chunks. It needs no cover and no [[sidecar]].",
      "[[verifier|Người xác minh]] tìm lại cùng các carrier trong video stego, sắp chúng bằng cùng sync key và đọc các chunk. Không cần cover, không cần [[sidecar|file đi kèm]].") },
  { title: t("Recompute", "Tính lại"), n: 12, text: t("Digest, positions hash, statement.", "Digest, positions hash, statement."),
    more: t("It recomputes the [[canonical digest]] and the [[positions hash]] from the stego video it holds, and builds the statement itself from its own pinned values.",
      "Người xác minh tính lại [[canonical digest|digest chuẩn hóa]] và [[positions hash]] từ video stego đang có, và tự dựng statement từ các giá trị đã ghim của mình.") },
  { title: t("Verify proof", "Kiểm tra bằng chứng"), n: 8, text: t(`Lattice check, ~${VERIFY_MS} ms.`, `Kiểm tra lattice, ~${VERIFY_MS} ms.`),
    more: t("It checks the opening proof against that statement. One changed pixel outside the carriers changes the digest, so the statement differs and the proof fails.",
      "Người xác minh kiểm tra opening proof với statement đó. Chỉ một điểm ảnh bị đổi ngoài carrier cũng làm đổi digest, nên statement khác đi và bằng chứng không qua.") },
  { title: t("Consume session", "Tiêu thụ phiên"), n: 14, text: t("Each challenge works once.", "Mỗi challenge chỉ dùng được một lần."),
    more: t("Last, it marks the session challenge as used. A second submission of the same video is a [[replay]] and is rejected.",
      "Cuối cùng, session challenge được đánh dấu đã dùng. Gửi lại cùng video lần thứ hai là [[replay|phát lại]] và bị từ chối.") },
];

export default {
  async render(root, { go }) {
    const v3 = L.PRODUCTION;
    root.append(
      ...chapterHeader(0, t("The big picture", "Bức tranh tổng thể"),
        withTerms(t("A holder hides a [[zkp|zero-knowledge proof]] inside an [[h.264|H.264]] video. The proof is built from [[lattice|lattices]], so it is believed to resist [[quantum computer|quantum computers]]. A verifier checks it <em>from the video alone</em>: no original video and no side file.",
          "Holder giấu một [[zkp|bằng chứng zero-knowledge]] bên trong một video [[h.264|H.264]]. Bằng chứng được xây từ [[lattice]], nên được tin là chống được [[quantum computer|máy tính lượng tử]]. Người xác minh kiểm tra nó <em>chỉ từ video</em>: không cần video gốc, không cần file đi kèm."))),
      idea(t("Idea in one sentence", "Ý chính trong một câu"),
        t("Change the lowest bit of a few thousand compressed-video numbers so that they spell out a post-quantum proof, tied to this exact video and to a one-time question from the verifier.",
          "Đổi bit thấp nhất của vài nghìn con số trong video nén để chúng ghép thành một bằng chứng hậu lượng tử, gắn với đúng video này và với một câu hỏi dùng một lần của người xác minh.")),
      html(withTerms(t(`<h2>What the system does, in plain words</h2>
      <ul>
        <li><b>Hidden, not attached.</b> The proof is written into the compressed picture data, not into metadata. This is [[steganography]]: the video still plays and looks the same.</li>
        <li><b>Proven, not claimed.</b> The hidden bytes are a zero-knowledge proof. It says: <em>the holder of a registered credential vouches for this exact video, for this verifier, now</em>. It reveals nothing else.</li>
        <li><b>Post-quantum.</b> The proof and the registry signature use lattice problems (Module-SIS, Module-LWE). No known quantum algorithm breaks them. The earlier version of this project used [[groth16|Groth16]], which [[shor|Shor's algorithm]] would break.</li>
        <li><b>Bound.</b> Edit one pixel, move the proof into another video, or send it twice, and verification fails.</li>
      </ul>`,
      `<h2>Hệ thống làm gì, nói đơn giản</h2>
      <ul>
        <li><b>Giấu bên trong, không đính kèm.</b> Bằng chứng được ghi vào dữ liệu hình đã nén, không phải vào metadata. Đây là [[steganography|giấu tin]]: video vẫn phát được và trông như cũ.</li>
        <li><b>Chứng minh, không chỉ tuyên bố.</b> Các byte được giấu là một bằng chứng zero-knowledge. Nó nói: <em>người giữ một credential đã đăng ký xác nhận cho đúng video này, cho người xác minh này, ngay lúc này</em>. Ngoài ra nó không tiết lộ gì.</li>
        <li><b>Hậu lượng tử.</b> Bằng chứng và chữ ký registry dùng các bài toán lattice (Module-SIS, Module-LWE). Chưa có thuật toán lượng tử nào đã biết phá được chúng. Phiên bản trước của dự án dùng [[groth16|Groth16]], thứ mà [[shor|thuật toán Shor]] sẽ phá được.</li>
        <li><b>Ràng buộc.</b> Sửa một điểm ảnh, chuyển bằng chứng sang video khác, hay gửi nó hai lần, thì việc xác minh đều thất bại.</li>
      </ul>`))),
    );

    const panel = el("div");
    const rows = el("div");
    let selected = { list: EMBED, i: 0 };
    const draw = () => {
      const mk = (list) => flow(list.map((s, i) => ({
        title: s.title, text: `${s.text}<br><span class="small muted">${t(`chapter ${s.n}`, `chương ${s.n}`)}</span>`,
        state: selected.list === list && selected.i === i ? "on" : "",
        onclick: () => { selected = { list, i }; draw(); },
      })));
      rows.replaceChildren(
        el("div", { class: "small muted" }, t("Holder (embed)", "Holder (nhúng)")), mk(EMBED),
        el("div", { class: "small muted", style: { marginTop: "6px" } }, t("Verifier (stego video + sync key + issuer public key + its own session)", "Người xác minh (video stego + sync key + khóa công khai của issuer + phiên của chính mình)")), mk(VERIFY));
      const s = selected.list[selected.i];
      panel.replaceChildren(el("div", { class: "callout note" },
        el("b", {}, s.title), html(`<p>${withTerms(s.more)}</p>`),
        el("button", { class: "btn primary", type: "button", onclick: () => go(s.n) }, t(`Open chapter ${s.n} →`, `Mở chương ${s.n} →`))));
    };
    draw();
    root.append(widget(t("The whole pipeline (click a box)", "Toàn bộ pipeline (bấm vào một ô)"), rows, panel));

    const c = data.crypto_v3;
    root.append(
      html(t(`<h2>The production setting in numbers</h2>`, `<h2>Cấu hình production bằng con số</h2>`)),
      widget(el("span", {}, t(`Parameter set ${v3.name} `, `Bộ tham số ${v3.name} `), badge("real")),
        el("div", { class: "grid3" },
          stat(t("Commitment", "Cam kết"), `${fmtInt(c.sizes_bytes.commitment)} B`, t("the holder's credential", "credential của holder")),
          stat(t("Opening proof", "Opening proof"), `${fmtInt(c.sizes_bytes.opening_proof)} B`, t("what goes into the video in registered mode (+69 B header)", "phần được ghi vào video ở chế độ registered (+69 B header)")),
          stat(t("In-band envelope", "Envelope in-band"), `${fmtInt(c.sizes_bytes.in_band_envelope)} B`, t("commitment + proof + header", "cam kết + bằng chứng + header")),
          stat(t("Prove (median)", "Tạo bằng chứng (trung vị)"), `${c.timings_ms.prove.median.toFixed(0)} ms`, t(`about ${c.mean_attempts.prove} tries (rejection sampling)`, `khoảng ${c.mean_attempts.prove} lần thử (rejection sampling)`)),
          stat(t("Verify (median)", "Kiểm tra (trung vị)"), `${c.timings_ms.verify.median.toFixed(0)} ms`, t("pure Python, one thread", "Python thuần, một luồng")),
          stat(t("Groth16 proof, for scale", "Bằng chứng Groth16, để so sánh"), `${(data.groth16 && data.groth16.groth16 && data.groth16.groth16.compact_proof_bytes) || c.sizes_bytes.baseline_groth16_proof} B`, t("small, but not post-quantum", "nhỏ, nhưng không hậu lượng tử"))),
        callout("warn", withTerms(t(`<b>Big, not tiny.</b> A lattice proof is about 60 times larger than a Groth16 proof. That is the price of post-quantum security without a [[trusted setup]]. A 100-frame CIF clip offers 10–550 kbit of carriers, so the proof still fits (chapter 2).`,
          `<b>Lớn, không nhỏ.</b> Bằng chứng lattice lớn hơn bằng chứng Groth16 khoảng 60 lần. Đó là cái giá của an toàn hậu lượng tử mà không cần [[trusted setup]]. Một clip CIF 100 khung có 10–550 kbit carrier, nên bằng chứng vẫn vừa (chương 2).`)))),
    );

    const card = (title, body) => el("div", { class: "card", style: { margin: 0 } }, el("h3", {}, title), html(withTerms(body)));
    root.append(
      html(t("<h2>Who is involved</h2>", "<h2>Các bên tham gia</h2>")),
      el("div", { class: "grid3" },
        card("Issuer", t("<p>Publishes a [[registry]] of allowed relations and credentials, signed with [[ml-dsa|ML-DSA-65]]. Anyone can check the signature with the issuer's public key.</p>",
          "<p>Công bố một [[registry]] gồm các quan hệ và credential được phép, ký bằng [[ml-dsa|ML-DSA-65]]. Ai cũng kiểm tra được chữ ký bằng khóa công khai của issuer.</p>")),
        card("Holder", t("<p>Knows the secret opening of its credential (a BDLOP commitment). Embeds the proof into its video. Never reveals the secret.</p>",
          "<p>Biết opening bí mật của credential của mình (một cam kết BDLOP). Nhúng bằng chứng vào video của mình. Không bao giờ tiết lộ bí mật.</p>")),
        card(t("Verifier", "Người xác minh (verifier)"), t("<p>Issues a fresh [[session challenge]], receives the stego video, extracts and checks the proof. Learns <em>that</em> the credential holder made it, nothing more.</p>",
          "<p>Phát một [[session challenge]] mới, nhận video stego, trích xuất và kiểm tra bằng chứng. Chỉ biết <em>rằng</em> người giữ credential đã tạo video, không biết gì thêm.</p>"))),
    );

    root.append(
      el("div", { class: "card" },
        el("h3", {}, t("How to read this site", "Cách đọc trang này")),
        html(withTerms(t(`<ul>
          <li><b>Part I</b> (1–3): how a video becomes bits, and where the hidden bits go. <b>Part II</b> (4–7, optional): background on quantum computers, lattices and the hard problems. <b>Part III</b> (8–11): the zero-knowledge proof itself; chapter 8 follows one real proof step by step and explains why this method was chosen, chapters 9–11 go deeper. <b>Part IV</b> (12–15): how the proof is tied to the video. <b>Part V</b> (16–20): results, limits, the Groth16 comparison, further reading and the glossary. <b>Part VI</b> (21–22): the benchmark in plain numbers and how the code is tested. <b>Part VII</b> (23): short answers to common questions.</li>
          <li>Every widget says where its numbers come from:</li>
        </ul>`,
        `<ul>
          <li><b>Phần I</b> (1–3): video trở thành bit như thế nào, và bit ẩn được đặt ở đâu. <b>Phần II</b> (4–7, có thể bỏ qua): nền tảng về máy tính lượng tử, lattice và các bài toán khó. <b>Phần III</b> (8–11): bản thân bằng chứng zero-knowledge; chương 8 đi theo một bằng chứng thật từng bước và giải thích vì sao chọn cách này, chương 9–11 đi sâu hơn. <b>Phần IV</b> (12–15): bằng chứng được gắn vào video thế nào. <b>Phần V</b> (16–20): kết quả, giới hạn, so sánh với Groth16, tài liệu đọc thêm và thuật ngữ. <b>Phần VI</b> (21–22): benchmark bằng con số dễ hiểu và cách code được kiểm thử. <b>Phần VII</b> (23): trả lời ngắn cho các câu hỏi thường gặp.</li>
          <li>Mỗi widget đều ghi rõ con số lấy từ đâu:</li>
        </ul>`))),
        el("ul", { style: { listStyle: "none", paddingLeft: "1.4em" } },
          el("li", {}, badge("real"), t(" measured by the project's Python benchmarks on real video (benchmark/results/v3).", " đo bằng các benchmark Python của dự án trên video thật (benchmark/results/v3).")),
          el("li", {}, badge("live"), t(" real lattice cryptography running in your browser. The code reproduces the Python known-answer tests byte for byte.", " mật mã lattice thật chạy trong trình duyệt của bạn. Code tái tạo đúng từng byte các known-answer test của bản Python.")),
          el("li", {}, badge("model"), t(" toy numbers that show the idea; not the real sizes.", " số nhỏ minh họa ý tưởng; không phải kích thước thật."))),
        html(withTerms(t(`<ul>
          <li>Dotted words, like [[lattice]] or [[mlwe|Module-LWE]], show a short definition on hover; click to open the glossary.</li>
          <li><span class="kbd">←</span> and <span class="kbd">→</span> move between chapters. Each chapter ends with "Where this lives in the code" and a takeaway.</li>
        </ul>`,
        `<ul>
          <li>Từ gạch chấm, như [[lattice]] hay [[mlwe|Module-LWE]], hiện định nghĩa ngắn khi rê chuột; bấm vào để mở trang thuật ngữ.</li>
          <li><span class="kbd">←</span> và <span class="kbd">→</span> chuyển giữa các chương. Mỗi chương kết thúc bằng mục "Phần này nằm ở đâu trong code" và một ý cần nhớ.</li>
        </ul>`)))),
      codeRef([
        { file: "src/lattice_zk/video_pipeline.py", line: 398, what: t("<code>embed_video_proof</code>: the holder side, top to bottom", "<code>embed_video_proof</code>: phía holder, từ đầu đến cuối") },
        { file: "src/lattice_zk/video_pipeline.py", line: 515, what: t("<code>verify_video_proof</code>: the verifier side", "<code>verify_video_proof</code>: phía người xác minh") },
        { file: "src/lattice_zk/opening_proof.py", what: t("the lattice zero-knowledge proof", "bằng chứng zero-knowledge lattice") },
        { file: "src/lattice_zk/cli.py", what: t("command line: issuer-keygen, credential-new, registry-sign, session-issue, embed, verify", "dòng lệnh: issuer-keygen, credential-new, registry-sign, session-issue, embed, verify") },
        { file: "docs/LATTICE_ZK_BDLOP_SPEC.md", what: t("the authoritative protocol specification", "đặc tả giao thức chính thức") },
      ]),
      takeaway(t("A lattice-based zero-knowledge proof is hidden in the carriers of an H.264 file. It is bound to the video content, the carrier positions, a signed registry and a one-use verifier challenge, and it is checked from the stego video alone.",
        "Một bằng chứng zero-knowledge dựa trên lattice được giấu trong carrier của một file H.264. Nó ràng buộc vào nội dung video, vị trí carrier, một registry đã ký và một challenge dùng một lần của người xác minh, và được kiểm tra chỉ từ video stego.")),
    );
  },
};
