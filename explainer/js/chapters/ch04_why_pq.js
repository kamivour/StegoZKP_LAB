// Chapter 4: why post-quantum: Shor, Grover, which primitives fall, NIST standards.

import { el, html, chapterHeader, idea, takeaway, callout, widget, badge, codeRef, withTerms, dataTable, slider } from "../lib/ui.js";
import { t } from "../lib/i18n.js";

export default {
  async render(root) {
    root.append(
      ...chapterHeader(4, t("Why post-quantum", "Vì sao cần hậu lượng tử"),
        withTerms(t("Most proofs and signatures in use today rest on two problems: factoring and discrete logarithms. A large [[quantum computer]] would solve both quickly with [[shor|Shor's algorithm]]. [[pqc|Post-quantum cryptography]] uses problems that quantum computers are not known to solve.",
          "Phần lớn bằng chứng và chữ ký đang dùng hiện nay dựa trên hai bài toán: phân tích thừa số và logarit rời rạc. Một [[quantum computer|máy tính lượng tử]] đủ lớn sẽ giải nhanh cả hai bằng [[shor|thuật toán Shor]]. [[pqc|Mật mã hậu lượng tử]] dùng những bài toán mà máy tính lượng tử chưa được biết là giải được."))),
      callout("note", t("<b>Want the concrete steps first?</b> Chapters 4–7 are optional background. Chapter 8 shows exactly what the system computes, step by step, and why it uses this method. Come back here when a term there is unclear.",
        "<b>Muốn xem các bước cụ thể trước?</b> Chương 4–7 là nền tảng, có thể bỏ qua. Chương 8 trình bày chính xác hệ thống tính gì, từng bước, và vì sao dùng cách này. Quay lại đây khi gặp thuật ngữ chưa rõ.")),
      idea(t("Idea in one sentence", "Ý chính trong một câu"), t("A provenance proof should outlive the video it protects; if it rests on elliptic curves, a future quantum computer can forge it.",
        "Bằng chứng nguồn gốc phải sống lâu hơn video nó bảo vệ; nếu nó dựa trên đường cong elliptic, một máy tính lượng tử trong tương lai có thể giả mạo nó.")),
      html(withTerms(t(`<h2>Two quantum algorithms, two different effects</h2>
      <ul>
        <li><b>[[shor|Shor]] (1994)</b> factors numbers and solves discrete logarithms in polynomial time. That <em>breaks</em> RSA, ECDSA, Ed25519 and pairing-based proofs such as [[groth16|Groth16]] completely: no key size helps.</li>
        <li><b>[[grover|Grover]] (1996)</b> speeds up brute-force search by a square root. A 256-bit hash still gives about 128 bits of security. Symmetric crypto survives with bigger sizes.</li>
      </ul>
      <p>No quantum computer today can run Shor at a useful size. But a forged provenance proof in 15 years is still a forged proof about today's video. This is the [[harvest now|"harvest now"]] argument: long-lived evidence should move first.</p>`,
      `<h2>Hai thuật toán lượng tử, hai tác động khác nhau</h2>
      <ul>
        <li><b>[[shor|Shor]] (1994)</b> phân tích thừa số và giải logarit rời rạc trong thời gian đa thức. Điều đó <em>phá hoàn toàn</em> RSA, ECDSA, Ed25519 và các bằng chứng dựa trên pairing như [[groth16|Groth16]]: tăng kích thước khóa cũng không giúp được.</li>
        <li><b>[[grover|Grover]] (1996)</b> tăng tốc tìm kiếm vét cạn theo căn bậc hai. Hash 256 bit vẫn còn khoảng 128 bit an toàn. Mật mã đối xứng vẫn sống được nếu tăng kích thước.</li>
      </ul>
      <p>Hiện chưa có máy tính lượng tử nào chạy được Shor ở kích thước hữu ích. Nhưng một bằng chứng nguồn gốc bị giả mạo sau 15 năm vẫn là bằng chứng giả về video hôm nay. Đó là lập luận [[harvest now|"thu trước, giải sau"]]: bằng chứng cần tồn tại lâu phải chuyển đổi trước.</p>`))),
    );

    const rows = [
      [t("RSA, ECDSA, Ed25519 signatures", "Chữ ký RSA, ECDSA, Ed25519"), t("factoring / discrete log", "phân tích thừa số / logarit rời rạc"), t("broken (Shor)", "bị phá (Shor)"), "no"],
      [t("Groth16 zk-SNARK (BN254 pairings)", "zk-SNARK Groth16 (pairing BN254)"), t("discrete log on curves", "logarit rời rạc trên đường cong"), t("broken (Shor)", "bị phá (Shor)"), "no"],
      [t("SHA-256, SHA3-256 hashes", "Hash SHA-256, SHA3-256"), t("pre-image search", "tìm tiền ảnh"), "Grover: 256 → ~128 bits", "yes"],
      ["AES-256", t("key search", "tìm khóa"), "Grover: 256 → ~128 bits", "yes"],
      [t("ML-DSA (FIPS 204), signature of the registry", "ML-DSA (FIPS 204), chữ ký của registry"), "Module-LWE / Module-SIS", t("no known quantum attack", "chưa có tấn công lượng tử nào"), "yes"],
      [t("BDLOP commitment + opening proof (this project)", "Cam kết BDLOP + opening proof (dự án này)"), "Module-LWE / Module-SIS", t("no known quantum attack", "chưa có tấn công lượng tử nào"), "yes"],
    ].map((r) => [...r.slice(0, 3), r[3] === "no" ? t("no", "không") : t("yes", "có"), r[3]]);
    root.append(widget(el("span", {}, t("What a quantum computer breaks ", "Máy tính lượng tử phá được gì "), badge("model")),
      dataTable([t("Primitive", "Primitive"), t("Rests on", "Dựa trên"), t("Quantum effect", "Tác động lượng tử"), t("Used safely here", "Dùng an toàn ở đây")],
        rows.map((r) => r.slice(0, 4)), { hl: (r, i) => rows[i][4] === "no" })));

    let bits = 256;
    const out = el("p", { class: "small" });
    const draw = () => {
      const verdict = bits / 2 >= 128 ? t("Still ≥ 128-bit.", "Vẫn ≥ 128 bit.") : t("<b>Below 128 bits.</b>", "<b>Dưới 128 bit.</b>");
      out.innerHTML = t(`A ${bits}-bit hash: classical brute force ~2<sup>${bits}</sup>, Grover ~2<sup>${bits / 2}</sup>. ${verdict}`,
        `Hash ${bits} bit: vét cạn cổ điển ~2<sup>${bits}</sup>, Grover ~2<sup>${bits / 2}</sup>. ${verdict}`);
    };
    root.append(widget(el("span", {}, t("Grover halves the exponent ", "Grover giảm một nửa số mũ "), badge("model")),
      slider({ label: t("Hash output bits ", "Số bit đầu ra của hash "), min: 128, max: 512, step: 32, value: bits, onInput: (v) => { bits = v; draw(); } }), out));
    draw();

    root.append(
      html(withTerms(t(`<h2>The standards</h2>
      <p>In August 2024 NIST published the first post-quantum standards:</p>
      <ul>
        <li><b>FIPS 203, [[ml-kem|ML-KEM]]</b> (Kyber): key exchange, from Module-LWE.</li>
        <li><b>FIPS 204, [[ml-dsa|ML-DSA]]</b> (Dilithium): signatures, from Module-LWE and Module-SIS. This project signs its registry and epoch beacons with <b>ML-DSA-65</b>.</li>
        <li><b>FIPS 205, SLH-DSA</b> (SPHINCS+): signatures from hashes only.</li>
      </ul>
      <p>Two of three are lattice schemes. There is <em>no</em> NIST standard for zero-knowledge proofs. The opening proof of this project is research code that uses the same lattice family and the same design idea as Dilithium ("Fiat–Shamir with aborts", chapter 10).</p>`,
      `<h2>Các tiêu chuẩn</h2>
      <p>Tháng 8 năm 2024, NIST công bố các tiêu chuẩn hậu lượng tử đầu tiên:</p>
      <ul>
        <li><b>FIPS 203, [[ml-kem|ML-KEM]]</b> (Kyber): trao đổi khóa, dựa trên Module-LWE.</li>
        <li><b>FIPS 204, [[ml-dsa|ML-DSA]]</b> (Dilithium): chữ ký, dựa trên Module-LWE và Module-SIS. Dự án này ký registry và epoch beacon bằng <b>ML-DSA-65</b>.</li>
        <li><b>FIPS 205, SLH-DSA</b> (SPHINCS+): chữ ký chỉ dựa trên hash.</li>
      </ul>
      <p>Hai trong ba là lược đồ lattice. <em>Chưa có</em> tiêu chuẩn NIST nào cho bằng chứng zero-knowledge. Opening proof của dự án là code nghiên cứu, dùng cùng họ lattice và cùng ý tưởng thiết kế với Dilithium ("Fiat–Shamir with aborts", chương 10).</p>`))),
    );

    root.append(
      html(withTerms(t(`<h2 id="ch-4-why-not-broken">Why a quantum computer cannot break this</h2>
      <p>The short answer: Shor's algorithm needs a structure that lattice problems do not have, and the attacks that do apply to lattices are only a little faster on a quantum computer.</p>
      <ol>
        <li><b>What Shor needs.</b> Factoring and discrete logarithms can be rewritten as "find the <em>period</em> of a function on a group". A quantum computer finds such a period with the quantum Fourier transform, in polynomial time. Every elliptic-curve and pairing scheme hides such a period, so all of them fall together.</li>
        <li><b>What lattice problems ask.</b> [[msis|Module-SIS]] asks for a <em>short</em> vector that a public matrix sends to zero. [[mlwe|Module-LWE]] asks to tell noisy linear equations from random ones. "Short" and "noisy" are about size, not about a period, so the Fourier trick has nothing to find. Researchers have tried to adapt Shor to lattices for 30 years; no attempt has worked for the parameters used in practice.</li>
        <li><b>What a quantum computer can still do.</b> The best attacks are lattice reduction ([[bkz|BKZ]]) with sieving. Quantum sieving lowers the exponent from about 0.292·β to about 0.265·β, where β is the block size. [[grover|Grover]]-style search gives at most a square-root speed-up on the search steps. Neither changes the attack from exponential to polynomial.</li>
        <li><b>Those gains are already counted.</b> The [[security bits]] of this project are computed for both cases with the [[lattice estimator]]: binding (Module-SIS) 172 classical / 156 quantum bits, hiding (Module-LWE) 164 classical / 150 quantum bits. The target is 128 quantum bits (chapter 11).</li>
        <li><b>The same bet as the NIST standards.</b> ML-KEM and ML-DSA rest on the same two problems. A quantum attack that breaks this project would also break the main post-quantum standards that governments and browsers now deploy.</li>
        <li><b>The hash parts.</b> SHA-3 and SHA-256 (for Fiat–Shamir and the video digest) only lose to Grover, which leaves about 128 bits from 256-bit outputs.</li>
      </ol>`,
      `<h2 id="ch-4-why-not-broken">Vì sao máy tính lượng tử không phá được hệ thống này</h2>
      <p>Trả lời ngắn: thuật toán Shor cần một cấu trúc mà bài toán lattice không có, còn các tấn công áp dụng được cho lattice thì chạy trên máy tính lượng tử cũng chỉ nhanh hơn một chút.</p>
      <ol>
        <li><b>Shor cần gì.</b> Phân tích thừa số và logarit rời rạc có thể viết lại thành "tìm <em>chu kỳ</em> của một hàm trên một nhóm". Máy tính lượng tử tìm chu kỳ đó bằng biến đổi Fourier lượng tử, trong thời gian đa thức. Mọi lược đồ đường cong elliptic và pairing đều giấu một chu kỳ như vậy, nên chúng cùng sụp đổ.</li>
        <li><b>Bài toán lattice hỏi gì.</b> [[msis|Module-SIS]] yêu cầu tìm một vector <em>ngắn</em> mà một ma trận công khai biến thành 0. [[mlwe|Module-LWE]] yêu cầu phân biệt các phương trình tuyến tính có nhiễu với dữ liệu ngẫu nhiên. "Ngắn" và "có nhiễu" là chuyện kích thước, không phải chu kỳ, nên mẹo Fourier không có gì để tìm. Giới nghiên cứu đã thử áp Shor vào lattice suốt 30 năm; chưa lần nào thành công với tham số dùng trong thực tế.</li>
        <li><b>Máy tính lượng tử vẫn làm được gì.</b> Tấn công tốt nhất là rút gọn lattice ([[bkz|BKZ]]) kết hợp sieving. Quantum sieving hạ số mũ từ khoảng 0,292·β xuống khoảng 0,265·β, với β là kích thước khối. Tìm kiếm kiểu [[grover|Grover]] tối đa chỉ tăng tốc theo căn bậc hai ở các bước tìm kiếm. Không cách nào biến tấn công từ hàm mũ thành đa thức.</li>
        <li><b>Các lợi thế đó đã được tính.</b> [[security bits|Số bit an toàn]] của dự án được tính cho cả hai trường hợp bằng [[lattice estimator]]: binding (Module-SIS) 172 bit cổ điển / 156 bit lượng tử, hiding (Module-LWE) 164 bit cổ điển / 150 bit lượng tử. Mục tiêu là 128 bit lượng tử (chương 11).</li>
        <li><b>Cùng giả định với tiêu chuẩn NIST.</b> ML-KEM và ML-DSA dựa trên đúng hai bài toán này. Một tấn công lượng tử phá được dự án này cũng sẽ phá các tiêu chuẩn hậu lượng tử chính mà chính phủ và trình duyệt đang triển khai.</li>
        <li><b>Phần hash.</b> SHA-3 và SHA-256 (cho Fiat–Shamir và digest video) chỉ chịu ảnh hưởng của Grover, còn khoảng 128 bit với đầu ra 256 bit.</li>
      </ol>`))),
      callout("warn", withTerms(t("\"Post-quantum\" here means: built only from problems with no known quantum attack, and hashes. The security proof of Fiat–Shamir is classical (random oracle model). A full quantum proof ([[qrom|QROM]]) exists for similar schemes, but was not done for this exact protocol. The project calls it \"plausibly post-quantum\".",
        "\"Hậu lượng tử\" ở đây nghĩa là: chỉ xây từ các bài toán chưa có tấn công lượng tử nào đã biết, cộng với hash. Chứng minh an toàn của Fiat–Shamir là cổ điển (mô hình random oracle). Chứng minh lượng tử đầy đủ ([[qrom|QROM]]) đã có cho các lược đồ tương tự, nhưng chưa làm cho đúng giao thức này. Dự án gọi nó là \"có cơ sở để coi là hậu lượng tử\" (plausibly post-quantum)."))),
      codeRef([
        { file: "src/registry/lattice_pq.py", line: 357, what: t("<code>LatticeSigner</code>: ML-DSA-65 sign and verify (line 365)", "<code>LatticeSigner</code>: ký và kiểm tra ML-DSA-65 (dòng 365)") },
        { file: "src/lattice_zk/", what: t("the lattice proof itself (no pairings, no elliptic curves)", "bản thân bằng chứng lattice (không pairing, không đường cong elliptic)") },
        { file: "research/bdlop_params/CROSSCHECK.md", what: t("classical and quantum security estimates for v3", "ước lượng an toàn cổ điển và lượng tử cho v3") },
        { file: "src/legacy/", what: t("the earlier Groth16 + ML-DSA sidecar system, kept for comparison only", "hệ thống Groth16 + sidecar ML-DSA trước đây, chỉ giữ để so sánh") },
      ]),
      takeaway(t("Shor breaks every elliptic-curve and pairing proof, including Groth16. It needs a hidden period that lattice problems do not have. This project uses lattice constructions from the same family as the new NIST standards, plus SHA-3 and SHA-256, at 150–156 quantum bits.",
        "Shor phá mọi bằng chứng dựa trên đường cong elliptic và pairing, kể cả Groth16. Shor cần một chu kỳ ẩn mà bài toán lattice không có. Dự án dùng cấu trúc lattice cùng họ với các tiêu chuẩn NIST mới, cộng SHA-3 và SHA-256, ở mức 150–156 bit lượng tử.")),
    );
  },
};
