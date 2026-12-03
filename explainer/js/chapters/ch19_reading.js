// Chapter 19: further reading: a suggested path, then papers, standards and books by topic.

import { el, html, chapterHeader, idea, takeaway, callout, withTerms, buttons } from "../lib/ui.js";
import { t } from "../lib/i18n.js";

const a = (url, text) => `<a href="${url}" target="_blank" rel="noopener">${text}</a>`;
const eprint = (id, text) => a(`https://eprint.iacr.org/${id}`, text);

// [topic, level, chapters, entries]; level: intro | core | deep
const SECTIONS = [
  [t("Lattices and LWE", "Lattice và LWE"), [
    ["intro", "5–7", `O. Regev, "The Learning with Errors problem" (survey, 2010). ${a("https://cims.nyu.edu/~regev/papers/lwesurvey.pdf", "PDF")}. Short and readable: what LWE is and why it is hard.`],
    ["intro", "5", `D. Micciancio, O. Regev, "Lattice-based cryptography", in <em>Post-Quantum Cryptography</em> (2009). ${a("https://cims.nyu.edu/~regev/papers/pqc.pdf", "PDF")}.`],
    ["core", "5–7", `C. Peikert, "A Decade of Lattice Cryptography" (2016). ${eprint("2015/939", "ePrint 2015/939")}. The standard survey; read sections 1–4 first.`],
    ["core", "6–7", `V. Lyubashevsky, C. Peikert, O. Regev, "On ideal lattices and learning with errors over rings" (EUROCRYPT 2010). ${eprint("2012/230", "ePrint 2012/230")}. Ring-LWE.`],
    ["core", "6–7", `A. Langlois, D. Stehlé, "Worst-case to average-case reductions for module lattices" (DCC 2015). ${eprint("2012/090", "ePrint 2012/090")}. Module-SIS and Module-LWE.`],
    ["deep", "7", `M. Ajtai, "Generating hard instances of lattice problems" (STOC 1996), and O. Regev, "On lattices, learning with errors…" (STOC 2005, JACM 2009). The original worst-case hardness results.`],
  ]],
  [t("Lattice proofs and commitments", "Bằng chứng và cam kết lattice"), [
    ["intro", "5–10", `V. Lyubashevsky, "Basic lattice cryptography: the concepts behind Kyber (ML-KEM) and Dilithium (ML-DSA)" (tutorial, 2024). ${eprint("2024/1287", "ePrint 2024/1287")}. Best single entry point: rings, MLWE, MSIS and Fiat–Shamir with aborts, by the scheme's co-inventor.`],
    ["core", "10", `V. Lyubashevsky, "Fiat-Shamir with aborts" (ASIACRYPT 2009) and "Lattice signatures without trapdoors" (EUROCRYPT 2012). ${eprint("2011/537", "ePrint 2011/537")}. Rejection sampling, the core trick of chapter 10.`],
    ["core", "9", `C. Baum, I. Damgård, V. Lyubashevsky, S. Oechsner, C. Peikert, "More efficient commitments from structured lattice assumptions" (SCN 2018). ${eprint("2016/997", "ePrint 2016/997")}. <b>The BDLOP paper</b>: the commitment and opening proof implemented here.`],
    ["core", "10", `V. Lyubashevsky, G. Seiler, "Short, invertible elements in partially splitting cyclotomic rings" (EUROCRYPT 2018). ${eprint("2017/523", "ePrint 2017/523")}. Why the challenge differences are invertible.`],
    ["deep", "18", `T. Attema, V. Lyubashevsky, G. Seiler, "Practical product proofs for lattice commitments" (CRYPTO 2020). ${eprint("2020/517", "ePrint 2020/517")}.`],
    ["deep", "18", `V. Lyubashevsky, N. K. Nguyen, M. Plançon, "Lattice-based zero-knowledge proofs and applications" (CRYPTO 2022). ${eprint("2022/284", "ePrint 2022/284")}. LNP22, richer statements.`],
    ["deep", "18", `W. Beullens, G. Seiler, "LaBRADOR: compact proofs for R1CS from Module-SIS" (CRYPTO 2023). ${eprint("2022/1341", "ePrint 2022/1341")}.`],
    ["deep", "18", `V. Lyubashevsky, N. K. Nguyen, G. Seiler, "SMILE: set membership from ideal lattices" (CRYPTO 2021). ${eprint("2021/564", "ePrint 2021/564")}. Proving "my credential is in the registry" without saying which.`],
  ]],
  [t("Fiat–Shamir, aborts and quantum security", "Fiat–Shamir, hủy và an toàn lượng tử"), [
    ["core", "8, 10", `M. Barbosa et al., "Fixing and mechanizing the security proof of Fiat-Shamir with aborts and Dilithium" (CRYPTO 2023). ${eprint("2023/246", "ePrint 2023/246")}. A flaw in earlier proofs and its fix.`],
    ["core", "10", `J. Devevey, P. Fallahpour, A. Passelègue, D. Stehlé, "A detailed analysis of Fiat-Shamir with aborts" (CRYPTO 2023). ${eprint("2023/245", "ePrint 2023/245")}.`],
    ["deep", "17", `J. Don, S. Fehr, C. Majenz, C. Schaffner, "Security of the Fiat-Shamir transformation in the quantum random-oracle model" (CRYPTO 2019). ${eprint("2019/190", "ePrint 2019/190")}. The QROM question of chapter 17.`],
    ["deep", "17", `E. Kiltz, V. Lyubashevsky, C. Schaffner, "A concrete treatment of Fiat-Shamir signatures in the quantum random-oracle model" (EUROCRYPT 2018). ${eprint("2017/916", "ePrint 2017/916")}.`],
  ]],
  [t("Standards", "Tiêu chuẩn"), [
    ["intro", "4", `NIST FIPS 203 (ML-KEM), ${a("https://csrc.nist.gov/pubs/fips/204/final", "FIPS 204 (ML-DSA)")}, FIPS 205 (SLH-DSA), August 2024. ML-DSA-65 signs the registry here.`],
    ["intro", "4", `NIST FIPS 202, SHA-3 and SHAKE. ${a("https://csrc.nist.gov/pubs/fips/202/final", "csrc.nist.gov")}. Every hash and key expansion in the project.`],
    ["core", "10, 13", `CRYSTALS-Dilithium specification and reference code. ${a("https://pq-crystals.org/dilithium/", "pq-crystals.org")}. Same Fiat–Shamir-with-aborts structure as chapter 10, engineered and constant time.`],
    ["intro", "4", `NIST IR 8547, "Transition to post-quantum cryptography standards" (draft 2024). When classical algorithms are deprecated.`],
  ]],
  [t("Estimating security", "Ước lượng độ an toàn"), [
    ["core", "11", `M. Albrecht, R. Player, S. Scott, "On the concrete hardness of Learning with Errors" (J. Math. Crypt. 2015). ${eprint("2015/046", "ePrint 2015/046")}.`],
    ["core", "11", `The lattice estimator. ${a("https://github.com/malb/lattice-estimator", "github.com/malb/lattice-estimator")}. The tool behind <code>research/bdlop_params/</code>.`],
    ["deep", "11", `MATZOV, "Report on the security of LWE: improved dual lattice attack" (2022). ${a("https://doi.org/10.5281/zenodo.6412487", "doi:10.5281/zenodo.6412487")}.`],
    ["deep", "5, 11", `E. Alkim, L. Ducas, T. Pöppelmann, P. Schwabe, "Post-quantum key exchange: a new hope" (USENIX 2016). ${eprint("2015/1092", "ePrint 2015/1092")}. Where the core-SVP model was introduced.`],
  ]],
  [t("Quantum algorithms", "Thuật toán lượng tử"), [
    ["intro", "4", `P. Shor, "Polynomial-time algorithms for prime factorization and discrete logarithms on a quantum computer" (1994/1997). ${a("https://arxiv.org/abs/quant-ph/9508027", "arXiv quant-ph/9508027")}.`],
    ["intro", "4", `L. Grover, "A fast quantum mechanical algorithm for database search" (1996). ${a("https://arxiv.org/abs/quant-ph/9605043", "arXiv quant-ph/9605043")}.`],
  ]],
  [t("The earlier SNARK design", "Thiết kế SNARK trước đây"), [
    ["core", "18", `J. Groth, "On the size of pairing-based non-interactive arguments" (EUROCRYPT 2016). ${eprint("2016/260", "ePrint 2016/260")}.`],
    ["intro", "18", `J. Thaler, <em>Proofs, Arguments, and Zero-Knowledge</em> (2022). ${a("https://people.cs.georgetown.edu/jthaler/ProofsArgsAndZK.html", "free online")}. SNARKs, STARKs and their trade-offs.`],
  ]],
  [t("Steganography and video", "Giấu tin và video"), [
    ["intro", "1–3", `J. Fridrich, <em>Steganography in Digital Media</em> (Cambridge University Press, 2009). The textbook for carriers, capacity and steganalysis.`],
    ["core", "2, 17", `T. Filler, J. Judas, J. Fridrich, "Minimizing additive distortion in steganography using syndrome-trellis codes" (IEEE TIFS 2011). The STC option.`],
    ["intro", "1", `I. Richardson, <em>The H.264 Advanced Video Compression Standard</em> (2nd ed., Wiley, 2010). Readable guide to macroblocks, CAVLC and CABAC.`],
    ["deep", "1", `ITU-T Recommendation H.264 (${a("https://www.itu.int/rec/T-REC-H.264", "itu.int")}). The standard itself; clauses 7 and 9 for syntax and entropy coding.`],
    ["intro", "0", `C2PA specification (${a("https://c2pa.org/specifications/", "c2pa.org")}). The industry approach to provenance: signed metadata instead of a hidden proof.`],
  ]],
  [t("Books", "Sách"), [
    ["intro", "4–7", `J. Hoffstein, J. Pipher, J. Silverman, <em>An Introduction to Mathematical Cryptography</em> (2nd ed., Springer, 2014). Chapter 7 is a gentle lattice introduction.`],
    ["intro", "8–10", `D. Boneh, V. Shoup, <em>A Graduate Course in Applied Cryptography</em>. ${a("https://toc.cryptobook.us/", "toc.cryptobook.us")} (free). Sigma protocols, Fiat–Shamir, commitments, and a lattice part.`],
    ["core", "5", `D. Micciancio, S. Goldwasser, <em>Complexity of Lattice Problems</em> (Kluwer, 2002). SVP, CVP and their hardness.`],
    ["core", "4", `D. Bernstein, J. Buchmann, E. Dahmen (eds.), <em>Post-Quantum Cryptography</em> (Springer, 2009). Survey chapters per family.`],
    ["deep", "5", `S. Galbraith, <em>Mathematics of Public Key Cryptography</em> (CUP, 2012). ${a("https://www.math.auckland.ac.nz/~sgal018/crypto-book/crypto-book.html", "free online")}. Lattice reduction chapters 17–19.`],
    ["deep", "5–7", `C. Peikert, lecture notes "Lattices in cryptography" (Georgia Tech / Michigan). ${a("https://web.eecs.umich.edu/~cpeikert/lic15/", "web.eecs.umich.edu/~cpeikert/lic15")}.`],
  ]],
  [t("This project", "Dự án này"), [
    ["core", "9–15", t("<code>docs/LATTICE_ZK_BDLOP_SPEC.md</code>: the authoritative protocol spec (encodings, domains, checks).", "<code>docs/LATTICE_ZK_BDLOP_SPEC.md</code>: đặc tả giao thức chính thức (mã hóa, domain, các phép kiểm tra).")],
    ["intro", "15", t("<code>docs/handoff/</code> (Vietnamese): <code>02_kien_truc.md</code> has the exact embed and verify call chain.", "<code>docs/handoff/</code> (tiếng Việt): <code>02_kien_truc.md</code> có đúng chuỗi lời gọi nhúng và xác minh.")],
    ["core", "17", t("<code>docs/proofs/</code>: the security model and proofs (LaTeX; build with <code>latexmk -pdf proofs.tex</code>).", "<code>docs/proofs/</code>: mô hình an toàn và các chứng minh (LaTeX; build bằng <code>latexmk -pdf proofs.tex</code>).")],
    ["core", "16, 21", t("<code>ARTIFACT.md</code>: the map from each result table to its benchmark driver and result file.", "<code>ARTIFACT.md</code>: bản đồ từ mỗi bảng kết quả tới driver benchmark và file kết quả của nó.")],
    ["deep", "11", t("<code>research/bdlop_params/</code>: estimator scripts, estimates and known-answer tests per parameter set.", "<code>research/bdlop_params/</code>: script estimator, kết quả ước lượng và known-answer test cho từng bộ tham số.")],
  ]],
];

const LEVEL = { intro: t("Start here", "Bắt đầu từ đây"), core: t("Core", "Cốt lõi"), deep: t("Going deeper", "Đào sâu") };

export default {
  async render(root) {
    root.append(
      ...chapterHeader(19, t("Further reading", "Đọc thêm"),
        withTerms(t("Papers, standards and books for going deeper, grouped by topic. Each entry says which chapter it expands. Most papers are free on the IACR ePrint archive.",
          "Bài báo, tiêu chuẩn và sách để đào sâu, nhóm theo chủ đề. Mỗi mục ghi nó mở rộng chương nào. Phần lớn bài báo đọc miễn phí trên kho IACR ePrint. Các trích dẫn và mô tả tài liệu được giữ bằng tiếng Anh như bản gốc."))),
      idea(t("Suggested path", "Lộ trình gợi ý"), t("Regev's LWE survey, then the Lyubashevsky tutorial (ePrint 2024/1287), then the BDLOP paper itself, then this project's spec. That covers chapters 5–12 in depth.",
        "Bài tổng quan LWE của Regev, rồi bài hướng dẫn của Lyubashevsky (ePrint 2024/1287), rồi chính bài báo BDLOP, rồi đặc tả của dự án này. Như vậy là phủ sâu các chương 5–12.")),
    );

    let filter = "all";
    const out = el("div");
    const draw = () => {
      out.replaceChildren(...SECTIONS.flatMap(([topic, entries]) => {
        const shown = entries.filter(([lvl]) => filter === "all" || lvl === filter);
        if (!shown.length) return [];
        return el("div", { class: "card" }, el("h3", {}, topic),
          el("ul", {}, shown.map(([lvl, ch, text]) => el("li", {},
            el("span", { class: `badge ${lvl === "intro" ? "real" : lvl === "core" ? "live" : "model"}` }, LEVEL[lvl]), " ",
            html(`${text} <span class="small muted">(${t("ch.", "chương")} ${ch})</span>`)))));
      }));
    };
    root.append(el("div", { class: "controls" },
      buttons([{ value: "all", label: t("All", "Tất cả") }, { value: "intro", label: LEVEL.intro }, { value: "core", label: LEVEL.core }, { value: "deep", label: LEVEL.deep }], filter, (v) => { filter = v; draw(); })), out);
    draw();

    root.append(
      callout("note", t("Badges here mark reading level, not data source. Links point to the authors' or publishers' free versions where one exists.",
        "Huy hiệu ở đây đánh dấu mức độ đọc, không phải nguồn dữ liệu. Liên kết trỏ tới bản miễn phí của tác giả hoặc nhà xuất bản nếu có.")),
      takeaway(t("For depth: Regev (LWE), Lyubashevsky (aborts and the 2024 tutorial), BDLOP (the commitment), Barbosa et al. (the security proof), the lattice estimator (parameters), and the project spec.",
        "Để đào sâu: Regev (LWE), Lyubashevsky (cơ chế hủy và bài hướng dẫn 2024), BDLOP (cam kết), Barbosa và cộng sự (chứng minh an toàn), lattice estimator (tham số), và đặc tả của dự án.")),
    );
  },
};
