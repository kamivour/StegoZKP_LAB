// Chapter list: order, titles and grouping in the sidebar. Each `file` exports a default
// object { render(root, ctx) } (see main.js).

import { t } from "../lib/i18n.js";

export const PARTS = [
  { title: t("Acceptance report", "Nghiệm thu"), chapters: [-1] },
  { title: t("Overview", "Tổng quan"), chapters: [0] },
  { title: t("I. Video as bits", "I. Video dưới dạng bit"), chapters: [1, 2, 3] },
  { title: t("II. Background: post-quantum math (optional)", "II. Nền tảng: toán hậu lượng tử (có thể bỏ qua)"), chapters: [4, 5, 6, 7] },
  { title: t("III. The lattice proof", "III. Bằng chứng lattice"), chapters: [8, 9, 10, 11] },
  { title: t("IV. Binding to the video", "IV. Ràng buộc vào video"), chapters: [12, 13, 14, 15] },
  { title: t("V. Results and limits", "V. Kết quả và giới hạn"), chapters: [16, 17, 18, 19, 20] },
  { title: t("VI. Benchmark and testing", "VI. Benchmark và kiểm thử"), chapters: [21, 22] },
  { title: t("VII. Questions and answers", "VII. Hỏi và đáp"), chapters: [23] },
];

export const CHAPTERS = [
  { n: -1, slug: "report", title: t("Acceptance report", "Báo cáo nghiệm thu"), file: "report.js" },
  { n: 0, slug: "big-picture", title: t("The big picture", "Bức tranh tổng thể"), file: "ch00_overview.js" },
  { n: 1, slug: "h264", title: t("From pixels to H.264", "Từ điểm ảnh đến H.264"), file: "ch01_h264.js" },
  { n: 2, slug: "carriers", title: t("Carriers: where the bits hide", "Carrier: bit được giấu ở đâu"), file: "ch02_carriers.js" },
  { n: 3, slug: "sync", title: t("Blind sync and chunks", "Đồng bộ mù và chunk"), file: "ch03_sync.js" },
  { n: 4, slug: "why-pq", title: t("Why post-quantum", "Vì sao cần hậu lượng tử"), file: "ch04_why_pq.js" },
  { n: 5, slug: "lattices", title: t("Lattices", "Lattice (mạng tinh thể)"), file: "ch05_lattices.js" },
  { n: 6, slug: "rings", title: t("Polynomial rings", "Vành đa thức"), file: "ch06_rings.js" },
  { n: 7, slug: "sis-lwe", title: t("SIS and LWE: the hard problems", "SIS và LWE: các bài toán khó"), file: "ch07_sis_lwe.js" },
  { n: 8, slug: "zkp", title: t("Our proof, step by step", "Bằng chứng của dự án, từng bước"), file: "ch08_zkp.js" },
  { n: 9, slug: "bdlop", title: t("The BDLOP commitment", "Cam kết BDLOP"), file: "ch09_bdlop.js" },
  { n: 10, slug: "opening-proof", title: t("Opening proof with aborts", "Opening proof với cơ chế hủy (abort)"), file: "ch10_opening_proof.js" },
  { n: 11, slug: "parameters", title: t("Parameters and security", "Tham số và độ an toàn"), file: "ch11_parameters.js" },
  { n: 12, slug: "statement", title: t("The statement", "Statement (phát biểu)"), file: "ch12_statement.js" },
  { n: 13, slug: "registry", title: t("Registry, envelopes and ML-DSA", "Registry, envelope và ML-DSA"), file: "ch13_registry.js" },
  { n: 14, slug: "sessions", title: t("Sessions and replay", "Phiên và tấn công phát lại"), file: "ch14_sessions.js" },
  { n: 15, slug: "embed-verify", title: t("Embed and verify, end to end", "Nhúng và xác minh, từ đầu đến cuối"), file: "ch15_embed_verify.js" },
  { n: 16, slug: "results", title: t("Measured results", "Kết quả đo"), file: "ch16_results.js" },
  { n: 17, slug: "limits", title: t("Attacks and limits", "Tấn công và giới hạn"), file: "ch17_limits.js" },
  { n: 18, slug: "groth16", title: t("Groth16 vs lattice", "Groth16 so với lattice"), file: "ch18_groth16.js" },
  { n: 19, slug: "reading", title: t("Further reading", "Tài liệu đọc thêm"), file: "ch19_reading.js" },
  { n: 20, slug: "glossary", title: t("Glossary", "Thuật ngữ"), file: "ch20_glossary.js" },
  { n: 21, slug: "benchmark", title: t("Benchmark in plain numbers", "Benchmark bằng con số dễ hiểu"), file: "ch21_benchmark.js" },
  { n: 22, slug: "testing", title: t("How it is tested", "Hệ thống được kiểm thử thế nào"), file: "ch22_testing.js" },
  { n: 23, slug: "qa", title: t("Questions and answers", "Hỏi và đáp"), file: "ch23_qa.js" },
];
