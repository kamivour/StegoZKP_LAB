// Glossary (route #glossary): every term of js/glossary.js, A to Z, with a live filter.
// Entry ids are glossary-<slug(key)>, which the term links (#glossary-...) scroll to.

import { el, chapterHeader, slug } from "../lib/ui.js";
import { GLOSSARY } from "../glossary.js";
import { CHAPTERS } from "./index.js";
import { LANG, t } from "../lib/i18n.js";

export default {
  async render(root) {
    const titleOf = new Map(CHAPTERS.map((c) => [c.n, c.title]));
    const entries = Object.values(GLOSSARY).sort((a, b) => a.term.localeCompare(b.term, LANG, { sensitivity: "base" }));
    const letterOf = (e) => { const c = e.term[0].normalize("NFD")[0].toUpperCase(); return /[A-Z]/.test(c) ? c : "#"; };

    const groups = new Map();
    for (const e of entries) {
      const L = letterOf(e);
      if (!groups.has(L)) groups.set(L, []);
      groups.get(L).push(e);
    }

    const items = [];
    const sections = [...groups].map(([L, list]) => {
      const dl = el("dl", { style: { margin: "0 0 4px" } }, list.map((e) => {
        const node = el("div", { id: `glossary-${slug(e.key)}`, style: { padding: "6px 8px", borderRadius: "6px" } },
          el("dt", { style: { fontWeight: 700 } }, e.term),
          el("dd", { style: { margin: "2px 0 0 0" } }, e.short, " ",
            el("a", { href: `#ch-${e.chapter}`, class: "small" },
              e.chapter === 0 ? t(`Explained in the overview: ${titleOf.get(0)}`, `Giải thích ở phần tổng quan: ${titleOf.get(0)}`)
                : t(`Explained in chapter ${e.chapter}: ${titleOf.get(e.chapter)}`, `Giải thích ở chương ${e.chapter}: ${titleOf.get(e.chapter)}`))));
        items.push({ node, text: `${e.term} ${e.key} ${e.short}`.toLowerCase() });
        return node;
      }));
      const section = el("section", { "data-letter": L }, el("h2", { id: `glossary-letter-${L.toLowerCase()}` }, L), dl);
      section.dl = dl;
      return section;
    });

    const count = el("span", { class: "small muted" });
    const empty = el("p", { class: "muted", style: { display: "none" } }, t("No term matches.", "Không có thuật ngữ nào khớp."));
    const filter = (q) => {
      const query = q.trim().toLowerCase();
      let shown = 0;
      for (const it of items) { const ok = !query || it.text.includes(query); it.node.style.display = ok ? "" : "none"; shown += ok; }
      for (const s of sections) s.style.display = [...s.dl.children].some((n) => n.style.display !== "none") ? "" : "none";
      count.textContent = t(`${shown} of ${items.length} terms`, `${shown}/${items.length} thuật ngữ`);
      empty.style.display = shown ? "none" : "";
    };
    const input = el("input", { type: "search", placeholder: t("Filter terms…", "Lọc thuật ngữ…"), "aria-label": t("Filter glossary terms", "Lọc thuật ngữ"), style: { width: "100%", maxWidth: "360px" }, oninput: (e) => filter(e.target.value) });
    const jump = el("div", { class: "small", style: { display: "flex", flexWrap: "wrap", gap: "6px", margin: "8px 0" } },
      [...groups.keys()].map((L) => el("a", { href: `#glossary-letter-${L.toLowerCase()}`, class: "mono" }, L)));

    root.append(
      ...chapterHeader(null, t("Glossary", "Thuật ngữ"),
        t("Every technical word used on this site, in alphabetical order. Dotted words in the chapters link here; each entry links back to the chapter that explains it.",
          "Mọi từ kỹ thuật dùng trên trang này, theo thứ tự chữ cái. Các từ gạch chấm trong chương trỏ về đây; mỗi mục trỏ ngược về chương giải thích nó.")),
      el("div", { class: "controls" }, input, count),
      jump,
      ...sections,
      empty,
    );
    filter("");
  },
};
