// Router and page shell: sidebar, progress bar, prev/next, keyboard navigation, theme.
// Routes: #report (acceptance report, the landing page), #ch-7 (chapter 7), #glossary,
// #glossary-<term> (glossary entry).

import { CHAPTERS, PARTS } from "./chapters/index.js";
import { el, installTooltips } from "./lib/ui.js";
import { LANG, t, setLang } from "./lib/i18n.js";

const navNode = document.getElementById("nav");
const chapterNode = document.getElementById("chapter");
const whereNode = document.getElementById("where");
const progressNode = document.getElementById("progress");
const byNumber = new Map(CHAPTERS.map((c) => [c.n, c]));
const GLOSSARY_N = 20;
const REPORT_N = -1;
const hrefFor = (n) => (n === GLOSSARY_N ? "#glossary" : n === REPORT_N ? "#report" : `#ch-${n}`);
const LAST_N = Math.max(...CHAPTERS.map((c) => c.n));
let current = null; // chapter on screen; null before the first render (-1 is the report)
let renderToken = 0;

const storage = {
  get(key, fallback) { try { return JSON.parse(localStorage.getItem(key)) ?? fallback; } catch { return fallback; } },
  set(key, value) { try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* private mode */ } },
};
const seen = new Set(storage.get("explainer-seen", []));

function buildNav() {
  navNode.replaceChildren();
  for (const part of PARTS) {
    navNode.append(el("div", { class: "nav-part" }, part.title));
    for (const n of part.chapters) {
      const c = byNumber.get(n);
      navNode.append(el("a", { href: hrefFor(n), "data-n": n },
        el("span", { class: "num" }, n === GLOSSARY_N || n === REPORT_N ? "" : n), el("span", {}, c.title)));
    }
  }
}

function parseRoute() {
  const hash = decodeURIComponent(location.hash.slice(1));
  if (hash.startsWith("glossary")) return { n: GLOSSARY_N, anchor: hash.length > 8 ? hash : null };
  const match = /^ch-(\d+)(?:-(.+))?$/.exec(hash);
  if (match && byNumber.has(Number(match[1]))) return { n: Number(match[1]), anchor: match[2] ? hash : null };
  if (hash.startsWith("report-")) return { n: REPORT_N, anchor: hash };
  return { n: REPORT_N, anchor: null };
}

export function go(n) {
  location.hash = hrefFor(n);
}

async function route() {
  const { n, anchor } = parseRoute();
  document.body.classList.remove("nav-open");
  if (n !== current) {
    current = n;
    await renderChapter(n);
  }
  if (anchor) {
    const target = document.getElementById(anchor);
    if (target) { target.scrollIntoView({ behavior: "smooth", block: "center" }); target.classList.remove("flash"); void target.offsetWidth; target.classList.add("flash"); }
  } else {
    window.scrollTo({ top: 0 });
  }
}

async function renderChapter(n) {
  const token = ++renderToken;
  const chapter = byNumber.get(n);
  seen.add(n);
  storage.set("explainer-seen", [...seen]);
  for (const a of navNode.querySelectorAll("a")) {
    const k = Number(a.dataset.n);
    a.classList.toggle("active", k === n);
    a.classList.toggle("seen", seen.has(k));
  }
  whereNode.textContent = n === GLOSSARY_N || n === REPORT_N ? chapter.title : t(`Chapter ${n} of ${LAST_N} · ${chapter.title}`, `Chương ${n}/${LAST_N} · ${chapter.title}`);
  progressNode.style.width = `${(Math.max(0, n) / LAST_N) * 100}%`;
  document.title = `${chapter.title} · ${t("Lattice Proofs in H.264", "Bằng chứng lattice trong H.264")}`;

  const body = el("div", {});
  chapterNode.replaceChildren(el("div", { class: "loading" }, t("Loading…", "Đang tải…")));
  try {
    const module = await import(`./chapters/${chapter.file}`);
    if (token !== renderToken) return;
    await module.default.render(body, { go, chapter });
    if (token !== renderToken) return;
    chapterNode.replaceChildren(body, pager(n));
  } catch (error) {
    if (token !== renderToken) return;
    console.error(error);
    chapterNode.replaceChildren(
      el("h1", {}, chapter.title),
      el("p", { class: "error" }, t(`This chapter failed to load: ${error.message}`, `Không tải được chương này: ${error.message}`)),
      el("p", { class: "muted" }, t("If the message mentions data/, run: python explainer/tools/export_data.py (see explainer/README.md).",
        "Nếu thông báo nhắc tới data/, hãy chạy: python explainer/tools/export_data.py (xem explainer/README.md).")),
      pager(n));
  }
}

function pager(n) {
  const prev = byNumber.get(n - 1), next = byNumber.get(n + 1);
  return el("nav", { class: "pager" },
    prev ? el("a", { href: hrefFor(prev.n) }, el("small", {}, t("← Previous", "← Trước")), prev.title) : el("span"),
    next ? el("a", { class: "next", href: hrefFor(next.n) }, el("small", {}, t("Next →", "Tiếp →")), next.title) : el("span"));
}

// Static text of index.html, the language button and the html lang attribute.
function setupLanguage() {
  document.documentElement.lang = LANG;
  const text = (id, en, vi) => { const node = document.getElementById(id); if (node) node.textContent = t(en, vi); };
  text("brand", "Lattice proofs in H.264", "Bằng chứng lattice trong H.264");
  text("brand-sub", "A post-quantum proof hidden in a video, step by step", "Một bằng chứng hậu lượng tử giấu trong video, từng bước");
  text("theme-btn", "Theme", "Giao diện");
  text("glossary-btn", "Glossary", "Thuật ngữ");
  text("qa-btn", "Q&A", "Hỏi đáp");
  text("report-btn", "Report", "Báo cáo");
  const keys = document.getElementById("keys-hint");
  if (keys) keys.innerHTML = t("Keys <span class=\"kbd\">←</span> <span class=\"kbd\">→</span> move between chapters.",
    "Phím <span class=\"kbd\">←</span> <span class=\"kbd\">→</span> để chuyển chương.");
  document.getElementById("theme-btn").title = t("Switch light / dark", "Chuyển sáng / tối");
  const button = document.getElementById("lang-btn");
  button.textContent = LANG === "vi" ? "English" : "Tiếng Việt";
  button.lang = LANG === "vi" ? "en" : "vi";
  button.title = LANG === "vi" ? "Switch to English" : "Chuyển sang tiếng Việt";
  button.addEventListener("click", () => setLang(LANG === "vi" ? "en" : "vi"));
}

function setupTheme() {
  const saved = storage.get("explainer-theme", null);
  if (saved) document.documentElement.dataset.theme = saved;
  document.getElementById("theme-btn").addEventListener("click", () => {
    const dark = document.documentElement.dataset.theme
      ? document.documentElement.dataset.theme === "dark"
      : matchMedia("(prefers-color-scheme: dark)").matches;
    const next = dark ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    storage.set("explainer-theme", next);
    window.dispatchEvent(new Event("themechange"));
  });
}

document.addEventListener("keydown", (event) => {
  if (event.altKey || event.ctrlKey || event.metaKey) return;
  if (event.target.closest("input, textarea, select, [contenteditable]")) return;
  if (event.key === "ArrowRight" && byNumber.has(current + 1)) go(current + 1);
  if (event.key === "ArrowLeft" && byNumber.has(current - 1)) go(current - 1);
});
document.getElementById("menu-btn").addEventListener("click", () => document.body.classList.toggle("nav-open"));

setupLanguage();
buildNav();
setupTheme();
installTooltips();
window.addEventListener("hashchange", route);
route();
