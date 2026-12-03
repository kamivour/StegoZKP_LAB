// Language switch: Vietnamese (default) or English. Text is written in place as
// t("English", "Tiếng Việt"); a missing Vietnamese text falls back to English.
// The language is read once when the page loads (from ?lang=, else the saved choice),
// and switching reloads the page so that module-level text is built again.

const KEY = "explainer-lang";
const SUPPORTED = ["en", "vi"];

function detect() {
  try {
    const fromUrl = new URLSearchParams(location.search).get("lang");
    if (SUPPORTED.includes(fromUrl)) { localStorage.setItem(KEY, JSON.stringify(fromUrl)); return fromUrl; }
  } catch { /* no location or storage (node, private mode) */ }
  try {
    const saved = JSON.parse(localStorage.getItem(KEY));
    if (SUPPORTED.includes(saved)) return saved;
  } catch { /* private mode */ }
  return "vi";
}

export const LANG = typeof location === "undefined" ? "en" : detect();

export const t = (en, vi) => (LANG === "vi" && vi !== undefined && vi !== null ? vi : en);

export function setLang(lang) {
  try { localStorage.setItem(KEY, JSON.stringify(lang)); } catch { /* private mode */ }
  const url = new URL(location.href);
  if (url.searchParams.has("lang")) { url.searchParams.delete("lang"); location.replace(url.toString()); }
  else location.reload();
}
