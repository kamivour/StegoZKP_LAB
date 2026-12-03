// Small DOM helpers shared by every chapter. No framework: el() builds elements,
// the other helpers build the recurring pieces (idea box, takeaway, code references,
// bit strings, matrices, sliders, canvases).

import { GLOSSARY } from "../glossary.js";
import { t } from "./i18n.js";

export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") node.className = value;
    else if (key === "style" && typeof value === "object") Object.assign(node.style, value);
    else if (key === "html") node.innerHTML = value;
    else if (key.startsWith("on") && typeof value === "function") node.addEventListener(key.slice(2), value);
    else if (key === "dataset") Object.assign(node.dataset, value);
    else node.setAttribute(key, value === true ? "" : value);
  }
  append(node, children);
  return node;
}

export function append(node, children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

// Parse a small HTML string (trusted, written in this repository) into a fragment.
export function html(strings, ...values) {
  const text = typeof strings === "string" ? strings : strings.reduce((s, part, i) => s + part + (i < values.length ? values[i] : ""), "");
  const template = document.createElement("template");
  template.innerHTML = text.trim();
  return template.content;
}

export const clear = (node) => { node.replaceChildren(); return node; };

// ------------------------------------------------------------- page blocks

// number: chapter number, null for reference pages, or a string used as the kicker as is.
export function chapterHeader(number, title, lead) {
  const kicker = typeof number === "string" ? number : number === null ? t("Reference", "Tra cứu") : t(`Chapter ${number}`, `Chương ${number}`);
  return [
    el("div", { class: "chapter-kicker" }, kicker),
    el("h1", {}, title),
    lead ? el("p", { class: "lead" }, html(lead)) : null,
  ];
}

export function idea(title, body) {
  return el("div", { class: "idea" }, el("strong", {}, title), html(body));
}

export function takeaway(text) {
  return el("div", { class: "takeaway" }, html(text));
}

export function callout(kind, body) {
  return el("div", { class: `callout ${kind}` }, html(body));
}

export function widget(title, ...children) {
  return el("div", { class: "widget" }, el("div", { class: "widget-title" }, title), ...children);
}

export function badge(kind, text) {
  const labels = {
    real: t("measured", "đo thật"), model: t("teaching model", "mô hình minh họa"), live: t("live crypto", "mật mã chạy thật"),
    standin: t("stand-in", "giá trị thay thế"), prior: t("earlier project", "dự án trước"), cited: t("cited", "trích dẫn"),
  };
  return el("span", { class: `badge ${kind}`, title: badgeHelp[kind] || "" }, text || labels[kind] || kind);
}
const badgeHelp = {
  real: t("Measured by the project's Python benchmarks on real video (benchmark/results/v3), exported by explainer/tools/export_data.py",
    "Đo bằng benchmark Python của dự án trên video thật (benchmark/results/v3), xuất ra bởi explainer/tools/export_data.py"),
  live: t("Computed in your browser by js/lib/lattice.js, a port of src/lattice_zk/ that reproduces the Python known-answer tests byte for byte",
    "Tính ngay trong trình duyệt bởi js/lib/lattice.js, bản chuyển của src/lattice_zk/ cho ra đúng từng byte như các KAT của Python"),
  model: t("Toy numbers in your browser that show the idea; not the sizes or code paths the system uses",
    "Số nhỏ minh họa ý tưởng, chạy trong trình duyệt; không phải kích thước hay đường code hệ thống thật dùng"),
  standin: t("Placeholder value, not produced by the real system", "Giá trị giữ chỗ, không do hệ thống thật tạo ra"),
  prior: t("Code of the earlier Groth16 project (StegoZKP_Video), re-run on the same machine as the v3 results (benchmark/results/v3/groth16_rerun.json)",
    "Code của dự án Groth16 trước đó (StegoZKP_Video), chạy lại trên cùng máy với kết quả v3 (benchmark/results/v3/groth16_rerun.json)"),
  cited: t("Published figure from a standard or paper, not measured by this project", "Số liệu công bố trong tiêu chuẩn hoặc bài báo, dự án này không tự đo"),
};

// refs: [{file, what, line?}] -> collapsible "where is this in the code" box
export function codeRef(refs, title = t("Where this lives in the code", "Phần này nằm ở đâu trong code")) {
  return el("details", { class: "coderef" },
    el("summary", {}, title),
    el("ul", {}, refs.map((r) => el("li", {}, el("code", {}, r.line ? `${r.file}:${r.line}` : r.file), " — ", html(r.what)))));
}

export function stat(label, value, extra) {
  return el("div", { class: "stat" }, el("div", { class: "label" }, label), el("div", { class: "value" }, value), extra ? el("div", { class: "small muted" }, extra) : null);
}

// ------------------------------------------------------------ glossary terms

// term("macroblock") or term("macroblock", "macroblocks") -> dotted word with a tooltip
export function term(key, text) {
  const entry = GLOSSARY[key.toLowerCase()];
  if (!entry) console.warn("glossary: missing term", key);
  return el("a", { class: "term", href: `#glossary-${slug(key)}`, "data-term": key.toLowerCase() }, text || key);
}
// For html strings: [[macroblock]] or [[macroblock|macroblocks]] become term links.
export function withTerms(text) {
  return text.replace(/\[\[([^\]|]+)(?:\|([^\]]+))?\]\]/g, (_, key, label) =>
    `<a class="term" href="#glossary-${slug(key)}" data-term="${key.toLowerCase()}">${label || key}</a>`);
}
export const slug = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");

let tooltip = null;
export function installTooltips(root = document) {
  root.addEventListener("mouseover", (event) => {
    const target = event.target.closest("[data-term], [data-tip]");
    if (!target) return;
    const entry = target.dataset.term ? GLOSSARY[target.dataset.term] : null;
    const tipText = target.dataset.tip;
    if (!entry && !tipText) return;
    tooltip?.remove();
    tooltip = el("div", { class: "tooltip" });
    if (entry) tooltip.append(el("b", {}, entry.term), entry.short);
    else tooltip.append(tipText);
    document.body.append(tooltip);
    const rect = target.getBoundingClientRect();
    const left = Math.min(window.innerWidth - tooltip.offsetWidth - 10, Math.max(10, rect.left));
    const top = rect.bottom + 8 + tooltip.offsetHeight > window.innerHeight ? rect.top - tooltip.offsetHeight - 8 : rect.bottom + 8;
    Object.assign(tooltip.style, { left: `${left}px`, top: `${top}px` });
  });
  root.addEventListener("mouseout", (event) => {
    if (event.target.closest("[data-term], [data-tip]")) { tooltip?.remove(); tooltip = null; }
  });
}

// ----------------------------------------------------------------- controls

export function slider({ label, min, max, step = 1, value, format = (v) => v, onInput }) {
  const out = el("span", { class: "mono" }, format(value));
  const input = el("input", { type: "range", min, max, step, value });
  input.addEventListener("input", () => { out.textContent = format(Number(input.value)); onInput(Number(input.value)); });
  const node = el("label", {}, label, input, out);
  node.input = input;
  node.set = (v) => { input.value = v; out.textContent = format(Number(v)); onInput(Number(v)); };
  return node;
}

// options: [{value, label}] -> button group with one active button
export function buttons(options, value, onChange) {
  const group = el("div", { class: "btn-group" });
  const render = (current) => {
    group.replaceChildren(...options.map((o) => el("button", {
      class: `btn${o.value === current ? " active" : ""}`, type: "button",
      onclick: () => { render(o.value); onChange(o.value); },
    }, o.label)));
  };
  render(value);
  group.set = (v) => { render(v); onChange(v); };
  return group;
}

export function select(options, value, onChange) {
  const node = el("select", { onchange: () => onChange(node.value) },
    options.map((o) => el("option", { value: o.value, selected: String(o.value) === String(value) }, o.label)));
  return node;
}

// ------------------------------------------------------------- bit strings

export const FIELD_LABELS = {
  token: "coeff_token", sign: "trailing-one sign", level: "level", zeros: "total_zeros", run: "run_before", other: "other",
};

export function bitLegend(kinds = ["token", "sign", "level", "zeros", "run"]) {
  return el("div", { class: "bit-legend" }, kinds.map((k) => el("span", { style: { color: `var(--f-${k})` } }, FIELD_LABELS[k] || k)));
}

// fields: [{kind, bits, label, detail}] ; options.mark(field) -> extra class names
export function bitString(fields, options = {}) {
  return el("div", { class: "bits" }, fields.map((f, i) => el("span", {
    class: `f k-${f.kind}${(f.bits || "").length > 24 ? " long" : ""} ${options.mark ? options.mark(f, i) || "" : ""}`,
    "data-tip": `${f.label}: ${f.detail || ""}`,
    onmouseenter: options.onHover ? () => options.onHover(f, i) : null,
  }, f.bits || "∅")));
}

// ---------------------------------------------------------------- matrices

// m: 2-D array; options: {caption, heat: maxAbs, highlight: (r,c)=>bool, format, cellClass}
export function matrix(m, options = {}) {
  const fmt = options.format || ((v) => v);
  return el("table", { class: "matrix" },
    options.caption ? el("caption", {}, options.caption) : null,
    m.map((row, r) => el("tr", {}, row.map((v, c) => {
      const style = {};
      if (options.heat) {
        const t = Math.min(1, Math.abs(v) / options.heat);
        const hue = v >= 0 ? "var(--f-token)" : "var(--f-sign)";
        style.background = `color-mix(in srgb, ${hue} ${Math.round(t * 55)}%, transparent)`;
      }
      if (options.gray) style.background = `rgb(${v},${v},${v})`, style.color = v > 128 ? "#000" : "#fff";
      return el("td", {
        class: [v === 0 && !options.gray ? "zero" : "", options.highlight && options.highlight(r, c) ? "hl" : "", options.cellClass ? options.cellClass(r, c, v) : ""].join(" "),
        style,
      }, fmt(v, r, c));
    }))));
}

// ---------------------------------------------------------------- canvases

// Draw a grey or RGBA image scaled up by `scale` (nearest neighbour).
export function pixelCanvas(width, height, scale = 1, cls = "pixels") {
  const canvas = el("canvas", { class: cls, width: width * scale, height: height * scale });
  canvas.style.width = `${width * scale}px`;
  canvas.dataset.w = width; canvas.dataset.h = height; canvas.dataset.scale = scale;
  return canvas;
}

export function drawRGBA(canvas, rgba, width, height) {
  const scale = Number(canvas.dataset.scale || 1);
  const image = new ImageData(new Uint8ClampedArray(rgba.buffer ? rgba.buffer.slice(rgba.byteOffset, rgba.byteOffset + width * height * 4) : rgba), width, height);
  const ctx = canvas.getContext("2d");
  if (scale === 1) { ctx.putImageData(image, 0, 0); return ctx; }
  const tmp = document.createElement("canvas");
  tmp.width = width; tmp.height = height;
  tmp.getContext("2d").putImageData(image, 0, 0);
  ctx.imageSmoothingEnabled = false;
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  ctx.drawImage(tmp, 0, 0, width * scale, height * scale);
  return ctx;
}

export function greyToRGBA(plane, width, height) {
  const out = new Uint8ClampedArray(width * height * 4);
  for (let i = 0; i < width * height; i++) { out[i * 4] = out[i * 4 + 1] = out[i * 4 + 2] = plane[i]; out[i * 4 + 3] = 255; }
  return out;
}

// Signed values -> blue (positive) / red (negative) on grey, for residuals and differences.
export function signedToRGBA(values, width, height, maxAbs) {
  const out = new Uint8ClampedArray(width * height * 4);
  for (let i = 0; i < width * height; i++) {
    const t = Math.max(-1, Math.min(1, values[i] / maxAbs));
    const base = 128;
    out[i * 4] = t < 0 ? base + (-t) * 127 : base - t * 90;
    out[i * 4 + 1] = base - Math.abs(t) * 70;
    out[i * 4 + 2] = t > 0 ? base + t * 127 : base + t * 90;
    out[i * 4 + 3] = 255;
  }
  return out;
}

// ------------------------------------------------------------------ tables

// header: [string]; rows: [[cell]]; options.num: set of column indexes to right-align,
// options.hl(row, i) -> bool highlights a row.
export function dataTable(header, rows, options = {}) {
  const num = new Set(options.num || []);
  return el("div", { class: "scroll-x" }, el("table", { class: "data" },
    el("thead", {}, el("tr", {}, header.map((h, i) => el("th", { class: num.has(i) ? "num" : null }, h)))),
    el("tbody", {}, rows.map((row, r) => el("tr", { class: options.hl && options.hl(row, r) ? "hl" : null },
      row.map((cell, i) => el("td", { class: num.has(i) ? "num" : null }, cell instanceof Node ? cell : String(cell))))))));
}

// Horizontal bar: fraction 0..1 of the track, optional marker line at `mark` (0..1).
export function bar(fraction, { kind = "", label = "", mark = null } = {}) {
  const f = Math.max(0, Math.min(1, fraction));
  return el("div", { class: "bar" },
    el("div", { class: `bar-fill ${kind}`, style: { width: `${(f * 100).toFixed(1)}%` } }),
    mark === null ? null : el("div", { class: "bar-mark", style: { left: `${(mark * 100).toFixed(1)}%` } }),
    label ? el("span", { class: "bar-label" }, label) : null);
}

// ------------------------------------------------------------------ format

// Vietnamese uses a comma for decimals, so it groups thousands with a no-break space (8 741).
export const fmtInt = (n) => { const s = Number(n).toLocaleString("en-US"); return t(s, s.replace(/,/g, " ")); };
const decimal = (s) => t(s, s.replace(".", ","));
export const fmtBytes = (n) => n >= 1e9 ? `${decimal((n / 1e9).toFixed(2))} GB` : n >= 1e6 ? `${decimal((n / 1e6).toFixed(2))} MB` : n >= 1e3 ? `${decimal((n / 1e3).toFixed(1))} kB` : `${n} B`;
export const shortHex = (h, keep = 8) => (h.length <= keep * 2 + 1 ? h : `${h.slice(0, keep)}…${h.slice(-keep)}`);

// Flow of steps: [{title, text, state}] with arrows between them.
export function flow(steps) {
  const node = el("div", { class: "flow" });
  steps.forEach((s, i) => {
    if (i) node.append(el("span", { class: "arrow" }, "→"));
    node.append(el("div", { class: `step ${s.state || ""}`, onclick: s.onclick || null, style: s.onclick ? { cursor: "pointer" } : null },
      el("b", {}, s.title), s.text ? html(s.text) : null));
  });
  return node;
}
