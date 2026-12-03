// Headless page check: serves explainer/ on a free port, opens every chapter in headless
// Chrome (or Edge) through the DevTools protocol, and reports console errors, uncaught
// exceptions, failed requests and chapters that show the "failed to load" message.
//
//   node explainer/tests/check_pages.mjs            all chapters
//   node explainer/tests/check_pages.mjs 7 8        only chapters 7 and 8 ("report" = acceptance report)
//   CHROME=/path/to/chrome node explainer/tests/check_pages.mjs
//   SHOTS=some/dir node explainer/tests/check_pages.mjs 8   also save full-page PNG screenshots
//   THEME=dark ...                                           check the dark theme
//   CLICK=1 ...                                              also press every button, select and slider
//   UI_LANG=vi ...                                           check the Vietnamese version (?lang=vi)
//   PORT=18765 ...                                           serve on a fixed port instead of a free one
//
// Needs Node 22+ (global WebSocket) and a Chromium-based browser. No npm packages.

import { createServer } from "node:http";
import { readFile, writeFile, mkdir, mkdtemp, rm } from "node:fs/promises";
import { existsSync } from "node:fs";
import { spawn } from "node:child_process";
import { extname, join, normalize, dirname } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const TYPES = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".json": "application/json", ".svg": "image/svg+xml" };
const BROWSERS = [
  process.env.CHROME,
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "C:/Program Files (x86)/Google/Chrome/Application/chrome.exe",
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
  "C:/Program Files/Microsoft/Edge/Application/msedge.exe",
  "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser",
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
].filter(Boolean);

const server = createServer(async (req, res) => {
  const path = normalize(decodeURIComponent(new URL(req.url, "http://x").pathname)).replace(/^([/\\])+/, "");
  const file = join(ROOT, path || "index.html");
  if (!file.startsWith(ROOT)) { res.writeHead(403).end(); return; }
  try {
    const body = await readFile(file);
    res.writeHead(200, { "content-type": TYPES[extname(file)] || "application/octet-stream" }).end(body);
  } catch {
    res.writeHead(404).end("not found");
  }
});
// PORT=18765 picks a fixed port: Windows sometimes refuses an ephemeral IPv4 listen (EACCES).
await new Promise((resolve) => server.listen(Number(process.env.PORT) || 0, "127.0.0.1", resolve));
const base = `http://127.0.0.1:${server.address().port}/`;
// The page in the chosen language; UI_LANG, not LANG, because LANG is the locale on most systems.
const page = base + "index.html" + (process.env.UI_LANG ? `?lang=${encodeURIComponent(process.env.UI_LANG)}` : "");

const browserPath = BROWSERS.find((p) => existsSync(p));
if (!browserPath) { console.error("No Chrome/Edge found; set CHROME=path"); process.exit(2); }
const profile = await mkdtemp(join(tmpdir(), "explainer-check-"));
const browser = spawn(browserPath, [
  "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
  "--remote-debugging-port=0", `--user-data-dir=${profile}`, "--window-size=1280,900", "about:blank",
], { stdio: ["ignore", "ignore", "pipe"] });

const wsUrl = await new Promise((resolve, reject) => {
  let buffer = "";
  const timer = setTimeout(() => reject(new Error("browser did not start")), 20000);
  browser.stderr.on("data", (chunk) => {
    buffer += chunk;
    const match = /DevTools listening on (ws:\/\/\S+)/.exec(buffer);
    if (match) { clearTimeout(timer); resolve(match[1]); }
  });
});

// Minimal CDP client over the browser websocket, with flattened sessions.
const ws = new WebSocket(wsUrl);
await new Promise((resolve) => ws.addEventListener("open", resolve, { once: true }));
let nextId = 1;
const pending = new Map();
const listeners = [];
ws.addEventListener("message", (event) => {
  const msg = JSON.parse(event.data);
  if (msg.id && pending.has(msg.id)) {
    const { resolve, reject } = pending.get(msg.id);
    pending.delete(msg.id);
    msg.error ? reject(new Error(msg.error.message)) : resolve(msg.result);
  } else if (msg.method) {
    for (const l of listeners) l(msg);
  }
});
const send = (method, params = {}, sessionId) => new Promise((resolve, reject) => {
  const id = nextId++;
  pending.set(id, { resolve, reject });
  ws.send(JSON.stringify({ id, method, params, sessionId }));
});

const { targetId } = await send("Target.createTarget", { url: "about:blank" });
const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
const problems = [];
let currentLabel = "";
listeners.push((msg) => {
  if (msg.sessionId !== sessionId) return;
  if (msg.method === "Runtime.exceptionThrown") {
    const d = msg.params.exceptionDetails;
    problems.push(`${currentLabel}: exception ${d.exception?.description?.split("\n")[0] || d.text}`);
  }
  if (msg.method === "Runtime.consoleAPICalled" && ["error", "warning", "assert"].includes(msg.params.type)) {
    problems.push(`${currentLabel}: console.${msg.params.type} ${msg.params.args.map((a) => a.value ?? a.description ?? "").join(" ").split("\n")[0]}`);
  }
  if (msg.method === "Log.entryAdded" && msg.params.entry.level === "error") {
    problems.push(`${currentLabel}: ${msg.params.entry.text} ${msg.params.entry.url || ""}`);
  }
});
await send("Runtime.enable", {}, sessionId);
await send("Log.enable", {}, sessionId);
await send("Page.enable", {}, sessionId);

const evaluate = async (expression) => (await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, sessionId)).result.value;

const { CHAPTERS } = await import(new URL("../js/chapters/index.js", import.meta.url));
const wanted = process.argv.slice(2).map((x) => (x === "report" ? -1 : Number(x)));
const list = CHAPTERS.filter((c) => !wanted.length || wanted.includes(c.n));

await send("Page.navigate", { url: page }, sessionId);
await new Promise((r) => setTimeout(r, 1500));
if (process.env.THEME) { await evaluate(`document.documentElement.dataset.theme = ${JSON.stringify(process.env.THEME)}; true`); }
if (process.env.SHOTS) await mkdir(process.env.SHOTS, { recursive: true });

// A chapter whose module or data request failed at the network level (seen as
// ERR_NETWORK_ACCESS_DENIED / "Failed to fetch" when several headless browsers share a
// sandboxed machine) is checked again, up to twice, on a freshly loaded page, because Chrome
// caches failed module imports for the lifetime of the page. Retried chapters are marked.
const NETWORK_ERROR = /Failed to fetch|ERR_NETWORK_ACCESS_DENIED|ERR_CONNECTION/;
let pageStart = 0;

async function checkChapter(hash, fresh) {
  if (fresh) {
    await send("Page.navigate", { url: page + hash }, sessionId);
    await new Promise((r) => setTimeout(r, 1500));
    if (process.env.THEME) await evaluate(`document.documentElement.dataset.theme = ${JSON.stringify(process.env.THEME)}; true`);
  } else {
    await evaluate(`location.hash = ${JSON.stringify(hash)}; true`);
  }
  // Wait until the chapter replaced the loading indicator (or 20 s).
  return evaluate(`new Promise((resolve) => {
    const t0 = Date.now();
    const tick = () => {
      const node = document.getElementById("chapter");
      const loading = node.querySelector(".loading");
      const h1 = node.querySelector("h1");
      if (!loading && h1) {
        const error = node.querySelector("p.error");
        resolve({ ok: !error, error: error ? error.textContent : null, h1: h1.textContent,
          widgets: node.querySelectorAll(".widget").length, canvases: node.querySelectorAll("canvas").length,
          text: node.innerText.length, nulls: (node.innerText.match(/\\b(undefined|null|NaN|\\[object Object\\])\\b/g) || []).slice(0, 5) });
      } else if (Date.now() - t0 > 20000) resolve({ ok: false, error: "timeout (still loading)" });
      else setTimeout(tick, 100);
    };
    setTimeout(tick, 50);
  })`);
}

let failed = 0;
for (const chapter of list) {
  currentLabel = `ch${chapter.n}`;
  const hash = chapter.n === 20 ? "#glossary" : chapter.n === -1 ? "#report" : `#ch-${chapter.n}`;
  let before = problems.length;
  let state = await checkChapter(hash, false);
  let retried = 0;
  // A network error anywhere since the page was loaded counts: if main.js or index.js
  // itself was denied, the chapter only shows up as a timeout.
  const networkFailure = () => problems.slice(pageStart).some((p) => NETWORK_ERROR.test(p)) || NETWORK_ERROR.test(state.error || "");
  while ((!state.ok || problems.length > before) && networkFailure() && retried < 2) {
    retried++;
    before = pageStart = problems.length;
    state = await checkChapter(hash, true);
  }
  await new Promise((r) => setTimeout(r, 300));
  if (process.env.SHOTS) {
    const shot = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true }, sessionId);
    await writeFile(join(process.env.SHOTS, chapter.n < 0 ? "report.png" : `ch${String(chapter.n).padStart(2, "0")}.png`), Buffer.from(shot.data, "base64"));
  }
  // CLICK=1: exercise the widgets. Every select goes to its last, middle and first option, every
  // slider to its max, min and middle, then every button is pressed once. Exceptions, console
  // errors and suspicious text that this produces count like load problems.
  let clicked = null;
  if (process.env.CLICK && state.ok) {
    clicked = await evaluate(`(async () => {
      const root = document.getElementById("chapter");
      const pause = (ms) => new Promise((r) => setTimeout(r, ms));
      const fire = (node) => { node.dispatchEvent(new Event("input", { bubbles: true })); node.dispatchEvent(new Event("change", { bubbles: true })); };
      let actions = 0;
      for (const s of [...root.querySelectorAll("select")]) {
        for (const i of [s.options.length - 1, s.options.length >> 1, 0]) {
          if (!s.isConnected) break;
          s.selectedIndex = i; fire(s); actions++; await pause(80);
        }
      }
      for (const r of [...root.querySelectorAll("input[type=range]")]) {
        const lo = Number(r.min || 0), hi = Number(r.max || 100);
        for (const v of [hi, lo, Math.round((lo + hi) / 2)]) {
          if (!r.isConnected) break;
          r.value = v; fire(r); actions++; await pause(80);
        }
      }
      // Button groups re-render themselves and some buttons only appear after another click, so
      // query again after every press and remember buttons by their label and position. Stepper
      // buttons ("Next", "Step") are pressed until they disable themselves, at most 20 times.
      const presses = new Map();
      const key = (b) => { let path = ""; for (let n = b; n && n !== root; n = n.parentElement) path = [...n.parentElement.children].indexOf(n) + "/" + path; return b.textContent + "@" + path; };
      const limit = (b) => (/next|step/i.test(b.textContent) ? 20 : 1);
      for (let guard = 0; guard < 1000; guard++) {
        const b = [...root.querySelectorAll("button")].find((x) => !x.disabled && (presses.get(key(x)) || 0) < limit(x));
        if (!b) break;
        presses.set(key(b), (presses.get(key(b)) || 0) + 1);
        b.click(); actions++; await pause(150);
      }
      await pause(1500);
      return { actions, nulls: (root.innerText.match(/\\b(undefined|null|NaN|\\[object Object\\])\\b/g) || []).slice(0, 5),
        error: root.querySelector("p.error")?.textContent || null };
    })()`);
    if (clicked.nulls.length) state.nulls = [...(state.nulls || []), ...clicked.nulls.map((x) => `${x} (after clicks)`)];
    if (clicked.error) { state.ok = false; state.error = `after clicks: ${clicked.error}`; }
  }
  const own = problems.slice(before);
  const bad = !state.ok || own.length || (state.nulls && state.nulls.length);
  if (bad) failed++;
  console.log(`${bad ? "FAIL" : "ok  "} ch${String(chapter.n).padStart(2)} ${chapter.title} · ${state.widgets ?? 0} widgets, ${state.canvases ?? 0} canvases, ${state.text ?? 0} chars${clicked ? `, ${clicked.actions} interactions` : ""}${retried ? ` (retried ${retried}x)` : ""}`
    + (state.error ? `\n       error: ${state.error}` : "")
    + (state.nulls && state.nulls.length ? `\n       suspicious text: ${state.nulls.join(", ")}` : "")
    + own.map((p) => `\n       ${p}`).join(""));
}

ws.close();
browser.kill();
server.close();
await new Promise((r) => setTimeout(r, 500));
await rm(profile, { recursive: true, force: true }).catch(() => {});
console.log(failed ? `\n${failed} chapter(s) with problems` : `\nall ${list.length} chapter(s) loaded cleanly`);
process.exit(failed ? 1 : 0);
