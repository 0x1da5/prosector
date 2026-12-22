"""The two pages `prosector app` serves without data: the home page and the frame around a report.

Both are static; the names and the report text come from fetches that carry the session header, and every name is
set as text. Each page's inline script and style are allowed by hash (see `report.inline_hash`); the frame's policy also
allows the report page's own script and style, because its `srcdoc` document inherits the frame's policy."""

from __future__ import annotations

import html
import re

from . import report

inline_hash = report.inline_hash
ID_RE = re.compile(r"[A-Za-z0-9_-]{1,32}")

CSS = """
:root{--bg:#eef1f5;--panel:#fff;--fg:#1d2330;--muted:#5b6578;--line:#d6dbe4;--accent:#3b5bdb;--accent-bg:#3b5bdb18;
--warn:#b45309;--warn-bg:#f59e0b22;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
--sans:system-ui,-apple-system,"Segoe UI",sans-serif;color-scheme:light dark}
@media (prefers-color-scheme:dark){:root{--bg:#141922;--panel:#1c2230;--fg:#e8ebf1;--muted:#9aa3b5;--line:#2d3546;
--accent:#7c93f5;--accent-bg:#7c93f522;--warn:#fbbf24;--warn-bg:#f59e0b26}}
*{box-sizing:border-box}html,body{height:100%}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 var(--sans)}
code,.nm{font-family:var(--mono);font-size:12.5px}.hidden{display:none!important}
.btn{font:inherit;border:1px solid var(--line);background:var(--panel);color:var(--fg);border-radius:6px;padding:4px 10px;
cursor:pointer;text-decoration:none;display:inline-block}
.home{max-width:720px;margin:0 auto;padding:40px 24px}
.home h1{font:600 22px var(--mono);margin:0}.sub{color:var(--muted);margin:2px 0 28px}
.drop{display:block;cursor:pointer;border:2px dashed var(--line);border-radius:12px;padding:44px 20px;text-align:center}
.drop.over{border-color:var(--accent);background:var(--accent-bg)}.drop.off{opacity:.4;pointer-events:none}
.big{font-size:17px;margin-bottom:10px}.note{color:var(--muted);font-size:12px;margin-top:10px}
.recent{margin-top:28px}.recent h3{font-size:12px;color:var(--muted);margin:0 0 6px;font-weight:600;
text-transform:uppercase;letter-spacing:.04em}.recent a{font-family:var(--mono);color:var(--accent);margin-right:14px}
.banner{border:1px solid var(--warn);background:var(--warn-bg);border-radius:8px;padding:10px 12px;margin-bottom:18px}
.err{max-width:640px;margin:60px auto;padding:0 24px}.err h2{margin:0 0 8px;font-size:18px}
.spin{display:inline-block;width:14px;height:14px;border:2px solid var(--line);border-top-color:var(--accent);
border-radius:50%;animation:s 1s linear infinite;vertical-align:-2px;margin-right:8px}@keyframes s{to{transform:rotate(1turn)}}
.prog{max-width:520px;margin:120px auto;text-align:center;color:var(--muted)}
body.frame{display:flex;flex-direction:column}
.rbar{display:flex;align-items:center;gap:14px;padding:6px 14px;border-bottom:1px solid var(--line);font-size:13px;background:var(--bg)}
.rbar a{color:var(--accent);font-weight:600}.rbar .nm{flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
iframe{border:0;width:100%;flex:1;display:block;background:#fff}
"""

# Shared by both pages: the session header on every fetch, the heartbeat, a one-line message in place of the page.
COMMON = """
const S = "prosector-session", MAX = 512 * 1024 * 1024, $ = (id) => document.getElementById(id);
const hdr = (extra) => ({ "X-Prosector": "1", "X-Prosector-Session": sessionStorage.getItem(S) || "", ...extra });
const api = (path, opts = {}) => fetch(path, { ...opts, headers: hdr(opts.headers) });
const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
};
const say = (root, ...kids) => root.replaceChildren(...kids);
const panel = (cls, ...kids) => { const d = el("div", cls); d.append(...kids); return d; };
const NOSESSION = "Open prosector from its icon (or run `prosector app`). Pages open only in the window that read them.";
// A file dropped outside the drop zone would be opened by the browser, and an app window has no way back.
for (const t of ["dragover", "drop"]) addEventListener(t, (e) => e.preventDefault());
const beat = () => sessionStorage.getItem(S) && api("/alive", { method: "POST" }).catch(() => {});
setInterval(beat, 10000);  // a hidden tab's timers slow down, so a return to the window beats at once
document.addEventListener("visibilitychange", () => document.visibilityState === "visible" && beat());
addEventListener("pageshow", beat);
"""

HOME_JS = (
    COMMON
    + """
const root = $("v");
const link = (href, text) => Object.assign(el("a", "btn", text), { href });
const fail = (name, title, text, detail) => say(root, panel("err", el("h2", "", title), el("p", "nm", name), el("p", "", text),
  el("p", "note", detail || ""), link("/", "← another file")));
const WORDS = {
  413: ["This file is larger than 512 MiB", "The app reads files up to 512 MiB. For bigger ones: prosector report <file> -o page.html."],
  422: ["The report's viewer script is not built.", "This install came from a source checkout without `npm run build`. Install the release wheels (see the README), or run `npm ci && npm run build` in the checkout."],
  0: ["prosector could not reach its app", "The app may have stopped. Open prosector from its icon again."],
  unreadable: ["This is a folder, or a file the browser cannot read", "Drop a single file, or use Choose a file…"],
};
const crash = ["prosector could not finish this file", "An internal error (a bug, please report it with the file's sha256). The app keeps running."];
async function hello() {
  const token = location.hash.slice(1);
  if (!token) return;
  history.replaceState(null, "", "/");
  const r = await fetch("/hello", { method: "POST", headers: { "X-Prosector": "1" }, body: token });
  if (r.ok) sessionStorage.setItem(S, (await r.json()).session);
}
async function upload(file) {
  say(root, panel("prog", el("span", "spin"), `Reading ${file.name} (${file.size.toLocaleString()} bytes)…`));
  const r = await api("/file", { method: "POST", headers: { "X-File-Name": encodeURIComponent(file.name) }, body: file });
  const out = await r.json().catch(() => ({}));
  if (!out.id) throw { status: r.status, detail: out.detail };
  return out.id;
}
// A dropped folder arrives as a File whose bytes cannot be read; one byte tells before anything is sent.
const readable = (f) => f.slice(0, 1).arrayBuffer().then(() => true, () => false);
async function take(files) {
  let id = null, f = null;
  try {
    for (f of files) {
      if (!(await readable(f))) return fail(f.name, ...WORDS.unreadable);
      if (f.size > MAX) return fail(f.name, ...WORDS[413]);
      id = await upload(f);
    }
  } catch (e) {
    return fail(f.name, ...(WORDS[e.status || 0] || crash), e.detail);
  }
  if (id) location = "/r/" + id;
}
function home(info) {
  const drop = el("label", "drop" + (info.problem ? " off" : ""));
  const pick = Object.assign(el("input", "hidden"), { type: "file", multiple: true, disabled: !!info.problem });
  const big = el("div", "big", "Drop a file here, or ");
  big.append(el("span", "btn", "Choose a file…"));
  drop.append(big, pick, el("div", "note", "up to 512 MiB · stays on this computer · nothing is saved"));
  pick.onchange = () => take([...pick.files]);
  drop.ondragover = (e) => { e.preventDefault(); drop.classList.add("over"); };
  drop.ondragleave = () => drop.classList.remove("over");
  drop.ondrop = (e) => { e.preventDefault(); drop.classList.remove("over"); if (!info.problem) take([...e.dataTransfer.files]); };
  const box = el("div", "home");
  if (info.problem) {
    const b = el("div", "banner");
    b.append(el("b", "", "The report's viewer script is not built. "), el("code", "", info.problem));
    box.append(b);
  }
  box.append(el("h1", "", "prosector"), el("div", "sub", "reads a file's bytes; never runs them"), drop);
  if (info.pages.length) {
    const rec = el("div", "recent");
    rec.append(el("h3", "", "Opened in this window"));
    for (const p of info.pages) rec.append(Object.assign(el("a", "", p.name), { href: "/r/" + p.id }));
    box.append(rec);
  }
  say(root, box);
}
(async () => {
  await hello().catch(() => {});
  const r = sessionStorage.getItem(S) && (await api("/pages").catch(() => null));
  if (!r || !r.ok) return say(root, panel("err", el("p", "", NOSESSION)));
  home(await r.json());
})();
"""
)

WRAP_JS = (
    COMMON
    + """
const id = document.body.dataset.id, frame = $("f"), nm = $("nm"), save = $("save");
const stop = (text) => { frame.remove(); save.remove(); nm.textContent = text; };
save.onclick = () => {
  const a = Object.assign(document.createElement("a"), {
    href: URL.createObjectURL(new Blob([frame.srcdoc], { type: "text/html" })),
    download: nm.textContent + ".html",
  });
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
};
// The byte proxy. The frame has an opaque origin and no session, so it asks here by postMessage; only its own
// window is heard, only `bytes` requests with whole numbers in range, at most 8 at once, only for this page's id.
const WINDOW = 4096, INFLIGHT = 8, whole = (n) => Number.isSafeInteger(n) && n >= 0;
const WHY = { 416: "past the end", 404: "not held", 410: "bytes not held" };
let pending = 0;
const answer = (to, id, ok, rest, transfer = []) => to.postMessage({ prosector: 1, id, ok, ...rest }, "*", transfer);
// A universal file's page asks for the page of the member chosen in it (`slice`): one at a time, the frame reloaded.
let loading = false;
async function member(n) {
  if (loading) return;
  loading = true;
  try {
    const r = await api(`/r/${id}/page?slice=${n}`);
    if (r.ok) frame.srcdoc = await r.text();
  } catch {
    // the page already shown stays
  } finally {
    loading = false;
  }
}
addEventListener("message", async (e) => {
  const m = e.data;
  if (e.source !== frame.contentWindow || !m || m.prosector !== 1) return;
  if (m.kind === "slice" && whole(m.index) && m.index < 10000) return member(m.index);
  if (m.kind !== "bytes" || !whole(m.id)) return;
  const to = e.source, no = (reason) => answer(to, m.id, false, { reason });
  if (!whole(m.offset) || !Number.isSafeInteger(m.length) || m.length < 1 || m.length > WINDOW) return no("bad request");
  if (pending >= INFLIGHT) return no("busy");
  pending++;
  try {
    const r = await api(`/r/${id}/bytes?offset=${m.offset}&length=${m.length}`);
    if (!r.ok) return no(WHY[r.status] || "refused");
    const bytes = await r.arrayBuffer();
    answer(to, m.id, true, { bytes }, [bytes]);
  } catch {
    no("unreachable");
  } finally {
    pending--;
  }
});
frame.onload = () => frame.contentWindow.postMessage({ prosector: 1, hello: true }, "*");
(async () => {
  if (!sessionStorage.getItem(S)) return stop(NOSESSION);
  const [list, page] = await Promise.all([api("/pages"), api(`/r/${id}/page`)]).catch(() => []);
  if (!page || !page.ok) return stop("This page is no longer held by prosector.");
  const mine = ((await list.json()).pages || []).find((p) => p.id === id);
  nm.textContent = mine ? mine.name : "report";
  frame.srcdoc = await page.text();
  save.disabled = false;
})();
"""
)


def _csp(script: str, style: str, framed: tuple[str, str] | None = None) -> str:
    """The page's policy. For the frame, `framed` is the report page's (script, style) texts, or empty ones."""
    js, css, src = ("", "", "")
    if framed is not None:
        js, css = (f" {inline_hash(x)}" if x else "" for x in framed)
        src = "; frame-src 'self'"
    return (
        f"default-src 'none'; script-src {inline_hash(script)}{js}; style-src {inline_hash(style)}{css}; "
        f"connect-src 'self'; base-uri 'none'; form-action 'none'{src}; frame-ancestors 'none'"
    )


HOME = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>prosector</title>
<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="referrer" content="no-referrer">
<style>{CSS}</style></head>
<body><main id="v"><div class="prog"><span class="spin"></span>Starting…</div></main>
<script>{HOME_JS}</script></body></html>
"""

WRAPPER = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>prosector</title>
<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="referrer" content="no-referrer">
<style>{CSS}</style></head>
<body class="frame" data-id="@ID@">
<div class="rbar"><a href="/">← another file</a><span class="nm" id="nm"></span>
<button class="btn" id="save" type="button" disabled>save page</button></div>
<iframe id="f" title="report" sandbox="allow-scripts"></iframe>
<script>{WRAP_JS}</script></body></html>
"""


def home_page() -> tuple[str, str]:
    """(html, Content-Security-Policy)."""
    return HOME, _csp(HOME_JS, CSS)


def wrapper_page(page_id: str) -> tuple[str, str]:
    """(html, Content-Security-Policy) of the frame around report `page_id`; the id is checked, then escaped."""
    if not ID_RE.fullmatch(page_id):
        raise ValueError("not a page id")
    try:
        bundle = report.bundle()
    except report.BundleMissing:  # the frame still serves; its report page will say why it is not there
        bundle = ("", "")
    return WRAPPER.replace("@ID@", html.escape(page_id)), _csp(WRAP_JS, CSS, bundle)
