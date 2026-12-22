"""`prosector report`: one self-contained HTML page in two tabs. Anatomy: the layout map, the regions and the hex view.
Body: the digests, the facts, the strings, the hex view and the disassembly listing.

Everything is inline: the viewer's built script and CSS (`_bundle/`, from `report/` with `npm run build`), the layout
model, digests, strings and the first bytes as JSON text, the facts and the listing as HTML. A Content-Security-Policy
lets the page load nothing and run only the inlined script (by its hash). Every string from the file is text, never
markup: the HTML parts are escaped here after `shown`, the JSON goes inside `type="application/json"` scripts with `<`,
`>` and `&` escaped, and the viewer renders it with React, which writes text nodes. Without the script the panels
show one after the other (the script hides the one not chosen)."""

from __future__ import annotations

import base64
import hashlib
import html
import json
from importlib import resources
from typing import Any

from content_reader import hashes, strings
from disassembler import DEFAULT_TIME_S, Caps, disassemble
from format_inspector import layout, shown

from . import __version__
from .text import Facts, Line, disasm_events, disasm_facts, gap_text, label_text, layout_facts, notes

BYTES_IN_PAGE = 4 * 1024 * 1024  # the file's first bytes kept in the page (base64), the rest cut and said
LINES = 10_000  # instructions listed on the page by default; the rest are counted and the cap said
PAGE_BYTES = 31 * 1024 * 1024  # the whole page: the listing, then the strings, get what the other parts leave


class BundleMissing(Exception):
    """The viewer's built script is not in the package (a source checkout before `npm run build`)."""


def bundle() -> tuple[str, str]:
    folder = resources.files("prosector") / "_bundle"
    try:
        js = (folder / "report.js").read_text(encoding="utf-8")
        css = (folder / "report.css").read_text(encoding="utf-8")
    except (FileNotFoundError, NotADirectoryError) as e:
        raise BundleMissing(
            "the report's viewer script is not in this install: it was built without `npm ci && npm run build`"
            " (run at the repository root, before `uv build` for a wheel)"
        ) from e
    # `</script` would end the inline element early; `<!--` (then `<script`) would keep the real end from ending it
    if "</script" in js.lower() or "<!--" in js or "</style" in css.lower():
        raise BundleMissing("the built viewer script holds a closing tag or `<!--`; it cannot be inlined")
    return js, css


def bundle_problem() -> str | None:
    """None when the viewer's script can be inlined, else why not."""
    try:
        bundle()
    except BundleMissing as e:
        return str(e)
    return None


def _json_text(obj: Any) -> str:
    """JSON that stays text inside a script element: no `<`, `>` or `&` (so no `</script>` or `<!--`)."""
    s = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    for ch, esc in (("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026"), ("\u2028", "\\u2028"), ("\u2029", "\\u2029")):
        s = s.replace(ch, esc)
    return s


def inline_hash(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode() + "'"


def _e(text: str) -> str:
    """Already `shown` text, escaped for HTML."""
    return html.escape(text, quote=True)


def _dl(facts: Facts) -> str:
    rows = "".join(f"<dt>{_e(k)}</dt><dd>{_e(v)}</dd>" for k, v in facts)
    return f'<dl class="r-facts">{rows}</dl>'


def _notes(model: dict[str, Any]) -> str:
    out = ""
    for head, items in notes(model):
        lis = "".join(f"<li>{_e(i)}</li>" for i in items)
        out += f'<div class="r-notes"><p>{_e(head)}</p><ul>{lis}</ul></div>'
    return out


def _listing(model: dict[str, Any], tsv: bytes, cap: int, room: int) -> str:
    """The listing as a table of at most `cap` instructions and about `room` bytes, under a line that says how many it
    shows."""
    rows: list[str] = []
    listed = used = 0
    for kind, item in disasm_events(model, tsv):
        if kind == "line":
            if listed == cap:
                break
            ln: Line = item
            row = (
                f'<tr><td>{ln.offset:x}</td><td>{_e(ln.vaddr)}</td><td class="r-bytes">{_e(ln.bytes_spaced)}</td>'
                f"<td>{_e(ln.instruction)}</td><td>{_e(ln.target or '')}</td></tr>"
            )
        elif listed < cap:
            text = gap_text(item) if kind == "gap" else label_text(item)
            row = f'<tr class="r-{kind}"><td>{item["offset"]:x}</td><td colspan="4">{_e(text)}</td></tr>'
        else:
            continue
        used += len(row.encode())
        if used > room:
            break
        rows.append(row)
        listed += kind == "line"
    total = int(model.get("instructions", 0))
    if not total:
        return '<p class="r-cap">No instructions were decoded.</p>'
    said = (
        f"All {total:,} decoded instructions, by file offset."
        if listed >= total
        else f"The first {listed:,} of {total:,} decoded instructions, by file offset (the cap of this page);"
        " prosector disasm prints them all."
    )
    head = "<tr><th>offset</th><th>address</th><th>bytes</th><th>instruction</th><th>direct target</th></tr>"
    return (
        f'<p class="r-cap">{_e(said)}</p><div class="r-scroll"><table class="r-listing">'
        f"<thead>{head}</thead><tbody>{''.join(rows)}</tbody></table></div>"
    )


def _byte_prefix(data: bytes) -> dict[str, Any]:
    n = min(len(data), BYTES_IN_PAGE)
    return {"offset": 0, "length": n, "file_size": len(data), "base64": base64.b64encode(data[:n]).decode("ascii")}


def _strings_text(found: dict[str, Any], room: int) -> str:
    """The strings' JSON, holding the first strings that fit in `room` bytes; a cut is said as the strings cap is
    (`{"what": "strings", "total": null}`), so the viewer marks where the kept strings end."""
    text = _json_text(found)
    if len(text.encode()) <= room:
        return text
    limits = [lim for lim in found["limits"] if lim["what"] != "strings"]
    cut = {**found, "strings": [], "limits": [*limits, {"what": "strings", "shown": 0, "total": None}]}
    used = len(_json_text(cut).encode()) + 32  # the shown count's digits and the commas
    kept = 0
    for item in found["strings"]:
        used += len(_json_text(item).encode()) + 1
        if used > room:
            break
        kept += 1
    cut["strings"] = found["strings"][:kept]
    cut["limits"][-1]["shown"] = kept
    found.update(cut)
    return _json_text(found)


def report(data: bytes, name: str, lines: int | None = None, time_s: float | None = DEFAULT_TIME_S) -> str:
    """The page for the file `data` (shown as `name`). Same bytes, name and caps: the same page."""
    js, css = bundle()
    model = layout(data, 2)  # the page's own UI reads the second schema for every file
    walk = disassemble(data, model, Caps(time_s=time_s))
    digests, found = hashes(data), strings(data, time_s)
    prefix = _byte_prefix(data)
    cap = LINES if lines is None else max(0, lines)
    facts = [f for f in layout_facts(model) if f[0] != "size"]  # the digests card above says the size
    name = shown(name)
    title = f"prosector · {name}"
    csp = f"default-src 'none'; script-src {inline_hash(js)}; style-src {inline_hash(css)}; base-uri 'none'; form-action 'none'"
    sub = f"{len(data):,} bytes · sha256 {hashlib.sha256(data).hexdigest()} · read, never run · prosector {__version__}"
    parts = {
        "layout": _json_text(model),
        "hashes": _json_text(digests),
        "bytes": _json_text(prefix),
        "facts": _dl(facts),
        "walk": _dl(disasm_facts(walk.model)) + "\n" + _notes(walk.model),
    }

    def page(listing: str, strings_json: str) -> str:
        # the page's own cut and the strings' limits are listed with the layout facts
        extra = [dict(lim) for lim in found["limits"]]
        if prefix["length"] < len(data):
            extra.append({"what": "bytes in the page", "shown": prefix["length"], "total": len(data)})
        notes_html = _notes({"limits": [*(model.get("limits") or []), *extra]})
        return _page(name, title, csp, sub, js, css, parts, notes_html, listing, strings_json)

    # the listing, then the strings, get the bytes the rest of the page leaves (a little kept for the note of a cut)
    room = PAGE_BYTES - len(page("", "").encode()) - 1024
    listing = _listing(walk.model, walk.tsv, cap, room)
    strings_json = _strings_text(found, room - len(listing.encode()))
    return page(listing, strings_json)


def _page(
    name: str,
    title: str,
    csp: str,
    sub: str,
    js: str,
    css: str,
    parts: dict[str, str],
    notes_html: str,
    listing: str,
    strings_json: str,
) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{_e(csp)}">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>{_e(title)}</title>
<style>{css}</style>
</head>
<body>
<header class="r-head"><h1>{_e(name)}</h1><p class="r-sub">{_e(sub)}</p></header>
<nav class="r-tabs" role="tablist" aria-label="parts of the page" hidden>
<button type="button" role="tab" id="r-tab-anatomy" aria-controls="r-anatomy" aria-selected="true" tabindex="0">Anatomy</button>
<button type="button" role="tab" id="r-tab-body" aria-controls="r-body" aria-selected="false" tabindex="-1">Body</button>
</nav>
<main>
<section id="r-anatomy" class="r-panel" role="tabpanel" aria-labelledby="r-tab-anatomy">
<div id="prosector-layout" class="r-map"></div>
<noscript><p class="r-cap">The map, the regions and the hex view need JavaScript; prosector inspect prints the same facts as text.</p></noscript>
</section>
<section id="r-body" class="r-panel" role="tabpanel" aria-labelledby="r-tab-body">
<div id="prosector-hashes" class="r-hashes"></div>
{parts["facts"]}
{notes_html}
<div class="r-views" role="group" aria-label="view" hidden>
<button type="button" data-view="strings" aria-pressed="true">Strings</button>
<button type="button" data-view="hex" aria-pressed="false">Hex</button>
<button type="button" data-view="disassembly" aria-pressed="false">Disassembly</button>
</div>
<div id="r-view-strings" class="r-view"><div id="prosector-strings"></div></div>
<div id="r-view-hex" class="r-view"><div id="prosector-hex"></div></div>
<div id="r-view-disassembly" class="r-view">
{parts["walk"]}
{listing}
</div>
</section>
</main>
<script type="application/json" id="prosector-layout-data">{parts["layout"]}</script>
<script type="application/json" id="prosector-hashes-data">{parts["hashes"]}</script>
<script type="application/json" id="prosector-strings-data">{strings_json}</script>
<script type="application/json" id="prosector-bytes-data">{parts["bytes"]}</script>
<script>{js}</script>
</body>
</html>
"""
