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
from dataclasses import dataclass, field
from importlib import resources
from typing import Any

from content_reader import hashes, strings
from disassembler import DEFAULT_TIME_S, Caps, Listing, disassemble
from format_inspector import layout, member, shown

from . import __version__
from .text import Facts, Line, disasm_events, disasm_facts, gap_text, label_text, layout_facts, member_at, notes

BYTES_IN_PAGE = 4 * 1024 * 1024  # the file's first bytes kept in the page (base64), the rest cut and said
LINES = 10_000  # instructions listed on the page by default; the rest are counted and the cap said
MODELS = "members' models in the page"  # a universal file's cut: the members' models that did not fit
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


def _listing(
    model: dict[str, Any], tsv: bytes, cap: int, room: int, index: int | None = None, base: int = 0
) -> tuple[str, int]:
    """The listing as a table of at most `cap` instructions and about `room` bytes, under a line that says how many it
    shows; and that count. Member `index` of a universal file: offsets in the whole file (`base`, its offset, added),
    and the line says so (Ruling X)."""
    rows: list[str] = []
    listed = used = 0
    for kind, item in disasm_events(model, tsv):
        if kind == "line":
            if listed == cap:
                break
            ln: Line = item
            row = (
                f'<tr><td>{ln.offset + base:x}</td><td>{_e(ln.vaddr)}</td><td class="r-bytes">{_e(ln.bytes_spaced)}</td>'
                f"<td>{_e(ln.instruction)}</td><td>{_e(ln.target or '')}</td></tr>"
            )
        elif listed < cap:
            text = gap_text(item) if kind == "gap" else label_text(item)
            row = f'<tr class="r-{kind}"><td>{item["offset"] + base:x}</td><td colspan="4">{_e(text)}</td></tr>'
        else:
            continue
        used += len(row.encode())
        if used > room:
            break
        rows.append(row)
        listed += kind == "line"
    total = int(model.get("instructions", 0))
    if not total:
        return '<p class="r-cap">No instructions were decoded.</p>', 0
    where = "" if index is None else f" (offsets from the start of the file; member {index} starts at {base:#x})"
    command = "prosector disasm" if index is None else f"prosector disasm --slice {index}"
    said = (
        f"All {total:,} decoded instructions, by file offset{where}."
        if listed >= total
        else f"The first {listed:,} of {total:,} decoded instructions, by file offset{where} (the cap of this page);"
        f" {command} prints them all."
    )
    head = "<tr><th>offset</th><th>address</th><th>bytes</th><th>instruction</th><th>direct target</th></tr>"
    return (
        f'<p class="r-cap">{_e(said)}</p><div class="r-scroll"><table class="r-listing">'
        f"<thead>{head}</thead><tbody>{''.join(rows)}</tbody></table></div>"
    ), listed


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


@dataclass
class _Member:
    """One member of a universal file, as the page holds it: its facts (`data-slice` in Body), its walk summary and
    listing (one `data-walk` block in the Disassembly view), and whether the app can show more of it (`data-more`)."""

    index: int
    facts: str = ""
    cut: bool = False  # read, but its model is not in this page (the page's own cut, `data-cut`; never in the model)
    walks: bool = False
    walk: str = ""
    listing: str = ""
    more: bool = False


@dataclass
class _Page:
    """The parts of one page; `html()` puts them together (Task 7's page contract for a universal file's members)."""

    head: tuple[str, str, str, str, str, str]  # name, title, csp, sub, js, css
    hashes: str
    prefix: str
    slice: int | None = None
    layout: str = ""
    facts: str = ""
    limits: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])  # the layout's
    cuts: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])  # the page's own
    found: dict[str, Any] = field(default_factory=dict[str, Any])  # the strings (their limits go with the layout's)
    walk: str = ""
    listing: str = ""
    strings: str = ""
    members: list[_Member] = field(default_factory=list[_Member])

    def notes(self) -> str:
        """The layout's limits, the strings' (a cut of the strings to fit the page is one) and the page's own cuts."""
        return _notes({"limits": [*self.limits, *self.found.get("limits", []), *self.cuts]})

    def listing_bytes(self) -> int:
        return len(self.listing.encode()) + sum(len(m.listing.encode()) for m in self.members)

    def html(self) -> str:
        facts = self.facts + "".join(
            f'\n<div data-slice="{m.index}"' + (' data-cut="1"' if m.cut else "") + f">{m.facts}</div>"
            for m in self.members
        )
        walk = "\n".join(
            [self.walk, self.listing]
            + [
                f'<div class="r-walk" data-slice="{m.index}" data-walk="{int(m.walks)}"'
                + (' data-more="1"' if m.more else "")
                + f">{m.walk}{m.listing}</div>"
                for m in self.members
            ]
        )
        return _page(
            *self.head, self.slice, self.layout, self.hashes, self.prefix, facts, self.notes(), walk, self.strings
        )


def report(
    data: bytes, name: str, lines: int | None = None, time_s: float | None = DEFAULT_TIME_S, slice: int | None = None
) -> str:
    """The page for the file `data` (shown as `name`). Same bytes, name and caps: the same page. A universal file's
    page holds the container's model, the members' models that fit, in member order (a large one may be skipped), and
    the listings that fit; with
    `slice` (the app's page of one member, Ruling Z), member `slice` alone is walked and comes first. ValueError when
    `slice` names no member of a universal file."""
    js, css = bundle()
    model = layout(data, 3)  # the page's own UI reads the third schema for every file
    items: list[dict[str, Any]] = list(model.get("slices") or []) if model.get("format") == "macho-fat" else []
    if slice is not None and not 0 <= slice < len(items):
        raise ValueError(f"slice {slice}: the file has no member {slice}")
    if slice is None:
        walk: Listing | None = disassemble(data, model, Caps(time_s=time_s))
        walked: list[Listing | None] = list(walk.members)
    else:
        read = items[slice].get("layout") is not None  # a member not read: its page says so, nothing walked
        if read:  # its facts and model are the member read alone, the model its listing is walked from
            items[slice] = {**items[slice], "layout": member(data, slice, model)}
            model = {**model, "slices": items}
        walk, one = None, disassemble(data, model, Caps(time_s=time_s), slice=slice) if read else None
        walked = [one if i == slice else None for i in range(len(items))]
    digests, found = hashes(data), strings(data, time_s)
    prefix = _byte_prefix(data)
    cap = LINES if lines is None else max(0, lines)
    name = shown(name)
    title = f"prosector · {name}"
    csp = f"default-src 'none'; script-src {inline_hash(js)}; style-src {inline_hash(css)}; base-uri 'none'; form-action 'none'"
    sub = f"{len(data):,} bytes · sha256 {hashlib.sha256(data).hexdigest()} · read, never run · prosector {__version__}"
    page = _Page((name, title, csp, sub, js, css), _json_text(digests), _json_text(prefix), slice)
    page.limits, page.found = list(model.get("limits") or []), found
    page.facts = _dl([f for f in layout_facts(model) if f[0] != "size"])  # the digests card above says the size
    if prefix["length"] < len(data):
        page.cuts.append({"what": "bytes in the page", "shown": prefix["length"], "total": len(data)})
    if walk is not None:
        page.walk = (_dl(disasm_facts(walk.model)) + "\n" if not items else "") + _notes(walk.model)
    if not items:
        assert walk is not None
        page.layout = _json_text(model)
        page.listing, _ = _listing(walk.model, walk.tsv, cap, PAGE_BYTES - len(page.html().encode()) - 1024)
    else:
        _members(page, model, items, walked)
        room = PAGE_BYTES - len(page.html().encode()) - 1024 * (1 + len(items))  # each listing's line and head
        for i in _order(len(items), slice):  # the app's chosen member first
            got, item, m = walked[i], items[i], page.members[i]
            if got is None:
                continue
            m.listing, n = _listing(got.model, got.tsv, cap, max(room, 0), m.index, item["offset"])
            room, cap = room - len(m.listing.encode()), cap - n
            m.more |= m.index != slice and (n < got.model["instructions"] or bool(got.model["limits"]))
    # the listings took their part of the page; the strings get the bytes the rest leaves
    page.strings = _strings_text(found, PAGE_BYTES - len(page.html().encode()) - 1024)
    return page.html()


def _order(n: int, first: int | None) -> list[int]:
    """The members in the order the page gives them its bytes: `first` (the app's chosen member), then the others."""
    return ([first] if first is not None else []) + [i for i in range(n) if i != first]


def _members(page: _Page, model: dict[str, Any], items: list[dict[str, Any]], walked: list[Listing | None]) -> None:
    """A universal file's page: the container's model holding each member's model that fits (in `_order`), the rest
    said in the member's place and in the page's limits; each member's facts and walk summary."""
    first = page.slice
    own = {i: _member_facts(x, layout_facts(x["layout"])[1:]) + _notes(x["layout"])
           for i, x in enumerate(items) if x.get("layout") is not None}  # fmt: skip
    page.members = [_Member(x["index"]) for x in items]
    for i, (x, m, got) in enumerate(zip(items, page.members, walked, strict=True)):
        if got is not None:
            m.walks = got.model.get("arch") is not None
            m.walk = _dl(disasm_facts(got.model)) + "\n" + _notes(got.model)
        elif i in own and first is not None:  # the app's page of another member
            why = f"Not walked in this page, which holds the listing of member {first}; choose this member in the app, or run prosector disasm --slice {x['index']}."
            m.walk = f'<p class="r-cap">{_e(why)}</p>'
        else:
            why = f"Not walked: the member is not read ({shown(x.get('reason') or 'no reason given')})."
            m.walk = f'<p class="r-cap">{_e(why)}</p>'
    kept: set[int] = set()

    def fill() -> None:
        slices = list(items)
        for i, x in enumerate(items):
            m = page.members[i]
            m.cut = i in own and i not in kept
            if i in kept:
                m.facts = own[i]
            elif m.cut:  # the model leaves out what the page could not hold; the reader's own fields stay as they are
                why = f"its model is not in this page (the cap of this page); prosector inspect --slice {x['index']} prints it"
                slices[i] = {**x, "layout": None}
                m.facts = _member_facts(x, [("not in this page", why)])
            else:
                m.facts = _member_facts(x, [("not read", shown(x.get("reason") or "no reason given"))])
        page.layout = _json_text({**model, "slices": slices})
        page.cuts = [x for x in page.cuts if x["what"] != MODELS]
        if len(kept) < len(own):
            page.cuts.append({"what": MODELS, "shown": len(kept), "total": len(own)})

    fill()  # the page without the members' models: what it leaves goes to them, in order
    room = PAGE_BYTES - len(page.html().encode()) - 1024
    for i in _order(len(items), first):
        need = len(_json_text(items[i]["layout"]).encode()) + len(own[i].encode()) if i in own else 0
        if i in own and need <= room:
            kept.add(i)
            room -= need
    fill()
    for i, m in enumerate(page.members):  # the app can show more of a member read but not whole in this page
        m.more = m.index != first and i in own and (i not in kept or walked[i] is None)


def _member_facts(item: dict[str, Any], facts: Facts) -> str:
    said = f"{item['index']}, at {member_at(item)}; offsets in its facts are from its first byte"
    return _dl([("member", said), *facts])


def _page(
    name: str,
    title: str,
    csp: str,
    sub: str,
    js: str,
    css: str,
    slice: int | None,
    layout_json: str,
    hashes_json: str,
    bytes_json: str,
    facts: str,
    notes_html: str,
    walk: str,
    strings_json: str,
) -> str:
    shown_first = "" if slice is None else f' data-slice-page="{slice}"'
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
<body{shown_first}>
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
{facts}
{notes_html}
<div class="r-views" role="group" aria-label="view" hidden>
<button type="button" data-view="strings" aria-pressed="true">Strings</button>
<button type="button" data-view="hex" aria-pressed="false">Hex</button>
<button type="button" data-view="disassembly" aria-pressed="false">Disassembly</button>
</div>
<div id="r-view-strings" class="r-view"><div id="prosector-strings"></div></div>
<div id="r-view-hex" class="r-view"><div id="prosector-hex"></div></div>
<div id="r-view-disassembly" class="r-view">
{walk}
</div>
</section>
</main>
<script type="application/json" id="prosector-layout-data">{layout_json}</script>
<script type="application/json" id="prosector-hashes-data">{hashes_json}</script>
<script type="application/json" id="prosector-strings-data">{strings_json}</script>
<script type="application/json" id="prosector-bytes-data">{bytes_json}</script>
<script>{js}</script>
</body>
</html>
"""
