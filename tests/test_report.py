"""`prosector report`: one self-contained page; every string from the file stays text."""

from __future__ import annotations

import base64
import hashlib
import html
import json
import re
import time
from pathlib import Path

import pytest
import machogen as mg
import pegen
from entry_cases import entry_cases
from elfbuild import BASE, CODE_OFF, Spec, Sym, build

import prosector.report as rep
from format_inspector import layout
from prosector.__main__ import main

CODE = b"\xe8\x02\x00\x00\x00\xc3\xcc\x90\xc3"
EVIL = '</script><img src=x onerror="alert(1)">&amp;<!--\u2028'
JS, CSS = "window.ok=1", ".x{color:red}"


@pytest.fixture
def stub_bundle(monkeypatch: pytest.MonkeyPatch) -> None:
    """A tiny stand-in for the built viewer (the browser tests use the real one)."""
    monkeypatch.setattr(rep, "bundle", lambda: (JS, CSS))


def page(**kw: object) -> str:
    data = build(
        Spec(code=CODE, symbols=[Sym("main", BASE + CODE_OFF), Sym(EVIL, BASE + CODE_OFF + 7)], text_name=EVIL)
    )
    return rep.report(data, kw.pop("name", "a.elf"), **kw)  # type: ignore[arg-type]


def _sha(text: str) -> str:
    return base64.b64encode(hashlib.sha256(text.encode()).digest()).decode()


@pytest.mark.usefixtures("stub_bundle")
def test_the_page_loads_nothing_and_runs_only_its_own_script() -> None:
    p = page()
    csp = html.unescape(re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', p).group(1))  # type: ignore[union-attr]
    assert csp.startswith("default-src 'none'; ")
    assert f"script-src 'sha256-{_sha(JS)}';" in csp and f"style-src 'sha256-{_sha(CSS)}';" in csp
    assert f"<script>{JS}</script>" in p and f"<style>{CSS}</style>" in p
    assert not re.search(r"<[a-z][^>]*\b(src|href)=", p)  # no tag loads a file of any kind
    assert p.count("<script") == 5  # four JSON elements (not run) and the viewer


@pytest.mark.usefixtures("stub_bundle")
def test_the_page_is_two_tabs_anatomy_chosen_with_the_facts_and_listing_in_body() -> None:
    p = page()
    nav = re.search(r'<nav class="r-tabs" role="tablist"[^>]*>(.*?)</nav>', p, re.S).group(1)  # type: ignore[union-attr]
    tabs = re.findall(r'role="tab"[^>]*aria-selected="(true|false)"[^>]*>(\w+)<', nav)
    assert tabs == [("true", "Anatomy"), ("false", "Body")]
    anatomy, body = p.split('<section id="r-anatomy"')[1].split('<section id="r-body"')
    assert 'id="prosector-layout"' in anatomy and "r-facts" not in anatomy
    assert body.index('id="prosector-hashes"') < body.index('class="r-facts"') < body.index('role="group"')
    assert '<table class="r-listing">' in body.split('id="r-view-disassembly"')[1]
    # no panel is hidden in the markup: without the script both show; the script hides the one not chosen
    assert all("hidden" not in tag for tag in re.findall(r'<section id="r-[a-z]+"[^>]*>', p))


@pytest.mark.usefixtures("stub_bundle")
def test_every_string_from_the_file_is_text() -> None:
    p = page(name=EVIL)
    body = p.split("<body>")[1]
    assert "<img" not in body and "<!--" not in body and "\u2028" not in body
    assert body.count("</script>") == 5  # only the page's own elements end
    # the model round-trips from its script element unchanged
    data = re.search(r'<script type="application/json" id="prosector-layout-data">(.*?)</script>', p, re.S).group(1)  # type: ignore[union-attr]
    model = json.loads(data)
    assert any(r["name"] == EVIL for r in model["regions"])
    # the listing's label is escaped after `shown`; the heading names the file the same way
    assert html.escape('<</script><img src=x onerror="alert(1)">&amp;<!--\\u2028> (symbol)') in body
    assert f"<h1>{html.escape(EVIL.replace(chr(0x2028), '\\u2028'))}</h1>" in body


@pytest.mark.usefixtures("stub_bundle")
def test_the_listing_cap_is_said() -> None:
    assert "All 4 decoded instructions, by file offset." in page()
    capped = page(lines=2)
    assert "The first 2 of 4 decoded instructions, by file offset (the cap of this page)" in capped
    assert capped.count("<tr><td>") == 2
    assert "No instructions were decoded." in rep.report(b"not an elf", "n")


@pytest.mark.usefixtures("stub_bundle")
def test_same_bytes_same_page() -> None:
    assert page() == page()


def test_cli_writes_the_page_and_says_when_the_viewer_is_not_built(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    f = tmp_path / "a.elf"
    f.write_bytes(build(Spec(code=CODE)))
    out = tmp_path / "a.html"
    monkeypatch.setattr(rep, "bundle", lambda: (JS, CSS))
    assert main(["report", str(f), "-o", str(out)]) == 0
    assert out.read_text().startswith("<!DOCTYPE html>") and "<h1>a.elf</h1>" in out.read_text()

    def missing() -> tuple[str, str]:
        raise rep.BundleMissing("the report's viewer script is not built")

    monkeypatch.setattr(rep, "bundle", missing)
    assert main(["report", str(f), "-o", str(tmp_path / "b.html")]) == 2
    assert "not built" in capsys.readouterr().err and not (tmp_path / "b.html").exists()


def test_the_built_viewer_inlines_safely() -> None:
    folder = Path(rep.__file__).parent / "_bundle"
    if not (folder / "report.js").exists():
        pytest.skip("the viewer is not built here (npm run build at the repository root)")
    js, css = rep.bundle()
    assert "</script" not in js.lower() and "</style" not in css.lower()
    assert "prosectorReport" in js


@pytest.mark.usefixtures("stub_bundle")
def test_the_listing_marks_the_entry_point() -> None:
    assert '<tr class="r-label"><td>100</td><td colspan="4">&lt;entry&gt;</td></tr>' in page()


@pytest.mark.usefixtures("stub_bundle")
def test_the_policy_allows_no_images() -> None:
    assert "img-src" not in page()  # default-src 'none' covers them; nothing on the page is an image


@pytest.mark.parametrize(
    ("js", "css"), [("a</SCRIPT>b", ""), ("x='<!--'", ""), ("", "a</style>b")], ids=["script-end", "comment", "style"]
)
def test_a_bundle_that_cannot_be_inlined_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, js: str, css: str
) -> None:
    (tmp_path / "_bundle").mkdir()
    (tmp_path / "_bundle" / "report.js").write_text(js)
    (tmp_path / "_bundle" / "report.css").write_text(css)
    monkeypatch.setattr(rep.resources, "files", lambda _: tmp_path)
    with pytest.raises(rep.BundleMissing, match="cannot be inlined"):
        rep.bundle()


def _json_el(p: str, name: str) -> dict:
    m = re.findall(rf'<script type="application/json" id="prosector-{name}-data">(.*?)</script>', p, re.S)
    assert len(m) == 1
    return json.loads(m[0])


@pytest.mark.usefixtures("stub_bundle")
def test_the_page_carries_hashes_strings_and_bytes() -> None:
    data = build(Spec(code=CODE, symbols=[Sym("main", BASE + CODE_OFF)], text_name="hello_world"))
    p = rep.report(data, "a.elf")
    h = _json_el(p, "hashes")
    assert h["schema"] == "content-reader/hashes@1" and h["sha256"] == hashlib.sha256(data).hexdigest()
    s = _json_el(p, "strings")
    assert s["schema"] == "content-reader/strings@1"
    assert any(x["value"] == "hello_world" for x in s["strings"])
    b = _json_el(p, "bytes")
    assert b["offset"] == 0 and b["length"] == len(data) == b["file_size"]
    assert base64.b64decode(b["base64"]) == data


@pytest.mark.usefixtures("stub_bundle")
def test_a_big_file_is_cut_to_4_mib_and_the_page_says_so() -> None:
    data = b"\x00" * (5 << 20)
    p = rep.report(data, "big.bin")
    b = _json_el(p, "bytes")
    assert b["length"] == 4 << 20 and b["file_size"] == 5 << 20
    assert base64.b64decode(b["base64"]) == data[: 4 << 20]
    assert "bytes in the page: 4,194,304 of 5,242,880 shown" in html.unescape(p)
    assert "bytes in the page" not in html.unescape(page())


@pytest.mark.usefixtures("stub_bundle")
def test_hostile_string_values_stay_inside_their_element() -> None:
    data = b"..</script><img src=x onerror=1>&<!--.." + b"\x00\x00\x00\x00" + "</script>ok".encode("utf-16le")
    p = rep.report(data, EVIL)
    body = p.split("<body>")[1]
    assert body.count("</script>") == 5 and "<img" not in body and "<!--" not in body
    values = [x["value"] for x in _json_el(p, "strings")["strings"]]
    assert any("</script><img" in v for v in values) and "</script>ok" in values


@pytest.mark.usefixtures("stub_bundle")
def test_report_size_bounded() -> None:
    data = b"abcd\x00" * ((32 << 20) // 5 + 1)
    data = data[: 32 << 20]
    t = time.monotonic()
    p = rep.report(data, "huge.bin")
    assert time.monotonic() - t < 20
    assert len(p.encode()) < 32 << 20
    s = _json_el(p, "strings")
    assert any(lim["what"] == "strings" for lim in s["limits"])
    assert "strings:" in html.unescape(p)
    # long runs split by NULs pass the count and value caps: the total text cap bounds the page
    data = (b"A" * 4096 + b"\0") * ((24 << 20) // 4097)
    p = rep.report(data, "runs.bin")
    assert len(p.encode()) < 20 << 20
    s = _json_el(p, "strings")
    assert [lim["what"] for lim in s["limits"]].count("strings") == 1


def _pe(n_exports: int = 0) -> bytes:
    exp = pegen.export_blob(0x1000, 1, [0x2000] * n_exports, [(b"f%d" % i, i) for i in range(n_exports)])
    return pegen.build(sections=[{"name": b".edata", "data": exp, "chars": pegen.RDATA}], dirs={0: (0x1000, len(exp))})


@pytest.mark.usefixtures("stub_bundle")
def test_a_pe_page_embeds_the_third_schemas_and_the_same_policy() -> None:
    """The page asks for layout@3 for every file (design: "the page and app use @3 always"); the policy and the
    script count do not change."""
    p = rep.report(_pe(3), "a.exe")
    assert _json_el(p, "layout")["schema"] == "format-inspector/layout@3" and _json_el(p, "layout")["format"] == "pe"
    assert "disassembler/listing@3" in html.unescape(p)
    csp = html.unescape(re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', p).group(1))  # type: ignore[union-attr]
    assert csp.startswith("default-src 'none'; ") and "img-src" not in csp and p.count("<script") == 5
    assert "AMD64 (0x8664)" in html.unescape(p) and "exports" in html.unescape(p)


@pytest.mark.usefixtures("stub_bundle")
def test_an_elf_page_embeds_the_third_schema_otherwise_as_before() -> None:
    assert _json_el(page(), "layout")["schema"] == "format-inspector/layout@3"


@pytest.mark.usefixtures("stub_bundle")
def test_the_page_of_a_pe_with_twenty_thousand_exports_stays_bounded() -> None:
    data = _pe(20_000)
    t = time.monotonic()
    p = rep.report(data, "big.dll")
    assert time.monotonic() - t < 20 and len(p.encode()) < 20 << 20
    assert len(_json_el(p, "layout")["exports"]) == 20_000


@pytest.mark.usefixtures("stub_bundle")
def test_the_page_of_a_pe_with_long_shared_names_stays_bounded() -> None:
    """One 300-byte string behind 20,000 name pointers and forwarders: the table text is budgeted (3 Mi characters; a control character is 6 bytes of JSON)."""
    exp = pegen.shared_name_exports(0x1000, 20_000, b"\x01" * 300, forward=True)
    data = pegen.build(sections=[{"name": b".edata", "data": exp, "chars": pegen.RDATA}], dirs={0: (0x1000, len(exp))})
    p = rep.report(data, "big.dll")
    assert len(p.encode()) < 20 << 20
    assert any(x["what"] == "table_text" for x in _json_el(p, "layout")["limits"])


@pytest.mark.usefixtures("stub_bundle")
def test_a_page_of_escaped_strings_stays_under_32_mib_and_says_the_cut() -> None:
    """Runs of `<` are 6 bytes each in the page's JSON (a \\u escape): 8 MiB of them would make a page of 55 MB. The
    strings get the bytes the rest of the page leaves; the cut is said as the strings cap is, so the viewer and the
    notes say where the kept strings end."""
    data = (b"<" * 4096 + b"\0") * 2048
    p = rep.report(data, "lt.bin")
    assert len(p.encode()) <= rep.PAGE_BYTES < 32 << 20
    s = _json_el(p, "strings")
    cut = [lim for lim in s["limits"] if lim["what"] == "strings"]
    assert cut == [{"what": "strings", "shown": len(s["strings"]), "total": None}] and 0 < len(s["strings"]) < 2048
    assert "strings:" in html.unescape(p)


@pytest.mark.usefixtures("stub_bundle")
def test_the_listing_gets_only_the_bytes_the_page_has_left(monkeypatch: pytest.MonkeyPatch) -> None:
    """A page asked for every instruction lists only those that fit in its byte budget, and says how many it shows."""
    data = build(Spec(code=b"\x90" * 2000 + b"\xc3"))
    monkeypatch.setattr(rep, "PAGE_BYTES", len(rep.report(data, "a.elf", lines=0).encode()) + 1024 + 5000)
    p = rep.report(data, "a.elf", lines=1_000_000)
    assert len(p.encode()) <= rep.PAGE_BYTES
    shown = int(re.search(r"The first (\d+) of 2,001 decoded instructions", p).group(1))  # type: ignore[union-attr]
    assert 0 < shown < 2001 and p.count("<tr><td>") == shown


@pytest.mark.usefixtures("stub_bundle")
def test_the_walk_and_the_strings_have_a_default_time_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    """`report` (and so the app, which calls it) gives the walk and the strings 20 s unless told otherwise."""
    seen: list[object] = []
    walk = rep.disassemble
    monkeypatch.setattr(rep, "disassemble", lambda d, m, c: seen.append(c.time_s) or walk(d, m, c))  # type: ignore[func-returns-value]
    strs = rep.strings
    monkeypatch.setattr(rep, "strings", lambda d, t: seen.append(t) or strs(d, t))  # type: ignore[func-returns-value]
    page()
    page(time_s=3.0)
    assert seen == [20.0, 20.0, 3.0, 3.0]


# --- Mach-O and universal files ([fat.h struct fat_header, struct fat_arch]) -------------------------------------------


def _blocks(p: str, cls: str) -> list[tuple[str, str]]:
    """Each `<div class="cls" data-slice=…>` element's slice index and its markup up to the next one."""
    return re.findall(rf'<div class="{cls}" data-slice="(\d+)"(.*?)(?=<div class="{cls}"|</div>\n</section>)', p, re.S)


def _member_divs(p: str) -> list[str]:
    body = p.split('<section id="r-body"')[1].split('<div class="r-views"')[0]
    return re.findall(r'<div data-slice="(\d+)">', body)


@pytest.mark.usefixtures("stub_bundle")
def test_a_universal_page_holds_the_container_and_each_member() -> None:
    """Task 7's page contract: each member's facts in Body and one listing block in the Disassembly view with
    `data-slice`, exactly one `data-walk` per member; Ruling X: a member's rows show offsets in the whole file and the
    line above them says so."""
    data = mg.universal([mg.minimal(), mg.minimal()])
    p = rep.report(data, "fat")
    m = _json_el(p, "layout")
    assert m["format"] == "macho-fat" and [s["layout"] is not None for s in m["slices"]] == [True, True]
    assert _member_divs(p) == ["0", "1"]
    view = p.split('id="r-view-disassembly"')[1]
    walks = re.findall(r'data-slice="(\d+)" data-walk="([01])"', view)
    assert walks == [("0", "1"), ("1", "1")] and view.count("data-walk=") == 2 and "data-more" not in view
    text = html.unescape(view)
    assert (
        "All 1 decoded instructions, by file offset (offsets from the start of the file; member 1 starts at 0x6000)."
        in text
    )
    assert "<tr><td>6f00</td><td>0x100000f00</td>" in view or "<tr><td>6f00</td>" in view
    facts = html.unescape(p.split('<section id="r-body"')[1].split('<div class="r-views"')[0])
    assert "universal, 2 members (2 read): x86_64, x86_64" in facts
    assert "1, at 0x6000 in the file, 16,640 bytes; offsets in its facts are from its first byte" in facts


@pytest.mark.usefixtures("stub_bundle")
@pytest.mark.parametrize("case", entry_cases(), ids=lambda c: c[0])
def test_a_macho_pages_entry_is_worded_from_its_entry_command(case: tuple[str, bytes, str]) -> None:
    """[loader.h struct entry_point_command] LC_MAIN, [loader.h struct thread_command] LC_UNIXTHREAD: the page's entry
    fact is the text's, from `macho.entry_command` and `macho.entry_found` only."""
    _, data, said = case
    assert f"<dt>entry</dt><dd>{html.escape(said)}</dd>" in rep.report(data, "m")


@pytest.mark.usefixtures("stub_bundle")
def test_the_apps_page_of_one_member_holds_the_member_read_alone() -> None:
    """[fat.h struct fat_arch] "file offset to this object file": the app's page of member N gives member N's facts
    and model as read alone (its own table-text budget), the model its listing is walked from; the whole file's page
    keeps the container's models, which share one budget."""
    big, small = mg.shared_budget_members()
    data = mg.universal([big, small])
    whole = rep.report(data, "fat")
    assert _json_el(whole, "layout")["slices"][1]["layout"]["exports"] == []
    p = rep.report(data, "fat", slice=1)
    assert _json_el(p, "layout")["slices"][1]["layout"] == layout(small)
    body = html.unescape(p.split('<section id="r-body"')[1].split('<div class="r-views"')[0])
    assert "<dt>exports</dt><dd>1 entry</dd>" in body.split('<div data-slice="1">')[1]
    walk1 = dict(_blocks(p.split('id="r-view-disassembly"')[1], "r-walk"))["1"]
    assert "walk roots</dt><dd>3 (entry 1, export 1, section 1)" in walk1


@pytest.mark.usefixtures("stub_bundle")
def test_a_universal_page_with_hostile_members() -> None:
    """[fat.h struct fat_arch]: a member that is not Mach-O, a member past the end of the file (not read, said in its
    place, data-walk 0), and 17 members (16 read, the cut said)."""
    import struct

    raw = bytearray(mg.universal([mg.minimal(), b"\x7fELF" + bytes(60), mg.minimal()]))
    struct.pack_into(">I", raw, 8 + 20 * 2 + 8, len(raw) + 0x1000)
    p = rep.report(bytes(raw), "bad")
    text = html.unescape(p)
    assert _member_divs(p) == ["0", "1", "2"]
    assert re.findall(r'data-slice="(\d+)" data-walk="([01])"', p) == [("0", "1"), ("1", "0"), ("2", "0")]
    assert "Not walked: the member is not read (the member does not start with a Mach-O header)." in text
    assert "the member starts past the end of the file" in text
    p = rep.report(mg.universal([mg.minimal()] * 17, align=4), "f17")
    assert len(_json_el(p, "layout")["slices"]) == 16 and p.count("data-walk=") == 16
    assert "slices: 16 of 17 shown" in html.unescape(p)


@pytest.mark.usefixtures("stub_bundle")
def test_a_universal_pages_names_stay_text() -> None:
    g = mg.G()
    strs, idx = mg.strtab(["_x"])
    sym = g.nlist(idx[0], mg.N_UNDF | mg.N_EXT, 0, mg.ordinal_desc(1))
    member = mg.with_linkedit(g, [g.dylib(EVIL), g.symtab(0x4000, 1, 0x4000 + len(sym), len(strs))], sym + strs)
    p = rep.report(mg.universal([member, mg.minimal()]), EVIL)
    body = p.split("<body")[1]
    assert "<img" not in body and "<!--" not in body and body.count("</script>") == 5
    assert _json_el(p, "layout")["slices"][0]["layout"]["imports"][0]["dll"] == EVIL


@pytest.mark.usefixtures("stub_bundle")
def test_the_apps_page_of_one_member() -> None:
    """Ruling Z: `slice=N` walks member N alone and lists it first; the other members say where their listing is and
    carry `data-more` (the app asks for their page when one is chosen); a member not read has a page that says so;
    no member N: ValueError."""
    data = mg.universal([mg.minimal(), mg.minimal(), b"\0" * 64])
    p = rep.report(data, "fat", slice=1)
    assert '<body data-slice-page="1">' in p
    view = p.split('id="r-view-disassembly"')[1]
    assert re.findall(r'data-slice="(\d+)" data-walk="([01])"( data-more="1")?', view) == [
        ("0", "0", ' data-more="1"'),
        ("1", "1", ""),
        ("2", "0", ""),
    ]
    assert "Not walked in this page, which holds the listing of member 1" in html.unescape(view)
    assert "member 1 starts at 0x6000" in html.unescape(view)
    p = rep.report(data, "fat", slice=2)  # a member not read: its page says so, nothing walked
    assert re.findall(r'data-slice="(\d+)" data-walk="([01])"', p) == [("0", "0"), ("1", "0"), ("2", "0")]
    assert "Not walked: the member is not read (the member does not start with a Mach-O header)." in html.unescape(p)
    for bad in (3, -1):
        with pytest.raises(ValueError, match="no member"):
            rep.report(data, "fat", slice=bad)
    with pytest.raises(ValueError, match="no member"):
        rep.report(mg.minimal(), "thin", slice=0)


@pytest.mark.usefixtures("stub_bundle")
def test_a_member_cut_by_the_page_is_not_said_to_be_unread(monkeypatch: pytest.MonkeyPatch) -> None:
    """A member read but whose model the page leaves out (its size cap) is the page's cut, not the reader's: its
    `layout` is left out of the embedded model with the reader's own `reason` kept (null), its Body block carries
    `data-cut="1"` and says "not in this page"; a member the reader did not read keeps the reader's reason and its
    "not read" wording."""
    data = mg.universal([b"\0" * 64, mg.minimal(), mg.minimal()])
    whole = rep.report(data, "fat")
    monkeypatch.setattr(rep, "PAGE_BYTES", len(whole.encode()) - 1000)
    p = rep.report(data, "fat")
    assert len(p.encode()) <= rep.PAGE_BYTES
    read, ours = _json_el(whole, "layout")["slices"], _json_el(p, "layout")["slices"]
    assert ours[0] == read[0] and read[0]["reason"] == "the member does not start with a Mach-O header"
    assert ours[1] == read[1] and ours[2] == {**read[2], "layout": None} and ours[2]["reason"] is None
    body = p.split('<section id="r-body"')[1].split('<div class="r-views"')[0]
    assert re.findall(r'<div data-slice="(\d+)"( data-cut="1")?>', body) == [
        ("0", ""),
        ("1", ""),
        ("2", ' data-cut="1"'),
    ]
    text = html.unescape(body)
    assert "not read" in text.split('data-slice="1"')[0] and "not read" not in text.split('data-slice="2"')[1]
    assert "its model is not in this page (the cap of this page); prosector inspect --slice 2 prints it" in text
    assert "members' models in the page: 1 of 2 shown" in html.unescape(p)
    walks = re.findall(r'data-slice="(\d+)" data-walk="([01])"( data-more="1")?', p)
    assert [w[:2] for w in walks] == [("0", "0"), ("1", "1"), ("2", "1")] and walks[2][2] and not walks[0][2]


def _heavy(i: int) -> bytes:
    """A thin file as heavy as its caps let it be: 512 Ki two-byte jumps in __text (each its own block), 7,000
    sections, 20,000 exports [loader.h struct segment_command_64, struct section_64, the export trie]."""
    g = mg.G()
    base, code = mg.TEXT_ADDR, 0x4000
    n = 1 << 20
    blob = mg.trie({f"_{i:02d}_{k:05d}": mg.regular(code) for k in range(20_000)})
    le = code + n
    secs = [g.sect(f"__s{k}", "__DATA", base + 0x200000 + k, 1, le, 0, 0) for k in range(7_000)]
    cmds = [
        g.seg("__PAGEZERO", 0, base, 0, 0, maxprot=0, initprot=0),
        g.seg("__TEXT", base, le, 0, le, maxprot=5, initprot=5, sections=[
            g.sect("__text", "__TEXT", base + code, n, code, mg.S_ATTR_PURE_INSTRUCTIONS | mg.S_ATTR_SOME_INSTRUCTIONS),
        ]),
        g.seg("__DATA", base + 0x200000, 0x2000, le, 0x1000, maxprot=3, initprot=3, sections=secs),
        g.seg("__LINKEDIT", base + 0x300000, 0x100000, le, len(blob), maxprot=1, initprot=1),
        g.linkedit(mg.LC_DYLD_EXPORTS_TRIE, le, len(blob)),
        g.main(code),
    ]  # fmt: skip
    return g.file(cmds, extra=[(code, b"\xeb\x00" * (n // 2)), (le, blob)])


@pytest.mark.usefixtures("stub_bundle")
def test_report_size_bounded_universal(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ruling Y, Review Focus 5: 16 heavy members (their models together near 60 MB): the page stays under 32 MiB,
    the walk keeps the 20 s default (shared by the members), and every cut is recorded: the members' models that do
    not fit (in the page's notes and in each one's place), the listings, the shared caps."""
    seen: list[float | None] = []
    walk = rep.disassemble
    monkeypatch.setattr(rep, "disassemble", lambda d, m, c: seen.append(c.time_s) or walk(d, m, c))  # type: ignore[func-returns-value]
    data = mg.universal([_heavy(i) for i in range(16)])
    t = time.monotonic()
    p = rep.report(data, "heavy")
    took = time.monotonic() - t
    assert len(p.encode()) <= rep.PAGE_BYTES < 32 << 20
    assert seen == [20.0] and took < 75
    m = _json_el(p, "layout")
    kept = [s for s in m["slices"] if s["layout"] is not None]
    assert 0 < len(kept) < 16 and m["slices"][0]["layout"] is not None
    text = html.unescape(p)
    assert f"members' models in the page: {len(kept)} of 16 shown" in text
    assert "its model is not in this page (the cap of this page); prosector inspect --slice 15 prints it" in text
    assert all(s["reason"] is None for s in m["slices"])  # the page's cut is never written into the reader's model
    assert p.count('data-cut="1"') == 16 - len(kept)
    assert p.count("data-walk=") == 16 and 'data-more="1"' in p
    assert "prosector disasm --slice 0 prints them all" in text or "All " in text
