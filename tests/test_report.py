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
import pegen
from elfbuild import BASE, CODE_OFF, Spec, Sym, build

import prosector.report as rep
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
def test_a_pe_page_embeds_the_second_schemas_and_the_same_policy() -> None:
    """The page asks for layout@2 for every file; the policy and the script count do not change."""
    p = rep.report(_pe(3), "a.exe")
    assert _json_el(p, "layout")["schema"] == "format-inspector/layout@2" and _json_el(p, "layout")["format"] == "pe"
    assert "disassembler/listing@2" in html.unescape(p)
    csp = html.unescape(re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', p).group(1))  # type: ignore[union-attr]
    assert csp.startswith("default-src 'none'; ") and "img-src" not in csp and p.count("<script") == 5
    assert "AMD64 (0x8664)" in html.unescape(p) and "exports" in html.unescape(p)


@pytest.mark.usefixtures("stub_bundle")
def test_an_elf_page_embeds_the_second_schema_otherwise_as_before() -> None:
    assert _json_el(page(), "layout")["schema"] == "format-inspector/layout@2"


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
