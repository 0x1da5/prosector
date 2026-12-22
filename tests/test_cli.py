"""The `prosector` command: text by default, the tools' own JSON byte for byte with --json."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest
import machogen as mg
import pegen
from elfbuild import BASE, CODE_OFF, Spec, Sym, build

import disassembler.__main__ as disassembler_cli
import format_inspector.__main__ as format_inspector_cli
from prosector.__main__ import main
from format_inspector import shown

# call +2 (to the nop), ret; an int3 nothing reaches (a gap); nop; ret
CODE = b"\xe8\x02\x00\x00\x00\xc3\xcc\x90\xc3"
HOSTILE = "\x1b[31mred‮evil\n"


def elf(tmp_path: Path, name: str = "a.elf", **kw: object) -> Path:
    syms = [Sym("main", BASE + CODE_OFF), Sym("helper", BASE + CODE_OFF + 7)]
    p = tmp_path / name
    p.write_bytes(build(Spec(code=CODE, symbols=syms, **kw)))  # type: ignore[arg-type]
    return p


def run(capsys: pytest.CaptureFixture[str], fn: object, argv: list[str]) -> tuple[int, str]:
    rc = fn(argv)  # type: ignore[operator]
    return rc, capsys.readouterr().out


def words(out: str) -> list[str]:
    """Each line with its padding folded to one space."""
    return [" ".join(ln.split()) for ln in out.splitlines()]


def test_json_is_the_tools_own_output_byte_for_byte(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    p = str(elf(tmp_path))
    assert run(capsys, main, ["inspect", "--json", p]) == run(capsys, format_inspector_cli.main, ["layout", p])
    assert run(capsys, main, ["disasm", "--json", p]) == run(capsys, disassembler_cli.main, ["listing", p])
    mine = [str(tmp_path / n) for n in ("a.tsv", "a.idx")]
    theirs = [str(tmp_path / n) for n in ("b.tsv", "b.idx")]
    a = run(capsys, main, ["disasm", "--json", p, "--tsv", mine[0], "--idx", mine[1], "--time-budget", "30"])
    b = run(
        capsys, disassembler_cli.main, ["listing", p, "--tsv", theirs[0], "--idx", theirs[1], "--time-budget", "30"]
    )
    assert a == b
    for x, y in zip(mine, theirs):
        assert Path(x).read_bytes() == Path(y).read_bytes()


def test_inspect_text(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc, out = run(capsys, main, ["inspect", str(elf(tmp_path))])
    lines = words(out)
    assert rc == 0
    raw = (tmp_path / "a.elf").read_bytes()
    assert lines[:8] == [
        f"file {tmp_path / 'a.elf'}",
        "size 792 bytes",
        f"md5 {hashlib.md5(raw).hexdigest()}",
        f"sha1 {hashlib.sha1(raw).hexdigest()}",
        f"sha256 {hashlib.sha256(raw).hexdigest()}",
        "format ELF64 little endian, type EXEC, x86-64 (0x3e)",
        "entry 0x400100 in .text (shdr:1)",
        "schema format-inspector/layout@1 (format-inspector 0.4.0)",
    ]
    assert any(ln.startswith("regions (") for ln in lines) and any(ln.startswith("loader mappings (2)") for ln in lines)
    assert any(ln.split()[:3] == ["shdr:1", "section", ".text"] for ln in lines)


def test_disasm_text_lists_labels_lines_and_gaps(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc, out = run(capsys, main, ["disasm", str(elf(tmp_path))])
    assert rc == 0
    lines = words(out)
    assert lines[1:5] == [
        "arch x86 (64 little)",
        "walk roots 4 (entry 1, section 1, symbol 2)",
        "instructions 4 decoded; 8 of 265 executable bytes walked",
        "structure 2 blocks, 2 gaps not walked, 0 indirect branches, 0 conflicts",
    ]
    assert lines[lines.index("listing (file offset, address, bytes, instruction; -> a direct target)") + 1 :] == [
        "0 ... 256 executable bytes not walked",
        "100 <entry>",
        "100 <.text> (section)",
        "100 <main> (symbol)",
        "100 400100 e8 02 00 00 00 call 0x400107 -> 400107",
        "105 400105 c3 ret",
        "106 ... 1 executable byte not walked",
        "107 <helper> (symbol)",
        "107 400107 90 nop",
        "108 400108 c3 ret",
    ]


def test_strings_from_the_file_cannot_drive_the_terminal(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    p = tmp_path / "h.elf"
    p.write_bytes(build(Spec(code=CODE, symbols=[Sym(HOSTILE, BASE + CODE_OFF)], text_name=HOSTILE)))
    for cmd in ("inspect", "disasm"):
        rc, out = run(capsys, main, [cmd, str(p)])
        assert rc == 0
        assert "\x1b" not in out and "‮" not in out
        assert shown(HOSTILE) in out  # the name, escaped
    assert shown(HOSTILE) == "\\x1b[31mred\\u202eevil\\x0a"


def test_not_an_elf_file_is_said_and_exits_0(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    p = tmp_path / "n.txt"
    p.write_bytes(b"hello\n")
    rc, out = run(capsys, main, ["inspect", str(p)])
    assert rc == 0 and words(out)[5:] == [
        "format not recognised (format-inspector reads ELF, PE and Mach-O)",
        "schema format-inspector/layout@1",
        "",
        "notes from the headers (1)",
        "not an ELF file",
    ]
    rc, out = run(capsys, main, ["disasm", str(p)])
    assert rc == 0 and "arch none: not an ELF file" in words(out) and "listing (" not in out


def test_unreadable_path_and_dash_names(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    for cmd in (["inspect"], ["inspect", "--json"], ["disasm"], ["disasm", "--json"]):
        assert main([*cmd, str(tmp_path / "missing")]) == 2
    assert "cannot read" in capsys.readouterr().err
    p = elf(tmp_path, "-x.elf")
    for argv in (["inspect", "--json", "--", "-x.elf"], ["disasm", "--json", "--", "-x.elf"]):
        import os

        cwd = os.getcwd()
        os.chdir(p.parent)
        try:
            rc, out = run(capsys, main, argv)
        finally:
            os.chdir(cwd)
        assert rc == 0 and out.startswith("{")
    assert main(["disasm", "--tsv", "x", str(p)]) == 2


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        main(["--version"])
    assert capsys.readouterr().out.startswith("prosector 0.4.0 (format-inspector ")


def test_the_command_words_facts_only() -> None:
    """Domain-neutral (the engine's rule): no judgement and no word of the trade it is used in, in the command's and
    the tools' code, the viewer's and the report page's scripts and styles (subfolders included)."""
    here = Path(__file__).parents[1]
    files = [
        *(here / "src" / "prosector").rglob("*.py"),
        *here.glob("tools/*/src/**/*.py"),
        *(
            f
            for top in ("viewer", "report")
            for ext in ("ts", "tsx", "css")
            for f in (here / top).rglob(f"*.{ext}")
            if "node_modules" not in f.parts
        ),
    ]
    banned = re.compile(r"malware|malicious|suspicious|benign|verdict|threat|specimen|\bsamples?\b|infect|virus", re.I)
    assert files and [f.name for f in files if banned.search(f.read_text())] == []


def test_only_a_regular_file_is_read_and_its_name_is_shown_escaped(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import os

    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)  # opening it for reading would block for ever; reading /dev/zero would never end
    for path in (fifo, Path("/dev/zero"), tmp_path):
        for cmd in ("inspect", "disasm", "report"):
            argv = [cmd, str(path)] + (["-o", str(tmp_path / "x.html")] if cmd == "report" else [])
            assert main(argv) == 2
            assert capsys.readouterr().err == f"prosector: cannot read {path}: not a regular file\n"
    hostile = tmp_path / HOSTILE
    for cmd in ("inspect", "disasm"):
        assert main([cmd, str(hostile)]) == 2
        err = capsys.readouterr().err
        assert "\x1b" not in err and "‮" not in err and f"cannot read {shown(str(hostile))}: " in err
    # the tools print the name as the command does (one escaper): non-ASCII letters stay, controls are escaped
    missing = str(tmp_path / "x\x1b[31mREDé")
    for argv in (["inspect"], ["inspect", "--json"], ["disasm"], ["disasm", "--json"]):
        assert main([*argv, missing]) == 2
        err = capsys.readouterr().err
        assert err.split(": ", 1)[1] == f"cannot read {shown(missing)}: No such file or directory\n", argv
        assert "REDé" in err


def test_an_unwritable_report_path_is_said_without_a_traceback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import prosector.report as rep

    monkeypatch.setattr(rep, "bundle", lambda: ("", ""))
    p = elf(tmp_path)
    for out, why in ((tmp_path / "missing" / "x.html", "No such file or directory"), (tmp_path, "Is a directory")):
        assert main(["report", str(p), "-o", str(out)]) == 2
        assert capsys.readouterr().err == f"prosector: cannot write {out}: {why}\n"
    assert main(["report", str(p), "-o", str(tmp_path / "." / p.name)]) == 2  # never over its own input
    assert "it is the input file" in capsys.readouterr().err and p.read_bytes()[:4] == b"\x7fELF"


def test_meaningless_argument_values_are_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    p = str(elf(tmp_path))
    for argv in (
        ["report", p, "-o", "x.html", "--lines", "-5"],
        ["report", p, "-o", "x.html", "--time-budget", "0"],
        ["disasm", p, "--time-budget", "-1"],
        ["disasm", "--json", p, "--time-budget", "nan"],
        ["disasm", p, "--time-budget", "inf"],
        ["report", p, "-o", "x.html", "--lines", "ten"],
    ):
        with pytest.raises(SystemExit) as e:
            main(argv)
        assert e.value.code == 2 and "must be" in capsys.readouterr().err
    assert run(capsys, main, ["disasm", p, "--time-budget", "0.5"])[0] == 0


def test_the_listing_is_read_line_by_line() -> None:
    from disassembler import disassemble

    from prosector.text import tsv_lines

    tsv = disassemble(build(Spec(code=CODE))).tsv
    assert tsv and list(tsv_lines(tsv)) == tsv.decode().splitlines()
    assert list(tsv_lines(b"a\n\nb")) == ["a", "b"] and list(tsv_lines(b"")) == []
    lines = tsv_lines(b"x\n" + b"\xff" * 10)
    assert next(lines) == "x" and next(lines) == "�" * 10


def test_why_nothing_was_walked_is_said_when_the_machine_is_known(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    p = elf(tmp_path, exec_segment=False)
    rc, out = run(capsys, main, ["disasm", str(p)])
    assert rc == 0 and words(out)[1:3] == ["arch x86 (64 little)", "reason no executable mapped bytes"]
    rc, out = run(capsys, main, ["disasm", str(elf(tmp_path, "b.elf"))])
    assert "reason" not in out


def test_counts_and_limits_read_as_plain_words() -> None:
    from prosector.text import disasm_facts, notes

    one = {"schema": "disassembler/listing@1", "arch": "x86", "mode": "64 little"}
    one |= {"blocks": [{}], "gaps": [{}], "indirect": [{}], "conflicts": [{}]}
    assert dict(disasm_facts(one))["structure"] == "1 block, 1 gap not walked, 1 indirect branch, 1 conflict"
    limits = [{"what": "listing_bytes", "shown": 48, "total": None}, {"what": "symbols", "shown": 2, "total": 9}]
    assert notes({"limits": limits}) == [
        ("limits (2)", ["listing_bytes: 48 shown, total not counted", "symbols: 2 of 9 shown"])
    ]


def test_schema_switch_reaches_both_tools_and_both_forms(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    p = str(elf(tmp_path))
    for cmd, tool, one, two in (
        ("inspect", ["layout"], "format-inspector/layout@1", "format-inspector/layout@2"),
        ("disasm", ["listing"], "disassembler/listing@1", "disassembler/listing@2"),
    ):
        three = two.replace("@2", "@3")
        fn = format_inspector_cli.main if cmd == "inspect" else disassembler_cli.main
        assert one in run(capsys, main, [cmd, "--json", p])[1]  # the default is @1
        rc, out = run(capsys, main, [cmd, "--json", "--schema", "2", p])
        assert rc == 0 and two in out
        assert out == run(capsys, fn, [*tool, "--schema", "2", p])[1]  # still the tool's own bytes
        assert one in run(capsys, main, [cmd, "--schema", "1", p])[1]
        assert two in run(capsys, main, [cmd, "--schema", "2", p])[1]
        rc, out = run(capsys, main, [cmd, "--json", "--schema", "3", p])
        assert rc == 0 and three in out
        assert out == run(capsys, fn, [*tool, "--schema", "3", p])[1]
        assert three in run(capsys, main, [cmd, "--schema", "3", p])[1]
        with pytest.raises(SystemExit) as e:
            main([cmd, "--schema", "4", p])
        assert e.value.code == 2
    capsys.readouterr()
    pe = tmp_path / "a.exe"
    pe.write_bytes(b"MZ" + bytes(0x3A) + (0x40).to_bytes(4, "little") + b"PE\0\0" + bytes(20))
    rc, out = run(capsys, main, ["inspect", "--json", "--schema", "1", str(pe)])
    assert rc == 0 and "a PE file needs format-inspector/layout@2 (--schema 2)" in out


# --- PE ([PE §The .idata Section], [PE §The .edata Section (Image Only)]) --------------------------------------------


def pe(tmp_path: Path, name: str = "a.dll", dll_name: bytes = b"KERNEL32.dll", n: int = 2, **kw: object) -> Path:
    imp = pegen.import_blob(0x1000, [(dll_name, [b"Func%d" % i for i in range(n)] + [7])])
    exp = pegen.export_blob(0x2000, 1, [0x1000, b"OTHER.f\0"], [(b"fn\x1b", 0)])
    secs = [
        {"name": b".idata", "data": imp, "chars": pegen.DATA},
        {"name": b".edata", "data": exp, "chars": pegen.RDATA},
    ]
    dirs = {0: (0x2000, len(exp)), 1: (0x1000, 40)}
    p = tmp_path / name
    p.write_bytes(pegen.build(sections=secs, dirs=dirs, characteristics=0x2022, subsystem=2, **kw))  # type: ignore[arg-type]
    return p


def test_inspect_a_pe_says_class_kind_machine_subsystem_and_the_tables(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """[PE §Optional Header (Image Only)] (subsystem), [PE §Machine Types] (names), [PE §COFF File Header]."""
    rc, out = run(capsys, main, ["inspect", str(pe(tmp_path))])
    w = words(out)
    assert rc == 0
    assert "format PE32+ little endian, DLL, AMD64 (0x8664), subsystem WINDOWS_GUI" in w
    assert "schema format-inspector/layout@2 (format-inspector 0.4.0)" in w
    assert "imports 1 DLL, 3 entries" in w and "exports 2 entries" in w
    assert "imports (3)" in w and "KERNEL32.dll Func0" in w and "KERNEL32.dll #7" in w
    assert "exports (2)" in w and "1 fn\\x1b 0x1000 -" in w and "2 - 0x203a forwarded to OTHER.f" in w


def test_inspect_a_pe_lists_the_first_twenty_of_each_and_says_so(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc, out = run(capsys, main, ["inspect", str(pe(tmp_path, n=40))])
    w = words(out)
    assert rc == 0 and "imports 1 DLL, 41 entries" in w
    assert "imports (first 20 of 41)" in w and "KERNEL32.dll Func19" in w and "KERNEL32.dll Func20" not in w


def test_a_hostile_pe_names_are_shown_escaped(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    p = pe(tmp_path, dll_name=b"\x1b[31mred\x7fevil\n")
    rc, out = run(capsys, main, ["inspect", str(p)])
    assert rc == 0 and "\x1b" not in out and "\x7f" not in out
    assert shown("\x1b[31mred\x7fevil\n") in out


def test_a_pe_with_a_broken_header_is_text_not_an_exception(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    p = tmp_path / "t.exe"
    p.write_bytes(pegen.build(number_of_sections=60000, size_of_optional_header=7000))
    for cmd in ("inspect", "disasm"):
        rc, out = run(capsys, main, [cmd, str(p)])
        assert rc == 0 and out


def test_a_pe_asked_for_the_first_schema_says_it_needs_the_second(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc, out = run(capsys, main, ["inspect", "--schema", "1", str(pe(tmp_path))])
    assert rc == 0 and "a PE file needs format-inspector/layout@2 (--schema 2)" in out


def test_table_text_shows_an_unnamed_import_and_an_empty_forwarder() -> None:
    """[PE §Import Lookup Table]: an entry that is by ordinal has its ordinal; a model that has neither name nor
    ordinal prints `-`, not `#None`. [PE §Export Address Table]: a forwarder that is the empty string is a forwarder."""
    from prosector.text import _tables_text

    model = {
        "imports": [{"dll": "a.dll", "kind": "import", "entries": [{"name": None, "ordinal": None, "hint": None}]}],
        "exports": [
            {"ordinal": 1, "name": "f", "rva": "0x1", "forwarder": ""},
            {"ordinal": 2, "name": None, "rva": "0x2", "forwarder": None},
        ],
    }
    out = "\n".join(_tables_text(model))  # type: ignore[arg-type]
    assert "#None" not in out and "a.dll -" in " ".join(out.split())
    w = " ".join(out.split())
    assert '1 f 0x1 forwarded to ""' in w and "2 - 0x2 -" in w


def test_every_command_that_walks_has_a_default_time_budget(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """`disasm` (text and --json, and the disassembler's own command) and `report` give the walk 20 s by default;
    `--time-budget` overrides it; the app keeps 20 s for every page it makes."""
    import prosector.__main__ as cli
    import prosector.report as rep
    from prosector.app import App

    seen: list[float | None] = []

    def spy(real: object) -> object:
        def f(data: bytes, *a: object, caps: object = None, **kw: object) -> object:
            c = caps if caps is not None else a[1]
            seen.append(c.time_s)  # type: ignore[attr-defined]
            return real(data, *a, caps=caps, **kw) if caps is not None else real(data, *a, **kw)  # type: ignore[operator]

        return f

    monkeypatch.setattr(cli, "disassemble", spy(cli.disassemble))
    monkeypatch.setattr(disassembler_cli, "disassemble", spy(getattr(disassembler_cli, "disassemble")))
    monkeypatch.setattr(rep, "disassemble", spy(rep.disassemble))
    monkeypatch.setattr(rep, "bundle", lambda: ("window.ok=1", ".x{}"))
    p = elf(tmp_path)
    for argv in (["disasm", str(p)], ["disasm", "--json", str(p)], ["report", str(p), "-o", str(tmp_path / "r.html")]):
        assert main(argv) == 0
    assert disassembler_cli.main(["listing", str(p)]) == 0
    assert main(["disasm", "--time-budget", "3", str(p)]) == 0
    capsys.readouterr()
    assert seen == [20.0, 20.0, 20.0, 20.0, 3.0]
    assert App.__init__.__defaults__ is not None and 20.0 in App.__init__.__defaults__


# --- Mach-O and universal files ([loader.h struct mach_header_64], [fat.h struct fat_header, struct fat_arch]) --------

ARM64E = 2  # [machine.h CPU_SUBTYPE_ARM64E]
G64 = mg.G()


def macho(dylib: str = "/usr/lib/libSystem.B.dylib", sym: str = "_printf") -> bytes:
    """mg.minimal() as an arm64e executable (flags TWOLEVEL and PIE) importing `sym` from `dylib`, a weak library
    beside it, and exporting `_main` [loader.h struct dylib_command, struct symtab_command; nlist.h]."""
    strs, idx = mg.strtab([sym, "_maybe"])
    syms = G64.nlist(idx[0], mg.N_UNDF | mg.N_EXT, 0, mg.ordinal_desc(1)) + G64.nlist(
        idx[1], mg.N_UNDF | mg.N_EXT, 0, mg.ordinal_desc(2, mg.N_WEAK_REF)
    )
    cmds = [
        G64.dylib(dylib),
        G64.dylib("/usr/lib/libW.dylib", mg.LC_LOAD_WEAK_DYLIB),
        G64.symtab(0x4000, 2, 0x4000 + len(syms), len(strs)),
    ]
    return mg.with_linkedit(
        G64, cmds, syms + strs, cputype=mg.CPU_ARM64, cpusubtype=ARM64E, flags=mg.MH_TWOLEVEL | mg.MH_PIE
    )


def fat(tmp_path: Path, members: list[bytes], name: str = "fat") -> Path:
    p = tmp_path / name
    p.write_bytes(mg.universal(members))
    return p


def test_inspect_a_macho_file_says_class_kind_machine_flags_and_the_tables(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """[loader.h struct mach_header_64] (magic, filetype MH_EXECUTE, flags MH_TWOLEVEL MH_PIE), [machine.h
    CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E]; libraries by [loader.h struct dylib_command]."""
    p = tmp_path / "m"
    p.write_bytes(macho())
    rc, out = run(capsys, main, ["inspect", str(p)])
    w = words(out)
    assert rc == 0
    assert "format Mach-O 64-bit little endian, EXECUTE, arm64 (arm64e), flags PIE TWOLEVEL" in w
    assert "entry 0x100000f00 in __TEXT,__text (sect:1.0)" in w
    assert "schema format-inspector/layout@3 (format-inspector 0.4.0)" in w
    assert "imports 2 libraries, 2 entries" in w and "exports 0 entries" in w
    assert "imports (2)" in w and "library entry" in w
    assert "/usr/lib/libSystem.B.dylib _printf" in w and "/usr/lib/libW.dylib (weak) _maybe" in w


def test_a_hostile_macho_names_are_shown_escaped(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    p = tmp_path / "h"
    p.write_bytes(macho(dylib=HOSTILE.strip(), sym="_\x1b[2J"))
    for cmd in (["inspect"], ["disasm"]):
        rc, out = run(capsys, main, [*cmd, str(p)])
        assert rc == 0 and "\x1b" not in out and "\u202e" not in out
    rc, out = run(capsys, main, ["inspect", str(p)])
    assert shown(HOSTILE.strip()) in out and shown("_\x1b[2J") in out


def test_inspect_a_universal_file_lists_each_member_under_its_slice(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """[fat.h struct fat_header, struct fat_arch]: the container's facts and regions, then each member's own lines
    (offsets from its first byte) indented under `slice <i>`."""
    x86, arm = mg.minimal(), macho()
    p = fat(tmp_path, [x86, arm])
    rc, out = run(capsys, main, ["inspect", str(p)])
    w = words(out)
    lines = out.splitlines()
    assert rc == 0
    assert "format universal, 2 members (2 read): x86_64, arm64e" in w
    assert "schema format-inspector/layout@3 (format-inspector 0.4.0)" in w
    assert not any(x.startswith("entry") for x in w[: w.index("slice 0")])
    assert any(ln.split()[:3] == ["slice:1", "slice", "arm64e"] for ln in w)
    s0, s1 = lines.index("slice 0"), lines.index("slice 1")
    assert lines[s0 + 1].split() == [
        "at",
        "0x1000",
        "in",
        "the",
        "file,",
        "16,640",
        "bytes;",
        "offsets",
        "below",
        "are",
        "from",
        "the",
        "member's",
        "first",
        "byte",
    ]
    assert lines[s1 + 1].startswith("  at ") and all(ln.startswith("  ") or not ln for ln in lines[s0 + 1 : s1])
    assert "format Mach-O 64-bit little endian, EXECUTE, x86_64 (x86_64_all), flags DYLDLINK NOUNDEFS PIE TWOLEVEL" in w
    assert "format Mach-O 64-bit little endian, EXECUTE, arm64 (arm64e), flags PIE TWOLEVEL" in w
    assert "/usr/lib/libSystem.B.dylib _printf" in w


def test_universal_hostile_members_are_said(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """[fat.h struct fat_arch]: a member that is not Mach-O and a member past the end of the file are not read, and
    say why (the format line counts every member and marks those not read, by the table's CPU type); 17 members: 16
    read and the cut said."""
    import struct

    raw = bytearray(mg.universal([mg.minimal(), b"\x7fELF" + bytes(60), mg.minimal()]))
    struct.pack_into(">I", raw, 8 + 20 * 2 + 8, len(raw) + 0x1000)  # member 2 starts past the end
    p = tmp_path / "bad"
    p.write_bytes(bytes(raw))
    for cmd in ("inspect", "disasm"):
        rc, out = run(capsys, main, [cmd, str(p)])
        w = words(out)
        assert rc == 0, cmd
        assert "not read the member does not start with a Mach-O header" in w
        assert "not read the member starts past the end of the file" in w
    rc, out = run(capsys, main, ["inspect", str(p)])
    assert "format universal, 3 members (3 read): x86_64, 0x0 (not read), X86_64 (not read)" in words(out)
    p17 = tmp_path / "f17"
    p17.write_bytes(mg.universal([mg.minimal()] * 17, align=4))
    rc, out = run(capsys, main, ["inspect", str(p17)])
    w = words(out)
    assert rc == 0 and "format universal, 17 members (16 read): " + ", ".join(["x86_64"] * 16) in w
    assert "slices: 16 of 17 shown" in w and "slice 15" in out and "slice 16" not in out
    rc, out = run(capsys, main, ["disasm", str(p17)])
    assert rc == 0 and "slices: 16 of 17 shown" in words(out)


def test_disasm_a_universal_file_lists_each_member_by_whole_file_offset(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Ruling X: a member's listing rows show offsets in the whole file (the member's offset added) and say where the
    member starts; `--slice N` prints member N alone, the same way."""
    p = fat(tmp_path, [mg.minimal(), mg.minimal()])
    rc, out = run(capsys, main, ["disasm", str(p)])
    w = words(out)
    lines = out.splitlines()
    assert rc == 0 and "members 2, walked one after the other with shared caps" in w
    i = lines.index("slice 1")
    assert lines[i + 1].split() == ["at", "0x6000", "in", "the", "file"]
    assert "arch x86 (64 little)" in w
    cap = "listing (file offset, address, bytes, instruction; -> a direct target; member 1 starts at 0x6000)"
    assert cap in w and "6f00 100000f00 c3 ret" in w and "1f00 100000f00 c3 ret" in w
    rc, out = run(capsys, main, ["disasm", "--slice", "1", str(p)])
    w = words(out)
    assert rc == 0 and "slice 1, at 0x6000 in the file" in w and cap in w and "6f00 100000f00 c3 ret" in w
    assert "1f00 100000f00 c3 ret" not in w


def test_slice_reaches_both_commands_and_both_forms(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """`--slice N` prints member N: `inspect --json` is format-inspector's own output for it (the model of the member's
    bytes alone), `disasm --json` the disassembler's; a thin file, no member N or a member not read: exit 2."""
    members = [mg.minimal(), macho()]
    p = str(fat(tmp_path, [*members, b"\0" * 64]))
    one = tmp_path / "one"
    one.write_bytes(members[1])
    rc, out = run(capsys, main, ["inspect", "--json", "--slice", "1", p])
    assert rc == 0 and out == run(capsys, format_inspector_cli.main, ["layout", str(one)])[1]
    assert out == run(capsys, format_inspector_cli.main, ["layout", "--slice", "1", p])[1]
    rc, out = run(capsys, main, ["disasm", "--json", "--slice", "1", p])
    assert rc == 0 and out == run(capsys, disassembler_cli.main, ["listing", str(one)])[1]
    rc, out = run(capsys, main, ["inspect", "--slice", "1", p])
    w = words(out)
    assert (
        rc == 0 and "slice 1, at 0x6000 in the file, 16,640 bytes; offsets below are from the member's first byte" in w
    )
    assert "format Mach-O 64-bit little endian, EXECUTE, arm64 (arm64e), flags PIE TWOLEVEL" in w
    assert "slice 0" not in out and f"file {p}" in w
    for argv, why in (
        (["inspect", "--slice", "3", p], "slice 3 is out of range: 3 of 3 members read"),
        (["inspect", "--json", "--slice", "3", p], "slice 3 is out of range"),
        (["inspect", "--slice", "2", p], "slice 2 is not read: "),
        (["inspect", "--slice", "0", str(one)], "slice 0: the file is not a universal file"),
        (["disasm", "--slice", "3", p], "slice 3 is out of range"),
        (
            ["disasm", "--slice", "2", p],
            "prosector: slice 2 is not read: the member does not start with a Mach-O header",
        ),
        (["disasm", "--json", "--slice", "2", p], "disassembler: slice 2 is not read: "),
        (["disasm", "--slice", "0", str(one)], "not a universal file"),
        (["disasm", "--json", "--slice", "0", str(one)], "not a universal file"),
    ):
        assert main(argv) == 2, argv
        assert why in capsys.readouterr().err, argv


def test_slice_n_is_the_member_read_alone(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """[fat.h struct fat_arch] "file offset to this object file": `inspect --slice N` and `disasm --slice N` read
    member N as a separate file, with its own table-text budget; the whole file's lines show the container's model,
    where an earlier member spent the budget the members share."""
    blob = mg.wide_trie()
    big = mg.with_linkedit(G64, [G64.linkedit(mg.LC_DYLD_EXPORTS_TRIE, 0x4000, len(blob))], blob)
    small_trie = mg.trie({"_f": mg.regular(0xF04)})
    small = mg.with_linkedit(G64, [G64.linkedit(mg.LC_DYLD_EXPORTS_TRIE, 0x4000, len(small_trie))], small_trie)
    p = str(fat(tmp_path, [big, small]))
    rc, out = run(capsys, main, ["inspect", "--slice", "1", p])
    w = words(out)
    assert rc == 0 and "exports 1 entry" in w and "table_text: 0 of 1 shown" not in w
    rc, out = run(capsys, main, ["inspect", p])
    assert rc == 0 and "exports 0 entries" in words(out)[words(out).index("slice 1") :]
    rc, out = run(capsys, main, ["disasm", "--slice", "1", p])
    assert (
        rc == 0 and "walk roots 3 (entry 1, export 1, section 1)" in words(out) and "28f04 <_f> (export)" in words(out)
    )


def test_a_macho_file_with_no_entry_command_says_none(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """[loader.h LC_MAIN, LC_UNIXTHREAD]: a file with neither has no entry point; the model's `entry` is 0x0 with no
    `entry_region` (CONTRACT.md), and the text says none rather than an address; an LC_UNIXTHREAD with no state of
    the file's CPU type gives no address either, and the text points to the error saying so."""
    p = tmp_path / "noentry"
    p.write_bytes(mg.minimal(entry=False))
    rc, out = run(capsys, main, ["inspect", str(p)])
    w = words(out)
    assert rc == 0 and "entry none (no LC_MAIN or LC_UNIXTHREAD)" in w and not any("entry 0x0" in x for x in w)
    p.write_bytes(mg.minimal())
    assert "entry 0x100000f00 in __TEXT,__text (sect:1.0)" in words(run(capsys, main, ["inspect", str(p)])[1])
    p.write_bytes(mg.minimal(entry=False, more=[G64.thread([(99, bytes(8))])]))  # LC_UNIXTHREAD, no state with a PC
    w = words(run(capsys, main, ["inspect", str(p)])[1])
    assert "entry none (the LC_MAIN or LC_UNIXTHREAD gives no address; see the notes)" in w
