"""The `prosector` command: text by default, the tools' own JSON byte for byte with --json."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from elfbuild import BASE, CODE_OFF, Spec, Sym, build

import disassembler.__main__ as disassembler_cli
import format_inspector.__main__ as format_inspector_cli
from prosector.__main__ import main
from prosector.text import shown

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
    assert lines[:5] == [
        f"file {tmp_path / 'a.elf'}",
        "size 792 bytes",
        "format ELF64 little endian, type EXEC, x86-64 (0x3e)",
        "entry 0x400100 in .text (shdr:1)",
        "schema format-inspector/layout@1 (format-inspector 0.1.0)",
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
    assert rc == 0 and words(out)[2:] == [
        "format not recognised (format-inspector reads ELF)",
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
    assert capsys.readouterr().out.startswith("prosector 0.1.0 (format-inspector ")


def test_the_command_words_facts_only() -> None:
    """Domain-neutral (the engine's rule): no judgement and no word of the trade it is used in, in the command's code,
    the report page's script or its styles."""
    here = Path(__file__).parents[1]
    files = [
        *(here / "src" / "prosector").glob("*.py"),
        *(here / "report").glob("*.ts*"),
        *(here / "report").glob("*.css"),
    ]
    banned = re.compile(r"malware|malicious|suspicious|benign|verdict|threat|specimen|\bsamples?\b|infect|virus", re.I)
    assert files and [f.name for f in files if banned.search(f.read_text())] == []
