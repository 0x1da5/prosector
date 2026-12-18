"""layout@1 stays what 0.3.0 emitted for ELF; layout@2 is layout@1 plus new closed-list values."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import test_elf as te
from format_inspector import layout
from layout_cases import cases

HERE = Path(__file__).parent
SCHEMA_1 = HERE.parent / "schema" / "layout-1.schema.json"
SCHEMA_2 = HERE.parent / "schema" / "layout-2.schema.json"
ID1, ID2 = "format-inspector/layout@1", "format-inspector/layout@2"


def minimal_pe() -> bytes:
    """MZ header, e_lfanew = 0x40 at 0x3c, then `PE\\0\\0` [PE §MS-DOS Stub (Image Only), §Signature (Image Only)]."""
    return b"MZ" + bytes(0x3A) + (0x40).to_bytes(4, "little") + b"PE\0\0" + bytes(20)


def masked(m: dict[str, Any]) -> dict[str, Any]:
    if "parser" in m:
        m["parser"]["version"] = "*"
    return m


def test_elf_v1_unchanged() -> None:
    golden = json.loads((HERE / "golden" / "layout-v1.json").read_text())
    got = cases()
    assert set(got) == set(golden)
    for name, data in got.items():
        assert masked(layout(data)) == golden[name], name
        assert masked(layout(data, schema=1)) == golden[name], name


def test_elf_v2_is_v1_with_new_id() -> None:
    for name, data in cases().items():
        m2 = layout(data, schema=2)
        assert m2["schema"] == ID2, name
        assert {**m2, "schema": ID1} == layout(data), name


def test_schema1_on_pe_says_why() -> None:
    m = layout(minimal_pe(), schema=1)
    assert m["schema"] == ID1 and m["format"] is None
    assert m["errors"] == ["a PE file needs format-inspector/layout@2 (--schema 2)"]
    assert m["regions"] == [] and m["mappings"] == [] and m["file_size"] == len(minimal_pe())


def test_pe_is_recognised_by_its_signature_only() -> None:
    """[PE §MS-DOS Stub (Image Only)]: e_lfanew at 0x3c; [PE §Signature (Image Only)]: `PE\\0\\0` there."""
    assert layout(minimal_pe())["format"] == "pe"
    assert layout(minimal_pe())["schema"] == ID2
    pe = minimal_pe()
    for bad in (
        b"",
        b"MZ",
        b"MZ" + bytes(100),  # e_lfanew 0: no signature there
        pe[:0x3C] + (0xFFFFFFF0).to_bytes(4, "little") + pe[0x40:],  # past the end
        pe[:0x3C] + (0x42).to_bytes(4, "little") + pe[0x40:],  # not at the signature
        pe[:0x40] + b"PE\0X" + pe[0x44:],
        b"ZM" + pe[2:],
        pe[:0x43],  # signature cut off
    ):
        assert layout(bad)["format"] is None, bad
        assert layout(bad, schema=1)["errors"] == layout(bad)["errors"]


def test_bad_schema_value_is_refused() -> None:
    with pytest.raises(ValueError):
        layout(b"", schema=3)


def test_both_schema_files_validate_the_outputs() -> None:
    s1, s2 = (json.loads(p.read_text()) for p in (SCHEMA_1, SCHEMA_2))
    assert s1["$id"] == s1["properties"]["schema"]["const"] == ID1
    assert s2["$id"] == s2["properties"]["schema"]["const"] == ID2
    for m in te.examples():
        assert te.validate(m, s1, s1) == []
        assert te.validate({**m, "schema": ID2}, s2, s2) == []
        assert te.validate(m, s2, s2), "a @1 model is not a @2 model"
    for m in (layout(minimal_pe()), layout(b"hello", schema=2)):
        assert te.validate(m, s2, s2) == []


def _enum(schema: dict[str, Any], *path: str) -> set[Any]:
    node: Any = schema
    for p in path:
        node = node[p]
    return set(node["enum"])


def test_layout2_is_layout1_plus_closed_list_values() -> None:
    s1, s2 = (json.loads(p.read_text()) for p in (SCHEMA_1, SCHEMA_2))
    kinds = ("$defs", "region", "properties", "kind")
    assert _enum(s2, *kinds) == _enum(s1, *kinds) | {
        "dos_header", "dos_stub", "rich_header", "pe_header", "section_table", "coff_symbols", "data_dir",
    }  # fmt: skip
    assert _enum(s2, "properties", "format") == {"elf", "pe", None}
    assert _enum(s2, "properties", "class") == {"ELF32", "ELF64", "PE32", "PE32+"}
    for k in ("imports", "exports", "pe"):
        assert k in s2["properties"] and k not in s1["properties"]
    assert set(s2["properties"]) - set(s1["properties"]) == {"imports", "exports", "pe"}
    assert s2["required"] == s1["required"]


def _cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "format_inspector", "layout", *args], capture_output=True, text=True, timeout=60,
        check=False,
    )  # fmt: skip


def test_cli_schema_switch(tmp_path: Path) -> None:
    p = tmp_path / "a.bin"
    p.write_bytes(cases()["static_exec"])
    assert json.loads(_cli(str(p)).stdout)["schema"] == ID1
    assert json.loads(_cli("--schema", "1", str(p)).stdout)["schema"] == ID1
    assert json.loads(_cli("--schema", "2", str(p)).stdout)["schema"] == ID2
    r = _cli("--schema", "3", str(p))
    assert r.returncode == 2 and r.stdout == ""
    pe = tmp_path / "a.exe"
    pe.write_bytes(minimal_pe())
    assert json.loads(_cli(str(pe)).stdout)["schema"] == ID2
    assert json.loads(_cli("--schema", "1", str(pe)).stdout)["errors"][0].startswith("a PE file needs")
