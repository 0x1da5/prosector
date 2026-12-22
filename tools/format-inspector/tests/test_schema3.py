"""layout@3 is layout@2 plus the values and fields a Mach-O file and a universal file need; ELF and PE output is
unchanged (the goldens were recorded from 0.4.0)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import test_elf as te
from format_inspector import layout
from layout_cases import cases, pe_cases

HERE = Path(__file__).parent
SCHEMAS = HERE.parent / "schema"
ID1, ID2, ID3 = (f"format-inspector/layout@{n}" for n in (1, 2, 3))
NEEDS_3 = "a Mach-O file needs format-inspector/layout@3 (--schema 3)"
# [loader.h MH_MAGIC, MH_CIGAM, MH_MAGIC_64, MH_CIGAM_64]
MACHO_MAGICS = (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")


def masked(m: dict[str, Any]) -> dict[str, Any]:
    if "parser" in m:
        m["parser"]["version"] = "*"
    return m


def schema(n: int) -> dict[str, Any]:
    return json.loads((SCHEMAS / f"layout-{n}.schema.json").read_text())


def test_elf_and_pe_defaults_unchanged() -> None:
    elf = json.loads((HERE / "golden" / "layout-v1.json").read_text())
    for name, data in cases().items():
        assert masked(layout(data)) == elf[name], name
    golden = json.loads((HERE / "golden" / "layout-v2-pe.json").read_text())
    got = pe_cases()
    assert set(got) == set(golden)
    for name, data in got.items():
        assert masked(layout(data)) == golden[name], name
        assert masked(layout(data, schema=2)) == golden[name], name


def test_schema3_is_default_content_with_new_id() -> None:
    for name, data in cases().items():
        assert {**layout(data, schema=3), "schema": ID1} == layout(data), name
    for name, data in pe_cases().items():
        m3 = layout(data, schema=3)
        assert m3["schema"] == ID3, name
        assert {**m3, "schema": ID2} == layout(data), name


def test_schema1_and_2_on_macho_say_why() -> None:
    """[loader.h MH_MAGIC, MH_CIGAM, MH_MAGIC_64, MH_CIGAM_64]: the four thin-file magics."""
    for magic in MACHO_MAGICS:
        data = magic + bytes(28)
        for n, sid in ((1, ID1), (2, ID2)):
            m = layout(data, schema=n)
            assert (m["schema"], m["format"], m["errors"]) == (sid, None, [NEEDS_3])
            assert m["regions"] == [] and m["mappings"] == [] and m["file_size"] == len(data)
        for m in (layout(data), layout(data, schema=3)):
            assert (m["schema"], m["format"]) == (ID3, "macho")


def test_a_universal_magic_gets_layout3() -> None:
    """[fat.h FAT_MAGIC]: a universal file (here one listing no members) is read into layout@3 (test_fat.py)."""
    m = layout(b"\xca\xfe\xba\xbe" + bytes(28))
    assert (m["schema"], m["format"]) == (ID3, "macho-fat")


def test_bad_schema_value_is_refused() -> None:
    for bad in (0, 4):
        with pytest.raises(ValueError):
            layout(b"", schema=bad)


def _enum(s: dict[str, Any], *path: str) -> set[Any]:
    node: Any = s
    for p in path:
        node = node[p]
    return set(node["enum"])


def test_layout3_is_layout2_plus_new_values_and_fields() -> None:
    s2, s3 = schema(2), schema(3)
    assert s3["$id"] == s3["properties"]["schema"]["const"] == ID3
    kinds = ("$defs", "region", "properties", "kind")
    assert _enum(s3, *kinds) == _enum(s2, *kinds) | {
        "mach_header", "load_commands", "linkedit_data", "encrypted", "fileset_entry", "fat_header", "fat_arch_table",
        "slice", "fat_padding",
    }  # fmt: skip
    assert _enum(s3, "properties", "format") == {"elf", "pe", "macho", "macho-fat", None}
    assert _enum(s3, "properties", "class") == _enum(s2, "properties", "class") | {
        "MACHO32", "MACHO64", "FAT32", "FAT64",
    }  # fmt: skip
    ik = ("$defs", "import", "properties", "kind")
    assert _enum(s3, *ik) == _enum(s2, *ik) | {"weak", "reexport", "lazy", "upward"}
    assert set(s3["properties"]) - set(s2["properties"]) == {"macho", "slices"}
    assert s3["required"] == s2["required"] and s3["if"] == s2["if"] and s3["then"] == s2["then"]
    for k in set(s2["$defs"]) - {"region", "import", "export"}:
        assert s3["$defs"][k] == s2["$defs"][k], k
    assert set(s3["$defs"]) - set(s2["$defs"]) == {"macho", "slice", "thin"}
    entry = s3["$defs"]["import"]["properties"]["entries"]["items"]["properties"]
    assert set(entry) == {"name", "ordinal", "hint", "weak"}
    assert s3["$defs"]["import"]["properties"]["entries"]["items"]["required"] == ["name", "ordinal", "hint"]
    ex = s3["$defs"]["export"]
    assert ex["required"] == ["ordinal", "name", "rva", "forwarder"]  # resolver and kind are optional (Ruling M)
    assert set(ex["properties"]) == {"ordinal", "name", "rva", "forwarder", "resolver", "kind"}
    assert {"type": "null"} in ex["properties"]["ordinal"]["anyOf"]
    assert set(s3["$defs"]["slice"]["properties"]) == {
        "index", "cputype", "cpusubtype", "offset", "size", "align", "layout", "reason",
    }  # fmt: skip


def test_the_schema_file_validates_the_outputs_and_new_fields() -> None:
    s2, s3 = schema(2), schema(3)
    for m in te.examples():
        assert te.validate({**m, "schema": ID3}, s3, s3) == []
    for data in pe_cases().values():
        assert te.validate(layout(data, schema=3), s3, s3) == []
        assert te.validate(layout(data, schema=3), s2, s2), "an @3 model is not an @2 model"
    for magic in MACHO_MAGICS:
        assert te.validate(layout(magic + bytes(28)), s3, s3) == []
    thin = {**layout(MACHO_MAGICS[2] + bytes(28))}
    fat = {
        **layout(b""), "schema": ID3, "format": "macho-fat", "class": "FAT64",
        "macho": {"filetype": "EXECUTE", "flags": ["PIE"], "cputype": "x86_64", "cpusubtype": "ALL", "header_addr": None},
        "imports": [{"dll": "(self)", "kind": "weak", "iat": None, "entries": [{"name": "_f", "ordinal": None, "hint": None, "weak": True}]}],
        "exports": [{"ordinal": None, "name": "_main", "rva": "0x1000", "forwarder": None, "resolver": "0x2000", "kind": "regular"}],
        "slices": [
            {"index": 0, "cputype": "x86_64", "cpusubtype": "ALL", "offset": 16384, "size": 8, "align": 14, "layout": thin, "reason": None},
            {"index": 1, "cputype": "arm64", "cpusubtype": "ALL", "offset": 0, "size": 0, "align": 0, "layout": None, "reason": "cut"},
        ],
    }  # fmt: skip
    assert te.validate(fat, s3, s3) == []
    bad = json.loads(json.dumps(fat))
    bad["slices"][0]["layout"] = {"schema": "nope"}
    assert te.validate(bad, s3, s3), "the thin model of a slice is checked against the schema"
    bad = json.loads(json.dumps(fat))
    bad["exports"][0]["kind"] = "other"
    assert te.validate(bad, s3, s3)


def _cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "format_inspector", "layout", *args], capture_output=True, text=True, timeout=60,
        check=False,
    )  # fmt: skip


def test_cli_schema_3_and_4(tmp_path: Path) -> None:
    p = tmp_path / "a.bin"
    p.write_bytes(cases()["static_exec"])
    assert json.loads(_cli("--schema", "3", str(p)).stdout)["schema"] == ID3
    r = _cli("--schema", "4", str(p))
    assert r.returncode == 2 and r.stdout == ""
    m = tmp_path / "a.out"
    m.write_bytes(MACHO_MAGICS[3] + bytes(28))
    assert json.loads(_cli(str(m)).stdout)["schema"] == ID3
    assert json.loads(_cli("--schema", "1", str(m)).stdout)["errors"] == [NEEDS_3]
