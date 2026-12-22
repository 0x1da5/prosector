from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from elfbuild import Spec, build

SCHEMA_FILE = Path(__file__).parent.parent / "schema" / "listing-1.schema.json"


def test_cli_prints_the_model_and_writes_the_listing_and_index(tmp_path: Path) -> None:
    p = tmp_path / "x.elf"
    p.write_bytes(build(Spec(code=b"\x90\x90\xc3")))
    tsv, idx = tmp_path / "listing.tsv", tmp_path / "listing.idx"
    r = subprocess.run(
        [sys.executable, "-m", "disassembler", "listing", str(p), "--tsv", str(tsv), "--idx", str(idx)],
        capture_output=True, text=True, timeout=60, check=False,
    )  # fmt: skip
    assert r.returncode == 0, r.stderr
    m = json.loads(r.stdout)
    assert r.stdout == json.dumps(m, sort_keys=True) + "\n"
    assert m["instructions"] == 3 and len(tsv.read_bytes().splitlines()) == 3
    assert json.loads(idx.read_text())["lines"] == 3


def test_cli_missing_file_exit_2(tmp_path: Path) -> None:
    r = subprocess.run(
        [sys.executable, "-m", "disassembler", "listing", str(tmp_path / "nope")],
        capture_output=True, text=True, timeout=60, check=False,
    )  # fmt: skip
    assert r.returncode == 2 and r.stdout == "" and "cannot read" in r.stderr


def _cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-m", "disassembler", "listing", *args], capture_output=True, text=True,
                          timeout=60, check=False)  # fmt: skip


def test_cli_escapes_the_file_name_and_refuses_what_is_not_a_regular_file(tmp_path: Path) -> None:
    r = _cli(str(tmp_path / "x\x1b]0;t\x07"))
    assert r.returncode == 2 and "\x1b" not in r.stderr and "x\\x1b]0;t\\x07" in r.stderr
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    for p in [str(tmp_path), str(fifo)] + (["/dev/zero"] if os.path.exists("/dev/zero") else []):
        r = _cli(p)
        assert r.returncode == 2 and r.stdout == "" and "not a regular file" in r.stderr, p


def test_cli_unwritable_output_is_a_message_and_exit_2(tmp_path: Path) -> None:
    p = tmp_path / "x.elf"
    p.write_bytes(build(Spec(code=b"\xc3")))
    for opt in ("--tsv", "--idx"):
        for out in (tmp_path / "no" / "such", tmp_path):
            r = _cli(str(p), opt, str(out))
            assert r.returncode == 2 and "cannot write" in r.stderr and "Traceback" not in r.stderr, (opt, out)


def test_cli_never_writes_over_its_input(tmp_path: Path) -> None:
    p = tmp_path / "x.elf"
    p.write_bytes(build(Spec(code=b"\xc3")))
    before = p.read_bytes()
    (tmp_path / "link").symlink_to(p)
    for opt in ("--tsv", "--idx"):
        for out in (p, tmp_path / "link"):
            r = _cli(str(p), opt, str(out))
            assert r.returncode == 2 and r.stdout == "" and "it is the input file" in r.stderr, (opt, out)
    assert p.read_bytes() == before


def test_cli_time_budget_is_a_finite_number_of_seconds_above_0(tmp_path: Path) -> None:
    p = tmp_path / "x.elf"
    p.write_bytes(build(Spec(code=b"\xc3")))
    for bad in ("0", "-1", "nan", "inf", "x"):
        r = _cli(str(p), f"--time-budget={bad}")
        assert r.returncode == 2 and r.stdout == "" and "above 0" in r.stderr, bad
    assert _cli(str(p), "--time-budget=0.5").returncode == 0


def _check(schema: dict[str, Any], value: Any, defs: dict[str, Any], where: str) -> None:
    """A small structural check: types, required keys, no unknown keys, array items, `not`."""
    if "not" in schema:
        try:
            _check(schema["not"], value, defs, where)
        except AssertionError:
            pass
        else:
            raise AssertionError(f"{where}: matches a shape it must not have")
    if "$ref" in schema:
        _check(defs[schema["$ref"].split("/")[-1]], value, defs, where)
        return
    types = schema.get("type")
    if types is not None:
        names = types if isinstance(types, list) else [types]
        py = {"object": dict, "array": list, "string": str, "integer": int, "null": type(None), "number": (int, float)}
        assert any(isinstance(value, py[t]) and not (t == "integer" and isinstance(value, bool)) for t in names), (
            f"{where}: {value!r} is not {names}"
        )
    if isinstance(value, dict):
        props = schema.get("properties", {})
        for k in schema.get("required", []):
            assert k in value, f"{where}: missing {k}"
        if schema.get("additionalProperties") is False:
            assert set(value) <= set(props), f"{where}: unknown {set(value) - set(props)}"
        for k, v in value.items():
            if k in props:
                _check(props[k], v, defs, f"{where}/{k}")
    if isinstance(value, list) and "items" in schema:
        for i, v in enumerate(value):
            _check(schema["items"], v, defs, f"{where}/{i}")
    if "enum" in schema:
        assert value in schema["enum"], f"{where}: {value!r} not in {schema['enum']}"


def test_models_match_the_schema() -> None:
    from test_walk import X86, x86_spec

    from disassembler import disassemble

    schema = json.loads(SCHEMA_FILE.read_text())
    assert schema["properties"]["schema"]["const"] == "disassembler/listing@1"
    defs = schema.get("$defs", {})
    for data in (build(x86_spec()), b"not an elf", build(x86_spec(machine=0xF3)), build(Spec(code=X86[:5]))):
        _check(schema, disassemble(data).model, defs, "")


# -- listing@2 -------------------------------------------------------------------------------------------------------

GOLDEN = Path(__file__).parent / "golden" / "listing-v1.json"
SCHEMA_FILE_2 = Path(__file__).parent.parent / "schema" / "listing-2.schema.json"


def _masked(m: dict[str, Any]) -> dict[str, Any]:
    m["tool"]["version"] = "*"
    m["capstone"] = "*"
    return m


def test_elf_listing_v1_unchanged() -> None:
    from listing_cases import cases

    from disassembler import disassemble

    golden = json.loads(GOLDEN.read_text())
    got = cases()
    assert set(got) == set(golden)
    for name, data in got.items():
        for r in (disassemble(data), disassemble(data, schema=1)):
            assert _masked(dict(r.model, tool=dict(r.model["tool"]))) == golden[name]["model"], name
            assert r.tsv.decode() == golden[name]["tsv"], name
            assert r.index == golden[name]["index"], name


def test_listing2_is_listing1_with_new_id_for_an_elf() -> None:
    from listing_cases import cases

    from disassembler import disassemble

    for name, data in cases().items():
        r1, r2 = disassemble(data), disassemble(data, schema=2)
        assert r2.model["schema"] == "disassembler/listing@2", name
        assert {**r2.model, "schema": "disassembler/listing@1"} == r1.model, name
        assert (r2.tsv, r2.index) == (r1.tsv, r1.index), name


def test_listing_schema_follows_the_given_model() -> None:
    from listing_cases import cases

    from disassembler import disassemble
    from format_inspector import layout

    data = cases()["x86"]
    assert disassemble(data, model=layout(data, schema=2)).model["schema"] == "disassembler/listing@2"
    assert disassemble(data, model=layout(data, schema=1)).model["schema"] == "disassembler/listing@1"


def test_a_pe_file_the_layout_cannot_read_gives_its_reason() -> None:
    from disassembler import disassemble

    pe = b"MZ" + bytes(0x3A) + (0x40).to_bytes(4, "little") + b"PE\0\0" + bytes(20)  # no optional header
    r2 = disassemble(pe)  # a PE is layout@2, so listing@2
    assert r2.model["schema"] == "disassembler/listing@2"
    assert (r2.model["format"], r2.model["reason"]) == ("pe", "the optional header is cut off by the end of the file")
    r1 = disassemble(pe, schema=1)
    assert r1.model["schema"] == "disassembler/listing@1"
    assert r1.model["reason"] == "a PE file needs format-inspector/layout@2 (--schema 2)"


def test_listing2_schema_file_extends_listing1() -> None:
    s1 = json.loads(SCHEMA_FILE.read_text())
    s2 = json.loads(SCHEMA_FILE_2.read_text())
    assert s2["$id"] == s2["properties"]["schema"]["const"] == "disassembler/listing@2"
    assert set(s2["properties"]) == set(s1["properties"]) and s2["required"] == s1["required"]
    assert set(s2["properties"]["format"]["enum"]) == {"elf", "pe", None}
    new = {"export", "tls", "exception"}
    r1, r2 = s1["$defs"]["root"]["properties"]["kind"]["enum"], s2["$defs"]["root"]["properties"]["kind"]["enum"]
    assert set(r2) == set(r1) | new
    f1 = s1["$defs"]["block"]["properties"]["from"]["properties"]["kind"]["enum"]
    f2 = s2["$defs"]["block"]["properties"]["from"]["properties"]["kind"]["enum"]
    assert set(f2) == set(f1) | new
    for k in set(s1["$defs"]) - {"root", "block"}:
        assert s1["$defs"][k] == s2["$defs"][k]


def test_models_match_the_schema_2() -> None:
    from listing_cases import cases

    from disassembler import disassemble

    schema = json.loads(SCHEMA_FILE_2.read_text())
    for data in cases().values():
        _check(schema, disassemble(data, schema=2).model, schema.get("$defs", {}), "")
        assert disassemble(data, schema=2).model["schema"] == schema["properties"]["schema"]["const"]


def test_cli_schema_switch(tmp_path: Path) -> None:
    p = tmp_path / "x.elf"
    p.write_bytes(build(Spec(code=b"\x90\xc3")))
    assert json.loads(_cli(str(p)).stdout)["schema"] == "disassembler/listing@1"
    assert json.loads(_cli("--schema", "1", str(p)).stdout)["schema"] == "disassembler/listing@1"
    assert json.loads(_cli("--schema", "2", str(p)).stdout)["schema"] == "disassembler/listing@2"
    assert json.loads(_cli("--schema", "3", str(p)).stdout)["schema"] == "disassembler/listing@3"
    r = _cli("--schema", "4", str(p))
    assert r.returncode == 2 and r.stdout == ""


# -- listing@3 -------------------------------------------------------------------------------------------------------

GOLDEN_PE = Path(__file__).parent / "golden" / "listing-v2-pe.json"
SCHEMA_FILE_3 = Path(__file__).parent.parent / "schema" / "listing-3.schema.json"
# [loader.h MH_MAGIC, MH_CIGAM, MH_MAGIC_64, MH_CIGAM_64]
MACHO_MAGICS = (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")
NEEDS_3 = "a Mach-O file needs format-inspector/layout@3 (--schema 3)"


def test_elf_and_pe_listing_defaults_unchanged() -> None:
    from listing_cases import cases, pe_cases

    from disassembler import disassemble

    golden = json.loads(GOLDEN_PE.read_text())
    got = pe_cases()
    assert set(got) == set(golden)
    for name, data in got.items():
        for r in (disassemble(data), disassemble(data, schema=2)):
            assert _masked(dict(r.model, tool=dict(r.model["tool"]))) == golden[name]["model"], name
            assert r.tsv.decode() == golden[name]["tsv"], name
            assert r.index == golden[name]["index"], name
    elf = json.loads(GOLDEN.read_text())
    for name, data in cases().items():
        r = disassemble(data)
        assert _masked(dict(r.model, tool=dict(r.model["tool"]))) == elf[name]["model"], name


def test_listing3_is_default_content_with_new_id_for_elf_and_pe() -> None:
    from listing_cases import cases, pe_cases

    from disassembler import disassemble

    for name, data in cases().items():
        r1, r3 = disassemble(data), disassemble(data, schema=3)
        assert r3.model["schema"] == "disassembler/listing@3", name
        assert {**r3.model, "schema": "disassembler/listing@1"} == r1.model, name
        assert (r3.tsv, r3.index) == (r1.tsv, r1.index), name
    for name, data in pe_cases().items():
        r2, r3 = disassemble(data), disassemble(data, schema=3)
        assert r3.model["schema"] == "disassembler/listing@3", name
        assert {**r3.model, "schema": "disassembler/listing@2"} == r2.model, name
        assert (r3.tsv, r3.index) == (r2.tsv, r2.index), name


def test_listing_schema_follows_a_layout3_model() -> None:
    from listing_cases import cases

    from disassembler import disassemble
    from format_inspector import layout

    data = cases()["x86"]
    assert disassemble(data, model=layout(data, schema=3)).model["schema"] == "disassembler/listing@3"


def test_schema1_and_2_on_macho_say_why_and_listing_follows() -> None:
    """[loader.h MH_MAGIC, MH_CIGAM, MH_MAGIC_64, MH_CIGAM_64]."""
    from disassembler import disassemble

    for magic in MACHO_MAGICS:
        data = magic + bytes(28)
        for n in (1, 2):
            m = disassemble(data, schema=n).model
            assert m["schema"] == f"disassembler/listing@{n}" and m["reason"] == NEEDS_3 and m["blocks"] == []
        assert disassemble(data).model["schema"] == "disassembler/listing@3"


def test_listing3_schema_file_extends_listing2() -> None:
    s2 = json.loads(SCHEMA_FILE_2.read_text())
    s3 = json.loads(SCHEMA_FILE_3.read_text())
    assert s3["$id"] == s3["properties"]["schema"]["const"] == "disassembler/listing@3"
    assert set(s3["properties"]) == set(s2["properties"]) | {"slices"} and s3["required"] == s2["required"]
    assert set(s3["properties"]["format"]["enum"]) == {"elf", "pe", "macho", "macho-fat", None}
    r2, r3 = s2["$defs"]["root"]["properties"]["kind"]["enum"], s3["$defs"]["root"]["properties"]["kind"]["enum"]
    assert set(r3) == set(r2) | {"thread"} and "init" in r2  # init exists since listing@1 (Ruling K)
    f2 = s2["$defs"]["block"]["properties"]["from"]["properties"]["kind"]["enum"]
    f3 = s3["$defs"]["block"]["properties"]["from"]["properties"]["kind"]["enum"]
    assert set(f3) == set(f2) | {"thread"}
    for k in set(s2["$defs"]) - {"root", "block"}:
        assert s2["$defs"][k] == s3["$defs"][k]
    assert set(s3["$defs"]) - set(s2["$defs"]) == {"slice", "thin"}


def test_models_match_the_schema_3() -> None:
    from listing_cases import cases, pe_cases

    from disassembler import disassemble

    schema = json.loads(SCHEMA_FILE_3.read_text())
    defs = {**schema["$defs"], "#": schema}  # `_check` follows a $ref by its last path segment
    for data in [*cases().values(), *pe_cases().values(), *(m + bytes(28) for m in MACHO_MAGICS)]:
        _check(schema, disassemble(data, schema=3).model, defs, "")
    thin = disassemble(build(Spec(code=b"\xc3")), schema=3).model
    fat = {**disassemble(b"", schema=3).model, "format": "macho-fat", "slices": [
        {"index": 0, "listing": thin, "reason": None}, {"index": 1, "listing": None, "reason": "cut"},
    ]}  # fmt: skip
    _check(schema, fat, defs, "")
    _check(defs["thin"], thin, defs, "")
    with pytest.raises(AssertionError, match="must not have"):
        _check(defs["thin"], fat, defs, "")  # a member's listing has no slices of its own
