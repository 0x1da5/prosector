from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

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


def _check(schema: dict[str, Any], value: Any, defs: dict[str, Any], where: str) -> None:
    """A small structural check: types, required keys, no unknown keys, array items."""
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
