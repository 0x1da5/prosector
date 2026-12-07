"""The layout plug has two halves in this folder: the JSON schema (tools/format-inspector/schema) and its TypeScript
mirror (viewer/model.ts). This test fails when they disagree on the schema id, the region kinds, or the field names
and required-ness (not types) of any object type (CONTRACT.md). A host that pins a release can run it against that release."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

HERE = Path(__file__).parents[1]  # the prosector folder
SCHEMA_FILE = HERE / "tools/format-inspector/schema/layout-1.schema.json"
MODEL_TS = HERE / "viewer/model.ts"

# schema object (None = the root) -> TS type name
PAIRS: dict[str | None, str] = {
    None: "LayoutModel",
    "region": "Region",
    "mapping": "Mapping",
    "limit": "Limit",
    "filerange": "FileRange",
    "memrange": "MemRange",
}


def _flat(body: str) -> str:
    """Body text with every nested {...} emptied, so only depth-0 `key:` remain."""
    out, depth = [], 0
    for ch in body:
        if ch == "{":
            depth += 1
            out.append("{")
        elif ch == "}":
            depth -= 1
            out.append("}")
        elif depth == 0:
            out.append(ch)
    return "".join(out)


def _balanced(text: str, start: int) -> str:
    """Text inside the `{` at text[start]."""
    depth = 0
    for i in range(start, len(text)):
        depth += {"{": 1, "}": -1}.get(text[i], 0)
        if depth == 0:
            return text[start + 1 : i]
    raise AssertionError("unbalanced braces in model.ts")


def _fields_after(src: str, m: re.Match[str]) -> dict[str, bool]:
    flat = _flat(_balanced(src, m.end() - 1))
    return {k: not q for k, q in re.findall(r"(?:^|[;\n])\s*(\w+)(\??)\s*:", flat)}


def ts_fields(name: str) -> dict[str, bool]:
    """{field: required} of `export type <name> = { ... }`."""
    src = MODEL_TS.read_text()
    m = re.search(rf"export type {name}\s*=\s*\{{", src)
    assert m, f"model.ts has no object type {name}"
    return _fields_after(src, m)


def schema_fields(schema: dict[str, Any], key: str | None) -> tuple[set[str], set[str]]:
    node = schema if key is None else schema["$defs"][key]
    return set(node["properties"]), set(node["required"])


def test_schema_id_matches_ts_header_and_python() -> None:
    from format_inspector import SCHEMA

    schema = json.loads(SCHEMA_FILE.read_text())
    assert schema["$id"] == schema["properties"]["schema"]["const"] == SCHEMA
    assert f"`{SCHEMA}`" in MODEL_TS.read_text()


def test_ts_mirror_fields_match_schema() -> None:
    schema = json.loads(SCHEMA_FILE.read_text())
    for key, ts_name in PAIRS.items():
        props, required = schema_fields(schema, key)
        ts = ts_fields(ts_name)
        assert set(ts) == props, f"{ts_name}: fields differ (ts {sorted(ts)} vs schema {sorted(props)})"
        # a field the schema always requires must not be optional in TS (the root's ELF-only
        # fields are conditional in the schema and may be optional in TS)
        for f in required:
            assert ts[f], f"{ts_name}.{f} is required by the schema but optional in model.ts"
        if key is not None:
            assert {f for f, req in ts.items() if req} == required, f"{ts_name}: required fields differ"


def test_ts_parser_object_matches_schema() -> None:
    schema = json.loads(SCHEMA_FILE.read_text())
    props = set(schema["properties"]["parser"]["properties"])
    src = MODEL_TS.read_text()
    m = re.search(r"\bparser\??:\s*\{", src)
    assert m
    assert set(_fields_after(src, m)) == props


def test_every_schema_object_def_is_paired() -> None:
    schema = json.loads(SCHEMA_FILE.read_text())
    objects = {k for k, v in schema["$defs"].items() if v.get("type") == "object"}
    assert objects == {k for k in PAIRS if k is not None}, "unpaired schema $defs object type"


def test_ts_region_kinds_match_schema() -> None:
    schema = json.loads(SCHEMA_FILE.read_text())
    kinds = set(schema["$defs"]["region"]["properties"]["kind"]["enum"])
    m = re.search(r"export type RegionKind\s*=([^\n]*(?:\n\s*\|[^\n]*)*)", MODEL_TS.read_text())
    assert m
    assert set(re.findall(r"'(\w+)'", m.group(1))) == kinds
