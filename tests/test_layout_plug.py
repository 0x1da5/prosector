"""The layout plug has two halves in this folder: the JSON schemas (tools/format-inspector/schema) and their TypeScript
mirror (viewer/model.ts). This test fails when they disagree on the schema id, the region kinds, or the field names
and required-ness (not types) of any object type (CONTRACT.md), for `layout@1`, `layout@2` and `layout@3` each. A host that pins a
release can run it against that release."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

HERE = Path(__file__).parents[1]  # the prosector folder
MODEL_TS = HERE / "viewer/model.ts"


@dataclass(frozen=True)
class Plug:
    """One schema version and the TS types that mirror it: schema object (None = the root) -> TS type name."""

    version: int
    pairs: dict[str | None, str]
    kinds: str  # the TS type listing the region kinds
    entry: str | None = None  # the TS type of an import entry (an inline object in the schema)

    @property
    def schema(self) -> dict[str, Any]:
        return json.loads((HERE / f"tools/format-inspector/schema/layout-{self.version}.schema.json").read_text())


_BOTH = {"mapping": "Mapping", "limit": "Limit", "filerange": "FileRange", "memrange": "MemRange"}
PLUGS = [
    Plug(1, {None: "LayoutModel", "region": "Region", **_BOTH}, "RegionKind"),
    Plug(
        2,
        {None: "LayoutModel2", "region": "Region2", "import": "Import", "export": "Export", "pe": "PeInfo", **_BOTH},
        "RegionKind2",
        "ImportEntry",
    ),  # fmt: skip
    Plug(
        3,
        {
            None: "LayoutModel3",
            "region": "Region3",
            "import": "Import3",
            "export": "Export3",
            "pe": "PeInfo",
            "macho": "MachoInfo",
            "slice": "Slice3",
            **_BOTH,
        },
        "RegionKind3",
        "ImportEntry3",
    ),  # fmt: skip
]
each = pytest.mark.parametrize("plug", PLUGS, ids=lambda p: f"layout@{p.version}")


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


@each
def test_schema_id_matches_ts_header_and_python(plug: Plug) -> None:
    from format_inspector import SCHEMA, SCHEMA_2, SCHEMA_3

    schema = plug.schema
    want = {1: SCHEMA, 2: SCHEMA_2, 3: SCHEMA_3}[plug.version]
    assert schema["$id"] == schema["properties"]["schema"]["const"] == want
    assert f"`{want}`" in MODEL_TS.read_text()


@each
def test_ts_mirror_fields_match_schema(plug: Plug) -> None:
    schema = plug.schema
    for key, ts_name in plug.pairs.items():
        props, required = schema_fields(schema, key)
        ts = ts_fields(ts_name)
        assert set(ts) == props, f"{ts_name}: fields differ (ts {sorted(ts)} vs schema {sorted(props)})"
        # a field the schema always requires must not be optional in TS (the root's ELF-only
        # fields are conditional in the schema and may be optional in TS)
        for f in required:
            assert ts[f], f"{ts_name}.{f} is required by the schema but optional in model.ts"
        if key is not None:
            assert {f for f, req in ts.items() if req} == required, f"{ts_name}: required fields differ"


@pytest.mark.parametrize("plug", [p for p in PLUGS if p.entry], ids=lambda p: f"layout@{p.version}")
def test_ts_import_entry_matches_schema(plug: Plug) -> None:
    """The import entries (layout@2 on) are an inline object in the schema, `ImportEntry` / `ImportEntry3` in TS."""
    assert plug.entry
    node = plug.schema["$defs"]["import"]["properties"]["entries"]["items"]
    ts = ts_fields(plug.entry)
    assert set(ts) == set(node["properties"])
    assert {f for f, req in ts.items() if req} == set(node["required"])


@each
def test_ts_parser_object_matches_schema(plug: Plug) -> None:
    props = set(plug.schema["properties"]["parser"]["properties"])
    src = MODEL_TS.read_text()
    m = re.search(rf"export type {plug.pairs[None]}\s*=\s*\{{", src)
    assert m
    p = re.search(r"\bparser\??:\s*\{", src[m.end() :])
    assert p
    assert set(_fields_after(src[m.end() :], p)) == props


@each
def test_every_schema_object_def_is_paired(plug: Plug) -> None:
    objects = {k for k, v in plug.schema["$defs"].items() if v.get("type") == "object"}
    assert objects == {k for k in plug.pairs if k is not None}, "unpaired schema $defs object type"


@each
def test_ts_region_kinds_match_schema(plug: Plug) -> None:
    kinds = set(plug.schema["$defs"]["region"]["properties"]["kind"]["enum"])
    m = re.search(rf"export type {plug.kinds}\s*=([^\n]*(?:\n\s*\|[^\n]*)*)", MODEL_TS.read_text())
    assert m
    assert set(re.findall(r"'(\w+)'", m.group(1))) == kinds
