"""The content plug, like the layout plug (test_layout_plug.py): the content reader's JSON schemas
(tools/content-reader/schema) and their TypeScript mirror (viewer/content.ts). This test fails when they disagree on a
schema id, an enum (encodings, the limits' `what`), or the field names and required-ness of any object type."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from test_layout_plug import _fields_after  # pyright: ignore[reportPrivateUsage]

HERE = Path(__file__).parents[1]
SCHEMAS = HERE / "tools/content-reader/schema"
CONTENT_TS = HERE / "viewer/content.ts"


def load(name: str) -> dict[str, Any]:
    return json.loads((SCHEMAS / f"{name}-1.schema.json").read_text())


def ts_fields(name: str) -> dict[str, bool]:
    """{field: required} of `export type <name> = { ... }` in content.ts."""
    src = CONTENT_TS.read_text()
    m = re.search(rf"export type {name}\s*=\s*\{{", src)
    assert m, f"content.ts has no object type {name}"
    return _fields_after(src, m)


def ts_union(name: str, src: str | None = None) -> set[str]:
    """The string literals of `export type <name> = 'a' | 'b'` (or of a field's inline union when `src` is given)."""
    text = src if src is not None else CONTENT_TS.read_text()
    m = re.search(rf"{name}\s*[=:]\s*([^\n;}}]*)", text)
    assert m, f"no union {name}"
    return set(re.findall(r"'([\w-]+)'", m.group(1)))


def check(node: dict[str, Any], ts_name: str) -> None:
    props, required = set(node["properties"]), set(node["required"])
    ts = ts_fields(ts_name)
    assert set(ts) == props, f"{ts_name}: fields differ (ts {sorted(ts)} vs schema {sorted(props)})"
    assert {f for f, req in ts.items() if req} == required, f"{ts_name}: required fields differ"


def test_schema_ids_match_ts_header_and_python() -> None:
    from content_reader.hashes import SCHEMA as HASHES
    from content_reader.strings import SCHEMA as STRINGS

    head = CONTENT_TS.read_text()
    for name, const in (("hashes", HASHES), ("strings", STRINGS)):
        schema = load(name)
        sid = schema["$id"]
        assert sid == schema["properties"]["schema"]["const"] == const
        assert f"`{sid}`" in head


def test_ts_mirror_fields_match_schemas() -> None:
    h, s = load("hashes"), load("strings")
    check(h, "HashesData")
    check(s, "StringsData")
    check(s["properties"]["strings"]["items"], "StringItem")
    check(h["properties"]["parser"], "ContentParser")
    check(s["properties"]["parser"], "ContentParser")
    assert h["$defs"]["limit"] == s["$defs"]["limit"]
    check(h["$defs"]["limit"], "ContentLimit")


def test_ts_enums_match_schemas() -> None:
    s = load("strings")
    encodings = set(s["properties"]["encodings"]["items"]["enum"])
    assert encodings == set(s["properties"]["strings"]["items"]["properties"]["encoding"]["enum"])
    assert ts_union("export type StringEncoding") == encodings
    src = CONTENT_TS.read_text()
    m = re.search(r"export type ContentLimit\s*=\s*\{", src)
    assert m
    assert ts_union("what", src[m.end() :]) == set(s["$defs"]["limit"]["properties"]["what"]["enum"])


def test_every_schema_object_is_paired() -> None:
    for name in ("hashes", "strings"):
        assert {k for k, v in load(name)["$defs"].items() if v.get("type") == "object"} == {"limit"}
