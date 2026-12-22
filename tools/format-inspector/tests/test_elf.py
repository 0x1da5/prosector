from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import elfgen
import format_inspector
import test_layout as tl
from format_inspector import __version__, layout
from format_inspector.elf import parse_header

SCHEMA_PATH = Path(__file__).parents[1] / "schema" / "layout-1.schema.json"
_TYPES = {"object": dict, "array": list, "string": str, "null": type(None)}


def validate(inst: Any, schema: dict[str, Any], root: dict[str, Any], path: str = "$") -> list[str]:
    """Tiny stdlib validator: $ref (with siblings), const, enum, type, required, properties, items, pattern, minimum,
    anyOf, not, if/then."""
    errs: list[str] = []
    if "$ref" in schema:
        node: Any = root
        for part in [p for p in schema["$ref"].removeprefix("#").split("/") if p]:
            node = node[part]
        errs += validate(inst, node, root, path)
    if "not" in schema and not validate(inst, schema["not"], root, path):
        errs.append(f"{path}: matches a shape it must not have")
    if "anyOf" in schema and not any(not validate(inst, s, root, path) for s in schema["anyOf"]):
        errs.append(f"{path}: matches no anyOf branch")
    if "const" in schema and inst != schema["const"]:
        errs.append(f"{path}: not {schema['const']!r}")
    if "enum" in schema and inst not in schema["enum"]:
        errs.append(f"{path}: {inst!r} not in enum")
    t = schema.get("type")
    if t == "integer":
        if not isinstance(inst, int) or isinstance(inst, bool):
            return [*errs, f"{path}: not an integer"]
    elif t in _TYPES and not isinstance(inst, _TYPES[t]):
        return [*errs, f"{path}: not {t}"]
    if isinstance(inst, str) and "pattern" in schema and not re.search(schema["pattern"], inst):
        errs.append(f"{path}: {inst!r} does not match {schema['pattern']}")
    if isinstance(inst, int) and "minimum" in schema and inst < schema["minimum"]:
        errs.append(f"{path}: below minimum")
    if isinstance(inst, dict):
        for k in schema.get("required", []):
            if k not in inst:
                errs.append(f"{path}: missing {k}")
        for k, sub in schema.get("properties", {}).items():
            if k in inst:
                errs += validate(inst[k], sub, root, f"{path}.{k}")
    if isinstance(inst, list) and "items" in schema:
        for i, x in enumerate(inst):
            errs += validate(x, schema["items"], root, f"{path}[{i}]")
    if "if" in schema and not validate(inst, schema["if"], root, path) and "then" in schema:
        errs += validate(inst, schema["then"], root, path)
    return errs


def examples() -> list[dict[str, Any]]:
    out = [layout(tl.static_exec()), layout(b"MZ\x90"), layout(b"")]
    out += [layout(b) for b in tl.hostile_files()]
    out.append(layout(elfgen.build(shoff=64, e_shnum=0, shstrtab=False, null_size=70000)))
    out.append(
        layout(
            elfgen.build(
                cls=32, big=True, segments=[{"type": 1, "flags": 5, "vaddr": 0x8048000, "filesz": 8, "memsz": 8}]
            )
        )
    )
    if Path("/bin/ls").exists():
        out.append(layout(Path("/bin/ls").read_bytes()))
    return out


def test_schema_validates_examples() -> None:
    schema = json.loads(SCHEMA_PATH.read_text())
    for m in examples():
        assert validate(m, schema, schema) == [], m["errors"]
        json.dumps(m)  # JSON-safe


def test_schema_rejects_bad_models() -> None:
    schema = json.loads(SCHEMA_PATH.read_text())
    m = layout(tl.static_exec())
    m["regions"][0]["mem"] = {"addr": 4096, "size": "0x1"}
    assert validate(m, schema, schema)
    m2 = layout(tl.static_exec())
    del m2["entry_region"]
    assert validate(m2, schema, schema)


def test_hex_rule_in_attrs() -> None:
    m = layout(tl.static_exec())
    for r in m["regions"]:
        for k, v in r["attrs"].items():
            if k in ("index",):
                assert isinstance(v, int)
            elif k in ("type", "segment", "mem_via"):
                assert isinstance(v, str)
            else:
                assert isinstance(v, str) and v.startswith("0x"), (r["id"], k)


def test_parse_header_values() -> None:
    h = parse_header(elfgen.build(cls=32, big=True, entry=0x1234))
    assert not isinstance(h, str)
    assert (h.cls, h.little, h.entry, h.phentsize, h.shentsize) == (32, False, 0x1234, 32, 40)
    assert parse_header(b"\x7fELF\x09\x01") == "unsupported ELF class"
    assert parse_header(b"\x7fELF\x01\x07") == "unsupported ELF data encoding"


def test_package_exports() -> None:
    assert format_inspector.SCHEMA == "format-inspector/layout@1"
    assert __version__ == "0.5.0"
    assert layout(tl.static_exec())["parser"] == {"name": "format-inspector", "version": "0.5.0"}
