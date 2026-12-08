"""The engine's JSON is the only required tier: a host can draw a map from it alone (CONTRACT.md, Tiers).

`draw` below stands for a host's own viewer. It may read only property names the layout schema defines."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from elfbuild import Spec, build
from format_inspector import layout, shown

SCHEMA = Path(__file__).parents[1] / "tools/format-inspector/schema/layout-1.schema.json"


def property_names(node: Any) -> set[str]:
    """Every property name the schema defines, at any depth (`properties` of the root and of `$defs`)."""
    names: set[str] = set()
    if isinstance(node, dict):
        props = node.get("properties")
        if isinstance(props, dict):
            names |= set(props)
        for value in node.values():
            names |= property_names(value)
    elif isinstance(node, list):
        for value in node:
            names |= property_names(value)
    return names


class Recording(dict[str, Any]):
    """A dict that notes every key read and wraps nested dicts and lists the same way."""

    def __init__(self, data: dict[str, Any], seen: set[str]) -> None:
        super().__init__(data)
        self.seen = seen

    def __getitem__(self, key: str) -> Any:
        self.seen.add(key)
        return self._wrap(super().__getitem__(key))

    def get(self, key: str, default: Any = None) -> Any:
        self.seen.add(key)
        return self._wrap(super().get(key, default))

    def _wrap(self, value: Any) -> Any:
        if isinstance(value, dict):
            return Recording(value, self.seen)  # pyright: ignore[reportUnknownArgumentType]
        if isinstance(value, list):
            return [self._wrap(v) for v in value]  # pyright: ignore[reportUnknownVariableType]
        return value


def draw(model: dict[str, Any], height: int = 1000) -> str:
    """One rect per region with a file extent: y from offset, height from size, scaled to `height` px."""
    scale = height / max(model["file_size"], 1)
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="200" height="{height}">']
    for region in model["regions"]:
        extent = region["file"]
        if extent is None:
            continue
        y = extent["offset"] * scale
        h = max(extent["size"] * scale, 1)
        label = shown(region["name"]).replace("&", "&amp;").replace("<", "&lt;")
        parts.append(f'<rect y="{y:.2f}" width="200" height="{h:.2f}"><title>{label}</title></rect>')
    parts.append("</svg>")
    return "".join(parts)


def test_a_map_can_be_drawn_from_the_json_alone() -> None:
    model = layout(build(Spec(code=b"\xc3")))
    seen: set[str] = set()
    svg = draw(Recording(model, seen))
    assert seen <= property_names(json.loads(SCHEMA.read_text()))
    assert {"regions", "file", "offset", "size", "name", "file_size"} <= seen
    rects = ET.fromstring(svg).findall("{http://www.w3.org/2000/svg}rect")
    assert len(rects) == len([r for r in model["regions"] if r["file"] is not None]) > 0


def test_the_schema_carries_no_view_hints() -> None:
    names = property_names(json.loads(SCHEMA.read_text()))
    assert names
    view = re.compile(r"colou?r|width|height|style|label_pos|^[xy]$")
    assert [n for n in names if view.search(n)] == []
