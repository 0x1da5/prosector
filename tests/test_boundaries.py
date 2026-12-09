"""Who may import what. format-inspector and content-reader read bytes with the standard library alone; the disassembler adds Capstone
and format-inspector; the command imports the three tools. No tool imports the command, and nothing imports a package
outside this list. The viewer imports only react and files inside viewer/ (also checked in
viewer/tests/scale.spec.ts and viewer/.oxlintrc.json)."""

from __future__ import annotations

import ast
import os
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
ALLOWED = {
    "format_inspector": (ROOT / "tools/format-inspector/src/format_inspector", set[str]()),
    "content_reader": (ROOT / "tools/content-reader/src/content_reader", set[str]()),
    "disassembler": (ROOT / "tools/disassembler/src/disassembler", {"capstone", "format_inspector"}),
    "prosector": (ROOT / "src/prosector", {"format_inspector", "disassembler", "content_reader"}),
}


def imports(src: str) -> set[str]:
    out: set[str] = set()
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Import):
            out |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            out.add(node.module.split(".")[0])
    return out


@pytest.mark.parametrize("package", sorted(ALLOWED))
def test_a_package_imports_only_the_stdlib_itself_and_what_it_may_use(package: str) -> None:
    folder, uses = ALLOWED[package]
    files = sorted(folder.rglob("*.py"))
    assert files
    for f in files:
        bad = imports(f.read_text()) - set(sys.stdlib_module_names) - {package, "__future__"} - uses
        assert not bad, f"{f.relative_to(ROOT)} imports {sorted(bad)}"


def test_the_check_sees_a_planted_import() -> None:
    assert imports("import os\nfrom prosector.text import shown\nfrom . import x\n") == {"os", "prosector"}


IMPORT_SPEC = re.compile(
    r"""(?:^|\s)(?:import|export)\s[^'"]*?from\s*['"]([^'"]+)['"]|(?:^|\s)import\s*['"]([^'"]+)['"]"""
    r"""|@import\s+(?:url\()?['"]?([^'")\s;]+)""",
    re.M,
)


def viewer_violations(viewer: Path) -> list[str]:
    """Every import in viewer/**/*.{ts,tsx,css} (tests and node_modules apart) that is not react or a file inside viewer/."""
    out: list[str] = []
    for f in sorted(p for e in ("ts", "tsx", "css") for p in viewer.rglob(f"*.{e}")):
        if "node_modules" in f.parts or "tests" in f.relative_to(viewer).parts:
            continue
        for m in IMPORT_SPEC.finditer(f.read_text()):
            spec = next(g for g in m.groups() if g)
            if spec in ("react", "react/jsx-runtime"):
                continue
            inside = spec.startswith(".") and Path(os.path.normpath(f.parent / spec)).is_relative_to(viewer)
            if not inside:
                out.append(f"{f.relative_to(viewer)} imports {spec}")
    return out


def test_the_viewer_imports_only_react_and_its_own_folder() -> None:
    assert viewer_violations(ROOT / "viewer") == []


def test_the_viewer_check_sees_an_import_leaving_the_folder(tmp_path: Path) -> None:
    viewer = tmp_path / "viewer"
    (viewer / "sub").mkdir(parents=True)
    (viewer / "a.ts").write_text("import { b } from './sub/b'\nimport React from 'react'\n")
    (viewer / "sub" / "b.ts").write_text("export const b = 1\n")
    assert viewer_violations(viewer) == []
    (viewer / "sub" / "x.ts").write_text("import { m } from '../../report/main'\n")
    (viewer / "sub" / "y.ts").write_text("import fs from 'node:fs'\n")
    assert viewer_violations(viewer) == ["sub/x.ts imports ../../report/main", "sub/y.ts imports node:fs"]
