"""Who may import what. format-inspector reads bytes with the standard library alone; the disassembler adds Capstone
and format-inspector; the command imports the two tools. No tool imports the command, and nothing imports a package
outside this list (the viewer's rule is in viewer/tests/scale.spec.ts and viewer/.oxlintrc.json)."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
ALLOWED = {
    "format_inspector": (ROOT / "tools/format-inspector/src/format_inspector", set[str]()),
    "disassembler": (ROOT / "tools/disassembler/src/disassembler", {"capstone", "format_inspector"}),
    "prosector": (ROOT / "src/prosector", {"format_inspector", "disassembler"}),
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
