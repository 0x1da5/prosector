from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import elfgen


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "format_inspector", *args], capture_output=True, text=True, timeout=60, check=False
    )


def test_cli_prints_model(tmp_path: Path) -> None:
    p = tmp_path / "x.elf"
    p.write_bytes(elfgen.build(entry=0))
    r = run("layout", str(p))
    assert r.returncode == 0
    m = json.loads(r.stdout)
    assert m["schema"] == "format-inspector/layout@1" and m["format"] == "elf"
    assert r.stdout == json.dumps(m, sort_keys=True, indent=2) + "\n"


def test_cli_missing_file_exit_2(tmp_path: Path) -> None:
    r = run("layout", str(tmp_path / "nope"))
    assert r.returncode == 2
    assert r.stdout == ""
    assert "cannot read" in r.stderr


def test_cli_broken_pipe_is_quiet(tmp_path: Path) -> None:
    p = tmp_path / "x.elf"
    p.write_bytes(elfgen.build())
    r = subprocess.run(
        f"{sys.executable} -m format_inspector layout {p} | head -1",
        shell=True,
        capture_output=True,
        text=True,
        check=False,
    )
    assert "Traceback" not in r.stderr
