from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import elfgen
import pytest

from format_inspector import read_file, shown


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


def test_cli_escapes_the_file_name_in_errors(tmp_path: Path) -> None:
    r = run("layout", str(tmp_path / "x\x1b[31mRED‮"))
    assert r.returncode == 2 and "\x1b" not in r.stderr and "‮" not in r.stderr
    assert "x\\x1b[31mRED\\u202e" in r.stderr


def test_cli_refuses_what_is_not_a_regular_file(tmp_path: Path) -> None:
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)  # opening it would block for ever
    paths = [str(tmp_path), str(fifo)] + (["/dev/zero"] if os.path.exists("/dev/zero") else [])
    for p in paths:
        r = run("layout", p)
        assert r.returncode == 2 and r.stdout == "" and "not a regular file" in r.stderr, p


def test_read_file_reads_a_regular_file_or_a_link_to_one_and_nothing_else(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    p = tmp_path / "x"
    p.write_bytes(b"\x7fELF")
    (tmp_path / "link").symlink_to(p)
    assert read_file(str(p)) == read_file(str(tmp_path / "link")) == b"\x7fELF"
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    (tmp_path / "to-fifo").symlink_to(fifo)
    for bad in [tmp_path, fifo, tmp_path / "to-fifo"] + ([Path("/dev/zero")] if os.path.exists("/dev/zero") else []):
        with pytest.raises(OSError) as e:
            read_file(str(bad))
        assert e.value.strerror == "not a regular file", bad
    # the path turns into a FIFO after the check: the open does not block and the open file is refused
    real_stat = os.stat
    monkeypatch.setattr(os, "stat", lambda path: real_stat(p))  # pyright: ignore[reportUnknownLambdaType]
    with pytest.raises(OSError) as e:
        read_file(str(fifo))
    assert e.value.strerror == "not a regular file"


def test_shown_escapes_only_what_is_not_plainly_printable() -> None:
    assert shown("x\x1b[31mRED‮é \\ \U0001f600\n") == "x\\x1b[31mRED\\u202eé \\ \U0001f600\\x0a"
    assert shown("\U000e0001") == "\\U000e0001"
