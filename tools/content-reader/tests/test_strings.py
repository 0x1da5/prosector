from __future__ import annotations

import json
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from content_reader import __version__, hashes, strings
from content_reader.strings import MAX_TEXT

SCHEMAS = Path(__file__).parents[1] / "schema"


def found(data: bytes) -> list[tuple[int, str, str]]:
    return [(s["offset"], s["encoding"], s["value"]) for s in strings(data)["strings"]]


def test_ascii_run_of_four_at_its_offset() -> None:
    assert found(b"\x00abc\x00abcd\x00") == [(5, "ascii", "abcd")]


def test_utf16le_at_an_odd_offset() -> None:
    m = strings(b"\xff" + "wxyz".encode("utf-16le"))
    assert m["strings"] == [{"offset": 1, "encoding": "utf-16le", "chars": 4, "bytes": 8, "value": "wxyz"}]


def test_both_encodings_merged_by_offset() -> None:
    # the two kinds cannot start at one offset (byte 1 is a NUL or it is not), so offset order is the whole order
    data = b"abcd\xff" + "efgh".encode("utf-16le") + b"\x00"
    assert [(o, e, v) for o, e, v in found(data)] == [(0, "ascii", "abcd"), (5, "utf-16le", "efgh")]
    assert [s["encoding"] for s in strings(b"A\x00B\x00C\x00D\x00")["strings"]] == ["utf-16le"]


def test_shape_and_empty() -> None:
    m = strings(b"")
    assert m["schema"] == "content-reader/strings@1"
    assert m["parser"] == {"name": "content-reader", "version": __version__}
    assert (m["file_size"], m["min_length"], m["encodings"]) == (0, 4, ["ascii", "utf-16le"])
    assert m["strings"] == [] and m["errors"] == [] and m["limits"] == []


def test_strings_caps_recorded() -> None:
    m = strings(b"abcd\x00" * 200_001)
    assert len(m["strings"]) == 200_000
    assert m["limits"] == [{"what": "strings", "shown": 200_000, "total": None}]
    assert m["strings"][-1]["offset"] == 5 * 199_999


def test_long_value_is_clipped_but_bytes_are_true() -> None:
    m = strings(b"\x00" + b"a" * 5000 + b"\x00")
    (s,) = m["strings"]
    assert len(s["value"]) == 4096 and s["chars"] == 5000 and s["bytes"] == 5000
    assert m["limits"] == [{"what": "value", "shown": 4096, "total": 5000}]


def test_long_utf16_value() -> None:
    (s,) = strings(("z" * 5000).encode("utf-16le"))["strings"]
    assert len(s["value"]) == 4096 and s["chars"] == 5000 and s["bytes"] == 10000


def test_time_budget_cuts_a_large_scan() -> None:
    data = b"ab\x00" * (32 * 1024 * 1024 // 3)
    t0 = time.monotonic()
    m = strings(data, time_s=0.0001)
    assert time.monotonic() - t0 < 2
    assert [x["what"] for x in m["limits"]] == ["time"]


def test_time_budget_keeps_a_prefix_of_the_full_answer() -> None:
    data = b"abcd\x00" * 400_000
    cut = strings(data, time_s=0.0001)
    full = strings(data)["strings"]
    assert cut["strings"] == full[: len(cut["strings"])]


def test_text_cap_stops_keeping_strings() -> None:
    kept = MAX_TEXT // 4096
    m = strings((b"A" * 4096 + b"\0") * (kept + 5))
    assert len(m["strings"]) == kept
    assert sum(len(s["value"]) for s in m["strings"]) == MAX_TEXT
    assert [x["what"] for x in m["limits"]] == ["strings"]
    assert m["limits"][0] == {"what": "strings", "shown": kept, "total": None}


def test_both_caps_at_once_give_one_strings_entry() -> None:
    m = strings(b"abcd\0" * 200_001 + (b"B" * 4096 + b"\0") * 3000)  # the count cap bites first, then no text is left
    assert [x["what"] for x in m["limits"]] == ["strings"]
    assert m["limits"][0]["shown"] == len(m["strings"]) == 200_000


def test_a_budget_that_ends_in_the_first_pass_still_keeps_a_prefix() -> None:
    data = b"abcd\x00" * 4_000_000
    cut = strings(data, time_s=0.05)
    full = strings(data)["strings"]
    assert cut["strings"] and cut["strings"] == full[: len(cut["strings"])]
    (lim,) = [x for x in cut["limits"] if x["what"] == "time"]
    assert lim["shown"] == len(cut["strings"]) > 0


@pytest.mark.parametrize("bad", ["nan", "inf", "-1", "0", "x"])
def test_cli_refuses_bad_time_budgets(tmp_path: Path, bad: str) -> None:
    p = tmp_path / "f"
    p.write_bytes(b"abcd")
    r = run("strings", str(p), "--time-budget", bad)
    assert r.returncode == 2 and r.stdout == ""


def test_values_are_printable_ascii_only() -> None:
    data = bytes(range(256)) * 50 + "é中abcd".encode("utf-16le") + b"tab\there\x7f1234"
    for s in strings(data)["strings"]:
        assert re.fullmatch(r"[\x20-\x7e]*", s["value"])


def test_a_string_across_the_scan_window_edge_is_whole() -> None:
    n = 1 << 20  # the scan window; put a run across it
    data = b"\x00" * (n - 3) + b"WXYZ1234" + b"\x00"
    assert found(data) == [(n - 3, "ascii", "WXYZ1234")]
    u = b"\x00" * (n - 4) + "wxyz1234".encode("utf-16le")
    assert found(u) == [(n - 4, "utf-16le", "wxyz1234")]


def check(inst: Any, schema: dict[str, Any], root: dict[str, Any], path: str = "$") -> list[str]:
    if "$ref" in schema:
        return check(inst, root["$defs"][schema["$ref"].rsplit("/", 1)[1]], root, path)
    if "const" in schema and inst != schema["const"]:
        return [f"{path}: not {schema['const']!r}"]
    if "enum" in schema and inst not in schema["enum"]:
        return [f"{path}: not in enum"]
    kinds = {"object": dict, "array": list, "string": str, "integer": int, "number": (int, float), "null": type(None)}
    t = schema.get("type")
    ok = [t] if isinstance(t, str) else (t or [])
    if ok and not any(isinstance(inst, kinds[k]) and not isinstance(inst, bool) for k in ok):
        return [f"{path}: not {t}"]
    errs: list[str] = []
    if isinstance(inst, str) and "pattern" in schema and not re.search(schema["pattern"], inst):
        errs.append(f"{path}: pattern")
    if isinstance(inst, dict):
        errs += [f"{path}: missing {k}" for k in schema.get("required", []) if k not in inst]
        for k, sub in schema.get("properties", {}).items():
            if k in inst:
                errs += check(inst[k], sub, root, f"{path}.{k}")
    if isinstance(inst, list) and "items" in schema:
        for i, x in enumerate(inst):  # pyright: ignore[reportUnknownVariableType, reportUnknownArgumentType]
            errs += check(x, schema["items"], root, f"{path}[{i}]")
    return errs


@pytest.mark.parametrize("name", ["hashes", "strings"])
def test_schema_matches_output(name: str) -> None:
    schema = json.loads((SCHEMAS / f"{name}-1.schema.json").read_text())
    assert schema["$id"] == f"content-reader/{name}@1"
    inputs = [b"", b"abc", b"abcd\x00" * 3 + "wxyz".encode("utf-16le"), b"a" * 5000, b"abcd\x00" * 200_001]
    for data in inputs:
        out = hashes(data) if name == "hashes" else strings(data)
        assert check(out, schema, schema) == []
    bad = dict(strings(b"abcd"), file_size="x")
    if name == "strings":
        assert check(bad, schema, schema) != []


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "content_reader", *args], capture_output=True, text=True, timeout=60, check=False
    )


def test_cli_prints_json(tmp_path: Path) -> None:
    p = tmp_path / "f"
    p.write_bytes(b"\x00abcd\x00")
    r = run("strings", str(p))
    assert r.returncode == 0 and r.stdout == json.dumps(strings(b"\x00abcd\x00"), sort_keys=True, indent=2) + "\n"
    assert json.loads(run("hashes", str(p)).stdout)["file_size"] == 6
    assert run("strings", str(p), "--time-budget", "5").returncode == 0


def test_cli_refuses_non_regular_files_with_an_escaped_name(tmp_path: Path) -> None:
    r = run("hashes", str(tmp_path))
    assert r.returncode == 2 and "not a regular file" in r.stderr and r.stdout == ""
    r = run("strings", str(tmp_path / "a\x1b[31mb"))
    assert r.returncode == 2 and "\x1b" not in r.stderr and "\\x1b" in r.stderr
