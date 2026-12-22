"""Pieces of the layout model shared by the ELF, PE and Mach-O readers: regions, the error list, gaps and overlay."""

from __future__ import annotations

from typing import Any

MAX_GAPS = 500
MAX_ERRORS = 200  # whole model stays well under the 20000-region cap
MAX_JSON_INT = 2**53 - 1  # larger integers lose precision in a JSON reader

Region = dict[str, Any]


def hexs(n: int) -> str:
    return f"0x{n:x}"


def named(table: dict[int, str], n: int) -> str:
    return table.get(n) or hexs(n)


def clip(off: int, size: int, fsize: int) -> tuple[int, int] | None:
    """The part of [off, off+size) inside the file, or None when empty."""
    if size <= 0 or off < 0 or off >= fsize:
        return None
    return off, min(off + size, fsize) - off


def region(
    rid: str,
    kind: str,
    name: str,
    file: tuple[int, int] | None = None,
    mem: tuple[int, int] | None = None,
    perms: str | None = None,
    attrs: dict[str, Any] | None = None,
) -> Region:
    return {
        "id": rid,
        "kind": kind,
        "name": name,
        "file": None if file is None else {"offset": file[0], "size": file[1]},
        "mem": None if mem is None else {"addr": hexs(mem[0]), "size": hexs(mem[1])},
        "perms": perms,
        "attrs": attrs or {},
    }


class Errors:
    def __init__(self) -> None:
        self.items: list[str] = []
        self._seen: set[str] = set()
        self._dropped = 0

    def add(self, msg: str) -> None:
        if msg in self._seen:
            return
        self._seen.add(msg)
        if len(self.items) < MAX_ERRORS:
            self.items.append(msg)
        else:
            self._dropped += 1

    def result(self) -> list[str]:
        if self._dropped:
            return [*self.items, f"{self._dropped} more errors not listed"]
        return list(self.items)


def merge(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Merge half-open [start, end) intervals."""
    out: list[tuple[int, int]] = []
    for s, e in sorted(intervals):
        if out and s <= out[-1][1]:
            if e > out[-1][1]:
                out[-1] = (out[-1][0], e)
        else:
            out.append((s, e))
    return out


def gaps_and_overlay(
    covered: list[tuple[int, int]], fsize: int, regions: list[Region], limits: list[dict[str, Any]]
) -> None:
    """Add a `gap` region for each run of bytes no covered range holds, and the `overlay` past the last one."""
    merged = merge(covered)
    last_end = merged[-1][1] if merged else 0
    gaps: list[tuple[int, int]] = []
    pos = 0
    for s0, e0 in merged:
        if s0 > pos:
            gaps.append((pos, s0 - pos))
        pos = max(pos, e0)
    for n, g in enumerate(gaps[:MAX_GAPS]):
        regions.append(region(f"gap:{n}", "gap", "gap", g))
    if len(gaps) > MAX_GAPS:
        limits.append({"what": "gaps", "shown": MAX_GAPS, "total": len(gaps)})
    if last_end < fsize:
        regions.append(region("range:overlay", "overlay", "overlay", (last_end, fsize - last_end)))


def sort_key(r: Region) -> tuple[bool, int, int, str]:
    """Regions by file offset, then address, then id; regions with no file range last."""
    addr = int(r["mem"]["addr"], 16) if r["mem"] else 0
    return (r["file"] is None, r["file"]["offset"] if r["file"] else 0, addr, r["id"])
