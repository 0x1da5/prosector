"""The executable bytes a loader maps: PT_LOAD segments with X, file-backed part only, vaddr <-> file offset."""

from __future__ import annotations

import bisect
from dataclasses import dataclass
from typing import Any, cast


@dataclass(frozen=True)
class Span:
    vstart: int
    vend: int  # exclusive
    fstart: int  # file offset of vstart


def _hexint(v: Any) -> int | None:
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        try:
            return int(v, 16)
        except ValueError:
            return None
    return None


def _claim(claimed: list[tuple[int, int]], a: int, b: int) -> list[tuple[int, int]]:
    """The parts of [a, b) not yet in `claimed`; then adds [a, b) to it. Only the ranges [a, b) touches are visited,
    and they merge into one, so n mappings cost O(n log n) in all, whatever their overlaps."""
    lo = bisect.bisect_right(claimed, a, key=lambda r: r[0]) - 1
    if lo < 0 or claimed[lo][1] < a:
        lo += 1
    free: list[tuple[int, int]] = []
    p, hi = a, lo
    while hi < len(claimed) and claimed[hi][0] <= b:
        s, e = claimed[hi]
        if s > p:
            free.append((p, s))
        p = max(p, e)
        hi += 1
    if p < b:
        free.append((p, b))
    if hi > lo:
        a, b = min(a, claimed[lo][0]), max(b, claimed[hi - 1][1])
    claimed[lo:hi] = [(a, b)]
    return free


class Space:
    """Executable mapped ranges, made disjoint in vaddr: where two mappings claim one address the earlier
    segment (lower program header index) wins, so every vaddr has at most one file offset."""

    def __init__(self, model: dict[str, Any]) -> None:
        regions = model.get("regions")
        perms: dict[str, str] = {}
        if isinstance(regions, list):
            for r in cast("list[Any]", regions):
                if isinstance(r, dict):
                    d = cast("dict[str, Any]", r)
                    if d.get("kind") == "segment" and isinstance(d.get("id"), str):
                        perms[d["id"]] = str(d.get("perms") or "")
        spans: list[Span] = []
        claimed: list[tuple[int, int]] = []  # the vaddr ranges claimed so far, merged, sorted and disjoint
        mappings = model.get("mappings")
        for m in cast("list[Any]", mappings) if isinstance(mappings, list) else []:
            if not isinstance(m, dict):
                continue
            d = cast("dict[str, Any]", m)
            if not perms.get(str(d.get("segment")), "").endswith("X"):
                continue
            f = d.get("file")
            mem = d.get("mem")
            if not isinstance(f, dict) or not isinstance(mem, dict):
                continue
            fd = cast("dict[str, Any]", f)
            off, size = fd.get("offset"), fd.get("size")
            addr = _hexint(cast("dict[str, Any]", mem).get("addr"))
            if not isinstance(off, int) or not isinstance(size, int) or addr is None or size <= 0:
                continue
            for a, b in _claim(claimed, addr, addr + size):
                spans.append(Span(a, b, off + (a - addr)))
        spans.sort(key=lambda s: s.vstart)
        self.spans = spans
        self._starts = [s.vstart for s in spans]

    def find(self, vaddr: int) -> Span | None:
        i = bisect.bisect_right(self._starts, vaddr) - 1
        if i >= 0 and vaddr < self.spans[i].vend:
            return self.spans[i]
        return None

    def file_ranges(self) -> list[tuple[int, int]]:
        """The executable file ranges, merged: [(start, end)] by offset."""
        out: list[tuple[int, int]] = []
        for s, e in sorted((s.fstart, s.fstart + s.vend - s.vstart) for s in self.spans):
            if out and s <= out[-1][1]:
                out[-1] = (out[-1][0], max(out[-1][1], e))
            else:
                out.append((s, e))
        return out
