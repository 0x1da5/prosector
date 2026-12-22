"""The executable bytes a loader maps: PT_LOAD segments with X, file-backed part only, vaddr <-> file offset. File
ranges the model marks `encrypted` (Mach-O) are left out: their bytes are not the code."""

from __future__ import annotations

import bisect
from dataclasses import dataclass
from typing import Any, cast

from ._model import hexint


@dataclass(frozen=True)
class Span:
    vstart: int
    vend: int  # exclusive
    fstart: int  # file offset of vstart


def _claim(claimed: list[tuple[int, int]], a: int, b: int) -> list[tuple[int, int]]:
    """The parts of [a, b) not yet in `claimed`; then adds [a, b) to it. Only the ranges [a, b) touches are visited,
    and they merge into one, so n mappings cost O(n log n) comparisons in all, whatever their overlaps (each insert
    still shifts the list's tail, in C)."""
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


def _encrypted(model: dict[str, Any]) -> list[tuple[int, int]]:
    """The file ranges of the model's `encrypted` regions ([loader.h struct encryption_info_command]: cryptoff,
    cryptsize with cryptid != 0), merged and sorted."""
    out: list[tuple[int, int]] = []
    regions = model.get("regions")
    for r in cast("list[Any]", regions) if isinstance(regions, list) else []:
        if not isinstance(r, dict) or cast("dict[str, Any]", r).get("kind") != "encrypted":
            continue
        f = cast("dict[str, Any]", r).get("file")
        fd = cast("dict[str, Any]", f) if isinstance(f, dict) else {}
        off, size = fd.get("offset"), fd.get("size")
        if isinstance(off, int) and isinstance(size, int) and size > 0:
            out.append((off, off + size))
    merged: list[tuple[int, int]] = []
    for a, b in sorted(out):
        if merged and a <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b))
        else:
            merged.append((a, b))
    return merged


def _cut(fa: int, fb: int, holes: list[tuple[int, int]]) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """The file range [fa, fb) split into the parts outside `holes` and the parts inside them."""
    keep: list[tuple[int, int]] = []
    out: list[tuple[int, int]] = []
    p = fa
    for a, b in holes[max(bisect.bisect_right(holes, (fa, fa)) - 1, 0) :]:
        if a >= fb:
            break
        if b <= p:
            continue
        if a > p:
            keep.append((p, a))
        out.append((max(a, p), min(b, fb)))
        p = min(b, fb)
    if p < fb:
        keep.append((p, fb))
    return keep, out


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
        hidden: list[Span] = []  # executable mapped bytes in an encrypted range: not walked
        holes = _encrypted(model)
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
            addr = hexint(cast("dict[str, Any]", mem).get("addr"))
            if not isinstance(off, int) or not isinstance(size, int) or addr is None or size <= 0:
                continue
            for a, b in _claim(claimed, addr, addr + size):
                f = off + (a - addr)
                keep, out = _cut(f, f + b - a, holes) if holes else ([(f, f + b - a)], [])
                spans += [Span(a + s - f, a + e - f, s) for s, e in keep]
                hidden += [Span(a + s - f, a + e - f, s) for s, e in out]
        spans.sort(key=lambda s: s.vstart)
        hidden.sort(key=lambda s: s.vstart)
        self.spans = spans
        self._starts = [s.vstart for s in spans]
        self._hidden = hidden
        self._hidden_starts = [s.vstart for s in hidden]
        self.encrypted_bytes = sum(s.vend - s.vstart for s in hidden)  # executable mapped bytes not walked

    def find(self, vaddr: int) -> Span | None:
        i = bisect.bisect_right(self._starts, vaddr) - 1
        if i >= 0 and vaddr < self.spans[i].vend:
            return self.spans[i]
        return None

    def encrypted(self, vaddr: int) -> bool:
        """Whether `vaddr` is an executable mapped byte left out because it is in an encrypted range."""
        i = bisect.bisect_right(self._hidden_starts, vaddr) - 1
        return i >= 0 and vaddr < self._hidden[i].vend

    def file_ranges(self) -> list[tuple[int, int]]:
        """The executable file ranges, merged: [(start, end)] by offset."""
        out: list[tuple[int, int]] = []
        for s, e in sorted((s.fstart, s.fstart + s.vend - s.vstart) for s in self.spans):
            if out and s <= out[-1][1]:
                out[-1] = (out[-1][0], max(out[-1][1], e))
            else:
                out.append((s, e))
        return out


class Image:
    """Every mapped byte of a model, executable or not, as its mappings place it: a file byte, zero fill (past the
    mapping's file part, its last `zero_fill` bytes), or no byte (a file part cut off by the end of the file, or in an
    encrypted range). Where two mappings claim one address the earlier one wins, as in `Space`. Reads tables the walk
    needs (PE: the TLS directory and callbacks, `.pdata`; Mach-O: init pointers)."""

    def __init__(self, model: dict[str, Any]) -> None:
        pieces: list[tuple[int, int, int | None]] = []  # (vstart, vend, file offset of vstart; None: zero fill)
        claimed: list[tuple[int, int]] = []
        holes = _encrypted(model)
        mappings = model.get("mappings")
        for m in cast("list[Any]", mappings) if isinstance(mappings, list) else []:
            if not isinstance(m, dict):
                continue
            d = cast("dict[str, Any]", m)
            f, mem = d.get("file"), d.get("mem")
            if not isinstance(f, dict) or not isinstance(mem, dict):
                continue
            fd, md = cast("dict[str, Any]", f), cast("dict[str, Any]", mem)
            off, fsize = fd.get("offset"), fd.get("size")
            addr, msize, zero = hexint(md.get("addr")), hexint(md.get("size")), hexint(d.get("zero_fill")) or 0
            if not isinstance(off, int) or off < 0 or not isinstance(fsize, int) or addr is None or not msize:
                continue
            fend = addr + min(max(fsize, 0), msize)
            zstart = max(fend, addr + msize - min(zero, msize))
            for a, b in _claim(claimed, addr, addr + msize):
                if a < fend:
                    fa = off + (a - addr)
                    keep = _cut(fa, fa + min(b, fend) - a, holes)[0] if holes else [(fa, fa + min(b, fend) - a)]
                    pieces += [(a + s - fa, a + e - fa, s) for s, e in keep]
                if max(a, zstart) < b:
                    pieces.append((max(a, zstart), b, None))
        pieces.sort(key=lambda p: p[0])
        self._pieces = pieces
        self._starts = [p[0] for p in pieces]

    def read(self, data: bytes, vaddr: int, n: int) -> bytes:
        """Up to `n` bytes from `vaddr`; shorter where a byte with no source comes first."""
        out = bytearray()
        while len(out) < n:
            at = vaddr + len(out)
            i = bisect.bisect_right(self._starts, at) - 1
            if i < 0 or at >= self._pieces[i][1]:
                break
            a, b, off = self._pieces[i]
            k = min(b - at, n - len(out))
            if off is None:
                out += bytes(k)
                continue
            got = data[off + (at - a) : off + (at - a) + k]
            out += got
            if len(got) < k:
                break
        return bytes(out)
