"""Builds the `disassembler/listing@1` / `@2` / `@3` model, the listing text and its index from a walk."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, cast

from format_inspector import SCHEMA_2 as LAYOUT_2
from format_inspector import SCHEMA_3 as LAYOUT_3
from format_inspector import layout

from . import _cs, roots, walk
from ._model import hexint
from ._meta import INDEX_SCHEMA, SCHEMA, SCHEMA_2, SCHEMA_3, __version__
from .arch import select, select_macho, select_pe
from .space import Space

INDEX_EVERY = 1024  # lines between index points
MAX_ERRORS = 200
MAX_SLICES = 16  # a universal file's members listed (format-inspector reads as many)


@dataclass(frozen=True)
class Listing:
    model: dict[str, Any]  # the listing@1 model (everything but the instructions)
    tsv: bytes  # one line per instruction, by file offset
    index: dict[str, Any]  # every INDEX_EVERY-th line's byte position and file offset


def _hex(n: int) -> str:
    return f"0x{n:x}"


def _flags(model: dict[str, Any]) -> int:
    regions = model.get("regions")
    for r in cast("list[Any]", regions) if isinstance(regions, list) else []:
        if isinstance(r, dict):
            d = cast("dict[str, Any]", r)
            attrs = d.get("attrs")
            if d.get("id") == "hdr" and isinstance(attrs, dict):
                return hexint(cast("dict[str, Any]", attrs).get("flags")) or 0
    return 0


def _empty_index() -> dict[str, Any]:
    return {"schema": INDEX_SCHEMA, "every": INDEX_EVERY, "lines": 0, "bytes": 0, "points": []}


def _base(fmt: str | None, schema: str = SCHEMA) -> dict[str, Any]:
    return {
        "schema": schema,
        "tool": {"name": "disassembler", "version": __version__},
        "capstone": _cs.version(),
        "format": fmt,
        "arch": None,
        "mode": None,
        "reason": None,
        "roots": [],
        "blocks": [],
        "gaps": [],
        "indirect": [],
        "conflicts": [],
        "limits": [],
        "errors": [],
        "instructions": 0,
        "executable_bytes": 0,
        "walked_bytes": 0,
    }


def _sid(lm: dict[str, Any]) -> str:
    """The listing schema of a layout model: listing@3 for layout@3, listing@2 for layout@2, else listing@1."""
    return SCHEMA_3 if lm.get("schema") == LAYOUT_3 else SCHEMA_2 if lm.get("schema") == LAYOUT_2 else SCHEMA


def disassemble(
    data: bytes,
    model: dict[str, Any] | None = None,
    caps: walk.Caps | None = None,
    schema: int | None = None,
    slice: int | None = None,
) -> Listing:
    """The listing of `data`. `model` is its format-inspector layout model (computed with `schema` when not given).
    The listing's schema follows the model's: a layout@3 model gives listing@3, a layout@2 model listing@2, any other
    listing@1. A universal file gives a container listing holding one listing per member; `slice=N` gives member N's
    listing instead, and raises ValueError when there is no member N or the file is not universal. Never raises on
    hostile input: problems go to `errors` / `limits`, and a file it cannot walk says why in `reason`."""
    caps = caps or walk.Caps()
    lm = layout(data, schema) if model is None else model
    if lm.get("format") == "macho-fat":
        return _universal(data, lm, caps, slice)
    if slice is not None:
        raise ValueError(f"slice {slice}: the file is not a universal file")
    return _thin(data, lm, caps)


def _member(data: bytes, item: Any, caps: walk.Caps) -> tuple[Listing | None, str | None]:
    """[fat.h struct fat_arch]: the listing of the member at offset/size, walked on its own bytes with its own model
    (offsets from its first byte, design Ruling 8); None and why when it has no model."""
    d = cast("dict[str, Any]", item) if isinstance(item, dict) else {}
    lay, why = d.get("layout"), d.get("reason")
    reason = why if isinstance(why, str) else None
    if not isinstance(lay, dict):
        return None, reason or "the member has no layout model"
    off, size = hexint(d.get("offset")), hexint(d.get("size"))
    if off is None or size is None or off < 0 or size < 0:
        return None, reason or "the member's offset or size is not a number"
    return _thin(data[off : off + size], cast("dict[str, Any]", lay), caps), reason


def _universal(data: bytes, lm: dict[str, Any], caps: walk.Caps, n: int | None) -> Listing:
    """A universal file: the container listing (no roots or blocks of its own; `slices`, one listing per member), or
    member `n`'s listing."""
    sid = _sid(lm)
    raw = lm.get("slices")
    items = cast("list[Any]", raw)[:MAX_SLICES] if isinstance(raw, list) else []
    if n is not None:
        if not 0 <= n < len(items):
            raise ValueError(f"slice {n} is out of range: the file has {len(items)} slices")
        got, reason = _member(data, items[n], caps)
        if got is not None:
            return got
        out = _base(None, sid)
        out["reason"] = reason
        return Listing(out, b"", _empty_index())
    out = _base("macho-fat", sid)
    slices: list[dict[str, Any]] = []
    for i, item in enumerate(items):
        got, reason = _member(data, item, caps)
        idx = cast("dict[str, Any]", item).get("index") if isinstance(item, dict) else None
        index = idx if isinstance(idx, int) and not isinstance(idx, bool) and idx >= 0 else i
        slices.append({"index": index, "listing": None if got is None else got.model, "reason": reason})
    if isinstance(raw, list) and len(cast("list[Any]", raw)) > MAX_SLICES:
        out["limits"].append({"what": "slices", "shown": MAX_SLICES, "total": len(cast("list[Any]", raw))})
    out["slices"] = slices
    return Listing(out, b"", _empty_index())


def _thin(data: bytes, lm: dict[str, Any], caps: walk.Caps) -> Listing:
    """The listing of one file (an ELF, a PE or a thin Mach-O file) from its layout model."""
    sid = _sid(lm)
    fmt = lm.get("format")
    if fmt not in ("elf", "pe", "macho"):
        out = _base(None, sid)
        errs = lm.get("errors")
        first = cast("list[Any]", errs)[0] if isinstance(errs, list) and errs else None
        out["reason"] = first if isinstance(first, str) else "not an ELF file"  # e.g. "unsupported ELF class"
        return Listing(out, b"", _empty_index())
    pe, mo = fmt == "pe", fmt == "macho"
    out = _base(fmt, sid)
    if (pe or mo) and not isinstance(lm.get(fmt), dict):  # the layout could not read the headers: its reason
        errs = lm.get("errors")
        first = cast("list[Any]", errs)[0] if isinstance(errs, list) and errs else None
        out["reason"] = first if isinstance(first, str) else f"the {'PE' if pe else 'Mach-O'} headers were not read"
        return Listing(out, b"", _empty_index())
    machine = hexint(lm.get("machine")) or 0
    if pe:
        arch = select_pe(machine)
    elif mo:
        arch = select_macho(machine)
    else:
        arch = select(machine, 64 if lm.get("class") == "ELF64" else 32, lm.get("endian") == "little", _flags(lm))
    if isinstance(arch, str):
        out["reason"] = arch
        return Listing(out, b"", _empty_index())
    out["arch"], out["mode"] = arch.name, arch.mode
    space = Space(lm)
    ranges = space.file_ranges()
    exec_bytes = sum(e - s for s, e in ranges)
    out["executable_bytes"] = exec_bytes
    if exec_bytes == 0:
        out["reason"] = "no executable mapped bytes"
        return Listing(out, b"", _empty_index())

    if mo:
        found = roots.find_macho(data, lm, max_symbols=caps.symbols, max_roots=caps.roots)
    else:
        find = roots.find_pe if pe else roots.find
        found = find(data, lm, arm=arch.thumb_mode is not None, max_symbols=caps.symbols, max_roots=caps.roots)
    errors = list(found.errors)
    limits: list[dict[str, Any]] = list(found.limits)
    lm_limits = lm.get("limits")
    for x in cast("list[Any]", lm_limits) if isinstance(lm_limits, list) else []:
        d = cast("dict[str, Any]", x) if isinstance(x, dict) else {}
        # sections past the layout's cap were not read for roots either
        if d.get("what") == "sections" and isinstance(d.get("shown"), int) and isinstance(d.get("total"), int):
            limits.append({"what": "sections", "shown": d["shown"], "total": d["total"]})
    if found.symbols_read < found.symbols_total:
        limits.append({"what": "symbols", "shown": found.symbols_read, "total": found.symbols_total})
    if found.slots_read < found.slots_total:
        limits.append({"what": "array_slots", "shown": found.slots_read, "total": found.slots_total})
    if not found.slots_counted:
        limits.append({"what": "array_slots", "shown": found.slots_read, "total": None})
    if found.roots_total is None:
        limits.append({"what": "roots", "shown": len(found.roots), "total": None})
    if pe and any(isinstance(r, dict) and cast("dict[str, Any]", r).get("id") == "dir:clr"
                  for r in cast("list[Any]", lm.get("regions") or [])):  # fmt: skip
        # [PE §Optional Header Data Directories (Image Only)]: the CLR Runtime Header; only the native code is walked
        limits.append({"what": "managed_code", "shown": 0, "total": None})
    model_roots: list[dict[str, Any]] = []
    walk_roots: list[roots.Root] = []
    outside = hidden = 0
    for r in found.roots:
        span = space.find(r.vaddr)
        if span is None:
            if space.encrypted(r.vaddr):
                hidden += 1
            else:
                outside += 1
            continue
        walk_roots.append(r)
        d: dict[str, Any] = {"vaddr": _hex(r.vaddr), "offset": span.fstart + (r.vaddr - span.vstart), "kind": r.kind}
        if r.name is not None:
            d["name"] = r.name
        if r.thumb:
            d["mode"] = "thumb"
        model_roots.append(d)
    if outside:
        errors.append(f"{outside} roots point outside the executable mapped bytes (not walked)")
    if hidden:
        errors.append(f"{hidden} roots point into an encrypted range (not walked)")

    res = walk.run(data, arch, space, walk_roots, caps)
    if res.stopped is not None:
        limits.append({"what": res.stopped[0], "shown": res.stopped[1], "total": None})

    # the listing, its index, the blocks (runs of consecutive decoded instructions; a path start begins a new one, so
    # each block keeps how the walk first reached it) and the gaps. Blocks are kept as tuples until the cap is applied:
    # a hostile file can make every instruction its own block.
    order = sorted(res.lines)
    text_parts: list[str] = []
    points: list[list[int]] = []
    pos = 0
    # (offset, vaddr, size, count, thumb)
    spans: list[list[Any]] = []
    prev_end = -1
    prev_vend = -1
    prev_thumb = False
    for n, o in enumerate(order):
        ln = res.lines[o]
        if n % INDEX_EVERY == 0:
            points.append([pos, o])
        text_parts.append(ln.text)
        pos += len(ln.text) if ln.text.isascii() else len(ln.text.encode())
        if spans and o == prev_end and ln.vaddr == prev_vend and ln.thumb == prev_thumb and o not in res.starts:
            spans[-1][2] += ln.size
            spans[-1][3] += 1
        else:
            spans.append([o, ln.vaddr, ln.size, 1, ln.thumb])
        prev_end, prev_vend, prev_thumb = o + ln.size, ln.vaddr + ln.size, ln.thumb

    gaps: list[dict[str, int]] = []
    gap_total = 0
    bi = 0
    for s, e in ranges:
        p = s
        while bi < len(spans) and spans[bi][0] < e:
            b0 = spans[bi][0]
            if b0 > p:
                gap_total += 1
                if len(gaps) < caps.gaps:
                    gaps.append({"offset": p, "size": b0 - p})
            p = max(p, b0 + spans[bi][2])
            bi += 1
        if p < e:
            gap_total += 1
            if len(gaps) < caps.gaps:
                gaps.append({"offset": p, "size": e - p})
    if gap_total > len(gaps):
        limits.append({"what": "gaps", "shown": len(gaps), "total": gap_total})

    blocks: list[dict[str, Any]] = []
    for o, va, size, count, thumb in spans[: caps.blocks]:
        kind, src = res.starts.get(o, ("fallthrough", None))
        frm: dict[str, Any] = {"kind": kind}
        if src is not None:
            frm["offset"] = src
        b: dict[str, Any] = {"offset": o, "vaddr": _hex(va), "size": size, "count": count, "from": frm}
        if thumb:
            b["mode"] = "thumb"
        blocks.append(b)
    if len(spans) > len(blocks):
        limits.append({"what": "blocks", "shown": len(blocks), "total": len(spans)})
    indirect = sorted(res.indirect)
    conflicts = sorted(res.conflicts)
    for what, items, cap in (("indirect", indirect, caps.indirect), ("conflicts", conflicts, caps.conflicts)):
        if len(items) > cap:
            limits.append({"what": what, "shown": cap, "total": len(items)})
    walked = sum(sp[2] for sp in spans)
    tsv = "".join(text_parts).encode()
    del text_parts
    if len(errors) > MAX_ERRORS:
        errors = [*errors[:MAX_ERRORS], f"{len(errors) - MAX_ERRORS} more errors not listed"]
    out.update(
        {
            "roots": model_roots,
            "blocks": blocks,
            "gaps": gaps,
            "indirect": indirect[: caps.indirect],
            "conflicts": conflicts[: caps.conflicts],
            "limits": limits,
            "errors": errors,
            "instructions": len(order),
            "walked_bytes": walked,
        }
    )
    index = {"schema": INDEX_SCHEMA, "every": INDEX_EVERY, "lines": len(order), "bytes": len(tsv), "points": points}
    return Listing(out, tsv, index)
