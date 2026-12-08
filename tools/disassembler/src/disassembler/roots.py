"""Where the walk starts: e_entry, FUNC symbols, init/fini/preinit array pointers and named code sections.

Read from the file bytes through the format-inspector layout model's section regions (type, link, entsize, file
range, address). Pure byte reading with `struct`; every read is bounds-checked, and a hostile table yields
`errors`, never an exception. A root is a vaddr; the walk maps it to a file offset.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field, replace
from typing import Any, cast

STT_FUNC = 2
MAX_NAME = 256
CODE_SECTIONS = (".init", ".fini", ".plt", ".text")
ARRAYS = {"PREINIT_ARRAY": ("preinit", ".preinit_array"), "INIT_ARRAY": ("init", ".init_array"),
          "FINI_ARRAY": ("fini", ".fini_array")}  # fmt: skip


@dataclass(frozen=True, order=True)
class Root:
    vaddr: int
    kind: str  # entry | symbol | init | fini | preinit | section
    name: str | None = None
    thumb: bool = False  # ARM: the address had bit 0 set (Thumb code)


@dataclass
class Found:
    roots: list[Root] = field(default_factory=list[Root])
    errors: list[str] = field(default_factory=list[str])
    symbols_read: int = 0
    symbols_total: int = 0  # declared entries across the symbol tables
    slots_read: int = 0  # init/fini/preinit array slots read (at most 4 x max_roots in all)
    slots_total: int = 0
    roots_total: int | None = 0  # roots found; None: reading stopped at the cap, the total was not counted


def _int(v: Any) -> int:
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        try:
            return int(v, 16) if v.startswith("0x") else int(v)
        except ValueError:
            return 0
    return 0


def _sections(model: dict[str, Any]) -> list[dict[str, Any]]:
    regs = model.get("regions")
    if not isinstance(regs, list):
        return []
    items = cast("list[Any]", regs)
    return [cast("dict[str, Any]", r) for r in items if isinstance(r, dict) and r.get("kind") == "section"]  # pyright: ignore[reportUnknownMemberType]


def _attr(r: dict[str, Any], key: str) -> int:
    attrs = r.get("attrs")
    return _int(cast("dict[str, Any]", attrs).get(key)) if isinstance(attrs, dict) else 0


def _type(r: dict[str, Any]) -> str:
    attrs = r.get("attrs")
    t = cast("dict[str, Any]", attrs).get("type") if isinstance(attrs, dict) else None
    return t if isinstance(t, str) else ""


def _file(r: dict[str, Any]) -> tuple[int, int] | None:
    f = r.get("file")
    if not isinstance(f, dict):
        return None
    d = cast("dict[str, Any]", f)
    return _int(d.get("offset")), _int(d.get("size"))


def _addr(r: dict[str, Any]) -> int | None:
    m = r.get("mem")
    if not isinstance(m, dict):
        return None
    return _int(cast("dict[str, Any]", m).get("addr"))


def _name(data: bytes, strtab: tuple[int, int] | None, off: int) -> str | None:
    if strtab is None or off >= strtab[1]:
        return None
    start = strtab[0] + off
    end = min(strtab[0] + strtab[1], len(data), start + MAX_NAME)
    if start >= end:
        return None
    stop = data.find(b"\0", start, end)
    return data[start : end if stop == -1 else stop].decode("utf-8", "replace") or None


def find(data: bytes, model: dict[str, Any], *, arm: bool, max_symbols: int, max_roots: int) -> Found:
    """Every root the headers name, at most `max_roots` (then `roots_total` is None). `arm`: bit 0 of an address
    marks Thumb code (and is cleared)."""
    out = Found()
    seen: set[Root] = set()
    cls64 = model.get("class") == "ELF64"
    end = "<" if model.get("endian") == "little" else ">"
    word = 8 if cls64 else 4

    def add(vaddr: int, kind: str, name: str | None) -> bool:
        """False once the cap is reached (the caller stops reading)."""
        thumb = arm and bool(vaddr & 1)
        r = Root(vaddr & ~1 if arm else vaddr, kind, name, thumb)
        if r in seen:  # the same symbol in .symtab and .dynsym
            return True
        if len(out.roots) >= max_roots:
            out.roots_total = None
            return False
        seen.add(r)
        out.roots.append(r)
        if out.roots_total is not None:
            out.roots_total += 1
        return True

    entry = _int(model.get("entry"))
    if entry and model.get("type") != "REL":
        add(entry, "entry", None)

    secs = _sections(model)
    by_index = {_attr(s, "index"): s for s in secs}
    sym_fmt = end + ("IBBHQQ" if cls64 else "IIIBBH")
    sym_size = struct.calcsize(sym_fmt)
    budget = max_symbols
    for s in secs:
        t = _type(s)
        f = _file(s)
        sid = s.get("id")
        if t in ("SYMTAB", "DYNSYM"):
            declared = _attr(s, "size")
            ent = _attr(s, "entsize") or sym_size
            if ent < sym_size:
                out.errors.append(f"{sid}: symbol entry size {ent} is smaller than a symbol ({sym_size}); not read")
                continue
            count = declared // ent
            out.symbols_total += count
            if declared and (f is None or f[1] < declared):
                out.errors.append(f"{sid}: symbol table cut off by the end of the file")
            if f is None:
                continue
            link = by_index.get(_attr(s, "link"))
            strtab = _file(link) if link is not None and _type(link) == "STRTAB" else None
            if strtab is None:
                out.errors.append(f"{sid}: sh_link names no string table; symbol names not read")
            n = min(count, f[1] // ent, budget)
            budget -= n
            out.symbols_read += n
            for k in range(n):
                at = f[0] + k * ent
                if at + sym_size > len(data):
                    break
                if cls64:
                    st_name, info, _other, _shndx, value, _size = struct.unpack_from(sym_fmt, data, at)
                else:
                    st_name, value, _size, info, _other, _shndx = struct.unpack_from(sym_fmt, data, at)
                if info & 0xF == STT_FUNC and value and not add(value, "symbol", _name(data, strtab, st_name)):
                    break
        elif t in ARRAYS and f is not None:
            kind, label = ARRAYS[t]
            if f[1] < _attr(s, "size"):
                out.errors.append(f"{sid}: {label} cut off by the end of the file")
            ptr = end + ("Q" if cls64 else "I")
            slots = f[1] // word
            take = max(0, min(slots, 4 * max_roots - out.slots_read))
            out.slots_total += slots
            out.slots_read += take
            for k in range(take):
                (v,) = struct.unpack_from(ptr, data, f[0] + k * word)
                # 0 and -1 are terminators or slots filled by relocations at load: not addresses in the file
                if v and v != (1 << (8 * word)) - 1 and not add(v, kind, f"{label}[{k}]"):
                    break
        if s.get("name") in CODE_SECTIONS and (s.get("perms") or "").endswith("X"):
            a = _addr(s)
            if a is not None and _attr(s, "size"):
                add(a, "section", cast("str", s.get("name")))
    out.roots.sort(key=lambda r: (r.vaddr, r.kind, r.name or "", r.thumb))
    if arm:  # a section start carries no mode bit: it takes the mode of the first other root at its address
        mode: dict[int, bool] = {}
        for r in out.roots:
            if r.kind != "section":
                mode.setdefault(r.vaddr, r.thumb)
        out.roots = [replace(r, thumb=mode[r.vaddr]) if r.kind == "section" and r.vaddr in mode else r
                     for r in out.roots]  # fmt: skip
    return out
