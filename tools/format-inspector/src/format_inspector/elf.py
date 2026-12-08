"""Bounds-checked ELF32/64, LE/BE header parsing. Pure byte reading; every read goes through `_read`."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any

MAX_ENTRIES = 65535

SHT_NULL = 0
SHT_NOBITS = 8
SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4
PT_LOAD = 1
PT_PHDR = 6
ET_REL = 1
SHN_XINDEX = 0xFFFF
PN_XNUM = 0xFFFF

_STRUCTS: dict[str, struct.Struct] = {}


def _read(data: bytes, off: int, fmt: str) -> tuple[Any, ...] | None:
    """Unpack `fmt` at `off`; None when any byte would fall outside `data`."""
    s = _STRUCTS.get(fmt)
    if s is None:
        s = _STRUCTS[fmt] = struct.Struct(fmt)
    if off < 0 or off + s.size > len(data):
        return None
    return s.unpack_from(data, off)


@dataclass(frozen=True)
class Header:
    cls: int  # 32 or 64
    little: bool
    type: int
    machine: int
    entry: int
    phoff: int
    shoff: int
    flags: int
    ehsize: int
    phentsize: int
    phnum: int
    shentsize: int
    shnum: int
    shstrndx: int
    size: int  # the real size of the ELF header for this class

    @property
    def end(self) -> str:
        return "<" if self.little else ">"


@dataclass(frozen=True)
class Phdr:
    index: int
    type: int
    flags: int
    offset: int
    vaddr: int
    paddr: int
    filesz: int
    memsz: int
    align: int


@dataclass(frozen=True)
class Shdr:
    index: int
    name: int
    type: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int
    info: int
    addralign: int
    entsize: int


def parse_header(data: bytes) -> Header | str:
    """The ELF header, or an error message string."""
    if data[:4] != b"\x7fELF":
        return "not an ELF file"
    if len(data) < 6:
        return "truncated ELF header"
    c, d = data[4], data[5]
    if c not in (1, 2):
        return "unsupported ELF class"
    if d not in (1, 2):
        return "unsupported ELF data encoding"
    little = d == 1
    e = "<" if little else ">"
    if c == 2:
        fmt, size = e + "HHIQQQIHHHHHH", 64
    else:
        fmt, size = e + "HHIIIIIHHHHHH", 52
    r = _read(data, 16, fmt)
    if r is None:
        return "truncated ELF header"
    (typ, mach, _ver, entry, phoff, shoff, flags, ehsize, phentsize, phnum, shentsize, shnum, shstrndx) = r
    return Header(
        cls=32 if c == 1 else 64, little=little, type=typ, machine=mach, entry=entry, phoff=phoff,
        shoff=shoff, flags=flags, ehsize=ehsize, phentsize=phentsize, phnum=phnum, shentsize=shentsize,
        shnum=shnum, shstrndx=shstrndx, size=size,
    )  # fmt: skip


def parse_phdrs(data: bytes, h: Header, first_shdr: Shdr | None = None) -> tuple[list[Phdr], int, list[str]]:
    """(entries read, declared count, errors). Stops at the first entry outside the file.

    PN_XNUM: when e_phnum is 0xffff the real count is shdr[0].sh_info (as readelf does); with no shdr[0] the
    0xffff is read as the count. Either way without a usable count, `errors` says so.
    """
    errors: list[str] = []
    total = h.phnum
    if total == PN_XNUM:
        if first_shdr is None:
            errors.append("e_phnum is PN_XNUM (0xffff) but there is no section header 0 to hold the count")
        else:
            total = first_shdr.info
            if total == 0:
                errors.append("e_phnum is PN_XNUM (0xffff) but shdr[0].sh_info is 0: no program headers read")
    if total == 0:
        return [], 0, errors
    e = h.end
    fmt = e + ("IIQQQQQQ" if h.cls == 64 else "IIIIIIII")
    need = struct.calcsize(fmt)
    if h.phentsize < need:
        errors.append(f"e_phentsize {h.phentsize} is smaller than a program header ({need})")
        return [], total, errors
    out: list[Phdr] = []
    for i in range(min(total, MAX_ENTRIES)):
        r = _read(data, h.phoff + i * h.phentsize, fmt)
        if r is None:
            errors.append(f"program header table extends past end of file (entry {i} of {total})")
            break
        if h.cls == 64:
            t, fl, off, va, pa, fs, ms, al = r
        else:
            t, off, va, pa, fs, ms, fl, al = r
        out.append(Phdr(i, t, fl, off, va, pa, fs, ms, al))
    return out, total, errors


def parse_shdrs(data: bytes, h: Header) -> tuple[list[Shdr], int, int, list[str]]:
    """(entries read, declared count, effective shstrndx, errors); honours extended numbering."""
    errors: list[str] = []
    if h.shoff == 0:
        if h.shnum != 0:
            errors.append("e_shoff is 0 but e_shnum is not")
        return [], 0, h.shstrndx, errors
    e = h.end
    fmt = e + ("IIQQQQIIQQ" if h.cls == 64 else "IIIIIIIIII")
    need = struct.calcsize(fmt)
    if h.shentsize < need:
        errors.append(f"e_shentsize {h.shentsize} is smaller than a section header ({need})")
        return [], h.shnum, h.shstrndx, errors

    def one(i: int) -> Shdr | None:
        r = _read(data, h.shoff + i * h.shentsize, fmt)
        if r is None:
            return None
        return Shdr(i, *r)

    total, strndx = h.shnum, h.shstrndx
    first = one(0)
    if first is None:
        errors.append("section header table extends past end of file")
        return [], total, strndx, errors
    if total == 0:
        total = first.size
    if strndx == SHN_XINDEX:
        strndx = first.link
    out: list[Shdr] = [first]
    for i in range(1, min(total, MAX_ENTRIES)):
        s = one(i)
        if s is None:
            errors.append(f"section header table extends past end of file (entry {i} of {total})")
            break
        out.append(s)
    return out, total, strndx, errors
