"""Test helper: builds small ELF files with struct around hand-assembled code. Nothing here is committed as a binary.

Layout: [ehdr][phdrs] ... code at CODE_OFF (one R-X PT_LOAD mapping file 0..end of code at BASE) ... [.init_array]
[.symtab][.strtab][.shstrtab][shdr table]. Addresses: vaddr = BASE + file offset.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

CODE_OFF = 0x100
BASE = 0x400000
SHT_PROGBITS, SHT_SYMTAB, SHT_STRTAB, SHT_INIT_ARRAY, SHT_DYNSYM = 1, 2, 3, 14, 11
SHF_ALLOC, SHF_EXEC, SHF_WRITE = 0x2, 0x4, 0x1


@dataclass
class Sym:
    name: str
    value: int
    func: bool = True


@dataclass
class Spec:
    code: bytes
    entry: int | None = None  # vaddr; default: start of code
    cls: int = 64
    big: bool = False
    machine: int = 62
    flags: int = 0
    symbols: list[Sym] = field(default_factory=list[Sym])
    init_array: list[int] = field(default_factory=list[int])
    text_name: str = ".text"
    exec_segment: bool = True
    symtab_entsize: int | None = None
    symtab_size: int | None = None  # declared size (default: the real one)
    symtab_offset: int | None = None  # declared offset (default: the real one)
    strtab_link: int | None = None


def va(off: int) -> int:
    return BASE + off


def build(s: Spec) -> bytes:
    e = ">" if s.big else "<"
    is64 = s.cls == 64
    ehsize, phent, shent = (64, 56, 64) if is64 else (52, 32, 40)
    word = "Q" if is64 else "I"
    out = bytearray(CODE_OFF)
    out += s.code
    code_end = len(out)

    def align(n: int) -> None:
        out.extend(bytes(-len(out) % n))

    align(8)
    init_off = len(out)
    for v in s.init_array:
        out += struct.pack(e + word, v)
    init_size = len(out) - init_off

    strtab = b"\0"
    syms = bytearray(bytes(24 if is64 else 16))
    for sym in s.symbols:
        name_off = len(strtab)
        strtab += sym.name.encode() + b"\0"
        info = 0x12 if sym.func else 0x11  # GLOBAL FUNC / GLOBAL OBJECT
        if is64:
            syms += struct.pack(e + "IBBHQQ", name_off, info, 0, 1, sym.value, 4)
        else:
            syms += struct.pack(e + "IIIBBH", name_off, sym.value, 4, info, 0, 1)
    align(8)
    sym_off = len(out)
    out += syms
    str_off = len(out)
    out += strtab

    names = b"\0" + s.text_name.encode() + b"\0.init_array\0.symtab\0.strtab\0.shstrtab\0"

    def nm(n: str) -> int:
        return names.index(n.encode() + b"\0")

    shstr_off = len(out)
    out += names
    align(8)
    shoff = len(out)
    secs: list[tuple[int, int, int, int, int, int, int, int, int, int]] = [(0, 0, 0, 0, 0, 0, 0, 0, 0, 0)]
    # name, type, flags, addr, offset, size, link, info, align, entsize
    secs.append((nm(s.text_name), SHT_PROGBITS, SHF_ALLOC | SHF_EXEC, va(CODE_OFF), CODE_OFF, len(s.code), 0, 0, 16, 0))
    secs.append(
        (nm(".init_array"), SHT_INIT_ARRAY, SHF_ALLOC | SHF_WRITE, va(init_off), init_off, init_size, 0, 0, 8, 8)
    )
    ent = s.symtab_entsize if s.symtab_entsize is not None else (24 if is64 else 16)
    secs.append(
        (
            nm(".symtab"),
            SHT_SYMTAB,
            0,
            0,
            s.symtab_offset if s.symtab_offset is not None else sym_off,
            s.symtab_size if s.symtab_size is not None else len(syms),
            s.strtab_link if s.strtab_link is not None else 4,
            1,
            8,
            ent,
        )
    )
    secs.append((nm(".strtab"), SHT_STRTAB, 0, 0, str_off, len(strtab), 0, 0, 1, 0))
    secs.append((nm(".shstrtab"), SHT_STRTAB, 0, 0, shstr_off, len(names), 0, 0, 1, 0))
    for sec in secs:
        if is64:
            n, t, fl, ad, of, sz, lk, inf, al, es = sec
            out += struct.pack(e + "IIQQQQIIQQ", n, t, fl, ad, of, sz, lk, inf, al, es)
        else:
            out += struct.pack(e + "IIIIIIIIII", *sec)

    # one R-X LOAD over [0, code_end) and one R-W LOAD over the rest
    nph = 2
    phs = [(1, 5 if s.exec_segment else 4, 0, BASE, code_end), (1, 6, code_end, va(code_end), len(out) - code_end)]
    ph = bytearray()
    for t, fl, off, vaddr, size in phs:
        if is64:
            ph += struct.pack(e + "IIQQQQQQ", t, fl, off, vaddr, vaddr, size, size, 0x1000)
        else:
            ph += struct.pack(e + "IIIIIIII", t, off, vaddr, vaddr, size, size, fl, 0x1000)
    entry = s.entry if s.entry is not None else va(CODE_OFF)
    ident = b"\x7fELF" + bytes([2 if is64 else 1, 2 if s.big else 1, 1]) + bytes(9)
    fmt = e + ("HHIQQQIHHHHHH" if is64 else "HHIIIIIHHHHHH")
    head = ident + struct.pack(fmt, 2, s.machine, 1, entry, ehsize, shoff, s.flags, ehsize, phent, nph, shent,
                               len(secs), len(secs) - 1)  # fmt: skip
    out[: len(head)] = head
    out[ehsize : ehsize + len(ph)] = ph
    assert ehsize + len(ph) <= CODE_OFF
    return bytes(out)
