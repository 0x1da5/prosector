"""Test helper: builds ELF bytes with struct. Nothing here is committed as a binary."""

from __future__ import annotations

import struct
from typing import Any


def hdr_size(cls: int) -> int:
    return 64 if cls == 64 else 52


def body_start(cls: int, nseg: int) -> int:
    """File offset where `body` lands by default (right after the program header table)."""
    return hdr_size(cls) + nseg * (56 if cls == 64 else 32)


def build(
    *,
    cls: int = 64,
    big: bool = False,
    etype: int = 2,
    machine: int = 0x3E,
    entry: int = 0,
    segments: list[dict[str, Any]] | None = None,
    sections: list[dict[str, Any]] | None = None,
    body: bytes = b"",
    body_off: int | None = None,
    trailing: bytes = b"",
    shstrtab: bool = True,
    phoff: int | None = None,
    shoff: int | None = None,
    e_phnum: int | None = None,
    e_shnum: int | None = None,
    shstrndx: int | None = None,
    null_section: bool = True,
    null_size: int = 0,
    null_info: int = 0,
) -> bytes:
    """[ehdr][phdrs][body][.shstrtab][shdr table][trailing].

    segments: dicts with type, flags, offset, vaddr, filesz, memsz, align, paddr.
    sections: dicts with name, type, flags, addr, offset, size, link, info, addralign, entsize, name_off.
    Section 0 (null) and a final .shstrtab are added automatically unless disabled.
    """
    e = ">" if big else "<"
    segs = segments or []
    secs = list(sections or [])
    phent = 56 if cls == 64 else 32
    shent = 64 if cls == 64 else 40
    hsz = hdr_size(cls)
    ph_at = hsz if phoff is None else phoff
    b_at = body_start(cls, len(segs)) if body_off is None else body_off

    names = b"\0"
    name_offs: list[int] = []
    for s in secs:
        if "name_off" in s:
            name_offs.append(s["name_off"])
        else:
            name_offs.append(len(names))
            names += s.get("name", "").encode() + b"\0"
    shstr_name = len(names)
    if shstrtab:
        names += b".shstrtab\0"

    out = bytearray(b_at)
    out += body
    names_at = len(out)
    if shstrtab:
        out += names
    sh_at = len(out) if shoff is None else shoff
    shdr_bytes = bytearray()
    entries: list[dict[str, Any]] = []
    if null_section:
        entries.append({"name_off": 0, "type": 0, "size": null_size, "info": null_info})
    for s, no in zip(secs, name_offs, strict=True):
        entries.append({**s, "name_off": no})
    if shstrtab:
        entries.append({"name_off": shstr_name, "type": 3, "offset": names_at, "size": len(names)})
    fmt64, fmt32 = e + "IIQQQQIIQQ", e + "IIIIIIIIII"
    for d in entries:
        vals = (
            d.get("name_off", 0),
            d.get("type", 1),
            d.get("flags", 0),
            d.get("addr", 0),
            d.get("offset", 0),
            d.get("size", 0),
            d.get("link", 0),
            d.get("info", 0),
            d.get("addralign", 1),
            d.get("entsize", 0),
        )
        shdr_bytes += struct.pack(fmt64 if cls == 64 else fmt32, *vals)
    if shoff is None:
        out += shdr_bytes
    out += trailing

    for i, p in enumerate(segs):
        v = (
            p.get("type", 1),
            p.get("flags", 5),
            p.get("offset", 0),
            p.get("vaddr", 0),
            p.get("paddr", 0),
            p.get("filesz", 0),
            p.get("memsz", 0),
            p.get("align", 0x1000),
        )
        t, fl, off, va, pa, fs, ms, al = v
        if cls == 64:
            raw = struct.pack(e + "IIQQQQQQ", t, fl, off, va, pa, fs, ms, al)
        else:
            raw = struct.pack(e + "IIIIIIII", t, off, va, pa, fs, ms, fl, al)
        at = ph_at + i * phent
        if at + phent > len(out):
            out += bytes(at + phent - len(out))
        out[at : at + phent] = raw
    if shoff is not None:  # table placed by the caller (possibly past EOF)
        if sh_at < len(out):
            out[sh_at : sh_at + len(shdr_bytes)] = shdr_bytes
        elif sh_at < 1 << 24:
            out += bytes(sh_at - len(out)) + shdr_bytes

    nsh = len(entries)
    ident = b"\x7fELF" + bytes([2 if cls == 64 else 1, 2 if big else 1, 1]) + bytes(9)
    n_ph = len(segs) if e_phnum is None else e_phnum
    n_sh = (nsh if nsh else 0) if e_shnum is None else e_shnum
    sidx = (nsh - 1 if shstrtab else 0) if shstrndx is None else shstrndx
    fmt = e + ("HHIQQQIHHHHHH" if cls == 64 else "HHIIIIIHHHHHH")
    head = ident + struct.pack(
        fmt,
        etype,
        machine,
        1,
        entry,
        ph_at if segs or e_phnum else 0,
        sh_at if nsh else 0,
        0,
        hsz,
        phent,
        n_ph,
        shent,
        n_sh,
        sidx,
    )
    out[:hsz] = head
    return bytes(out)
