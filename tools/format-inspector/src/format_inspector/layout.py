"""Builds the `format-inspector/layout@1` model from ELF headers. Facts only; pure function of the bytes."""

from __future__ import annotations

from typing import Any

from ._meta import SCHEMA, SCHEMA_2, __version__
from .elf import (
    ET_REL,
    PT_LOAD,
    PT_PHDR,
    SHF_ALLOC,
    SHF_EXECINSTR,
    SHF_WRITE,
    SHT_NOBITS,
    SHT_NULL,
    Header,
    Phdr,
    Shdr,
    parse_header,
    parse_phdrs,
    parse_shdrs,
)

PAGE_SIZE = 4096
MAX_SEGMENT_REGIONS = 3000  # each LOAD can add up to 4 regions (segment, 2 slack, zero-fill)
MAX_SECTION_REGIONS = 7000
MAX_GAPS = 500
MAX_JSON_INT = 2**53 - 1
MAX_NAME = 256
MAX_ERRORS = 200  # whole model stays well under the 20000-region cap

_ET = {0: "NONE", 1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
_MACHINES = {
    2: "SPARC", 3: "x86", 4: "m68k", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 22: "S390", 40: "ARM",
    42: "SuperH", 43: "SPARC V9", 50: "IA-64", 62: "x86-64", 183: "AArch64", 243: "RISC-V", 247: "BPF",
    258: "LoongArch",
}  # fmt: skip
_PT = {
    0: "NULL", 1: "LOAD", 2: "DYNAMIC", 3: "INTERP", 4: "NOTE", 5: "SHLIB", 6: "PHDR", 7: "TLS",
    0x6474E550: "GNU_EH_FRAME", 0x6474E551: "GNU_STACK", 0x6474E552: "GNU_RELRO",
    0x6474E553: "GNU_PROPERTY", 0x70000001: "ARM_EXIDX",
}  # fmt: skip
_SHT = {
    0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB", 4: "RELA", 5: "HASH", 6: "DYNAMIC", 7: "NOTE",
    8: "NOBITS", 9: "REL", 10: "SHLIB", 11: "DYNSYM", 14: "INIT_ARRAY", 15: "FINI_ARRAY",
    16: "PREINIT_ARRAY", 17: "GROUP", 18: "SYMTAB_SHNDX", 0x6FFFFFF6: "GNU_HASH",
    0x6FFFFFFD: "VERDEF", 0x6FFFFFFE: "VERNEED", 0x6FFFFFFF: "VERSYM",
}  # fmt: skip

Region = dict[str, Any]


def _hex(n: int) -> str:
    return f"0x{n:x}"


def _named(table: dict[int, str], n: int) -> str:
    return table.get(n) or _hex(n)


def _clip(off: int, size: int, fsize: int) -> tuple[int, int] | None:
    """The part of [off, off+size) inside the file, or None when empty."""
    if size <= 0 or off < 0 or off >= fsize:
        return None
    return off, min(off + size, fsize) - off


def _region(
    rid: str,
    kind: str,
    name: str,
    file: tuple[int, int] | None = None,
    mem: tuple[int, int] | None = None,
    perms: str | None = None,
    attrs: dict[str, str | int] | None = None,
) -> Region:
    return {
        "id": rid,
        "kind": kind,
        "name": name,
        "file": None if file is None else {"offset": file[0], "size": file[1]},
        "mem": None if mem is None else {"addr": _hex(mem[0]), "size": _hex(mem[1])},
        "perms": perms,
        "attrs": attrs or {},
    }


def _perms(flags: int) -> str:
    return ("R" if flags & 4 else "-") + ("W" if flags & 2 else "-") + ("X" if flags & 1 else "-")


class _Errors:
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


def _section_name(data: bytes, strtab: Shdr | None, sh: Shdr, errs: _Errors) -> str:
    if strtab is None or strtab.type == SHT_NOBITS:
        return ""
    end = min(strtab.offset + strtab.size, len(data))
    start = strtab.offset + sh.name
    if sh.name >= strtab.size or start >= end or strtab.offset >= len(data):
        errs.add(f"shdr:{sh.index}: sh_name points outside the section name table")
        return ""
    window = min(end, start + MAX_NAME + 1)  # bounded scan: a table with no NUL must not cost O(file size)
    stop = data.find(b"\0", start, window)
    if stop == -1:
        if window - start > MAX_NAME:
            errs.add(f"shdr:{sh.index}: section name is longer than {MAX_NAME} bytes and was cut")
        stop = min(window, start + MAX_NAME)
    return data[start:stop].decode("utf-8", "replace")


def _base(file_size: int, errors: list[str]) -> dict[str, Any]:
    return {
        "schema": SCHEMA,
        "format": None,
        "file_size": file_size,
        "errors": errors,
        "regions": [],
        "mappings": [],
    }


def _merge(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Merge half-open [start, end) intervals."""
    out: list[tuple[int, int]] = []
    for s, e in sorted(intervals):
        if out and s <= out[-1][1]:
            if e > out[-1][1]:
                out[-1] = (out[-1][0], e)
        else:
            out.append((s, e))
    return out


def _is_pe(data: bytes) -> bool:
    """Whether `data` is an MZ file whose `e_lfanew` (the 4 bytes at 0x3c) points at `PE\\0\\0` inside the file."""
    # [PE §MS-DOS Stub (Image Only)]: at offset 0x3c the image holds the file offset of the PE signature
    # [PE §Signature (Image Only)]: the signature is the four bytes `PE\0\0`
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    off = int.from_bytes(data[0x3C:0x40], "little")
    return data[off : off + 4] == b"PE\0\0"


def layout(data: bytes, schema: int | None = None) -> dict[str, Any]:
    """The layout model for `data`: `format-inspector/layout@1` for an ELF file (or what is not recognised) and
    `@2` for a PE file. `schema=1` or `2` picks the schema (an ELF file's `@2` model is its `@1` model with the new id;
    a PE file has no `@1` model and says so). Never raises on hostile input: problems go to `errors` / `limits`."""
    if schema not in (None, 1, 2):
        raise ValueError(f"schema must be 1 or 2, not {schema!r}")
    if _is_pe(data):
        if schema == 1:
            return _base(len(data), ["a PE file needs format-inspector/layout@2 (--schema 2)"])
        m = _base(len(data), ["PE layout is not read yet"])
        m.update({"schema": SCHEMA_2, "format": "pe"})
        return m
    m = _elf_layout(data)
    if schema == 2:
        m["schema"] = SCHEMA_2
    return m


def _elf_layout(data: bytes) -> dict[str, Any]:
    """The `@1` model of an ELF file; `@1`'s "not an ELF file" for anything else."""
    fsize = len(data)
    h = parse_header(data)
    if isinstance(h, str):
        return _base(fsize, [h])
    errs = _Errors()
    limits: list[dict[str, Any]] = []
    regions: list[Region] = []
    covered: list[tuple[int, int]] = []

    def cover(file: tuple[int, int] | None) -> None:
        if file is not None:
            covered.append((file[0], file[0] + file[1]))

    shdrs, sh_total, strndx, sh_errs = parse_shdrs(data, h)
    phdrs, ph_total, ph_errs = parse_phdrs(data, h, shdrs[0] if shdrs else None)
    for m in (*sh_errs, *ph_errs):
        errs.add(m)
    if sh_total > MAX_JSON_INT:
        errs.add("declared section count is larger than 2^53-1; clamped")
    sh_total = min(sh_total, MAX_JSON_INT)
    if ph_total > MAX_JSON_INT:
        errs.add("declared segment count is larger than 2^53-1; clamped")
    ph_total = min(ph_total, MAX_JSON_INT)

    loads = [p for p in phdrs if p.type == PT_LOAD and p.filesz > 0]

    def placed(f: tuple[int, int] | None) -> tuple[tuple[int, int] | None, dict[str, str | int]]:
        """Memory placement of a file range from the first PT_LOAD that holds all of it (item 10)."""
        if f is None:
            return None, {}
        for p in loads:
            if p.offset <= f[0] and f[0] + f[1] <= p.offset + p.filesz:
                addr = p.vaddr + (f[0] - p.offset)
                if addr < 0:  # odd or hostile p_vaddr: no address below zero
                    errs.add(f"phdr:{p.index}: a mapped header would sit below address 0")
                    return None, {}
                return (addr, f[1]), {"mem_via": f"phdr:{p.index}"}
        return None, {}

    # ELF header
    hdr_file = _clip(0, h.size, fsize)
    cover(hdr_file)
    mem, via = placed(hdr_file)
    regions.append(
        _region(
            "hdr", "ehdr", "ELF header", hdr_file, mem, attrs={"ehsize": _hex(h.ehsize), "flags": _hex(h.flags), **via}
        )
    )

    # header tables
    if ph_total:
        n = h.phentsize * ph_total
        f = _clip(h.phoff, n, fsize)
        if f is None and h.phentsize >= (56 if h.cls == 64 else 32):
            errs.add("e_phoff points outside the file")
        elif f is not None and h.phoff + n > fsize:
            errs.add("program header table is cut off by the end of the file")
        cover(f)
        mem, via = placed(f)
        regions.append(
            _region("phdr_table", "phdr_table", "Program header table", f, mem,
                    attrs={"phoff": _hex(h.phoff), "phentsize": _hex(h.phentsize), "phnum": _hex(ph_total), **via})
        )  # fmt: skip
        pt_phdr = next((p for p in phdrs if p.type == PT_PHDR), None)
        if mem is not None and pt_phdr is not None and pt_phdr.vaddr != mem[0]:
            errs.add(
                f"phdr:{pt_phdr.index}: PT_PHDR p_vaddr {_hex(pt_phdr.vaddr)} differs from the program header "
                f"table address {_hex(mem[0])} derived from {via['mem_via']}"
            )
    if sh_total or shdrs:
        count = max(sh_total, len(shdrs))
        n = h.shentsize * count
        f = _clip(h.shoff, n, fsize)
        if h.shoff >= fsize:
            errs.add("e_shoff points outside the file")
        elif h.shoff + n > fsize:
            errs.add("section header table is cut off by the end of the file")
        cover(f)
        mem, via = placed(f)
        regions.append(
            _region("shdr_table", "shdr_table", "Section header table", f, mem,
                    attrs={"shoff": _hex(h.shoff), "shentsize": _hex(h.shentsize), "shnum": _hex(count), **via})
        )  # fmt: skip

    space = 1 << h.cls

    # segments
    shown_segs: list[Phdr] = phdrs[:MAX_SEGMENT_REGIONS]
    for p in phdrs:
        cover(_clip(p.offset, p.filesz, fsize))
    for p in shown_segs:
        f = _clip(p.offset, p.filesz, fsize)
        if p.filesz > 0 and p.offset + p.filesz > fsize:
            errs.add(f"phdr:{p.index}: file range extends past end of file")
        mem = (p.vaddr, p.memsz) if (p.type == PT_LOAD or p.memsz > 0) else None
        if mem is not None and p.vaddr + p.memsz > space:
            errs.add(f"phdr:{p.index}: memory range passes the end of the {h.cls}-bit address space")
        regions.append(
            _region(f"phdr:{p.index}", "segment", _named(_PT, p.type), f, mem, _perms(p.flags),
                    {"index": p.index, "type": _named(_PT, p.type), "flags": _hex(p.flags),
                     "align": _hex(p.align), "paddr": _hex(p.paddr), "offset": _hex(p.offset),
                     "filesz": _hex(p.filesz)})
        )  # fmt: skip
        if p.type == PT_LOAD:
            if p.memsz < p.filesz:
                errs.add(f"phdr:{p.index}: p_memsz is smaller than p_filesz")
            if p.filesz > 0 and f is not None:
                for part, (a, b) in (
                    ("head", (p.offset - p.offset % PAGE_SIZE, p.offset)),
                    ("tail", (p.offset + p.filesz, -(-(p.offset + p.filesz) // PAGE_SIZE) * PAGE_SIZE)),
                ):
                    sl = _clip(a, b - a, fsize)
                    if sl is not None:
                        # head slack is always mapped; the loader zeroes the rest of a page past p_filesz
                        # when p_memsz > p_filesz, so tail slack is mapped as file bytes only when equal
                        mapped = part == "head" or p.memsz == p.filesz
                        addr = p.vaddr + (sl[0] - p.offset)
                        if mapped and addr < 0:  # p_vaddr smaller than the head slack: no address below zero
                            errs.add(f"slack:{p.index}:{part}: would map below address 0")
                            mapped = False
                        smem = (addr, sl[1]) if mapped else None
                        regions.append(
                            _region(f"slack:{p.index}:{part}", "page_slack", f"page slack ({part})", sl, smem,
                                    attrs={"segment": f"phdr:{p.index}", **({"mem_via": f"phdr:{p.index}"} if mapped else {})})
                        )  # fmt: skip
            if p.memsz > p.filesz:
                if p.vaddr + p.memsz > space:
                    errs.add(f"zero:{p.index}: memory range passes the end of the {h.cls}-bit address space")
                regions.append(
                    _region(f"zero:{p.index}", "zero_fill", "zero fill", None,
                            (p.vaddr + p.filesz, p.memsz - p.filesz), _perms(p.flags),
                            {"segment": f"phdr:{p.index}"})
                )  # fmt: skip
    if len(phdrs) < ph_total or len(shown_segs) < len(phdrs):
        limits.append({"what": "segments", "shown": len(shown_segs), "total": ph_total})

    # sections
    strtab = shdrs[strndx] if 0 < strndx < len(shdrs) else None  # SHN_UNDEF (0): no name table
    if shdrs and strtab is None and strndx != 0:
        errs.add("e_shstrndx does not name a section")
    shown_secs: list[Shdr] = shdrs[:MAX_SECTION_REGIONS]
    for s in shdrs:
        if s.type not in (SHT_NULL, SHT_NOBITS):
            cover(_clip(s.offset, s.size, fsize))
    sec_regions: dict[int, Region] = {}
    for s in shown_secs:
        has_file = s.type not in (SHT_NULL, SHT_NOBITS)
        f = _clip(s.offset, s.size, fsize) if has_file else None
        if has_file and s.size > 0 and s.offset + s.size > fsize:
            errs.add(f"shdr:{s.index}: file range extends past end of file")
        alloc = s.type != SHT_NULL and bool(s.flags & SHF_ALLOC)
        if alloc and s.addr + s.size > space:
            errs.add(f"shdr:{s.index}: memory range passes the end of the {h.cls}-bit address space")
        name = "" if s.type == SHT_NULL else _section_name(data, strtab, s, errs)
        r = _region(
            f"shdr:{s.index}", "section", name, f, (s.addr, s.size) if alloc else None,
            ("R" + ("W" if s.flags & SHF_WRITE else "-") + ("X" if s.flags & SHF_EXECINSTR else "-")) if alloc else None,
            {"index": s.index, "type": _named(_SHT, s.type), "flags": _hex(s.flags), "size": _hex(s.size),
             "link": _hex(s.link), "info": _hex(s.info), "addralign": _hex(s.addralign),
             "entsize": _hex(s.entsize), "offset": _hex(s.offset)},
        )  # fmt: skip
        sec_regions[s.index] = r
        regions.append(r)
    if len(shown_secs) < sh_total:
        limits.append({"what": "sections", "shown": len(shown_secs), "total": sh_total})

    # gaps and overlay
    merged = _merge(covered)
    last_end = merged[-1][1] if merged else 0
    gaps: list[tuple[int, int]] = []
    pos = 0
    for s0, e0 in merged:
        if s0 > pos:
            gaps.append((pos, s0 - pos))
        pos = max(pos, e0)
    for n, g in enumerate(gaps[:MAX_GAPS]):
        regions.append(_region(f"gap:{n}", "gap", "gap", g))
    if len(gaps) > MAX_GAPS:
        limits.append({"what": "gaps", "shown": MAX_GAPS, "total": len(gaps)})
    if last_end < fsize:
        regions.append(_region("range:overlay", "overlay", "overlay", (last_end, fsize - last_end)))

    # mappings (one per shown PT_LOAD)
    mappings: list[dict[str, Any]] = []
    for p in shown_segs:
        if p.type != PT_LOAD:
            continue
        f = _clip(p.offset, p.filesz, fsize)
        mappings.append(
            {
                "segment": f"phdr:{p.index}",
                "file": {"offset": f[0] if f else min(p.offset, fsize), "size": f[1] if f else 0},
                "mem": {"addr": _hex(p.vaddr), "size": _hex(p.memsz)},
                "zero_fill": _hex(max(p.memsz - p.filesz, 0)),
            }
        )

    def sort_key(r: Region) -> tuple[bool, int, int, str]:
        addr = int(r["mem"]["addr"], 16) if r["mem"] else 0
        return (r["file"] is None, r["file"]["offset"] if r["file"] else 0, addr, r["id"])

    regions.sort(key=sort_key)
    model = _model_header(h)
    model.update(
        {
            "file_size": fsize,
            "entry_region": _entry_region(h, shown_secs, shown_segs),
            "regions": regions,
            "mappings": mappings,
            "limits": limits,
            "errors": errs.result(),
        }
    )
    return model


def _model_header(h: Header) -> dict[str, Any]:
    m: dict[str, Any] = {
        "schema": SCHEMA,
        "parser": {"name": "format-inspector", "version": __version__},
        "format": "elf",
        "class": f"ELF{h.cls}",
        "endian": "little" if h.little else "big",
        "type": _named(_ET, h.type),
        "machine": _hex(h.machine),
        "entry": _hex(h.entry),
        "page_size": PAGE_SIZE,
    }
    if h.machine in _MACHINES:
        m["machine_name"] = _MACHINES[h.machine]
    return m


def _entry_region(h: Header, secs: list[Shdr], segs: list[Phdr]) -> str | None:
    """Smallest alloc section containing e_entry, else the first LOAD segment containing it."""
    if h.entry == 0:  # gABI: e_entry 0 means no entry point
        return None
    if h.type == ET_REL:  # relocatable: addresses are section-relative, e_entry means nothing
        return None
    e = h.entry
    best: Shdr | None = None
    for s in secs:
        if (
            s.type != SHT_NULL
            and s.flags & SHF_ALLOC
            and s.addr <= e < s.addr + s.size
            and (best is None or s.size < best.size)
        ):
            best = s
    if best is not None:
        return f"shdr:{best.index}"
    for p in segs:
        if p.type == PT_LOAD and p.vaddr <= e < p.vaddr + p.memsz:
            return f"phdr:{p.index}"
    return None
