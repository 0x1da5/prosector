"""Builds the `format-inspector/layout@1` model from ELF headers and the `@2` model from PE headers. Facts only;
pure function of the bytes."""

from __future__ import annotations

from typing import Any

from . import pe
from ._meta import MAX_NAME, MAX_SECTION_REGIONS, SCHEMA, SCHEMA_2, SCHEMA_3, __version__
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
MAX_GAPS = 500
MAX_JSON_INT = 2**53 - 1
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
    attrs: dict[str, Any] | None = None,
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


def _gaps_and_overlay(
    covered: list[tuple[int, int]], fsize: int, regions: list[Region], limits: list[dict[str, Any]]
) -> None:
    """Add a `gap` region for each run of bytes no covered range holds, and the `overlay` past the last one."""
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


def _sort_key(r: Region) -> tuple[bool, int, int, str]:
    """Regions by file offset, then address, then id; regions with no file range last."""
    addr = int(r["mem"]["addr"], 16) if r["mem"] else 0
    return (r["file"] is None, r["file"]["offset"] if r["file"] else 0, addr, r["id"])


_MACHO_MAGICS = (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")
# [loader.h MH_MAGIC, MH_CIGAM, MH_MAGIC_64, MH_CIGAM_64]
_SCHEMA_IDS = {1: SCHEMA, 2: SCHEMA_2, 3: SCHEMA_3}


def layout(data: bytes, schema: int | None = None) -> dict[str, Any]:
    """The layout model for `data`: `format-inspector/layout@1` for an ELF file (or what is not recognised), `@2` for
    a PE file and `@3` for a Mach-O file. `schema` = 1, 2 or 3 picks the schema: an ELF file's `@2` and `@3` models are
    its `@1` model with the new id, a PE file's `@3` model its `@2` model with the new id; a PE file has no `@1` model
    and a Mach-O file no `@1` or `@2` model, and each says so. Never raises on hostile input: problems go to
    `errors` / `limits`."""
    if schema not in (None, 1, 2, 3):
        raise ValueError(f"schema must be 1, 2 or 3, not {schema!r}")
    if data[:4] in _MACHO_MAGICS:
        if schema in (1, 2):
            m = _base(len(data), ["a Mach-O file needs format-inspector/layout@3 (--schema 3)"])
            m["schema"] = _SCHEMA_IDS[schema]
            return m
        m = _base(len(data), ["Mach-O reading lands in Task 2"])  # placeholder until the reader exists
        m.update({"schema": SCHEMA_3, "format": "macho"})
        return m
    if pe.is_pe(data):
        if schema == 1:
            return _base(len(data), ["a PE file needs format-inspector/layout@2 (--schema 2)"])
        m = _pe_layout(data)
        if schema == 3:
            m["schema"] = SCHEMA_3
        return m
    m = _elf_layout(data)
    if schema in (2, 3):
        m["schema"] = _SCHEMA_IDS[schema]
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

    _gaps_and_overlay(covered, fsize, regions, limits)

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

    regions.sort(key=_sort_key)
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


# [PE §Machine Types]
_PE_MACHINES = {0x14C: "i386", 0x8664: "AMD64", 0xAA64: "ARM64", 0x1C4: "ARMNT", 0xA641: "ARM64EC", 0xA64E: "ARM64X"}
# [PE §Windows Subsystem]
_PE_SUBSYSTEMS = {
    0: "UNKNOWN", 1: "NATIVE", 2: "WINDOWS_GUI", 3: "WINDOWS_CUI", 5: "OS2_CUI", 7: "POSIX_CUI",
    8: "NATIVE_WINDOWS", 9: "WINDOWS_CE_GUI", 10: "EFI_APPLICATION", 11: "EFI_BOOT_SERVICE_DRIVER",
    12: "EFI_RUNTIME_DRIVER", 13: "EFI_ROM", 14: "XBOX", 16: "WINDOWS_BOOT_APPLICATION",
}  # fmt: skip
# [PE §Section Flags]: IMAGE_SCN_<name>; bits 20-23 are the ALIGN_* field, named apart
_SCN = {
    0x8: "TYPE_NO_PAD", 0x20: "CNT_CODE", 0x40: "CNT_INITIALIZED_DATA", 0x80: "CNT_UNINITIALIZED_DATA",
    0x100: "LNK_OTHER", 0x200: "LNK_INFO", 0x800: "LNK_REMOVE", 0x1000: "LNK_COMDAT", 0x8000: "GPREL",
    0x20000: "MEM_PURGEABLE", 0x40000: "MEM_LOCKED", 0x80000: "MEM_PRELOAD", 0x1000000: "LNK_NRELOC_OVFL",
    0x2000000: "MEM_DISCARDABLE", 0x4000000: "MEM_NOT_CACHED", 0x8000000: "MEM_NOT_PAGED", 0x10000000: "MEM_SHARED",
    0x20000000: "MEM_EXECUTE", 0x40000000: "MEM_READ", 0x80000000: "MEM_WRITE",
}  # fmt: skip
_SCN_ALIGN = 0x00F00000
SCN_MEM_EXECUTE, SCN_MEM_READ, SCN_MEM_WRITE = 0x20000000, 0x40000000, 0x80000000
IMAGE_FILE_DLL = 0x2000  # [PE §Characteristics]
MAX_SECTIONS_LOADED = 96  # [PE §COFF File Header (Object and Image)]
_COFF_SHOULD_BE_ZERO = (
    "PointerToSymbolTable / NumberOfSymbols are not zero; the spec: they should be zero for an image because COFF "
    "debugging information is deprecated"
)


def _scn_names(chars: int) -> list[str]:
    """[PE §Section Flags]: the names of the set flags; ALIGN_<n>BYTES for the alignment field; leftover bits as hex."""
    names = [n for bit, n in _SCN.items() if chars & bit]
    a = (chars & _SCN_ALIGN) >> 20
    if 1 <= a <= 14:
        names.append(f"ALIGN_{1 << (a - 1)}BYTES")
    rest = chars & ~(sum(_SCN) | _SCN_ALIGN) & 0xFFFFFFFF
    if a == 15:
        rest |= _SCN_ALIGN
    if rest:
        names.append(_hex(rest))
    return names


def _scn_perms(chars: int) -> str:
    """[PE §Section Flags]: IMAGE_SCN_MEM_READ / MEM_WRITE / MEM_EXECUTE."""
    return (
        ("R" if chars & SCN_MEM_READ else "-")
        + ("W" if chars & SCN_MEM_WRITE else "-")
        + ("X" if chars & SCN_MEM_EXECUTE else "-")
    )


def _cstr(data: bytes, start: int, end: int) -> str:
    """The NUL-ended string at `start`, read no further than `end` nor MAX_NAME bytes, decoded with replacement."""
    end = min(end, len(data), start + MAX_NAME)
    if start < 0 or start >= end:
        return ""
    stop = data.find(b"\0", start, end)
    return data[start : end if stop == -1 else stop].decode("utf-8", "replace")


def _rich(data: bytes, start: int, end: int) -> tuple[int, int, int] | None:
    """Not in the PE Format spec: the bytes `Rich` and the 4-byte value after them inside the MS-DOS stub, and the
    start of the run they close (the 4 bytes `DanS` masked with that value), when present. Only the bytes are
    named; no rule is applied. Returns (start, end, value)."""
    at = data.rfind(b"Rich", start, end - 8 + 4)
    if at == -1:
        return None
    key = data[at + 4 : at + 8]
    masked = bytes(a ^ b for a, b in zip(b"DanS", key))
    begin = data.rfind(masked, start, at)
    return (at if begin == -1 else begin, at + 8, int.from_bytes(key, "little"))


def _pe_layout(data: bytes) -> dict[str, Any]:
    """The `@2` model of a PE image, mapped as Microsoft's "PE Format" states (each rule cites its section)."""
    fsize = len(data)
    h = pe.parse(data)
    if isinstance(h, str):
        m = _base(fsize, [h])
        m.update({"schema": SCHEMA_2, "format": "pe"})
        return m
    errs = _Errors()
    for n in h.notes:
        errs.add(n)
    limits: list[dict[str, Any]] = []
    regions: list[Region] = []
    mappings: list[dict[str, Any]] = []
    covered: list[tuple[int, int]] = []
    base = h.image_base
    space = 1 << (64 if h.plus else 32)
    soh = h.size_of_headers

    def headers_mem(f: tuple[int, int] | None) -> tuple[tuple[int, int] | None, dict[str, str | int]]:
        """[PE §Optional Header Windows-Specific Fields (Image Only)]: the headers map at ImageBase for
        SizeOfHeaders; a header region wholly inside them has that address."""
        if f is None or f[0] + f[1] > soh:
            return None, {}
        return (base + f[0], f[1]), {"mem_via": "headers"}

    def header_region(rid: str, kind: str, name: str, off: int, size: int, attrs: dict[str, str | int]) -> None:
        f = _clip(off, size, fsize)
        if f is not None:
            covered.append((f[0], f[0] + f[1]))
        mem, via = headers_mem(f)
        regions.append(_region(rid, kind, name, f, mem, attrs={**attrs, **via}))

    # [PE §MS-DOS Stub (Image Only)]: the MS-DOS header with e_lfanew at 0x3c, then the stub up to the signature
    header_region("dos_header", "dos_header", "MS-DOS header", 0, 0x40, {"e_lfanew": _hex(h.e_lfanew)})
    if h.e_lfanew > 0x40:
        rich = _rich(data, 0x40, h.e_lfanew)
        stub_end = h.e_lfanew if rich is None else rich[0]
        if stub_end > 0x40:
            header_region("dos_stub", "dos_stub", "MS-DOS stub", 0x40, stub_end - 0x40, {})
        if rich is not None:
            header_region(
                "rich_header",
                "rich_header",
                "Rich",
                rich[0],
                rich[1] - rich[0],
                {"key": _hex(rich[2]), "source": "not in Microsoft's PE Format specification"},
            )
            if rich[1] < h.e_lfanew:  # the stub goes on up to the signature
                header_region("dos_stub:1", "dos_stub", "MS-DOS stub", rich[1], h.e_lfanew - rich[1], {})
    # [PE §Signature (Image Only)], [PE §COFF File Header (Object and Image)], [PE §Optional Header (Image Only)]
    header_region(
        "pe_header", "pe_header", "PE header", h.e_lfanew, 4 + pe.COFF_SIZE + h.size_of_optional_header,
        {"machine": _hex(h.machine), "number_of_sections": _hex(h.number_of_sections),
         "characteristics": _hex(h.characteristics), "size_of_optional_header": _hex(h.size_of_optional_header),
         "magic": _hex(0x20B if h.plus else 0x10B), "address_of_entry_point": _hex(h.address_of_entry_point),
         "dll_characteristics": _hex(h.dll_characteristics),
         "number_of_rva_and_sizes": _hex(h.number_of_rva_and_sizes)},
    )  # fmt: skip
    # [PE §Section Table (Section Headers)]: 40 bytes a section, right after the optional header
    if h.number_of_sections:
        header_region(
            "section_table", "section_table", "Section table", h.table_off, pe.SECTION_SIZE * h.number_of_sections,
            {"number_of_sections": _hex(h.number_of_sections)},
        )  # fmt: skip

    # [PE §Optional Header Windows-Specific Fields (Image Only)]
    sa, fa = h.section_alignment, h.file_alignment
    if sa < fa:
        errs.add(f"SectionAlignment {_hex(sa)} is smaller than FileAlignment {_hex(fa)}; the spec: it must be greater "
                 "than or equal to FileAlignment")  # fmt: skip
    if fa & (fa - 1) or not 512 <= fa <= 0x10000:
        errs.add(f"FileAlignment {_hex(fa)}: the spec: it should be a power of 2 between 512 and 64 K, inclusive")
    if h.low_alignment and fa != sa:
        errs.add(f"SectionAlignment {_hex(sa)} is below the page size ({pe.PAGE_SIZE}) and FileAlignment {_hex(fa)} "
                 "differs; the spec: FileAlignment must match SectionAlignment")  # fmt: skip
    if sa and h.size_of_image % sa:
        errs.add(f"SizeOfImage {_hex(h.size_of_image)} is not a multiple of SectionAlignment (the spec: it must be)")
    table_end = h.table_off + pe.SECTION_SIZE * h.number_of_sections
    if soh < table_end:
        errs.add(f"SizeOfHeaders {_hex(soh)} is smaller than the MS-DOS stub, PE header and section headers "
                 f"({_hex(table_end)}) it is the size of")  # fmt: skip
    elif fa and soh % fa:
        errs.add(f"SizeOfHeaders {_hex(soh)} is not rounded up to a multiple of FileAlignment")
    if base + soh > space:
        errs.add(f"headers: memory range passes the end of the {64 if h.plus else 32}-bit address space")
    if h.number_of_sections > MAX_SECTIONS_LOADED:
        errs.add(f"NumberOfSections is {h.number_of_sections}; the spec: the Windows loader limits the number of "
                 "sections to 96")  # fmt: skip

    # the headers, mapped at ImageBase for SizeOfHeaders
    if soh:
        f = _clip(0, soh, fsize)
        if soh > fsize:
            errs.add("headers: SizeOfHeaders passes the end of the file")
        if f is not None:
            covered.append((0, f[1]))
        regions.append(_region("headers", "segment", "headers", f, (base, soh),
                               attrs={"size_of_headers": _hex(soh)}))  # fmt: skip
        mappings.append({"segment": "headers", "file": {"offset": 0, "size": f[1] if f else 0},
                         "mem": {"addr": _hex(base), "size": _hex(soh)}, "zero_fill": "0x0"})  # fmt: skip

    # [PE §COFF File Header (Object and Image)], [PE §COFF Symbol Table], [PE §COFF String Table]
    strtab: tuple[int, int] | None = None
    if h.pointer_to_symbol_table or h.number_of_symbols:
        errs.add(_COFF_SHOULD_BE_ZERO)
        start = h.pointer_to_symbol_table
        st = start + pe.SYMBOL_SIZE * h.number_of_symbols  # the string table and its 4-byte size counting itself
        st_size = int.from_bytes(data[st : st + 4], "little") if st + 4 <= fsize else 0
        if st + 4 <= fsize:
            strtab = (st, st + st_size)
        f = _clip(start, st + st_size - start, fsize)
        if st + max(st_size, 4) > fsize:
            errs.add("coff_symbols: the COFF symbol and string tables pass the end of the file")
        if f is not None:
            covered.append((f[0], f[0] + f[1]))
            regions.append(_region("coff_symbols", "coff_symbols", "COFF symbols", f, attrs={
                "pointer_to_symbol_table": _hex(h.pointer_to_symbol_table),
                "number_of_symbols": _hex(h.number_of_symbols)}))  # fmt: skip

    # [PE §Section Table (Section Headers)]: each section maps at ImageBase + VirtualAddress for VirtualSize; raw
    # data at PointerToRawData for SizeOfRawData; past SizeOfRawData the section is zero-filled
    prev: pe.Section | None = None
    for s in h.sections:
        sid = f"sec:{s.index}"
        name = s.name.split(b"\0", 1)[0]
        text = name.decode("utf-8", "replace")
        if name[:1] == b"/" and name[1:].isdigit():
            # "For longer names, this field contains a slash (/) that is followed by an ASCII representation of a
            # decimal number that is an offset into the string table. Executable images do not use a string table"
            if strtab is None:
                errs.add(f"{sid}: the name {text} is an offset into a COFF string table, and the file has none")
            else:
                text = _cstr(data, strtab[0] + int(name[1:]), strtab[1])
        perms = _scn_perms(s.characteristics)
        off = h.section_file_offset(s)
        raw = s.size_of_raw_data
        f = _clip(off, raw, fsize)
        if raw and off + raw > fsize:
            errs.add(f"{sid}: raw data passes the end of the file")
        if f is not None:
            covered.append((f[0], f[0] + f[1]))
        addr = base + s.virtual_address
        regions.append(
            _region(sid, "segment", text, f, (addr, s.mem_size), perms,
                    {"index": s.index, "characteristics": _hex(s.characteristics),
                     "characteristic_names": _scn_names(s.characteristics),
                     "virtual_size": _hex(s.virtual_size), "virtual_address": _hex(s.virtual_address),
                     "size_of_raw_data": _hex(raw), "pointer_to_raw_data": _hex(s.pointer_to_raw_data)})
        )  # fmt: skip
        mf = _clip(off, s.file_mapped, fsize)
        zero = max(s.mem_size - raw, 0)
        mappings.append({"segment": sid, "file": {"offset": mf[0] if mf else min(off, fsize), "size": mf[1] if mf else 0},
                         "mem": {"addr": _hex(addr), "size": _hex(s.mem_size)}, "zero_fill": _hex(zero)})  # fmt: skip
        if zero:
            regions.append(_region(f"zero:{s.index}", "zero_fill", "zero fill", None, (addr + raw, zero), perms,
                                   {"segment": sid}))  # fmt: skip
        # the spec's "must" rules, reported when broken; the section stays as written
        if s.virtual_size == 0:
            errs.add(f"{sid}: VirtualSize is 0; the spec gives no rule for this in an image; shown mapping "
                     "SizeOfRawData")  # fmt: skip
        if fa and s.pointer_to_raw_data % fa:
            errs.add(f"{sid}: PointerToRawData {_hex(s.pointer_to_raw_data)} is not a multiple of FileAlignment "
                     f"{_hex(fa)} (the spec: it must be)")  # fmt: skip
        if fa and raw % fa:
            errs.add(f"{sid}: SizeOfRawData {_hex(raw)} is not a multiple of FileAlignment {_hex(fa)} (the spec: it "
                     "must be)")  # fmt: skip
        if h.low_alignment and raw and s.pointer_to_raw_data != s.virtual_address:
            # [PE §Section Data]
            errs.add(f"{sid}: PointerToRawData {_hex(s.pointer_to_raw_data)} differs from its RVA "
                     f"{_hex(s.virtual_address)}; with SectionAlignment below the page size the spec puts section "
                     "data at its RVA, so the section is shown there")  # fmt: skip
        if sa and s.virtual_address % sa:
            errs.add(f"{sid}: VirtualAddress {_hex(s.virtual_address)} is not a multiple of SectionAlignment (the "
                     "spec: it must be)")  # fmt: skip
        if prev is not None:
            prev_end = prev.virtual_address + prev.mem_size
            if s.virtual_address < prev_end or (sa and s.virtual_address > -(-prev_end // sa) * sa):
                errs.add(f"{sid}: sections are not in ascending order and adjacent (the spec: they must be); "
                         f"{sid} starts at {_hex(s.virtual_address)}, sec:{prev.index} ends at {_hex(prev_end)}")  # fmt: skip
        if s.virtual_address + s.mem_size > 1 << 32:
            errs.add(f"{sid}: VirtualAddress + VirtualSize passes 2^32")
        if addr + s.mem_size > space:
            errs.add(f"{sid}: memory range passes the end of the {64 if h.plus else 32}-bit address space")
        if s.virtual_address + s.mem_size > h.size_of_image:
            errs.add(f"{sid}: the section passes SizeOfImage {_hex(h.size_of_image)}")
        prev = s
    # [PE §Section Data]: "Section data must appear in order of the RVA values for the corresponding sections"
    placed = sorted((s.virtual_address, s.index, h.section_file_offset(s)) for s in h.sections if s.size_of_raw_data)
    for (_, i0, o0), (_, i1, o1) in zip(placed, placed[1:]):
        if o1 < o0:
            errs.add(f"sec:{i1}: its data at file offset {_hex(o1)} comes before that of sec:{i0} at {_hex(o0)}; the "
                     "spec: \"Section data must appear in order of the RVA values for the corresponding sections\"")  # fmt: skip
    if h.number_of_sections > MAX_SECTION_REGIONS:
        limits.append({"what": "sections", "shown": len(h.sections), "total": h.number_of_sections})

    # [PE §Optional Header Data Directories (Image Only)]: each entry is (RVA, size); the Certificate Table's first
    # field "is a file pointer instead", and its certificates "are not loaded into memory"
    for i, (rva, size) in enumerate(h.directories):
        if rva == 0 and size == 0:
            continue
        dname = pe.DIRECTORY_NAMES[i]
        did = f"dir:{dname}"
        attrs: dict[str, str | int] = {"index": i, "size": _hex(size)}
        if i == len(pe.DIRECTORY_NAMES) - 1:
            errs.add(f"{did}: the spec: the Reserved entry must be zero")
        if i == pe.CERTIFICATE:
            f = _clip(rva, size, fsize)
            if f is None or rva + size > fsize:
                errs.add(f"{did}: the table passes the end of the file")
            regions.append(_region(did, "data_dir", dname, f, None, attrs={**attrs, "file_offset": _hex(rva)}))
            continue
        attrs["rva"] = _hex(rva)
        start = pe.rva_to_file(h, rva)
        f = None
        if start is None:
            errs.add(
                f"{did}: RVA {_hex(rva)} has no byte in the file: it is in no section's file data nor in the headers"
            )
        else:
            f = _clip(start, size, fsize)
            end = pe.rva_to_file(h, rva + size - 1) if size else start
            if end != start + max(size - 1, 0):
                errs.add(f"{did}: not all of its {_hex(size)} bytes are in the file data its first byte is in")
            hit = None if rva < soh else pe.section_of(h, rva)
            attrs["mem_via"] = "headers" if hit is None else f"sec:{hit.index}"
        if base + rva + size > space:
            errs.add(f"{did}: memory range passes the end of the {64 if h.plus else 32}-bit address space")
        regions.append(_region(did, "data_dir", dname, f, (base + rva, size), attrs=attrs))

    # gaps between what the headers name, and the overlay past the last of it (the data directories lie inside)
    _gaps_and_overlay(covered, fsize, regions, limits)
    regions.sort(key=_sort_key)

    entry = h.address_of_entry_point
    dll = bool(h.characteristics & IMAGE_FILE_DLL)
    entry_region: str | None = None
    # [PE §Optional Header Standard Fields (Image Only)]: AddressOfEntryPoint is relative to the image base; "For
    # program images, this is the starting address" (0 too: ImageBase); "An entry point is optional for DLLs. When no
    # entry point is present, this field must be zero."
    has_entry = bool(entry) or not dll
    if has_entry:
        # [PE §Optional Header Windows-Specific Fields (Image Only)]: the headers first, as `pe._piece` reads the bytes
        hit = None if entry < soh else pe.section_of(h, entry)
        entry_region = "headers" if entry < soh else f"sec:{hit.index}" if hit else None
        if base + entry >= space:
            errs.add(f"entry: memory range passes the end of the {64 if h.plus else 32}-bit address space")
    # [PE §The .idata Section], [PE §Delay-Load Import Tables (Image Only)], [PE §The .edata Section (Image Only)]
    budget = pe.Budget()  # one budget of table text for both tables
    imports = [{"dll": i.dll, "kind": i.kind, "iat": None if i.iat is None else _hex(base + i.iat),
                "entries": [{"name": n, "ordinal": o, "hint": t} for n, o, t in i.entries]}
               for i in pe.imports(data, h, errs.add, limits, budget)]  # fmt: skip
    exports = [{"ordinal": e.ordinal, "name": e.name, "rva": _hex(e.rva), "forwarder": e.forwarder}
               for e in pe.exports(data, h, errs.add, limits, budget)]  # fmt: skip
    return {
        "schema": SCHEMA_2,
        "parser": {"name": "format-inspector", "version": __version__},
        "format": "pe",
        "class": "PE32+" if h.plus else "PE32",
        "endian": "little",
        "type": "DLL" if h.characteristics & IMAGE_FILE_DLL else "EXE",
        "machine": _hex(h.machine),
        "machine_name": _PE_MACHINES.get(h.machine) or _hex(h.machine),
        "entry": _hex(base + entry if has_entry else 0),
        "entry_region": entry_region,
        "page_size": pe.PAGE_SIZE,
        "file_size": fsize,
        "pe": {
            "image_base": _hex(base),
            "section_alignment": sa,
            "file_alignment": fa,
            "subsystem": _named(_PE_SUBSYSTEMS, h.subsystem),
            "dll": bool(h.characteristics & IMAGE_FILE_DLL),
            "size_of_image": _hex(h.size_of_image),
            "size_of_headers": soh,
        },
        "regions": regions,
        "mappings": mappings,
        "imports": imports,
        "exports": exports,
        "limits": limits,
        "errors": errs.result(),
    }
