"""Universal ("fat") files and their `format-inspector/layout@3` container model, as Apple's headers state them:
mach-o/fat.h, and cctools' mach-o/fat.h for FAT_MAGIC_64 / struct fat_arch_64, which it calls "a work in progress"
and which is read the same way (cited as [fat.h ...] and [fat-cctools.h ...]). Each member is read by `macho`."""

from __future__ import annotations

import struct
from typing import Any

from . import macho
from ._meta import SCHEMA_3, __version__
from ._model import MAX_JSON_INT, Errors, Region, clip, gaps_and_overlay, hexs, region, sort_key
from .pe import Budget

MAX_SLICES = 16  # members read; the rest counted in `limits`

FAT_MAGIC, FAT_CIGAM = 0xCAFEBABE, 0xBEBAFECA  # [fat.h FAT_MAGIC, FAT_CIGAM]
FAT_MAGIC_64, FAT_CIGAM_64 = 0xCAFEBABF, 0xBFBAFECA  # [fat-cctools.h FAT_MAGIC_64, FAT_CIGAM_64]
_HEADER = 8  # [fat.h struct fat_header]: magic, nfat_arch
# [fat.h struct fat_arch]: cputype, cpusubtype, offset, size, align; [fat-cctools.h struct fat_arch_64]: the same
# with 64-bit offset and size, then reserved. "always written and read ... in big-endian order" [fat.h]
_ARCH = {FAT_MAGIC: (">IIIII", 20), FAT_MAGIC_64: (">IIQQI", 32)}
_FAT = tuple(m.to_bytes(4, "big") for m in (FAT_MAGIC, FAT_MAGIC_64))
_SWAPPED = tuple(m.to_bytes(4, "big") for m in (FAT_CIGAM, FAT_CIGAM_64))


def is_fat(data: bytes) -> bool:
    """Starts with FAT_MAGIC or FAT_MAGIC_64, read big-endian [fat.h struct fat_header]."""
    return data[:4] in _FAT


def not_fat(data: bytes) -> str | None:
    """Why a file that starts like a universal file is not read as one, or None when it is one. [fat.h]: the
    structures are "always ... big-endian", so FAT_CIGAM / FAT_CIGAM_64 are not universal files. Ruling 2 (from
    [fat.h struct fat_arch] "file offset to this object file"): 0xcafebabe also starts a Java class file, so a file
    is universal only when its arch table fits in the file and one of the first MAX_SLICES members (those read) holds
    a Mach-O magic in its first 4 bytes; a table of
    no entries holds no member to check and is a container with an error."""
    if data[:4] in _SWAPPED:
        return f"starts with 0x{data[:4].hex()}, a universal magic in the other byte order; fat.h: always big-endian"
    if not is_fat(data):
        return None
    magic = int.from_bytes(data[:4], "big")
    like = "as universal files and Java class files do" if magic == FAT_MAGIC else "as 64-bit universal files do"
    if len(data) < _HEADER:
        return f"starts with 0x{magic:x}, {like}; the universal header is cut off by the end of the file"
    n = int.from_bytes(data[4:8], "big")
    if _HEADER + n * _ARCH[magic][1] > len(data):
        return f"starts with 0x{magic:x}, {like}; its table of 0x{n:x} entries does not fit in the file"
    if n and not any(a[3] >= 4 and data[a[2] : a[2] + 4] in macho.MAGICS for a in _entries(data, magic, n)):
        return f"starts with 0x{magic:x}, {like}; no member holds a Mach-O header"
    return None


def _entries(data: bytes, magic: int, n: int) -> list[tuple[int, int, int, int, int]]:
    """The first MAX_SLICES arch entries: (cputype, cpusubtype, offset, size, align); the table fits (checked)."""
    fmt, size = _ARCH[magic]
    return [struct.unpack_from(fmt, data, _HEADER + i * size) for i in range(min(n, MAX_SLICES))]


def layout_fat(data: bytes) -> dict[str, Any]:
    """The `@3` container model of a universal file (`not_fat(data)` is None): its header, arch table, members and
    the padding between them, and `slices`, each member's own thin model (offsets from its first byte, Ruling 8)
    or null and the reason. One table-text budget for the whole file, shared by every member."""
    fsize = len(data)
    magic = int.from_bytes(data[:4], "big")
    n = int.from_bytes(data[4:8], "big")
    esize = _ARCH[magic][1]
    table_end = _HEADER + n * esize
    errs = Errors()
    limits: list[dict[str, Any]] = []
    regions: list[Region] = [region("fat_header", "fat_header", "Universal header", (0, _HEADER),
                                    attrs={"magic": hexs(magic), "nfat_arch": hexs(n)})]  # fmt: skip
    covered = [(0, table_end)]
    if n:
        regions.append(region("fat_arch_table", "fat_arch_table", "Arch table", (_HEADER, n * esize),
                              attrs={"entries": hexs(n), "entry_size": hexs(esize)}))  # fmt: skip
    else:
        errs.add("the universal header lists no members")
    if n > MAX_SLICES:
        limits.append({"what": "slices", "shown": MAX_SLICES, "total": n})
    budget = Budget()
    slices: list[dict[str, Any]] = []
    spans: list[tuple[int, int, int]] = []  # (index, start, end) of each member's bytes in the file
    for i, (cpu, sub, off, size, align) in enumerate(_entries(data, magic, n)):
        name = f"slice {i}"
        # [fat.h struct fat_arch] align: "alignment as a power of 2"
        if off and (align >= 64 or off % (1 << align)):
            errs.add(f"{name}: offset 0x{off:x} is not a multiple of 2^{align}")
        f = clip(off, size, fsize)
        layout: dict[str, Any] | None = None
        if size == 0:
            reason = "the member is empty"
        elif f is None:
            errs.add(f"{name}: offset 0x{off:x} is past the end of the file")
            reason = "the member starts past the end of the file"
        else:
            if off + size > fsize:
                errs.add(f"{name}: 0x{size:x} bytes from 0x{off:x} pass the end of the file")
            if f[0] < table_end:
                errs.add(f"{name} overlaps the universal header and its arch table")
            for j, s, e in spans:
                if f[0] < e and s < f[0] + f[1]:
                    errs.add(f"{name} overlaps slice {j}")
            spans.append((i, f[0], f[0] + f[1]))
            covered.append((f[0], f[0] + f[1]))
            regions.append(region(f"slice:{i}", "slice", macho.arch_name(cpu, sub), f,
                                  attrs={"index": i, "cputype": hexs(cpu), "cpusubtype": hexs(sub),
                                         "align": hexs(align)}))  # fmt: skip
            member = data[f[0] : f[0] + f[1]]
            if is_fat(member):
                reason = f"the member starts with a universal magic (0x{member[:4].hex()}); not read"  # Ruling R
            elif not macho.is_macho(member):
                reason = "the member does not start with a Mach-O header"
            else:
                hcpu, hsub = macho.header_cpu(member) or (cpu, sub)
                # [fat.h struct fat_arch] cputype/cpusubtype, [loader.h struct mach_header] cputype/cpusubtype: the
                # same machine; [machine.h CPU_SUBTYPE_MASK] "mask for feature flags": those bits not compared
                if hcpu != cpu or (hsub ^ sub) & ~macho.CPU_SUBTYPE_MASK & 0xFFFFFFFF:
                    errs.add(f"{name}: the universal table says cputype 0x{cpu:x}/cpusubtype 0x{sub:x}; the member's "
                             f"header says 0x{hcpu:x}/0x{hsub:x}")  # fmt: skip
                layout, reason = macho.layout_thin(member, budget), None
        for field, v in (("offset", off), ("size", size)):
            if v > MAX_JSON_INT:
                errs.add(f"{name}: {field} 0x{v:x} is larger than 2^53-1; clamped")
        slices.append({"index": i, "cputype": macho.cpu_type_name(cpu), "cpusubtype": macho.cpu_subtype_name(cpu, sub),
                       "offset": min(off, MAX_JSON_INT), "size": min(size, MAX_JSON_INT), "align": align,
                       "layout": layout, "reason": reason})  # fmt: skip

    # [fat.h]: "The padded bytes in the file to place each member on it's specific alignment": what no structure or
    # member holds, up to the last member, is padding; past it, overlay
    gaps_and_overlay(covered, fsize, regions, limits)
    for r in regions:
        if r["kind"] == "gap":
            r.update(id=r["id"].replace("gap:", "fat_padding:"), kind="fat_padding", name="padding")
    regions.sort(key=sort_key)
    return {
        "schema": SCHEMA_3,
        "parser": {"name": "format-inspector", "version": __version__},
        "format": "macho-fat",
        "class": "FAT64" if magic == FAT_MAGIC_64 else "FAT32",
        "endian": "big",
        "file_size": fsize,
        "regions": regions,
        "mappings": [],
        "limits": limits,
        "errors": errs.result(),
        "slices": slices,
    }
