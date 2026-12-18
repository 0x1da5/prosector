"""Test helper: builds PE32 / PE32+ bytes with struct, laid out as Microsoft's "PE Format" states. Nothing here is
committed as a binary.

Layout: [MS-DOS header (0x40)][stub up to e_lfanew][PE\\0\\0][COFF header][optional header][section table]
[section raw data, each at its PointerToRawData][extra bytes placed at chosen offsets][overlay].
"""

from __future__ import annotations

import struct
from typing import Any

COFF_SIZE = 20
SECTION_SIZE = 40
OPT_FIXED = {False: 96, True: 112}  # [PE §Optional Header (Image Only)]: PE32 / PE32+ before the data directories

SCN_CODE, SCN_IDATA, SCN_UDATA = 0x20, 0x40, 0x80
SCN_X, SCN_R, SCN_W = 0x20000000, 0x40000000, 0x80000000
TEXT = SCN_CODE | SCN_X | SCN_R
DATA = SCN_IDATA | SCN_R | SCN_W
RDATA = SCN_IDATA | SCN_R


def align(n: int, a: int) -> int:
    return -(-n // a) * a if a else n


def build(
    *,
    plus: bool = True,
    machine: int = 0x8664,
    sections: list[dict[str, Any]] | None = None,
    dirs: dict[int, tuple[int, int]] | None = None,
    section_alignment: int = 0x1000,
    file_alignment: int = 0x200,
    image_base: int | None = None,
    entry: int = 0,
    characteristics: int = 0x22,
    subsystem: int = 3,
    e_lfanew: int = 0x80,
    stub: bytes = b"",
    size_of_headers: int | None = None,
    size_of_image: int | None = None,
    number_of_sections: int | None = None,
    size_of_optional_header: int | None = None,
    magic: int | None = None,
    n_rva: int = 16,
    symbols: tuple[int, int] = (0, 0),
    extra: list[tuple[int, bytes]] | None = None,
    overlay: bytes = b"",
    low_align_ptrs: bool = False,
) -> bytes:
    """Sections: dicts with name (bytes, ≤ 8), data (bytes), and optionally vsize, va, raw_size, raw_ptr, chars.
    Defaults place each section after the previous one, aligned (VirtualAddress to SectionAlignment,
    PointerToRawData to FileAlignment; with `low_align_ptrs`, PointerToRawData = VirtualAddress)."""
    secs = sections if sections is not None else [{"name": b".text", "data": b"\xc3" * 16, "chars": TEXT}]
    nsec = len(secs) if number_of_sections is None else number_of_sections
    opt_size = OPT_FIXED[plus] + 8 * n_rva if size_of_optional_header is None else size_of_optional_header
    opt_off = e_lfanew + 4 + COFF_SIZE
    table_off = opt_off + opt_size
    hdr_end = table_off + SECTION_SIZE * len(secs)
    soh = align(hdr_end, file_alignment) if size_of_headers is None else size_of_headers

    rows: list[tuple[bytes, int, int, int, int, int, bytes]] = []
    va = align(max(soh, 1), section_alignment)
    ptr = align(soh, file_alignment)
    for s in secs:
        data = s.get("data", b"")
        raw = s.get("raw_size", align(len(data), file_alignment))
        vsize = s.get("vsize", len(data))
        sva = s.get("va", va)
        sptr = s.get("raw_ptr", sva if low_align_ptrs else (ptr if raw else 0))
        rows.append((s["name"], vsize, sva, raw, sptr, s.get("chars", RDATA), data))
        va = align(sva + max(vsize, raw), section_alignment)
        if raw and "raw_ptr" not in s:
            ptr = align(sptr + raw, file_alignment)
    soi = align(va, section_alignment) if size_of_image is None else size_of_image
    base = (0x140000000 if plus else 0x400000) if image_base is None else image_base

    out = bytearray(max(min(soh, 1 << 20), hdr_end))  # a hostile SizeOfHeaders must not cost 4 GiB here
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, e_lfanew)
    out[0x40 : 0x40 + len(stub)] = stub

    def put(off: int, b: bytes) -> None:
        if off + len(b) > len(out):
            out.extend(bytes(off + len(b) - len(out)))
        out[off : off + len(b)] = b

    put(e_lfanew, b"PE\0\0")
    put(e_lfanew + 4, struct.pack("<HHIIIHH", machine, nsec, 0, symbols[0], symbols[1], opt_size, characteristics))
    m = (0x20B if plus else 0x10B) if magic is None else magic
    opt = bytearray(OPT_FIXED[plus] + 8 * n_rva)
    struct.pack_into("<HBBIIII", opt, 0, m, 14, 0, 0, 0, 0, entry)
    if plus:
        struct.pack_into("<Q", opt, 24, base)
    else:
        struct.pack_into("<I", opt, 28, base)
    struct.pack_into("<II", opt, 32, section_alignment, file_alignment)
    struct.pack_into("<II", opt, 56, soi, soh)
    struct.pack_into("<H", opt, 68, subsystem)
    struct.pack_into("<I", opt, 108 if plus else 92, n_rva)
    for i, (rva, size) in (dirs or {}).items():
        struct.pack_into("<II", opt, OPT_FIXED[plus] + 8 * i, rva, size)
    put(opt_off, bytes(opt[:opt_size]))
    for i, (name, vsize, sva, raw, sptr, chars, _) in enumerate(rows):
        put(table_off + SECTION_SIZE * i, struct.pack("<8sIIIIIIHHI", name, vsize, sva, raw, sptr, 0, 0, 0, 0, chars))
    for _, _, _, raw, sptr, _, data in rows:
        if raw and data:
            put(sptr, data.ljust(raw, b"\0")[:raw])
    for off, b in extra or []:
        put(off, b)
    return bytes(out) + overlay


def section_table_offset(data: bytes) -> int:
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    opt_size = struct.unpack_from("<H", data, e_lfanew + 4 + 16)[0]
    return e_lfanew + 4 + COFF_SIZE + opt_size
