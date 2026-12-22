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


# --- import / export tables ([PE §The .idata Section], [PE §Delay-Load Import Tables (Image Only)],
# [PE §The .edata Section (Image Only)]) -------------------------------------------------------------------------

Imp = bytes | int  # an import by name (the name's bytes) or by ordinal (an int)


def _hint_names(at: int, names: list[bytes]) -> tuple[bytes, list[int]]:
    """[PE §Hint/Name Table]: a 2-byte hint, the NUL-ended name, a pad byte to an even boundary. The hint is the
    entry's position."""
    out, rvas = bytearray(), []
    for i, n in enumerate(names):
        rvas.append(at + len(out))
        out += struct.pack("<H", i) + n + b"\0"
        out += b"\0" * (len(out) % 2)
    return bytes(out), rvas


def _lookup(entries: list[Imp], name_rvas: list[int], plus: bool) -> bytes:
    """[PE §Import Lookup Table]: one 32/64-bit word an entry, ordinal flag in the top bit, a zero word to end."""
    w, flag = (8, 1 << 63) if plus else (4, 1 << 31)
    it = iter(name_rvas)
    words = [flag | e if isinstance(e, int) else next(it) for e in entries] + [0]
    return b"".join(v.to_bytes(w, "little") for v in words)


def import_blob(
    va: int,
    dlls: list[tuple[bytes, list[Imp]]],
    plus: bool = True,
    *,
    delay: bool = False,
    rva_based: bool = True,
    image_base: int = 0,
) -> bytes:
    """Section data at RVA `va` holding the directory table first ([PE §Import Directory Table], 20 bytes a DLL; or
    with `delay` [PE §The Delay-Load Directory Table], 32 bytes), a zero entry, then per DLL its lookup (name) table
    and address table, the hint/name entries and the DLL names. A delay table with `rva_based` False writes its
    address fields and its name-table entries by name as VAs (ImageBase + RVA) and leaves Attributes bit 0 clear
    [PE §Attributes]."""
    row = 32 if delay else 20
    w = 8 if plus else 4
    pos = row * (len(dlls) + 1)
    tables = []  # (lookup rva, address rva, size)
    for _, entries in dlls:
        size = w * (len(entries) + 1)
        tables.append((va + pos, va + pos + size))
        pos += 2 * size
    names = [e for _, entries in dlls for e in entries if isinstance(e, bytes)]
    hn, name_rvas = _hint_names(va + pos, names)
    pos += len(hn)
    dll_rvas = []
    tail = bytearray()
    for dll, _ in dlls:
        dll_rvas.append(va + pos + len(tail))
        tail += dll + b"\0"
    handle = va + pos + len(tail)
    tail += bytes(8)

    def a(rva: int) -> int:
        return rva if rva_based else image_base + rva

    out = bytearray()
    for (_, entries), (ilt, iat), name in zip(dlls, tables, dll_rvas):
        if delay:
            out += struct.pack("<8I", 1 if rva_based else 0, a(name), a(handle), a(iat), a(ilt), 0, 0, 0)
        else:
            out += struct.pack("<5I", ilt, 0, 0, name, iat)
    out += bytes(row)
    it = iter(name_rvas)
    for _, entries in dlls:
        mine = [a(next(it)) for e in entries if isinstance(e, bytes)]
        t = _lookup(entries, mine, plus)
        out += t + t
    return bytes(out + hn + tail)


def export_blob(va: int, base: int, eat: list[int | bytes], names: list[tuple[bytes, int]]) -> bytes:
    """Section data at RVA `va`: [PE §Export Directory Table] (40 bytes), the export address table (an int is an
    export RVA, bytes a forwarder string placed inside this blob, NUL included as given), the name pointer table,
    the ordinal table (16-bit unbiased indexes) and the names. The export directory's size is the blob's length."""
    n, m = len(eat), len(names)
    eat_at = 40
    npt_at = eat_at + 4 * n
    ot_at = npt_at + 4 * m
    pos = ot_at + 2 * m
    strings = bytearray()
    name_rvas = []
    for name, _ in names:
        name_rvas.append(va + pos + len(strings))
        strings += name + b"\0"
    eat_words = []
    for e in eat:
        if isinstance(e, int):
            eat_words.append(e)
        else:
            eat_words.append(va + pos + len(strings))
            strings += e
    out = struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, 0, base, n, m, va + eat_at, va + npt_at, va + ot_at)
    out += struct.pack(f"<{n}I", *eat_words) + struct.pack(f"<{m}I", *name_rvas)
    out += struct.pack(f"<{m}H", *(i for _, i in names))
    return out + bytes(strings)


def shared_name_exports(va: int, n: int, name: bytes, forward: bool = False) -> bytes:
    """Section data at RVA `va`: an export table of `n` rows whose name pointers (and, with `forward`, address entries) all point at one string."""
    eat_at, npt_at = 40, 40 + 4 * n
    ot_at = npt_at + 4 * n
    s_at = va + ot_at + 2 * n
    head = struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, 0, 1, n, n, va + eat_at, va + npt_at, va + ot_at)
    eat = struct.pack(f"<{n}I", *([s_at] * n)) if forward else struct.pack(f"<{n}I", *([0x1100] * n))
    return head + eat + struct.pack(f"<{n}I", *([s_at] * n)) + struct.pack(f"<{n}H", *range(n)) + name + b"\0"
