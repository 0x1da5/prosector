"""Bounds-checked PE32 / PE32+ header reading, as Microsoft's "PE Format" states it
(https://learn.microsoft.com/en-us/windows/win32/debug/pe-format, cited as [PE §<section heading>]).
Pure byte reading: every read is checked against the end of the data."""

from __future__ import annotations

import struct
from bisect import bisect_right
from collections.abc import Callable
from dataclasses import dataclass
from functools import cached_property
from heapq import heappop, heappush

from ._meta import MAX_NAME, MAX_SECTION_REGIONS

PAGE_SIZE = 4096  # [PE §Other Contents of the File]: "4 K for Intel x86"
COFF_SIZE = 20  # [PE §COFF File Header (Object and Image)]
SECTION_SIZE = 40  # [PE §Section Table (Section Headers)]: "a total of 40 bytes per entry"
SYMBOL_SIZE = 18  # [PE §COFF Symbol Table]: each record is 18 bytes
MAGIC_PE32, MAGIC_PE32_PLUS, MAGIC_ROM = 0x10B, 0x20B, 0x107  # [PE §Optional Header (Image Only)]
DIRECTORY_NAMES = (
    "export", "import", "resource", "exception", "certificate", "base_reloc", "debug", "architecture",
    "global_ptr", "tls", "load_config", "bound_import", "iat", "delay_import", "clr", "reserved",
)  # fmt: skip  # [PE §Optional Header Data Directories (Image Only)], in table order
EXPORT, IMPORT, CERTIFICATE, DELAY_IMPORT = 0, 1, 4, 13
MAX_DLLS, MAX_IMPORT_ENTRIES, MAX_EXPORTS = 512, 20_000, 20_000  # caps, each recorded in `limits`
MAX_TABLE_TEXT = (
    3 * 1024 * 1024
)  # characters of names and forwarders in all; the cut is in `limits`. A control character
# is 6 bytes of JSON (a \u escape), so this text is at most 18 MiB of JSON

# PE32 / PE32+ field offsets inside the optional header [PE §Optional Header Standard Fields (Image Only)],
# [PE §Optional Header Windows-Specific Fields (Image Only)]
# by PE32+: (size of the fixed fields, ImageBase offset, ImageBase format, NumberOfRvaAndSizes offset)
_OPT: dict[bool, tuple[int, int, str, int]] = {False: (96, 28, "<I", 92), True: (112, 24, "<Q", 108)}


@dataclass(frozen=True)
class Section:
    index: int
    name: bytes  # the 8 raw bytes of the Name field
    virtual_size: int
    virtual_address: int
    size_of_raw_data: int
    pointer_to_raw_data: int
    characteristics: int

    @property
    def mem_size(self) -> int:
        """Bytes the section takes in memory: VirtualSize, or SizeOfRawData when VirtualSize is 0 (the spec gives
        no rule for 0; the caller reports it)."""
        return self.virtual_size or self.size_of_raw_data

    @property
    def file_mapped(self) -> int:
        """Bytes of raw data that land in memory: at most VirtualSize [PE §Section Table (Section Headers)]:
        VirtualSize is "The total size of the section when loaded into memory"."""
        return min(self.size_of_raw_data, self.mem_size)


@dataclass(frozen=True)
class PeHeaders:
    file_size: int
    e_lfanew: int
    machine: int
    number_of_sections: int  # as declared
    pointer_to_symbol_table: int
    number_of_symbols: int
    size_of_optional_header: int
    characteristics: int
    plus: bool  # PE32+
    address_of_entry_point: int
    image_base: int
    section_alignment: int
    file_alignment: int
    size_of_image: int
    size_of_headers: int
    subsystem: int
    dll_characteristics: int
    number_of_rva_and_sizes: int
    directories: tuple[tuple[int, int], ...]  # (first field, size), at most 16
    sections: tuple[Section, ...]  # at most MAX_SECTION_REGIONS, cut at the end of the file
    notes: tuple[str, ...]  # what the header reading found broken but could read past

    @property
    def opt_off(self) -> int:
        return self.e_lfanew + 4 + COFF_SIZE

    @property
    def table_off(self) -> int:
        """[PE §Section Table (Section Headers)]: the table "immediately follows the optional header", located with
        SizeOfOptionalHeader."""
        return self.opt_off + self.size_of_optional_header

    @property
    def low_alignment(self) -> bool:
        """[PE §Section Data]: SectionAlignment below the architecture's page size."""
        return self.section_alignment < PAGE_SIZE

    @cached_property
    def owners(self) -> tuple[list[int], list[int]]:
        """RVA boundaries and, for the run from each one to the next, the index of the first section (in table order)
        whose memory range holds it, -1 for none: `section_of` in O(log n) on any number of overlapping sections."""
        spans = sorted(
            (s.virtual_address, s.virtual_address + s.mem_size, s.index) for s in self.sections if s.mem_size
        )
        points = sorted({p for a, b, _ in spans for p in (a, b)})
        heap: list[tuple[int, int]] = []
        owners: list[int] = []
        j = 0
        for p in points:
            while j < len(spans) and spans[j][0] <= p:
                heappush(heap, (spans[j][2], spans[j][1]))
                j += 1
            while heap and heap[0][1] <= p:
                heappop(heap)
            owners.append(heap[0][0] if heap else -1)
        return points, owners

    def section_file_offset(self, s: Section) -> int:
        """Where a section's data is in the file: PointerToRawData, as written. With low alignment [PE §Section Data]
        says it must equal the RVA; a file that breaks that is kept as written, and the layout says so."""
        return s.pointer_to_raw_data


def _u(data: bytes, off: int, fmt: str) -> int | None:
    if off < 0 or off + struct.calcsize(fmt) > len(data):
        return None
    return struct.unpack_from(fmt, data, off)[0]


def is_pe(data: bytes) -> bool:
    """Whether `data` is an MZ file whose `e_lfanew` (the 4 bytes at 0x3c) points at `PE\\0\\0` inside the file."""
    # [PE §MS-DOS Stub (Image Only)]: at offset 0x3c the image holds the file offset of the PE signature
    # [PE §Signature (Image Only)]: the signature is the four bytes `PE\0\0`
    e_lfanew = _u(data, 0x3C, "<I")
    return data[:2] == b"MZ" and e_lfanew is not None and data[e_lfanew : e_lfanew + 4] == b"PE\0\0"


def parse(data: bytes) -> PeHeaders | str:
    """The headers of a PE image, or why they cannot be read (a string)."""
    if not is_pe(data):
        return "not a PE file"
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    coff = e_lfanew + 4
    if coff + COFF_SIZE > len(data):
        return "the COFF file header is cut off by the end of the file"
    # [PE §COFF File Header (Object and Image)]
    machine, nsec, _, symptr, nsym, opt_size, chars = struct.unpack_from("<HHIIIHH", data, coff)
    opt = coff + COFF_SIZE
    # [PE §Optional Header (Image Only)]: the magic says PE32 (0x10b) or PE32+ (0x20b); [PE §Optional Header
    # Standard Fields (Image Only)]: "0x107 identifies it as a ROM image"
    magic = _u(data, opt, "<H")
    if magic is None:
        return "the optional header is cut off by the end of the file"
    if magic == MAGIC_ROM:
        return "optional header magic 0x107 (a ROM image) is not read"
    if magic not in (MAGIC_PE32, MAGIC_PE32_PLUS):
        return f"optional header magic 0x{magic:x} is neither PE32 (0x10b) nor PE32+ (0x20b)"
    plus = magic == MAGIC_PE32_PLUS
    fixed, base_off, base_fmt, n_rva_off = _OPT[plus]
    kind = "PE32+" if plus else "PE32"
    if opt_size < fixed:
        return f"SizeOfOptionalHeader 0x{opt_size:x} is smaller than the {kind} optional header's fixed fields (0x{fixed:x})"
    if opt + fixed > len(data):
        return "the optional header is cut off by the end of the file"
    notes: list[str] = []
    if opt + opt_size > len(data):
        notes.append(f"the optional header (SizeOfOptionalHeader 0x{opt_size:x}) passes the end of the file")
    # [PE §Optional Header Standard Fields (Image Only)], [PE §Optional Header Windows-Specific Fields (Image Only)]
    entry = struct.unpack_from("<I", data, opt + 16)[0]
    image_base = struct.unpack_from(base_fmt, data, opt + base_off)[0]
    sect_align, file_align = struct.unpack_from("<II", data, opt + 32)
    size_of_image, size_of_headers = struct.unpack_from("<II", data, opt + 56)
    subsystem, dll_chars = struct.unpack_from("<HH", data, opt + 68)
    n_rva = struct.unpack_from("<I", data, opt + n_rva_off)[0]

    # [PE §Optional Header Data Directories (Image Only)]: NumberOfRvaAndSizes entries of 8 bytes after the fixed
    # fields, inside SizeOfOptionalHeader; the spec names 16
    n_dirs = n_rva
    if n_rva > len(DIRECTORY_NAMES):
        notes.append(f"NumberOfRvaAndSizes {n_rva} is more than the 16 directories the spec names; 16 are read")
        n_dirs = len(DIRECTORY_NAMES)
    fit = (opt_size - fixed) // 8
    if n_dirs > fit:
        notes.append(f"NumberOfRvaAndSizes {n_rva} does not fit in SizeOfOptionalHeader 0x{opt_size:x}")
        n_dirs = fit
    dirs: list[tuple[int, int]] = []
    for i in range(n_dirs):
        at = opt + fixed + 8 * i
        if at + 8 > len(data):
            break
        dirs.append(struct.unpack_from("<II", data, at))

    table = opt + opt_size
    sections: list[Section] = []
    for i in range(min(nsec, MAX_SECTION_REGIONS)):
        at = table + SECTION_SIZE * i
        if at + SECTION_SIZE > len(data):
            break
        name, vsize, va, raw, ptr, _, _, _, _, schars = struct.unpack_from("<8sIIIIIIHHI", data, at)
        sections.append(Section(i, name, vsize, va, raw, ptr, schars))
    if nsec and table + SECTION_SIZE * nsec > len(data):
        notes.append("the section table is cut off by the end of the file")

    return PeHeaders(
        len(data), e_lfanew, machine, nsec, symptr, nsym, opt_size, chars, plus, entry, image_base, sect_align,
        file_align, size_of_image, size_of_headers, subsystem, dll_chars, n_rva, tuple(dirs), tuple(sections),
        tuple(notes),
    )  # fmt: skip


def section_of(h: PeHeaders, rva: int) -> Section | None:
    """The first section whose memory range holds `rva`."""
    points, owners = h.owners
    k = bisect_right(points, rva) - 1
    return h.sections[owners[k]] if k >= 0 and owners[k] >= 0 else None


def _piece(h: PeHeaders, rva: int) -> tuple[int | None, int] | None:
    """Where the image byte at `rva` comes from and how many bytes from there on come from the same place: (file
    offset, n), (None, n) for zero fill, or None where no byte is: unmapped or past the end of the file. The headers
    mapping first ([PE §Optional Header Windows-Specific Fields (Image Only)]: the headers are mapped at ImageBase
    for SizeOfHeaders), then the section holding it [PE §Section Table (Section Headers)]; past SizeOfRawData "the
    remainder of the section is zero-filled"."""
    if 0 <= rva < h.size_of_headers:
        return (rva, min(h.size_of_headers, h.file_size) - rva) if rva < h.file_size else None
    s = section_of(h, rva)
    if s is None:
        return None
    d = rva - s.virtual_address
    if d >= s.file_mapped:
        return None, s.mem_size - d
    off = h.section_file_offset(s) + d
    n = min(s.file_mapped - d, h.file_size - off)
    return (off, n) if n > 0 else None


def rva_to_file(h: PeHeaders, rva: int) -> int | None:
    """The file offset of the byte at `rva`; None when no file byte is there: unmapped, zero fill, or past the end
    of the file."""
    p = _piece(h, rva)
    return None if p is None else p[0]


def read(data: bytes, h: PeHeaders, rva: int, n: int) -> bytes:
    """Up to `n` bytes of the image as loaded, from `rva`: file bytes and zero fill, across sections adjacent in
    memory; shorter when a byte with no source comes first."""
    out = bytearray()
    while len(out) < n:
        p = _piece(h, rva + len(out))
        if p is None:
            break
        off, k = p[0], min(p[1], n - len(out))
        out += bytes(k) if off is None else data[off : off + k]
    return bytes(out)


Note = Callable[[str], None]
Limits = list[dict[str, str | int]]  # `limits[]` rows: {what, shown, total}
_CHUNK = 1 << 16  # bytes a read when a table is counted past its cap
_STOPPED = "{what}: count stopped after {n} bytes, as many as the file holds; its total is what was counted"


def _past_image(h: PeHeaders, rva: int, what: str, note: Note) -> None:
    """[PE §Optional Header Windows-Specific Fields (Image Only)]: SizeOfImage is the size of the image "as the image
    is loaded in memory": an RVA at or past it is outside the image."""
    if rva >= h.size_of_image:
        note(f"{what}: RVA 0x{rva:x} is past SizeOfImage 0x{h.size_of_image:x}")


def _string(data: bytes, h: PeHeaders, rva: int, what: str, note: Note, end: int | None = None) -> str | None:
    """The NUL-ended ASCII string at `rva` ([PE §Hint/Name Table], [PE §Export Name Table]: "null-terminated ASCII
    strings"), clipped to MAX_NAME and decoded with replacement; read no further than RVA `end` when given. None,
    with a note, when no byte is there."""
    _past_image(h, rva, what, note)
    limit = MAX_NAME + 1 if end is None else max(min(MAX_NAME + 1, end - rva), 0)
    b = read(data, h, rva, limit)
    if not b and limit:
        note(f"{what}: RVA 0x{rva:x} has no byte in the image")
        return None
    stop = b.find(b"\0")
    if stop == -1:
        if len(b) > MAX_NAME:
            note(f"{what}: longer than {MAX_NAME} bytes; cut")
        else:
            note(f"{what}: no NUL before its bytes end")
        stop = min(len(b), MAX_NAME)
    return b[:stop].decode("ascii", "replace")


class Budget:
    """The characters of table text still to be shown. [PE §Hint/Name Table], [PE §Export Name Pointer Table]: any
    number of pointers may name one string, so each row costs its text even when the bytes are shared."""

    def __init__(self, left: int = MAX_TABLE_TEXT) -> None:
        self.left = left

    def take(self, *texts: str | None) -> bool:
        """Spend the length of `texts`; False, spending nothing, when they do not fit."""
        n = sum(len(t) for t in texts if t)
        if n > self.left:
            self.left = 0
            return False
        self.left -= n
        return True


@dataclass(frozen=True)
class Import:
    dll: str
    kind: str  # "import" | "delay"
    iat: int | None  # RVA of the (delay) import address table; None when unknown
    entries: tuple[tuple[str | None, int | None, int | None], ...]  # (name, ordinal, hint)


@dataclass(frozen=True)
class Export:
    ordinal: int
    name: str | None
    rva: int
    forwarder: str | None


@dataclass(frozen=True)
class _Desc:
    """One DLL's row of either directory table, its address fields already as RVAs (None when unknown)."""

    kind: str
    what: str
    name: int | None
    lookup: int | None
    iat: int | None
    va_form: bool = False  # a delay-load row with RvaBased clear: its name table holds VAs too


def _rows(data: bytes, h: PeHeaders, rva: int, size: int, what: str, note: Note) -> tuple[list[bytes], int]:
    """The rows of a directory table up to its zero row ([PE §Import Directory Table]: "The last directory entry is
    empty (filled with null values)"; the delay-load table is "organized ... just as" it [PE §The Delay-Load
    Directory Table]): at most MAX_DLLS rows, and how many there are (counted on past the cap, reading no more bytes
    than the file holds: sections may map the same file bytes many times)."""
    rows: list[bytes] = []
    total, zero, per = 0, bytes(size), _CHUNK // size
    while True:
        if size * total >= len(data):
            note(_STOPPED.format(what=what, n=size * total))
            return rows, total
        b = read(data, h, rva + size * total, size * per)
        k = len(b) // size
        for j in range(k):
            row = b[size * j : size * (j + 1)]
            if row == zero:
                return rows, total
            if len(rows) < MAX_DLLS:
                rows.append(row)
            total += 1
        if k < per:
            note(f"{what}: no zero entry before its bytes end")
            return rows, total


def _descriptors(data: bytes, h: PeHeaders, note: Note) -> tuple[list[_Desc], int]:
    """The import directory's rows [PE §Import Directory Table] then the delay-load directory's [PE §The Delay-Load
    Directory Table]; MAX_DLLS of both together, and the total."""
    out: list[_Desc] = []
    total = 0
    dirs = dict(enumerate(h.directories))
    rva, _ = dirs.get(IMPORT, (0, 0))
    if rva:
        rows, n = _rows(data, h, rva, 20, "import directory", note)
        total += n
        for i, b in enumerate(rows):
            lookup, stamp, _, name, iat = struct.unpack_from("<5I", b)
            what = f"import {i}"
            if lookup == 0 and stamp == 0:
                # [PE §Import Address Table]: "The structure and content of the import address table are identical
                # to those of the import lookup table, until the file is bound"
                lookup = iat
            elif lookup == 0:
                note(f"{what}: Import Lookup Table RVA is 0 and the entry is bound (Time/Date Stamp not 0): the "
                     "import address table holds addresses, so no entry is read")  # fmt: skip
                lookup = None
            out.append(_Desc("import", what, name or None, lookup, iat or None))
    rva, _ = dirs.get(DELAY_IMPORT, (0, 0))
    if rva:
        rows, n = _rows(data, h, rva, 32, "delay-load directory", note)
        total += n
        for i, b in enumerate(rows[: max(MAX_DLLS - len(out), 0)]):
            attrs, name, _, iat, names = struct.unpack_from("<5I", b)
            what = f"delay {i}"
            # [PE §Attributes]: bit 0 is RvaBased; "All other bits are reserved and must be zero"
            if attrs & ~1:
                note(f"{what}: Attributes 0x{attrs:x}: the bits above bit 0 are reserved and must be zero")
            fields = {"Name": name, "Delay Import Address Table": iat, "Delay Import Name Table": names}
            if not attrs & 1:
                # "When the bit is clear, the descriptor is the earlier form in which those fields are virtual
                # addresses (pointers) rather than RVAs"
                for k, va in fields.items():
                    if va and va < h.image_base:
                        note(f"{what}: {k} 0x{va:x} is a VA (RvaBased clear) below ImageBase 0x{h.image_base:x}")
                    fields[k] = va - h.image_base if va >= h.image_base else 0
            n_, a_, t_ = fields.values()
            out.append(_Desc("delay", what, n_ or None, t_ or None, a_ or None, not attrs & 1))
    return out, total


def _lookup_word(h: PeHeaders, v: int, what: str, note: Note) -> tuple[bool, int]:
    """[PE §Import Lookup Table]: (by ordinal, the ordinal or the Hint/Name Table RVA) of one entry."""
    top = 63 if h.plus else 31
    if v >> top & 1:
        if v & ((1 << top) - 1) & ~0xFFFF:
            note(f"{what}: bits {top - 1}-15 must be 0 in an import by ordinal")
        return True, v & 0xFFFF
    if h.plus and v >> 31:
        note(f"{what}: bits 62-31 must be zero in an import by name")
    return False, v & 0x7FFFFFFF


def _va_word(h: PeHeaders, v: int, what: str, note: Note) -> tuple[bool, int | None]:
    """One Delay Import Name Table entry of a row with RvaBased clear. A reading, labelled as such: [PE §Attributes]
    says that form's fields "are virtual addresses (pointers) rather than RVAs" and gives the name table's access
    as `pINT->u1.AddressOfData->Name[0]`, a pointer; so an entry by name is a VA, read as VA - ImageBase (None below
    ImageBase). An entry by ordinal is as in [PE §Import Lookup Table]."""
    top = 63 if h.plus else 31
    if v >> top & 1:
        return _lookup_word(h, v, what, note)
    if v < h.image_base:
        note(f"{what}: 0x{v:x} is a VA (RvaBased clear) below ImageBase 0x{h.image_base:x}")
        return False, None
    return False, v - h.image_base


def _count_words(data: bytes, h: PeHeaders, starts: list[int], w: int, note: Note) -> dict[int, int]:
    """For each start RVA, the number of w-byte words before the first zero one ([PE §Import Lookup Table]: "The last
    entry is set to zero (NULL)") or before the bytes end. Counted from the highest start down, each stopping at the
    start above it in the same alignment class, so shared tables are read once, not once a DLL. Reads no more bytes in
    all than the file holds (sections may map the same file bytes many times); past that a count stops."""
    out: dict[int, int] = {}
    above: dict[int, int] = {}
    budget = len(data)
    for x in sorted(set(starts), reverse=True):
        y = above.get(x % w)
        n, r = 0, x
        while True:
            if y is not None and r >= y:
                n += out[y]
                break
            if budget <= 0:
                note(_STOPPED.format(what="import lookup tables", n=len(data)))
                break
            want = min(_CHUNK, budget) // w * w or w
            want = want if y is None else min(want, y - r)
            b = read(data, h, r, want)
            k = len(b) // w
            words = memoryview(b[: k * w]).cast("Q" if w == 8 else "I").tolist()
            if 0 in words:
                n += words.index(0)
                budget -= w * (words.index(0) + 1)
                break
            n += k
            budget -= max(len(b), w)
            if len(b) < want:
                break
            r += want
        out[x] = n
        above[x % w] = x
    return out


def imports(data: bytes, h: PeHeaders, note: Note, limits: Limits, budget: Budget | None = None) -> list[Import]:
    """The import tables by DLL [PE §The .idata Section] and the delay-load ones [PE §Delay-Load Import Tables (Image
    Only)]. Caps: MAX_DLLS DLLs and MAX_IMPORT_ENTRIES entries in all, each recorded in `limits` with its total; and the
    `budget` of text, past which no row is added (`table_text`, with the entries counted on)."""
    budget = budget or Budget()
    descs, n_dlls = _descriptors(data, h, note)
    if n_dlls > len(descs):
        limits.append({"what": "import_dlls", "shown": len(descs), "total": n_dlls})
    w = 8 if h.plus else 4
    out: list[Import] = []
    shown = 0
    rest: list[int] = []  # where counting goes on past the cap
    spent = False  # the text budget ran out: no row from here on
    for d in descs:
        dll = "" if d.name is None else _string(data, h, d.name, f"{d.what}: Name", note) or ""
        if d.name is None and d.kind == "import":
            note(f"{d.what}: Name RVA is 0")
        fits = not spent and budget.take(dll)
        spent = not fits
        entries: list[tuple[str | None, int | None, int | None]] = []
        r = d.lookup
        while r is not None:
            if shown == MAX_IMPORT_ENTRIES or spent:
                rest.append(r)
                break
            b = read(data, h, r, w)
            if len(b) < w:
                note(f"{d.what}: the lookup table has no zero entry before its bytes end")
                break
            v = int.from_bytes(b, "little")
            if v == 0:
                break
            what = f"{d.what}: entry {len(entries)}"
            by_ordinal, x = _lookup_word(h, v, what, note) if not d.va_form else _va_word(h, v, what, note)
            if by_ordinal:
                entries.append((None, x, None))
            elif x is None:
                entries.append((None, None, None))
            else:
                # [PE §Hint/Name Table]: a 2-byte Hint, then the Name
                hint = read(data, h, x, 2)
                if len(hint) < 2:
                    _past_image(h, x, what, note)
                    note(f"{what}: Hint/Name RVA 0x{x:x} has no byte in the image")
                    entries.append((None, None, None))
                else:
                    name = _string(data, h, x + 2, what, note)
                    if not budget.take(name):
                        spent = True
                        rest.append(r)
                        break
                    entries.append((name, None, int.from_bytes(hint, "little")))
            shown += 1
            r += w
        if fits:
            out.append(Import(dll, d.kind, d.iat, tuple(entries)))
    if rest:
        counts = _count_words(data, h, rest, w, note)
        what = "table_text" if spent else "import_entries"
        limits.append({"what": what, "shown": shown, "total": shown + sum(counts[x] for x in rest)})
    return out


def exports(data: bytes, h: PeHeaders, note: Note, limits: Limits, budget: Budget | None = None) -> list[Export]:
    """The export table by ordinal [PE §The .edata Section (Image Only)]: one row an address table entry, one more
    for each further name it has. Caps: MAX_EXPORTS rows, recorded in `limits` with the total, and the `budget` of text (`table_text`)."""
    budget = budget or Budget()
    dirs = dict(enumerate(h.directories))
    lo, size = dirs.get(EXPORT, (0, 0))
    if not lo:
        return []
    # [PE §Export Directory Table]
    b = read(data, h, lo, 40)
    if len(b) < 40:
        note(f"export directory: RVA 0x{lo:x} has no 40 bytes in the image")
        return []
    flags, _, _, _, _, base, n_eat, n_names, eat, npt, ot = struct.unpack("<IIHHIIIIIII", b)
    if flags:
        note(f"export directory: Export Flags 0x{flags:x}: reserved, must be 0")
    # [PE §Export Name Pointer Table], [PE §Export Ordinal Table]: parallel arrays, by position
    names: dict[int, list[str]] = {}
    shown_names = min(n_names, MAX_EXPORTS)
    if n_names > MAX_EXPORTS:
        limits.append({"what": "export_names", "shown": MAX_EXPORTS, "total": n_names})
    ptrs = read(data, h, npt, 4 * shown_names)
    ords = read(data, h, ot, 2 * shown_names)
    if len(ptrs) < 4 * shown_names:
        note(f"export name pointer table: {len(ptrs) // 4} of {n_names} entries have bytes in the image")
    if len(ords) < 2 * shown_names:
        note(f"export ordinal table: {len(ords) // 2} of {n_names} entries have bytes in the image")
    for i in range(min(len(ptrs) // 4, len(ords) // 2)):
        (p,) = struct.unpack_from("<I", ptrs, 4 * i)
        (o,) = struct.unpack_from("<H", ords, 2 * i)
        if o >= n_eat:
            note(f"export name {i}: ordinal table entry {o} is not an index into the export address table ({n_eat} "
                 "entries)")  # fmt: skip
            continue
        name = _string(data, h, p, f"export name {i}", note)
        if name is not None:
            names.setdefault(o, []).append(name)
    total = n_eat + sum(len(v) - 1 for v in names.values())
    out: list[Export] = []
    for i in range(min(n_eat, MAX_EXPORTS)):
        e = read(data, h, eat + 4 * i, 4)
        if len(e) < 4:
            note(f"Export Address Table: entry {i} at RVA 0x{eat + 4 * i:x} has no byte in the image")
            return out
        v = int.from_bytes(e, "little")
        fwd = None
        # [PE §Export Address Table]: an address inside the export directory's range is a forwarder RVA, a
        # "null-terminated ASCII string ... within the range that is given by the export table data directory entry"
        if lo <= v < lo + size:
            fwd = _string(data, h, v, f"export {i}: forwarder", note, end=lo + size)
            fwd = "" if fwd is None else fwd
        # [PE §Export Ordinal Table]: "biased_ordinal = ordinal + OrdinalBase"
        for name in names.get(i) or [None]:
            if len(out) == MAX_EXPORTS:
                limits.append({"what": "exports", "shown": len(out), "total": total})
                return out
            if not budget.take(name, fwd):
                limits.append({"what": "table_text", "shown": len(out), "total": total})
                return out
            out.append(Export(base + i, name, v, fwd))
    if total > len(out) and n_eat > MAX_EXPORTS:
        limits.append({"what": "exports", "shown": len(out), "total": total})
    return out
