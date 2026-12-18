"""Bounds-checked PE32 / PE32+ header reading, as Microsoft's "PE Format" states it
(https://learn.microsoft.com/en-us/windows/win32/debug/pe-format, cited as [PE §<section heading>]).
Pure byte reading: every read is checked against the end of the data."""

from __future__ import annotations

import struct
from dataclasses import dataclass

from ._meta import MAX_SECTION_REGIONS

PAGE_SIZE = 4096  # [PE §Other Contents of the File]: "4 K for Intel x86"
COFF_SIZE = 20  # [PE §COFF File Header (Object and Image)]
SECTION_SIZE = 40  # [PE §Section Table (Section Headers)]: "a total of 40 bytes per entry"
SYMBOL_SIZE = 18  # [PE §COFF Symbol Table]: each record is 18 bytes
MAGIC_PE32, MAGIC_PE32_PLUS, MAGIC_ROM = 0x10B, 0x20B, 0x107  # [PE §Optional Header (Image Only)]
DIRECTORY_NAMES = (
    "export", "import", "resource", "exception", "certificate", "base_reloc", "debug", "architecture",
    "global_ptr", "tls", "load_config", "bound_import", "iat", "delay_import", "clr", "reserved",
)  # fmt: skip  # [PE §Optional Header Data Directories (Image Only)], in table order
CERTIFICATE = 4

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

    def section_file_offset(self, s: Section) -> int:
        """Where a section's data is in the file: PointerToRawData, or with low alignment its RVA, as
        [PE §Section Data] states: "the physical offset for section data is the same as the RVA"."""
        return s.virtual_address if self.low_alignment else s.pointer_to_raw_data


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
    for s in h.sections:
        if s.virtual_address <= rva < s.virtual_address + s.mem_size:
            return s
    return None


def rva_to_file(h: PeHeaders, rva: int) -> int | None:
    """The file offset of the byte at `rva`: through the headers mapping first ([PE §Optional Header
    Windows-Specific Fields (Image Only)]: the headers are mapped at ImageBase for SizeOfHeaders), then the section
    holding it [PE §Section Table (Section Headers)]. None when no file byte is there: unmapped, zero fill, or past
    the end of the file."""
    if 0 <= rva < h.size_of_headers:
        off = rva
    else:
        s = section_of(h, rva)
        if s is None or rva - s.virtual_address >= s.file_mapped:
            return None
        off = h.section_file_offset(s) + (rva - s.virtual_address)
    return off if off < h.file_size else None
