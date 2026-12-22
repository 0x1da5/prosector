"""Bounds-checked thin Mach-O reading and its `format-inspector/layout@3` model, as Apple's published headers state
it: mach-o/loader.h, mach-o/nlist.h, mach/machine.h, mach/{i386,arm}/thread_status.h and _structs.h (cited as
[loader.h <struct or constant>] and so on). Pure byte reading: every read is checked against the end of the data."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from collections.abc import Callable, Iterator
from typing import Any

from ._meta import MAX_NAME, MAX_SECTION_REGIONS, SCHEMA_3, __version__
from ._model import MAX_ERRORS, Errors, Region, clip, gaps_and_overlay, hexs, named, region, sort_key
from .pe import MAX_DLLS, MAX_EXPORTS, MAX_IMPORT_ENTRIES, Budget

MAX_LOAD_COMMANDS = 10_000  # each recorded in `limits` when hit
MAX_THREAD_STATES = 16
MAX_SEGMENTS = 3000  # each adds up to 2 regions (the segment, its zero fill) and a mapping
MAX_DATA_REGIONS = 1000  # linkedit_data, encrypted and fileset_entry regions, each kind
MAX_TRIE_NODES = 200_000  # each node offset walked once; recorded in `limits` when hit
_COUNT_ON = 1 << 16  # thread-state triples counted past the cap before the count stops

# [loader.h MH_MAGIC, MH_CIGAM, MH_MAGIC_64, MH_CIGAM_64], read as a little-endian word: (bits, little endian)
_MAGICS = {0xFEEDFACE: (32, True), 0xCEFAEDFE: (32, False), 0xFEEDFACF: (64, True), 0xCFFAEDFE: (64, False)}
MAGICS = tuple(m.to_bytes(4, "little") for m in _MAGICS)

# [loader.h MH_OBJECT ... MH_FILESET]: the filetype field
MH_OBJECT, MH_EXECUTE, MH_FILESET = 0x1, 0x2, 0xC
_FILETYPES = {
    0x1: "OBJECT", 0x2: "EXECUTE", 0x3: "FVMLIB", 0x4: "CORE", 0x5: "PRELOAD", 0x6: "DYLIB", 0x7: "DYLINKER",
    0x8: "BUNDLE", 0x9: "DYLIB_STUB", 0xA: "DSYM", 0xB: "KEXT_BUNDLE", 0xC: "FILESET",
}  # fmt: skip
# [loader.h MH_NOUNDEFS ... MH_DYLIB_IN_CACHE]: the flags field, MH_ dropped
_MH_FLAGS = {
    0x1: "NOUNDEFS", 0x2: "INCRLINK", 0x4: "DYLDLINK", 0x8: "BINDATLOAD", 0x10: "PREBOUND", 0x20: "SPLIT_SEGS",
    0x40: "LAZY_INIT", 0x80: "TWOLEVEL", 0x100: "FORCE_FLAT", 0x200: "NOMULTIDEFS", 0x400: "NOFIXPREBINDING",
    0x800: "PREBINDABLE", 0x1000: "ALLMODSBOUND", 0x2000: "SUBSECTIONS_VIA_SYMBOLS", 0x4000: "CANONICAL",
    0x8000: "WEAK_DEFINES", 0x10000: "BINDS_TO_WEAK", 0x20000: "ALLOW_STACK_EXECUTION", 0x40000: "ROOT_SAFE",
    0x80000: "SETUID_SAFE", 0x100000: "NO_REEXPORTED_DYLIBS", 0x200000: "PIE", 0x400000: "DEAD_STRIPPABLE_DYLIB",
    0x800000: "HAS_TLV_DESCRIPTORS", 0x1000000: "NO_HEAP_EXECUTION", 0x2000000: "APP_EXTENSION_SAFE",
    0x4000000: "NLIST_OUTOFSYNC_WITH_DYLDINFO", 0x8000000: "SIM_SUPPORT", 0x80000000: "DYLIB_IN_CACHE",
}  # fmt: skip

# [loader.h LC_*]: load command types
LC_REQ_DYLD = 0x80000000
LC_SEGMENT, LC_SYMTAB, LC_THREAD, LC_UNIXTHREAD, LC_DYSYMTAB = 0x1, 0x2, 0x4, 0x5, 0xB
LC_LOAD_DYLIB, LC_ROUTINES, LC_LOAD_WEAK_DYLIB, LC_SEGMENT_64, LC_ROUTINES_64 = 0xC, 0x11, 0x80000018, 0x19, 0x1A
LC_CODE_SIGNATURE, LC_SEGMENT_SPLIT_INFO, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB = 0x1D, 0x1E, 0x8000001F, 0x20
LC_ENCRYPTION_INFO, LC_DYLD_INFO, LC_DYLD_INFO_ONLY, LC_LOAD_UPWARD_DYLIB = 0x21, 0x22, 0x80000022, 0x80000023
LC_FUNCTION_STARTS, LC_MAIN, LC_DATA_IN_CODE, LC_DYLIB_CODE_SIGN_DRS = 0x26, 0x80000028, 0x29, 0x2B
LC_ENCRYPTION_INFO_64, LC_LINKER_OPTIMIZATION_HINT = 0x2C, 0x2E
LC_DYLD_EXPORTS_TRIE, LC_DYLD_CHAINED_FIXUPS, LC_FILESET_ENTRY = 0x80000033, 0x80000034, 0x80000035
LC_NAMES = {
    0x1: "LC_SEGMENT", 0x2: "LC_SYMTAB", 0x3: "LC_SYMSEG", 0x4: "LC_THREAD", 0x5: "LC_UNIXTHREAD",
    0x6: "LC_LOADFVMLIB", 0x7: "LC_IDFVMLIB", 0x8: "LC_IDENT", 0x9: "LC_FVMFILE", 0xA: "LC_PREPAGE",
    0xB: "LC_DYSYMTAB", 0xC: "LC_LOAD_DYLIB", 0xD: "LC_ID_DYLIB", 0xE: "LC_LOAD_DYLINKER", 0xF: "LC_ID_DYLINKER",
    0x10: "LC_PREBOUND_DYLIB", 0x11: "LC_ROUTINES", 0x12: "LC_SUB_FRAMEWORK", 0x13: "LC_SUB_UMBRELLA",
    0x14: "LC_SUB_CLIENT", 0x15: "LC_SUB_LIBRARY", 0x16: "LC_TWOLEVEL_HINTS", 0x17: "LC_PREBIND_CKSUM",
    0x80000018: "LC_LOAD_WEAK_DYLIB", 0x19: "LC_SEGMENT_64", 0x1A: "LC_ROUTINES_64", 0x1B: "LC_UUID",
    0x8000001C: "LC_RPATH", 0x1D: "LC_CODE_SIGNATURE", 0x1E: "LC_SEGMENT_SPLIT_INFO", 0x8000001F: "LC_REEXPORT_DYLIB",
    0x20: "LC_LAZY_LOAD_DYLIB", 0x21: "LC_ENCRYPTION_INFO", 0x22: "LC_DYLD_INFO", 0x80000022: "LC_DYLD_INFO_ONLY",
    0x80000023: "LC_LOAD_UPWARD_DYLIB", 0x24: "LC_VERSION_MIN_MACOSX", 0x25: "LC_VERSION_MIN_IPHONEOS",
    0x26: "LC_FUNCTION_STARTS", 0x27: "LC_DYLD_ENVIRONMENT", 0x80000028: "LC_MAIN", 0x29: "LC_DATA_IN_CODE",
    0x2A: "LC_SOURCE_VERSION", 0x2B: "LC_DYLIB_CODE_SIGN_DRS", 0x2C: "LC_ENCRYPTION_INFO_64",
    0x2D: "LC_LINKER_OPTION", 0x2E: "LC_LINKER_OPTIMIZATION_HINT", 0x2F: "LC_VERSION_MIN_TVOS",
    0x30: "LC_VERSION_MIN_WATCHOS", 0x31: "LC_NOTE", 0x32: "LC_BUILD_VERSION", 0x80000033: "LC_DYLD_EXPORTS_TRIE",
    0x80000034: "LC_DYLD_CHAINED_FIXUPS", 0x80000035: "LC_FILESET_ENTRY",
}  # fmt: skip
# [loader.h struct linkedit_data_command]: the commands that name a blob in __LINKEDIT, by region name
_LINKEDIT = {
    LC_CODE_SIGNATURE: "code_signature", LC_SEGMENT_SPLIT_INFO: "split_info", LC_FUNCTION_STARTS: "function_starts",
    LC_DATA_IN_CODE: "data_in_code", LC_DYLIB_CODE_SIGN_DRS: "dylib_code_sign_drs",
    LC_LINKER_OPTIMIZATION_HINT: "linker_optimization_hint", LC_DYLD_EXPORTS_TRIE: "export_trie",
    LC_DYLD_CHAINED_FIXUPS: "chained_fixups",
}  # fmt: skip
# the bytes of each command's own structure before anything that follows it [loader.h struct <name>]
_STRUCT_SIZE = {
    LC_SEGMENT: 56, LC_SEGMENT_64: 72, LC_SYMTAB: 24, LC_DYSYMTAB: 80, LC_DYLD_INFO: 48, LC_DYLD_INFO_ONLY: 48,
    LC_MAIN: 24, LC_ENCRYPTION_INFO: 20, LC_ENCRYPTION_INFO_64: 24, LC_FILESET_ENTRY: 32, LC_ROUTINES: 40,
    LC_ROUTINES_64: 72, **dict.fromkeys(_LINKEDIT, 16),
}  # fmt: skip
_SECTION_SIZE = {LC_SEGMENT: 68, LC_SEGMENT_64: 80}  # [loader.h struct section / struct section_64]

# [loader.h SECTION_TYPE, S_* section types]
SECTION_TYPE = 0xFF
S_ZEROFILL, S_MOD_INIT_FUNC_POINTERS, S_GB_ZEROFILL, S_THREAD_LOCAL_ZEROFILL, S_INIT_FUNC_OFFSETS = (
    0x1,
    0x9,
    0xC,
    0x12,
    0x16,
)
ZERO_FILL_TYPES = (S_ZEROFILL, S_GB_ZEROFILL, S_THREAD_LOCAL_ZEROFILL)
_S_TYPES = {
    0x0: "S_REGULAR", 0x1: "S_ZEROFILL", 0x2: "S_CSTRING_LITERALS", 0x3: "S_4BYTE_LITERALS", 0x4: "S_8BYTE_LITERALS",
    0x5: "S_LITERAL_POINTERS", 0x6: "S_NON_LAZY_SYMBOL_POINTERS", 0x7: "S_LAZY_SYMBOL_POINTERS",
    0x8: "S_SYMBOL_STUBS", 0x9: "S_MOD_INIT_FUNC_POINTERS", 0xA: "S_MOD_TERM_FUNC_POINTERS", 0xB: "S_COALESCED",
    0xC: "S_GB_ZEROFILL", 0xD: "S_INTERPOSING", 0xE: "S_16BYTE_LITERALS", 0xF: "S_DTRACE_DOF",
    0x10: "S_LAZY_DYLIB_SYMBOL_POINTERS", 0x11: "S_THREAD_LOCAL_REGULAR", 0x12: "S_THREAD_LOCAL_ZEROFILL",
    0x13: "S_THREAD_LOCAL_VARIABLES", 0x14: "S_THREAD_LOCAL_VARIABLE_POINTERS",
    0x15: "S_THREAD_LOCAL_INIT_FUNCTION_POINTERS", 0x16: "S_INIT_FUNC_OFFSETS",
}  # fmt: skip
# [loader.h SECTION_ATTRIBUTES, S_ATTR_*], in the header's order
S_ATTR_PURE_INSTRUCTIONS, S_ATTR_SOME_INSTRUCTIONS = 0x80000000, 0x400
_S_ATTRS = {
    0x80000000: "S_ATTR_PURE_INSTRUCTIONS", 0x40000000: "S_ATTR_NO_TOC", 0x20000000: "S_ATTR_STRIP_STATIC_SYMS",
    0x10000000: "S_ATTR_NO_DEAD_STRIP", 0x08000000: "S_ATTR_LIVE_SUPPORT", 0x04000000: "S_ATTR_SELF_MODIFYING_CODE",
    0x02000000: "S_ATTR_DEBUG", 0x400: "S_ATTR_SOME_INSTRUCTIONS", 0x200: "S_ATTR_EXT_RELOC", 0x100: "S_ATTR_LOC_RELOC",
}  # fmt: skip

# [machine.h CPU_ARCH_ABI64, CPU_ARCH_ABI64_32, CPU_TYPE_*]
CPU_TYPE_X86, CPU_TYPE_X86_64, CPU_TYPE_ARM, CPU_TYPE_ARM64, CPU_TYPE_ARM64_32 = (
    7,
    0x01000007,
    12,
    0x0100000C,
    0x0200000C,
)
CPU_TYPE_POWERPC, CPU_TYPE_POWERPC64 = 18, 0x01000012
_CPU_TYPES = {
    1: "VAX", 6: "MC680x0", 7: "X86", 0x01000007: "X86_64", 10: "MC98000", 11: "HPPA", 12: "ARM",
    0x0100000C: "ARM64", 0x0200000C: "ARM64_32", 13: "MC88000", 14: "SPARC", 15: "I860", 18: "POWERPC",
    0x01000012: "POWERPC64",
}  # fmt: skip
_ARCH_NAMES = {7: "x86", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "arm64", 0x0200000C: "arm64_32", 18: "ppc",
               0x01000012: "ppc64"}  # fmt: skip
# [machine.h CPU_SUBTYPE_MASK, CPU_SUBTYPE_ARM64E, CPU_SUBTYPE_<type>_*]
CPU_SUBTYPE_MASK, CPU_SUBTYPE_ARM64E = 0xFF000000, 2
_ARM = {0: "ALL", 5: "V4T", 6: "V6", 7: "V5TEJ", 8: "XSCALE", 9: "V7", 10: "V7F", 11: "V7S", 12: "V7K", 13: "V8",
        14: "V6M", 15: "V7M", 16: "V7EM", 17: "V8M", 18: "V8M_BASE", 19: "V8_1M_MAIN"}  # fmt: skip
_PPC = {0: "ALL", 1: "601", 2: "602", 3: "603", 4: "603e", 5: "603ev", 6: "604", 7: "604e", 8: "620", 9: "750",
        10: "7400", 11: "7450", 100: "970"}  # fmt: skip
_SUBTYPES: dict[int, dict[int, str]] = {
    CPU_TYPE_X86: {3: "X86_ALL", 4: "X86_ARCH1"},
    CPU_TYPE_X86_64: {3: "X86_64_ALL", 4: "X86_ARCH1", 8: "X86_64_H"},
    CPU_TYPE_ARM: {k: f"ARM_{v}" for k, v in _ARM.items()},
    CPU_TYPE_ARM64: {0: "ARM64_ALL", 1: "ARM64_V8", 2: "ARM64E"},
    CPU_TYPE_ARM64_32: {0: "ARM64_32_ALL", 1: "ARM64_32_V8"},
    CPU_TYPE_POWERPC: {k: f"POWERPC_{v}" for k, v in _PPC.items()},
    CPU_TYPE_POWERPC64: {k: f"POWERPC_{v}" for k, v in _PPC.items()},
}

# Thread states [i386-thread_status.h], [arm-thread_status.h] and their layouts [i386-_structs.h], [arm-_structs.h]:
# by CPU type, flavor -> (PC word format, PC offset in the state, the flavor's COUNT in uint32_t's, its name)
_X86_32 = ("I", 40, 16, "x86_THREAD_STATE32")  # _STRUCT_X86_THREAD_STATE32: 16 words, __eip the 11th
_X86_64 = ("Q", 128, 42, "x86_THREAD_STATE64")  # _STRUCT_X86_THREAD_STATE64: 21 registers, __rip the 17th
_ARM_32 = ("I", 60, 17, "ARM_THREAD_STATE32")  # _STRUCT_ARM_THREAD_STATE: r[13], sp, lr, pc, cpsr
_ARM_64 = ("Q", 256, 68, "ARM_THREAD_STATE64")  # _STRUCT_ARM_THREAD_STATE64: x[29], fp, lr, sp, pc, cpsr, pad
_STATES: dict[int, dict[int, tuple[str, int, int, str]]] = {
    CPU_TYPE_X86: {1: _X86_32},  # x86_THREAD_STATE32
    CPU_TYPE_X86_64: {4: _X86_64},  # x86_THREAD_STATE64
    CPU_TYPE_ARM: {9: _ARM_32},  # ARM_THREAD_STATE32
    CPU_TYPE_ARM64: {6: _ARM_64},  # ARM_THREAD_STATE64
}  # CPU_TYPE_ARM64_32: the headers do not say which state it uses, so no PC is read (Ruling Q)
# flavors whose state is a header (flavor, count) and then the state it names: [i386-thread_status.h
# x86_THREAD_STATE (7), struct x86_thread_state], [arm-thread_status.h ARM_THREAD_STATE (1), struct
# arm_unified_thread_state]
_HDR_FLAVOR = {CPU_TYPE_X86: 7, CPU_TYPE_X86_64: 7, CPU_TYPE_ARM: 1, CPU_TYPE_ARM64: 1}
_HDR_NAMES = {7: "x86_THREAD_STATE", 1: "ARM_THREAD_STATE"}
# [arm-thread_status.h ARM_THREAD_STATE_COUNT]: sizeof(arm_thread_state_t)/4 = 17, the plain 32-bit state, against
# [arm-thread_status.h ARM_UNIFIED_THREAD_STATE_COUNT], the header form: on CPU_TYPE_ARM, flavor 1 with count 17 is
# the plain _STRUCT_ARM_THREAD_STATE
ARM_THREAD_STATE_COUNT = 17

Note = list[str]


@dataclass(frozen=True)
class Command:
    """[loader.h struct load_command]: one command as walked."""

    index: int
    cmd: int
    cmdsize: int
    offset: int


@dataclass(frozen=True)
class Section:
    """[loader.h struct section / struct section_64]."""

    seg: int  # index of its segment command among the segments
    index: int  # within the segment
    sectname: str
    segname: str
    addr: int
    size: int
    offset: int
    align: int
    reloff: int
    nreloc: int
    flags: int
    reserved1: int
    reserved2: int

    @property
    def type(self) -> int:
        return self.flags & SECTION_TYPE

    @property
    def zero_fill(self) -> bool:
        """[loader.h S_ZEROFILL, S_GB_ZEROFILL, S_THREAD_LOCAL_ZEROFILL]: zero fill on demand, no file bytes."""
        return self.type in ZERO_FILL_TYPES


@dataclass(frozen=True)
class Segment:
    """[loader.h struct segment_command / struct segment_command_64]."""

    index: int
    command: int  # index of its load command
    name: str
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int
    maxprot: int
    initprot: int
    nsects: int
    flags: int
    sections: tuple[Section, ...]


@dataclass(frozen=True)
class Symtab:
    """[loader.h struct symtab_command]."""

    symoff: int
    nsyms: int
    stroff: int
    strsize: int


@dataclass(frozen=True)
class Dysymtab:
    """[loader.h struct dysymtab_command]."""

    ilocalsym: int
    nlocalsym: int
    iextdefsym: int
    nextdefsym: int
    iundefsym: int
    nundefsym: int
    tocoff: int
    ntoc: int
    modtaboff: int
    nmodtab: int
    extrefsymoff: int
    nextrefsyms: int
    indirectsymoff: int
    nindirectsyms: int
    extreloff: int
    nextrel: int
    locreloff: int
    nlocrel: int


@dataclass(frozen=True)
class DyldInfo:
    """[loader.h struct dyld_info_command]."""

    cmd: int  # LC_DYLD_INFO or LC_DYLD_INFO_ONLY
    rebase_off: int
    rebase_size: int
    bind_off: int
    bind_size: int
    weak_bind_off: int
    weak_bind_size: int
    lazy_bind_off: int
    lazy_bind_size: int
    export_off: int
    export_size: int


@dataclass(frozen=True)
class LinkeditData:
    """[loader.h struct linkedit_data_command]."""

    cmd: int
    dataoff: int
    datasize: int


@dataclass(frozen=True)
class Encryption:
    """[loader.h struct encryption_info_command / encryption_info_command_64]."""

    cmd: int
    cryptoff: int
    cryptsize: int
    cryptid: int


@dataclass(frozen=True)
class FilesetEntry:
    """[loader.h struct fileset_entry_command]."""

    vmaddr: int
    fileoff: int
    entry_id: str


@dataclass(frozen=True)
class EntryPoint:
    """[loader.h struct entry_point_command]."""

    entryoff: int
    stacksize: int


@dataclass(frozen=True)
class ThreadState:
    """[loader.h struct thread_command]: one flavor / count / state triple; `pc` when the state is the CPU type's."""

    cmd: int
    flavor: int
    count: int
    offset: int  # file offset of the state
    pc: int | None


@dataclass(frozen=True)
class MachO:
    file_size: int
    bits: int
    little: bool
    cputype: int
    cpusubtype: int
    filetype: int
    ncmds: int
    sizeofcmds: int
    flags: int
    commands: tuple[Command, ...]
    segments: tuple[Segment, ...]
    symtabs: tuple[Symtab, ...]
    dysymtabs: tuple[Dysymtab, ...]
    dyld_infos: tuple[DyldInfo, ...]
    linkedit: tuple[LinkeditData, ...]
    encryption: tuple[Encryption, ...]
    filesets: tuple[FilesetEntry, ...]
    mains: tuple[EntryPoint, ...]
    threads: tuple[ThreadState, ...]  # at most MAX_THREAD_STATES
    thread_total: int
    routines: tuple[int, ...]  # [loader.h struct routines_command(_64)]: init_address
    notes: tuple[str, ...]  # what the reading found broken but could read past
    limits: tuple[dict[str, int | str], ...]

    @property
    def header_size(self) -> int:
        """[loader.h struct mach_header / struct mach_header_64]: 28 / 32 bytes."""
        return 32 if self.bits == 64 else 28

    @property
    def endian(self) -> str:
        return "<" if self.little else ">"

    @property
    def symtab(self) -> Symtab | None:
        return self.symtabs[0] if self.symtabs else None

    @property
    def dysymtab(self) -> Dysymtab | None:
        return self.dysymtabs[0] if self.dysymtabs else None

    @property
    def dyld_info(self) -> DyldInfo | None:
        return self.dyld_infos[0] if self.dyld_infos else None

    @property
    def main(self) -> EntryPoint | None:
        return self.mains[0] if self.mains else None

    @property
    def header_addr(self) -> int | None:
        """The address of the Mach-O header: the vmaddr of the segment mapping file offset 0 ([loader.h]: "The
        MH_EXECUTE, MH_FVMLIB, MH_DYLIB, MH_DYLINKER and MH_BUNDLE file types also have the headers included as part
        of their first segment"); None for MH_OBJECT, whose "mach_header and load commands are not part of the
        segment", and when no segment maps offset 0."""
        if self.filetype == MH_OBJECT:
            return None
        return next((s.vmaddr for s in self.segments if s.fileoff == 0 and s.filesize > 0), None)


def is_macho(data: bytes) -> bool:
    return data[:4] in MAGICS


def header_cpu(data: bytes) -> tuple[int, int] | None:
    """[loader.h struct mach_header]: cputype and cpusubtype, in the header's byte order; None when there is no
    Mach-O magic or the fields are cut off."""
    word = int.from_bytes(data[:4], "little")
    if len(data) < 12 or word not in _MAGICS:
        return None
    cpu, sub = struct.unpack_from("<II" if _MAGICS[word][1] else ">II", data, 4)
    return cpu, sub


def arch_name(cputype: int, cpusubtype: int) -> str:
    """x86, x86_64, arm64, arm64e, arm64_32, arm, ppc, ppc64, else the CPU type in hex [machine.h CPU_TYPE_*,
    CPU_SUBTYPE_ARM64E under CPU_SUBTYPE_MASK]."""
    if cputype == CPU_TYPE_ARM64 and cpusubtype & ~CPU_SUBTYPE_MASK == CPU_SUBTYPE_ARM64E:
        return "arm64e"
    return named(_ARCH_NAMES, cputype)


def cpu_type_name(cputype: int) -> str:
    """[machine.h CPU_TYPE_*] with CPU_TYPE_ dropped, else hex."""
    return named(_CPU_TYPES, cputype)


def cpu_subtype_name(cputype: int, cpusubtype: int) -> str:
    """[machine.h CPU_SUBTYPE_*] with CPU_SUBTYPE_ dropped, else hex; the feature-flag bits (CPU_SUBTYPE_MASK) after
    it in hex."""
    low, high = cpusubtype & ~CPU_SUBTYPE_MASK & 0xFFFFFFFF, cpusubtype & CPU_SUBTYPE_MASK
    name = named(_SUBTYPES.get(cputype, {}), low)
    return f"{name} {hexs(high)}" if high else name


def _names(table: dict[int, str], bits: int) -> list[str]:
    """The names of the set bits, in the table's order; leftover bits as hex."""
    out = [n for b, n in table.items() if bits & b]
    rest = bits & ~sum(table) & 0xFFFFFFFF
    return [*out, hexs(rest)] if rest else out


def _name16(b: bytes) -> str:
    """A char[16] name: up to its first NUL, decoded with replacement."""
    return b.split(b"\0", 1)[0].decode("utf-8", "replace")


def lc_str(data: bytes, c: Command, offset: int) -> str | None:
    """[loader.h union lc_str]: the string at `offset` from the start of the command, inside its cmdsize; read up to
    a NUL, at most MAX_NAME bytes, decoded with replacement. None when the offset is outside the command."""
    if offset < 0 or offset >= c.cmdsize:
        return None
    start, end = c.offset + offset, min(c.offset + c.cmdsize, len(data), c.offset + offset + MAX_NAME)
    stop = data.find(b"\0", start, end)
    return data[start : end if stop == -1 else stop].decode("utf-8", "replace")


def _pc(h_cpu: int, e: str, data: bytes, flavor: int, count: int, at: int, end: int) -> tuple[int | None, str | None]:
    """The PC of one thread state when it is the CPU type's, and why not when its count is too small."""
    table = _STATES.get(h_cpu, {})
    if h_cpu == CPU_TYPE_ARM and flavor == 1 and count == ARM_THREAD_STATE_COUNT:
        fmt, off, _, _ = _ARM_32
        return struct.unpack_from(e + fmt, data, at + off)[0], None
    if flavor == _HDR_FLAVOR.get(h_cpu) and flavor not in table:
        # the state is a header (flavor, count) and the state it names
        if count < 2 or at + 8 > end:
            name = _HDR_NAMES[flavor]
            return None, f"{name} count {count} is smaller than its state header (2)"
        flavor, count = struct.unpack_from(e + "II", data, at)
        at += 8
        if at + 4 * count > end:
            return None, f"the state's header count {count} runs past its triple"
    if flavor not in table:
        return None, None
    fmt, off, need, name = table[flavor]
    if count < need:
        return None, f"{name} count {count} is smaller than {name}_COUNT ({need})"
    return struct.unpack_from(e + fmt, data, at + off)[0], None


def parse(data: bytes) -> MachO | str:
    """The headers of a thin Mach-O file, or why they cannot be read (a string)."""
    if len(data) < 4 or int.from_bytes(data[:4], "little") not in _MAGICS:
        return "not a Mach-O file"
    bits, little = _MAGICS[int.from_bytes(data[:4], "little")]
    e = "<" if little else ">"
    hsize = 32 if bits == 64 else 28
    if len(data) < hsize:
        return "the Mach-O header is cut off by the end of the file"
    # [loader.h struct mach_header / struct mach_header_64]
    _, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(e + "7I", data, 0)
    fsize = len(data)
    notes: Note = []
    limits: list[dict[str, int | str]] = []
    end = hsize + sizeofcmds
    if end > fsize:
        notes.append(f"load commands: sizeofcmds 0x{sizeofcmds:x} passes the end of the file")
    align = 8 if bits == 64 else 4

    commands: list[Command] = []
    segments: list[Segment] = []
    symtabs: list[Symtab] = []
    dysymtabs: list[Dysymtab] = []
    dyld_infos: list[DyldInfo] = []
    linkedit: list[LinkeditData] = []
    encryption: list[Encryption] = []
    filesets: list[FilesetEntry] = []
    mains: list[EntryPoint] = []
    threads: list[ThreadState] = []
    thread_total = 0
    routines: list[int] = []
    n_sections = 0
    segments_total = 0
    counted = 0  # thread-state triples counted past MAX_THREAD_STATES
    sections_total = 0

    # [loader.h struct load_command]: "The load commands directly follow the mach_header. The total size of all of
    # the commands is given by the sizeofcmds field"; "To advance to the next load command the cmdsize can be added
    # to the offset"
    off = hsize
    for i in range(min(ncmds, MAX_LOAD_COMMANDS)):
        what = f"load command {i}"
        if off >= end:
            notes.append(f"ncmds is {ncmds}; only {i} commands fit in sizeofcmds 0x{sizeofcmds:x}; the walk stops")
            break
        if off + 8 > min(end, fsize):
            where = "sizeofcmds" if off + 8 > end else "the end of the file"
            notes.append(f"{what}: its cmd and cmdsize pass {where}; the walk stops")
            break
        cmd, cmdsize = struct.unpack_from(e + "II", data, off)
        name = LC_NAMES.get(cmd, hexs(cmd))
        if cmdsize < 8:
            notes.append(f"{what} ({name}): cmdsize {cmdsize} is smaller than a load command (8); the walk stops")
            break
        if off + cmdsize > end:
            notes.append(f"{what} ({name}): cmdsize 0x{cmdsize:x} passes sizeofcmds; the walk stops")
            break
        if off + cmdsize > fsize:
            notes.append(f"{what} ({name}): cmdsize 0x{cmdsize:x} passes the end of the file; the walk stops")
            break
        # [loader.h struct load_command]: "The cmdsize for 32-bit architectures MUST be a multiple of 4 bytes and for
        # 64-bit architectures MUST be a multiple of 8 bytes"
        if cmdsize % align:
            notes.append(f"{what} ({name}): cmdsize {cmdsize} is not a multiple of {align}; loader.h: it must be")
        c = Command(i, cmd, cmdsize, off)
        commands.append(c)
        off += cmdsize
        need = _STRUCT_SIZE.get(cmd, 8)
        if cmdsize < need:
            notes.append(f"{what}: cmdsize {cmdsize} is smaller than {name}'s structure ({need} bytes); not read")
            continue
        at = c.offset + 8
        if cmd in (LC_SEGMENT, LC_SEGMENT_64):
            segments_total += 1
            if len(segments) == MAX_SEGMENTS:
                continue
            w = "Q" if cmd == LC_SEGMENT_64 else "I"
            segname = _name16(data[at : at + 16])
            vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, sflags = struct.unpack_from(
                e + w * 4 + "IIII", data, at + 16
            )
            sid = f"seg:{len(segments)}"
            if (cmd == LC_SEGMENT_64) != (bits == 64):
                notes.append(f"{sid}: {name} in a {bits}-bit file")
            # [loader.h struct segment_command]: "If the segment has sections then the section structures directly
            # follow the segment command and their size is reflected in cmdsize"
            ssize = _SECTION_SIZE[cmd]
            fit = (cmdsize - need) // ssize
            if nsects > fit:
                notes.append(f"{sid}: nsects {nsects} does not fit in cmdsize 0x{cmdsize:x} ({fit} do)")
            n = min(nsects, fit)
            sections_total += n
            take = max(min(n, MAX_SECTION_REGIONS - n_sections), 0)
            secs: list[Section] = []
            for j in range(take):
                p = c.offset + need + ssize * j
                addr, size, soff, salign, reloff, nreloc, sfl, r1, r2 = struct.unpack_from(
                    e + w * 2 + "7I", data, p + 32
                )
                secs.append(Section(len(segments), j, _name16(data[p : p + 16]), _name16(data[p + 16 : p + 32]),
                                    addr, size, soff, salign, reloff, nreloc, sfl, r1, r2))  # fmt: skip
            n_sections += take
            segments.append(Segment(len(segments), i, segname, vmaddr, vmsize, fileoff, filesize, maxprot, initprot,
                                    nsects, sflags, tuple(secs)))  # fmt: skip
        elif cmd == LC_SYMTAB:
            symtabs.append(Symtab(*struct.unpack_from(e + "4I", data, at)))
        elif cmd == LC_DYSYMTAB:
            dysymtabs.append(Dysymtab(*struct.unpack_from(e + "18I", data, at)))
        elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
            dyld_infos.append(DyldInfo(cmd, *struct.unpack_from(e + "10I", data, at)))
        elif cmd in _LINKEDIT:
            linkedit.append(LinkeditData(cmd, *struct.unpack_from(e + "II", data, at)))
        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
            encryption.append(Encryption(cmd, *struct.unpack_from(e + "III", data, at)))
        elif cmd == LC_FILESET_ENTRY:
            vmaddr, fileoff, id_off = struct.unpack_from(e + "QQI", data, at)
            entry_id = lc_str(data, c, id_off)
            if entry_id is None:
                notes.append(f"{what} (LC_FILESET_ENTRY): entry_id offset {id_off} is outside the command")
            filesets.append(FilesetEntry(vmaddr, fileoff, entry_id or ""))
        elif cmd == LC_MAIN:
            mains.append(EntryPoint(*struct.unpack_from(e + "QQ", data, at)))
        elif cmd in (LC_ROUTINES, LC_ROUTINES_64):
            routines.append(struct.unpack_from(e + ("Q" if cmd == LC_ROUTINES_64 else "I"), data, at)[0])
        elif cmd in (LC_THREAD, LC_UNIXTHREAD):
            # [loader.h struct thread_command]: flavor, "count of uint32_t's", the state; "This triple may be
            # repeated for many flavors"
            p, stop = at, c.offset + cmdsize
            while p + 8 <= stop:
                if counted >= _COUNT_ON:
                    notes.append(f"thread states: count stopped after {counted} past the first {MAX_THREAD_STATES}")
                    break
                flavor, count = struct.unpack_from(e + "II", data, p)
                s_at, s_end = p + 8, p + 8 + 4 * count
                thread_total += 1
                if s_end > stop:
                    notes.append(f"{what}: thread state flavor {flavor} count {count} runs past the command")
                if len(threads) < MAX_THREAD_STATES:
                    pc, why = (None, None) if s_end > stop else _pc(cputype, e, data, flavor, count, s_at, s_end)
                    if why:
                        notes.append(f"{what}: thread state {thread_total - 1}: {why}; no PC read")
                    threads.append(ThreadState(cmd, flavor, count, s_at, pc))
                else:
                    counted += 1
                if s_end > stop:
                    break
                p = s_end
    if ncmds > MAX_LOAD_COMMANDS and len(commands) == MAX_LOAD_COMMANDS:
        limits.append({"what": "load_commands", "shown": MAX_LOAD_COMMANDS, "total": ncmds})
    elif len(commands) == ncmds and off != end and end <= fsize:
        notes.append(f"the {ncmds} load commands take 0x{off - hsize:x} bytes; sizeofcmds is 0x{sizeofcmds:x}")
    if segments_total > len(segments):
        limits.append({"what": "segments", "shown": len(segments), "total": segments_total})
    if sections_total > n_sections:
        limits.append({"what": "sections", "shown": n_sections, "total": sections_total})
    if thread_total > MAX_THREAD_STATES:
        limits.append({"what": "thread_states", "shown": len(threads), "total": thread_total})

    return MachO(
        fsize, bits, little, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, tuple(commands),
        tuple(segments), tuple(symtabs), tuple(dysymtabs), tuple(dyld_infos), tuple(linkedit), tuple(encryption),
        tuple(filesets), tuple(mains), tuple(threads), thread_total, tuple(routines), tuple(notes), tuple(limits),
    )  # fmt: skip


def _perms(prot: int) -> str:
    """[vm_prot.h VM_PROT_READ, VM_PROT_WRITE, VM_PROT_EXECUTE]: 1, 2, 4."""
    return ("R" if prot & 1 else "-") + ("W" if prot & 2 else "-") + ("X" if prot & 4 else "-")


def _ranges(h: MachO) -> list[tuple[str, int, int, int, int | None]]:
    """The blobs the load commands name, by region name: (name, cmd, offset, size, count)."""
    nl = 16 if h.bits == 64 else 12  # [nlist.h struct nlist / struct nlist_64]
    out: list[tuple[str, int, int, int, int | None]] = []
    for s in h.symtabs:  # [loader.h struct symtab_command]
        out += [
            ("symtab", LC_SYMTAB, s.symoff, nl * s.nsyms, s.nsyms),
            ("strtab", LC_SYMTAB, s.stroff, s.strsize, None),
        ]
    for d in h.dysymtabs:
        # [loader.h struct dysymtab_command]: "An indirect symbol table entry is simply a 32bit index"; [reloc.h
        # struct relocation_info]: 8 bytes (int32_t r_address, then a 32-bit word of bit fields)
        out += [
            ("indirect_symbols", LC_DYSYMTAB, d.indirectsymoff, 4 * d.nindirectsyms, d.nindirectsyms),
            ("ext_relocs", LC_DYSYMTAB, d.extreloff, 8 * d.nextrel, d.nextrel),
            ("loc_relocs", LC_DYSYMTAB, d.locreloff, 8 * d.nlocrel, d.nlocrel),
        ]
    for d in h.dyld_infos:  # [loader.h struct dyld_info_command]
        c = d.cmd
        out += [("rebase", c, d.rebase_off, d.rebase_size, None), ("bind", c, d.bind_off, d.bind_size, None),
                ("weak_bind", c, d.weak_bind_off, d.weak_bind_size, None),
                ("lazy_bind", c, d.lazy_bind_off, d.lazy_bind_size, None),
                ("export_trie", c, d.export_off, d.export_size, None)]  # fmt: skip
    for x in h.linkedit:  # [loader.h struct linkedit_data_command]
        out.append((_LINKEDIT[x.cmd], x.cmd, x.dataoff, x.datasize, None))
    return out


# [loader.h struct dylib_command]: the commands naming a library an undefined symbol may bind to, by import kind
_DYLIB_KINDS = {LC_LOAD_DYLIB: "import", LC_LOAD_WEAK_DYLIB: "weak", LC_REEXPORT_DYLIB: "reexport",
                LC_LAZY_LOAD_DYLIB: "lazy", LC_LOAD_UPWARD_DYLIB: "upward"}  # fmt: skip
_DYLIB_SIZE = 24  # [loader.h struct dylib_command]: cmd, cmdsize, struct dylib (lc_str name and three uint32_t)
# [nlist.h N_STAB, N_TYPE, N_EXT, N_UNDF, N_WEAK_REF]
N_STAB, N_TYPE, N_EXT, N_UNDF, N_WEAK_REF = 0xE0, 0x0E, 0x01, 0x0, 0x0040
# [nlist.h SELF_LIBRARY_ORDINAL, MAX_LIBRARY_ORDINAL, DYNAMIC_LOOKUP_ORDINAL, EXECUTABLE_ORDINAL]
MAX_LIBRARY_ORDINAL, DYNAMIC_LOOKUP_ORDINAL = 0xFD, 0xFE
_SPECIAL = {0x0: "(self)", 0xFE: "(dynamic lookup)", 0xFF: "(executable)"}
MH_TWOLEVEL = 0x80  # [loader.h MH_TWOLEVEL]
# [loader.h EXPORT_SYMBOL_FLAGS_KIND_MASK, _KIND_*, EXPORT_SYMBOL_FLAGS_REEXPORT, _STUB_AND_RESOLVER]
EXPORT_KIND_MASK, EXPORT_REEXPORT, EXPORT_STUB_AND_RESOLVER = 0x03, 0x08, 0x10
_EXPORT_KINDS = {0x00: "regular", 0x01: "thread_local", 0x02: "absolute"}
_EXPORT_FLAGS = 0x1F  # [loader.h EXPORT_SYMBOL_FLAGS_*]: the bits it names


def imports(data: bytes, h: MachO, note: Errors, limits: list[dict[str, Any]], budget: Budget) -> list[dict[str, Any]]:
    """The libraries the dylib commands name, in command order (ordinals 1..n), each with the undefined external
    symbols bound to it [nlist.h GET_LIBRARY_ORDINAL]. Caps: MAX_DLLS libraries listed, MAX_IMPORT_ENTRIES entries in
    all, and the `budget` of text, past which no row is added; each recorded in `limits` with its total."""
    libs: list[dict[str, Any]] = []
    n_libs = 0
    spent = False
    for c in h.commands:
        kind = _DYLIB_KINDS.get(c.cmd)
        if kind is None:
            continue
        n_libs += 1
        if n_libs > MAX_DLLS or spent:
            continue
        what = f"load command {c.index} ({LC_NAMES[c.cmd]})"
        name: str | None = None
        if c.cmdsize < _DYLIB_SIZE:
            note.add(f"{what}: cmdsize {c.cmdsize} is smaller than struct dylib_command ({_DYLIB_SIZE} bytes)")
        else:
            (off,) = struct.unpack_from(h.endian + "I", data, c.offset + 8)
            name = lc_str(data, c, off)
            if name is None:
                note.add(f"{what}: name offset 0x{off:x} is outside the command")
        if not budget.take(name):
            spent = True
            continue
        libs.append({"dll": name or "", "kind": kind, "iat": None, "entries": []})
    real = list(libs)  # the libraries by ordinal (1 is real[0]); the special entries follow them in `libs`
    if n_libs > MAX_DLLS:
        limits.append({"what": "import_dlls", "shown": MAX_DLLS, "total": n_libs})
    if spent:
        limits.append({"what": "table_text", "shown": len(libs), "total": min(n_libs, MAX_DLLS)})

    # [nlist.h]: "For images created by the static link editor with the -twolevel_namespace option in effect the flags
    # field of the mach header is marked with MH_TWOLEVEL. And the binding of the undefined references ... is recorded
    # ... in the high 8 bits of the n_desc field"; without it the symbols are one flat list
    two_level = bool(h.flags & MH_TWOLEVEL)
    extra: dict[str, dict[str, Any]] = {}
    shown = total = 0
    cut = ""
    for i, strx, desc in _undefined(data, h, note):
        total += 1
        if cut:
            continue
        if shown == MAX_IMPORT_ENTRIES:
            cut = "import_entries"
            continue
        if spent:
            cut = "table_text"
            continue
        sym = _symbol_name(data, h, i, strx, note)
        if two_level:
            ordinal = desc >> 8 & 0xFF  # [nlist.h GET_LIBRARY_ORDINAL]
            # [nlist.h DYNAMIC_LOOKUP_ORDINAL]: "it is legal for existing binaries ... to have 0xfe (254) dynamic
            # libraries. In this case the ordinal value 0xfe (254) must be treated as a library ordinal"
            if 1 <= ordinal <= min(n_libs, MAX_LIBRARY_ORDINAL) or (ordinal == DYNAMIC_LOOKUP_ORDINAL <= n_libs):
                dll = None if ordinal > len(real) else real[ordinal - 1]
                key = ""
            elif ordinal in _SPECIAL:
                dll, key = None, _SPECIAL[ordinal]
            else:
                n = "library" if n_libs == 1 else "libraries"
                named_as = f" ({sym})" if sym else ""
                note.add(f"symbol {i}{named_as}: library ordinal {ordinal} names no library ({n_libs} {n} listed)")
                dll, key = None, f"(ordinal {ordinal})"
        else:
            dll, key = None, "(flat)"
        if key:
            dll = extra.get(key)
            if dll is None:
                if not budget.take(key):
                    spent, cut = True, "table_text"
                    continue
                dll = extra[key] = {"dll": key, "kind": "import", "iat": None, "entries": []}
                libs.append(dll)
        if dll is None:  # a library past MAX_DLLS or the text budget
            continue
        if not budget.take(sym):
            spent, cut = True, "table_text"
            continue
        # [nlist.h N_WEAK_REF]: "the undefined symbol is allowed to be missing"
        dll["entries"].append({"name": sym, "ordinal": None, "hint": None, "weak": bool(desc & N_WEAK_REF)})
        shown += 1
    if cut:
        limits.append({"what": cut, "shown": shown, "total": total})
    return libs


def _undefined(data: bytes, h: MachO, note: Errors) -> Iterator[tuple[int, int, int]]:
    """The undefined external symbols [nlist.h N_UNDF with N_EXT and n_value 0; not N_STAB] as (index, n_strx, n_desc), from the
    symbol table [loader.h struct symtab_command], within the dysymtab's undefined range when there is one [loader.h
    struct dysymtab_command iundefsym, nundefsym]."""
    st = h.symtab
    if st is None:
        return
    nl = 16 if h.bits == 64 else 12  # [nlist.h struct nlist / struct nlist_64]
    lo, hi = 0, st.nsyms
    d = h.dysymtab
    if d is not None:
        lo, hi = d.iundefsym, d.iundefsym + d.nundefsym
        if hi > st.nsyms:
            note.add(f"dysymtab: iundefsym {d.iundefsym} + nundefsym {d.nundefsym} passes nsyms {st.nsyms}")
            hi = st.nsyms
        lo = min(lo, hi)
    fit = max((len(data) - st.symoff) // nl, 0)
    if hi > fit:
        note.add(f"symbols: nsyms {st.nsyms}; {fit} fit before the end of the file")
        hi = max(fit, lo)
    fmt = h.endian + ("IBBHQ" if h.bits == 64 else "IBBHI")
    view = memoryview(data)[st.symoff + lo * nl : st.symoff + hi * nl]
    for i, (strx, n_type, _, desc, value) in enumerate(struct.iter_unpack(fmt, view), lo):
        # [nlist.h] "Common symbols are represented by undefined (N_UNDF) external (N_EXT) types who's values
        # (n_value) are non-zero", their n_desc holding GET_COMM_ALIGN, not a library ordinal: not imports (Ruling U)
        if not n_type & N_STAB and n_type & N_TYPE == N_UNDF and n_type & N_EXT and value == 0:
            yield i, strx, desc


def _symbol_name(data: bytes, h: MachO, i: int, strx: int, note: Errors) -> str | None:
    """[nlist.h struct nlist] n_strx, "index into the string table" [loader.h struct symtab_command stroff, strsize];
    read up to a NUL, at most MAX_NAME bytes; None when the index is outside the table or the file."""
    st = h.symtab
    assert st is not None
    if strx >= st.strsize:
        note.add(f"symbol {i}: string index 0x{strx:x} is past the string table (0x{st.strsize:x} bytes)")
        return None
    start = st.stroff + strx
    if start >= len(data):
        note.add(f"symbol {i}: string index 0x{strx:x} is past the end of the file")
        return None
    end = min(st.stroff + st.strsize, len(data), start + MAX_NAME)
    stop = data.find(b"\0", start, end)
    return data[start : end if stop == -1 else stop].decode("utf-8", "replace")


def _uleb(b: bytes, p: int, end: int) -> tuple[int | str, int]:
    """A uleb128 at `p` before `end`: (its value, or why there is none; the offset after the last byte read)."""
    v = shift = 0
    while p < end:
        x = b[p]
        p += 1
        v |= (x & 0x7F) << shift
        shift += 7
        if v >> 64 or (x & 0x80 and shift >= 70):
            return "is longer than 64 bits", p
        if not x & 0x80:
            return v, p
    return "runs past the end of its bytes", p


class _Stop(Exception):
    """A node that cannot be read on: why, and where the reading stopped."""

    def __init__(self, why: str, at: int) -> None:
        super().__init__(why)
        self.at = at


class _Trie:
    """[loader.h struct dyld_info_command] the export trie: "The export area is a stream of nodes. The first node
    sequentially is the start node"; a child edge's "uleb128 offset for the node" counts from the start of the export
    area (design Ruling 9). Each byte is read for one node only (`taken`): a node in bytes another node took (a cycle,
    a node reached twice, overlapping nodes) is an error and not read, so a crafted trie costs about its size."""

    def __init__(self, blob: bytes) -> None:
        self.b = blob
        self.n = len(blob)
        self.taken = bytearray(self.n)
        self.at = 0  # how far the node being read has read

    def _free(self, p: int, q: int) -> None:
        t = self.taken.find(1, p, q)
        if t != -1:
            raise _Stop(f"its bytes at 0x{t:x} are another node's", t)
        self.at = q

    def _uleb(self, p: int, what: str) -> int:
        """A uleb128 at `p` in bytes no other node took; `at` moves past it."""
        v, q = _uleb(self.b, p, self.n)
        self._free(p, q)
        if isinstance(v, str):
            raise _Stop(f"{what} (uleb128 at 0x{p:x}) {v}", q)
        return v

    def _cstr(self, p: int, what: str) -> int:
        """The offset of the NUL ending a string at `p`, before the end and before any byte taken; scanned in growing
        windows so a long string costs a few times its length."""
        w = 64
        while p < self.n:
            stop = min(p + w, self.n)
            t = self.taken.find(1, p, stop)
            q = self.b.find(0, p, stop if t == -1 else t)
            if q != -1:
                self.at = q + 1
                return q
            if t != -1:
                raise _Stop(f"{what} runs into bytes at 0x{t:x}, another node's", t)
            p, w = stop, w * 2
        raise _Stop(f"{what} has no NUL before the end of the trie", self.n)

    def node(self, off: int, prefix: bytes) -> tuple[tuple[int, int] | None, list[tuple[int, bytes]], list[str]]:
        """The node at `off`: its exported info's range, its edges (child offset, name so far, cut after MAX_NAME + 1
        bytes) and the errors of edges that point past the trie. Raises _Stop; `at` is how far it read."""
        b, n = self.b, self.n
        self.at = off
        if self.taken[off]:
            raise _Stop(
                "its offset is in bytes already read for a node (a cycle, or nodes reached twice or overlapping)", off
            )
        # "Nodes for a symbol start with a uleb128 that is the length of the exported symbol information"
        size = self._uleb(off, "the exported info's size")
        p = self.at
        if size > n - p:  # only the size was read: the bytes after it stay free for other nodes
            raise _Stop(f"exported info of 0x{size:x} bytes passes the end of the trie", p)
        self._free(p, p + size)
        info = (p, p + size) if size else None
        p += size
        # "a byte of how many edges (0-255) that this node has leaving it"
        if p >= n:
            raise _Stop("the edge count passes the end of the trie", p)
        self._free(p, p + 1)
        count = b[p]
        p += 1
        kids: list[tuple[int, bytes]] = []
        past: list[str] = []
        room = max(MAX_NAME + 1 - len(prefix), 0)
        for k in range(count):
            # "Each edge is a zero terminated UTF8 of the addition chars in the symbol, followed by a uleb128 offset
            # for the node that edge points to"
            q = self._cstr(p, f"edge {k}'s label")
            label = b[p : min(q, p + room)]
            child = self._uleb(q + 1, f"edge {k}'s node offset")
            p = self.at
            if child >= n:
                past.append(f"edge {k} points to 0x{child:x}, past the trie (0x{n:x} bytes)")
            else:
                kids.append((child, prefix + label))
        return info, kids, past


def exports(data: bytes, h: MachO, note: Errors, limits: list[dict[str, Any]], budget: Budget) -> list[dict[str, Any]]:
    """The exported symbols of the trie at LC_DYLD_EXPORTS_TRIE, else at dyld_info's export_off [loader.h], walked
    with an explicit stack. `rva` is the offset "from the mach_header for the image"; a re-export's `forwarder` is
    "<ordinal>:<name>"; a stub and resolver give `rva` the stub offset and `resolver` the resolver offset. Caps:
    MAX_TRIE_NODES nodes, MAX_EXPORTS rows, the `budget` of text; each recorded in `limits`."""
    if h.filetype == MH_OBJECT:  # [loader.h MH_OBJECT]: no header address to count from
        return []
    src = next(((x.dataoff, x.datasize) for x in h.linkedit if x.cmd == LC_DYLD_EXPORTS_TRIE), None)
    if src is None and h.dyld_info is not None:
        src = (h.dyld_info.export_off, h.dyld_info.export_size)
    if src is None or src[1] == 0 or src[0] >= len(data):
        return []
    t = _Trie(data[src[0] : src[0] + src[1]])
    out: list[dict[str, Any]] = []
    total = 0
    refs = 1  # node references found: the start node and each edge to a node inside the trie
    cut = ""
    long_name = False
    dropped = 0

    def say(msg: str) -> None:
        nonlocal dropped
        if dropped or len(note.items) >= MAX_ERRORS - 2:  # room for the two notes after the walk
            dropped += 1
        else:
            note.add(msg)

    stack: list[tuple[int, bytes]] = [(0, b"")]
    while stack:
        off, prefix = stack.pop()
        where = f"export trie: node 0x{off:x}"
        try:
            info, kids, past = t.node(off, prefix)
        except _Stop as e:
            say(f"{where}: {e}")
            t.taken[off : e.at] = b"\1" * (e.at - off)
            continue
        t.taken[off : t.at] = b"\1" * (t.at - off)
        for x in past:
            say(f"{where}: {x}")
        for k in reversed(kids):  # walked in edge order
            refs += 1
            if refs <= MAX_TRIE_NODES:
                stack.append(k)
        if info is None:
            continue
        total += 1
        if cut:
            continue
        if len(out) == MAX_EXPORTS:
            cut = "exports"
            continue
        long_name = long_name or len(prefix) > MAX_NAME
        row = _export(t.b, info, prefix[:MAX_NAME].decode("utf-8", "replace"), where, say)
        if row is None:
            continue
        if not budget.take(row["name"], row["forwarder"]):
            cut = "table_text"
            continue
        out.append(row)
    if refs > MAX_TRIE_NODES:  # the total is the references found in the nodes walked
        limits.append({"what": "export_trie_nodes", "shown": MAX_TRIE_NODES, "total": refs})
    if long_name:
        note.add(f"export trie: a symbol name is longer than {MAX_NAME} bytes; cut")
    if dropped:
        note.add(f"export trie: {dropped} more errors not listed")
    if cut:
        limits.append({"what": cut, "shown": len(out), "total": total})
    return out


def _export(
    b: bytes, info: tuple[int, int], name: str, where: str, say: Callable[[str], None]
) -> dict[str, Any] | None:
    """One node's exported info [loader.h, the export-trie comment of struct dyld_info_command]: "a uleb128 containing
    flags", then an offset "from the mach_header for the image", or for EXPORT_SYMBOL_FLAGS_REEXPORT "a uleb128 encoded
    library ordinal, then a zero terminated UTF8 string" ("If the string is zero length ... with the same name"), or
    for EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER "two uleb128s: the stub offset and the resolver offset"."""
    p, end = info
    vals: list[int] = []
    flags, p = _uleb(b, p, end)
    if isinstance(flags, str):
        say(f"{where}: flags uleb128 {flags}")
        return None
    if flags & ~_EXPORT_FLAGS:
        say(f"{where}: flags 0x{flags:x} has bits loader.h does not name")
    kind = _EXPORT_KINDS.get(flags & EXPORT_KIND_MASK)
    if kind is None:
        say(f"{where}: kind {flags & EXPORT_KIND_MASK} is not one loader.h names")
    want = 2 if flags & (EXPORT_REEXPORT | EXPORT_STUB_AND_RESOLVER) == EXPORT_STUB_AND_RESOLVER else 1
    for _ in range(want):
        v, p = _uleb(b, p, end)
        if isinstance(v, str):
            say(f"{where}: exported info uleb128 {v}")
            return None
        vals.append(v)
    row: dict[str, Any] = {"ordinal": None, "name": name, "rva": hexs(vals[0]), "forwarder": None}
    if flags & EXPORT_REEXPORT:
        q = b.find(0, p, end)
        if q == -1:
            say(f"{where}: re-export name has no NUL in the exported info")
            q = end
        if q - p > MAX_NAME:
            say(f"{where}: re-export name is longer than {MAX_NAME} bytes; cut")
        other = b[p : min(q, p + MAX_NAME)].decode("utf-8", "replace")
        row["rva"] = hexs(0)  # prosector's choice: loader.h gives a re-export no offset, and `rva` is required
        row["forwarder"] = f"{vals[0]}:{other or name}"
    elif want == 2:
        row["resolver"] = hexs(vals[1])
    if kind is not None and kind != "regular":
        row["kind"] = kind
    return row


def _thin_base(fsize: int, errors: list[str]) -> dict[str, Any]:
    return {"schema": SCHEMA_3, "parser": {"name": "format-inspector", "version": __version__}, "format": "macho",
            "file_size": fsize, "errors": errors, "regions": [], "mappings": [], "limits": []}  # fmt: skip


def layout_thin(data: bytes, budget: Budget) -> dict[str, Any]:
    """The `@3` model of a thin Mach-O file, mapped as loader.h states it. `budget` is the table text still to be
    shown, shared by the members of a universal file (imports and exports spend it)."""
    fsize = len(data)
    h = parse(data)
    if isinstance(h, str):
        return _thin_base(fsize, [h])
    errs = Errors()
    for n in h.notes:
        errs.add(n)
    limits: list[dict[str, Any]] = list(h.limits)
    regions: list[Region] = []
    mappings: list[dict[str, Any]] = []
    covered: list[tuple[int, int]] = []
    space = 1 << h.bits
    obj = h.filetype == MH_OBJECT

    def cover(f: tuple[int, int] | None) -> None:
        if f is not None:
            covered.append((f[0], f[0] + f[1]))

    def placed(f: tuple[int, int] | None) -> tuple[tuple[int, int] | None, dict[str, str]]:
        """[loader.h struct segment_command]: "The file is mapped starting at fileoff to the beginning of the segment
        in memory, vmaddr": a file range wholly inside a segment's mapped bytes has the address it maps to."""
        if f is None:
            return None, {}
        for s in h.segments:
            if s.fileoff <= f[0] and f[0] + f[1] <= s.fileoff + min(s.filesize, s.vmsize):
                return (s.vmaddr + f[0] - s.fileoff, f[1]), {"mem_via": f"seg:{s.index}"}
        return None, {}

    def file_region(rid: str, kind: str, name: str, off: int, size: int, attrs: dict[str, Any],
                    place: bool = True) -> Region | None:  # fmt: skip
        if size <= 0:
            return None
        f = clip(off, size, fsize)
        if f is None:
            errs.add(f"{rid}: offset 0x{off:x} is past the end of the file")
            return None
        if off + size > fsize:
            errs.add(f"{rid}: 0x{size:x} bytes from 0x{off:x} pass the end of the file")
        cover(f)
        mem, via = placed(f) if place else (None, {})
        r = region(rid, kind, name, f, mem, attrs={**attrs, **via})
        regions.append(r)
        return r

    # [loader.h struct mach_header(_64)]; [loader.h MH_OBJECT]: "the mach_header and load commands are not part of
    # the segment"
    file_region("mach_header", "mach_header", "Mach-O header", 0, h.header_size,
                {"magic": hexs(int.from_bytes(data[:4], "little" if h.little else "big")), "flags": hexs(h.flags)},
                not obj)  # fmt: skip
    file_region("load_commands", "load_commands", "Load commands", h.header_size, h.sizeofcmds,
                {"ncmds": hexs(h.ncmds), "sizeofcmds": hexs(h.sizeofcmds)}, not obj)  # fmt: skip

    # [loader.h struct segment_command(_64)]: fileoff..+filesize maps at vmaddr..+vmsize; "The rest of the memory of
    # the segment, if any, is allocated zero fill on demand"
    for s in h.segments:
        sid = f"seg:{s.index}"
        perms = _perms(s.initprot)
        f = clip(s.fileoff, s.filesize, fsize)
        if s.filesize and s.fileoff + s.filesize > fsize:
            errs.add(f"{sid}: file range passes the end of the file")
        cover(f)
        if s.vmaddr + s.vmsize > space:
            errs.add(f"{sid}: memory range passes the end of the {h.bits}-bit address space")
        if s.filesize > s.vmsize:
            errs.add(f"{sid}: filesize 0x{s.filesize:x} is larger than vmsize 0x{s.vmsize:x}; loader.h: vmsize "
                     "\"maybe equal to or larger than\" filesize")  # fmt: skip
        regions.append(
            region(sid, "segment", s.name, f, (s.vmaddr, s.vmsize) if s.vmsize else None, perms,
                   {"index": s.index, "maxprot": hexs(s.maxprot), "initprot": hexs(s.initprot), "flags": hexs(s.flags),
                    "vmaddr": hexs(s.vmaddr), "vmsize": hexs(s.vmsize), "fileoff": hexs(s.fileoff),
                    "filesize": hexs(s.filesize)})
        )  # fmt: skip
        zero = max(s.vmsize - s.filesize, 0)
        mf = clip(s.fileoff, min(s.filesize, s.vmsize), fsize)
        mappings.append({"segment": sid, "file": {"offset": mf[0] if mf else min(s.fileoff, fsize),
                                                  "size": mf[1] if mf else 0},
                         "mem": {"addr": hexs(s.vmaddr), "size": hexs(s.vmsize)}, "zero_fill": hexs(zero)})  # fmt: skip
        if zero:
            regions.append(region(f"zero:{s.index}", "zero_fill", "zero fill", None, (s.vmaddr + s.filesize, zero),
                                  perms, {"segment": sid}))  # fmt: skip
        # [loader.h struct section(_64)]: addr/size in memory, offset in the file; zero-fill types have no file bytes
        for x in s.sections:
            xid = f"sect:{s.index}.{x.index}"
            has_file = not x.zero_fill and x.size > 0
            xf = clip(x.offset, x.size, fsize) if has_file else None
            if has_file and x.offset + x.size > fsize:
                errs.add(f"{xid}: file range passes the end of the file")
            cover(xf)
            if x.addr + x.size > space:
                errs.add(f"{xid}: memory range passes the end of the {h.bits}-bit address space")
            out: list[str] = []
            if not (s.vmaddr <= x.addr and x.addr + x.size <= s.vmaddr + s.vmsize):
                out.append("memory")
            if has_file and not (s.fileoff <= x.offset and x.offset + x.size <= s.fileoff + s.filesize):
                out.append("file")
            if out:
                errs.add(f"{xid}: lies outside its segment {sid} ({' and '.join(out)} range)")
            regions.append(
                region(xid, "section", f"{x.segname},{x.sectname}", xf, (x.addr, x.size), perms,
                       {"type": named(_S_TYPES, x.type), "attributes": _names(_S_ATTRS, x.flags & ~SECTION_TYPE),
                        "align": hexs(x.align), "reloff": hexs(x.reloff), "nreloc": hexs(x.nreloc)})
            )  # fmt: skip

    # the blobs the load commands name (loader.h: "in the __LINKEDIT segment"); overlaps kept, with an error
    seen: dict[str, int] = {}
    blobs: list[tuple[int, int, str]] = []
    named_ranges = [x for x in _ranges(h) if x[3] > 0]
    if len(named_ranges) > MAX_DATA_REGIONS:
        limits.append({"what": "linkedit_data", "shown": MAX_DATA_REGIONS, "total": len(named_ranges)})
    for name, cmd, off, size, count in named_ranges[:MAX_DATA_REGIONS]:
        k = seen.get(name, 0)
        seen[name] = k + 1
        rid = f"le:{name}" if k == 0 else f"le:{name}:{k}"
        attrs: dict[str, Any] = {"cmd": LC_NAMES[cmd], "offset": hexs(off), "size": hexs(size)}
        if count is not None:
            attrs["count"] = hexs(count)
        r = file_region(rid, "linkedit_data", name, off, size, attrs)
        if r is not None:
            blobs.append((off, off + size, rid))
    blobs.sort()
    last: tuple[int, int, str] | None = None
    for b in blobs:
        if last is not None and b[0] < last[1]:
            errs.add(f"{b[2]} overlaps {last[2]}")
        if last is None or b[1] > last[1]:
            last = b

    # [loader.h struct encryption_info_command(_64)]: cryptid "0 means not-encrypted yet"
    k = 0
    crypt = [c for c in h.encryption if c.cryptid != 0 and c.cryptsize > 0]
    if len(crypt) > MAX_DATA_REGIONS:
        limits.append({"what": "encrypted", "shown": MAX_DATA_REGIONS, "total": len(crypt)})
    for c in crypt[:MAX_DATA_REGIONS]:
        attrs = {"cmd": LC_NAMES[c.cmd], "cryptoff": hexs(c.cryptoff), "cryptsize": hexs(c.cryptsize),
                 "cryptid": hexs(c.cryptid)}  # fmt: skip
        if file_region(f"enc:{k}", "encrypted", "encrypted", c.cryptoff, c.cryptsize, attrs) is not None:
            k += 1

    # [loader.h struct fileset_entry_command]: "file offset of the dylib", "memory address of the dylib"; listed with
    # the member's own header and load commands, not walked
    if len(h.filesets) > MAX_DATA_REGIONS:
        limits.append({"what": "fileset_entries", "shown": MAX_DATA_REGIONS, "total": len(h.filesets)})
    for i, fe in enumerate(h.filesets[:MAX_DATA_REGIONS]):
        fid = f"fse:{i}"
        # fileset_entry_command states no size: the extent shown is prosector's choice, the member's own header
        attrs = {"vmaddr": hexs(fe.vmaddr), "fileoff": hexs(fe.fileoff),
                 "extent": "the member's mach header and load commands (fileset_entry_command states no size)"}  # fmt: skip
        f = mem = None
        if fe.fileoff >= fsize:
            errs.add(f"{fid}: fileoff 0x{fe.fileoff:x} is past the end of the file")
        else:
            inner = parse(data[fe.fileoff : fe.fileoff + 32])
            if isinstance(inner, str):
                errs.add(f"{fid}: no Mach-O header at fileoff 0x{fe.fileoff:x}")
            else:
                f = clip(fe.fileoff, inner.header_size + inner.sizeofcmds, fsize)
                if f is not None:
                    cover(f)
                    mem = (fe.vmaddr, f[1])
        regions.append(region(fid, "fileset_entry", fe.entry_id, f, mem, attrs=attrs))

    gaps_and_overlay(covered, fsize, regions, limits)
    regions.sort(key=sort_key)

    imps = imports(data, h, errs, limits, budget)
    exps = exports(data, h, errs, limits, budget)
    entry, entry_command = _entry(h, errs)
    model = _thin_base(fsize, [])
    model.update({
        "class": f"MACHO{h.bits}",
        "endian": "little" if h.little else "big",
        "type": named(_FILETYPES, h.filetype),
        "machine": hexs(h.cputype),
        "machine_name": arch_name(h.cputype, h.cpusubtype),
        "entry": hexs(entry or 0),
        "entry_region": None if entry is None or obj else _entry_region(h, entry),
        "macho": {
            "filetype": named(_FILETYPES, h.filetype),
            "flags": _names(_MH_FLAGS, h.flags),
            "cputype": cpu_type_name(h.cputype),
            "cpusubtype": cpu_subtype_name(h.cputype, h.cpusubtype),
            "header_addr": None if h.header_addr is None else hexs(h.header_addr),
            # [loader.h struct entry_point_command] LC_MAIN, else [loader.h struct thread_command] LC_UNIXTHREAD: the
            # command `entry` comes from (null: neither read), and whether it gave an address
            "entry_command": entry_command,
            "entry_found": entry is not None,
            "thread_states": [{"cmd": LC_NAMES[t.cmd], "flavor": hexs(t.flavor), "count": t.count,
                               "pc": None if t.pc is None else hexs(t.pc)} for t in h.threads],
        },
        "regions": regions,
        "mappings": mappings,
        "imports": imps,
        "exports": exps,
        "limits": limits,
        "errors": errs.result(),
    })  # fmt: skip
    return model


def _entry(h: MachO, errs: Errors) -> tuple[int | None, str | None]:
    """The entry address (None: none given) and the command it comes from (None: neither read). [loader.h struct
    entry_point_command]: LC_MAIN's entryoff is the "file (__TEXT) offset of main()": __TEXT's vmaddr - fileoff +
    entryoff. Else [loader.h LC_UNIXTHREAD]: the PC of its first state that is the CPU type's."""
    space = 1 << h.bits
    thread_pc = next((t.pc for t in h.threads if t.cmd == LC_UNIXTHREAD and t.pc is not None), None)
    unix = any(c.cmd == LC_UNIXTHREAD for c in h.commands)
    main = h.main
    if main is not None:
        if len(h.mains) > 1:
            errs.add(f"{len(h.mains)} LC_MAIN commands; the entry is the first's")
        entry: int | None = None
        text = next((s for s in h.segments if s.name == "__TEXT"), None)
        if text is None:
            errs.add("LC_MAIN: no __TEXT segment to count entryoff from")
        else:
            e = text.vmaddr - text.fileoff + main.entryoff
            if 0 <= e < space:
                entry = e
            else:
                errs.add(f"LC_MAIN: entryoff 0x{main.entryoff:x} from __TEXT is outside the {h.bits}-bit address space")
        if unix:
            pc = "no PC" if thread_pc is None else f"PC {hexs(thread_pc)}"
            errs.add(f"LC_MAIN and LC_UNIXTHREAD are both present: the entry is LC_MAIN's; LC_UNIXTHREAD's {pc} is "
                     "listed in macho.thread_states")  # fmt: skip
        return entry, "LC_MAIN"
    if unix:
        if sum(c.cmd == LC_UNIXTHREAD for c in h.commands) > 1:
            errs.add("more than one LC_UNIXTHREAD; the entry is the first PC read")
        if thread_pc is None:
            errs.add(f"LC_UNIXTHREAD: no thread state of CPU type {arch_name(h.cputype, h.cpusubtype)} gives a PC")
        return thread_pc, "LC_UNIXTHREAD"
    return None, None


def _entry_region(h: MachO, e: int) -> str | None:
    """The smallest section holding the entry, else the segment holding it."""
    best: Section | None = None
    for s in h.segments:
        for x in s.sections:
            if x.size and x.addr <= e < x.addr + x.size and (best is None or x.size < best.size):
                best = x
    if best is not None:
        return f"sect:{best.seg}.{best.index}"
    seg = next((s for s in h.segments if s.vmaddr <= e < s.vmaddr + s.vmsize), None)
    return None if seg is None else f"seg:{seg.index}"
