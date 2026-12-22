"""Test helper: builds thin Mach-O bytes with struct, laid out as Apple's headers state (loader.h, nlist.h,
machine.h, the thread_status.h / _structs.h pairs). Nothing here is committed as a binary.

Layout: [mach_header(_64)][load commands][zero bytes up to `size`][bytes placed at chosen offsets][overlay].
A `G` carries the word size and byte order; its methods return one load command each.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any

# [loader.h MH_MAGIC, MH_MAGIC_64]
MH_MAGIC, MH_MAGIC_64 = 0xFEEDFACE, 0xFEEDFACF
# [loader.h MH_OBJECT ...] file types
MH_OBJECT, MH_EXECUTE, MH_DYLIB, MH_FILESET = 0x1, 0x2, 0x6, 0xC
# [loader.h MH_NOUNDEFS, MH_DYLDLINK, MH_TWOLEVEL, MH_PIE]
MH_NOUNDEFS, MH_DYLDLINK, MH_TWOLEVEL, MH_PIE = 0x1, 0x4, 0x80, 0x200000
# [machine.h CPU_TYPE_*]
CPU_X86, CPU_X86_64, CPU_ARM, CPU_ARM64, CPU_ARM64_32, CPU_PPC = 7, 0x01000007, 12, 0x0100000C, 0x0200000C, 18
# [loader.h LC_*]
LC_SEGMENT, LC_SYMTAB, LC_THREAD, LC_UNIXTHREAD, LC_DYSYMTAB = 0x1, 0x2, 0x4, 0x5, 0xB
LC_SEGMENT_64, LC_CODE_SIGNATURE, LC_ENCRYPTION_INFO, LC_DYLD_INFO_ONLY = 0x19, 0x1D, 0x21, 0x80000022
LC_FUNCTION_STARTS, LC_MAIN, LC_ENCRYPTION_INFO_64, LC_UUID = 0x26, 0x80000028, 0x2C, 0x1B
LC_DYLD_EXPORTS_TRIE, LC_DYLD_CHAINED_FIXUPS, LC_FILESET_ENTRY = 0x80000033, 0x80000034, 0x80000035
LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB = (
    0xC,
    0x80000018,
    0x8000001F,
    0x20,
    0x80000023,
)
# [nlist.h N_STAB, N_EXT, N_UNDF, N_SECT, N_WEAK_REF]
N_STAB, N_EXT, N_UNDF, N_SECT, N_WEAK_REF = 0xE0, 0x01, 0x0, 0xE, 0x0040
# [loader.h EXPORT_SYMBOL_FLAGS_*]
EXPORT_THREAD_LOCAL, EXPORT_ABSOLUTE, EXPORT_WEAK_DEFINITION, EXPORT_REEXPORT, EXPORT_STUB_AND_RESOLVER = (
    0x01,
    0x02,
    0x04,
    0x08,
    0x10,
)
# [loader.h S_* section types and attributes]
S_REGULAR, S_ZEROFILL, S_GB_ZEROFILL, S_THREAD_LOCAL_ZEROFILL = 0x0, 0x1, 0xC, 0x12
S_ATTR_PURE_INSTRUCTIONS, S_ATTR_SOME_INSTRUCTIONS = 0x80000000, 0x400
# [thread_status.h] flavors
X86_THREAD_STATE32, X86_THREAD_STATE64, X86_THREAD_STATE = 1, 4, 7
ARM_THREAD_STATE, ARM_THREAD_STATE64, ARM_THREAD_STATE32 = 1, 6, 9


def name16(s: str) -> bytes:
    return s.encode().ljust(16, b"\0")[:16]


@dataclass(frozen=True)
class G:
    bits: int = 64
    big: bool = False

    @property
    def e(self) -> str:
        return ">" if self.big else "<"

    @property
    def w(self) -> str:
        return "Q" if self.bits == 64 else "I"

    def pack(self, fmt: str, *v: int | bytes) -> bytes:
        return struct.pack(self.e + fmt, *v)

    def cmd(self, cmd: int, body: bytes, cmdsize: int | None = None) -> bytes:
        """[loader.h struct load_command]: cmd, cmdsize, then the body, padded to 4 / 8 bytes."""
        a = 8 if self.bits == 64 else 4
        body = body + bytes(-(8 + len(body)) % a)
        return self.pack("II", cmd, 8 + len(body) if cmdsize is None else cmdsize) + body

    def sect(
        self, sectname: str, segname: str, addr: int, size: int, offset: int, flags: int = 0, align: int = 0,
        reloff: int = 0, nreloc: int = 0,
    ) -> bytes:  # fmt: skip
        """[loader.h struct section / struct section_64]."""
        tail = self.pack(f"{self.w}{self.w}IIIIIII", addr, size, offset, align, reloff, nreloc, flags, 0, 0)
        if self.bits == 64:
            tail += self.pack("I", 0)
        return name16(sectname) + name16(segname) + tail

    def seg(
        self, name: str, vmaddr: int, vmsize: int, fileoff: int, filesize: int, *, maxprot: int = 7,
        initprot: int = 5, flags: int = 0, sections: list[bytes] | None = None, nsects: int | None = None,
    ) -> bytes:  # fmt: skip
        """[loader.h struct segment_command / segment_command_64]."""
        secs = sections or []
        n = len(secs) if nsects is None else nsects
        body = name16(name) + self.pack(f"{self.w * 4}iiII", vmaddr, vmsize, fileoff, filesize, maxprot, initprot,
                                        n, flags)  # fmt: skip
        return self.cmd(LC_SEGMENT_64 if self.bits == 64 else LC_SEGMENT, body + b"".join(secs))

    def symtab(self, symoff: int, nsyms: int, stroff: int, strsize: int) -> bytes:
        """[loader.h struct symtab_command]."""
        return self.cmd(LC_SYMTAB, self.pack("IIII", symoff, nsyms, stroff, strsize))

    def dysymtab(self, **f: int) -> bytes:
        """[loader.h struct dysymtab_command]: 18 fields, zero unless named."""
        names = ("ilocalsym nlocalsym iextdefsym nextdefsym iundefsym nundefsym tocoff ntoc modtaboff nmodtab "
                 "extrefsymoff nextrefsyms indirectsymoff nindirectsyms extreloff nextrel locreloff nlocrel").split()  # fmt: skip
        return self.cmd(LC_DYSYMTAB, self.pack("18I", *(f.get(k, 0) for k in names)))

    def dyld_info(self, **f: int) -> bytes:
        """[loader.h struct dyld_info_command]."""
        names = [f"{k}_{x}" for k in ("rebase", "bind", "weak_bind", "lazy_bind", "export") for x in ("off", "size")]
        return self.cmd(LC_DYLD_INFO_ONLY, self.pack("10I", *(f.get(k, 0) for k in names)))

    def linkedit(self, cmd: int, dataoff: int, datasize: int) -> bytes:
        """[loader.h struct linkedit_data_command]."""
        return self.cmd(cmd, self.pack("II", dataoff, datasize))

    def dylib(self, name: str, cmd: int = LC_LOAD_DYLIB) -> bytes:
        """[loader.h struct dylib_command]: struct dylib (name lc_str, timestamp, current and compatibility version),
        the name after the 24-byte structure."""
        return self.cmd(cmd, self.pack("IIII", 24, 2, 0x10000, 0x10000) + name.encode() + b"\0")

    def nlist(self, strx: int, n_type: int, n_sect: int = 0, n_desc: int = 0, n_value: int = 0) -> bytes:
        """[nlist.h struct nlist / struct nlist_64]: n_strx, n_type, n_sect, n_desc, n_value."""
        return self.pack(f"IBBH{self.w}", strx, n_type, n_sect, n_desc, n_value)

    def main(self, entryoff: int, stacksize: int = 0) -> bytes:
        """[loader.h struct entry_point_command]."""
        return self.cmd(LC_MAIN, self.pack("QQ", entryoff, stacksize))

    def thread(self, triples: list[tuple[int, bytes]], cmd: int = LC_UNIXTHREAD) -> bytes:
        """[loader.h struct thread_command]: flavor, count (of uint32_t), state; repeated."""
        body = b"".join(self.pack("II", fl, len(st) // 4) + st for fl, st in triples)
        return self.cmd(cmd, body)

    def encryption(self, cryptoff: int, cryptsize: int, cryptid: int) -> bytes:
        """[loader.h struct encryption_info_command / encryption_info_command_64]."""
        if self.bits == 64:
            return self.cmd(LC_ENCRYPTION_INFO_64, self.pack("IIII", cryptoff, cryptsize, cryptid, 0))
        return self.cmd(LC_ENCRYPTION_INFO, self.pack("III", cryptoff, cryptsize, cryptid))

    def fileset(self, vmaddr: int, fileoff: int, entry_id: str) -> bytes:
        """[loader.h struct fileset_entry_command]: the id string after the 32-byte structure (lc_str offset 32)."""
        return self.cmd(LC_FILESET_ENTRY, self.pack("QQII", vmaddr, fileoff, 32, 0) + entry_id.encode() + b"\0")

    # thread states ([i386-_structs.h], [arm-_structs.h]): all registers zero but the PC
    def x86_32(self, eip: int) -> bytes:
        """_STRUCT_X86_THREAD_STATE32: 16 words, __eip the 11th."""
        return self.pack("16I", *([0] * 10 + [eip] + [0] * 5))

    def x86_64(self, rip: int) -> bytes:
        """_STRUCT_X86_THREAD_STATE64: 21 64-bit registers, __rip the 17th."""
        return self.pack("21Q", *([0] * 16 + [rip] + [0] * 4))

    def arm32(self, pc: int) -> bytes:
        """_STRUCT_ARM_THREAD_STATE: r[13], sp, lr, pc, cpsr."""
        return self.pack("17I", *([0] * 15 + [pc, 0]))

    def arm64(self, pc: int) -> bytes:
        """_STRUCT_ARM_THREAD_STATE64: x[29], fp, lr, sp, pc, cpsr, pad."""
        return self.pack("33QII", *([0] * 32 + [pc, 0, 0]))

    def hdr_state(self, flavor: int, state: bytes) -> bytes:
        """x86_state_hdr / arm_state_hdr (flavor, count) then the state [thread_status.h]."""
        return self.pack("II", flavor, len(state) // 4) + state

    def header(self, cputype: int, cpusubtype: int, filetype: int, ncmds: int, sizeofcmds: int, flags: int) -> bytes:
        """[loader.h struct mach_header / mach_header_64]."""
        magic = MH_MAGIC_64 if self.bits == 64 else MH_MAGIC
        h = self.pack("7I", magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags)
        return h + (self.pack("I", 0) if self.bits == 64 else b"")

    def file(
        self, commands: list[bytes], *, cputype: int | None = None, cpusubtype: int = 3, filetype: int = MH_EXECUTE,
        flags: int = MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE, ncmds: int | None = None,
        sizeofcmds: int | None = None, size: int = 0, extra: list[tuple[int, bytes]] | None = None,
        overlay: bytes = b"",
    ) -> bytes:  # fmt: skip
        cpu = (CPU_X86_64 if self.bits == 64 else CPU_X86) if cputype is None else cputype
        body = b"".join(commands)
        h = self.header(cpu, cpusubtype, filetype, len(commands) if ncmds is None else ncmds,
                        len(body) if sizeofcmds is None else sizeofcmds, flags)  # fmt: skip
        out = bytearray(h + body)
        out.extend(bytes(max(size - len(out), 0)))
        for off, b in extra or []:
            if off + len(b) > len(out):
                out.extend(bytes(off + len(b) - len(out)))
            out[off : off + len(b)] = b
        return bytes(out) + overlay


TEXT_ADDR = 0x100000000


def minimal(g: G | None = None, *, entry: bool = True, more: list[bytes] | None = None, **kw: Any) -> bytes:
    """An executable: __PAGEZERO, __TEXT (from file offset 0, holding __text at 0xf00), __LINKEDIT at 0x4000
    (0x100 bytes), LC_MAIN at __text. 64-bit addresses at 0x100000000, 32-bit at 0x1000."""
    g = g or G()
    base = TEXT_ADDR if g.bits == 64 else 0x1000
    cmds = [
        g.seg("__PAGEZERO", 0, base, 0, 0, maxprot=0, initprot=0),
        g.seg("__TEXT", base, 0x4000, 0, 0x4000, maxprot=5, initprot=5, sections=[
            g.sect("__text", "__TEXT", base + 0xF00, 0x10, 0xF00, S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS, 4),
        ]),
        g.seg("__LINKEDIT", base + 0x4000, 0x4000, 0x4000, 0x100, maxprot=1, initprot=1),
    ]  # fmt: skip
    if entry:
        cmds.append(g.main(0xF00))
    cmds += more or []
    return g.file(cmds, size=0x4100, extra=[(0xF00, b"\xc3" * 0x10)], **kw)


# [fat.h FAT_MAGIC, FAT_CIGAM], [fat-cctools.h FAT_MAGIC_64, FAT_CIGAM_64]
FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64 = 0xCAFEBABE, 0xBEBAFECA, 0xCAFEBABF, 0xBFBAFECA


def arch(cputype: int, cpusubtype: int, offset: int, size: int, align: int, magic64: bool = False) -> bytes:
    """[fat.h struct fat_arch] / [fat-cctools.h struct fat_arch_64] (reserved 0), big-endian."""
    if magic64:
        return struct.pack(">IIQQII", cputype, cpusubtype, offset, size, align, 0)
    return struct.pack(">IIIII", cputype, cpusubtype, offset, size, align)


def arch_size(magic64: bool = False) -> int:
    return 32 if magic64 else 20


def universal(members: list[bytes], magic64: bool = False, *, align: int = 12, nfat_arch: int | None = None) -> bytes:
    """[fat.h struct fat_header] then one arch entry per member, big-endian ("always ... big-endian"); each member at
    the next multiple of 2^align after the table (zero padding between), its cputype/cpusubtype copied from its own
    header (either byte order). Members that are not Mach-O get cputype 0."""
    step = 1 << align
    pos = 8 + len(members) * arch_size(magic64)
    table, body = b"", bytearray()
    start = pos
    for mb in members:
        pos += -pos % step
        word = int.from_bytes(mb[:4], "little")
        e = "<" if word in (MH_MAGIC, MH_MAGIC_64) else ">"
        cpu, sub = struct.unpack(e + "II", mb[4:12]) if len(mb) >= 12 else (0, 0)
        table += arch(cpu, sub, pos, len(mb), align, magic64)
        body.extend(bytes(pos - start - len(body)))
        body.extend(mb)
        pos += len(mb)
    n = len(members) if nfat_arch is None else nfat_arch
    return struct.pack(">II", FAT_MAGIC_64 if magic64 else FAT_MAGIC, n) + table + bytes(body)


def strtab(names: list[str]) -> tuple[bytes, list[int]]:
    """A string table (a NUL first, so index 0 is "" as nlist.h states) and each name's index."""
    out, idx = bytearray(b"\0"), []
    for n in names:
        idx.append(len(out))
        out += n.encode() + b"\0"
    return bytes(out), idx


def ordinal_desc(ordinal: int, flags: int = 0) -> int:
    """[nlist.h SET_LIBRARY_ORDINAL]: the library ordinal in the high 8 bits of n_desc."""
    return (ordinal & 0xFF) << 8 | flags


# --- the export trie [loader.h struct dyld_info_command, the comment on export_off] ---------------------------------


def uleb(n: int) -> bytes:
    out = bytearray()
    while True:
        b, n = n & 0x7F, n >> 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def regular(offset: int, flags: int = 0) -> bytes:
    """Exported info: flags, then the offset of the content from the mach_header."""
    return uleb(flags) + uleb(offset)


def reexport(ordinal: int, name: str = "", flags: int = 0) -> bytes:
    """Exported info of EXPORT_SYMBOL_FLAGS_REEXPORT: flags, the library ordinal, a NUL-ended name."""
    return uleb(EXPORT_REEXPORT | flags) + uleb(ordinal) + name.encode() + b"\0"


def stub_resolver(stub: int, resolver: int) -> bytes:
    """Exported info of EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER: flags, the stub offset, the resolver offset."""
    return uleb(EXPORT_STUB_AND_RESOLVER) + uleb(stub) + uleb(resolver)


def node(info: bytes | None, edges: list[tuple[bytes, int]]) -> bytes:
    """One trie node: the uleb128 size of the exported info (0 when none), the info, the edge count byte, then each
    edge's NUL-ended label and the uleb128 offset of its node from the start of the trie."""
    head = uleb(len(info)) + info if info else b"\0"
    return head + bytes([len(edges)]) + b"".join(lbl + b"\0" + uleb(off) for lbl, off in edges)


def trie(exports: dict[str, bytes]) -> bytes:
    """A trie of `exports` (name -> exported info) sharing common prefixes, the start node first."""
    tree: dict[str, Any] = {"info": None, "kids": {}}
    for name, info in exports.items():  # a node a character, then chains merged
        t = tree
        for ch in name:
            t = t["kids"].setdefault(ch, {"info": None, "kids": {}})
        t["info"] = info

    def squash(t: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
        out = []
        for lbl, k in sorted(t["kids"].items()):
            while k["info"] is None and len(k["kids"]) == 1:
                ((c, k2),) = k["kids"].items()
                lbl, k = lbl + c, k2
            out.append((lbl, k))
            k["edges"] = squash(k)
        return out

    tree["edges"] = squash(tree)
    order: list[dict[str, Any]] = []
    todo = [tree]
    while todo:
        t = todo.pop(0)
        order.append(t)
        todo += [k for _, k in t["edges"]]
    offs = {id(t): 0 for t in order}
    while True:  # offsets fixed point: a node's size depends on the uleb128 sizes of its edges' offsets
        blobs = [node(t["info"], [(lbl.encode(), offs[id(k)]) for lbl, k in t["edges"]]) for t in order]
        new, at = {}, 0
        for t, b in zip(order, blobs, strict=True):
            new[id(t)] = at
            at += len(b)
        if new == offs:
            return b"".join(blobs)
        offs = new


def wide_trie(n: int = 13_000) -> bytes:
    """A trie of `n` regular exports at offset 0xf04 whose 246-character names (3.2 M characters for 13,000) spend
    more than the whole table-text budget (pe.MAX_TABLE_TEXT, 3 Mi characters)."""
    return trie({"_" + "x" * 240 + f"{i:05d}": regular(0xF04) for i in range(n)})


def shared_budget_members() -> tuple[bytes, bytes]:
    """Two members for a universal file: an x86_64 one whose exports (`wide_trie`) spend the whole table-text budget,
    and an arm64 one exporting `_f` at 0xf04, which the container's shared budget leaves out."""
    g = G()
    blob, small = wide_trie(), trie({"_f": regular(0xF04)})
    big = with_linkedit(g, [g.linkedit(LC_DYLD_EXPORTS_TRIE, 0x4000, len(blob))], blob)
    return big, with_linkedit(g, [g.linkedit(LC_DYLD_EXPORTS_TRIE, 0x4000, len(small))], small, cputype=CPU_ARM64,
                              cpusubtype=0)  # fmt: skip


def with_linkedit(g: G, more: list[bytes], blob: bytes, at: int = 0x4000, **kw: Any) -> bytes:
    """`minimal()` with `more` load commands and `blob` placed in __LINKEDIT at `at`."""
    data = bytearray(minimal(g, more=more, **kw))
    if at + len(blob) > len(data):
        data.extend(bytes(at + len(blob) - len(data)))
    data[at : at + len(blob)] = blob
    return bytes(data)
