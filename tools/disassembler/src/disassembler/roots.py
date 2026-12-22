"""Where the walk starts. ELF (`find`): e_entry, FUNC symbols, init/fini/preinit array pointers and named code
sections. PE (`find_pe`): the entry point, exports, TLS callbacks, `.pdata` begin addresses and executable sections, as
Microsoft's "PE Format" states them (https://learn.microsoft.com/en-us/windows/win32/debug/pe-format, cited as
[PE §<section heading>]) and, for ARM64 / ARMNT `.pdata`, its "ARM64 exception handling" and "ARM exception handling"
pages (https://learn.microsoft.com/en-us/cpp/build/arm64-exception-handling, .../arm-exception-handling). Mach-O
(`find_macho`): the entry, the LC_UNIXTHREAD PC beside LC_MAIN, exports, init pointers and routines, defined external
symbols and instruction sections, as Apple's headers state them (cited [loader.h …], [nlist.h …]).

Read from the file bytes through the format-inspector layout model's regions (ELF sections: type, link, entsize, file
range, address; PE: data directories, read through the model's mappings). Pure byte reading with `struct`; every
read is bounds-checked, and a hostile table yields `errors`, never an exception. A root is a vaddr; the walk maps it to a file offset.
"""

from __future__ import annotations

import struct
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any, cast

from format_inspector import macho

from ._model import hexint
from .space import Image

STT_FUNC = 2
MAX_NAME = 256
CODE_SECTIONS = (".init", ".fini", ".plt", ".text")
ARRAYS = {"PREINIT_ARRAY": ("preinit", ".preinit_array"), "INIT_ARRAY": ("init", ".init_array"),
          "FINI_ARRAY": ("fini", ".fini_array")}  # fmt: skip


@dataclass(frozen=True, order=True)
class Root:
    vaddr: int
    kind: str  # entry | symbol | init | fini | preinit | section | export | tls | exception | thread
    name: str | None = None
    thumb: bool = False  # ARM: the address had bit 0 set (Thumb code)


@dataclass
class Found:
    roots: list[Root] = field(default_factory=list[Root])
    errors: list[str] = field(default_factory=list[str])
    symbols_read: int = 0
    symbols_total: int = 0  # declared entries across the symbol tables
    slots_read: int = 0  # init/fini/preinit array slots read (at most 4 x max_roots in all)
    slots_total: int = 0
    slots_counted: bool = True  # False: reading stopped at the slot cap before the array ended (PE TLS callbacks)
    roots_total: int | None = 0  # roots found; None: reading stopped at the cap, the total was not counted
    limits: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])  # other tables not read


def _sections(model: dict[str, Any]) -> list[dict[str, Any]]:
    regs = model.get("regions")
    if not isinstance(regs, list):
        return []
    items = cast("list[Any]", regs)
    return [cast("dict[str, Any]", r) for r in items if isinstance(r, dict) and r.get("kind") == "section"]  # pyright: ignore[reportUnknownMemberType]


def _attr(r: dict[str, Any], key: str) -> int:
    attrs = r.get("attrs")
    return (hexint(cast("dict[str, Any]", attrs).get(key)) or 0) if isinstance(attrs, dict) else 0


def _type(r: dict[str, Any]) -> str:
    attrs = r.get("attrs")
    t = cast("dict[str, Any]", attrs).get("type") if isinstance(attrs, dict) else None
    return t if isinstance(t, str) else ""


def _file(r: dict[str, Any]) -> tuple[int, int] | None:
    f = r.get("file")
    if not isinstance(f, dict):
        return None
    d = cast("dict[str, Any]", f)
    return hexint(d.get("offset")) or 0, hexint(d.get("size")) or 0


def _addr(r: dict[str, Any]) -> int | None:
    m = r.get("mem")
    if not isinstance(m, dict):
        return None
    return hexint(cast("dict[str, Any]", m).get("addr"))


def _name(data: bytes, strtab: tuple[int, int] | None, off: int) -> str | None:
    if strtab is None or off >= strtab[1]:
        return None
    start = strtab[0] + off
    end = min(strtab[0] + strtab[1], len(data), start + MAX_NAME)
    if start >= end:
        return None
    stop = data.find(b"\0", start, end)
    return data[start : end if stop == -1 else stop].decode("utf-8", "replace") or None


def _adder(out: Found, arm: bool, max_roots: int, thumb_only: bool = False) -> Callable[[int, str, str | None], bool]:
    """`add(vaddr, kind, name)` puts a root in `out`, at most `max_roots` (then `roots_total` is None); False once the
    cap is reached (the caller stops reading). `arm`: bit 0 of an address marks Thumb code (and is cleared);
    `thumb_only`: every root is Thumb code, whatever its bit 0."""
    seen: set[Root] = set()

    def add(vaddr: int, kind: str, name: str | None) -> bool:
        thumb = thumb_only or (arm and bool(vaddr & 1))
        r = Root(vaddr & ~1 if arm or thumb_only else vaddr, kind, name, thumb)
        if r in seen:  # the same symbol in .symtab and .dynsym
            return True
        if len(out.roots) >= max_roots:
            out.roots_total = None
            return False
        seen.add(r)
        out.roots.append(r)
        if out.roots_total is not None:
            out.roots_total += 1
        return True

    return add


def _finish(out: Found, arm: bool) -> Found:
    out.roots.sort(key=lambda r: (r.vaddr, r.kind, r.name or "", r.thumb))
    if arm:  # a section start carries no mode bit: it takes the mode of the first other root at its address
        mode: dict[int, bool] = {}
        for r in out.roots:
            if r.kind != "section":
                mode.setdefault(r.vaddr, r.thumb)
        out.roots = [replace(r, thumb=mode[r.vaddr]) if r.kind == "section" and r.vaddr in mode else r
                     for r in out.roots]  # fmt: skip
    return out


def find(data: bytes, model: dict[str, Any], *, arm: bool, max_symbols: int, max_roots: int) -> Found:
    """Every root the headers name, at most `max_roots` (then `roots_total` is None). `arm`: bit 0 of an address
    marks Thumb code (and is cleared)."""
    out = Found()
    cls64 = model.get("class") == "ELF64"
    end = "<" if model.get("endian") == "little" else ">"
    word = 8 if cls64 else 4

    add = _adder(out, arm, max_roots)

    entry = hexint(model.get("entry")) or 0
    if entry and model.get("type") != "REL":
        add(entry, "entry", None)

    secs = _sections(model)
    by_index = {_attr(s, "index"): s for s in secs}
    sym_fmt = end + ("IBBHQQ" if cls64 else "IIIBBH")
    sym_size = struct.calcsize(sym_fmt)
    budget = max_symbols
    for s in secs:
        t = _type(s)
        f = _file(s)
        sid = s.get("id")
        if t in ("SYMTAB", "DYNSYM"):
            declared = _attr(s, "size")
            ent = _attr(s, "entsize") or sym_size
            if ent < sym_size:
                out.errors.append(f"{sid}: symbol entry size {ent} is smaller than a symbol ({sym_size}); not read")
                continue
            count = declared // ent
            out.symbols_total += count
            if declared and (f is None or f[1] < declared):
                out.errors.append(f"{sid}: symbol table cut off by the end of the file")
            if f is None:
                continue
            link = by_index.get(_attr(s, "link"))
            strtab = _file(link) if link is not None and _type(link) == "STRTAB" else None
            if strtab is None:
                out.errors.append(f"{sid}: sh_link names no string table; symbol names not read")
            n = min(count, f[1] // ent, budget)
            budget -= n
            out.symbols_read += n
            for k in range(n):
                at = f[0] + k * ent
                if at + sym_size > len(data):
                    break
                if cls64:
                    st_name, info, _other, _shndx, value, _size = struct.unpack_from(sym_fmt, data, at)
                else:
                    st_name, value, _size, info, _other, _shndx = struct.unpack_from(sym_fmt, data, at)
                if info & 0xF == STT_FUNC and value and not add(value, "symbol", _name(data, strtab, st_name)):
                    break
        elif t in ARRAYS and f is not None:
            kind, label = ARRAYS[t]
            if f[1] < _attr(s, "size"):
                out.errors.append(f"{sid}: {label} cut off by the end of the file")
            ptr = end + ("Q" if cls64 else "I")
            slots = f[1] // word
            take = max(0, min(slots, 4 * max_roots - out.slots_read))
            out.slots_total += slots
            out.slots_read += take
            for k in range(take):
                (v,) = struct.unpack_from(ptr, data, f[0] + k * word)
                # 0 and -1 are terminators or slots filled by relocations at load: not addresses in the file
                if v and v != (1 << (8 * word)) - 1 and not add(v, kind, f"{label}[{k}]"):
                    break
        if s.get("name") in CODE_SECTIONS and (s.get("perms") or "").endswith("X"):
            a = _addr(s)
            if a is not None and _attr(s, "size"):
                add(a, "section", cast("str", s.get("name")))
    return _finish(out, arm)


# [PE §The .pdata Section]: x64 entries are 12 bytes (Begin Address, End Address, Unwind Information), each an RVA;
# ARM64 / ARMNT entries are 8 bytes whose first word is the Function Start RVA ("ARM64 exception handling" / "ARM
# exception handling", .pdata records)
PDATA_ENTRY = {0x8664: 12, 0xAA64: 8, 0x1C4: 8}
TLS_CHUNK = 4096  # callback slots a read


def _regions(model: dict[str, Any]) -> list[dict[str, Any]]:
    regs = model.get("regions")
    items = cast("list[Any]", regs) if isinstance(regs, list) else []
    return [cast("dict[str, Any]", r) for r in items if isinstance(r, dict)]


def find_pe(data: bytes, model: dict[str, Any], *, arm: bool, max_symbols: int, max_roots: int) -> Found:
    """Every root a PE image's headers and tables name, at most `max_roots` (then `roots_total` is None). `arm`
    (ARMNT): every root is Thumb code and bit 0 of its address is cleared."""
    out = Found()
    # [PE §Machine Types]: IMAGE_FILE_MACHINE_ARMNT is "ARM Thumb-2 little endian", the one ARM machine walked
    add = _adder(out, arm, max_roots, thumb_only=arm)
    pe = model.get("pe")
    base = (hexint(cast("dict[str, Any]", pe).get("image_base")) or 0) if isinstance(pe, dict) else 0
    word = 8 if model.get("class") == "PE32+" else 4
    machine = hexint(model.get("machine")) or 0
    regs = _regions(model)
    dirs = {r.get("id"): r for r in regs if r.get("kind") == "data_dir"}
    image = Image(model)

    # [PE §Optional Header Standard Fields (Image Only)]: AddressOfEntryPoint, relative to the image base; "For program
    # images, this is the starting address" (0 too: ImageBase); "An entry point is optional for DLLs. When no entry
    # point is present, this field must be zero" (the model's entry is then 0)
    entry = hexint(model.get("entry")) or 0
    dll = bool(cast("dict[str, Any]", pe).get("dll")) if isinstance(pe, dict) else False
    stop = (bool(entry) or not dll) and not add(entry, "entry", None)

    # [PE §Export Address Table]: an export RVA is "the address of the exported symbol when loaded into memory,
    # relative to the image base"; a forwarder RVA names a symbol in another DLL, not code in this image. An RVA of 0
    # is the image base itself (the MS-DOS header), as ELF's symbol value 0: not a root.
    exports = model.get("exports")
    for e in cast("list[Any]", exports) if isinstance(exports, list) and not stop else []:
        d = cast("dict[str, Any]", e) if isinstance(e, dict) else {}
        rva = hexint(d.get("rva")) or 0
        if d.get("forwarder") is not None or not rva:
            continue
        name = d.get("name")
        # [PE §Export Ordinal Table]: an export without a name is known by its (biased) ordinal
        label = name if isinstance(name, str) and name else f"#{d.get('ordinal')}"
        if not add(base + rva, "export", label):
            stop = True
            break

    # [PE §The TLS Directory]: Address of Callbacks, at offset 12 (PE32) / 24 (PE32+), 4 / 8 bytes, "the pointer to an
    # array of TLS callback functions" (a VA); [PE §TLS Callback Functions]: "A null pointer terminates the array"
    tls = dirs.get("dir:tls")
    at = _addr(tls) if tls is not None and not stop else None
    if at is not None:
        b = image.read(data, at, 4 * word)
        if len(b) < 4 * word:
            out.errors.append(f"dir:tls: the directory's first {4 * word} bytes have no bytes in the image")
        elif cb := int.from_bytes(b[3 * word :], "little"):
            room = 4 * max_roots  # slots read at most, as ELF's init arrays
            k, done = 0, False
            while not done:
                want = min(room - k + 1, TLS_CHUNK)  # one slot past the cap: a null there is no cut
                chunk = image.read(data, cb + k * word, want * word)
                n = len(chunk) // word
                for j in range(n):
                    v = int.from_bytes(chunk[j * word : (j + 1) * word], "little")
                    if v == 0:
                        done = True
                        break
                    if k == room:
                        done, out.slots_counted = True, False
                        break
                    k += 1
                    if not add(v, "tls", None):  # unnamed: the same callback twice is one root
                        done = stop = True
                        break
                else:
                    if n < want:
                        out.errors.append(
                            f"dir:tls: Address of Callbacks 0x{cb:x}: no byte in the image there" if k == 0 and n == 0
                            else "dir:tls: the TLS callback array has no null pointer before its bytes end"
                        )  # fmt: skip
                        done = True
            out.slots_read += k
            out.slots_total += k

    # [PE §The .pdata Section]: "an array of function table entries"; the begin address of each starts code
    exc = dirs.get("dir:exception")
    at = _addr(exc) if exc is not None and not stop else None
    if exc is not None and at is not None:
        ent = PDATA_ENTRY.get(machine)
        if ent is None:
            # the spec's formats are for MIPS, Windows CE (ARM, PowerPC, SH3, SH4), x64 and Itanium
            out.errors.append(f"dir:exception: the spec gives no rule for .pdata entries on machine 0x{machine:x}; "
                              "not read")  # fmt: skip
        else:
            count = _attr(exc, "size") // ent
            n = min(count, max_symbols)
            b = image.read(data, at, n * ent)
            got = len(b) // ent
            if got < n:
                out.errors.append(f"dir:exception: {got} of {count} .pdata entries have bytes in the image")
            out.symbols_total += count
            out.symbols_read += got
            for k in range(got):
                # x64: Begin Address, "the RVA of the corresponding function"; ARM64: "Function Start RVA ... the
                # start of the function or function fragment. For a link record, it's the start of the jump island";
                # ARMNT: "If the function contains thumb code, the low bit of this address must be set"
                (begin,) = struct.unpack_from("<I", b, k * ent)
                if begin and not add(base + begin, "exception", None):
                    stop = True
                    break

    # [PE §Section Flags]: IMAGE_SCN_MEM_EXECUTE, "The section can be executed as code" (the model's perms end in X)
    for r in regs if not stop else []:
        rid = r.get("id")
        if r.get("kind") != "segment" or not isinstance(rid, str) or not rid.startswith("sec:"):
            continue
        a = _addr(r)
        m = r.get("mem")
        size = hexint(cast("dict[str, Any]", m).get("size")) if isinstance(m, dict) else None
        name = r.get("name")
        if (r.get("perms") or "").endswith("X") and a is not None and size:
            if not add(a, "section", name if isinstance(name, str) else rid):
                break
    return _finish(out, arm)


# [loader.h S_ATTR_PURE_INSTRUCTIONS, S_ATTR_SOME_INSTRUCTIONS]: "section contains only true machine instructions" /
# "section contains some machine instructions"
CODE_ATTRS = ("S_ATTR_PURE_INSTRUCTIONS", "S_ATTR_SOME_INSTRUCTIONS")
# [nlist.h N_STAB, N_TYPE, N_SECT, N_EXT]
N_STAB, N_TYPE, N_SECT, N_EXT = 0xE0, 0x0E, 0x0E, 0x01


def _code_section(r: dict[str, Any]) -> bool:
    """A section holding instructions in an executable segment (a section's perms are its segment's initprot)."""
    attrs = r.get("attrs")
    names = cast("dict[str, Any]", attrs).get("attributes") if isinstance(attrs, dict) else None
    named = cast("list[Any]", names) if isinstance(names, list) else []
    return any(a in CODE_ATTRS for a in named) and str(r.get("perms") or "").endswith("X")


def find_macho(data: bytes, model: dict[str, Any], *, max_symbols: int, max_roots: int) -> Found:
    """Every root a thin Mach-O file's load commands and tables name, at most `max_roots` (then `roots_total` is
    None). `data` is the file (a universal file's member: its own bytes)."""
    out = Found()
    add = _adder(out, False, max_roots)
    h = macho.parse(data)
    if isinstance(h, str):
        out.errors.append(h)
        return out
    secs = _sections(model)
    by_id = {s.get("id"): s for s in secs}

    # [loader.h struct entry_point_command] LC_MAIN, else [loader.h LC_UNIXTHREAD] the PC: the model's entry (0 with no
    # entry_region is no entry: the layout found none)
    entry = hexint(model.get("entry"))
    stop = False
    if entry is not None and (entry != 0 or model.get("entry_region") is not None):
        stop = not add(entry, "entry", None)
    # [loader.h LC_UNIXTHREAD] beside [loader.h LC_MAIN]: LC_MAIN is the entry, the thread's PC a root of its own
    pc = next((t.pc for t in h.threads if t.cmd == macho.LC_UNIXTHREAD and t.pc is not None), None)
    if h.main is not None and pc is not None and not stop:
        stop = not add(pc, "thread", None)

    # exports [loader.h dyld_info_command export_off / LC_DYLD_EXPORTS_TRIE]: an offset from the Mach-O header; a
    # re-export names a symbol in another file, thread_local and absolute exports are not code; a stub's resolver is
    # code too. Offset 0 is the header itself, as ELF's symbol value 0: not a root.
    mh = model.get("macho")
    base = hexint(cast("dict[str, Any]", mh).get("header_addr")) if isinstance(mh, dict) else None
    exports = model.get("exports")
    items = cast("list[Any]", exports) if isinstance(exports, list) and not stop else []
    if items and base is None:
        out.errors.append("exports: the file has no header address to count export offsets from; not roots")
        items = []
    for e in items:
        d = cast("dict[str, Any]", e) if isinstance(e, dict) else {}
        if d.get("forwarder") is not None or d.get("kind", "regular") != "regular":
            continue
        name = d.get("name")
        label = name[:MAX_NAME] if isinstance(name, str) and name else None
        for off in (hexint(d.get("rva")), hexint(d.get("resolver"))):
            if off is not None and off > 0 and base is not None and not add(base + off, "export", label):
                stop = True
                break
        if stop:
            break

    # [loader.h S_MOD_INIT_FUNC_POINTERS]: "section with only function pointers for initialization", pointers of the
    # file's width; with [loader.h LC_DYLD_CHAINED_FIXUPS] the slots hold chained fixups, which are not decoded.
    # [loader.h S_INIT_FUNC_OFFSETS]: "32-bit offsets to initializers", from no base loader.h states (design Ruling 10)
    chained = any(x.cmd == macho.LC_DYLD_CHAINED_FIXUPS for x in h.linkedit)
    word = h.bits // 8
    image = Image(model)
    for s in secs if not stop else []:
        sid, t = s.get("id"), _type(s)
        if t == "S_INIT_FUNC_OFFSETS":
            out.errors.append(f"{sid}: S_INIT_FUNC_OFFSETS: loader.h gives no base for these offsets; not roots")
            continue
        if t != "S_MOD_INIT_FUNC_POINTERS":
            continue
        if chained:
            if not any(x["what"] == "init_pointers" for x in out.limits):
                out.limits.append({"what": "init_pointers", "shown": 0, "total": None})
            out.errors.append(f"{sid}: the file has LC_DYLD_CHAINED_FIXUPS: pointers are chained fixups, not decoded")
            continue
        at, m = _addr(s), s.get("mem")
        size = (hexint(cast("dict[str, Any]", m).get("size")) or 0) if isinstance(m, dict) else 0
        if at is None or size <= 0:
            continue
        slots = size // word
        take = max(0, min(slots, 4 * max_roots - out.slots_read))
        b = image.read(data, at, take * word)
        got = len(b) // word
        if got < take:
            out.errors.append(f"{sid}: {got} of {slots} init pointers have bytes in the image")
        out.slots_total += slots
        out.slots_read += take
        label = s.get("name") if isinstance(s.get("name"), str) else sid
        for k in range(got):
            v = int.from_bytes(b[k * word : (k + 1) * word], "little" if h.little else "big")
            if v and not add(v, "init", f"{label}[{k}]"):
                stop = True
                break
        if stop:
            break

    # [loader.h struct routines_command(_64)]: init_address, "address of initialization routine"
    for v in h.routines if not stop else ():
        if not add(v, "init", "init_address"):
            stop = True
            break

    # [nlist.h struct nlist(_64)]: defined (N_SECT) external (N_EXT) symbols, not debugging entries (N_STAB), in a
    # section of instructions; n_sect is "an ordinal of the section ... numbered from 1 ... in order they appear in
    # the load commands" (numbering stops at a segment whose sections were not all read)
    ordinal: dict[int, str] = {}
    for g in h.segments:
        for x in g.sections:
            ordinal[len(ordinal) + 1] = f"sect:{g.index}.{x.index}"
        if len(g.sections) < g.nsects:
            break
    st = h.symtab
    if st is not None and not stop:
        nl = 16 if h.bits == 64 else 12
        fmt = h.endian + ("IBBHQ" if h.bits == 64 else "IBBHI")
        fits = max(0, (len(data) - st.symoff) // nl)
        if st.nsyms > fits:
            out.errors.append("LC_SYMTAB: the symbol table is cut off by the end of the file")
        n = min(st.nsyms, fits, max_symbols)
        out.symbols_total += st.nsyms
        out.symbols_read += n
        for k in range(n):
            strx, typ, sect, _desc, value = struct.unpack_from(fmt, data, st.symoff + k * nl)
            if typ & N_STAB or typ & N_TYPE != N_SECT or not typ & N_EXT:
                continue
            r = by_id.get(ordinal.get(sect))
            if r is None or not _code_section(r):
                continue
            if not add(value, "symbol", _name(data, (st.stroff, st.strsize), strx)):
                stop = True
                break

    # [loader.h struct section(_64)]: sections of instructions in an executable segment
    for s in secs if not stop else []:
        a, m = _addr(s), s.get("mem")
        size = hexint(cast("dict[str, Any]", m).get("size")) if isinstance(m, dict) else None
        name = s.get("name")
        if not (_code_section(s) and a is not None and size):
            continue
        if not add(a, "section", name if isinstance(name, str) else None):
            break
    return _finish(out, False)
