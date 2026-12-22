"""Thin Mach-O layout: each test names the Apple header its rule comes from (P18): loader.h, nlist.h, machine.h,
i386-/arm- thread_status.h and _structs.h (docs/sources/apple, SOURCES.md names the commits)."""

from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Any

import machogen as mg
import test_elf as te
from format_inspector import layout, macho
from format_inspector.pe import Budget

SCHEMA_3 = json.loads((Path(__file__).parent.parent / "schema" / "layout-3.schema.json").read_text())
ID3 = "format-inspector/layout@3"


def valid(m: dict[str, Any]) -> dict[str, Any]:
    """The model, after checking it against layout@3, its file ranges, unique ids and that it is JSON-safe."""
    assert te.validate(m, SCHEMA_3, SCHEMA_3) == [], m["errors"]
    assert m["schema"] == ID3 and m["format"] == "macho"
    assert "page_size" not in m  # Ruling L: the headers state no page rounding
    ids = [r["id"] for r in m["regions"]]
    assert len(ids) == len(set(ids)), ids
    for r in m["regions"]:
        f = r["file"]
        if f is not None:
            assert f["offset"] >= 0 and f["size"] > 0 and f["offset"] + f["size"] <= m["file_size"], r["id"]
    for mp in m["mappings"]:
        assert mp["segment"] in ids
        assert mp["file"]["offset"] + mp["file"]["size"] <= m["file_size"]
    json.dumps(m)
    return m


def by_id(m: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {r["id"]: r for r in m["regions"]}


def has(m: dict[str, Any], *words: str) -> bool:
    return any(all(w in e for w in words) for e in m["errors"])


def mapping(m: dict[str, Any], seg: str) -> dict[str, Any]:
    return next(x for x in m["mappings"] if x["segment"] == seg)


# --- the minimal file ---------------------------------------------------------------------------------------------


def test_minimal_64_bit_little_endian_executable() -> None:
    """[loader.h struct mach_header_64] (MH_MAGIC_64), [loader.h struct load_command] (ncmds commands in
    sizeofcmds bytes after the header), [loader.h struct segment_command_64] (fileoff/filesize mapped at
    vmaddr/vmsize, the rest zero fill), [loader.h struct section_64], [loader.h struct entry_point_command]
    (entryoff is the __TEXT file offset of main), [machine.h CPU_TYPE_X86_64]."""
    data = mg.minimal()
    m = valid(layout(data))
    assert (m["class"], m["endian"], m["type"]) == ("MACHO64", "little", "EXECUTE")
    assert (m["machine"], m["machine_name"]) == ("0x1000007", "x86_64")
    assert (m["entry"], m["entry_region"]) == ("0x100000f00", "sect:1.0")
    assert m["file_size"] == len(data) == 0x4100
    assert m["macho"] == {
        "filetype": "EXECUTE", "flags": ["NOUNDEFS", "DYLDLINK", "TWOLEVEL", "PIE"], "cputype": "X86_64",
        "cpusubtype": "X86_64_ALL", "header_addr": "0x100000000", "entry_command": "LC_MAIN", "entry_found": True,
        "thread_states": [],
    }  # fmt: skip
    assert m["errors"] == [] and m["limits"] == []
    r = by_id(m)
    assert set(r) == {"mach_header", "load_commands", "seg:0", "seg:1", "seg:2", "sect:1.0", "zero:0", "zero:2"}
    h = r["mach_header"]
    assert (h["kind"], h["file"], h["mem"]) == ("mach_header", {"offset": 0, "size": 32},
                                                {"addr": "0x100000000", "size": "0x20"})  # fmt: skip
    assert h["attrs"] == {"magic": "0xfeedfacf", "flags": "0x200085", "mem_via": "seg:1"}
    lc = r["load_commands"]
    assert (lc["kind"], lc["file"]) == ("load_commands", {"offset": 32, "size": 320})
    assert lc["attrs"] == {"ncmds": "0x4", "sizeofcmds": "0x140", "mem_via": "seg:1"}
    assert lc["mem"] == {"addr": "0x100000020", "size": "0x140"}
    z = r["seg:0"]
    assert (z["kind"], z["name"], z["file"], z["perms"]) == ("segment", "__PAGEZERO", None, "---")
    assert z["mem"] == {"addr": "0x0", "size": "0x100000000"}
    t = r["seg:1"]
    assert (t["name"], t["perms"], t["file"]) == ("__TEXT", "R-X", {"offset": 0, "size": 0x4000})
    assert t["attrs"] == {
        "index": 1, "maxprot": "0x5", "initprot": "0x5", "flags": "0x0", "vmaddr": "0x100000000", "vmsize": "0x4000",
        "fileoff": "0x0", "filesize": "0x4000",
    }  # fmt: skip
    s = r["sect:1.0"]
    assert (s["kind"], s["name"], s["perms"]) == ("section", "__TEXT,__text", "R-X")
    assert s["file"] == {"offset": 0xF00, "size": 0x10} and s["mem"] == {"addr": "0x100000f00", "size": "0x10"}
    assert s["attrs"] == {
        "type": "S_REGULAR", "attributes": ["S_ATTR_PURE_INSTRUCTIONS", "S_ATTR_SOME_INSTRUCTIONS"], "align": "0x4",
        "reloff": "0x0", "nreloc": "0x0",
    }  # fmt: skip
    le = r["seg:2"]
    assert (le["name"], le["perms"], le["file"]) == ("__LINKEDIT", "R--", {"offset": 0x4000, "size": 0x100})
    assert r["zero:2"]["mem"] == {"addr": "0x100004100", "size": "0x3f00"}
    assert mapping(m, "seg:0") == {"segment": "seg:0", "file": {"offset": 0, "size": 0},
                                   "mem": {"addr": "0x0", "size": "0x100000000"}, "zero_fill": "0x100000000"}  # fmt: skip
    assert mapping(m, "seg:1") == {"segment": "seg:1", "file": {"offset": 0, "size": 0x4000},
                                   "mem": {"addr": "0x100000000", "size": "0x4000"}, "zero_fill": "0x0"}  # fmt: skip
    assert [x["segment"] for x in m["mappings"]] == ["seg:0", "seg:1", "seg:2"]


def test_parse_keeps_the_structures() -> None:
    """[loader.h struct load_command]: the walk keeps each command (cmd, cmdsize, offset) for later readers."""
    h = macho.parse(mg.minimal())
    assert isinstance(h, macho.MachO)
    assert [c.cmd for c in h.commands] == [mg.LC_SEGMENT_64] * 3 + [mg.LC_MAIN]
    assert [c.offset for c in h.commands] == [32, 104, 256, 328]
    assert [s.name for s in h.segments] == ["__PAGEZERO", "__TEXT", "__LINKEDIT"]
    assert h.segments[1].sections[0].sectname == "__text" and h.header_addr == mg.TEXT_ADDR
    assert h.main is not None and h.main.entryoff == 0xF00
    assert macho.parse(b"\xcf\xfa\xed\xfe") == "the Mach-O header is cut off by the end of the file"
    assert isinstance(macho.parse(b"\x7fELF"), str)


def test_layout_thin_is_the_model() -> None:
    """layout_thin is what layout() gives a thin file (Task 3 calls it for each member)."""
    data = mg.minimal()
    assert macho.layout_thin(data, Budget()) == layout(data) == layout(data, 3)


def test_32_bit() -> None:
    """[loader.h struct mach_header] (MH_MAGIC), [loader.h struct segment_command], [loader.h struct section],
    [machine.h CPU_TYPE_X86]."""
    m = valid(layout(mg.minimal(mg.G(32))))
    assert (m["class"], m["endian"], m["machine"], m["machine_name"]) == ("MACHO32", "little", "0x7", "x86")
    assert m["macho"]["cputype"] == "X86" and m["macho"]["cpusubtype"] == "X86_ALL"
    assert (m["entry"], m["entry_region"]) == ("0x1f00", "sect:1.0")
    r = by_id(m)
    assert r["mach_header"]["file"] == {"offset": 0, "size": 28}
    assert r["load_commands"]["file"]["offset"] == 28
    assert r["sect:1.0"]["mem"] == {"addr": "0x1f00", "size": "0x10"}
    assert m["errors"] == []


def test_big_endian() -> None:
    """[loader.h MH_CIGAM]: NXSwapInt(MH_MAGIC), the other byte order; [machine.h CPU_TYPE_POWERPC]."""
    data = mg.minimal(mg.G(32, big=True), cputype=mg.CPU_PPC, cpusubtype=0)
    assert data[:4] == b"\xfe\xed\xfa\xce"
    m = valid(layout(data))
    assert (m["class"], m["endian"], m["machine_name"]) == ("MACHO32", "big", "ppc")
    assert m["macho"]["cpusubtype"] == "POWERPC_ALL"
    assert by_id(m)["sect:1.0"]["name"] == "__TEXT,__text" and m["entry"] == "0x1f00"
    m64 = valid(layout(mg.minimal(mg.G(64, big=True), cputype=0x01000012, cpusubtype=0)))
    assert (m64["class"], m64["endian"], m64["machine_name"]) == ("MACHO64", "big", "ppc64")


def test_machine_names() -> None:
    """[machine.h CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64E, CPU_TYPE_ARM64_32, CPU_TYPE_ARM, CPU_SUBTYPE_MASK]: arm64e is
    CPU_TYPE_ARM64 with subtype CPU_SUBTYPE_ARM64E under the feature-flag bits."""
    cases = [
        (mg.CPU_ARM64, 0, "arm64", "ARM64", "ARM64_ALL"),
        (mg.CPU_ARM64, 0x80000002, "arm64e", "ARM64", "ARM64E 0x80000000"),
        (mg.CPU_ARM64_32, 1, "arm64_32", "ARM64_32", "ARM64_32_V8"),
        (0x1234, 0x77, "0x1234", "0x1234", "0x77"),
    ]
    for cpu, sub, name, tname, sname in cases:
        m = valid(layout(mg.minimal(cputype=cpu, cpusubtype=sub)))
        assert (m["machine_name"], m["macho"]["cputype"], m["macho"]["cpusubtype"]) == (name, tname, sname)
    m = valid(layout(mg.minimal(mg.G(32), cputype=mg.CPU_ARM, cpusubtype=9)))
    assert (m["machine_name"], m["macho"]["cpusubtype"]) == ("arm", "ARM_V7")


def test_header_flags_and_file_types_decoded() -> None:
    """[loader.h MH_* flags] by name, leftover bits as hex; [loader.h MH_* file types]."""
    m = valid(layout(mg.minimal(flags=0x1 | 0x80 | 0x800000 | 0x80000000 | 0x40000000, filetype=mg.MH_DYLIB)))
    assert m["macho"]["flags"] == ["NOUNDEFS", "TWOLEVEL", "HAS_TLV_DESCRIPTORS", "DYLIB_IN_CACHE", "0x40000000"]
    assert m["type"] == m["macho"]["filetype"] == "DYLIB"
    assert valid(layout(mg.minimal(filetype=0x77)))["type"] == "0x77"


# --- mapping ------------------------------------------------------------------------------------------------------


def test_vmsize_larger_than_filesize_is_zero_fill() -> None:
    """[loader.h struct segment_command]: "The rest of the memory of the segment, if any, is allocated zero fill on
    demand"; filesize 0 maps no file bytes."""
    g = mg.G()
    data = g.file([g.seg("__DATA", 0x2000, 0x3000, 0x1000, 0x800, initprot=3)], size=0x1800)
    m = valid(layout(data))
    r = by_id(m)
    assert r["seg:0"]["perms"] == "RW-" and r["seg:0"]["mem"] == {"addr": "0x2000", "size": "0x3000"}
    z = r["zero:0"]
    assert (z["kind"], z["file"], z["perms"]) == ("zero_fill", None, "RW-")
    assert z["mem"] == {"addr": "0x2800", "size": "0x2800"} and z["attrs"] == {"segment": "seg:0"}
    assert mapping(m, "seg:0")["zero_fill"] == "0x2800"
    assert m["macho"]["header_addr"] is None  # no segment holds file offset 0
    assert any(r2["kind"] == "gap" for r2 in m["regions"])  # the bytes between the commands and the segment


def test_filesize_larger_than_vmsize() -> None:
    """[loader.h struct segment_command]: vmsize "maybe equal to or larger than" filesize: a smaller vmsize is an
    error; the mapping holds vmsize bytes of the file."""
    g = mg.G()
    m = valid(layout(g.file([g.seg("__DATA", 0x2000, 0x100, 0x1000, 0x800)], size=0x1800)))
    assert has(m, "seg:0", "filesize", "vmsize")
    assert mapping(m, "seg:0")["file"] == {"offset": 0x1000, "size": 0x100}


def test_zero_fill_sections_have_no_file_range() -> None:
    """[loader.h S_ZEROFILL, S_GB_ZEROFILL, S_THREAD_LOCAL_ZEROFILL]: zero fill on demand; no file bytes."""
    g = mg.G()
    secs = [
        g.sect("__data", "__DATA", 0x2000, 0x10, 0x1000, mg.S_REGULAR),
        g.sect("__bss", "__DATA", 0x2010, 0x100, 0, mg.S_ZEROFILL),
        g.sect("__thread_bss", "__DATA", 0x2110, 0x10, 0x1000, mg.S_THREAD_LOCAL_ZEROFILL),
        g.sect("__huge", "__DATA", 0x2120, 0x10, 0x1000, mg.S_GB_ZEROFILL),
    ]
    m = valid(layout(g.file([g.seg("__DATA", 0x2000, 0x1000, 0x1000, 0x10, initprot=3, sections=secs)], size=0x1010)))
    r = by_id(m)
    assert r["sect:0.0"]["file"] == {"offset": 0x1000, "size": 0x10}
    for j, t in ((1, "S_ZEROFILL"), (2, "S_THREAD_LOCAL_ZEROFILL"), (3, "S_GB_ZEROFILL")):
        s = r[f"sect:0.{j}"]
        assert s["file"] is None and s["mem"] is not None and s["attrs"]["type"] == t
    assert r["sect:0.1"]["mem"] == {"addr": "0x2010", "size": "0x100"}
    assert m["errors"] == []


def test_section_types_and_attributes_decoded() -> None:
    """[loader.h SECTION_TYPE, SECTION_ATTRIBUTES, S_* types, S_ATTR_* attributes]: unknown values as hex."""
    g = mg.G()
    secs = [
        g.sect("__init", "__DATA", 0x2000, 8, 0x1000, 0x9 | 0x10000000),
        g.sect("__odd", "__DATA", 0x2008, 8, 0x1008, 0x77 | 0x00010000),
    ]
    m = valid(layout(g.file([g.seg("__DATA", 0x2000, 0x10, 0x1000, 0x10, sections=secs)], size=0x1010)))
    r = by_id(m)
    assert r["sect:0.0"]["attrs"]["type"] == "S_MOD_INIT_FUNC_POINTERS"
    assert r["sect:0.0"]["attrs"]["attributes"] == ["S_ATTR_NO_DEAD_STRIP"]
    assert r["sect:0.1"]["attrs"]["type"] == "0x77" and r["sect:0.1"]["attrs"]["attributes"] == ["0x10000"]


def test_mh_object() -> None:
    """[loader.h MH_OBJECT]: "All sections are in one unnamed segment"; "the mach_header and load commands are not
    part of the segment": no header address."""
    g = mg.G()
    secs = [g.sect("__text", "__TEXT", 0, 4, 0x200, mg.S_ATTR_PURE_INSTRUCTIONS),
            g.sect("__data", "__DATA", 4, 4, 0x204)]  # fmt: skip
    data = g.file([g.seg("", 0, 8, 0x200, 8, initprot=7, sections=secs)], filetype=mg.MH_OBJECT, flags=0x2000,
                  size=0x208)  # fmt: skip
    m = valid(layout(data))
    assert (
        m["type"] == "OBJECT"
        and m["macho"]["header_addr"] is None
        and m["macho"]["flags"] == ["SUBSECTIONS_VIA_SYMBOLS"]
    )
    r = by_id(m)
    assert r["seg:0"]["name"] == "" and r["mach_header"]["mem"] is None and r["load_commands"]["mem"] is None
    assert [r["sect:0.0"]["name"], r["sect:0.1"]["name"]] == ["__TEXT,__text", "__DATA,__data"]
    assert (m["entry"], m["entry_region"]) == ("0x0", None)


# --- entry and thread states --------------------------------------------------------------------------------------


def test_lc_main_entry() -> None:
    """[loader.h struct entry_point_command]: entryoff is the "file (__TEXT) offset of main()": the address is
    __TEXT's vmaddr - fileoff + entryoff."""
    g = mg.G()
    cmds = [
        g.seg("__TEXT", 0x10000, 0x2000, 0x1000, 0x2000, sections=[g.sect("__text", "__TEXT", 0x10100, 0x10, 0x1100)]),
        g.main(0x1100),
    ]
    m = valid(layout(g.file(cmds, size=0x3000)))
    assert (m["entry"], m["entry_region"]) == ("0x10100", "sect:0.0")
    m = valid(layout(g.file([g.main(0x10)], size=0x100)))
    assert (m["entry"], m["entry_region"]) == ("0x0", None) and has(m, "LC_MAIN", "__TEXT")


def _thread_file(g: mg.G, cpu: int, triples: list[tuple[int, bytes]], **kw: Any) -> dict[str, Any]:
    base = 0x1000
    cmds = [g.seg("__TEXT", base, 0x2000, 0, 0x2000, sections=[g.sect("__text", "__TEXT", base + 0x800, 0x40, 0x800)]),
            g.thread(triples), *kw.pop("more", [])]  # fmt: skip
    return valid(layout(g.file(cmds, cputype=cpu, cpusubtype=kw.pop("sub", 3), size=0x2000)))


def test_unixthread_x86_thread_state64() -> None:
    """[i386-thread_status.h x86_THREAD_STATE64 (4)], [i386-_structs.h _STRUCT_X86_THREAD_STATE64]: __rip."""
    g = mg.G()
    m = _thread_file(g, mg.CPU_X86_64, [(mg.X86_THREAD_STATE64, g.x86_64(0x1810))])
    assert (m["entry"], m["entry_region"]) == ("0x1810", "sect:0.0") and m["errors"] == []
    assert m["macho"]["thread_states"] == [{"cmd": "LC_UNIXTHREAD", "flavor": "0x4", "count": 42, "pc": "0x1810"}]


def test_unixthread_x86_thread_state32() -> None:
    """[i386-thread_status.h x86_THREAD_STATE32 (1)], [i386-_structs.h _STRUCT_X86_THREAD_STATE32]: __eip."""
    g = mg.G(32)
    m = _thread_file(g, mg.CPU_X86, [(mg.X86_THREAD_STATE32, g.x86_32(0x1820))])
    assert m["entry"] == "0x1820" and m["macho"]["thread_states"][0]["count"] == 16


def test_unixthread_x86_thread_state_with_header() -> None:
    """[i386-thread_status.h x86_THREAD_STATE (7), struct x86_state_hdr, struct x86_thread_state]: the header's
    flavor says which state follows."""
    g = mg.G()
    m = _thread_file(g, mg.CPU_X86_64, [(mg.X86_THREAD_STATE, g.hdr_state(mg.X86_THREAD_STATE64, g.x86_64(0x1830)))])
    assert m["entry"] == "0x1830"
    g32 = mg.G(32)
    m = _thread_file(g32, mg.CPU_X86, [(mg.X86_THREAD_STATE, g32.hdr_state(mg.X86_THREAD_STATE32, g32.x86_32(0x1834)))])
    assert m["entry"] == "0x1834"


def test_unixthread_arm_thread_state64() -> None:
    """[arm-thread_status.h ARM_THREAD_STATE64 (6)], [arm-_structs.h _STRUCT_ARM_THREAD_STATE64]: __pc; also via
    ARM_THREAD_STATE (1) and its arm_state_hdr [arm-thread_status.h struct arm_unified_thread_state]."""
    g = mg.G()
    m = _thread_file(g, mg.CPU_ARM64, [(mg.ARM_THREAD_STATE64, g.arm64(0x1840))], sub=0)
    assert m["entry"] == "0x1840" and m["macho"]["thread_states"][0]["count"] == 68
    m = _thread_file(g, mg.CPU_ARM64, [(mg.ARM_THREAD_STATE, g.hdr_state(mg.ARM_THREAD_STATE64, g.arm64(0x1844)))],
                     sub=0)  # fmt: skip
    assert m["entry"] == "0x1844"


def test_unixthread_arm_thread_state32() -> None:
    """[arm-thread_status.h ARM_THREAD_STATE32 (9)], [arm-_structs.h _STRUCT_ARM_THREAD_STATE]: __pc."""
    g = mg.G(32)
    m = _thread_file(g, mg.CPU_ARM, [(mg.ARM_THREAD_STATE32, g.arm32(0x1850))], sub=9)
    assert m["entry"] == "0x1850" and m["macho"]["thread_states"][0]["count"] == 17


def test_thread_states_all_listed_first_match_gives_pc() -> None:
    """[loader.h struct thread_command]: "This triple may be repeated for many flavors": each is listed; the first
    whose state is the CPU type's gives the PC."""
    g = mg.G()
    other = (5, bytes(16))  # x86_FLOAT_STATE64's number, a short body: listed, no PC
    m = _thread_file(g, mg.CPU_X86_64, [other, (mg.X86_THREAD_STATE64, g.x86_64(0x1860)),
                                        (mg.X86_THREAD_STATE64, g.x86_64(0x1870))])  # fmt: skip
    ts = m["macho"]["thread_states"]
    assert [t["flavor"] for t in ts] == ["0x5", "0x4", "0x4"] and ts[0]["pc"] is None
    assert m["entry"] == "0x1860"
    # a state of the wrong width for the CPU type gives no PC
    m = _thread_file(g, mg.CPU_X86_64, [(mg.X86_THREAD_STATE32, mg.G(32).x86_32(0x1880))])
    assert m["entry"] == "0x0" and m["entry_region"] is None and has(m, "LC_UNIXTHREAD", "PC")


def test_thread_state_count_too_small() -> None:
    """[thread_status.h x86_THREAD_STATE64_COUNT]: a count smaller than the state's size has no PC; an error."""
    g = mg.G()
    m = _thread_file(g, mg.CPU_X86_64, [(mg.X86_THREAD_STATE64, g.x86_64(0x1890)[:64])])
    assert m["entry"] == "0x0" and has(m, "count")


def test_thread_states_capped() -> None:
    """Thread-state triples read: 16, the rest counted (`thread_states` in limits)."""
    g = mg.G()
    m = _thread_file(g, mg.CPU_X86_64, [(5, b"")] * 20)
    assert len(m["macho"]["thread_states"]) == 16
    assert {"what": "thread_states", "shown": 16, "total": 20} in m["limits"]


def test_main_and_unixthread_both() -> None:
    """[loader.h LC_MAIN] "replacement for LC_UNIXTHREAD": both present → LC_MAIN is the entry, the thread PC is
    listed, and an error notes both."""
    g = mg.G()
    m = _thread_file(g, mg.CPU_X86_64, [(mg.X86_THREAD_STATE64, g.x86_64(0x1810))], more=[g.main(0x820)])
    assert m["entry"] == "0x1820" and m["macho"]["thread_states"][0]["pc"] == "0x1810"
    assert has(m, "LC_MAIN", "LC_UNIXTHREAD", "0x1810")


def test_lc_thread_is_listed_not_the_entry() -> None:
    """[loader.h LC_THREAD]: a thread command without the unix stack; its states are listed, it is not the entry."""
    g = mg.G()
    cmds = [g.thread([(mg.X86_THREAD_STATE64, g.x86_64(0x1810))], cmd=mg.LC_THREAD)]
    m = valid(layout(g.file(cmds, size=0x400)))
    assert m["entry"] == "0x0" and m["macho"]["thread_states"][0]["cmd"] == "LC_THREAD"


def entry_of(m: dict[str, Any]) -> tuple[str, str | None, bool]:
    return m["entry"], m["macho"]["entry_command"], m["macho"]["entry_found"]


def test_entry_command_and_entry_found() -> None:
    """[loader.h struct entry_point_command] LC_MAIN, else [loader.h struct thread_command] LC_UNIXTHREAD: `macho`
    says which command the model's `entry` comes from (`entry_command`, null when neither was read) and whether it gave
    an address (`entry_found`), so an entry of 0x0 is told apart from no entry without reading `errors`."""
    g = mg.G()
    assert entry_of(valid(layout(mg.minimal()))) == ("0x100000f00", "LC_MAIN", True)
    assert entry_of(valid(layout(mg.minimal(entry=False)))) == ("0x0", None, False)
    # LC_MAIN giving address 0 (__TEXT at vmaddr 0x2000 from file offset 0x2000, entryoff 0): found, outside a segment
    a = g.file([g.seg("__TEXT", 0x2000, 0x2000, 0x2000, 0x2000, maxprot=5, initprot=5), g.main(0)], size=0x4000)
    m = valid(layout(a))
    assert entry_of(m) == ("0x0", "LC_MAIN", True) and m["entry_region"] is None
    # LC_MAIN with no __TEXT, beside an LC_UNIXTHREAD with a PC: LC_MAIN is the entry and gives none
    c = [g.seg("__DATA", 0x2000, 0x2000, 0x2000, 0x2000), g.main(0), g.thread([(4, g.x86_64(0x2010))])]
    assert entry_of(valid(layout(g.file(c, size=0x4000)))) == ("0x0", "LC_MAIN", False)
    m = _thread_file(g, mg.CPU_X86_64, [(mg.X86_THREAD_STATE64, g.x86_64(0x1810))])
    assert entry_of(m) == ("0x1810", "LC_UNIXTHREAD", True)
    m = _thread_file(g, mg.CPU_X86_64, [(mg.X86_THREAD_STATE32, mg.G(32).x86_32(0x1880))])
    assert entry_of(m) == ("0x0", "LC_UNIXTHREAD", False)
    # LC_THREAD is not an entry command
    m = valid(layout(g.file([g.thread([(4, g.x86_64(0x1810))], cmd=mg.LC_THREAD)], size=0x400)))
    assert entry_of(m) == ("0x0", None, False)


# --- linkedit, encryption, filesets ---------------------------------------------------------------------------------


def test_linkedit_data_regions() -> None:
    """[loader.h struct symtab_command] (nlist_64 is 16 bytes [nlist.h struct nlist_64]), [loader.h struct
    dysymtab_command] (an indirect symbol is a 32-bit index), [loader.h struct dyld_info_command], [loader.h struct
    linkedit_data_command]: each range a region in __LINKEDIT."""
    g = mg.G()
    L = 0x4000
    more = [
        g.symtab(L, 2, L + 0x20, 0x10),
        g.dysymtab(indirectsymoff=L + 0x30, nindirectsyms=2, extreloff=L + 0x38, nextrel=1, locreloff=L + 0x40,
                   nlocrel=1),
        g.dyld_info(rebase_off=L + 0x48, rebase_size=8, bind_off=L + 0x50, bind_size=8, weak_bind_off=L + 0x58,
                    weak_bind_size=8, lazy_bind_off=L + 0x60, lazy_bind_size=8, export_off=L + 0x68, export_size=8),
        g.linkedit(mg.LC_FUNCTION_STARTS, L + 0x70, 8),
        g.linkedit(mg.LC_DYLD_CHAINED_FIXUPS, L + 0x78, 8),
        g.linkedit(mg.LC_CODE_SIGNATURE, L + 0x80, 0x80),
    ]  # fmt: skip
    m = valid(layout(mg.minimal(more=more)))
    r = by_id(m)
    want = {
        "symtab": (0, 0x20), "strtab": (0x20, 0x10), "indirect_symbols": (0x30, 8), "ext_relocs": (0x38, 8),
        "loc_relocs": (0x40, 8), "rebase": (0x48, 8), "bind": (0x50, 8), "weak_bind": (0x58, 8),
        "lazy_bind": (0x60, 8), "export_trie": (0x68, 8), "function_starts": (0x70, 8), "chained_fixups": (0x78, 8),
        "code_signature": (0x80, 0x80),
    }  # fmt: skip
    for name, (off, size) in want.items():
        x = r[f"le:{name}"]
        assert (x["kind"], x["name"], x["file"]) == ("linkedit_data", name, {"offset": L + off, "size": size}), name
        assert x["mem"] == {"addr": hex(mg.TEXT_ADDR + L + off), "size": hex(size)} and x["attrs"]["mem_via"] == "seg:2"
    assert r["le:symtab"]["attrs"]["count"] == "0x2" and r["le:symtab"]["attrs"]["cmd"] == "LC_SYMTAB"
    assert m["errors"] == []


def test_linkedit_overlap_and_past_eof() -> None:
    """[loader.h struct symtab_command]: a table past the end of the file is cut there, with an error; ranges that
    overlap are kept, with an error."""
    g = mg.G()
    m = valid(layout(mg.minimal(more=[g.symtab(0x40F0, 100, 0x40F8, 8)])))
    r = by_id(m)
    assert r["le:symtab"]["file"] == {"offset": 0x40F0, "size": 0x10}
    assert has(m, "le:symtab", "end of the file") and has(m, "le:strtab", "le:symtab", "overlap")
    m = valid(layout(mg.minimal(more=[g.symtab(0x9000, 1, 0x9100, 4)])))
    assert "le:symtab" not in by_id(m) and has(m, "le:symtab", "end of the file")


def test_repeated_linkedit_commands_get_their_own_ids() -> None:
    """Two LC_CODE_SIGNATURE commands: two regions, ids unique."""
    g = mg.G()
    more = [g.linkedit(mg.LC_CODE_SIGNATURE, 0x4000, 8), g.linkedit(mg.LC_CODE_SIGNATURE, 0x4010, 8)]
    r = by_id(valid(layout(mg.minimal(more=more))))
    assert r["le:code_signature"]["file"]["offset"] == 0x4000 and r["le:code_signature:1"]["file"]["offset"] == 0x4010


def test_encryption() -> None:
    """[loader.h struct encryption_info_command_64]: cryptoff/cryptsize; "cryptid ... 0 means not-encrypted yet"."""
    g = mg.G()
    m = valid(layout(mg.minimal(more=[g.encryption(0x1000, 0x2000, 1)])))
    e = by_id(m)["enc:0"]
    assert (e["kind"], e["file"]) == ("encrypted", {"offset": 0x1000, "size": 0x2000})
    assert e["mem"] == {"addr": "0x100001000", "size": "0x2000"} and e["attrs"]["cryptid"] == "0x1"
    m = valid(layout(mg.minimal(more=[g.encryption(0x1000, 0x2000, 0)])))
    assert not any(r["kind"] == "encrypted" for r in m["regions"])
    g32 = mg.G(32)
    m = valid(layout(mg.minimal(g32, more=[g32.encryption(0x1000, 0x100, 2)])))
    assert by_id(m)["enc:0"]["attrs"]["cmd"] == "LC_ENCRYPTION_INFO"


def test_fileset_entries_listed() -> None:
    """[loader.h MH_FILESET, struct fileset_entry_command]: each entry at fileoff (a Mach-O header there), named by
    its entry id; listed, not walked."""
    g = mg.G()
    member = g.file([g.seg("__TEXT", 0x8000, 0x100, 0, 0x100)], filetype=mg.MH_DYLIB)
    cmds = [g.seg("__TEXT", 0, 0x1000, 0, 0x1000), g.fileset(0x8000, 0x1000, "com.example.one"),
            g.fileset(0x9000, 0x7000, "com.example.two")]  # fmt: skip
    data = g.file(cmds, filetype=mg.MH_FILESET, size=0x2000, extra=[(0x1000, member)])
    m = valid(layout(data))
    r = by_id(m)
    f = r["fse:0"]
    assert (f["kind"], f["name"]) == ("fileset_entry", "com.example.one")
    assert f["file"] == {"offset": 0x1000, "size": len(member)}
    assert f["attrs"] == {
        "vmaddr": "0x8000",
        "fileoff": "0x1000",
        "extent": "the member's mach header and load commands (fileset_entry_command states no size)",
    }
    assert r["fse:1"]["file"] is None and has(m, "fse:1", "end of the file")


# --- hostile ------------------------------------------------------------------------------------------------------


def test_load_command_walk_hostile() -> None:
    """Review Focus 3. [loader.h struct load_command]: ncmds commands in sizeofcmds bytes; "cmdsize ... MUST be a
    multiple of 4 bytes (32-bit) ... 8 bytes (64-bit)"; a command crossing sizeofcmds or the end of the file stops
    the walk with an error, the commands before it kept."""
    g = mg.G()
    base = mg.minimal()
    # ncmds 0xFFFFFFFF in a small sizeofcmds: stops at sizeofcmds
    m = valid(layout(mg.minimal(ncmds=0xFFFFFFFF)))
    assert has(m, "ncmds") and "seg:2" in by_id(m) and m["entry"] == "0x100000f00"
    # cmdsize 0: no progress possible, the walk stops
    m = valid(layout(g.file([g.seg("__TEXT", 0, 0x100, 0, 0x100), g.pack("II", mg.LC_UUID, 0) + bytes(16)])))
    assert has(m, "load command 1", "cmdsize") and "seg:0" in by_id(m)
    # cmdsize 6 in a 64-bit file
    m = valid(layout(g.file([g.pack("II", mg.LC_UUID, 6) + bytes(8)])))
    assert has(m, "load command 0", "cmdsize")
    # cmdsize not a multiple of 8 (but large enough): an error, the walk goes on
    m = valid(layout(g.file([g.pack("II", mg.LC_UUID, 20) + bytes(12), g.seg("__X", 0, 0x10, 0, 0)])))
    assert has(m, "load command 0", "multiple of 8") and "seg:0" in by_id(m)
    # a command crossing sizeofcmds
    m = valid(layout(mg.minimal(sizeofcmds=320 - 8)))
    assert has(m, "load command 3", "sizeofcmds") and "seg:2" in by_id(m)
    # sizeofcmds past the end of the file
    cut = base[:200]
    m = valid(layout(cut))
    assert has(m, "sizeofcmds", "end of the file") and "seg:0" in by_id(m) and "seg:1" not in by_id(m)
    # a header cut short
    m = valid(layout(base[:20]))
    assert m["errors"] == ["the Mach-O header is cut off by the end of the file"] and m["regions"] == []


def test_load_commands_capped() -> None:
    """Load commands read: 10,000 (`load_commands` in limits)."""
    g = mg.G()
    cmds = [g.cmd(mg.LC_UUID, bytes(16))] * 10_005
    m = valid(layout(g.file(cmds)))
    assert {"what": "load_commands", "shown": 10_000, "total": 10_005} in m["limits"]


def test_sections_capped_and_short_segment() -> None:
    """Sections: 7,000 in all (MAX_SECTION_REGIONS, `sections` in limits); nsects more than cmdsize holds is an
    error [loader.h struct segment_command: "their size is reflected in cmdsize"]."""
    g = mg.G()
    secs = [g.sect("__s", "__DATA", 0, 0, 0)] * 3600
    m = valid(layout(g.file([g.seg("__A", 0, 0, 0, 0, sections=secs), g.seg("__B", 0, 0, 0, 0, sections=secs)])))
    assert {"what": "sections", "shown": 7000, "total": 7200} in m["limits"]
    m = valid(layout(g.file([g.seg("__A", 0, 0x10, 0, 0, nsects=5)])))
    assert has(m, "seg:0", "nsects") and "sect:0.0" not in by_id(m)


def test_segment_wrapping_the_address_space() -> None:
    """[loader.h struct segment_command_64]: vmaddr + vmsize past 2^64 is an error; the segment is kept."""
    g = mg.G()
    m = valid(layout(g.file([g.seg("__W", 0xFFFFFFFFFFFFF000, 0x2000, 0, 0)], size=0x100)))
    assert has(m, "seg:0", "64-bit address space") and by_id(m)["seg:0"]["mem"]["size"] == "0x2000"
    g32 = mg.G(32)
    m = valid(layout(g32.file([g32.seg("__W", 0xFFFFF000, 0x2000, 0, 0)], size=0x100)))
    assert has(m, "seg:0", "32-bit address space")


def test_section_outside_its_segment() -> None:
    """[loader.h struct section]: "segment this section goes in"; a section outside its segment's memory or file
    range is an error, kept."""
    g = mg.G()
    secs = [g.sect("__far", "__TEXT", 0x9000, 0x10, 0x900)]
    m = valid(layout(g.file([g.seg("__TEXT", 0x1000, 0x100, 0, 0x100, sections=secs)], size=0x1000)))
    assert has(m, "sect:0.0", "outside", "seg:0") and "sect:0.0" in by_id(m)


def test_symtab_past_eof() -> None:
    """[loader.h struct symtab_command]: symoff/stroff past the end of the file: errors, no region, no exception."""
    g = mg.G()
    m = valid(layout(mg.minimal(more=[g.symtab(0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFF0, 0xFFFFFFFF)])))
    assert has(m, "le:symtab") and has(m, "le:strtab")


def test_short_commands_and_strings() -> None:
    """A command smaller than its structure is an error and skipped; a fileset id with no NUL is cut at the command
    and MAX_NAME; segment names are read as bytes up to the first NUL, decoded with replacement."""
    g = mg.G()
    short_main = g.pack("II", mg.LC_MAIN, 16) + bytes(8)
    fse = g.cmd(mg.LC_FILESET_ENTRY, g.pack("QQII", 0, 0, 32, 0) + b"\xff" * 400)
    m = valid(layout(g.file([short_main, fse])))
    assert has(m, "load command 0", "LC_MAIN") and m["entry"] == "0x0"
    assert len(by_id(m)["fse:0"]["name"]) == 256
    m = valid(layout(g.file([g.cmd(mg.LC_SEGMENT_64, b"\xff" * 64)])))
    assert by_id(m)["seg:0"]["name"].startswith("\ufffd")


def test_random_bytes_after_magic_never_raise() -> None:
    """Hostile headers give errors/limits, never an exception: a fixed set of seeded random tails."""
    import random

    rnd = random.Random(5)
    for magic in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"):
        for _ in range(60):
            tail = bytes(rnd.randrange(256) for _ in range(rnd.randrange(0, 600)))
            data = bytearray(magic + tail)
            if len(data) >= 24:  # keep ncmds / sizeofcmds plausible sometimes
                struct.pack_into("<I" if magic[0] in (0xCF, 0xCE) else ">I", data, 20, rnd.randrange(0, 700))
            valid(layout(bytes(data)))


def test_region_kinds_capped() -> None:
    """Segments read: 3,000 (`segments`); linkedit_data, encrypted and fileset_entry regions: 1,000 each; the cap and
    the total in limits."""
    g = mg.G()
    m = valid(layout(g.file([g.seg("__S", 0, 0, 0, 0)] * 3001)))
    assert {"what": "segments", "shown": 3000, "total": 3001} in m["limits"] and "seg:2999" in by_id(m)
    m = valid(layout(g.file([g.linkedit(mg.LC_FUNCTION_STARTS, 0, 8)] * 1001 + [g.fileset(0, 0, "x")] * 1001)))
    assert {"what": "linkedit_data", "shown": 1000, "total": 1001} in m["limits"]
    assert {"what": "fileset_entries", "shown": 1000, "total": 1001} in m["limits"]
    m = valid(layout(g.file([g.encryption(0, 8, 1)] * 1001)))
    assert {"what": "encrypted", "shown": 1000, "total": 1001} in m["limits"]


def test_thread_state_count_stops() -> None:
    """Triples past the first 16 are counted, at most 65,536 of them in all; then the count stops, with an error."""
    g = mg.G()
    m = valid(layout(g.file([g.thread([(5, b"")] * 70_000)] * 2)))
    assert {"what": "thread_states", "shown": 16, "total": 16 + 65_536} in m["limits"]
    assert has(m, "count stopped")


def test_arm_thread_state_plain_and_unified() -> None:
    """[arm-thread_status.h ARM_THREAD_STATE_COUNT, ARM_UNIFIED_THREAD_STATE_COUNT]: on CPU_TYPE_ARM, flavor 1 with
    count ARM_THREAD_STATE_COUNT (17) is the plain _STRUCT_ARM_THREAD_STATE; another count is the header form."""
    g = mg.G(32)
    m = _thread_file(g, mg.CPU_ARM, [(mg.ARM_THREAD_STATE, g.arm32(0x1810))], sub=9)
    assert (m["entry"], m["entry_region"]) == ("0x1810", "sect:0.0") and m["errors"] == []
    m = _thread_file(g, mg.CPU_ARM, [(mg.ARM_THREAD_STATE, g.hdr_state(mg.ARM_THREAD_STATE32, g.arm32(0x1814)))], sub=9)
    assert m["entry"] == "0x1814"


def test_arm64_32_thread_state_gives_no_pc() -> None:
    """Ruling Q: the headers do not say which thread state CPU_TYPE_ARM64_32 uses [machine.h CPU_TYPE_ARM64_32]; no
    PC is read and the entry error names the CPU type."""
    g = mg.G(32)
    m = _thread_file(g, mg.CPU_ARM64_32, [(mg.ARM_THREAD_STATE64, mg.G().arm64(0x1840))], sub=1)
    assert m["entry"] == "0x0" and has(m, "no thread state of CPU type arm64_32 gives a PC")


def test_header_form_count_too_small() -> None:
    """[i386-thread_status.h struct x86_state_hdr]: a header-form state whose count cannot hold the header."""
    g = mg.G()
    m = _thread_file(g, mg.CPU_X86_64, [(mg.X86_THREAD_STATE, g.pack("I", 4))])
    assert m["entry"] == "0x0" and has(m, "x86_THREAD_STATE count 1", "header")


def test_dyld_info_and_dyld_info_only_named() -> None:
    """[loader.h LC_DYLD_INFO, LC_DYLD_INFO_ONLY]: both use struct dyld_info_command; each region names its own."""
    g = mg.G()
    for cmd, name in ((0x22, "LC_DYLD_INFO"), (mg.LC_DYLD_INFO_ONLY, "LC_DYLD_INFO_ONLY")):
        c = g.cmd(cmd, g.pack("10I", 0x4000, 8, *([0] * 8)))
        m = valid(layout(mg.minimal(more=[c])))
        assert by_id(m)["le:rebase"]["attrs"]["cmd"] == name
