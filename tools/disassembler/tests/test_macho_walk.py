"""The walk on Mach-O files and universal files, built with struct by format-inspector's `machogen` (its tests folder is
on the path through conftest.py). Each rule's test names the Apple header it follows ([loader.h …], [nlist.h …],
[machine.h …], [fat.h …]). Most tests write `exports[]` into the model by hand (offsets from `macho.header_addr`, as
the export-trie reader gives them); one reads a real trie. Universal files are built with `machogen.universal`."""

from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Any

import machogen as mg
import pytest
from machogen import CPU_ARM, CPU_ARM64, CPU_ARM64_32, CPU_PPC, CPU_X86, LC_DYLD_CHAINED_FIXUPS, LC_UNIXTHREAD, G
from test_cli_schema import SCHEMA_FILE_3, _check

from disassembler import Caps, disassemble
from disassembler.__main__ import main
from format_inspector import layout

T = 0x100000000  # __TEXT's vmaddr (64-bit)
T32 = 0x1000
CPU_POWERPC64 = 0x01000012  # [machine.h CPU_TYPE_POWERPC64]
S_MOD_INIT_FUNC_POINTERS, S_INIT_FUNC_OFFSETS = 0x9, 0x16  # [loader.h section types]
PURE, SOME = 0x80000000, 0x400  # [loader.h S_ATTR_PURE_INSTRUCTIONS, S_ATTR_SOME_INSTRUCTIONS]
LC_ROUTINES, LC_ROUTINES_64 = 0x11, 0x1A  # [loader.h]
N_SECT, N_EXT = 0xE, 0x01  # [nlist.h]

# code in __text (file 0x1000), offsets from its start: +00 entry · +10 export · +20 init pointer · +30 routine ·
# +40 symbol · +50 resolver · +60 thread PC · +70 local symbol (not a root); every other byte traps
X86 = {"ret": b"\xc3", "nop": b"\x90", "trap": b"\xcc"}
A64 = {"ret": struct.pack("<I", 0xD65F03C0), "nop": struct.pack("<I", 0xD503201F),
       "trap": struct.pack("<I", 0xD4200000)}  # fmt: skip


def text(isa: dict[str, bytes]) -> bytes:
    t = bytearray(isa["trap"] * (0x80 // len(isa["trap"])))
    t[0 : len(isa["ret"])] = isa["ret"]
    for at in range(0x10, 0x80, 0x10):
        code = isa["nop"] + isa["ret"]
        t[at : at + len(code)] = code
    return bytes(t)


def thin(
    g: G | None = None, *, cputype: int | None = None, cpusubtype: int = 3, isa: dict[str, bytes] = X86,
    init: list[int] | None = None, offsets: bool = False, routines: bool = True, thread: bool = False,
    main: bool = True, chained: bool = False, crypt: tuple[int, int] | None = None, nsyms: int | None = None,
    trie: bytes | None = None,
) -> bytes:  # fmt: skip
    """__PAGEZERO; __TEXT (file 0..0x2000, r-x) with __text at +0x1000; __DATA (file 0x2000, rw-) with
    __mod_init_func at +0 and __init_offsets at +0x100; __LINKEDIT (file 0x3000) with a symbol table of 3 entries
    (`_f` external in __text, `_l` local, `_u` undefined) and its strings."""
    g = g or G()
    base = T if g.bits == 64 else T32
    w = 8 if g.bits == 64 else 4
    init = [base + 0x1020] if init is None else init
    secs_data = [g.sect("__mod_init_func", "__DATA", base + 0x2000, w * len(init), 0x2000, S_MOD_INIT_FUNC_POINTERS)]
    if offsets:
        secs_data.append(g.sect("__init_offsets", "__DATA", base + 0x2100, 4, 0x2100, S_INIT_FUNC_OFFSETS))
    cmds = [
        g.seg("__PAGEZERO", 0, base, 0, 0, maxprot=0, initprot=0),
        g.seg("__TEXT", base, 0x2000, 0, 0x2000, maxprot=5, initprot=5, sections=[
            g.sect("__text", "__TEXT", base + 0x1000, 0x80, 0x1000, PURE | SOME, 4),
        ]),
        g.seg("__DATA", base + 0x2000, 0x1000, 0x2000, 0x1000, maxprot=3, initprot=3, sections=secs_data),
        g.seg("__LINKEDIT", base + 0x3000, 0x1000, 0x3000, 0x200, maxprot=1, initprot=1),
        g.symtab(0x3000, 3 if nsyms is None else nsyms, 0x3100, 0x20),
    ]  # fmt: skip
    if main:
        cmds.append(g.main(0x1000))
    if routines:
        if g.bits == 64:
            cmds.append(g.cmd(LC_ROUTINES_64, g.pack("8Q", base + 0x1030, *[0] * 7)))
        else:
            cmds.append(g.cmd(LC_ROUTINES, g.pack("8I", base + 0x1030, *[0] * 7)))
    if thread:
        state = {CPU_ARM64: g.arm64, CPU_ARM64_32: g.arm64}.get(cputype or 0, g.x86_64 if g.bits == 64 else g.x86_32)
        flavor = {CPU_ARM64: 6, CPU_ARM64_32: 6}.get(cputype or 0, 4 if g.bits == 64 else 1)
        cmds.append(g.thread([(flavor, state(base + 0x1060))], LC_UNIXTHREAD))
    if chained:
        cmds.append(g.linkedit(LC_DYLD_CHAINED_FIXUPS, 0x3180, 0x20))
    if crypt is not None:
        cmds.append(g.encryption(crypt[0], crypt[1], 1))
    if trie is not None:
        cmds.append(g.linkedit(mg.LC_DYLD_EXPORTS_TRIE, 0x3140, len(trie)))
    ptrs = b"".join(g.pack(g.w, p) for p in init)
    if g.bits == 64:  # [nlist.h struct nlist_64]: n_strx, n_type, n_sect, n_desc, n_value
        nl = lambda s, t, n, v: g.pack("IBBHQ", s, t, n, 0, v)  # noqa: E731
    else:  # [nlist.h struct nlist]
        nl = lambda s, t, n, v: g.pack("IBBhI", s, t, n, 0, v)  # noqa: E731
    syms = nl(1, N_SECT | N_EXT, 1, base + 0x1040) + nl(4, N_SECT, 1, base + 0x1070) + nl(7, N_EXT, 0, 0)
    strs = b"\0_f\0_l\0_u\0"
    return g.file(cmds, cputype=cputype, cpusubtype=cpusubtype, size=0x3200,
                  extra=[(0x1000, text(isa)), (0x2000, ptrs), (0x2100, b"\x10\0\0\0"), (0x3000, syms),
                         (0x3100, strs), (0x3140, trie or b"")])  # fmt: skip


def exports(m: dict[str, Any], items: list[dict[str, Any]]) -> dict[str, Any]:
    """`m` with an `exports` list as the export-trie reader gives it: offsets from `macho.header_addr`."""
    return {**m, "exports": items}


EXPORTS = [
    {"ordinal": None, "name": "_e", "rva": "0x1010", "forwarder": None},  # no kind: regular
    {"ordinal": None, "name": "_s", "rva": "0x1010", "forwarder": None, "kind": "regular", "resolver": "0x1050"},
    {"ordinal": None, "name": "_tlv", "rva": "0x1070", "forwarder": None, "kind": "thread_local"},
    {"ordinal": None, "name": "_abs", "rva": "0x1070", "forwarder": None, "kind": "absolute"},
    {"ordinal": None, "name": "_re", "rva": "0x0", "forwarder": "libother.dylib"},  # a re-export
    {"ordinal": None, "name": "__mh_execute_header", "rva": "0x0", "forwarder": None, "kind": "regular"},
]


def roots(m: dict[str, Any]) -> set[tuple[str, str, str | None]]:
    return {(r["vaddr"], r["kind"], r.get("name")) for r in m["roots"]}


def walked(r: Any) -> set[int]:
    return {int(ln.split("\t")[1], 16) for ln in r.tsv.decode().splitlines()}


def valid3(m: dict[str, Any]) -> None:
    schema = json.loads(SCHEMA_FILE_3.read_text())
    assert m["schema"] == "disassembler/listing@3"
    _check(schema, m, {**schema["$defs"], "#": schema}, "")


def run(data: bytes, items: list[dict[str, Any]] | None = None, **kw: Any) -> Any:
    return disassemble(data, model=exports(layout(data), EXPORTS if items is None else items), **kw)


def test_x86_64_roots_entry_exports_init_pointers_routines_symbols_and_sections() -> None:
    """[loader.h struct entry_point_command] the entry; exports of regular kind and a stub's resolver (not thread_local,
    absolute or re-exports; offset 0 is the header); [loader.h S_MOD_INIT_FUNC_POINTERS] pointers of the file's width;
    [loader.h struct routines_command_64] init_address; [nlist.h N_SECT, N_EXT] defined external symbols in an
    instruction section; [loader.h S_ATTR_PURE_INSTRUCTIONS] sections in an executable segment."""
    r = run(thin())
    m = r.model
    valid3(m)
    assert (m["format"], m["arch"], m["mode"], m["reason"]) == ("macho", "x86", "64 little", None)
    t = T + 0x1000
    assert roots(m) == {
        (hex(t), "entry", None), (hex(t), "section", "__TEXT,__text"),
        (hex(t + 0x10), "export", "_e"), (hex(t + 0x10), "export", "_s"), (hex(t + 0x50), "export", "_s"),
        (hex(t + 0x20), "init", "__DATA,__mod_init_func[0]"), (hex(t + 0x30), "init", "init_address"),
        (hex(t + 0x40), "symbol", "_f"),
    }  # fmt: skip
    assert walked(r) == {t} | {t + k + d for k in range(0x10, 0x70, 0x10) for d in (0, 1)} - {t + 0x60, t + 0x61}
    assert m["errors"] == [] and m["limits"] == []
    assert {x["vaddr"]: x["offset"] for x in m["roots"]}[hex(t + 0x40)] == 0x1040


def test_arm64_walks_and_arm64e_subtype_walks_as_arm64() -> None:
    """[machine.h CPU_TYPE_ARM64]; [machine.h CPU_SUBTYPE_ARM64E] under CPU_SUBTYPE_MASK is still CPU_TYPE_ARM64."""
    for sub in (0, 0x80000002):
        r = run(thin(cputype=CPU_ARM64, cpusubtype=sub, isa=A64))
        m = r.model
        valid3(m)
        assert (m["arch"], m["mode"], m["reason"]) == ("aarch64", "64 little", None)
        t = T + 0x1000
        assert {t, t + 0x10, t + 0x14, t + 0x20, t + 0x24, t + 0x30, t + 0x40, t + 0x50} <= walked(r)
        assert (hex(t + 0x30), "init", "init_address") in roots(m)


def test_arm64_32_walks_as_arm64_and_i386_as_x86_32() -> None:
    """[machine.h CPU_TYPE_ARM64_32] ("64-bit hardware with 32-bit types"); [machine.h CPU_TYPE_X86];
    [loader.h struct routines_command] and 4-byte S_MOD_INIT_FUNC_POINTERS in a 32-bit file."""
    r = disassemble(thin(G(bits=32), cputype=CPU_ARM64_32, cpusubtype=1, isa=A64))
    assert (r.model["arch"], r.model["mode"]) == ("aarch64", "64 little")
    r = disassemble(thin(G(bits=32), cputype=CPU_X86))
    m = r.model
    valid3(m)
    assert (m["arch"], m["mode"]) == ("x86", "32 little")
    t = T32 + 0x1000
    assert {(hex(t + 0x20), "init", "__DATA,__mod_init_func[0]"), (hex(t + 0x30), "init", "init_address"),
            (hex(t + 0x40), "symbol", "_f")} <= roots(m)  # fmt: skip


@pytest.mark.parametrize(
    ("g", "cpu", "why"),
    [
        (G(bits=32), CPU_ARM, "the headers give no rule for ARM or Thumb at a root"),
        (G(bits=32, big=True), CPU_PPC, "PowerPC"),
        (G(big=True), CPU_POWERPC64, "PowerPC"),
    ],
)
def test_32_bit_arm_and_powerpc_are_not_walked(g: G, cpu: int, why: str) -> None:
    """[machine.h CPU_TYPE_ARM, CPU_TYPE_POWERPC, CPU_TYPE_POWERPC64]: layout only (design Ruling 6)."""
    m = disassemble(thin(g, cputype=cpu, cpusubtype=9)).model
    valid3(m)
    assert m["reason"] is not None and m["reason"].startswith("32-bit ARM and PowerPC Mach-O files are not walked: ")
    assert why in m["reason"] and m["arch"] is None and m["roots"] == []


def test_lc_unixthread_pc_is_a_thread_root_when_lc_main_is_the_entry() -> None:
    """[loader.h LC_UNIXTHREAD] with [loader.h LC_MAIN]: LC_MAIN is the entry, the thread PC a `thread` root."""
    m = disassemble(thin(thread=True)).model
    valid3(m)
    assert (hex(T + 0x1060), "thread", None) in roots(m) and (hex(T + 0x1000), "entry", None) in roots(m)
    kinds = {b["vaddr"]: b["from"]["kind"] for b in m["blocks"]}
    assert kinds[hex(T + 0x1060)] == "thread"


def test_lc_unixthread_alone_is_the_entry_with_no_thread_root() -> None:
    """[loader.h LC_UNIXTHREAD]: with no LC_MAIN its PC is the entry."""
    m = disassemble(thin(thread=True, main=False)).model
    assert (hex(T + 0x1060), "entry", None) in roots(m)
    assert not [x for x in m["roots"] if x["kind"] == "thread"]


def test_arm64_32_lc_unixthread_gives_no_pc() -> None:
    """[machine.h CPU_TYPE_ARM64_32] with [loader.h LC_UNIXTHREAD]: the headers do not say which thread state it uses
    (Ruling Q), so its PC is neither a `thread` root beside LC_MAIN nor the entry without it."""
    g = G(bits=32)
    m = disassemble(thin(g, cputype=CPU_ARM64_32, cpusubtype=1, isa=A64, thread=True)).model
    assert not [x for x in m["roots"] if x["kind"] == "thread"]
    assert (hex(T32 + 0x1000), "entry", None) in roots(m)
    m = disassemble(thin(g, cputype=CPU_ARM64_32, cpusubtype=1, isa=A64, thread=True, main=False)).model
    assert not [x for x in m["roots"] if x["kind"] in ("thread", "entry")]
    assert hex(T32 + 0x1060) not in {x["vaddr"] for x in m["roots"]}


def test_exports_from_a_real_trie() -> None:
    """[loader.h EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER]: the stub and the resolver are both roots; [loader.h
    EXPORT_SYMBOL_FLAGS_REEXPORT, EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL, EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE]: not code."""
    blob = mg.trie({"_e": mg.regular(0x1010), "_s": mg.stub_resolver(0x1020, 0x1050), "_r": mg.reexport(1, "_x"),
                    "_t": mg.regular(0x1070, mg.EXPORT_THREAD_LOCAL), "_a": mg.regular(0x1070, mg.EXPORT_ABSOLUTE)})  # fmt: skip
    m = disassemble(thin(trie=blob)).model
    valid3(m)
    t = T + 0x1000
    assert {x for x in roots(m) if x[1] == "export"} == {(hex(t + 0x10), "export", "_e"),
                                                          (hex(t + 0x20), "export", "_s"),
                                                          (hex(t + 0x50), "export", "_s")}  # fmt: skip


def test_chained_fixups_init_pointers_are_a_limit_not_roots() -> None:
    """[loader.h LC_DYLD_CHAINED_FIXUPS]: the S_MOD_INIT_FUNC_POINTERS slots hold chained fixups, not decoded."""
    m = disassemble(thin(chained=True)).model
    valid3(m)
    assert {"what": "init_pointers", "shown": 0, "total": None} in m["limits"]
    assert any("pointers are chained fixups, not decoded" in e for e in m["errors"])
    assert not [x for x in m["roots"] if x["kind"] == "init" and x.get("name") != "init_address"]


def test_init_func_offsets_are_not_roots() -> None:
    """[loader.h S_INIT_FUNC_OFFSETS]: "32-bit offsets to initializers"; loader.h gives no base (design Ruling 10)."""
    m = disassemble(thin(offsets=True)).model
    assert any("loader.h gives no base for these offsets" in e for e in m["errors"])
    assert {x.get("name") for x in m["roots"] if x["kind"] == "init"} == {"__DATA,__mod_init_func[0]", "init_address"}


def test_init_pointer_zero_is_skipped_and_slots_are_capped() -> None:
    """[loader.h S_MOD_INIT_FUNC_POINTERS]: read up to 4 x max_roots slots, as ELF's init arrays (`array_slots`)."""
    m = disassemble(thin(init=[0, T + 0x1020] + [T + 0x1020] * 20), caps=Caps(roots=3)).model
    assert {"what": "array_slots", "shown": 12, "total": 22} in m["limits"]
    m = disassemble(thin(init=[0, T + 0x1020])).model
    assert [x["name"] for x in m["roots"] if x["kind"] == "init" and x["name"] != "init_address"] == [
        "__DATA,__mod_init_func[1]"
    ]


def test_symbols_are_capped_by_max_symbols() -> None:
    """[loader.h struct symtab_command] nsyms entries; read at most max_symbols, recorded as `symbols`."""
    m = disassemble(thin(), caps=Caps(symbols=1)).model
    assert {"what": "symbols", "shown": 1, "total": 3} in m["limits"]
    m = disassemble(thin(nsyms=1000)).model  # the table runs past the end of the file
    assert any("symbol table" in e and "end of the file" in e for e in m["errors"])


def test_a_root_inside_an_encrypted_range_is_not_walked() -> None:
    """[loader.h struct encryption_info_command_64]: cryptoff/cryptsize with cryptid != 0, "file offset of encrypted
    range": its bytes are not read; a root there is an error."""
    r = run(thin(crypt=(0x1040, 0x20)))
    m = r.model
    valid3(m)
    assert any("encrypted" in e and "not walked" in e for e in m["errors"])
    assert {"what": "encrypted", "shown": 0, "total": 0x20} in m["limits"]  # Ruling V
    assert not {T + 0x1040, T + 0x1050} & walked(r)
    assert hex(T + 0x1040) not in {x["vaddr"] for x in m["roots"]}
    assert m["executable_bytes"] == disassemble(thin()).model["executable_bytes"] - 0x20


def test_exports_without_a_header_address_say_so() -> None:
    """[loader.h MH_OBJECT]: no segment holds the header, so export offsets have no base."""
    data = thin()
    lm = exports(layout(data), EXPORTS)
    lm["macho"] = {**lm["macho"], "header_addr": None}
    m = disassemble(data, model=lm).model
    assert not [x for x in m["roots"] if x["kind"] == "export"]
    assert any("header address" in e for e in m["errors"])


def test_hostile_model_parts_give_no_exception() -> None:
    data = thin()
    for junk in (None, 5, "x", [None, 1, {"rva": "zz"}, {"rva": -5, "name": 3}, {"rva": "0x1010", "resolver": []}]):
        valid3(disassemble(data, model={**layout(data), "exports": junk}).model)


def universal(n: int = 2) -> tuple[bytes, dict[str, Any], list[bytes]]:
    """[fat.h struct fat_header, struct fat_arch]: an x86_64 member then arm64 members, read by format-inspector."""
    members = [thin(), *[thin(cputype=CPU_ARM64, cpusubtype=0, isa=A64)] * (n - 1)]
    data = mg.universal(members)
    return data, layout(data), members


def test_universal_container_listing_holds_one_thin_listing_per_member() -> None:
    """[fat.h struct fat_arch]: each member is "this object file" at offset/size; its listing is the listing of the
    member's bytes (design Ruling 8), equal to the thin file's."""
    data, lm, members = universal()
    r = disassemble(data)
    m = r.model
    valid3(m)
    assert m["format"] == "macho-fat" and m["roots"] == [] and m["blocks"] == [] and r.tsv == b""
    assert [s["index"] for s in m["slices"]] == [0, 1] and m["limits"] == [] and m["errors"] == []
    assert m["slices"][0]["listing"] == disassemble(members[0]).model
    assert m["slices"][1]["listing"] == disassemble(members[1]).model
    assert m["slices"][1]["listing"]["arch"] == "aarch64" and m["slices"][0]["reason"] is None
    assert disassemble(data, model=lm).model == m


def test_a_container_keeps_each_members_listing_text() -> None:
    """[fat.h struct fat_arch]: the container result carries each member's whole result (its instruction text and
    index too, offsets from the member's first byte), so a caller prints every member from one shared walk; a member
    with no model has None."""
    data, lm, members = universal()
    r = disassemble(data)
    assert [(x.model, x.tsv, x.index) for x in r.members if x] == [
        (y.model, y.tsv, y.index) for y in (disassemble(mb) for mb in members)
    ]
    lm["slices"][1] = {**lm["slices"][1], "layout": None, "reason": "not read"}
    assert disassemble(data, model=lm).members[1] is None
    assert disassemble(members[0]).members == () and disassemble(data, slice=0).members == ()


def test_slice_n_is_the_thin_listing_of_member_n() -> None:
    """[fat.h struct fat_arch]: `slice=N` gives member N's own listing, its text and index too."""
    data, _, members = universal()
    r1, thin1 = disassemble(data, slice=1), disassemble(members[1])
    assert (r1.model, r1.tsv, r1.index) == (thin1.model, thin1.tsv, thin1.index)
    valid3(r1.model)
    with pytest.raises(ValueError, match="slice 2 is out of range: 2 of 2 members read"):
        disassemble(data, slice=2)
    with pytest.raises(ValueError, match="slice"):
        disassemble(data, slice=-1)
    with pytest.raises(ValueError, match="universal"):
        disassemble(members[0], slice=0)


def test_members_past_the_layout_cap_are_a_limit_of_the_listing() -> None:
    """[fat.h struct fat_header] nfat_arch 17: format-inspector reads 16 members and says so; the listing keeps it."""
    data = mg.universal([thin()] * 17, align=4)
    m = disassemble(data).model
    valid3(m)
    assert len(m["slices"]) == 16 and m["limits"] == [{"what": "slices", "shown": 16, "total": 17}]
    with pytest.raises(ValueError, match="slice 16 is out of range: 16 of 17 members read"):
        disassemble(data, slice=16)


@pytest.mark.parametrize("cap", ["instructions", "blocks", "listing_bytes"])
def test_members_share_one_set_of_caps(cap: str) -> None:
    """Ruling W: the members of a universal file share the caps; each gets what the earlier ones left, and the
    container names the member where a cap ran out."""
    data, _, members = universal(4)
    alone = [disassemble(x) for x in members]
    used = min({"instructions": r.model["instructions"], "blocks": len(r.model["blocks"]),
                "listing_bytes": len(r.tsv)}[cap] for r in alone)  # fmt: skip
    small = Caps(**{cap: used - 1})  # every member alone would hit it
    assert all(any(x["what"] == cap for x in disassemble(mb, caps=small).model["limits"]) for mb in members)
    m = disassemble(data, caps=small).model
    valid3(m)
    lists = [s["listing"] for s in m["slices"]]
    spent = {"instructions": sum(x["instructions"] for x in lists), "blocks": sum(len(x["blocks"]) for x in lists),
             "listing_bytes": sum(disassemble(data, slice=i, caps=Caps(instructions=x["instructions"])).index["bytes"]
                                  for i, x in enumerate(lists))}[cap]  # fmt: skip
    assert spent <= used - 1
    assert {"what": cap, "shown": used - 1, "total": None} in m["limits"]
    assert f"slice 0: the {cap} cap shared by every member ran out here" in m["errors"]
    assert all(any(y["what"] == cap for y in x["limits"]) for x in lists[1:])  # nothing left for the others


def test_members_share_one_deadline() -> None:
    """Ruling W: `time_s` is a total for the call; the members after it ran out walk nothing."""
    data, _, _ = universal(4)
    m = disassemble(data, caps=Caps(time_s=1e-9)).model
    assert {"what": "time_s", "shown": 1e-9, "total": None} in m["limits"]
    assert sum(s["listing"]["instructions"] for s in m["slices"]) == 0


def test_a_member_with_no_model_keeps_its_reason() -> None:
    data, lm, _ = universal()
    lm["slices"][1] = {**lm["slices"][1], "layout": None, "reason": "a universal file inside a slice is not read"}
    m = disassemble(data, model=lm).model
    valid3(m)
    assert m["slices"][1] == {"index": 1, "listing": None, "reason": "a universal file inside a slice is not read"}
    with pytest.raises(ValueError, match="slice 1 is not read: a universal file inside a slice is not read"):
        disassemble(data, model=lm, slice=1)


def test_slice_n_walks_the_member_read_alone() -> None:
    """[fat.h struct fat_arch] "file offset to this object file": `slice=N` walks member N as a separate file, with
    the model of its bytes alone (its own table-text budget), so an earlier member that spends the container's shared
    budget does not take member N's exports, and their walk roots, away."""
    small = thin(cputype=CPU_ARM64, cpusubtype=0, isa=A64, trie=mg.trie({"_g": mg.regular(0x1010)}))
    data = mg.universal([thin(trie=mg.wide_trie()), small])
    assert layout(data)["slices"][1]["layout"]["exports"] == []  # the container's shared budget is spent
    r, alone = disassemble(data, slice=1), disassemble(small)
    assert (r.model, r.tsv, r.index) == (alone.model, alone.tsv, alone.index)
    assert (hex(T + 0x1010), "export", "_g") in roots(r.model)


def test_hostile_container_parts_give_no_exception() -> None:
    data, lm, _ = universal()
    for junk in (None, 3, [None, {"layout": 5}, {"offset": "zz", "size": -1, "layout": {}}, {"offset": 10**12}]):
        valid3(disassemble(data, model={**lm, "slices": junk}).model)
    valid3(disassemble(data, model={**lm, "limits": [None, {"what": "slices", "shown": "x"}]}).model)


def test_cli_slice_and_universal_outputs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                         capsys: pytest.CaptureFixture[str]) -> None:  # fmt: skip
    """`--slice N` prints member N's listing; on a thin file, out of range or a member not read, exit 2; `--tsv`/`--idx` on a universal
    file need `--slice`, refused before any walk."""
    data, _, members = universal()
    fat, one = tmp_path / "fat", tmp_path / "one"
    fat.write_bytes(data)
    one.write_bytes(members[0])
    assert main(["listing", str(fat), "--slice", "1", "--tsv", str(tmp_path / "t")]) == 0
    assert json.loads(capsys.readouterr().out) == disassemble(members[1]).model
    assert (tmp_path / "t").read_bytes() == disassemble(members[1]).tsv
    assert main(["listing", str(fat)]) == 0
    assert json.loads(capsys.readouterr().out)["format"] == "macho-fat"
    assert main(["listing", str(fat), "--slice", "2"]) == 2
    assert "slice 2" in capsys.readouterr().err
    assert main(["listing", str(one), "--slice", "0"]) == 2
    assert "universal" in capsys.readouterr().err
    unread = tmp_path / "unread"
    unread.write_bytes(mg.universal([members[0], b"\0" * 64]))
    assert main(["listing", str(unread), "--slice", "1"]) == 2
    assert capsys.readouterr() == (
        "",
        "disassembler: slice 1 is not read: the member does not start with a Mach-O header\n",
    )

    def no_walk(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("walked")

    monkeypatch.setattr("disassembler.__main__.disassemble", no_walk)
    for args in (["--tsv", str(tmp_path / "u")], ["--idx", str(tmp_path / "u")]):
        assert main(["listing", str(fat), *args]) == 2
        assert "--slice" in capsys.readouterr().err and not (tmp_path / "u").exists()
