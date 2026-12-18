"""The walk on PE images, built with struct by format-inspector's `pegen` (its tests folder is on the path through
conftest.py). Each rule's test names the section of Microsoft's "PE Format" (cited [PE §…]) or of its "ARM64 exception
handling" / "ARM exception handling" pages it follows."""

from __future__ import annotations

import json
import struct
from typing import Any

from pegen import DATA, RDATA, SCN_X, TEXT, build, export_blob
from test_cli_schema import SCHEMA_FILE_2, _check

from disassembler import Caps, disassemble
from disassembler import roots as rt
from format_inspector import layout

BASE64 = 0x140000000
BASE32 = 0x400000
TEXT_RVA, RDATA_RVA, PDATA_RVA = 0x1000, 0x2000, 0x3000

# x86 code in .text, offsets from its start: +00 ret (entry) · +10 nop; ret (export f1) · +30 nop; ret (TLS callback)
# · +40 nop; ret · +50 nop; ret (.pdata entries) · +60 nop; ret (named by nothing) · int3 everywhere else
X86_TEXT = bytearray(b"\xcc" * 0x80)
for _at, _code in ((0, b"\xc3"), (0x10, b"\x90\xc3"), (0x30, b"\x90\xc3"), (0x40, b"\x90\xc3"), (0x50, b"\x90\xc3"),
                   (0x60, b"\x90\xc3")):  # fmt: skip
    X86_TEXT[_at : _at + len(_code)] = _code


def tls_dir(plus: bool, callbacks_va: int) -> bytes:
    """[PE §The TLS Directory]: Raw Data Start VA, Raw Data End VA, Address of Index, Address of Callbacks (4/8 bytes
    each), Size of Zero Fill, Characteristics."""
    w = "Q" if plus else "I"
    return struct.pack(f"<4{w}II", 0, 0, 0, callbacks_va, 0, 0)


def put(buf: bytearray, at: int, b: bytes) -> None:
    buf[at : at + len(b)] = b


def x64_pe(*, tls: list[int] | None = None, pdata: list[int] | None = None, **kw: Any) -> bytes:
    """An x86-64 DLL: .text, .rdata (export table at +0, TLS directory at +0x100, callbacks at +0x140), .pdata."""
    rdata = bytearray(0x200)
    exp = export_blob(RDATA_RVA, 1, [TEXT_RVA + 0x10, b"OTHER.fn\0"], [(b"f1", 0), (b"fwd", 1)])
    put(rdata, 0, exp)
    dirs = {0: (RDATA_RVA, len(exp))}
    if tls is not None:
        put(rdata, 0x100, tls_dir(True, BASE64 + RDATA_RVA + 0x140))
        put(rdata, 0x140, b"".join(struct.pack("<Q", v) for v in tls))
        dirs[9] = (RDATA_RVA + 0x100, 40)
    pd = b"".join(struct.pack("<III", b, b + 2, RDATA_RVA + 0x180) for b in pdata or [])
    secs = [{"name": b".text", "data": bytes(X86_TEXT), "chars": TEXT}, {"name": b".rdata", "data": bytes(rdata)}]
    if pd:
        secs.append({"name": b".pdata", "data": pd})
        dirs[3] = (PDATA_RVA, len(pd))
    args: dict[str, Any] = {"sections": secs, "dirs": dirs, "entry": TEXT_RVA, "characteristics": 0x2022}
    args.update(kw)
    return build(**args)


def roots(m: dict[str, Any]) -> set[tuple[str, str, str | None]]:
    return {(r["vaddr"], r["kind"], r.get("name")) for r in m["roots"]}


def walked(r: Any) -> set[int]:
    """The vaddrs of the listed instructions."""
    return {int(ln.split("\t")[1], 16) for ln in r.tsv.decode().splitlines()}


def valid2(m: dict[str, Any]) -> None:
    schema = json.loads(SCHEMA_FILE_2.read_text())
    assert m["schema"] == "disassembler/listing@2"
    _check(schema, m, schema.get("$defs", {}), "")


def test_x64_roots_entry_exports_tls_pdata_and_sections() -> None:
    """[PE §Optional Header Standard Fields (Image Only)] AddressOfEntryPoint; [PE §Export Address Table] a forwarder
    is not code; [PE §TLS Callback Functions] callbacks up to the null pointer; [PE §The .pdata Section] x64 Begin
    Address RVAs; [PE §Section Flags] IMAGE_SCN_MEM_EXECUTE sections."""
    t = BASE64 + TEXT_RVA
    r = disassemble(x64_pe(tls=[t + 0x30, 0, t + 0x60], pdata=[TEXT_RVA + 0x40, TEXT_RVA + 0x50]))
    m = r.model
    valid2(m)
    assert (m["format"], m["arch"], m["mode"], m["reason"]) == ("pe", "x86", "64 little", None)
    assert roots(m) == {
        (hex(t), "entry", None), (hex(t), "section", ".text"), (hex(t + 0x10), "export", "f1"),
        (hex(t + 0x30), "tls", None), (hex(t + 0x40), "exception", None),
        (hex(t + 0x50), "exception", None),
    }  # fmt: skip
    assert walked(r) == {t, t + 0x10, t + 0x11, t + 0x30, t + 0x31, t + 0x40, t + 0x41, t + 0x50, t + 0x51}
    assert t + 0x60 not in walked(r)  # past the null pointer: not a callback
    kinds = {b["vaddr"]: b["from"]["kind"] for b in m["blocks"]}
    assert kinds[hex(t + 0x10)] == "export" and kinds[hex(t + 0x30)] == "tls" and kinds[hex(t + 0x40)] == "exception"
    assert m["errors"] == [] and m["limits"] == []
    off = {r["vaddr"]: r["offset"] for r in m["roots"]}
    assert off[hex(t)] == 0x200 and off[hex(t + 0x10)] == 0x210  # .text raw data at 0x200


def test_export_without_a_name_is_named_by_ordinal_and_rva_0_is_not_a_root() -> None:
    """[PE §Export Ordinal Table]: the ordinal is the index plus OrdinalBase; an export with no name is shown by it."""
    rdata = bytearray(0x200)
    exp = export_blob(RDATA_RVA, 5, [TEXT_RVA + 0x10, 0, TEXT_RVA + 0x40], [(b"f1", 0)])
    put(rdata, 0, exp)
    data = build(sections=[{"name": b".text", "data": bytes(X86_TEXT), "chars": TEXT},
                           {"name": b".rdata", "data": bytes(rdata)}],
                 dirs={0: (RDATA_RVA, len(exp))}, entry=0, characteristics=0x2022)  # fmt: skip
    m = disassemble(data).model
    t = BASE64 + TEXT_RVA
    assert {x for x in roots(m) if x[1] == "export"} == {(hex(t + 0x10), "export", "f1"),
                                                          (hex(t + 0x40), "export", "#7")}  # fmt: skip


def test_a_program_image_with_entry_0_has_its_entry_root_at_the_image_base() -> None:
    """[PE §Optional Header Standard Fields (Image Only)]: "For program images, this is the starting address" (relative
    to the image base): an EXE with 0 starts at ImageBase, in the headers, which are not executable."""
    m = disassemble(x64_pe(entry=0, characteristics=0x22)).model
    assert "1 roots point outside the executable mapped bytes (not walked)" in m["errors"]  # the root at ImageBase
    data = x64_pe(entry=0, characteristics=0x22)
    found = rt.find_pe(data, layout(data), arm=False, max_symbols=10, max_roots=10)
    assert rt.Root(BASE64, "entry") in found.roots


def test_a_dll_with_entry_0_has_no_entry_root() -> None:
    """[PE §Optional Header Standard Fields (Image Only)]: "An entry point is optional for DLLs. When no entry point
    is present, this field must be zero." """
    m = disassemble(x64_pe(entry=0)).model
    assert not [x for x in m["roots"] if x["kind"] == "entry"]
    assert {x["kind"] for x in m["roots"]} == {"section", "export"}


def test_tls_callbacks_unterminated_to_the_end_of_the_file() -> None:
    """[PE §TLS Callback Functions]: "A null pointer terminates the array"; an array whose bytes end first says so
    and keeps what it read."""
    t = BASE64 + TEXT_RVA
    rdata = bytearray(0x150)
    put(rdata, 0x100, tls_dir(True, BASE64 + RDATA_RVA + 0x140))
    put(rdata, 0x140, struct.pack("<QQ", t + 0x30, t + 0x40))  # no null pointer: the file ends here
    data = build(sections=[{"name": b".text", "data": bytes(X86_TEXT), "chars": TEXT},
                           {"name": b".rdata", "data": bytes(rdata), "raw_size": len(rdata)}],
                 dirs={9: (RDATA_RVA + 0x100, 40)}, entry=TEXT_RVA)  # fmt: skip
    assert data.endswith(struct.pack("<QQ", t + 0x30, t + 0x40))
    r = disassemble(data)
    m = r.model
    valid2(m)
    assert {x for x in roots(m) if x[1] == "tls"} == {(hex(t + 0x30), "tls", None),
                                                       (hex(t + 0x40), "tls", None)}  # fmt: skip
    assert any("no null pointer before its bytes end" in e for e in m["errors"])
    assert {t + 0x30, t + 0x40} <= walked(r)


def test_tls_callback_array_ended_by_zero_fill() -> None:
    """[PE §Section Table (Section Headers)]: past SizeOfRawData a section is zero-filled in memory, so a null pointer
    there ends the array [PE §TLS Callback Functions]."""
    t = BASE64 + TEXT_RVA
    rdata = bytearray(0x148)
    put(rdata, 0x100, tls_dir(True, BASE64 + RDATA_RVA + 0x140))
    put(rdata, 0x140, struct.pack("<Q", t + 0x30))
    data = build(sections=[{"name": b".text", "data": bytes(X86_TEXT), "chars": TEXT},
                           {"name": b".rdata", "data": bytes(rdata), "raw_size": len(rdata), "vsize": 0x1000}],
                 dirs={9: (RDATA_RVA + 0x100, 40)}, entry=TEXT_RVA)  # fmt: skip
    m = disassemble(data).model
    assert {x for x in roots(m) if x[1] == "tls"} == {(hex(t + 0x30), "tls", None)}
    assert m["errors"] == []


def test_tls_callback_slots_are_capped_as_array_slots() -> None:
    """[PE §TLS Callback Functions]: the array is read up to 4 x max_roots slots, like ELF's init arrays."""
    t = BASE64 + TEXT_RVA
    m = disassemble(x64_pe(tls=[t + 0x30] * 20 + [0]), caps=Caps(roots=3)).model  # one root, 20 slots
    assert {"what": "array_slots", "shown": 12, "total": None} in m["limits"]
    assert [x["vaddr"] for x in m["roots"] if x["kind"] == "tls"] == [hex(t + 0x30)]
    m = disassemble(x64_pe(tls=[t + 0x30] * 12 + [0]), caps=Caps(roots=3)).model  # a null right past the cap
    assert not [x for x in m["limits"] if x["what"] == "array_slots"]
    valid2(m)


def test_pdata_entries_are_capped_by_the_symbol_budget() -> None:
    """[PE §The .pdata Section]: the entries read count against max_symbols, recorded as `symbols`."""
    m = disassemble(x64_pe(pdata=[TEXT_RVA + 0x40, TEXT_RVA + 0x50, TEXT_RVA + 0x60]), caps=Caps(symbols=2)).model
    assert {"what": "symbols", "shown": 2, "total": 3} in m["limits"]
    assert len([x for x in m["roots"] if x["kind"] == "exception"]) == 2


def test_i386_pe_walks_32_bit() -> None:
    """[PE §Machine Types]: IMAGE_FILE_MACHINE_I386 0x14c."""
    data = build(plus=False, machine=0x14C, sections=[{"name": b".text", "data": bytes(X86_TEXT), "chars": TEXT}],
                 entry=TEXT_RVA + 0x10, characteristics=0x102)  # fmt: skip
    r = disassemble(data)
    valid2(r.model)
    assert (r.model["arch"], r.model["mode"]) == ("x86", "32 little")
    assert BASE32 + TEXT_RVA + 0x10 in walked(r)


def test_i386_exception_directory_has_no_entry_format_in_the_spec() -> None:
    """[PE §The .pdata Section] gives entry formats for MIPS, Windows CE (ARM, PowerPC, SH3, SH4), x64 and Itanium:
    none for i386, so it is not read, and says so."""
    data = build(plus=False, machine=0x14C, sections=[{"name": b".text", "data": bytes(X86_TEXT), "chars": TEXT}],
                 dirs={3: (TEXT_RVA + 0x70, 8)}, entry=TEXT_RVA)  # fmt: skip
    m = disassemble(data).model
    assert any("the spec gives no rule for" in e and ".pdata" in e for e in m["errors"])
    assert not [x for x in m["roots"] if x["kind"] == "exception"]


def _thumb(hws: list[int]) -> bytes:
    return b"".join(struct.pack("<H", h) for h in hws)


def test_armnt_thumb_bit_entry_and_pdata() -> None:
    """[PE §Machine Types] IMAGE_FILE_MACHINE_ARMNT 0x1c4; ARM exception handling, .pdata Records: 8 bytes, "Function
    Start RVA ... If the function contains thumb code, the low bit of this address must be set"."""
    text = bytearray(_thumb([0x4770]) + b"\0" * 0x3E)  # +0 bx lr
    put(text, 0x10, _thumb([0xBF00, 0x4770]))  # +10 nop; bx lr
    pd = struct.pack("<II", TEXT_RVA + 0x10 | 1, 1)  # Flag 1: packed unwind data
    data = build(plus=False, machine=0x1C4, sections=[{"name": b".text", "data": bytes(text), "chars": TEXT},
                                                      {"name": b".pdata", "data": pd}],
                 dirs={3: (RDATA_RVA, len(pd))}, entry=TEXT_RVA | 1)  # fmt: skip
    r = disassemble(data)
    m = r.model
    valid2(m)
    assert (m["arch"], m["mode"]) == ("arm", "thumb little")
    t = BASE32 + TEXT_RVA
    got = {(x["vaddr"], x["kind"], x.get("mode")) for x in m["roots"]}
    assert {(hex(t), "entry", "thumb"), (hex(t + 0x10), "exception", "thumb"), (hex(t), "section", "thumb")} == got
    lines = {int(ln.split("\t")[1], 16): ln.split("\t")[4] for ln in r.tsv.decode().splitlines()}
    assert lines == {t: "bx", t + 0x10: "nop", t + 0x12: "bx"}


def test_armnt_every_root_is_thumb() -> None:
    """[PE §Machine Types]: IMAGE_FILE_MACHINE_ARMNT is "ARM Thumb-2 little endian": an entry at an even address and
    a section with no other root are Thumb code too."""
    text = _thumb([0xBF00, 0x4770]) + b"\0" * 0xC  # nop; bx lr
    data = build(plus=False, machine=0x1C4, sections=[{"name": b".text", "data": text, "chars": TEXT},
                                                      {"name": b".t2", "data": text, "chars": TEXT}],
                 entry=TEXT_RVA)  # fmt: skip
    r = disassemble(data)
    m = r.model
    t = BASE32 + TEXT_RVA
    assert {(x["vaddr"], x["kind"], x.get("mode")) for x in m["roots"]} == {
        (hex(t), "entry", "thumb"), (hex(t), "section", "thumb"), (hex(t + 0x1000), "section", "thumb"),
    }  # fmt: skip
    lines = {int(ln.split("\t")[1], 16): ln.split("\t")[4] for ln in r.tsv.decode().splitlines()}
    assert lines == {t: "nop", t + 2: "bx", t + 0x1000: "nop", t + 0x1002: "bx"}
    assert all(b.get("mode") == "thumb" for b in m["blocks"])


def test_arm64_pdata_begin_rvas_including_a_link_record() -> None:
    """[PE §Machine Types] IMAGE_FILE_MACHINE_ARM64 0xaa64; ARM64 exception handling, .pdata records: 8 bytes, the
    first word "the 32-bit RVA of the function start"; a Flag 3 link record's start is "the start of the jump
    island"."""
    ret, nop = struct.pack("<I", 0xD65F03C0), struct.pack("<I", 0xD503201F)
    text = bytearray(ret + b"\0" * 0x3C)
    put(text, 0x10, nop + ret)
    put(text, 0x20, ret)
    pd = struct.pack("<IIII", TEXT_RVA + 0x10, 1, TEXT_RVA + 0x20, RDATA_RVA | 3)
    data = build(machine=0xAA64, sections=[{"name": b".text", "data": bytes(text), "chars": TEXT},
                                           {"name": b".pdata", "data": pd}],
                 dirs={3: (RDATA_RVA, len(pd))}, entry=TEXT_RVA)  # fmt: skip
    r = disassemble(data)
    valid2(r.model)
    t = BASE64 + TEXT_RVA
    assert (r.model["arch"], r.model["mode"]) == ("aarch64", "64 little")
    assert {x[0] for x in roots(r.model) if x[1] == "exception"} == {hex(t + 0x10), hex(t + 0x20)}
    assert walked(r) == {t, t + 0x10, t + 0x14, t + 0x20}


def test_hybrid_arm64ec_and_arm64x_are_not_walked_and_say_why() -> None:
    """[PE §Machine Types]: IMAGE_FILE_MACHINE_ARM64EC 0xa641 and IMAGE_FILE_MACHINE_ARM64X 0xa64e mix ARM64 and x64
    code in one image."""
    for machine in (0xA641, 0xA64E):
        m = disassemble(x64_pe(machine=machine)).model
        valid2(m)
        assert (m["format"], m["arch"], m["reason"]) == ("pe", None, "hybrid ARM64EC/ARM64X images are not walked")
    m = disassemble(x64_pe(machine=0x1234)).model
    assert m["reason"] == "machine 0x1234 has no decoder"


def test_roots_outside_exec() -> None:
    """[PE §Section Flags]: only IMAGE_SCN_MEM_EXECUTE sections are walked; an entry in a data section and an export
    into the headers are roots that are not walked, and say so (Review Focus 4)."""
    rdata = bytearray(0x200)
    exp = export_blob(RDATA_RVA, 1, [0x40], [(b"hdr", 0)])
    put(rdata, 0, exp)
    data = build(sections=[{"name": b".text", "data": bytes(X86_TEXT), "chars": TEXT},
                           {"name": b".data", "data": bytes(rdata), "chars": DATA}],
                 dirs={0: (RDATA_RVA, len(exp))}, entry=RDATA_RVA + 0x100)  # fmt: skip
    r = disassemble(data)
    m = r.model
    valid2(m)
    assert "2 roots point outside the executable mapped bytes (not walked)" in m["errors"]
    assert {x["kind"] for x in m["roots"]} == {"section"}
    assert walked(r) == {BASE64 + TEXT_RVA}
    # no executable section at all: nothing to walk
    data = build(sections=[{"name": b".text", "data": bytes(X86_TEXT), "chars": RDATA}], entry=TEXT_RVA)
    m = disassemble(data).model
    assert (m["arch"], m["reason"], m["executable_bytes"]) == ("x86", "no executable mapped bytes", 0)
    # an execute-only section (no MEM_READ) is still executable
    data = build(sections=[{"name": b".text", "data": bytes(X86_TEXT), "chars": SCN_X}], entry=TEXT_RVA)
    assert disassemble(data).model["instructions"] == 1


def test_a_clr_directory_walks_the_native_code_and_says_managed_code_is_not() -> None:
    """[PE §Optional Header Data Directories (Image Only)]: the CLR Runtime Header; its managed code is not walked."""
    m = disassemble(x64_pe(dirs={14: (RDATA_RVA + 0x100, 72)})).model
    valid2(m)
    assert {"what": "managed_code", "shown": 0, "total": None} in m["limits"]
    assert m["instructions"] >= 1


def test_hostile_tls_and_pdata_give_errors_never_exceptions() -> None:
    """Crafted [PE §The TLS Directory] and [PE §The .pdata Section] tables: pointers past every mapping, a directory
    cut off, a size of 4 GiB."""
    t = BASE64 + TEXT_RVA
    # callbacks pointer to nowhere
    rdata = bytearray(0x200)
    put(rdata, 0x100, tls_dir(True, 0xFFFF_FFFF_FFFF_FFF0))
    data = build(sections=[{"name": b".text", "data": bytes(X86_TEXT), "chars": TEXT},
                           {"name": b".rdata", "data": bytes(rdata)}],
                 dirs={9: (RDATA_RVA + 0x100, 40), 3: (RDATA_RVA + 0x1F8, 0xFFFF_FFF0)}, entry=TEXT_RVA)  # fmt: skip
    m = disassemble(data).model
    valid2(m)
    assert any("tls" in e.lower() and "no byte" in e for e in m["errors"])
    assert any(".pdata" in e and "have bytes in the image" in e for e in m["errors"])
    assert t in {int(x["vaddr"], 16) for x in m["roots"]}
    # a TLS directory past every mapping, a callback past every mapping
    m = disassemble(x64_pe(tls=[0xDEAD0000, 0], dirs={9: (0x7FFF0000, 40)})).model
    valid2(m)
    m = disassemble(x64_pe(tls=[0xDEAD0000, 0])).model
    assert "1 roots point outside the executable mapped bytes (not walked)" in m["errors"]
    # every truncation of a full file
    full = x64_pe(tls=[t + 0x30, 0], pdata=[TEXT_RVA + 0x40])
    for cut in range(0, len(full), 37):
        valid2(disassemble(full[:cut], schema=2).model)


def test_pe_listing_is_deterministic() -> None:
    t = BASE64 + TEXT_RVA
    data = x64_pe(tls=[t + 0x30, 0], pdata=[TEXT_RVA + 0x40])
    a, b = disassemble(data), disassemble(data)
    assert json.dumps(a.model, sort_keys=True) == json.dumps(b.model, sort_keys=True) and a.tsv == b.tsv
