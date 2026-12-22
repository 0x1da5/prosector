"""PE layout: each test names the section of Microsoft's "PE Format" its rule comes from (P18)."""

from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Any

import pegen
import test_elf as te
from format_inspector import layout, pe

SCHEMA_2 = json.loads((Path(__file__).parent.parent / "schema" / "layout-2.schema.json").read_text())
SCHEMA_1 = json.loads((Path(__file__).parent.parent / "schema" / "layout-1.schema.json").read_text())


def valid(m: dict[str, Any]) -> dict[str, Any]:
    """The model, after checking it against the schema its id names, its file ranges and that it is JSON-safe."""
    s = SCHEMA_2 if m["schema"] == "format-inspector/layout@2" else SCHEMA_1
    assert te.validate(m, s, s) == [], m["errors"]
    for r in m["regions"]:
        f = r["file"]
        if f is not None:
            assert f["offset"] >= 0 and f["size"] > 0 and f["offset"] + f["size"] <= m["file_size"], r["id"]
    json.dumps(m)
    return m


def by_id(m: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {r["id"]: r for r in m["regions"]}


def mapping(m: dict[str, Any], seg: str) -> dict[str, Any]:
    return next(x for x in m["mappings"] if x["segment"] == seg)


def has(m: dict[str, Any], *words: str) -> bool:
    return any(all(w in e for w in words) for e in m["errors"])


# --- minimal files ------------------------------------------------------------------------------------------------


def test_minimal_pe32_plus() -> None:
    """[PE §Optional Header (Image Only)]: magic 0x20b is PE32+; [PE §Optional Header Windows-Specific Fields
    (Image Only)]: ImageBase, alignments, SizeOfHeaders; [PE §Section Table (Section Headers)]: a section maps at
    ImageBase + VirtualAddress."""
    data = pegen.build(entry=0x1000, subsystem=2)
    m = valid(layout(data))
    assert m["schema"] == "format-inspector/layout@2" and m["format"] == "pe" and m["class"] == "PE32+"
    assert (m["endian"], m["type"], m["machine"], m["machine_name"]) == ("little", "EXE", "0x8664", "AMD64")
    assert (m["entry"], m["entry_region"], m["page_size"]) == ("0x140001000", "sec:0", 4096)
    assert m["pe"] == {
        "image_base": "0x140000000", "section_alignment": 0x1000, "file_alignment": 0x200,
        "subsystem": "WINDOWS_GUI", "dll": False, "size_of_image": "0x2000", "size_of_headers": 0x200,
    }  # fmt: skip
    assert m["errors"] == [] and m["limits"] == []
    r = by_id(m)
    assert [k for k in r] == ["dos_header", "headers", "dos_stub", "pe_header", "section_table", "sec:0"]
    assert r["dos_header"]["file"] == {"offset": 0, "size": 0x40} and r["dos_header"]["kind"] == "dos_header"
    assert r["dos_stub"]["file"] == {"offset": 0x40, "size": 0x40}
    assert r["pe_header"]["file"] == {"offset": 0x80, "size": 4 + 20 + 112 + 128}
    assert r["section_table"]["file"] == {"offset": 0x80 + 4 + 20 + 240, "size": 40}
    assert r["headers"]["kind"] == "segment" and r["headers"]["mem"] == {"addr": "0x140000000", "size": "0x200"}
    assert r["pe_header"]["mem"] == {"addr": "0x140000080", "size": hex(264)}
    s = r["sec:0"]
    assert (s["kind"], s["name"], s["perms"]) == ("segment", ".text", "R-X")
    assert s["file"] == {"offset": 0x200, "size": 0x200} and s["mem"] == {"addr": "0x140001000", "size": "0x10"}
    assert s["attrs"] == {
        "index": 0, "characteristics": "0x60000020", "characteristic_names": ["CNT_CODE", "MEM_EXECUTE", "MEM_READ"],
        "virtual_size": "0x10", "virtual_address": "0x1000", "size_of_raw_data": "0x200",
        "pointer_to_raw_data": "0x200",
    }  # fmt: skip
    assert m["mappings"] == [
        {"segment": "headers", "file": {"offset": 0, "size": 0x200}, "mem": {"addr": "0x140000000", "size": "0x200"},
         "zero_fill": "0x0"},
        {"segment": "sec:0", "file": {"offset": 0x200, "size": 0x10}, "mem": {"addr": "0x140001000", "size": "0x10"},
         "zero_fill": "0x0"},
    ]  # fmt: skip


def test_minimal_pe32_dll() -> None:
    """[PE §Optional Header (Image Only)]: magic 0x10b is PE32; [PE §Characteristics]: IMAGE_FILE_DLL 0x2000;
    [PE §Optional Header Standard Fields (Image Only)]: a DLL may have no entry point (the field is zero)."""
    data = pegen.build(plus=False, machine=0x14C, characteristics=0x2102, entry=0)
    m = valid(layout(data))
    assert (m["class"], m["type"], m["machine_name"], m["entry"], m["entry_region"]) == (
        "PE32", "DLL", "i386", "0x0", None,
    )  # fmt: skip
    assert m["pe"]["image_base"] == "0x400000" and m["pe"]["dll"] is True
    assert by_id(m)["pe_header"]["file"]["size"] == 4 + 20 + 96 + 128


def test_a_program_image_with_entry_0_starts_at_the_image_base() -> None:
    """[PE §Optional Header Standard Fields (Image Only)]: AddressOfEntryPoint is "relative to the image base ... For
    program images, this is the starting address"; only "An entry point is optional for DLLs"."""
    m = valid(layout(pegen.build(entry=0)))  # an EXE (no IMAGE_FILE_DLL)
    assert (m["type"], m["entry"], m["entry_region"]) == ("EXE", "0x140000000", "headers")
    m = valid(layout(pegen.build(entry=0, characteristics=0x2022)))  # a DLL: no entry point
    assert (m["type"], m["entry"], m["entry_region"]) == ("DLL", "0x0", None)


def test_machine_names() -> None:
    """[PE §Machine Types]: i386 0x14c, AMD64 0x8664, ARM64 0xaa64, ARMNT 0x1c4, ARM64EC 0xa641, ARM64X 0xa64e."""
    for mach, name in (
        (0xAA64, "ARM64"),
        (0x1C4, "ARMNT"),
        (0xA641, "ARM64EC"),
        (0xA64E, "ARM64X"),
        (0x5032, "0x5032"),
    ):
        assert valid(layout(pegen.build(machine=mach)))["machine_name"] == name


def test_parse_and_rva_to_file() -> None:
    """[PE §Optional Header Windows-Specific Fields (Image Only)]: the headers map at ImageBase for SizeOfHeaders;
    [PE §Section Table (Section Headers)]: a section's data is at PointerToRawData."""
    data = pegen.build(sections=[{"name": b".text", "data": b"A" * 0x30, "chars": pegen.TEXT, "vsize": 0x800}])
    h = pe.parse(data)
    assert not isinstance(h, str)
    assert (h.plus, h.image_base, h.size_of_headers, len(h.sections), len(h.directories)) == (
        True, 0x140000000, 0x200, 1, 16,
    )  # fmt: skip
    assert pe.rva_to_file(h, 0x10) == 0x10  # headers first
    assert pe.rva_to_file(h, 0x1000) == 0x200 and pe.rva_to_file(h, 0x11FF) == 0x3FF
    assert pe.rva_to_file(h, 0x1200) is None  # zero fill: no file byte
    assert pe.rva_to_file(h, 0x5000) is None
    assert pe.parse(b"MZ") == "not a PE file"


def test_rva_outside_sections() -> None:
    """Review Focus 2. [PE §Optional Header Data Directories (Image Only)]: a directory's first field is an RVA;
    an RVA in no section (a gap between sections, past SizeOfImage) maps to no file offset and is reported; an RVA
    inside the headers resolves through the headers mapping [PE §Optional Header Windows-Specific Fields]."""
    secs = [
        {"name": b".text", "data": b"\xc3" * 0x10, "chars": pegen.TEXT, "va": 0x1000},
        {"name": b".data", "data": b"D" * 0x10, "chars": pegen.DATA, "va": 0x3000},
    ]
    dirs = {0: (0x2000, 0x10), 1: (0x9000, 0x10), 6: (0x100, 0x20), 2: (0x3008, 0x10)}
    m = valid(layout(pegen.build(sections=secs, dirs=dirs, size_of_image=0x4000)))
    r = by_id(m)
    for name in ("export", "import"):
        assert r[f"dir:{name}"]["file"] is None, name
        assert has(m, f"dir:{name}", "no section")
    assert r["dir:import"]["mem"] == {"addr": "0x140009000", "size": "0x10"}
    assert r["dir:debug"]["file"] == {"offset": 0x100, "size": 0x20}
    assert r["dir:debug"]["attrs"]["mem_via"] == "headers"
    # resource dir runs past the section's file data (raw 0x200 from 0x3000, vsize 0x10): its first byte resolves
    assert r["dir:resource"]["file"] == {"offset": 0x408, "size": 0x10}
    assert has(m, "dir:resource", "not all")


# --- mapping ------------------------------------------------------------------------------------------------------


def test_virtual_size_larger_than_raw_is_zero_fill() -> None:
    """[PE §Section Table (Section Headers)]: SizeOfRawData "If this is less than VirtualSize, the remainder of the
    section is zero-filled"."""
    m = valid(layout(pegen.build(sections=[{"name": b".data", "data": b"D" * 8, "vsize": 0x900, "chars": pegen.DATA}])))
    assert mapping(m, "sec:0") == {
        "segment": "sec:0", "file": {"offset": 0x200, "size": 0x200}, "mem": {"addr": "0x140001000", "size": "0x900"},
        "zero_fill": "0x700",
    }  # fmt: skip
    z = by_id(m)["zero:0"]
    assert z["kind"] == "zero_fill" and z["file"] is None and z["perms"] == "RW-"
    assert z["mem"] == {"addr": "0x140001200", "size": "0x700"} and z["attrs"] == {"segment": "sec:0"}


def test_raw_larger_than_virtual_size_maps_virtual_size() -> None:
    """[PE §Section Table (Section Headers)]: VirtualSize is "The total size of the section when loaded into
    memory": the region keeps SizeOfRawData, the mapping carries VirtualSize bytes."""
    m = valid(layout(pegen.build(sections=[{"name": b".t", "data": b"\xc3" * 0x20, "chars": pegen.TEXT}])))
    assert by_id(m)["sec:0"]["file"]["size"] == 0x200
    assert mapping(m, "sec:0")["file"]["size"] == 0x20 and mapping(m, "sec:0")["zero_fill"] == "0x0"


def test_virtual_size_zero_maps_raw_and_says_no_rule() -> None:
    """[PE §Section Table (Section Headers)]: the spec gives no rule for VirtualSize 0 in an image; the section is
    shown mapping SizeOfRawData and an error says so."""
    m = valid(layout(pegen.build(sections=[{"name": b".t", "data": b"\xc3" * 0x20, "vsize": 0, "chars": pegen.TEXT}])))
    assert mapping(m, "sec:0")["mem"] == {"addr": "0x140001000", "size": "0x200"}
    assert mapping(m, "sec:0")["file"]["size"] == 0x200
    assert has(m, "sec:0", "VirtualSize is 0", "the spec gives no rule")


def test_uninitialised_section_has_no_file_range() -> None:
    """[PE §Section Table (Section Headers)]: SizeOfRawData 0: the section is all zero fill."""
    m = valid(layout(pegen.build(sections=[{"name": b".bss", "raw_size": 0, "vsize": 0x80, "chars": pegen.SCN_UDATA}])))
    r = by_id(m)
    assert r["sec:0"]["file"] is None and r["sec:0"]["perms"] == "---"
    assert mapping(m, "sec:0")["file"]["size"] == 0 and mapping(m, "sec:0")["zero_fill"] == "0x80"


def test_raw_pointer_not_file_aligned_is_kept() -> None:
    """[PE §Section Table (Section Headers)]: PointerToRawData "must be a multiple of FileAlignment": broken → an
    error, the range kept as written (no round-down)."""
    sec = {"name": b".t", "data": b"\xc3" * 0x10, "raw_ptr": 0x210, "raw_size": 0x200, "chars": pegen.TEXT}
    m = valid(layout(pegen.build(sections=[sec])))
    assert by_id(m)["sec:0"]["file"] == {"offset": 0x210, "size": 0x200}
    assert mapping(m, "sec:0")["file"]["offset"] == 0x210
    assert has(m, "sec:0", "PointerToRawData", "FileAlignment")
    m2 = valid(layout(pegen.build(sections=[{**sec, "raw_ptr": 0x200, "raw_size": 0x30}])))
    assert has(m2, "sec:0", "SizeOfRawData", "FileAlignment")


def test_section_alignment_below_file_alignment() -> None:
    """[PE §Optional Header Windows-Specific Fields (Image Only)]: SectionAlignment "must be greater than or equal
    to FileAlignment"."""
    m = valid(layout(pegen.build(section_alignment=0x1000, file_alignment=0x2000)))
    assert has(m, "SectionAlignment", "smaller than FileAlignment")


def test_low_alignment_section_at_its_rva() -> None:
    """[PE §Section Data]: with SectionAlignment below the page size "the physical offset for section data is the
    same as the RVA"; [PE §Optional Header Windows-Specific Fields (Image Only)]: FileAlignment must then match
    SectionAlignment. A file that keeps both: no error, the section's data at PointerToRawData = its RVA."""
    secs = [{"name": b".t", "data": b"\xc3" * 0x40, "chars": pegen.TEXT}]
    ok = valid(layout(pegen.build(sections=secs, section_alignment=0x200, file_alignment=0x200, low_align_ptrs=True)))
    assert ok["errors"] == []
    va = int(by_id(ok)["sec:0"]["attrs"]["virtual_address"], 16)
    assert by_id(ok)["sec:0"]["file"]["offset"] == va == mapping(ok, "sec:0")["file"]["offset"]


def test_low_alignment_section_elsewhere_is_kept_as_written() -> None:
    """[PE §Section Data]: "the location of section data in the file must match its location in memory ... the
    physical offset for section data is the same as the RVA". A file whose PointerToRawData differs breaks that
    "must": the section is mapped at PointerToRawData as written (as every broken "must"), with an error quoting
    the rule; the tables inside it are read from there."""
    exp = pegen.export_blob(0x1000, 1, [0x1000], [(b"f", 0)])
    secs = [{"name": b".t", "data": exp, "va": 0x1000, "raw_ptr": 0x200, "chars": pegen.RDATA}]
    m = valid(layout(pegen.build(sections=secs, section_alignment=0x200, file_alignment=0x200,
                                 dirs={0: (0x1000, len(exp))})))  # fmt: skip
    assert by_id(m)["sec:0"]["file"]["offset"] == 0x200 == mapping(m, "sec:0")["file"]["offset"]
    assert has(m, "sec:0", "PointerToRawData 0x200 differs from its RVA 0x1000",
               "the physical offset for section data is the same as the RVA", "as written")  # fmt: skip
    assert [e["name"] for e in m["exports"]] == ["f"]
    assert by_id(m)["dir:export"]["file"] == {"offset": 0x200, "size": len(exp)}
    bad = valid(
        layout(pegen.build(sections=[{**secs[0], "raw_ptr": 0x800}], section_alignment=0x400, file_alignment=0x200))
    )
    assert by_id(bad)["sec:0"]["file"]["offset"] == 0x800
    assert has(bad, "FileAlignment", "must match SectionAlignment")
    assert has(bad, "sec:0", "PointerToRawData 0x800", "RVA 0x1000")


def test_97_sections_are_listed_with_the_96_note() -> None:
    """[PE §COFF File Header (Object and Image)]: "the Windows loader limits the number of sections to 96"."""
    secs = [{"name": f".s{i}".encode(), "data": b"x", "chars": pegen.RDATA} for i in range(97)]
    m = valid(layout(pegen.build(sections=secs)))
    assert sum(r["id"].startswith("sec:") for r in m["regions"]) == 97
    assert has(m, "97", "the Windows loader limits the number of sections to 96")
    assert m["limits"] == []


def test_declared_sections_capped() -> None:
    """[PE §COFF File Header (Object and Image)]: NumberOfSections is 16 bits (at most 65,535, "70,000" in the plan
    cannot be declared); the reader lists 7,000 and records the cap."""
    data = pegen.build(sections=[], number_of_sections=0xFFFF)
    data = data + bytes(40 * 0xFFFF)
    m = valid(layout(data))
    assert sum(r["id"].startswith("sec:") for r in m["regions"]) == 7000
    assert {"what": "sections", "shown": 7000, "total": 0xFFFF} in m["limits"]
    assert len(m["errors"]) <= 201


def test_certificate_dir_is_a_file_range_in_the_overlay() -> None:
    """[PE §Optional Header Data Directories (Image Only)]: the Certificate Table's first field "is a file pointer
    instead" of an RVA, and the certificates "are not loaded into memory"."""
    base = pegen.build()
    cert_at = len(base) + 8
    m = valid(layout(pegen.build(dirs={4: (cert_at, 0x20)}, overlay=bytes(0x40))))
    c = by_id(m)["dir:certificate"]
    assert (c["kind"], c["mem"], c["file"]) == ("data_dir", None, {"offset": cert_at, "size": 0x20})
    o = by_id(m)["range:overlay"]
    assert o["file"] == {"offset": len(base), "size": 0x40}
    assert m["errors"] == []


def test_coff_symbols_region_and_error() -> None:
    """[PE §COFF File Header (Object and Image)]: PointerToSymbolTable and NumberOfSymbols "should be zero for an
    image"; [PE §COFF Symbol Table]: 18-byte records; [PE §COFF String Table]: right after them, its 4-byte size
    counting itself."""
    base = len(pegen.build())
    strtab = struct.pack("<I", 4 + 6) + b"x.abc\0"
    data = pegen.build(symbols=(base, 2), extra=[(base, bytes(36) + strtab)])
    m = valid(layout(data))
    c = by_id(m)["coff_symbols"]
    assert c["kind"] == "coff_symbols" and c["file"] == {"offset": base, "size": 36 + 10}
    assert "range:overlay" not in by_id(m)
    assert has(m, "should be zero for an image")


def test_long_section_name_via_string_table() -> None:
    """[PE §Section Table (Section Headers)]: a name "/4" is a decimal offset into the string table, which
    "Executable images do not use"; resolved only to show the name, with the "should be zero" error."""
    base = len(pegen.build(sections=[{"name": b"/4", "data": b"\xc3", "chars": pegen.TEXT}]))
    strtab = struct.pack("<I", 4 + 15) + b"a_long_name_\xff\0\0"
    data = pegen.build(
        sections=[{"name": b"/4", "data": b"\xc3", "chars": pegen.TEXT}], symbols=(base, 0), extra=[(base, strtab)]
    )
    m = valid(layout(data))
    assert by_id(m)["sec:0"]["name"] == "a_long_name_\ufffd"
    assert has(m, "should be zero for an image")
    # no string table: the name stays as written
    m2 = valid(layout(pegen.build(sections=[{"name": b"/4", "data": b"\xc3", "chars": pegen.TEXT}])))
    assert by_id(m2)["sec:0"]["name"] == "/4"
    assert has(m2, "sec:0", "string table")


def test_rich_marker_splits_the_stub() -> None:
    """Not in [PE §MS-DOS Stub (Image Only)]: the bytes "Rich" in the stub are shown as their own region, from the
    masked "DanS" before them to the 4-byte value after them; the spec states nothing about it, so no rule is
    applied beyond naming the bytes."""
    key = b"\x11\x22\x33\x44"
    dans = bytes(a ^ b for a, b in zip(b"DanS", key))
    stub = b"\x0e\x1f" * 8 + dans + key * 3 + b"\x55" * 8 + b"Rich" + key
    m = valid(layout(pegen.build(stub=stub, e_lfanew=0xC0)))
    r = by_id(m)
    assert r["rich_header"]["file"] == {"offset": 0x50, "size": len(stub) - 16}
    assert r["dos_stub"]["file"] == {"offset": 0x40, "size": 16}
    a = r["rich_header"]["attrs"]
    assert a["key"] == "0x44332211" and a["source"] == "not in Microsoft's PE Format specification"
    assert "rich_header" not in by_id(valid(layout(pegen.build(stub=stub[:-12] + b"Rch" * 4, e_lfanew=0xC0))))


# --- hostile ------------------------------------------------------------------------------------------------------


def _patched(data: bytes, off: int, fmt: str, *vals: int) -> bytes:
    b = bytearray(data)
    struct.pack_into(fmt, b, off, *vals)
    return bytes(b)


def test_hostile_e_lfanew() -> None:
    """[PE §MS-DOS Stub (Image Only)]: the signature's file offset is at 0x3c: past EOF, 0, 0xFFFFFFFF → not PE."""
    data = pegen.build()
    for v in (len(data) + 4, 0, 0xFFFFFFFF):
        bad = _patched(data, 0x3C, "<I", v)
        for schema in (None, 1, 2):
            m = valid(layout(bad, schema))
            assert m["format"] is None and m["regions"] == []


def test_hostile_signature_missing() -> None:
    """[PE §Signature (Image Only)]: no `PE\\0\\0` at e_lfanew → not a PE file."""
    bad = _patched(pegen.build(), 0x80, "<I", 0x4551)
    assert valid(layout(bad, 2))["format"] is None


def test_hostile_optional_header_size() -> None:
    """[PE §COFF File Header (Object and Image)]: SizeOfOptionalHeader; [PE §Optional Header (Image Only)]: the
    magic's fixed fields must fit in it and in the file."""
    m = valid(layout(pegen.build(size_of_optional_header=0x40)))
    assert m["format"] == "pe" and m["regions"] == [] and "smaller than" in m["errors"][0]
    cut = pegen.build()[: 0x80 + 24 + 50]
    m2 = valid(layout(cut))
    assert m2["format"] == "pe" and "end of the file" in m2["errors"][0]
    m3 = valid(layout(pegen.build(sections=[], size_of_optional_header=0xFFFF)[:0x400]))
    assert m3["format"] == "pe" and has(m3, "SizeOfOptionalHeader")


def test_hostile_rom_and_unknown_magic() -> None:
    """[PE §Optional Header Standard Fields (Image Only)]: 0x107 "identifies it as a ROM image": refused."""
    m = valid(layout(pegen.build(magic=0x107)))
    assert m["format"] == "pe" and "0x107" in m["errors"][0] and "ROM" in m["errors"][0]
    assert "0x999" in valid(layout(pegen.build(magic=0x999)))["errors"][0]


def test_hostile_section_table_past_eof() -> None:
    """[PE §Section Table (Section Headers)]: the table follows the optional header; cut by EOF → an error."""
    data = pegen.build(number_of_sections=40)
    m = valid(layout(data))
    assert has(m, "section table", "end of the file")
    assert by_id(m)["section_table"]["file"]["offset"] + by_id(m)["section_table"]["file"]["size"] <= len(data)


def test_hostile_overlapping_sections() -> None:
    """[PE §Section Table (Section Headers)]: section VAs "must be ... in ascending order and adjacent": an overlap
    is kept as written with an error."""
    secs = [
        {"name": b".a", "data": b"\xc3" * 0x10, "va": 0x1000, "vsize": 0x2000, "chars": pegen.TEXT},
        {"name": b".b", "data": b"D", "va": 0x2000, "chars": pegen.DATA},
    ]
    m = valid(layout(pegen.build(sections=secs)))
    assert by_id(m)["sec:1"]["mem"]["addr"] == "0x140002000"
    assert has(m, "sec:1", "ascending order and adjacent")


def test_hostile_section_va_wraparound() -> None:
    """[PE §Section Table (Section Headers)]: VirtualAddress and VirtualSize are 32-bit; their sum past 2^32 is an
    error, never a wrapped address."""
    secs = [{"name": b".w", "data": b"x", "va": 0xFFFFF000, "vsize": 0x2000, "chars": pegen.DATA}]
    m = valid(layout(pegen.build(plus=False, sections=secs, image_base=0xFFFF0000, size_of_image=0x2000)))
    assert by_id(m)["sec:0"]["mem"] == {"addr": hex(0xFFFF0000 + 0xFFFFF000), "size": "0x2000"}
    assert has(m, "sec:0", "2^32")
    assert has(m, "sec:0", "32-bit address space")


def test_hostile_values_everywhere() -> None:
    """Every header field at its extremes: no exception, schema-valid (CLAUDE.md hostile input)."""
    data = pegen.build(
        sections=[{"name": b"\xff" * 8, "data": b"", "va": 0xFFFFFFFF, "vsize": 0xFFFFFFFF, "raw_size": 0xFFFFFFFF,
                   "raw_ptr": 0xFFFFFFFF, "chars": 0xFFFFFFFF}],
        dirs={i: (0xFFFFFFFF, 0xFFFFFFFF) for i in range(16)}, section_alignment=0, file_alignment=0,
        image_base=0xFFFFFFFFFFFFFFFF, entry=0xFFFFFFFF, size_of_headers=0xFFFFFFFF, size_of_image=0xFFFFFFFF,
        symbols=(0xFFFFFFFF, 0xFFFFFFFF), n_rva=16,
    )  # fmt: skip
    m = valid(layout(data))
    assert m["format"] == "pe" and m["errors"]
    m2 = valid(layout(_patched(data, 0x80 + 24 + 108, "<I", 0xFFFFFFFF)))  # NumberOfRvaAndSizes
    assert has(m2, "NumberOfRvaAndSizes")
    for n in range(0, 0x300, 3):
        valid(layout(data[:n]))


# --- Task 2 review findings ---------------------------------------------------------------------------------------


def test_section_data_out_of_rva_order_in_the_file() -> None:
    """[PE §Section Data]: "Section data must appear in order of the RVA values for the corresponding sections":
    data placed backwards in the file is kept as written, with an error quoting the rule."""
    secs = [
        {"name": b".a", "data": b"A" * 0x10, "chars": pegen.RDATA, "raw_ptr": 0x400, "raw_size": 0x200},
        {"name": b".b", "data": b"B" * 0x10, "chars": pegen.RDATA, "raw_ptr": 0x200, "raw_size": 0x200},
    ]
    m = valid(layout(pegen.build(sections=secs)))
    assert by_id(m)["sec:1"]["file"] == {"offset": 0x200, "size": 0x200}
    assert has(m, "sec:1", "must appear in order of the RVA values")
    in_order = [{**secs[0], "raw_ptr": 0x200}, {**secs[1], "raw_ptr": 0x400}]
    assert valid(layout(pegen.build(sections=in_order)))["errors"] == []


def test_stub_bytes_after_the_rich_value_stay_stub() -> None:
    """[PE §MS-DOS Stub (Image Only)]: the stub runs up to the signature; the bytes between the Rich value and
    e_lfanew are stub too (a second `dos_stub` region)."""
    key = b"\x11\x22\x33\x44"
    dans = bytes(a ^ b for a, b in zip(b"DanS", key))
    stub = b"\x0e\x1f" * 8 + dans + key * 3 + b"Rich" + key
    m = valid(layout(pegen.build(stub=stub, e_lfanew=0xC0)))
    r = by_id(m)
    rich_end = 0x40 + len(stub)
    assert r["rich_header"]["file"] == {"offset": 0x50, "size": rich_end - 0x50}
    assert r["dos_stub:1"]["file"] == {"offset": rich_end, "size": 0xC0 - rich_end}
    assert r["dos_stub:1"]["kind"] == "dos_stub"


def test_entry_past_the_address_space() -> None:
    """[PE §Optional Header Standard Fields (Image Only)]: AddressOfEntryPoint is "relative to the image base": past
    2^32 (PE32) or 2^64 (PE32+) the same error sections and directories get."""
    m = valid(layout(pegen.build(plus=False, image_base=0xFFFF0000, entry=0x10000, size_of_image=0x2000)))
    assert has(m, "entry", "32-bit address space")
    m2 = valid(layout(pegen.build(image_base=0xFFFFFFFFFFFF0000, entry=0x10000)))
    assert has(m2, "entry", "64-bit address space")
    assert not has(valid(layout(pegen.build(entry=0x1000))), "entry")


def test_entry_inside_the_headers_is_named_headers_even_when_a_section_overlaps() -> None:
    """[PE §Optional Header Windows-Specific Fields (Image Only)]: the headers are mapped at ImageBase for
    SizeOfHeaders; the bytes of an RVA below it come from the headers, as `rva_to_file` reads them, whatever a section
    table entry says about the same RVA."""
    sec = {"name": b".t", "data": b"\xc3" * 16, "va": 0x100, "vsize": 0x100, "chars": pegen.TEXT}
    m = valid(layout(pegen.build(sections=[sec], entry=0x180)))
    assert m["entry_region"] == "headers"
