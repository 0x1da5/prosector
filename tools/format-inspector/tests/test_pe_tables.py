"""PE imports and exports: each test names the section of Microsoft's "PE Format" its rule comes from (P18)."""

from __future__ import annotations

import struct
from typing import Any

import pegen
from format_inspector import layout
from test_pe import has, valid

VA = 0x1000
IMPORT, EXPORT, DELAY = 1, 0, 13


def with_table(blob: bytes, index: int, *, plus: bool = True, size: int | None = None, **kw: Any) -> dict[str, Any]:
    """The model of a file whose one section, at RVA 0x1000, holds `blob`, named by data directory `index`."""
    sec = {"name": b".t", "data": blob, "va": VA, "chars": pegen.RDATA, **kw.pop("sec", {})}
    dirs = {index: (VA, len(blob) if size is None else size)}
    return valid(layout(pegen.build(plus=plus, sections=[sec], dirs=dirs, **kw)))


def entry(name: str | None = None, ordinal: int | None = None, hint: int | None = None) -> dict[str, Any]:
    return {"name": name, "ordinal": ordinal, "hint": hint}


def iat_va(blob: bytes | bytearray, row: int, base: int, at: int = 16) -> str:
    return hex(base + struct.unpack_from("<I", blob, row * 20 + at)[0])


# --- imports ------------------------------------------------------------------------------------------------------


def test_imports_by_name_and_by_ordinal_pe32_plus() -> None:
    """[PE §Import Directory Table]: one 20-byte entry a DLL, a zero entry ends it; [PE §Import Lookup Table]: 64-bit
    words for PE32+, bit 63 set = by ordinal (bits 15-0), clear = a 31-bit Hint/Name Table RVA, a zero word ends it;
    [PE §Hint/Name Table]: a 2-byte hint, then the NUL-ended name."""
    blob = pegen.import_blob(VA, [(b"KERNEL32.dll", [b"ExitProcess", 7, b"GetLastError"]), (b"user32.dll", [3])])
    m = with_table(blob, IMPORT)
    assert m["errors"] == [] and m["limits"] == [] and m["exports"] == []
    assert m["imports"] == [
        {"dll": "KERNEL32.dll", "kind": "import", "iat": iat_va(blob, 0, 0x140000000),
         "entries": [entry("ExitProcess", hint=0), entry(ordinal=7), entry("GetLastError", hint=1)]},
        {"dll": "user32.dll", "kind": "import", "iat": iat_va(blob, 1, 0x140000000), "entries": [entry(ordinal=3)]},
    ]  # fmt: skip


def test_ordinal_flag_is_bit_31_in_pe32() -> None:
    """[PE §Import Lookup Table]: 32-bit words for PE32, the ordinal flag is bit 31 (0x80000000)."""
    blob = pegen.import_blob(VA, [(b"a.dll", [0xFFFF, b"f"])], plus=False)
    m = with_table(blob, IMPORT, plus=False)
    assert m["errors"] == []
    assert m["imports"][0]["entries"] == [entry(ordinal=0xFFFF), entry("f", hint=0)]
    assert m["imports"][0]["iat"] == iat_va(blob, 0, 0x400000)


def test_bits_the_lookup_table_says_must_be_zero() -> None:
    """[PE §Import Lookup Table]: by ordinal, "Bits 30-15 or 62-15 must be 0"; by name, "For PE32+ bits 62-31 must be
    zero". Broken → an error; the fields are read as the spec defines them (ordinal bits 15-0, RVA bits 30-0)."""
    blob = bytearray(pegen.import_blob(VA, [(b"a.dll", [1, b"f"])]))
    ilt = struct.unpack_from("<I", blob, 0)[0] - VA
    name_rva = struct.unpack_from("<Q", blob, ilt + 8)[0]
    struct.pack_into("<QQ", blob, ilt, (1 << 63) | (1 << 20) | 9, (1 << 40) | name_rva)
    m = with_table(bytes(blob), IMPORT)
    assert m["imports"][0]["entries"] == [entry(ordinal=9), entry("f", hint=0)]
    assert has(m, "import 0", "entry 0", "bits 62-15 must be 0")
    assert has(m, "import 0", "entry 1", "bits 62-31 must be zero")


def test_a_name_that_looks_like_an_ordinal_stays_a_name() -> None:
    """[PE §Hint/Name Table]: the Name is "An ASCII string": a crafted "#5" is a name, never an ordinal."""
    m = with_table(pegen.import_blob(VA, [(b"a.dll", [b"#5"])]), IMPORT)
    assert m["imports"][0]["entries"] == [entry("#5", hint=0)]


def test_names_are_clipped_and_replaced() -> None:
    """CLAUDE.md: a name from the file is clipped to 256 characters and decoded with replacement; [PE §Hint/Name
    Table]: an ASCII string, so a byte past 0x7f is shown replaced."""
    blob = pegen.import_blob(VA, [(b"\xffdll", [b"x" * 300])])
    m = with_table(blob, IMPORT)
    imp = m["imports"][0]
    assert imp["dll"] == "\ufffddll" and imp["entries"][0]["name"] == "x" * 256
    assert has(m, "import 0", "entry 0", "longer than 256")


def test_unbound_import_with_no_lookup_table_reads_the_address_table() -> None:
    """[PE §Import Address Table]: its contents "are identical to those of the import lookup table, until the file
    is bound": with the Import Lookup Table RVA 0 and Time/Date Stamp 0 the address table is read; bound (stamp not
    0) it holds addresses, so no entry is read and an error says why."""
    blob = bytearray(pegen.import_blob(VA, [(b"a.dll", [b"f", 2])]))
    struct.pack_into("<I", blob, 0, 0)
    m = with_table(bytes(blob), IMPORT)
    assert m["imports"][0]["entries"] == [entry("f", hint=0), entry(ordinal=2)]
    struct.pack_into("<I", blob, 4, 0x12345678)
    m2 = with_table(bytes(blob), IMPORT)
    assert m2["imports"][0]["entries"] == [] and has(m2, "import 0", "Import Lookup Table RVA is 0", "bound")


def test_delay_imports_rva_based() -> None:
    """[PE §The Delay-Load Directory Table]: 32-byte entries; Name, Delay Import Address Table and Delay Import Name
    Table are RVAs when [PE §Attributes] bit 0 (RvaBased) is set; [PE §Delay Import Name Table]: "the same structures
    as the standard INT"."""
    blob = pegen.import_blob(VA, [(b"late.dll", [b"g", 4])], delay=True)
    m = with_table(blob, DELAY)
    assert m["errors"] == []
    assert m["imports"] == [{"dll": "late.dll", "kind": "delay", "iat": iat_va(blob, 0, 0x140000000, at=12),
                             "entries": [entry("g", hint=0), entry(ordinal=4)]}]  # fmt: skip


def test_delay_imports_va_form() -> None:
    """[PE §Attributes]: with RvaBased clear the address fields "are virtual addresses (pointers) rather than RVAs":
    read as VA - ImageBase; a VA below ImageBase has no RVA → an error, the field unread. "All other bits are
    reserved and must be zero" → an error."""
    base = 0x400000
    blob = bytearray(pegen.import_blob(VA, [(b"old.dll", [b"h"])], plus=False, delay=True, rva_based=False,
                                       image_base=base))  # fmt: skip
    m = with_table(bytes(blob), DELAY, plus=False)
    assert m["errors"] == []
    assert m["imports"] == [{"dll": "old.dll", "kind": "delay", "iat": iat_va(blob, 0, 0, at=12),
                             "entries": [entry("h", hint=0)]}]  # fmt: skip
    struct.pack_into("<I", blob, 0, 0x6)  # reserved bit 1 set, RvaBased clear
    struct.pack_into("<I", blob, 4, 0x1000)  # Name: a VA below ImageBase
    struct.pack_into("<I", blob, 16, 0x10)  # Delay Import Name Table: below ImageBase
    m2 = with_table(bytes(blob), DELAY, plus=False)
    d = m2["imports"][0]
    assert d["dll"] == "" and d["entries"] == []
    assert has(m2, "delay 0", "Attributes", "reserved and must be zero")
    assert has(m2, "delay 0", "Name", "below ImageBase")
    assert has(m2, "delay 0", "Delay Import Name Table", "below ImageBase")


def test_delay_imports_va_form_name_table_holds_vas() -> None:
    """A labelled reading of [PE §Attributes]: with RvaBased clear the descriptor's fields "are virtual addresses
    (pointers) rather than RVAs", and the name table is reached as `pINT->u1.AddressOfData->Name[0]`, a pointer: an
    entry by name is read as VA - ImageBase too; one by ordinal is as in [PE §Import Lookup Table]. Four such rows,
    eleven names (as an old toolchain writes them): every name is read, no error. An entry below ImageBase: an
    error, the entry unread."""
    base = 0x400000
    dlls = [(b"a.dll", [b"f1", b"f2", b"f3"]), (b"b.dll", [b"g1", 5, b"g2"]), (b"c.dll", [b"h1", b"h2", b"h3"]),
            (b"d.dll", [b"k1", b"k2", b"k3"])]  # fmt: skip
    blob = bytearray(pegen.import_blob(VA, dlls, plus=False, delay=True, rva_based=False, image_base=base))
    m = with_table(bytes(blob), DELAY, plus=False)
    assert m["errors"] == [] and m["limits"] == []
    got = [(d["dll"], [e["name"] or e["ordinal"] for e in d["entries"]]) for d in m["imports"]]
    assert got == [(dll.decode(), [e if isinstance(e, int) else e.decode() for e in es]) for dll, es in dlls]
    assert sum(1 for d in m["imports"] for e in d["entries"] if e["name"]) == 11
    ilt = struct.unpack_from("<I", blob, 16)[0] - base - VA  # row 0's Delay Import Name Table
    struct.pack_into("<I", blob, ilt, 0x1234)  # its first entry: a VA below ImageBase
    m2 = with_table(bytes(blob), DELAY, plus=False)
    assert m2["imports"][0]["entries"][0] == entry() and m2["imports"][0]["entries"][1] == entry("f2", hint=1)
    assert has(m2, "delay 0: entry 0", "0x1234", "below ImageBase")


def test_import_name_cycles_and_eof() -> None:
    """Review Focus 1. [PE §Import Lookup Table]: "The last entry is set to zero (NULL)": a table with no zero word
    before the file ends stops there with an error; a Hint/Name RVA pointing into the lookup table itself is read
    as the bytes there (no loop can form: nothing is followed twice); one past SizeOfImage ([PE §Optional Header
    Windows-Specific Fields (Image Only)]: "The size ... of the image ... as the image is loaded in memory") or
    with no byte in the file gives an error and no name."""
    blob = bytearray(pegen.import_blob(VA, [(b"a.dll", [b"f", b"g", b"h"])]))
    ilt = struct.unpack_from("<I", blob, 0)[0] - VA
    struct.pack_into("<QQ", blob, ilt, VA + ilt, 0x7FFFFFF0)  # into the table itself; past SizeOfImage
    m = with_table(bytes(blob), IMPORT)
    es = m["imports"][0]["entries"]
    assert es[0]["name"] is not None and es[0]["hint"] is not None  # the table's own bytes, read once
    assert es[1] == entry() and has(m, "import 0", "entry 1", "past SizeOfImage")
    assert es[2] == entry("h", hint=2)

    # the lookup table runs to the end of the file without a zero word
    # [dir entry][zero entry] "z.dll" at 0x30, hint/name "zz" at 0x40, 50 words to it from 0x50 to the end of file
    blob2 = bytearray(0x50)
    struct.pack_into("<5I", blob2, 0, VA + 0x50, 0, 0, VA + 0x30, VA + 0x50)
    blob2[0x30:0x36] = b"z.dll\0"
    blob2[0x40:0x45] = b"\0\0zz\0"
    blob2 += (VA + 0x40).to_bytes(8, "little") * 50
    data = pegen.build(sections=[{"name": b".t", "data": bytes(blob2), "va": VA, "raw_size": len(blob2),
                                  "chars": pegen.RDATA}], dirs={IMPORT: (VA, 40)}, file_alignment=0x200)  # fmt: skip
    m2 = valid(layout(data[: 0x200 + len(blob2)]))
    assert len(m2["imports"][0]["entries"]) == 50 and m2["imports"][0]["entries"][0] == entry("zz", hint=0)
    assert has(m2, "import 0", "no zero entry")


def test_directory_without_a_zero_entry_and_unreadable_rvas() -> None:
    """[PE §Import Directory Table]: "The last directory entry is empty (filled with null values)": a table cut by
    the end of the file stops with an error; a Name RVA with no byte in the file gives an empty name and an error."""
    blob = bytearray(pegen.import_blob(VA, [(b"a.dll", [b"f"])]))
    struct.pack_into("<I", blob, 12, 0x90000)
    m = with_table(bytes(blob), IMPORT)
    assert m["imports"][0]["dll"] == "" and has(m, "import 0", "Name", "no byte")
    struct.pack_into("<I", blob, 12, 0)  # Name RVA 0: no name, never the headers' bytes at RVA 0
    m0 = with_table(bytes(blob), IMPORT)
    assert m0["imports"][0]["dll"] == "" and has(m0, "import 0", "Name RVA is 0")
    data = pegen.build(sections=[{"name": b".t", "data": b"\x01" * 0x30, "va": VA, "raw_size": 0x30,
                                  "chars": pegen.RDATA}], dirs={IMPORT: (VA, 40)})  # fmt: skip
    m2 = valid(layout(data[: 0x200 + 0x30]))
    assert len(m2["imports"]) == 2 and has(m2, "import directory", "no zero entry")


def test_import_caps() -> None:
    """Caps (constraints): 512 DLLs and 20,000 entries in all, each recorded in `limits` with its total; the DLLs past
    the entry cap are listed with no entries."""
    dlls: list[tuple[bytes, list[pegen.Imp]]] = [(b"d%d" % i, []) for i in range(513)]
    m = with_table(pegen.import_blob(VA, dlls), IMPORT)
    assert len(m["imports"]) == 512 and {"what": "import_dlls", "shown": 512, "total": 513} in m["limits"]
    many: list[pegen.Imp] = list(range(1, 20_002))
    m2 = with_table(pegen.import_blob(VA, [(b"a", many), (b"b", [1, 2, 3])]), IMPORT)
    assert len(m2["imports"][0]["entries"]) == 20_000 and m2["imports"][1]["entries"] == []
    assert {"what": "import_entries", "shown": 20_000, "total": 20_004} in m2["limits"]


def test_counting_past_the_cap_is_bounded() -> None:
    """Hostile: many DLLs sharing one long lookup table with no zero word cost one pass over it, not one a DLL."""
    words = 40_000
    blob = bytearray(pegen.import_blob(VA, [(b"d%d" % i, []) for i in range(300)]))
    run = len(blob)
    blob += struct.pack("<Q", 1 << 63 | 1) * words
    for i in range(300):
        struct.pack_into("<I", blob, 20 * i, VA + run + 8 * i)
    m = with_table(bytes(blob), IMPORT)
    lim = next(x for x in m["limits"] if x["what"] == "import_entries")
    assert lim["shown"] == 20_000 and lim["total"] == sum(words - i for i in range(300))


def test_counting_past_the_cap_is_bounded_by_the_file_size() -> None:
    """Hostile: 4,000 sections mapping the same 1 MiB of non-zero bytes at consecutive addresses make ~4 GiB of image
    with no zero row or word. Counting past a cap reads at most as many bytes as the file holds, then stops with an
    error; `limits.total` is what was counted so far."""
    import time

    mib = 0x100000
    rows = pegen.import_blob(VA, [(b"d%d" % i, []) for i in range(1)])[:20]  # one row, no zero row after it
    data_ = rows.ljust(mib, b"\x01")
    secs = [{"name": b".t", "data": data_ if i == 0 else b"", "va": mib * (i + 1), "vsize": mib, "raw_size": mib,
             "raw_ptr": 0x200000, "chars": pegen.RDATA} for i in range(4000)]  # fmt: skip
    data = pegen.build(sections=secs, dirs={IMPORT: (mib, 40), DELAY: (mib, 40)}, size_of_image=0xFFFFF000)
    t = time.monotonic()
    m = valid(layout(data))
    assert time.monotonic() - t < 2
    lim = next(x for x in m["limits"] if x["what"] == "import_dlls")
    assert lim["shown"] == 512 and lim["total"] <= 2 * len(data) // 20
    assert has(m, "import directory", "count stopped") and has(m, "delay-load directory", "count stopped")
    # rows 1-511 point their lookup tables at 0x01010101, inside the same aliased bytes: the entry count stops too
    # (its error comes after the 200 kept, so the bound is checked on the total)
    # (the aliased names are 256 characters each, so the text budget may cut before the 20,000 entries)
    ent = next(x for x in m["limits"] if x["what"] in ("import_entries", "table_text"))
    assert 0 < ent["shown"] <= 20_000 and ent["total"] <= ent["shown"] + len(data) // 8


# --- exports ------------------------------------------------------------------------------------------------------


def test_exports_named_and_ordinal_only() -> None:
    """[PE §Export Directory Table]: Ordinal Base, Address Table Entries, Number of Name Pointers and the three table
    RVAs; [PE §Export Ordinal Table]: "biased_ordinal = ordinal + OrdinalBase"; [PE §Export Name Pointer Table]: "An
    export name is defined only if the export name pointer table contains a pointer to it"."""
    blob = pegen.export_blob(VA, 1, [0x1100, 0x1200, 0x1300], [(b"alpha", 0), (b"gamma", 2), (b"also_a", 0)])
    m = with_table(blob, EXPORT)
    assert m["errors"] == [] and m["imports"] == []
    assert m["exports"] == [
        {"ordinal": 1, "name": "alpha", "rva": "0x1100", "forwarder": None},
        {"ordinal": 1, "name": "also_a", "rva": "0x1100", "forwarder": None},
        {"ordinal": 2, "name": None, "rva": "0x1200", "forwarder": None},
        {"ordinal": 3, "name": "gamma", "rva": "0x1300", "forwarder": None},
    ]


def test_export_ordinal_base_does_not_wrap() -> None:
    """[PE §Export Ordinal Table]: the biased ordinal is the index plus Ordinal Base; with base 0xFFFFFFF0 the sum is
    shown as it is, never wrapped."""
    m = with_table(pegen.export_blob(VA, 0xFFFFFFF0, [0x1100] * 20, []), EXPORT)
    assert [e["ordinal"] for e in m["exports"]] == list(range(0xFFFFFFF0, 0xFFFFFFF0 + 20))


def test_forwarders() -> None:
    """[PE §Export Address Table]: an address inside the export directory's range (its data directory entry) is a
    forwarder RVA: "a null-terminated ASCII string in the export section. This string must be within the range";
    one with no NUL inside the range is shown up to the range's end with an error."""
    blob = pegen.export_blob(VA, 1, [0x1100, b"NTDLL.RtlAllocateHeap\0", b"OTHER.#27"], [(b"HeapAlloc", 1)])
    m = with_table(blob, EXPORT)
    ex = m["exports"]
    assert ex[0]["forwarder"] is None
    assert ex[1]["name"] == "HeapAlloc" and ex[1]["forwarder"] == "NTDLL.RtlAllocateHeap"
    assert ex[2]["forwarder"] == "OTHER.#27" and int(ex[2]["rva"], 16) == VA + len(blob) - 9
    assert has(m, "export 2", "forwarder", "no NUL")


def test_export_tables_hostile() -> None:
    """[PE §Export Ordinal Table]: each entry is an index into the export address table: one past it gives an error;
    [PE §Export Directory Table]: "Export Flags: Reserved, must be 0"; tables pointing nowhere give errors."""
    blob = bytearray(pegen.export_blob(VA, 1, [0x1100], [(b"a", 0), (b"b", 5)]))
    struct.pack_into("<I", blob, 0, 1)
    m = with_table(bytes(blob), EXPORT)
    assert m["exports"] == [{"ordinal": 1, "name": "a", "rva": "0x1100", "forwarder": None}]
    assert has(m, "Export Flags", "must be 0") and has(m, "name 1", "not an index")
    struct.pack_into("<III", blob, 20, 0xFFFFFFFF, 0xFFFFFFFF, 0x7FFF0000)  # huge counts, address table nowhere
    m2 = with_table(bytes(blob), EXPORT)
    assert m2["exports"] == [] and has(m2, "Export Address Table", "no byte")
    assert not any(x["what"] == "exports" for x in m2["limits"])  # stopped by the error, not by the cap


def test_export_cap() -> None:
    """Caps (constraints): 20,000 exports, recorded in `limits` with the declared count."""
    m = with_table(pegen.export_blob(VA, 1, [0x1100] * 20_001, []), EXPORT)
    assert len(m["exports"]) == 20_000 and {"what": "exports", "shown": 20_000, "total": 20_001} in m["limits"]


def test_hostile_everything_still_valid() -> None:
    """Hostile input: every table field at 0xFFFFFFFF, and cut at every length: no exception, schema-valid."""
    blob = b"\xff" * 0x200
    for index in (IMPORT, EXPORT, DELAY):
        for plus in (True, False):
            with_table(blob, index, plus=plus)
    data = pegen.build(sections=[{"name": b".t", "data": pegen.import_blob(VA, [(b"a", [b"f", 1])]), "va": VA}],
                       dirs={IMPORT: (VA, 40), EXPORT: (VA, 40), DELAY: (VA, 40)})  # fmt: skip
    for n in range(0x200, 0x300, 7):
        valid(layout(data[:n]))


def test_table_text_is_bounded_in_all() -> None:
    """Hostile (constraints): one long string that every name pointer and forwarder points at must not multiply into a
    huge model; names, DLL names and forwarders share a budget of 3 Mi characters, the rows kept a true prefix and the
    cut in `limits`. [PE §Export Name Pointer Table], [PE §Export Address Table]: the pointers may point anywhere."""
    for forward in (False, True):
        m = with_table(pegen.shared_name_exports(VA, 20_000, b"\x01" * 300, forward), EXPORT)
        ex = m["exports"]
        text = sum(len(e["name"] or "") + len(e["forwarder"] or "") for e in ex)
        assert 0 < len(ex) < 20_000 and 3 * 1024 * 1024 - 600 <= text <= 3 * 1024 * 1024
        assert {"what": "table_text", "shown": len(ex), "total": 20_000} in m["limits"]
        assert [e["ordinal"] for e in ex] == list(range(1, len(ex) + 1))
    dlls: list[tuple[bytes, list[pegen.Imp]]] = [(b"d%d" % i, [b"f" * 300] * 40) for i in range(512)]
    m = with_table(pegen.import_blob(VA, dlls), IMPORT)
    text = sum(len(i["dll"]) + sum(len(e["name"] or "") for e in i["entries"]) for i in m["imports"])
    assert text <= 3 * 1024 * 1024 and len(m["imports"]) < 512
    assert any(x["what"] == "table_text" for x in m["limits"])
