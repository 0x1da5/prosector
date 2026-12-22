"""Universal ("fat") files: each test names the Apple header its rule comes from (P18): fat.h, and cctools' fat.h
(fat-cctools.h) for FAT_MAGIC_64 / struct fat_arch_64 (docs/sources/apple, SOURCES.md names the commits)."""

from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Any

import machogen as mg
import pytest
import test_elf as te
from format_inspector import fat, layout, macho
from format_inspector.pe import Budget

SCHEMA_3 = json.loads((Path(__file__).parent.parent / "schema" / "layout-3.schema.json").read_text())
ID1, ID3 = "format-inspector/layout@1", "format-inspector/layout@3"
JAVA = "starts with 0xcafebabe, as universal files and Java class files do; no member holds a Mach-O header"
NESTED = "the member starts with a universal magic (0x{}); not read"

X64 = mg.minimal()
A64 = mg.minimal(cputype=mg.CPU_ARM64, cpusubtype=0)


def valid(m: dict[str, Any]) -> dict[str, Any]:
    """A container model: checked against layout@3, its file ranges in the file, unique ids, no `entry`, and each
    member's model has no `slices` of its own."""
    assert te.validate(m, SCHEMA_3, SCHEMA_3) == [], m["errors"]
    assert (m["schema"], m["format"], m["endian"]) == (ID3, "macho-fat", "big")
    assert "entry" not in m and "page_size" not in m and m["mappings"] == []
    ids = [r["id"] for r in m["regions"]]
    assert len(ids) == len(set(ids)), ids
    for r in m["regions"]:
        f = r["file"]
        assert f is not None and f["offset"] >= 0 and f["size"] > 0, r["id"]
        assert f["offset"] + f["size"] <= m["file_size"], r["id"]
        assert r["mem"] is None
    for s in m["slices"]:
        assert s["layout"] is None or "slices" not in s["layout"]
        assert (s["layout"] is None) != (s["reason"] is None)
    json.dumps(m)
    return m


def by_id(m: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {r["id"]: r for r in m["regions"]}


def patched(data: bytes, i: int, *, magic64: bool = False, **f: int) -> bytes:
    """The file with arch entry `i`'s fields replaced."""
    size = mg.arch_size(magic64)
    at = 8 + i * size
    fmt = ">IIQQII" if magic64 else ">IIIII"
    cur: dict[str, int] = dict(
        zip(("cputype", "cpusubtype", "offset", "size", "align"), struct.unpack(fmt, data[at : at + size]))
    )
    cur.update(f)
    return data[:at] + mg.arch(magic64=magic64, **cur) + data[at + size :]


# --- the container ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("magic64", [False, True])
def test_universal_with_two_members(magic64: bool) -> None:
    """[fat.h struct fat_header] (magic, nfat_arch, big-endian), [fat.h struct fat_arch] (cputype, cpusubtype,
    offset, size, align as a power of 2), [fat-cctools.h FAT_MAGIC_64, struct fat_arch_64] read the same way."""
    data = mg.universal([X64, A64], magic64)
    m = valid(layout(data))
    esz = mg.arch_size(magic64)
    assert m["class"] == ("FAT64" if magic64 else "FAT32")
    assert m["file_size"] == len(data) and m["errors"] == [] and m["limits"] == []
    assert m["parser"]["name"] == "format-inspector"
    r = by_id(m)
    assert r["fat_header"]["kind"] == "fat_header" and r["fat_header"]["file"] == {"offset": 0, "size": 8}
    assert r["fat_header"]["attrs"] == {"magic": "0xcafebabf" if magic64 else "0xcafebabe", "nfat_arch": "0x2"}
    assert r["fat_arch_table"]["file"] == {"offset": 8, "size": 2 * esz}
    assert r["fat_arch_table"]["kind"] == "fat_arch_table"
    assert [(s["index"], s["cputype"], s["cpusubtype"], s["offset"], s["size"], s["align"]) for s in m["slices"]] == [
        (0, "X86_64", "X86_64_ALL", 0x1000, len(X64), 12),
        (1, "ARM64", "ARM64_ALL", 0x6000, len(A64), 12),
    ]
    s0, s1 = r["slice:0"], r["slice:1"]
    assert (s0["kind"], s0["name"], s0["file"]) == ("slice", "x86_64", {"offset": 0x1000, "size": len(X64)})
    assert (s1["kind"], s1["name"], s1["file"]) == ("slice", "arm64", {"offset": 0x6000, "size": len(A64)})
    assert s0["attrs"] == {"index": 0, "cputype": "0x1000007", "cpusubtype": "0x3", "align": "0xc"}
    assert [x["reason"] for x in m["slices"]] == [None, None]
    assert m["slices"][0]["layout"]["machine_name"] == "x86_64"
    assert m["slices"][1]["layout"]["machine_name"] == "arm64"
    assert [x["id"] for x in m["regions"]] == ["fat_header", "fat_arch_table", "fat_padding:0", "slice:0",
                                               "fat_padding:1", "slice:1"]  # fmt: skip


def test_padding_between_members() -> None:
    """[fat.h]: "The padded bytes in the file to place each member on it's specific alignment": the bytes between
    the table and a member, and between members, are `fat_padding`; what follows the last member is overlay."""
    data = mg.universal([X64, A64]) + b"tail"
    m = valid(layout(data))
    r = by_id(m)
    assert r["fat_padding:0"]["file"] == {"offset": 8 + 40, "size": 0x1000 - 48}
    assert r["fat_padding:1"]["file"] == {"offset": 0x1000 + len(X64), "size": 0x6000 - 0x1000 - len(X64)}
    assert (r["fat_padding:0"]["kind"], r["fat_padding:0"]["name"]) == ("fat_padding", "padding")
    assert r["range:overlay"]["file"] == {"offset": 0x6000 + len(A64), "size": 4}
    assert not any(x["kind"] == "gap" for x in m["regions"])


def test_slice_model_equals_thin_model() -> None:
    """[fat.h struct fat_arch]: "file offset to this object file": a member is a file of its own, so its model is
    the model of its bytes alone (Ruling 8: offsets from the member's first byte), as `lipo -thin` would cut it."""
    g32 = mg.minimal(mg.G(32, big=True), cputype=mg.CPU_PPC, cpusubtype=0)
    for magic64 in (False, True):
        data = mg.universal([X64, A64, g32], magic64)
        m = valid(layout(data))
        for s in m["slices"]:
            member = data[s["offset"] : s["offset"] + s["size"]]
            assert s["layout"] == layout(member) == macho.layout_thin(member, Budget())


def test_one_budget_for_all_members(monkeypatch: pytest.MonkeyPatch) -> None:
    """The table text budget (3 Mi characters) is the file's, shared by every member."""
    seen: list[int] = []
    real = macho.layout_thin

    def spy(data: bytes, budget: Budget) -> dict[str, Any]:
        seen.append(id(budget))
        return real(data, budget)

    monkeypatch.setattr(macho, "layout_thin", spy)
    layout(mg.universal([X64, A64, X64]))
    assert len(seen) == 3 and len(set(seen)) == 1


def test_schema_choice() -> None:
    """A universal file is read only into layout@3 (as a thin Mach-O file)."""
    data = mg.universal([X64])
    assert layout(data, 3) == layout(data)
    for n in (1, 2):
        m = layout(data, n)
        assert m["format"] is None and m["errors"] == ["a Mach-O file needs format-inspector/layout@3 (--schema 3)"]
        assert m["schema"] == f"format-inspector/layout@{n}"


# --- what is not a universal file ---------------------------------------------------------------------------------


def java_class(major: int) -> bytes:
    """A class file (magic, minor 0, `major`, a constant pool of Methodref, Class, NameAndType and Utf8 entries,
    access flags, this/super class, no members), then filler to 4 KiB."""
    cp = [b"\x0a\x00\x02\x00\x03", b"\x07\x00\x04", b"\x0c\x00\x05\x00\x06"]
    for t in (b"java/lang/Object", b"<init>", b"()V", b"Code", b"Hello", b"SourceFile", b"Hello.java"):
        cp.append(b"\x01" + struct.pack(">H", len(t)) + t)
    body = struct.pack(">IHHH", 0xCAFEBABE, 0, major, len(cp) + 1) + b"".join(cp)
    body += struct.pack(">HHHHHH", 0x21, 8, 2, 0, 0, 1)
    return (body + bytes(range(256)) * 32)[:4096]


@pytest.mark.parametrize("major", range(45, 70))
def test_java_class_is_not_universal(major: int) -> None:
    """Ruling 2 (from [fat.h struct fat_arch] "file offset to this object file"): 0xcafebabe also starts a Java class
    file, whose next words (minor, major version) read as nfat_arch and whose constant pool reads as arch entries.
    Read as universal only when the table fits and a member starts with a Mach-O magic [loader.h MH_MAGIC...]."""
    java = java_class(major)
    m = layout(java)
    assert (m["schema"], m["format"], m["errors"]) == (ID1, None, [JAVA])
    assert m["regions"] == [] and m["mappings"] == [] and "slices" not in m
    assert layout(java, 3)["schema"] == ID3 and layout(java, 3)["errors"] == [JAVA]
    # the same table, entry 3 pointing at a Mach-O header: universal
    data = bytearray(java) + X64
    struct.pack_into(">IIIII", data, 8 + 3 * 20, mg.CPU_X86_64, 3, len(java), len(X64), 0)
    m = valid(layout(bytes(data)))
    assert m["slices"][3]["layout"] is not None and len(m["slices"]) == 16
    assert m["limits"] == [{"what": "slices", "shown": 16, "total": major}]


def test_magic_needs_four_bytes_of_member() -> None:
    """Ruling 2: the Mach-O magic must lie inside the member: an entry of 2 bytes at a Mach-O header is not one."""
    data = patched(mg.universal([X64]), 0, size=2)
    m = layout(data)
    assert m["format"] is None and m["errors"] == [JAVA]


def test_table_that_does_not_fit_is_not_universal() -> None:
    """[fat.h struct fat_header]: nfat_arch "number of structs that follow": a table past the end of the file is
    not a universal file (Ruling 2)."""
    data = mg.universal([X64], nfat_arch=0xFFFFFFFF)
    m = layout(data)
    assert (m["format"], m["regions"]) == (None, [])
    assert m["errors"] == [
        "starts with 0xcafebabe, as universal files and Java class files do; its table of 0xffffffff entries does "
        "not fit in the file"
    ]
    m = layout(mg.universal([X64], True, nfat_arch=0xFFFFFFFF))
    assert m["format"] is None and "0xcafebabf" in m["errors"][0] and "does not fit" in m["errors"][0]
    assert layout(b"\xca\xfe\xba\xbe")["format"] is None


def test_byte_swapped_magic_is_not_recognised() -> None:
    """[fat.h]: "All structures defined here are always written and read to/from disk in big-endian order":
    FAT_CIGAM (and cctools' FAT_CIGAM_64) is not a universal file."""
    for magic in (mg.FAT_CIGAM, mg.FAT_CIGAM_64):
        data = struct.pack(">I", magic) + struct.pack("<I", 1) + mg.universal([X64])[8:]
        m = layout(data)
        assert m["format"] is None and len(m["errors"]) == 1
        assert f"0x{magic:08x}" in m["errors"][0] and "fat.h: always big-endian" in m["errors"][0]


def test_mach_o_without_universal_magic_is_untouched() -> None:
    """Only FAT_MAGIC and FAT_MAGIC_64 start the universal reader."""
    assert fat.is_fat(mg.universal([X64])) and fat.is_fat(mg.universal([X64], True))
    assert not fat.is_fat(X64) and not fat.is_fat(b"\xbe\xba\xfe\xca") and not fat.is_fat(b"")


# --- hostile tables -----------------------------------------------------------------------------------------------


def test_no_members() -> None:
    """[fat.h struct fat_header] nfat_arch 0: a container with no members, and an error saying so."""
    data = struct.pack(">II", mg.FAT_MAGIC, 0)
    m = valid(layout(data))
    assert m["slices"] == [] and m["errors"] == ["the universal header lists no members"]
    assert [r["id"] for r in m["regions"]] == ["fat_header"]


def test_members_past_the_cap() -> None:
    """20 entries: the first 16 are read, `limits` says so; the table region covers all 20."""
    data = mg.universal([X64] * 20, align=4)
    m = valid(layout(data))
    assert len(m["slices"]) == 16 and [s["index"] for s in m["slices"]] == list(range(16))
    assert m["limits"] == [{"what": "slices", "shown": 16, "total": 20}]
    assert by_id(m)["fat_arch_table"]["file"] == {"offset": 8, "size": 400}
    assert "slice:15" in by_id(m) and "slice:16" not in by_id(m)


def test_member_past_the_end() -> None:
    """[fat.h struct fat_arch] offset/size: a member starting past the end has no model; one ending past it is read
    up to the end, and both are errors."""
    data = mg.universal([X64, A64])
    d = patched(data, 1, offset=len(data) + 0x1000)
    m = valid(layout(d))
    assert m["slices"][1]["layout"] is None and m["slices"][1]["reason"] == "the member starts past the end of the file"
    assert f"slice 1: offset 0x{len(data) + 0x1000:x} is past the end of the file" in m["errors"]
    assert "slice:1" not in by_id(m)
    d = data[:-0x80]
    m = valid(layout(d))
    assert f"slice 1: 0x{len(A64):x} bytes from 0x6000 pass the end of the file" in m["errors"]
    assert by_id(m)["slice:1"]["file"] == {"offset": 0x6000, "size": len(A64) - 0x80}
    assert m["slices"][1]["layout"] == layout(d[0x6000:])


def test_huge_offset_in_64_bit_table() -> None:
    """[fat-cctools.h struct fat_arch_64]: offset and size are 64-bit; values past 2^53-1 are clamped in JSON."""
    data = patched(mg.universal([X64, A64], True), 1, magic64=True, offset=2**64 - 0x1000, size=2**63)
    m = valid(layout(data))
    assert m["slices"][1]["offset"] == m["slices"][1]["size"] == 2**53 - 1
    assert any("larger than 2^53-1" in e for e in m["errors"])


def test_misaligned_member() -> None:
    """[fat.h struct fat_arch] align: "alignment as a power of 2": an offset not a multiple of 2^align is an error;
    the member is still read."""
    data = mg.universal([X64, A64])
    m = valid(layout(patched(data, 1, align=14)))
    assert "slice 1: offset 0x6000 is not a multiple of 2^14" in m["errors"]
    assert m["slices"][1]["layout"] is not None
    m = valid(layout(patched(data, 1, align=0xFFFFFFFF)))
    assert "slice 1: offset 0x6000 is not a multiple of 2^4294967295" in m["errors"]


def test_overlapping_members() -> None:
    """Members overlapping each other or the header and table: facts, each with an error (design: "slice 1 overlaps
    slice 0"); both members are read."""
    data = mg.universal([X64, A64])
    m = valid(layout(patched(data, 1, offset=0x1000, align=12)))
    assert "slice 1 overlaps slice 0" in m["errors"]
    assert m["slices"][1]["layout"] == m["slices"][0]["layout"]
    m = valid(layout(patched(data, 0, offset=0x10, align=4)))
    assert "slice 0 overlaps the universal header and its arch table" in m["errors"]


def test_member_pointing_at_the_file_itself() -> None:
    """A member at offset 0 is the universal file itself: not recursed (Ruling R: a member that starts with a
    universal magic is not read), and it overlaps the header."""
    data = mg.universal([X64, A64])
    m = valid(layout(patched(data, 1, offset=0, size=len(data))))
    s = m["slices"][1]
    assert (s["layout"], s["reason"]) == (None, NESTED.format("cafebabe"))
    assert "slice 1 overlaps the universal header and its arch table" in m["errors"]


def test_nested_universal_member() -> None:
    """Ruling R: a member that starts with FAT_MAGIC or FAT_MAGIC_64 is listed, not read; the reason names the
    magic."""
    for magic64 in (False, True):
        inner = mg.universal([X64], magic64)
        m = valid(layout(mg.universal([inner, A64])))
        magic = "cafebabf" if magic64 else "cafebabe"
        assert (m["slices"][0]["layout"], m["slices"][0]["reason"]) == (None, NESTED.format(magic))
        assert m["slices"][1]["layout"] is not None


def test_member_without_a_mach_o_header() -> None:
    """In a universal file, a member that does not start with a Mach-O magic [loader.h MH_MAGIC...] has no model;
    an empty member neither."""
    data = mg.universal([X64, b"\x00" * 64, A64])
    m = valid(layout(data))
    assert m["slices"][1] == {**m["slices"][1], "layout": None,
                              "reason": "the member does not start with a Mach-O header"}  # fmt: skip
    m = valid(layout(patched(data, 1, size=0)))
    assert (m["slices"][1]["layout"], m["slices"][1]["reason"]) == (None, "the member is empty")
    assert "slice:1" not in by_id(m)


def test_hostile_tables_never_raise() -> None:
    """Every entry field at its extremes: no exception, always a schema-valid model or the not-recognised one."""
    for magic64 in (False, True):
        base = mg.universal([X64, A64], magic64)
        for field in ("cputype", "cpusubtype", "offset", "size", "align"):
            for v in (0, 1, 0x7FFFFFFF, 0xFFFFFFFF, *((2**64 - 1,) if magic64 and field in ("offset", "size") else ())):
                m = layout(patched(base, 0, magic64=magic64, **{field: v}))
                if m["format"] == "macho-fat":
                    valid(m)
                else:
                    assert m["format"] is None and m["errors"]
    for cut in range(0, 60, 3):
        layout(mg.universal([X64, A64])[:cut])


def test_slice_regions_named_by_arch() -> None:
    """[machine.h CPU_TYPE_*, CPU_SUBTYPE_ARM64E]: a slice region is named by its arch; an unknown type in hex."""
    e = mg.minimal(cputype=mg.CPU_ARM64, cpusubtype=2)
    data = patched(mg.universal([X64, e]), 0, cputype=0x99)
    r = by_id(valid(layout(data)))
    assert (r["slice:0"]["name"], r["slice:1"]["name"]) == ("0x99", "arm64e")


def test_a_member_model_has_no_slices() -> None:
    """layout@3 `$defs.thin`: a member's model is a layout@3 model without `slices` (no nesting)."""
    m = valid(layout(mg.universal([X64])))
    bad = json.loads(json.dumps(m))
    bad["slices"][0]["layout"]["slices"] = []
    assert te.validate(bad, SCHEMA_3, SCHEMA_3)
    assert SCHEMA_3["$defs"]["thin"]["not"] == {"required": ["slices"]}


def test_member_n_and_the_cli_slice(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """[fat.h struct fat_arch]: `member(data, N)` is member N's own model (the model of its bytes alone); `layout
    --slice N` prints it. No member N, a member not read, or a file that is not universal: ValueError, exit 2."""
    from format_inspector import member
    from format_inspector.__main__ import main

    data = mg.universal([X64, A64, b"\0" * 64])
    m = layout(data)
    assert member(data, 1, m) == member(data, 1) == layout(A64)
    with pytest.raises(ValueError, match="slice 3 is out of range: 3 of 3 members read"):
        member(data, 3, m)
    with pytest.raises(ValueError, match="slice -1 is out of range"):
        member(data, -1, m)
    with pytest.raises(ValueError, match="slice 2 is not read: "):
        member(data, 2, m)
    with pytest.raises(ValueError, match="slice 0: the file is not a universal file"):
        member(X64, 0)
    p = tmp_path / "fat"
    p.write_bytes(data)
    assert main(["layout", "--slice", "1", str(p)]) == 0
    out = capsys.readouterr().out
    assert out == json.dumps(layout(A64), sort_keys=True, indent=2) + "\n"
    assert main(["layout", "--slice", "3", str(p)]) == 2
    assert "slice 3 is out of range" in capsys.readouterr().err


def test_member_n_is_read_alone_with_its_own_budget(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """[fat.h struct fat_arch] "file offset to this object file": member N read alone (`member`, `layout --slice N`)
    is the model of its bytes as a separate file, with its own table-text budget. The container's `slices` share one
    budget: an earlier member that spends it leaves a later member's exports out there, not in the member alone."""
    from format_inspector import member
    from format_inspector.__main__ import main

    blob = mg.wide_trie()
    big = mg.with_linkedit(mg.G(), [mg.G().linkedit(mg.LC_DYLD_EXPORTS_TRIE, 0x4000, len(blob))], blob)
    small_trie = mg.trie({"_f": mg.regular(0xF04)})
    small = mg.with_linkedit(mg.G(), [mg.G().linkedit(mg.LC_DYLD_EXPORTS_TRIE, 0x4000, len(small_trie))], small_trie,
                             cputype=mg.CPU_ARM64, cpusubtype=0)  # fmt: skip
    data = mg.universal([big, small])
    m = valid(layout(data))
    assert any(x["what"] == "table_text" for x in m["slices"][0]["layout"]["limits"])
    shared = m["slices"][1]["layout"]
    assert shared["exports"] == [] and {"what": "table_text", "shown": 0, "total": 1} in shared["limits"]
    alone = member(data, 1, m)
    assert alone == member(data, 1) == layout(small)
    assert [e["name"] for e in alone["exports"]] == ["_f"] and alone["limits"] == []
    p = tmp_path / "fat"
    p.write_bytes(data)
    assert main(["layout", "--slice", "1", str(p)]) == 0
    assert json.loads(capsys.readouterr().out) == layout(small)


def test_table_and_member_header_disagree() -> None:
    """[fat.h struct fat_arch] cputype/cpusubtype and [loader.h struct mach_header] cputype/cpusubtype name the same
    machine; when they differ the container's `errors` quotes both. The capability bits that machine.h's
    CPU_SUBTYPE_MASK ("mask for feature flags") covers are left out of the comparison."""
    data = mg.universal([X64, A64])
    m = valid(layout(patched(data, 1, cputype=mg.CPU_X86_64, cpusubtype=3)))
    assert m["errors"] == ["slice 1: the universal table says cputype 0x1000007/cpusubtype 0x3; the member's header"
                           " says 0x100000c/0x0"]  # fmt: skip
    m = valid(layout(patched(data, 0, cpusubtype=4)))
    assert m["errors"] == ["slice 0: the universal table says cputype 0x1000007/cpusubtype 0x4; the member's header"
                           " says 0x1000007/0x3"]  # fmt: skip
    assert valid(layout(patched(data, 0, cpusubtype=0x80000003)))["errors"] == []  # CPU_SUBTYPE_LIB64: masked
    assert valid(layout(data))["errors"] == []
