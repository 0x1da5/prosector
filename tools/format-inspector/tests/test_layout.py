from __future__ import annotations

import os
import time
from typing import Any

import elfgen
import pytest
from format_inspector import layout

PF_RX, PF_RW = 5, 6
SHF_WRITE, SHF_ALLOC, SHF_EXEC = 1, 2, 4


def by_id(m: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {r["id"]: r for r in m["regions"]}


def assert_in_bounds(m: dict[str, Any]) -> None:
    for r in m["regions"]:
        f = r["file"]
        if f is not None:
            assert f["offset"] >= 0 and f["size"] >= 0
            assert f["offset"] + f["size"] <= m["file_size"], r["id"]


def static_exec() -> bytes:
    b0 = elfgen.body_start(64, 2)  # 0x78
    text, data_sz, bss = 0x40, 0x20, 0x100
    body = bytes(range(text)) + b"D" * data_sz
    return elfgen.build(
        entry=0x400000 + b0,
        segments=[
            {"type": 1, "flags": PF_RX, "offset": 0, "vaddr": 0x400000, "filesz": b0 + text, "memsz": b0 + text},
            {
                "type": 1,
                "flags": PF_RW,
                "offset": b0 + text,
                "vaddr": 0x600000 + b0 + text,
                "filesz": data_sz,
                "memsz": data_sz + bss,
            },
        ],
        sections=[
            {
                "name": ".text",
                "type": 1,
                "flags": SHF_ALLOC | SHF_EXEC,
                "addr": 0x400000 + b0,
                "offset": b0,
                "size": text,
            },
            {
                "name": ".data",
                "type": 1,
                "flags": SHF_ALLOC | SHF_WRITE,
                "addr": 0x600000 + b0 + text,
                "offset": b0 + text,
                "size": data_sz,
            },
            {
                "name": ".bss",
                "type": 8,
                "flags": SHF_ALLOC | SHF_WRITE,
                "addr": 0x600000 + b0 + text + data_sz,
                "offset": b0 + text + data_sz,
                "size": bss,
            },
        ],
        body=body,
        trailing=b"T" * 32,
    )


def test_static_exec_regions() -> None:
    m = layout(static_exec())
    r = by_id(m)
    want = {
        "hdr",
        "phdr_table",
        "shdr_table",
        "phdr:0",
        "phdr:1",
        *(f"shdr:{i}" for i in range(5)),
        "zero:1",
        "range:overlay",
    }
    assert want <= set(r)
    assert r["hdr"]["kind"] == "ehdr"
    assert r["range:overlay"]["file"]["size"] == 32
    assert r["zero:1"]["mem"]["size"] == hex(0x100)
    assert r["shdr:3"]["name"] == ".bss"
    assert r["shdr:3"]["file"] is None
    assert r["shdr:3"]["mem"] is not None
    assert r["shdr:4"]["name"] == ".shstrtab"
    assert m["entry_region"] == "shdr:1"
    assert r["phdr:0"]["perms"] == "R-X" and r["phdr:1"]["perms"] == "RW-"
    assert r["phdr:0"]["attrs"]["type"] == "LOAD"
    assert m["class"] == "ELF64" and m["endian"] == "little" and m["type"] == "EXEC"
    assert m["machine"] == "0x3e" and m["machine_name"] == "x86-64"
    assert m["page_size"] == 4096
    assert m["errors"] == [] and m["limits"] == []
    assert len(m["mappings"]) == 2
    assert m["mappings"][1]["zero_fill"] == hex(0x100)
    assert_in_bounds(m)
    # sorted by file offset, memory-only regions last
    keys = [(x["file"] is None, x["file"]["offset"] if x["file"] else 0) for x in m["regions"]]
    assert keys == sorted(keys)


def test_gap_between_sections() -> None:
    b0 = elfgen.body_start(64, 0)
    data = elfgen.build(
        sections=[
            {"name": ".text", "type": 1, "flags": SHF_ALLOC | SHF_EXEC, "addr": 0x1000, "offset": b0, "size": 0x20},
            {"name": ".data", "type": 1, "flags": SHF_ALLOC, "addr": 0x2000, "offset": b0 + 0x20 + 16, "size": 0x10},
        ],
        body=b"A" * (0x20 + 16 + 0x10),
    )
    m = layout(data)
    gaps = [x for x in m["regions"] if x["kind"] == "gap"]
    assert len(gaps) == 1
    assert gaps[0]["id"] == "gap:0"
    assert gaps[0]["file"] == {"offset": b0 + 0x20, "size": 16}
    assert "range:overlay" not in by_id(m)


def test_page_slack_head_and_tail() -> None:
    total = 0x1800
    b0 = elfgen.body_start(64, 1)
    data = elfgen.build(
        segments=[{"type": 1, "flags": PF_RX, "offset": 0x1010, "vaddr": 0x401010, "filesz": 0x20, "memsz": 0x20}],
        body=bytes(total - b0),
        shstrtab=False,
        null_section=False,
    )
    m = layout(data)
    assert m["file_size"] == total
    r = by_id(m)
    assert r["slack:0:head"]["kind"] == "page_slack"
    assert r["slack:0:head"]["file"] == {"offset": 0x1000, "size": 0x10}
    assert r["slack:0:tail"]["file"] == {"offset": 0x1030, "size": total - 0x1030}
    assert r["phdr:0"]["file"] == {"offset": 0x1010, "size": 0x20}


def test_page_slack_tail_stops_at_page_boundary() -> None:
    b0 = elfgen.body_start(64, 1)
    data = elfgen.build(
        segments=[{"type": 1, "flags": PF_RX, "offset": 0x1010, "vaddr": 0x401010, "filesz": 0x20, "memsz": 0x20}],
        body=bytes(0x3000 - b0),
        shstrtab=False,
        null_section=False,
    )
    r = by_id(layout(data))
    assert r["slack:0:tail"]["file"] == {"offset": 0x1030, "size": 0x2000 - 0x1030}


def test_non_alloc_section_has_no_mem() -> None:
    b0 = elfgen.body_start(64, 0)
    data = elfgen.build(
        sections=[{"name": ".symtab", "type": 2, "flags": 0, "offset": b0, "size": 0x30}],
        body=bytes(0x30),
    )
    r = by_id(layout(data))
    assert r["shdr:1"]["name"] == ".symtab"
    assert r["shdr:1"]["mem"] is None
    assert r["shdr:1"]["file"] == {"offset": b0, "size": 0x30}


def test_elf32_big_endian() -> None:
    b0 = elfgen.body_start(32, 1)
    data = elfgen.build(
        cls=32,
        big=True,
        machine=8,
        segments=[{"type": 1, "flags": PF_RX, "offset": 0, "vaddr": 0x08048000, "filesz": b0 + 8, "memsz": b0 + 8}],
        body=bytes(8),
    )
    m = layout(data)
    assert m["class"] == "ELF32" and m["endian"] == "big" and m["machine_name"] == "MIPS"
    assert m["mappings"] == [
        {
            "segment": "phdr:0",
            "file": {"offset": 0, "size": b0 + 8},
            "mem": {"addr": "0x8048000", "size": hex(b0 + 8)},
            "zero_fill": "0x0",
        }
    ]
    assert by_id(m)["hdr"]["file"] == {"offset": 0, "size": 52}


def test_high_addresses_are_exact_hex() -> None:
    b0 = elfgen.body_start(64, 1)
    va = 0xFFFFFFFF81000000
    data = elfgen.build(
        entry=va,
        segments=[{"type": 1, "flags": PF_RX, "offset": 0, "vaddr": va, "filesz": b0 + 8, "memsz": b0 + 8 + 0x10}],
        body=bytes(8),
    )
    m = layout(data)
    assert m["mappings"][0]["mem"]["addr"] == "0xffffffff81000000"
    assert m["entry"] == "0xffffffff81000000"
    assert by_id(m)["phdr:0"]["mem"]["addr"] == "0xffffffff81000000"
    assert m["entry_region"] == "phdr:0"
    assert by_id(m)["zero:0"]["mem"]["addr"] == hex(va + b0 + 8)


def hostile_files() -> list[bytes]:
    b0 = elfgen.body_start(64, 1)
    seg = {"type": 1, "flags": PF_RX, "offset": 0, "vaddr": 0x1000, "filesz": b0 + 8, "memsz": b0 + 8}
    sec = {"name": ".text", "type": 1, "flags": SHF_ALLOC, "addr": 0x1000, "offset": b0, "size": 8}
    ok = elfgen.build(segments=[seg], sections=[sec], body=bytes(8))
    out = []
    out.append(elfgen.build(segments=[seg], sections=[sec], body=bytes(8), shoff=0x7FFF0000))  # shoff past EOF
    out.append(elfgen.build(segments=[seg], sections=[sec], body=bytes(8), e_phnum=1000, phoff=len(ok) - 10))
    out.append(elfgen.build(segments=[seg], sections=[{**sec, "offset": b0, "size": 0x10000}], body=bytes(8)))
    out.append(elfgen.build(segments=[seg], sections=[{**sec, "name_off": 0x7000}], body=bytes(8)))
    out.append(elfgen.build(segments=[{**seg, "filesz": 1 << 40, "memsz": 1 << 41}], sections=[sec], body=bytes(8)))
    out.append(elfgen.build(segments=[{**seg, "offset": 1 << 63}], sections=[sec], body=bytes(8)))
    out.append(elfgen.build(segments=[seg], sections=[sec], body=bytes(8), shstrndx=77))
    return out


def test_hostile_headers_never_raise() -> None:
    for blob in hostile_files():
        m = layout(blob)
        assert m["format"] == "elf"
        assert m["errors"], "a hostile header must be reported"
        assert_in_bounds(m)


def test_truncation_at_every_length_never_raises() -> None:
    blob = static_exec()
    for n in range(len(blob)):
        m = layout(blob[:n])
        assert_in_bounds(m)
        assert m["file_size"] == n


def test_corrupted_bytes_never_raise() -> None:
    blob = bytearray(static_exec())
    for i in range(16, len(blob), 3):
        b = bytearray(blob)
        b[i] ^= 0xFF
        assert_in_bounds(layout(bytes(b)))


def test_caps_report_limits() -> None:
    data = elfgen.build(shoff=64, e_shnum=0, shstrtab=False, null_size=70000)
    m = layout(data)
    assert {"what": "sections", "shown": 1, "total": 70000} in m["limits"]
    assert len(m["regions"]) <= 20000
    assert_in_bounds(m)


def test_many_sections_stay_under_region_cap() -> None:
    n = 12000
    secs = [{"name": "s", "type": 1, "flags": 0, "offset": 0, "size": 0} for _ in range(n)]
    m = layout(elfgen.build(sections=secs))
    assert len(m["regions"]) <= 20000
    lim = next(x for x in m["limits"] if x["what"] == "sections")
    assert lim["total"] == n + 2 and lim["shown"] < lim["total"]


def test_not_elf() -> None:
    m = layout(b"MZ" + bytes(100))
    assert m["format"] is None
    assert m["errors"] == ["not an ELF file"]
    assert m["regions"] == [] and m["mappings"] == [] and m["file_size"] == 102
    assert layout(b"")["errors"] == ["not an ELF file"]


def test_truncated_header_is_reported() -> None:
    m = layout(b"\x7fELF\x02\x01\x01" + bytes(20))
    assert m["format"] is None and m["errors"] == ["truncated ELF header"]


@pytest.mark.skipif(not os.path.exists("/bin/ls"), reason="/bin/ls not present")
def test_system_binary_smoke() -> None:
    with open("/bin/ls", "rb") as fh:
        m = layout(fh.read())
    assert len(m["mappings"]) >= 1
    assert m["entry_region"] is not None
    assert_in_bounds(m)


def test_section_perms_from_flags() -> None:
    r = by_id(layout(static_exec()))
    assert r["shdr:1"]["perms"] == "R-X"  # .text
    assert r["shdr:2"]["perms"] == "RW-"  # .data
    assert r["shdr:0"]["file"] is None and r["shdr:0"]["mem"] is None and r["shdr:0"]["perms"] is None
    b0 = elfgen.body_start(64, 0)
    sym = elfgen.build(sections=[{"name": ".symtab", "type": 2, "flags": 0, "offset": b0, "size": 8}], body=bytes(8))
    assert by_id(layout(sym))["shdr:1"]["perms"] is None


@pytest.mark.perf
def test_unterminated_name_table_is_bounded() -> None:
    n = 7000
    strtab_len = 8 * 1024 * 1024
    b0 = elfgen.body_start(64, 0)
    secs: list[dict[str, Any]] = [{"type": 1, "flags": 0, "name_off": 0} for _ in range(n)]
    secs.append({"type": 3, "offset": b0, "size": strtab_len, "name_off": 0})
    data = elfgen.build(sections=secs, body=b"A" * strtab_len, shstrtab=False, shstrndx=n + 1)
    t = time.perf_counter()
    m = layout(data)
    assert time.perf_counter() - t < 2
    r = by_id(m)
    assert len(r["shdr:1"]["name"]) == 256
    assert any("longer than 256" in e for e in m["errors"])


def test_pn_xnum_takes_count_from_shdr0() -> None:
    b0 = elfgen.body_start(64, 1)
    seg = {"type": 1, "flags": PF_RX, "offset": 0, "vaddr": 0x1000, "filesz": b0 + 8, "memsz": b0 + 8}
    m = layout(elfgen.build(segments=[seg], body=bytes(8), e_phnum=0xFFFF, null_info=1, shstrtab=False))
    r = by_id(m)
    assert [x["id"] for x in m["regions"] if x["kind"] == "segment"] == ["phdr:0"]
    assert r["phdr_table"]["attrs"]["phnum"] == "0x1"
    assert m["errors"] == [] and m["limits"] == []


def test_entry_zero_has_no_entry_region() -> None:
    b0 = elfgen.body_start(64, 1)
    seg = {"type": 1, "flags": PF_RX, "offset": 0, "vaddr": 0, "filesz": b0 + 8, "memsz": b0 + 8}
    m = layout(elfgen.build(etype=3, entry=0, segments=[seg], body=bytes(8)))
    assert m["entry"] == "0x0" and m["entry_region"] is None


def test_headers_carry_mem_via_load() -> None:
    r = by_id(layout(static_exec()))
    assert r["hdr"]["mem"] == {"addr": "0x400000", "size": "0x40"}
    assert r["hdr"]["attrs"]["mem_via"] == "phdr:0"
    assert r["phdr_table"]["mem"]["addr"] == hex(0x400000 + 64)
    assert r["shdr_table"]["mem"] is None  # past every LOAD's file range
    assert "mem_via" not in r["shdr_table"]["attrs"]
    assert r["shdr:1"]["mem"]["addr"] == hex(0x400000 + elfgen.body_start(64, 2))  # sh_addr, not derived


def test_sections_never_derive_mem() -> None:
    b0 = elfgen.body_start(64, 1)
    seg = {"type": 1, "flags": PF_RX, "offset": 0, "vaddr": 0x1000, "filesz": b0 + 8, "memsz": b0 + 8}
    sec = {"name": ".x", "type": 1, "flags": 0, "offset": b0, "size": 8}
    r = by_id(layout(elfgen.build(segments=[seg], sections=[sec], body=bytes(8))))
    assert r["shdr:1"]["mem"] is None


def test_page_slack_mem() -> None:
    b0 = elfgen.body_start(64, 1)

    def build(memsz: int) -> dict[str, dict[str, Any]]:
        seg = {"type": 1, "flags": PF_RX, "offset": 0x1010, "vaddr": 0x401010, "filesz": 0x20, "memsz": memsz}
        data = elfgen.build(segments=[seg], body=bytes(0x1800 - b0), shstrtab=False, null_section=False)
        return by_id(layout(data))

    r = build(0x20)
    assert r["slack:0:head"]["mem"] == {"addr": "0x401000", "size": "0x10"}
    assert r["slack:0:head"]["attrs"]["mem_via"] == "phdr:0"
    assert r["slack:0:tail"]["mem"] == {"addr": "0x401030", "size": hex(0x1800 - 0x1030)}
    r = build(0x100)  # memsz > filesz: the loader zeroes the rest of that page
    assert r["slack:0:head"]["mem"] is not None
    assert r["slack:0:tail"]["mem"] is None


def test_pt_phdr_mismatch_is_an_error_not_a_change() -> None:
    b0 = elfgen.body_start(64, 2)
    load = {"type": 1, "flags": PF_RX, "offset": 0, "vaddr": 0x400000, "filesz": b0 + 8, "memsz": b0 + 8}
    good = {"type": 6, "flags": 4, "offset": 64, "vaddr": 0x400040, "filesz": 112, "memsz": 112}
    m = layout(elfgen.build(segments=[load, good], body=bytes(8)))
    assert m["errors"] == []
    m = layout(elfgen.build(segments=[load, {**good, "vaddr": 0x500040}], body=bytes(8)))
    assert any("PT_PHDR" in e for e in m["errors"])
    assert by_id(m)["phdr_table"]["mem"]["addr"] == "0x400040"


def test_minor_fixes() -> None:
    b0 = elfgen.body_start(64, 1)
    seg = {"type": 1, "flags": PF_RX, "offset": 0, "vaddr": 0x1000, "filesz": b0 + 8, "memsz": b0 + 8}
    # M1: a huge extended section count is clamped to a JS-safe integer
    m = layout(elfgen.build(shoff=64, e_shnum=0, shstrtab=False, null_size=2**64 - 1))
    assert all(x["total"] <= 2**53 - 1 for x in m["limits"])
    # M2: a too-small e_phentsize is not reported as a bad e_phoff
    blob = bytearray(elfgen.build(segments=[seg], body=bytes(8)))
    blob[54:56] = (0).to_bytes(2, "little")
    errs = layout(bytes(blob))["errors"]
    assert errs and not any("e_phoff" in e for e in errs)
    # M3: e_shoff == 0 with e_shnum != 0 is an error, not the ELF header parsed as sections
    blob = bytearray(elfgen.build(segments=[seg], body=bytes(8)))
    blob[40:48] = bytes(8)
    m = layout(bytes(blob))
    assert not any(x["kind"] == "section" for x in m["regions"])
    assert any("e_shoff is 0" in e for e in m["errors"])
    # M4: a lone shdr[0] is a table region, not overlay
    m = layout(elfgen.build(shoff=64, e_shnum=0, shstrtab=False))
    r = by_id(m)
    assert "range:overlay" not in r and r["shdr_table"]["file"] == {"offset": 64, "size": 64}
    # M6: an end address past the address space is reported
    big = {**seg, "vaddr": 0xFFFFFFFFFFFFFFFF, "memsz": 0x10}
    assert any("address space" in e for e in layout(elfgen.build(segments=[big], body=bytes(8)))["errors"])
    # M7: short files
    assert layout(b"\x7fELF")["errors"] == ["truncated ELF header"]
    assert layout(b"\x7fELF\x02")["errors"] == ["truncated ELF header"]


def test_head_slack_never_maps_below_zero() -> None:
    # p_vaddr 0x8 with p_offset 0x1010: head slack starts 0x10 before p_offset, which would be address -0x8
    b0 = elfgen.body_start(64, 1)
    data = elfgen.build(
        segments=[{"type": 1, "flags": PF_RX, "offset": 0x1010, "vaddr": 0x8, "filesz": 0x20, "memsz": 0x20}],
        body=bytes(0x2000 - b0),
        shstrtab=False,
        null_section=False,
    )
    m = layout(data)
    head = by_id(m)["slack:0:head"]
    assert head["mem"] is None
    assert any("below address 0" in e for e in m["errors"])
    assert all(not r["mem"] or not r["mem"]["addr"].startswith("-") for r in m["regions"])


def test_shstrndx_undef_means_no_names_and_no_errors() -> None:
    sec = {"name_off": 1, "type": 1, "offset": 0x100, "size": 4}
    m = layout(elfgen.build(sections=[sec], body=bytes(0x100), shstrndx=0))
    assert [x["name"] for x in m["regions"] if x["kind"] == "section"] == ["", "", ""]
    assert m["errors"] == []
    # extended numbering: shdr[0].sh_size holds the count and sh_offset is 0; names were read from file offset 0
    m = layout(elfgen.build(sections=[sec], body=bytes(0x100), shstrndx=0, e_shnum=0, null_size=3))
    assert [x["name"] for x in m["regions"] if x["kind"] == "section"] == ["", "", ""]
    assert m["errors"] == []


def test_pn_xnum_without_a_usable_count_says_so() -> None:
    b0 = elfgen.body_start(64, 1)
    seg = {"type": 1, "flags": PF_RX, "offset": 0, "vaddr": 0x1000, "filesz": b0 + 8, "memsz": b0 + 8}
    m = layout(elfgen.build(segments=[seg], body=bytes(8), e_phnum=0xFFFF, null_info=0, shstrtab=False))
    assert not any(x["kind"] == "segment" for x in m["regions"])
    assert any("PN_XNUM" in e and "sh_info is 0" in e for e in m["errors"])
    m = layout(elfgen.build(segments=[seg], body=bytes(8), e_phnum=0xFFFF, shstrtab=False, null_section=False))
    assert any("PN_XNUM" in e and "no section header 0" in e for e in m["errors"])
