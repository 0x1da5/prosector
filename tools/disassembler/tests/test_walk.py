from __future__ import annotations

import json
import time
import struct
from pathlib import Path

import pytest
from elfbuild import CODE_OFF, Spec, Sym, build, va

from disassembler import Caps, disassemble
from disassembler._model import hexint

# x86-64, offsets from CODE_OFF:
#  +00 call +20 · +05 test eax,eax · +07 je +0e · +09 jmp +30 · +0e jmp rax (indirect)
#  +10 a data island (16 bytes, never reached) · +20 xor eax,eax; ret · +23 int3 padding
#  +30 jmp +31 (into its own second byte: an overlapping decode) · +32 c0 c3 (not walked)
#  +34 mov rax,rcx; ret (a FUNC symbol nobody calls) · +38 nop; ret (an .init_array pointer)
X86 = (
    bytes.fromhex("e81b000000") + bytes.fromhex("85c0") + bytes.fromhex("7405") + bytes.fromhex("e922000000")
    + bytes.fromhex("ffe0") + b"DATA\xff\xff\xff\xff\x0f\x0b\x0f\x0b\xc4\xc4\xc4\xc4"
    + bytes.fromhex("31c0c3") + b"\xcc" * 13 + bytes.fromhex("ebffc0c3") + bytes.fromhex("4889c8c3")
    + bytes.fromhex("90c3")
)  # fmt: skip


def x86_spec(**kw: object) -> Spec:
    base: dict[str, object] = {
        "code": X86,
        "symbols": [
            Sym("main", va(CODE_OFF)),
            Sym("unused", va(CODE_OFF + 0x34)),
            Sym("table", va(CODE_OFF + 0x10), func=False),
        ],
        "init_array": [va(CODE_OFF + 0x38), 0],
    }
    base.update(kw)
    return Spec(**base)  # type: ignore[arg-type]


def lines(tsv: bytes) -> list[list[str]]:
    return [ln.split("\t") for ln in tsv.decode().splitlines()]


def by_off(tsv: bytes) -> dict[int, list[str]]:
    return {int(p[0], 16): p for p in lines(tsv)}


def test_x86_walk_follows_calls_and_jumps_and_never_decodes_the_data_island() -> None:
    r = disassemble(build(x86_spec()))
    m = r.model
    assert m["schema"] == "disassembler/listing@1" and m["format"] == "elf"
    assert (m["arch"], m["mode"], m["reason"]) == ("x86", "64 little", None)
    got = by_off(r.tsv)
    o = CODE_OFF
    assert sorted(got) == [o, o + 5, o + 7, o + 9, o + 0xE, o + 0x20, o + 0x22, o + 0x30, o + 0x34, o + 0x37, o + 0x38,
                           o + 0x39]  # fmt: skip
    # offset, vaddr, size, bytes, mnemonic, operands, target
    assert got[o] == [f"{o:x}", f"{va(o):x}", "5", "e81b000000", "call", f"0x{va(o + 0x20):x}", f"{va(o + 0x20):x}"]
    assert got[o + 7][4:] == ["je", f"0x{va(o + 0xE):x}", f"{va(o + 0xE):x}"]
    assert got[o + 0xE][4:] == ["jmp", "rax", "-"]
    assert not any(o + 0x10 <= k < o + 0x20 for k in got)  # the data island is never read as code
    assert m["indirect"] == [o + 0xE]
    assert m["conflicts"] == [o + 0x31]  # the jump into its own second byte
    assert m["instructions"] == len(got)


def test_x86_roots_blocks_and_gaps() -> None:
    m = disassemble(build(x86_spec())).model
    o = CODE_OFF
    roots = {(r["offset"], r["kind"], r.get("name")) for r in m["roots"]}
    assert roots == {
        (o, "entry", None), (o, "symbol", "main"), (o, "section", ".text"), (o + 0x34, "symbol", "unused"),
        (o + 0x38, "init", ".init_array[0]"),
    }  # fmt: skip
    assert all(r["vaddr"] == f"0x{va(r['offset']):x}" for r in m["roots"])
    blocks = [(b["offset"], b["size"], b["count"], b["from"]) for b in m["blocks"]]
    assert blocks == [
        (o, 0xE, 4, {"kind": "entry"}),
        (o + 0xE, 2, 1, {"kind": "branch", "offset": o + 7}),  # a path start begins a block
        (o + 0x20, 3, 2, {"kind": "call", "offset": o}),
        (o + 0x30, 2, 1, {"kind": "jump", "offset": o + 9}),
        (o + 0x34, 4, 2, {"kind": "symbol"}),
        (o + 0x38, 2, 2, {"kind": "init"}),
    ]
    end = o + len(X86)
    assert m["gaps"] == [
        {"offset": 0, "size": o},  # the headers the R-X segment maps
        {"offset": o + 0x10, "size": 0x10},
        {"offset": o + 0x23, "size": 0xD},
        {"offset": o + 0x32, "size": 2},
        *([{"offset": o + 0x3A, "size": end - o - 0x3A}] if end > o + 0x3A else []),
    ]
    assert m["executable_bytes"] == end
    assert m["walked_bytes"] == 0x10 + 3 + 2 + 6


def test_same_input_twice_gives_identical_bytes() -> None:
    data = build(x86_spec())
    a, b = disassemble(data), disassemble(data)
    assert json.dumps(a.model, sort_keys=True) == json.dumps(b.model, sort_keys=True)
    assert a.tsv == b.tsv and a.index == b.index


def test_not_elf_and_unknown_machine_and_no_executable_bytes_say_why() -> None:
    m = disassemble(b"MZ\x90\x00" + bytes(100)).model
    assert (m["format"], m["arch"], m["reason"]) == (None, None, "not an ELF file")
    m = disassemble(build(x86_spec(machine=0xF3))).model  # RISC-V: no decoder in this tool
    assert (m["format"], m["arch"], m["reason"]) == ("elf", None, "machine 0xf3 has no decoder")
    m = disassemble(build(x86_spec(exec_segment=False))).model
    assert (m["arch"], m["reason"], m["executable_bytes"], m["blocks"]) == ("x86", "no executable mapped bytes", 0, [])


def test_hostile_symbol_tables_give_errors_never_exceptions() -> None:
    data = build(x86_spec(symtab_offset=10**9, symtab_size=10**12))  # past EOF, a huge count
    m = disassemble(data).model
    assert any("symbol table cut off" in e for e in m["errors"])
    assert m["blocks"]  # the entry is still walked
    m = disassemble(build(x86_spec(symtab_entsize=3))).model
    assert any("smaller than a symbol" in e for e in m["errors"])
    m = disassemble(build(x86_spec(strtab_link=99))).model
    assert any("names no string table" in e for e in m["errors"])
    assert {r.get("name") for r in m["roots"] if r["kind"] == "symbol"} == {None}
    # a symbol and an init pointer past every mapping are not walked, and say so
    m = disassemble(build(x86_spec(symbols=[Sym("far", 0xDEAD0000)], init_array=[0xBEEF0000]))).model
    assert any("2 roots point outside" in e for e in m["errors"])


def test_truncated_file_does_not_raise() -> None:
    data = build(x86_spec())
    for cut in (CODE_OFF + 3, CODE_OFF + 0x31, len(data) // 2, 70):
        disassemble(data[:cut])


def test_caps_end_the_walk_cleanly_and_are_reported() -> None:
    data = build(x86_spec())
    m = disassemble(data, caps=Caps(instructions=3)).model
    assert m["instructions"] == 3 and {"what": "instructions", "shown": 3, "total": None} in m["limits"]
    r = disassemble(data, caps=Caps(listing_bytes=100))
    assert len(r.tsv) <= 100 and any(x["what"] == "listing_bytes" for x in r.model["limits"])
    m = disassemble(data, caps=Caps(roots=2)).model
    assert {"what": "roots", "shown": 2, "total": None} in m["limits"]
    m = disassemble(data, caps=Caps(symbols=1)).model
    assert {"what": "symbols", "shown": 1, "total": 4} in m["limits"]
    m = disassemble(data, caps=Caps(gaps=1)).model
    assert m["gaps"] == [{"offset": 0, "size": CODE_OFF}] and any(x["what"] == "gaps" for x in m["limits"])


def test_index_points_every_1024th_line() -> None:
    code = b"\x90" * 3000 + b"\xc3"
    r = disassemble(build(Spec(code=code)))
    idx = r.index
    assert idx["schema"] == "disassembler/listing-index@1" and idx["every"] == 1024
    assert idx["lines"] == 3001 and idx["bytes"] == len(r.tsv)
    assert [p[1] for p in idx["points"]] == [CODE_OFF, CODE_OFF + 1024, CODE_OFF + 2048]
    for pos, off in idx["points"]:
        assert r.tsv[pos:].split(b"\t", 1)[0] == f"{off:x}".encode()


def _words(fmt: str, ws: list[int]) -> bytes:
    return b"".join(struct.pack(fmt, w) for w in ws)


def test_aarch64_calls_branches_and_returns() -> None:
    # +0 bl +0x10 · +4 b.eq +0xc · +8 br x0 · +c b +0x14 · +10 ret · +14 ret · +18 a word never reached
    code = _words("<I", [0x94000004, 0x54000040, 0xD61F0000, 0x14000002, 0xD65F03C0, 0xD65F03C0, 0xDEADBEEF])
    r = disassemble(build(Spec(code=code, machine=183)))
    got = by_off(r.tsv)
    o = CODE_OFF
    assert r.model["arch"] == "aarch64"
    assert sorted(got) == [o, o + 4, o + 8, o + 0xC, o + 0x10, o + 0x14]
    assert got[o][4] == "bl" and got[o][6] == f"{va(o + 0x10):x}"
    assert r.model["indirect"] == [o + 8]
    assert r.model["gaps"][-1] == {"offset": o + 0x18, "size": 4}


def test_mips_decodes_the_delay_slot_then_stops() -> None:
    o = CODE_OFF
    tgt = va(o + 0x18)
    # +0 jal +18 · +4 nop (slot) · +8 j +18 · +c nop (slot) · +10 two words never reached · +18 jr $ra · +1c nop
    code = _words(">I", [0x0C000000 | (tgt >> 2) & 0x3FFFFFF, 0, 0x08000000 | (tgt >> 2) & 0x3FFFFFF, 0,
                         0xFFFFFFFF, 0xFFFFFFFF, 0x03E00008, 0])  # fmt: skip
    r = disassemble(build(Spec(code=code, machine=8, cls=32, big=True)))
    got = by_off(r.tsv)
    assert r.model["mode"] == "32 big"
    assert sorted(got) == [o, o + 4, o + 8, o + 0xC, o + 0x18, o + 0x1C]
    assert got[o + 8][4] == "j"
    assert {"offset": o + 0x10, "size": 8} in r.model["gaps"]


def test_arm_thumb_entry_bit_decodes_thumb() -> None:
    o = CODE_OFF
    # Thumb: +0 push {lr} · +2 beq +8 · +4 b +a · +6 nop (not walked) · +8 bx lr · +a pop {pc}
    code = _words("<H", [0xB500, 0xD001, 0xE001, 0xBF00, 0x4770, 0xBD00])
    r = disassemble(build(Spec(code=code, machine=40, cls=32, entry=va(o) | 1)))
    got = by_off(r.tsv)
    assert r.model["arch"] == "arm" and r.model["mode"] == "arm little"
    assert r.model["roots"][0]["mode"] == "thumb" and r.model["roots"][0]["vaddr"] == f"0x{va(o):x}"
    assert sorted(got) == [o, o + 2, o + 4, o + 8, o + 0xA]
    assert got[o + 2][4:] == ["beq", f"#0x{va(o + 8):x}", f"{va(o + 8):x}"]
    assert all(b.get("mode") == "thumb" for b in r.model["blocks"])
    assert {"offset": o + 6, "size": 2} in r.model["gaps"]


def test_arm_mode_returns_and_indirect_pc_writes() -> None:
    o = CODE_OFF
    # ARM: +0 bl +c · +4 ldr pc, [pc] (indirect) · +8 word never reached · +c mov r0, r0 · +10 pop {pc}
    code = _words("<I", [0xEB000001, 0xE59FF000, 0xFFFFFFFF, 0xE1A00000, 0xE8BD8000])
    r = disassemble(build(Spec(code=code, machine=40, cls=32)))
    got = by_off(r.tsv)
    assert sorted(got) == [o, o + 4, o + 0xC, o + 0x10]
    assert r.model["indirect"] == [o + 4]


@pytest.mark.parametrize("path", ["/bin/true", "/usr/bin/true"])
def test_a_system_binary_walks_without_errors_and_deterministically(path: str) -> None:
    p = Path(path)
    if not p.is_file():
        pytest.skip(f"{path} not present")
    data = p.read_bytes()
    a, b = disassemble(data), disassemble(data)
    assert a.tsv == b.tsv and a.model == b.model
    if a.model["arch"] is not None:
        assert a.model["instructions"] > 10 and a.model["walked_bytes"] <= a.model["executable_bytes"]


# --- fix round 1 -------------------------------------------------------------------------------------------------


@pytest.mark.slow
def test_hostile_every_instruction_its_own_block_stays_bounded() -> None:
    """`eb 01 cc` x 400,000: each `jmp +1` skips one byte, so every instruction starts a block. The model's lists are
    capped (recorded in limits) and the model stays about 14 MB."""
    r = disassemble(build(Spec(code=b"\xeb\x01\xcc" * 400_000)))
    m = r.model
    assert m["instructions"] == 400_000
    assert len(m["blocks"]) == 100_000
    assert {"what": "blocks", "shown": 100_000, "total": 400_000} in m["limits"]
    assert len(json.dumps(m, sort_keys=True)) < 32 * 1024 * 1024


def test_indirect_and_conflict_lists_are_capped() -> None:
    code = b"\xff\xd0" * 10 + b"\xc3"  # call rax x 10, ret
    m = disassemble(build(Spec(code=code)), caps=Caps(indirect=3)).model
    assert len(m["indirect"]) == 3 and {"what": "indirect", "shown": 3, "total": 10} in m["limits"]
    m = disassemble(build(x86_spec()), caps=Caps(conflicts=0)).model
    assert m["conflicts"] == [] and {"what": "conflicts", "shown": 0, "total": 1} in m["limits"]


def test_the_time_cap_ends_the_walk_and_says_so() -> None:
    m = disassemble(build(x86_spec()), caps=Caps(time_s=0)).model
    assert m["instructions"] == 0 and {"what": "time_s", "shown": 0, "total": None} in m["limits"]


def test_a_block_starts_at_every_path_start() -> None:
    """A target right after the previous instruction (no padding) still starts its own block, with its `from`."""
    m = disassemble(build(x86_spec())).model
    o = CODE_OFF
    starts = {b["offset"]: b["from"] for b in m["blocks"]}
    assert starts[o + 0xE] == {"kind": "branch", "offset": o + 7}  # `jmp rax`, reached by the je, right after a jmp
    assert starts[o + 0x38] == {"kind": "init"}  # right after `unused`'s ret


def test_init_array_slots_read_are_capped() -> None:
    m = disassemble(build(x86_spec(init_array=[0] * 5000)), caps=Caps(roots=10)).model
    assert any(x["what"] == "array_slots" for x in m["limits"])


def _space_model(maps: list[tuple[int, int, int]]) -> dict[str, object]:
    """A layout model with one R-X LOAD per (file offset, vaddr, size)."""
    return {
        "regions": [{"kind": "segment", "id": f"phdr:{i}", "perms": "R-X"} for i in range(len(maps))],
        "mappings": [{"segment": f"phdr:{i}", "file": {"offset": o, "size": n}, "mem": {"addr": f"0x{a:x}"}}
                     for i, (o, a, n) in enumerate(maps)],
    }  # fmt: skip


def test_space_lower_program_header_wins_per_address() -> None:
    """Against a byte-by-byte reference: each vaddr maps through the first mapping (by index) that holds it."""
    import random

    from disassembler.space import Space

    rnd = random.Random(7)
    for _ in range(200):
        maps = [(rnd.randrange(0, 500), rnd.randrange(0, 200), rnd.randrange(0, 60)) for _ in range(rnd.randrange(8))]
        sp = Space(_space_model(maps))
        for v in range(0, 270):
            want = next((o + v - a for o, a, n in maps if n > 0 and a <= v < a + n), None)
            s = sp.find(v)
            assert (None if s is None else s.fstart + v - s.vstart) == want
        assert all(x.vend <= y.vstart for x, y in zip(sp.spans, sp.spans[1:], strict=False))


def test_space_many_overlapping_mappings_build_fast() -> None:
    """1,500 narrow then 1,500 wide R-X LOADs over one range (a crafted header): each wide one is cut against only
    the claimed ranges it touches. This took minutes when every mapping was cut against every span."""
    import time

    from disassembler.space import Space

    n = 1500
    maps = [(10 * i, 0x10000 + 10 * i, 5) for i in range(n)] + [(0, 0x10000, 10 * n)] * n
    t = time.monotonic()
    sp = Space(_space_model(maps))
    assert time.monotonic() - t < 2
    assert len(sp.spans) == 2 * n  # n narrow pieces and the n holes between them, from the first wide mapping
    assert sp.file_ranges() == [(0, 10 * n)]


def test_thumb_it_block_keeps_its_condition_across_decode_chunks() -> None:
    """31 nops, `it eq` at +62 (the end of the first 64-byte chunk), `bxeq lr`, `movs r0, #1`, `bx lr`. Capstone
    keeps IT state only within one call, so the walk never ends a chunk inside an IT block: `bxeq lr` stays a
    conditional return and the path goes on."""
    o = CODE_OFF
    code = bytes.fromhex("00bf") * 31 + bytes.fromhex("08bf 7047 0120 7047")
    r = disassemble(build(Spec(code=code, machine=40, cls=32, entry=va(o) | 1)))
    got = by_off(r.tsv)
    assert got[o + 62][4:6] == ["it", "eq"]
    assert got[o + 64][4] == "bxeq"
    assert got[o + 66][4:6] == ["movs", "r0, #1"] and got[o + 68][4] == "bx"
    assert r.model["gaps"] == [{"offset": 0, "size": o}]


def test_arm_section_root_takes_the_mode_of_a_thumb_root_at_its_address() -> None:
    """`.text` starts with Thumb code (`movs r0, #0; bx lr; nop; bx lr`) named by a Thumb symbol; the entry is a
    Thumb address 4 bytes in. The section root must not decode those bytes as ARM and hide both."""
    o = CODE_OFF
    code = bytes.fromhex("0020 7047 00bf 7047")
    r = disassemble(build(Spec(code=code, machine=40, cls=32, entry=va(o + 4) | 1, symbols=[Sym("f", va(o) | 1)])))
    got = by_off(r.tsv)
    assert [got[k][4] for k in sorted(got)] == ["movs", "bx", "nop", "bx"]
    assert all(x.get("mode") == "thumb" for x in r.model["roots"])
    assert all(b.get("mode") == "thumb" for b in r.model["blocks"])


def test_empty_symbol_table_is_not_cut_off() -> None:
    m = disassemble(build(Spec(code=b"\xc3", symtab_size=0))).model
    assert not any("cut off" in e for e in m["errors"])


def test_an_elf_with_an_unsupported_class_gives_the_layout_reason() -> None:
    data = bytearray(build(x86_spec()))
    data[4] = 3
    assert disassemble(bytes(data)).model["reason"] == "unsupported ELF class"
    assert disassemble(b"\x7fELF\x02").model["reason"] == "truncated ELF header"


def test_sections_past_the_layout_cap_are_a_listing_limit() -> None:
    """7,002 section headers (the layout lists 7,000): the ones past the cap are not read for roots either."""
    e = "<"
    code_off = 64 + 56
    ph = struct.pack(e + "IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, code_off + 1, code_off + 1, 0x1000)
    shoff = code_off + 8
    nsec = 7002
    head = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack(e + "HHIQQQIHHHHHH", 2, 62, 1, 0x400000 + code_off, 64,
                                                            shoff, 0, 64, 56, 1, 64, nsec, 0)  # fmt: skip
    data = head + ph + b"\xc3" + bytes(7) + bytes(64 * nsec)
    m = disassemble(data).model
    assert m["instructions"] == 1
    assert {"what": "sections", "shown": 7000, "total": nsec} in m["limits"]
    assert not any(x["what"] == "sections" for x in disassemble(build(x86_spec())).model["limits"])


def test_layout_numbers_are_ints_or_lowercase_0x_hex() -> None:
    assert [hexint(v) for v in (16, "0x10", "0xff")] == [16, 16, 255]
    assert [hexint(v) for v in ("10", "-0x10", "+0x10", " 0x10", "0x1_0", "0X10", "0x", None, 1.5)] == [None] * 9


def test_a_path_that_starts_where_the_last_ended_reads_on_in_what_was_decoded(monkeypatch: pytest.MonkeyPatch) -> None:
    """`jmp $+2` (EB 00) over and over: every instruction ends its path and queues the next one. The next path reads
    on in the instructions already decoded past the last one's end, so Capstone is not asked for the same bytes once
    an instruction; the listing is the same as decoding each path afresh."""
    from disassembler import _cs

    calls = 0
    run = _cs.Decoder.run

    def counted(self: _cs.Decoder, code: bytes, address: int) -> object:
        nonlocal calls
        calls += 1
        return run(self, code, address)

    monkeypatch.setattr(_cs.Decoder, "run", counted)
    n = 4096
    r = disassemble(build(Spec(code=b"\xeb\x00" * n + b"\xc3")))
    assert r.model["instructions"] == n + 1 and r.model["conflicts"] == []
    got = lines(r.tsv)
    assert [p[4] for p in got] == ["jmp"] * n + ["ret"]
    assert all(int(p[6], 16) == int(p[1], 16) + 2 for p in got[:n])
    assert calls < n // 16  # one call a 64-byte chunk at most, not one an instruction


def test_a_dense_file_stops_at_its_time_budget_and_says_so() -> None:
    """A 4 MiB executable segment of `jmp $+2`: the walk stops at the time budget, well before its instruction cap,
    and says so in `limits`."""
    t = time.monotonic()
    m = disassemble(build(Spec(code=b"\xeb\x00" * (2 << 20))), caps=Caps(time_s=1)).model
    assert time.monotonic() - t < 10
    assert {"what": "time_s", "shown": 1, "total": None} in m["limits"]
    assert 0 < m["instructions"] < 2_000_000


def test_a_declared_symbol_count_past_2_53_is_clamped() -> None:
    """A symbol table whose declared size is 2^64-1 declares more symbols than a JSON reader in JavaScript keeps
    exact: the total in `limits` is clamped to 2^53-1 (as format-inspector clamps its own) and an error says so."""
    m = disassemble(build(x86_spec(symtab_size=2**64 - 1))).model
    assert [x["total"] for x in m["limits"] if x["what"] == "symbols"] == [2**53 - 1]
    assert all(x["total"] is None or x["total"] <= 2**53 - 1 for x in m["limits"])
    assert any("symbols" in e and "2^53-1" in e and "clamped" in e for e in m["errors"])
