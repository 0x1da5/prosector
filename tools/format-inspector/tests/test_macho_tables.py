"""Mach-O imports and exports: each test names the Apple header its rule comes from (P18): loader.h (struct
dylib_command, struct symtab_command, struct dysymtab_command, the export-trie comment of struct dyld_info_command,
LC_DYLD_EXPORTS_TRIE, EXPORT_SYMBOL_FLAGS_*), nlist.h (N_STAB, N_TYPE, N_EXT, N_UNDF, N_WEAK_REF,
GET_LIBRARY_ORDINAL and the special ordinals)."""

from __future__ import annotations

import time
from typing import Any

import machogen as mg
import pytest
from format_inspector import layout, macho
from format_inspector.pe import Budget
from test_macho import has, valid

G64, G32 = mg.G(), mg.G(bits=32)
LE = 0x4000  # __LINKEDIT's file offset in mg.minimal()
UNDEF = mg.N_UNDF | mg.N_EXT


def entry(name: str | None, weak: bool = False) -> dict[str, Any]:
    return {"name": name, "ordinal": None, "hint": None, "weak": weak}


def lib(dll: str, kind: str, *entries: dict[str, Any]) -> dict[str, Any]:
    return {"dll": dll, "kind": kind, "iat": None, "entries": list(entries)}


def with_symbols(
    g: mg.G, syms: list[tuple[str, int, int]], dylibs: list[bytes] | None = None, *, dysym: dict[str, int] | None = None,
    nsyms: int | None = None, strsize: int | None = None, **kw: Any,
) -> dict[str, Any]:  # fmt: skip
    """A file whose symbol table holds `syms` (name, n_type, n_desc) at __LINKEDIT, its string table after it."""
    strs, idx = mg.strtab([s[0] for s in syms])
    table = b"".join(g.nlist(i, t, 0, d) for i, (_, t, d) in zip(idx, syms, strict=True))
    stroff = LE + len(table)
    cmds = [*(dylibs or []), g.symtab(LE, len(syms) if nsyms is None else nsyms, stroff,
                                       len(strs) if strsize is None else strsize)]  # fmt: skip
    if dysym is not None:
        cmds.append(g.dysymtab(**dysym))
    return valid(layout(mg.with_linkedit(g, cmds, table + strs, **kw)))


def with_trie(blob: bytes, g: mg.G = G64, *, via_info: bool = False, **kw: Any) -> dict[str, Any]:
    """A file whose export trie, `blob`, is at __LINKEDIT, named by LC_DYLD_EXPORTS_TRIE (or dyld_info's export_off)."""
    cmd = g.dyld_info(export_off=LE, export_size=len(blob)) if via_info else g.linkedit(mg.LC_DYLD_EXPORTS_TRIE, LE,
                                                                                           len(blob))  # fmt: skip
    return valid(layout(mg.with_linkedit(g, [cmd], blob, **kw)))


def export(name: str, rva: int, forwarder: str | None = None, **more: Any) -> dict[str, Any]:
    return {"ordinal": None, "name": name, "rva": hex(rva), "forwarder": forwarder, **more}


# --- imports ------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("g", [G64, G32], ids=["64", "32"])
def test_imports_by_library_ordinal(g: mg.G) -> None:
    """[loader.h struct dylib_command] (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, the name an lc_str); [nlist.h] under
    MH_TWOLEVEL "the library ordinal recorded references the libraries listed in the Mach-O's LC_LOAD_DYLIB,
    LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB, and LC_LAZY_LOAD_DYLIB ... in the order they appear",
    "start from 1", GET_LIBRARY_ORDINAL(n_desc); undefined external = N_UNDF with N_EXT, N_STAB entries are not;
    N_WEAK_REF; [loader.h struct symtab_command]."""
    dylibs = [g.dylib("/usr/lib/libA.dylib"), g.dylib("/usr/lib/libB.dylib"),
              g.dylib("/usr/lib/libW.dylib", mg.LC_LOAD_WEAK_DYLIB)]  # fmt: skip
    syms = [
        ("_b1", UNDEF, mg.ordinal_desc(2)),
        ("_a1", UNDEF, mg.ordinal_desc(1)),
        ("_w1", UNDEF, mg.ordinal_desc(3, mg.N_WEAK_REF)),
        ("_debug", 0x20 | mg.N_EXT, mg.ordinal_desc(1)),  # N_STAB bits: a debugging entry
        ("_def", mg.N_SECT | mg.N_EXT, 0),  # defined
        ("_local", mg.N_UNDF, mg.ordinal_desc(1)),  # not external
        ("_a2", UNDEF, mg.ordinal_desc(1)),
    ]
    m = with_symbols(g, syms, dylibs)
    assert m["errors"] == [] and m["limits"] == []
    assert m["imports"] == [
        lib("/usr/lib/libA.dylib", "import", entry("_a1"), entry("_a2")),
        lib("/usr/lib/libB.dylib", "import", entry("_b1")),
        lib("/usr/lib/libW.dylib", "weak", entry("_w1", True)),
    ]


def test_library_kinds_in_command_order() -> None:
    """[loader.h LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB]: each a dylib_command; [nlist.h]
    ordinals count all five kinds in the order they appear."""
    g = G64
    dylibs = [g.dylib("r", mg.LC_REEXPORT_DYLIB), g.dylib("l", mg.LC_LAZY_LOAD_DYLIB),
              g.dylib("u", mg.LC_LOAD_UPWARD_DYLIB)]  # fmt: skip
    m = with_symbols(g, [("_u", UNDEF, mg.ordinal_desc(3)), ("_r", UNDEF, mg.ordinal_desc(1))], dylibs)
    assert m["imports"] == [lib("r", "reexport", entry("_r")), lib("l", "lazy"), lib("u", "upward", entry("_u"))]


def test_special_ordinals() -> None:
    """[nlist.h SELF_LIBRARY_ORDINAL 0x0, DYNAMIC_LOOKUP_ORDINAL 0xfe, EXECUTABLE_ORDINAL 0xff]; an ordinal past
    the libraries listed names none (an error)."""
    syms = [("_s", UNDEF, mg.ordinal_desc(0)), ("_d", UNDEF, mg.ordinal_desc(0xFE)),
            ("_e", UNDEF, mg.ordinal_desc(0xFF)), ("_x", UNDEF, mg.ordinal_desc(5)), ("_s2", UNDEF, 0)]  # fmt: skip
    m = with_symbols(G64, syms, [G64.dylib("a")])
    assert m["imports"] == [
        lib("a", "import"),
        lib("(self)", "import", entry("_s"), entry("_s2")),
        lib("(dynamic lookup)", "import", entry("_d")),
        lib("(executable)", "import", entry("_e")),
        lib("(ordinal 5)", "import", entry("_x")),
    ]
    assert has(m, "_x", "library ordinal 5", "1 librar")


def test_ordinal_0xfe_is_a_library_when_there_are_254() -> None:
    """[nlist.h DYNAMIC_LOOKUP_ORDINAL]: "it is legal for existing binaries ... to have 0xfe (254) dynamic libraries.
    In this case the ordinal value 0xfe (254) must be treated as a library ordinal"."""
    strs, idx = mg.strtab(["_f"])
    table = G64.nlist(idx[0], UNDEF, 0, mg.ordinal_desc(0xFE))
    cmds = [*(G64.dylib(f"l{i}") for i in range(254)), G64.symtab(0x3000, 1, 0x3000 + len(table), len(strs))]
    m = valid(layout(G64.file(cmds, extra=[(0x3000, table + strs)])))
    assert m["imports"][253] == lib("l253", "import", entry("_f")) and len(m["imports"]) == 254
    # [nlist.h MAX_LIBRARY_ORDINAL 0xfd, EXECUTABLE_ORDINAL 0xff]: 0xff names the executable however many libraries
    strs, idx = mg.strtab(["_e"])
    table = G64.nlist(idx[0], UNDEF, 0, mg.ordinal_desc(0xFF))
    cmds = [*(G64.dylib(f"l{i}") for i in range(256)), G64.symtab(0x3000, 1, 0x3000 + len(table), len(strs))]
    m = valid(layout(G64.file(cmds, extra=[(0x3000, table + strs)])))
    assert m["imports"][256] == lib("(executable)", "import", entry("_e")) and m["imports"][254]["entries"] == []


def test_flat_namespace() -> None:
    """[nlist.h]: the library ordinal is recorded "for images created by the static link editor with the
    -twolevel_namespace option ... marked with MH_TWOLEVEL"; without it every undefined symbol is one (flat) list."""
    m = with_symbols(G64, [("_f", UNDEF, mg.ordinal_desc(1)), ("_g", UNDEF, mg.ordinal_desc(9))], [G64.dylib("a")],
                     flags=mg.MH_DYLDLINK)  # fmt: skip
    assert m["errors"] == []
    assert m["imports"] == [lib("a", "import"), lib("(flat)", "import", entry("_f"), entry("_g"))]


def test_dysymtab_undefined_range() -> None:
    """[loader.h struct dysymtab_command]: iundefsym / nundefsym, "the undefined symbols"; a range past nsyms is an
    error and cut."""
    syms = [("_a", UNDEF, mg.ordinal_desc(1)), ("_b", UNDEF, mg.ordinal_desc(1)), ("_c", UNDEF, mg.ordinal_desc(1))]
    m = with_symbols(G64, syms, [G64.dylib("a")], dysym={"iundefsym": 1, "nundefsym": 1})
    assert m["imports"] == [lib("a", "import", entry("_b"))]
    m = with_symbols(G64, syms, [G64.dylib("a")], dysym={"iundefsym": 2, "nundefsym": 5})
    assert m["imports"] == [lib("a", "import", entry("_c"))]
    assert has(m, "iundefsym", "nsyms")


def test_symbol_string_index_past_strtab() -> None:
    """[nlist.h struct nlist] n_strx "index into the string table"; [loader.h struct symtab_command] strsize: an
    index at or past it names nothing (an error, name null); n_strx 0 is the "" name [nlist.h]."""
    m = with_symbols(G64, [("_f", UNDEF, mg.ordinal_desc(1))], [G64.dylib("a")], strsize=1)
    assert m["imports"] == [lib("a", "import", entry(None))]
    assert has(m, "symbol 0", "string index 0x1", "string table")


def test_symbols_past_the_file_and_no_symtab() -> None:
    """[loader.h struct symtab_command]: nsyms entries at symoff; those past the end of the file are not read."""
    m = with_symbols(G64, [("_f", UNDEF, mg.ordinal_desc(1))], [G64.dylib("a")], nsyms=1_000_000)
    assert m["imports"][0]["entries"][0] == entry("_f")
    assert has(m, "symbols", "end of the file")
    m = valid(layout(mg.minimal(more=[G64.dylib("a")])))
    assert m["imports"] == [lib("a", "import")] and m["exports"] == []


def test_bad_dylib_name() -> None:
    """[loader.h union lc_str]: the name's offset is from the start of the command, inside cmdsize."""
    bad = G64.cmd(mg.LC_LOAD_DYLIB, G64.pack("IIII", 0x400, 0, 0, 0))
    m = valid(layout(mg.minimal(more=[bad])))
    assert m["imports"] == [lib("", "import")] and has(m, "LC_LOAD_DYLIB", "name offset")


def test_import_caps() -> None:
    """Caps: 20,000 import entries in all, recorded in `limits` with the total."""
    syms = [(f"_{i}", UNDEF, mg.ordinal_desc(1)) for i in range(20_005)]
    m = with_symbols(G64, syms, [G64.dylib("a")])
    assert len(m["imports"][0]["entries"]) == 20_000
    assert {"what": "import_entries", "shown": 20_000, "total": 20_005} in m["limits"]


# --- exports ------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("via_info", [False, True], ids=["exports_trie", "dyld_info"])
def test_trie_with_shared_prefixes(via_info: bool) -> None:
    """[loader.h struct dyld_info_command] the export trie: "The first node sequentially is the start node"; a node's
    uleb128 exported-info size, the info (flags, then the "offset ... from the mach_header"), the edge count, each
    edge a NUL-ended label and the uleb128 node offset (from the start of the export area, design Ruling 9);
    [loader.h LC_DYLD_EXPORTS_TRIE] (linkedit_data_command) or dyld_info's export_off/export_size."""
    blob = mg.trie({"_main": mg.regular(0xF00), "_mainx": mg.regular(0xF04), "_maid": mg.regular(0xF08),
                    "__mh_execute_header": mg.regular(0)})  # fmt: skip
    m = with_trie(blob, via_info=via_info)
    assert m["errors"] == [] and m["limits"] == []
    assert sorted(m["exports"], key=lambda e: e["name"]) == [
        export("__mh_execute_header", 0), export("_maid", 0xF08), export("_main", 0xF00), export("_mainx", 0xF04),
    ]  # fmt: skip


def test_trie_kinds_reexport_and_resolver() -> None:
    """[loader.h EXPORT_SYMBOL_FLAGS_REEXPORT]: a uleb128 library ordinal and a NUL-ended name, "If the string is zero
    length, then the symbol is re-export from the specified dylib with the same name"; [loader.h
    EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER]: "two uleb128s: the stub offset and the resolver offset";
    [loader.h EXPORT_SYMBOL_FLAGS_KIND_THREAD_LOCAL, EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE]."""
    blob = mg.trie({"_r1": mg.reexport(2, "_other"), "_r2": mg.reexport(1), "_s": mg.stub_resolver(0x10, 0x20),
                    "_t": mg.regular(0x30, mg.EXPORT_THREAD_LOCAL), "_a": mg.regular(0x1234, mg.EXPORT_ABSOLUTE),
                    "_w": mg.regular(0x40, mg.EXPORT_WEAK_DEFINITION)})  # fmt: skip
    m = with_trie(blob)
    assert m["errors"] == []
    assert sorted(m["exports"], key=lambda e: e["name"]) == [
        export("_a", 0x1234, kind="absolute"), export("_r1", 0, "2:_other"), export("_r2", 0, "1:_r2"),
        export("_s", 0x10, resolver="0x20"), export("_t", 0x30, kind="thread_local"), export("_w", 0x40),
    ]  # fmt: skip


def test_reexport_name_longer_than_256_bytes_is_cut_with_an_error() -> None:
    """[loader.h EXPORT_SYMBOL_FLAGS_REEXPORT]: the re-export's "zero terminated UTF8 string" is read up to 256 bytes,
    as every other name; a longer one is cut and an error says so."""
    m = with_trie(mg.trie({"_r": mg.reexport(1, "y" * 300)}))
    assert m["exports"] == [export("_r", 0, "1:" + "y" * 256)]
    assert has(m, "export trie", "re-export name is longer than 256 bytes; cut")
    assert with_trie(mg.trie({"_r": mg.reexport(1, "y" * 256)}))["errors"] == []


def test_mh_object_has_no_exports() -> None:
    """[loader.h MH_OBJECT]: the header is "not part of the segment", so there is no header address to count from."""
    blob = mg.trie({"_f": mg.regular(1)})
    m = with_trie(blob, filetype=mg.MH_OBJECT)
    assert m["exports"] == []


def test_trie_hostile() -> None:
    """[loader.h struct dyld_info_command] the export trie, crafted (Review Focus 4): a cycle, a child offset past the
    trie, a 20-byte uleb128, a node of 255 edges, a 10,000-deep chain: errors, each node offset walked once, no
    exception and no hang."""
    # a cycle: the start node's edge points back to the start node
    m = with_trie(mg.node(None, [(b"_a", 0)]))
    assert m["exports"] == [] and has(m, "export trie", "0x0", "already")
    # a child offset past the trie
    m = with_trie(mg.node(None, [(b"_a", 0x999)]))
    assert has(m, "export trie", "0x999", "past")
    # a uleb128 of 20 bytes (the terminal size)
    m = with_trie(b"\x80" * 19 + b"\x01" + b"\x00")
    assert has(m, "export trie", "uleb128", "64 bits")
    # a node of 255 edges (2-byte labels, 2-byte uleb128 offsets), each to its own terminal node
    kids = [mg.node(mg.regular(i), []) for i in range(255)]
    offs, at = [], 2 + 255 * 5
    for k in kids:
        offs.append(at)
        at += len(k)
    root = mg.node(None, [(bytes([0x41 + i % 26, 0x30 + i // 26]), o) for i, o in enumerate(offs)])
    assert len(root) == 2 + 255 * 5
    m = with_trie(root + b"".join(kids))
    assert m["errors"] == [] and len(m["exports"]) == 255
    # a 10,000-deep chain, one character an edge: walked without recursion, the name cut at 256 bytes
    t = time.monotonic()
    m = with_trie(chain(10_000))
    assert time.monotonic() - t < 10
    assert m["exports"] == [export("b" * 256, 7)] and has(m, "longer than 256")


def chain(depth: int) -> bytes:
    """`depth` nodes of one edge "b" each (7 bytes: no info, 1 edge, "b", NUL, a 3-byte uleb128 offset), then a
    terminal node at offset 7 * depth."""
    parts = []
    for i in range(depth):
        o = 7 * (i + 1)
        parts.append(b"\x00\x01b\x00" + bytes([o & 0x7F | 0x80, (o >> 7) & 0x7F | 0x80, o >> 14]))
    return b"".join(parts) + mg.node(mg.regular(7), [])


def test_trie_overlapping_nodes_are_read_once() -> None:
    """[loader.h] "The export area is a stream of nodes": a node offset inside bytes another node took is an error,
    not walked, so a crafted trie costs at most its size in reading."""
    # the start node's two edges: one to a node, one into the middle of that node's label
    child = mg.node(None, [(b"x" * 40, 0)])
    start_len = len(mg.node(None, [(b"a", 0x10), (b"b", 0x10)]))
    m = with_trie(mg.node(None, [(b"a", start_len), (b"b", start_len + 5)]) + child)
    assert has(m, "export trie") and m["exports"] == []


def test_trie_node_cap() -> None:
    """Cap: 200,000 trie nodes walked, recorded in `limits`."""
    m = with_trie(chain(200_005))
    assert any(x["what"] == "export_trie_nodes" and x["shown"] == 200_000 for x in m["limits"])


def test_export_cap() -> None:
    """Cap: 20,000 exports, recorded in `limits` with the total."""
    blob = mg.trie({f"_{i:05d}": mg.regular(i) for i in range(20_003)})
    m = with_trie(blob)
    assert len(m["exports"]) == 20_000
    assert {"what": "exports", "shown": 20_000, "total": 20_003} in m["limits"]


def test_budget_is_shared() -> None:
    """The table text is one budget (pe.Budget), shared by imports, exports and the members of a universal file:
    a cut is recorded as `table_text` in `limits`."""
    syms = [("_" + "i" * 100, UNDEF, mg.ordinal_desc(1))] * 3
    strs, idx = mg.strtab([s[0] for s in syms])
    table = b"".join(G64.nlist(i, t, 0, d) for i, (_, t, d) in zip(idx, syms, strict=True))
    blob = mg.trie({"_" + "e" * 100: mg.regular(1), "_" + "f" * 100: mg.regular(2)})
    cmds = [G64.dylib("a"), G64.symtab(LE, 3, LE + len(table), len(strs)),
            G64.linkedit(mg.LC_DYLD_EXPORTS_TRIE, LE + 0x800, len(blob))]  # fmt: skip
    data = bytearray(mg.with_linkedit(G64, cmds, table + strs))
    data.extend(bytes(LE + 0x800 + len(blob) - len(data)))
    data[LE + 0x800 :] = blob
    budget = Budget(1 + 3 * 101 + 2 * 101)  # the first model whole, nothing left
    first = valid(macho.layout_thin(bytes(data), budget))
    assert first["limits"] == [] and len(first["exports"]) == 2
    second = valid(macho.layout_thin(bytes(data), budget))
    assert second["imports"] == [] and second["exports"] == []
    assert {"what": "table_text", "shown": 0, "total": 3} in second["limits"]
    assert {"what": "table_text", "shown": 0, "total": 2} in second["limits"]


def uleb3(o: int) -> bytes:
    """A uleb128 padded to 3 bytes (offsets below 2**21)."""
    return bytes([o & 0x7F | 0x80, (o >> 7) & 0x7F | 0x80, o >> 14])


def fan(targets: list[int]) -> bytes:
    """A start node of 255 edges to 255 nodes of 255 edges each (1-byte labels, 3-byte offsets), the second level
    pointing at `targets` (65,025 of them)."""
    size = 2 + 255 * 5
    root = b"\x00\xff" + b"".join(b"a\x00" + uleb3(size * (i + 1)) for i in range(255))
    mids = [b"\x00\xff" + b"".join(b"b\x00" + uleb3(targets[i * 255 + j]) for j in range(255)) for i in range(255)]
    return root + b"".join(mids)


def test_trie_costs_about_its_size() -> None:
    """[loader.h] "The export area is a stream of nodes", crafted: 65,025 node offsets inside one 1 MiB label with no
    NUL until its end would cost 65,025 scans of it; each byte is read for one node only, so the walk is quick, and
    the trie's errors are listed up to the cap, the rest counted."""
    start = 256 * (2 + 255 * 5)
    blob = fan([start + 2 + i for i in range(255 * 255)]) + b"\x00\x01" + b"x" * (1 << 20) + b"\x00\x00"
    t = time.monotonic()
    m = with_trie(blob)
    assert time.monotonic() - t < 10
    assert m["exports"] == [] and has(m, "export trie", "more errors not listed")
    # edges past the trie: one error each, listed up to the cap
    m = with_trie(fan([0x1FFFFF] * (255 * 255)))
    assert has(m, "past the trie") and has(m, "more errors not listed") and len(m["errors"]) <= 201


def test_common_symbols_are_not_imports() -> None:
    """[nlist.h]: "Common symbols are represented by undefined (N_UNDF) external (N_EXT) types who's values (n_value)
    are non-zero", n_desc holding GET_COMM_ALIGN, not a library ordinal (Ruling U)."""
    g = G64
    strs, idx = mg.strtab(["_c", "_f"])
    table = g.nlist(idx[0], UNDEF, 0, 3 << 8, 64) + g.nlist(idx[1], UNDEF, 0, mg.ordinal_desc(1))
    cmds = [g.dylib("a"), g.symtab(LE, 2, LE + len(table), len(strs))]
    m = valid(layout(mg.with_linkedit(g, cmds, table + strs)))
    assert m["imports"] == [lib("a", "import", entry("_f"))]
    assert not has(m, "names no library")


def test_trie_node_too_big_keeps_its_siblings() -> None:
    """[loader.h] the export trie: a node whose exported-info size passes the end of the trie is an error for that
    node only; the bytes after its size stay free, so a sibling node there is still read."""
    start = len(mg.node(None, [(b"a", 0x10), (b"b", 0x10)]))
    bad = mg.uleb(0x7000) + b"\x00"
    good = mg.node(mg.regular(0x20), [])
    m = with_trie(mg.node(None, [(b"a", start), (b"b", start + len(bad))]) + bad + good)
    assert m["exports"] == [export("b", 0x20)]
    assert m["errors"] == [f"export trie: node 0x{start:x}: exported info of 0x7000 bytes passes the end of the trie"]
