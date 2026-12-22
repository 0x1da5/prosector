// The recipe the real-page specs use for Mach-O and universal files: built with struct by the format inspector's test
// helper (machogen.py). Run as `python -I -c MACHO <format-inspector tests dir> <output path> <kind>`.
// A thin member: __PAGEZERO; __TEXT (__text at 0x3f00 holding a few instructions, __cstring at 0x3f80 holding
// `hello from <machine>`); __DATA (__data, and __bss as zero fill); __LINKEDIT (symbol and string tables, an export
// trie); libSystem (two imports), a weak library (one), a flat lookup (one); exports regular, re-exported, thread
// local and stub-and-resolver. Kinds: thin (arm64), thin-noentry (thin with no LC_MAIN), thin-x86_64, fat (x86_64 then arm64, members at 0x4000 and
// 0xc000), fat-long (its x86_64 member holds 12,031 instructions: past the page's 10,000, the arm64 member's listing is
// not in the page), fat2 (a member that is not Mach-O, then arm64), fat3 (one not Mach-O, then x86_64 and arm64), hostile (17 members: x86_64, one not Mach-O, one
// with markup and U+202E in a section, a segment, a library and an export name, then 14 arm64).
export const SLICE_AT = (i: number) => 0x4000 + 0x8000 * i
export const MACHO = `
import sys
sys.path.insert(0, sys.argv[1])
import machogen as mg
kind = sys.argv[3]
evil = "<b>\\u202e"
B, TEXT, CSTR, LE = mg.TEXT_ADDR, 0x3F00, 0x3F80, 0x5000
CODE = {"x86_64": (mg.CPU_X86_64, 3, b"\\x31\\xc0\\xc3\\x90"), "arm64": (mg.CPU_ARM64, 0, b"\\xc0\\x03\\x5f\\xd6")}

def thin(machine, hostile=False, long=False, main=True):
    g = mg.G()
    cpu, sub, code = CODE[machine]
    at, size = (0x1000, 0x2F00) if long else (TEXT, 0x80)
    if long:
        code = b"\\x90" * (size - 1) + b"\\xc3"
    name = (lambda s: evil if hostile else s)
    strs, idx = mg.strtab(["_printf", "_exit", "_maybe", "_late"])
    syms = b"".join(g.nlist(i, mg.N_UNDF | mg.N_EXT, 0, d) for i, d in zip(idx, [
        mg.ordinal_desc(1), mg.ordinal_desc(1), mg.ordinal_desc(2, mg.N_WEAK_REF), mg.ordinal_desc(0xFE)]))
    trie = mg.trie({
        "__mh_execute_header": mg.regular(0),
        "_" + name("main"): mg.regular(TEXT),
        "_tls": mg.regular(0x4000, mg.EXPORT_THREAD_LOCAL),
        "_again": mg.reexport(1, "_elsewhere"),
        "_pick": mg.stub_resolver(TEXT + 0x10, TEXT + 0x20),
    })
    stroff, trieoff = LE + len(syms), LE + 0x180
    cmds = [
        g.seg("__PAGEZERO", 0, B, 0, 0, maxprot=0, initprot=0),
        g.seg("__TEXT", B, 0x4000, 0, 0x4000, maxprot=5, initprot=5, sections=[
            g.sect(name("__text"), "__TEXT", B + at, size, at, mg.S_ATTR_PURE_INSTRUCTIONS | mg.S_ATTR_SOME_INSTRUCTIONS, 4),
            g.sect("__cstring", "__TEXT", B + CSTR, 0x40, CSTR, 0x2, 0),
        ]),
        g.seg(name("__DATA"), B + 0x4000, 0x2000, 0x4000, 0x1000, maxprot=3, initprot=3, sections=[
            g.sect("__data", "__DATA", B + 0x4000, 0x100, 0x4000, 0, 3),
            g.sect("__bss", "__DATA", B + 0x5000, 0x800, 0, mg.S_ZEROFILL, 3),
        ]),
        g.seg("__LINKEDIT", B + 0x6000, 0x800, LE, 0x800, maxprot=1, initprot=1),
        g.dylib(f"/usr/lib/{evil}.dylib" if hostile else "/usr/lib/libSystem.B.dylib"),
        g.dylib("/usr/lib/libmaybe.dylib", mg.LC_LOAD_WEAK_DYLIB),
        g.symtab(LE, 4, stroff, len(strs)),
        g.linkedit(mg.LC_DYLD_EXPORTS_TRIE, trieoff, len(trie)),
    ] + ([g.main(TEXT)] if main else [])
    cstr = f"hello from {machine}\\0".encode()
    return g.file(cmds, cputype=cpu, cpusubtype=sub, size=LE + 0x800,
                  extra=[(at, code), (CSTR, cstr), (LE, syms), (stroff, strs), (trieoff, trie)])

if kind == "thin":
    data = thin("arm64")
elif kind == "thin-noentry":
    data = thin("arm64", main=False)
elif kind == "thin-x86_64":
    data = thin("x86_64")
elif kind == "fat":
    data = mg.universal([thin("x86_64"), thin("arm64")], align=14)
elif kind == "fat-long":
    data = mg.universal([thin("x86_64", long=True), thin("arm64")], align=14)
elif kind == "fat3":
    data = mg.universal([b"\\0" * 0x100, thin("x86_64"), thin("arm64")], align=14)
elif kind == "fat2":
    data = mg.universal([b"\\0" * 0x100, thin("arm64")], align=14)
else:  # hostile: 17 members, the third with hostile names, the second not a Mach-O file
    data = mg.universal([thin("x86_64"), b"\\0" * 0x100, thin("arm64", True)] + [thin("arm64")] * 14, align=14)
open(sys.argv[2], "wb").write(data)
`
