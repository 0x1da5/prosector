// The recipe the real-page specs use for PE files: built with struct by the format inspector's test helper (pegen.py).
// Run as `python -I -c PE <format-inspector tests dir> <output path> <small | dense | hostile>`.
// small: a DLL with .text (the entry), .idata (two DLLs, one entry by ordinal), .edata (three exports, one a forwarder,
// one without a name); dense: 3,000 sections and 20,000 exports; hostile: markup and U+202E in the names.
export const PE = `
import sys
sys.path.insert(0, sys.argv[1])
import pegen
kind = sys.argv[3]
nsec = 3000 if kind == "dense" else 3
v0 = pegen.align(pegen.align(0x188 + 40 * nsec, 0x200), 0x1000)  # the first section's RVA, past the headers
evil = "<b>\\u202e".encode()
dll = b"KERNEL32.dll" if kind != "hostile" else evil + b".dll"
imp = pegen.import_blob(v0 + 0x1000, [(dll, [b"ExitProcess", 7]), (b"user32.dll", [b"MessageBoxW"])])
n = 20000 if kind == "dense" else 3
if kind == "dense":
    names = [(b"fn_%05d" % i, i) for i in range(n)]
    eat = [v0 + i for i in range(n)]
else:
    first = evil + b"fn" if kind == "hostile" else b"DllMain"
    names = [(first, 0), (b"Forwarded", 1)]
    eat = [v0, b"OTHER.Target\\0", v0 + 1]
exp = pegen.export_blob(v0 + 0x2000, 1, eat, names)
secs = [
    {"name": b".text" if kind != "hostile" else evil + b".t", "data": b"\\x31\\xc0\\xc3", "chars": pegen.TEXT},
    {"name": b".idata", "data": imp, "chars": pegen.RDATA},
    {"name": b".edata", "data": exp, "chars": pegen.RDATA},
]
if kind == "dense":
    secs += [{"name": b".s%d" % i, "data": b"\\0", "chars": pegen.DATA} for i in range(nsec - 3)]
data = pegen.build(sections=secs, dirs={0: (v0 + 0x2000, len(exp)), 1: (v0 + 0x1000, len(imp))}, entry=v0,
                   characteristics=0x2022, subsystem=2)
open(sys.argv[2], "wb").write(data)
`
