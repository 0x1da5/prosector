// The recipe both real-page specs use: a small ELF built with struct (the format inspector's test helper).
// Run as `python -I -c ELF <format-inspector tests dir> <output path>`.
// one R-X LOAD over the headers and .text (xor eax, eax; ret), the entry at .text
export const ELF = `
import sys
sys.path.insert(0, sys.argv[1])
from elfgen import body_start, build
b0 = body_start(64, 1)
text = bytes.fromhex("31c0c3") + bytes(0x100 - 3)
seg = dict(type=1, flags=5, offset=0, vaddr=0x400000, filesz=b0 + 0x100, memsz=b0 + 0x100)
sec = dict(name=".text", type=1, flags=6, addr=0x400000 + b0, offset=b0, size=0x100)
open(sys.argv[2], "wb").write(build(entry=0x400000 + b0, segments=[seg], sections=[sec], body=text))
`
