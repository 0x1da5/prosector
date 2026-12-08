# disassembler

Decodes the instructions of an ELF file that a deterministic walk reaches, with
[Capstone](https://www.capstone-engine.org/) (5.0.9). Bytes in, a versioned JSON model plus an instruction listing
out. It uses `format_inspector` (the sibling tool) for the file's layout.

**It never executes, emulates or loads its input.** Every header read is bounds-checked; hostile tables produce
`errors[]` and `limits[]` entries in the model, never an exception.

## Use

```
python -m disassembler listing <path> [--tsv listing.tsv] [--idx listing.idx] [--time-budget S]
```

prints the model as JSON (sorted keys, no indent) on stdout and writes the listing and its index to the files named. Exit 2, with a
message on stderr, when the path cannot be read or is not a regular file (a directory, a FIFO, a device), or when an
output file cannot be written or names the input file; file names in messages are escaped. `S` is a finite number of
seconds above 0.

```python
from disassembler import Caps, disassemble

r = disassemble(open("a.out", "rb").read())  # or disassemble(data, layout_model, Caps(time_s=60))
r.model, r.tsv, r.index
```

## What it decodes

- **Architectures** (ELF `e_machine`): x86 (EM_386), x86-64 (EM_X86_64), ARM (EM_ARM; Thumb where a root's address
  has bit 0 set; BE8 code is little-endian), AArch64 (EM_AARCH64), MIPS32/64 (EM_MIPS, endian from the header),
  PowerPC 32/64 (EM_PPC, EM_PPC64), SPARC (EM_SPARC, EM_SPARCV9). Any other machine: `arch: null` and a `reason`.
- **Executable bytes:** the file-backed part of every PT_LOAD with the X flag. Where two such mappings claim one
  address the one with the lower program-header index wins. A relocatable file (ET_REL: `.o`, `.ko`) has, as a rule,
  no PT_LOAD, so nothing in it is walked (`reason`: `no executable mapped bytes`); its e_entry is never a root.
- **Walk roots** (`roots[]`, `kind`): `entry` (e_entry), `symbol` (FUNC symbols with a nonzero value in `.symtab` and `.dynsym`; the
  name, at most 256 bytes), `init` / `fini` / `preinit` (nonzero pointers in `.init_array`, `.fini_array`,
  `.preinit_array`; a slot left zero for a relocation is not a root), `section` (the start of `.init`, `.fini`,
  `.plt`, `.text` when executable; on ARM it is walked in the mode of another root at the same address, else as ARM). A walk root outside the executable bytes is not walked; `errors[]` counts them. At most 4 × the roots cap of array
  slots are read (`array_slots` in `limits[]`).
- **The walk:** a worklist ordered by address. From each start, one instruction after another until an unconditional
  jump, a return, a trap, a byte that does not decode, the end of the mapped range, or an address already decoded.
  Direct jump, conditional-branch and call targets inside the executable bytes are added to the worklist.
  Branches whose target is not in the instruction are listed in `indirect[]`, never followed. MIPS and SPARC decode
  the delay slot before a path ends (not after an annulled or compact branch). An instruction that would overlap one
  already decoded at another start is a `conflict` (an instruction that starts inside bytes another path decoded): it is not listed and its path stops.
  Which instruction is a branch is a per-architecture table in `flow.py` (by mnemonic; on ARM by instruction id,
  condition and pc writes); an instruction it does not name continues to the next one.
- **Not walked:** executable bytes no path reaches are `gaps[]`, never decoded "just in case".

## The model (`disassembler/listing@1`, see `schema/listing-1.schema.json`)

`schema`, `tool {name, version}`, `capstone`, `format` (`elf` or null), `arch`, `mode` (`"64 little"`,
`"arm little"`…), `reason` (why nothing was walked, else null; for a file the layout does not read as ELF, its first error,
such as `not an ELF file` or `unsupported ELF class`), `roots[]` (`{vaddr, offset, kind, name?, mode?}`),
`blocks[]` (runs of consecutively decoded instructions, a new one at every path start: `{offset, vaddr, size, count, from: {kind, offset?}, mode?}`;
`from` is how the walk first reached the block: a root kind, or `call` / `jump` / `branch` from the instruction at
`offset`; the schema also names `fallthrough`, which is reserved and never produced, since a block begins only at a path
start), `gaps[]` (`{offset, size}`), `indirect[]` and `conflicts[]` (file offsets), `limits[]`
(`{what, shown, total}`; `total` null when the walk stopped before counting), `errors[]`, `instructions`,
`executable_bytes`, `walked_bytes`. Addresses are lowercase hex strings; offsets and sizes integers.

**The listing** (not in the model): one line per instruction, sorted by file offset, tab-separated:
`offset_hex  vaddr_hex  size  bytes_hex  mnemonic  op_str  target_hex_or_-` (hex without `0x`; tabs and newlines
in Capstone's text become spaces). **The index** (`disassembler/listing-index@1`): `{schema, every: 1024, lines,
bytes, points: [[byte position, file offset], …]}`, one point per 1024th line, so a reader can seek to any offset with
a binary search and one bounded read.

**Caps** (`Caps`, each hit recorded in `limits[]`): 2,000,000 instructions, 200,000 walk roots, 100,000 symbols read,
48 MiB of listing text and an optional time budget (`time_s`) end the walk cleanly; the model lists at most 100,000
blocks, gaps, indirect offsets and conflicts each (the listing keeps every instruction). When the layout model
lists only part of the section headers (its `sections` limit), the same entry is in `limits[]` here: the sections past
it are not read for roots. A file whose every
instruction is its own block (`eb 01 cc` repeated) gives a model of about 14 MB, with blocks and gaps each at their
cap.

**Determinism:** the same bytes, model, caps and tool version give the same model, listing and index, byte for byte.
Only a time budget can cut a walk differently, and then `limits` says so. The budget covers the walk only: reading
the layout, the executable bytes and the roots before it, and building the listing after it, are bounded by the caps,
not by the clock.

## Tests

Standalone, from this folder: `uv run pytest`, `uv run pyright` (strict on `src`), `uv run ruff check`. Test ELFs are
built with `struct` around hand-assembled instructions (`tests/elfbuild.py`); no binaries are committed. A system
`/bin/true` is read when present (skipped otherwise).
