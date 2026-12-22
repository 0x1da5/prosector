# format-inspector

A small, stdlib-only inspector that shows how a file sits on disk and how a loader would lay it out in memory,
computed from the file format alone: ELF (32/64-bit, little/big endian), PE, and Mach-O with universal ("fat") files.

**It never executes or loads its input.** Parsing is pure byte reading with every offset and size bounds-checked;
hostile headers produce `errors[]` and `limits[]` entries in the model, never an exception.

## Use

```
python -m format_inspector layout <path>     # model as JSON on stdout (sorted keys)
python -m format_inspector layout --slice N <path>   # a universal file: member N's own model
```

Exit 2, with a message on stderr, when the path cannot be read or is not a regular file (a directory, a FIFO, a
device), and for `--slice N` when the file is not universal, has no member N, or member N is not read; a regular
file that is not ELF exits 0 with that fact in the model. File names in messages are escaped.

```python
from format_inspector import layout, member, read_file, shown

model = layout(read_file("a.out"))
one = member(data, 1)  # a universal file's member 1, read alone (also `member(data, 1, model)`)
```

`read_file(path)` returns the bytes of a regular file (a link to one is followed) and raises `OSError` for anything
else, with `strerror` "not a regular file", before opening it and again on the open file, without blocking on a
FIFO. `shown(text)` writes every character that is not plainly printable as a `\x..` / `\u....` escape; the commands
use both, so they refuse the same files and print names the same way.

## The model (`format-inspector/layout@1`, see `schema/layout-1.schema.json`)

Facts only; judgments belong to the host.

- Top level: `schema`, `parser {name, version}`, `format`, `class`, `endian`, `type`, `machine` (+ `machine_name`),
  `file_size`, `entry`, `entry_region`, `page_size` (4096 assumed), `regions[]`, `mappings[]`, `limits[]`, `errors[]`.
- `regions[]`: `{id, kind, name, file: {offset, size} | null, mem: {addr, size} | null, perms, attrs}`.
  Kinds and ids: `ehdr` `hdr`; `phdr_table`; `shdr_table`; `segment` `phdr:<i>`; `section` `shdr:<nr>`;
  `gap` `gap:<n>` (file bytes nothing covers, before the last covered byte); `overlay` `range:overlay`
  (after the last covered byte); `page_slack` `slack:<i>:head|tail` (bytes a LOAD maps only because of page
  alignment); `zero_fill` `zero:<i>` (memory beyond p_filesz up to p_memsz). The covered set (for gaps and overlay) is the ELF header, both header tables, every segment's file range and every
  section with file bytes (not NOBITS, not SHT_NULL, size > 0); SHT_NULL is excluded because its fields are
  undefined (shdr[0].sh_size holds the count under extended numbering). Regions overlap by nature; the list is
  flat, sorted by file offset (memory-only regions last), then address, then id.
- Memory placement (vaddr = p_vaddr + (offset - p_offset), recorded as `attrs.mem_via`): `hdr`, `phdr_table` and
  `shdr_table` carry `mem` through the first LOAD holding the whole region. `page_slack` is placed through its own
  LOAD, the one it pads (`attrs.segment`), never through another LOAD that may also cover those bytes. Head slack is
  always mapped; tail slack only when p_memsz == p_filesz. Sections keep `sh_addr` as their only `mem`.
  A PT_PHDR whose p_vaddr disagrees with the derived table address is reported in `errors[]`.
- Numbers: `file.offset` and `file.size` are integers; every address, memory size and header-derived value in `mem`
  and `attrs` is a lowercase hex string (`"0xffffffff81000000"`), so nothing is lost above 2^53. Index ids are
  plain integers: `attrs.index` (the header's position in its table) is an int, not hex.
- `mappings[]`: one per PT_LOAD: `{segment, file, mem, zero_fill}`.
- PE caps (each in `limits[]`): 512 import DLLs (`import_dlls`), 20,000 import entries (`import_entries`), 20,000 exports
  (`exports`, `export_names`), and 3 Mi characters of import, DLL and export names and forwarders in all (`table_text`:
  rows past it are not listed; `total` is the rows there are, as far as they were counted).
- `limits[]` (`{what, shown, total}`) reports anything capped. `errors[]` lists what the parser noticed while reading
  the headers, as plain facts: header fields that point outside the file (e_phoff, e_shoff, a segment's or section's
  file range), header tables cut off by the end of the file or with a too-small entry size, e_shstrndx naming no
  section (0, SHN_UNDEF, means no name table: names are empty, not an error), e_phnum PN_XNUM with no usable
  count in section header 0, an sh_name outside the name table and names cut at the length cap, a PT_PHDR whose p_vaddr disagrees with
  the derived table address, p_memsz smaller than p_filesz, memory ranges past the end of the address space or a
  mapping below address 0, and declared counts clamped to 2^53-1. The list is itself capped; the last entry then says
  how many more were not listed.

A non-ELF input yields `format: null`, `errors: ["not an ELF file"]` and empty `regions` / `mappings`.

## Mach-O and universal files (`format-inspector/layout@3`, see `schema/layout-3.schema.json`)

The rules come from Apple's published headers (`loader.h`, `fat.h`, `nlist.h`, `machine.h`, `reloc.h`, `vm_prot.h`;
cctools' `fat.h` for FAT_MAGIC_64); each one is cited in the code as `[loader.h …]`. A Mach-O or universal file is read
into `@3` only (`--schema 1` or `2` gives an empty model whose `errors` says `@3` is needed).

- **A thin Mach-O file:** `format` `macho`, `class` `MACHO32` / `MACHO64`, `endian` from the magic, `type` (the
  filetype: `EXECUTE`, `DYLIB`, `OBJECT`, …), `machine` (cputype, hex) and `machine_name` (`x86_64`, `arm64`, `arm64e`,
  …), `entry`, `entry_region`, no `page_size`. `entry` is LC_MAIN's `entryoff` counted from `__TEXT`, else the PC of
  the first LC_UNIXTHREAD state of the file's CPU type. `macho.entry_command` names that command (null when neither
  was read) and `macho.entry_found` whether it gave an address; when not, `entry` is `0x0` and `entry_region` null.
- **The `macho` object:** `filetype`, `flags` (the MH_* flags set, named without `MH_`), `cputype`, `cpusubtype`
  (names, the feature-flag bits of CPU_SUBTYPE_MASK after them), `header_addr` (the address of the segment that maps
  file offset 0; null for MH_OBJECT or when no segment does; export offsets count from it), `entry_command` and
  `entry_found` (above), and
  `thread_states[]` (`{cmd, flavor, count, pc}`, every LC_THREAD / LC_UNIXTHREAD state read, `pc` null when not read).
- **Regions** (kinds and ids): `mach_header` `mach_header`; `load_commands` `load_commands`; `segment` `seg:<i>`;
  `zero_fill` `zero:<i>` (vmsize past filesize); `section` `sect:<seg>.<i>` (no file range for a zero-fill type);
  `linkedit_data` `le:<name>` (then `le:<name>:<k>`: the symbol and string tables, the dysymtab's tables, dyld_info's
  rebase/bind/weak_bind/lazy_bind/export_trie, and every linkedit_data_command blob: `code_signature`,
  `function_starts`, `chained_fixups`, `export_trie`, …); `encrypted` `enc:<k>` (an encryption_info command with a
  non-zero cryptid); `fileset_entry` `fse:<i>` (a fileset member's own header and load commands; the command states no
  size); `gap` and `overlay` as for ELF. A range that wholly sits in a segment's mapped bytes carries `mem` and
  `attrs.mem_via`. `mappings[]`: one per segment.
- **Imports:** one entry per dylib command in command order (its `kind`: `import`, `weak`, `reexport`, `lazy`,
  `upward`), each listing the undefined external symbols bound to it by their library ordinal (`weak` from
  N_WEAK_REF); symbols bound to no listed library go under `(self)`, `(dynamic lookup)`, `(executable)`, `(flat)` (a
  file without MH_TWOLEVEL) or `(ordinal n)`. **Exports:** the export trie (LC_DYLD_EXPORTS_TRIE, else dyld_info's
  export_off), `rva` the offset from the Mach-O header, `ordinal` null; a re-export has `forwarder`
  `<ordinal>:<name>` and `rva` `0x0`; a stub and resolver has `resolver`; `kind` `thread_local` / `absolute` when not
  regular. Names are read up to 256 bytes; a longer one is cut and `errors[]` says so.
- **A universal file:** `format` `macho-fat`, `class` `FAT32` / `FAT64`, `endian` `big`, no `entry`, empty
  `mappings`. Regions: `fat_header` `fat_header`, `fat_arch_table` `fat_arch_table`, `slice` `slice:<i>` (one per
  member, named by its arch, attrs `index`, `cputype`, `cpusubtype`, `align`), `fat_padding` `fat_padding:<n>`
  (bytes between members) and `overlay`. `slices[]`: `{index, cputype, cpusubtype, offset, size, align, layout,
  reason}`, `layout` the member's own thin model (offsets from its first byte, no `slices` of its own) or null with
  the `reason`. The members in `slices` share one table-text budget; `member(data, n)` and `--slice N` read member N
  alone, as a separate file with its own budget, so its model equals the model of the member's bytes cut out.
  `errors[]` names a member that is misaligned, overlaps the table or another member, passes the end of the file, or
  whose table cputype/cpusubtype differ from its own header's (CPU_SUBTYPE_MASK bits left out). A file starting with
  0xcafebabe is universal only when its table fits and one of the first 16 members holds a Mach-O magic (else it is
  not recognised, with the reason: Java class files share the magic).
- **Mach-O caps** (each in `limits[]` as `what`): 16 members of a universal file read (`slices`), 10,000 load commands
  (`load_commands`), 3,000 segments (`segments`), 7,000 sections (`sections`), 1,000 each of `linkedit_data`,
  `encrypted` and `fileset_entries` regions, 16 thread states (`thread_states`), 200,000 export-trie nodes
  (`export_trie_nodes`; its `total` counts the node references found in the nodes walked, a lower bound), and the PE
  table caps: 512 libraries (`import_dlls`), 20,000 import entries (`import_entries`), 20,000 exports (`exports`) and
  3 Mi characters of library names, symbol names and forwarders in all (`table_text`; in a universal file, shared by
  the members in `slices`).

## Tests

From this folder: `uv run pytest`, `uv run pyright` (strict on `src`), `uv run ruff check` (its own
`[tool.pytest]`, `[tool.pyright]`, `[tool.ruff]` sections and a `dev` dependency group in `pyproject.toml`). From the
repository root, `uv run pytest` runs this suite too. Test ELFs are generated with `struct` (`tests/elfgen.py`); no
binaries are committed.

## Theming contract

`viewer/inspector.css` (at the repository root) reads only the variables below. Each is declared on `.lm` (inside
`:where()`, so zero specificity) as `var(--<host token>, <fallback>)`: the viewer's own light palette, or its dark one
under `prefers-color-scheme: dark`, when the host has no such token. A host re-themes the map by setting any `--lm-*`
in a rule on `.lm`, or by providing the host token of the same name. No other host variable is read. Roles differ by text, outline or
pattern as well as colour, so the map still reads in a monochrome palette.

| Variable | Host token | Used for |
|---|---|---|
| `--lm-mono` | `--mono` | monospace font of labels and the readout |
| `--lm-fg` | `--fg` | band labels, entry arrow, selection outline, readout text |
| `--lm-muted` | `--muted` | column headings, dim text, hatch and outline strokes, legend, hints |
| `--lm-panel` | `--panel` | label backing, not-loaded, gap and overlay fills |
| `--lm-bg` | `--bg` | LOAD segment and group fills |
| `--lm-line` | `--line` | header band, band separators, notes rule |
| `--lm-chip` | `--chip` | LOAD outline, hover and focus colour, code and data outlines, links |
| `--lm-perm-x` | `--perm-x` | code (executable) band tint |
| `--lm-perm-r` | `--perm-r` | data band tint |
| `--lm-range-weak` | `--range-weak` | LOAD connector fill |
| `--lm-range-strong` | `--range-strong` | selected LOAD connector fill |
| `--lm-infer` | `--infer` | text of a host-marked anomaly in the readout |
| `--lm-infer-line` | `--infer-line` | dashed outline of a host-marked anomaly |

`report/tests/theme.spec.ts` (the harness page) checks that only `--lm-*` are read, that each one recolours the map, that
a host token wins over a fallback, and that with no host tokens the map takes the light or the dark defaults.
