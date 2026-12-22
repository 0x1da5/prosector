# format-inspector

A small, stdlib-only inspector that shows how a file sits on disk and how a loader would lay it out in memory,
computed from the file format alone. ELF (32/64-bit, little/big endian) today; the model is shaped so PE fits next.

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
from format_inspector import layout, read_file, shown

model = layout(read_file("a.out"))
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
