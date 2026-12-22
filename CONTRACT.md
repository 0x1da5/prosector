# The prosector's contract

What a program that reads the prosector's output may rely on, and how that changes. The tools emit facts only (what
the bytes say, never a judgement), so the contract is the shape of those facts.

## What the contract is
| Id | Schema file | Emitted by |
|---|---|---|
| `format-inspector/layout@1` | `tools/format-inspector/schema/layout-1.schema.json` | `prosector inspect --json`, `python -m format_inspector layout`, `format_inspector.layout()` |
| `format-inspector/layout@2` | `tools/format-inspector/schema/layout-2.schema.json` | the same, with `--schema 2` (always for a PE file) |
| `format-inspector/layout@3` | `tools/format-inspector/schema/layout-3.schema.json` | the same, with `--schema 3` (always for a Mach-O or universal file) |
| `content-reader/hashes@1` | `tools/content-reader/schema/hashes-1.schema.json` | `python -m content_reader hashes`, `content_reader.hashes()` |
| `content-reader/strings@1` | `tools/content-reader/schema/strings-1.schema.json` | `python -m content_reader strings`, `content_reader.strings()` |
| `disassembler/listing@1` | `tools/disassembler/schema/listing-1.schema.json` | `prosector disasm --json`, `python -m disassembler listing`, `disassembler.disassemble().model` |
| `disassembler/listing@2` | `tools/disassembler/schema/listing-2.schema.json` | the same, with `--schema 2` (always for a PE file) |
| `disassembler/listing@3` | `tools/disassembler/schema/listing-3.schema.json` | the same, with `--schema 3` (always for a Mach-O or universal file) |
| `disassembler/listing-index@1` | described in `tools/disassembler/README.md` (The listing) | `--idx`, `disassemble().index` |

- Every model names itself in its `schema` field. A reader names the one `@n` it understands and refuses any other.
- **Which version is emitted.** The default is by format: an ELF file (or a file nothing recognises) gets `@1`, a PE
  file `@2`, a Mach-O or universal file `@3`. `--schema n` (`schema=n`, n = 1, 2 or 3) asks for one: an ELF file's `@2`
  and `@3` models are its `@1` model with the new id, a PE file's `@3` model its `@2` model with the new id. A PE file
  has no `@1` model (its region kinds, `format` and `class` are `@2` values) and a Mach-O file no `@1` or `@2` model:
  asked for one, each gives an empty model of that schema whose `errors` says which schema the file needs.
  `listing@n` follows the `layout@n` it was walked from. The release that makes `@3` the default for every file is a
  later one (see "How a new version arrives").
- `layout@3` is `layout@2` plus: `format` values `macho` and `macho-fat`; `class` values `MACHO32`, `MACHO64`, `FAT32`,
  `FAT64`; the region kinds `mach_header`, `load_commands`, `linkedit_data`, `encrypted`, `fileset_entry`,
  `fat_header`, `fat_arch_table`, `slice`, `fat_padding`; import kinds `weak`, `reexport`, `lazy`, `upward`, an
  optional `weak` on an import entry, and any string as an import's `dll` (a Mach-O file also uses `(self)`,
  `(dynamic lookup)`, `(executable)`, `(flat)`); an export's `ordinal` may be null, with the optional `resolver` and
  `kind` (`regular`, `thread_local`, `absolute`); the optional objects `macho` and `slices` (a universal file's
  members, each with its own `layout` model, which has no `slices`; those models share one table-text budget, while
  a member read alone, `member(data, n)` or `--slice N`, has its own and equals the model of its bytes as a separate
  file). A Mach-O model has no `page_size`. A Mach-O model's `macho.entry_command` (`LC_MAIN`, `LC_UNIXTHREAD`
  or null) names the command `entry` comes from, null when neither was read, and `macho.entry_found` says whether it
  gave an address; when it gave none, or there is none, `entry` is `0x0` with no `entry_region` (the field keeps its
  `@1`/`@2` shape) and only these two fields tell that apart from an entry at address 0.
  A file starting with a universal magic is read as one only when its arch table fits in the file and one of the
  first 16 entries (the members read) holds a Mach-O header; otherwise it is not recognised, with the reason.
  A Mach-O re-export (its `forwarder` is `<ordinal>:<name>`) has `rva` `0x0`: loader.h gives it no offset, and `rva` is required. The
  `export_trie_nodes` entry of `limits` counts, as its `total`, the node references found in the nodes walked: a
  lower bound on the trie's nodes.
- `listing@3` is `listing@2` plus: `format` values `macho` and `macho-fat`; the walk root kind `thread`; the optional
  `slices` (one listing per member of a universal file, which has no blocks or roots of its own; a member's listing
  has no `slices`).
- The instruction listing (`--tsv`, `disassemble().tsv`: one tab-separated line per instruction, its columns in the
  disassembler README) belongs to `disassembler/listing@1`.
- The JSON is the tool's own: `prosector … --json` hands over to the tool's CLI, so both print the same bytes.
- The same bytes, caps and tool version give the same output, byte for byte (only a time budget can cut a walk
  differently, and then `limits` says so).
- The viewer (`viewer/`) reads `format-inspector/layout@1`, `@2` and `@3` through their TypeScript mirror
  `viewer/model.ts`: the `@1` types (`LayoutModel`, `Region`, `RegionKind`, …) are unchanged, and beside them the `@2`
  types (`LayoutModel2`, `Region2`, `RegionKind2`, `Import`, `ImportEntry`, `Export`, `PeInfo`) and the `@3` types
  (`LayoutModel3`, `Region3`, `RegionKind3`, `Import3`, `ImportEntry3`, `Export3`, `MachoInfo`, `Slice3`) are each a
  superset; every prop that takes a model takes any (`AnyLayoutModel` = `LayoutModel | LayoutModel2 | LayoutModel3`).
  `tests/test_layout_plug.py` fails when a mirror and its schema differ in the schema id, the region kinds, or any
  object's field names and required-ness. A universal file's members are shown one at a time: `./slices`
  (`slicesOf`, `sliceLabels`, `firstSlice`, `inFile`: a member's model placed at its offset in the whole file).
  Its props (`LayoutKey` also takes the model's `format`, to word the mapped segments and the padding), its exports
  (`LayoutMap`, `LayoutKey`, `./model`, `./scale`, `./slices`, `./invisible`, `./inspector.css`) and its theming variables (`--lm-*`, `tools/format-inspector/README.md` →
  Theming contract) are part of the contract too. So are the kit's exports (`./viewer/kit`: `HexView`, `FileStrip`,
  `SearchBar`, `Pager` and the rest of `viewer/kit/index.ts`) and its variables: `--lm-chip-bg`, `--lm-range-pick`,
  `--lm-warn` and the `--lm-hx-*` set (hex byte classes `zero print ctrl ff high` and their `mm-` minimap shades,
  `mm-bg mm-sec mm-box mm-box-line`, `fold`, `hover`, entropy ramp `ent-0`..`ent-5`, section tints `s0`..`s5`). Each
  defaults to the host's token with the name minus `lm-` (`--lm-hx-fold` ← `--hx-fold`), then to a light or dark value
  in `inspector.css`. The kit's elements read them from an ancestor `.lm`. And the views (`./viewer/views`:
  `HexExplorer`, `Strings`, `HashesCard`, `RegionDetail`, `RegionsTable`, `ImportsExports`, with their props and the rest of
  `viewer/views/index.ts`) with `./viewer/content` (the TypeScript mirror of hashes@1 and strings@1); each view's
  root carries `lm`.
- The readable text of `prosector inspect` and `disasm`, and the page of `prosector report`, are for people. They are
  not part of the contract and may change in any release.

## Tiers: what a host must use and what is optional
1. **The engine** (`tools/*` and the schemas above) is the only required tier. It is view-free: no colours,
   positions, wording or view hints. A host may build its own viewer from the JSON alone
   (`tests/test_tiers.py` draws a map from nothing else).
2. **`viewer/scale.ts`** (pure TypeScript, no React) is optional: the size and position maths a map needs.
3. **`viewer/LayoutMap`** with its props, its exports and the `--lm-*` variables is optional: a ready-made map. So
   are the kit (`viewer/kit`) and the views (`viewer/views`: hex, strings, digests, regions), which the report page
   is built from.

prosector's own UI (`src/prosector`, `report/`) is a contract for no one.

## What is a breaking change
A change a reader of `@n` may trip on is a new version, `@n+1`, with a new schema file beside the old one:
- a field removed, renamed or given another type;
- a field whose meaning changes (another unit, another base, another rule for what it counts);
- a field that may now be missing or null where it never was;
- a new value in a closed list a reader switches on (region `kind`, walk root `kind`, block `from.kind`);
- a change to the listing's columns or to the index's points.

Not breaking (no new version): a new optional field, a new entry in `errors[]` or `limits[]` (their text is free), a
fix that makes a fact true where it was wrong (said in the changelog), more architectures decoded.

A breaking change to the viewer's props, exports or `--lm-*` variables is a new major version of the release.

## How a new version arrives
1. The release that brings `@n+1` still emits `@n` by default, with `@n+1` behind an explicit choice, and both schema
   files ship.
2. `@n` stays until the projects that pin it have had a release to move in. Only then does a later release make
   `@n+1` the default, and later still drop `@n`.
3. Each step is in `CHANGELOG.md`, with the reason.

## Versions and how to pin
- One version for the whole repository: the four Python packages, the viewer and the tag `v<version>` move together.
- Before 1.0, a minor release (0.x) may bring a new `@n+1` (as above, `@n` kept); a patch release (0.x.y) never does.
- Pin a release tag, the Python packages and the viewer from the same tag, and check in your own tests the schema ids
  you read and, if you rely on exact output, a recorded output of a file you build yourself.

## The checks
- `uv run pytest` (the command, the report, both tools, the plug and import-boundary checks), `uv run pyright`,
  `uv run ruff check`.
- `npm test` (builds the report's script; the viewer's unit tests; its browser tests on the harness page, theming and
  the dark and light defaults included).
