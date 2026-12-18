# The prosector's contract

What a program that reads the prosector's output may rely on, and how that changes. The tools emit facts only (what
the bytes say, never a judgement), so the contract is the shape of those facts.

## What the contract is
| Id | Schema file | Emitted by |
|---|---|---|
| `format-inspector/layout@1` | `tools/format-inspector/schema/layout-1.schema.json` | `prosector inspect --json`, `python -m format_inspector layout`, `format_inspector.layout()` |
| `format-inspector/layout@2` | `tools/format-inspector/schema/layout-2.schema.json` | the same, with `--schema 2` (always for a PE file) |
| `content-reader/hashes@1` | `tools/content-reader/schema/hashes-1.schema.json` | `python -m content_reader hashes`, `content_reader.hashes()` |
| `content-reader/strings@1` | `tools/content-reader/schema/strings-1.schema.json` | `python -m content_reader strings`, `content_reader.strings()` |
| `disassembler/listing@1` | `tools/disassembler/schema/listing-1.schema.json` | `prosector disasm --json`, `python -m disassembler listing`, `disassembler.disassemble().model` |
| `disassembler/listing@2` | `tools/disassembler/schema/listing-2.schema.json` | the same, with `--schema 2` (always for a PE file) |
| `disassembler/listing-index@1` | described in `tools/disassembler/README.md` (The listing) | `--idx`, `disassemble().index` |

- Every model names itself in its `schema` field. A reader names the one `@n` it understands and refuses any other.
- **Which version is emitted.** An ELF file (or a file nothing recognises) gets `@1` unless `--schema 2` (`schema=2`) is
  asked for; its `@2` model is its `@1` model with the new id. A PE file has no `@1` model (its region kinds, `format`
  and `class` are `@2` values): it gets `@2` by default, and `--schema 1` on it gives an empty `@1`-shaped model whose
  `errors` says a PE file needs `@2`. `listing@n` follows the `layout@n` it was walked from. The release that makes
  `@2` the default for every file is a later one (see "How a new version arrives").
- The instruction listing (`--tsv`, `disassemble().tsv`: one tab-separated line per instruction, its columns in the
  disassembler README) belongs to `disassembler/listing@1`.
- The JSON is the tool's own: `prosector … --json` hands over to the tool's CLI, so both print the same bytes.
- The same bytes, caps and tool version give the same output, byte for byte (only a time budget can cut a walk
  differently, and then `limits` says so).
- The viewer (`viewer/`) reads `format-inspector/layout@1` and `@2` through their TypeScript mirror `viewer/model.ts`:
  the `@1` types (`LayoutModel`, `Region`, `RegionKind`, …) are unchanged, and beside them the `@2` types are a superset
  (`LayoutModel2`, `Region2`, `RegionKind2`, `Import`, `ImportEntry`, `Export`, `PeInfo`); every prop that takes a
  model takes either (`AnyLayoutModel` = `LayoutModel | LayoutModel2`). `tests/test_layout_plug.py` fails when a
  mirror and its schema differ in the schema id, the region kinds, or any object's field names and required-ness.
  Its props (`LayoutKey` also takes the model's `format`, to word the mapped segments), its exports (`LayoutMap`,
  `LayoutKey`, `./model`, `./scale`, `./invisible`, `./inspector.css`) and its theming variables (`--lm-*`, `tools/format-inspector/README.md` →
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
