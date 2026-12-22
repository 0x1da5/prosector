# Changelog

One version for the whole repository (the Python packages format-inspector, disassembler, content-reader and prosector,
and the viewer); the tag is `v<version>`. Schema changes follow `CONTRACT.md`.

## 0.5.0 (2026-12-22)

### Added
- Mach-O and universal (fat) file support: `format-inspector/layout@3` and `disassembler/listing@3`, with `--slice N` on
  `inspect` and `disasm` to read one member of a universal file. The report page shows a Mach-O file's segments,
  sections, dylibs, imports and exports. The rules follow Apple's published headers.
- A universal file in the text and the page: `inspect` and `disasm` print the container, then each member under
  `slice <i>`, the format line counting the members and marking those not read; the page holds the container's model,
  each member's facts and listing (a member's listing shows offsets in the whole file, and says where the member
  starts), and, within its 31 MiB, the members' models that fit, in member order (a large one may be skipped), and the
  listings that fit (a cut is said in the page's notes and in the member's place). In the app, choosing a member the page
  does not hold whole brings that member's own page (`/r/<id>/page?slice=N`). `format_inspector.member(data, n)` and
  `python -m format_inspector layout --slice N` give member N's model, read alone as a separate file; a universal listing from
  `disassembler.disassemble` carries each member's result in `members`.
- The site gets a macOS demo report (a universal file built on a macOS runner), and CI builds it with clang, thins it
  with lipo and checks that each slice's model equals the model of the thinned file.

### Changed
- The walk now has a default time budget of 20 s in `disasm` and the disassembler's own command, and `report` and the
  app give the walk and the strings each their own 20 s (recorded in `limits[]` as `time_s` when it ends the walk;
  `--time-budget` still sets another). The Python function
  `disassemble()` keeps no budget unless given one, so its output stays the same for the same bytes.
- The page and the app read every file with `layout@3` (the same content as `@1`/`@2` for an ELF or PE file).
- The walk decodes faster where many paths start right after each other, and keeps less memory per instruction.
- report: the page has a size budget of 31 MiB. The listing, then the strings, get the bytes the rest of the page
  leaves; a cut is said in the listing's line and in the strings' `limits` (`strings`).

### Fixed
- PE: a section of a file with SectionAlignment below the page size whose PointerToRawData differs from its RVA is now
  shown at PointerToRawData as written, with an error quoting the rule it breaks (it was shown at its RVA).
- PE: a delay-load table in the old form (RvaBased clear) now reads its name table's entries as virtual addresses
  too, so their names are shown (a labelled reading of the specification's text for that form).
- disassembler: a count in `limits[].total` larger than 2^53-1 is clamped to 2^53-1 with an error saying so, as
  format-inspector does.

## 0.4.0 (2026-12-18)

### Added
- PE support. format-inspector reads a PE file into `format-inspector/layout@2` and the disassembler walks it into
  `disassembler/listing@2` (sections, imports, exports, entry point, TLS callbacks, `.pdata`); the rules follow
  Microsoft's "PE Format" specification. The report page shows a PE file's sections, imports and exports.
- PE caps in `limits[]`: 512 import DLLs, 20,000 import entries, 20,000 exports, and 3 Mi characters of import, DLL and
  export names and forwarders in all (`table_text`), so a file whose name pointers share one long string cannot grow the
  model or the page without bound.
- `--schema {1,2}` on `inspect` and `disasm`. Default: ELF `@1`, PE `@2`; `@2` of an ELF equals its `@1` except the
  schema id; `--schema 1` on a PE file gives an empty `@1` model with an error saying `@2` is needed.
- The site gets a PE demo report (`demo.exe`, built with mingw-w64 when present), and CI builds and inspects it.

### Changed
- viewer: the exported prop types are widened to accept `LayoutModel | LayoutModel2`. No caller that passes a value
  breaks; a host that reads a prop type back as `LayoutModel` now sees the union.

## 0.3.0 (2026-12-15)

### Added
- A project site on GitHub Pages: a short front page and a live report of a small C program (`site/demo.c`),
  built by `scripts/site.sh` and published by the Pages job on each `v*` tag. The README shows two screenshots of
  that report (`assets/`, made by `scripts/screenshots.mjs`).
- report: the page also embeds `prosector-hashes-data` (hashes@1), `prosector-strings-data` (strings@1) and
  `prosector-bytes-data` (the file's first 4 MiB as base64; a cut is listed in the page's limits). `prosector inspect` prints
  `md5`, `sha1` and `sha256` after the size.
- content-reader (`tools/content-reader/`): a third tool, stdlib-only. `content-reader hashes FILE` (`content-reader/hashes@1`:
  MD5, SHA-1, SHA-256) and `content-reader strings FILE [--time-budget S]` (`content-reader/strings@1`: printable ASCII and
  UTF-16LE runs of 4 or more, any alignment; caps of 200,000 strings, 8 MiB of kept characters in all and 4,096 characters a value, and the time budget,
  recorded in `limits[]`).
- viewer: the kit (`viewer/kit/`, export `./viewer/kit`): the hex view, the file-offset strip with its mark lane, the
  search box, match highlight and pager. Its colours are new `--lm-*` variables (`--lm-hx-*` for byte classes, the
  minimap and the entropy ramp) with light and dark defaults in `inspector.css`.
- viewer: `Strings` takes `onOpen(offset)`; with it each string's offset is a button that hands the offset to the host.

### Changed
- report: the page also lists the layout's `limits[]`.
- report: the page is two tabs. Anatomy: the map and its key, the regions table, the selected region's fields and a
  hex view at its bytes. Body: the digests, the facts and limits, then the views Strings, Hex and Disassembly (the
  listing as before). A string's offset selects its region and shows the bytes in Hex. Bytes past the 4 MiB the page
  holds come from the app in `prosector app`; a saved page says it does not hold them.
- viewer/kit: two hex views over one source share each read, and both now see it arrive (the one that did not start
  it was not told).

## 0.2.0 (2026-12-08)
Schemas unchanged (`@1`). Some `@1` outputs change where a fact was wrong (`CONTRACT.md`: a fix that makes a fact true
is not breaking): Thumb listings, section names under `e_shstrndx` 0, new `errors[]`/`limits[]` entries, `reason`.

### Added
- `prosector app`: a local server on 127.0.0.1 and a browser window; drop a file, get its report page. Launch token and
  session secret, `Host`/`Origin` checks, size and count caps, nothing written to disk, stops when idle.
- `prosector desktop-install` (`--uninstall`): a menu entry and icon in the user's own folders (Linux).
- Release wheels: a `v*` tag attaches the three wheels to its GitHub release (`.github/workflows/release.yml`).

### Fixed
- disassembler: crafted overlapping executable LOADs no longer take minutes before the walk starts (the executable
  space is built in O(n log n); same spans).
- disassembler: a Thumb IT block split across two decode chunks lost its condition (`bxeq lr` listed as `bx lr`, the
  path ended early); a chunk now never ends inside an IT block.
- disassembler: on ARM the `.text`/`.init`/`.fini`/`.plt` section root was always walked as ARM and hid a Thumb symbol
  or entry at the same address; it now takes the mode of the first other root there.
- disassembler: an empty symbol table is no longer reported as cut off; `reason` for a file the layout does not read as
  ELF is the layout's own error; a `sections` limit of the layout is repeated in the listing's `limits[]`.
- format-inspector: `e_shstrndx` 0 gives empty section names and no error (names were read through section header 0);
  `e_phnum` PN_XNUM with no usable count is said in `errors[]`.
- All three commands read only regular files (a FIFO, device such as `/dev/zero`, or directory exits 2 before it is
  opened or read) and escape file names in error messages the same way; an unwritable `-o`, `--tsv` or `--idx`, or one
  naming the input file (it was overwritten), says so and exits 2 instead of a traceback; a `--time-budget` that is not
  a finite number above 0 is refused.
- prosector: `--lines` below 0 is refused; `disasm` text and the report give the reason nothing was walked also when
  the machine is known (relocatable files); the listings mark the entry point with an `<entry>` line; singular counts
  and clearer limit lines.
- viewer: no update loop when a host passes an inline `onKey`; a column whose spans no longer fit to scale says "not to
  scale"; band labels are clipped to their band and cut by code point; underscores show; a memory end past 2^64 is
  printed as such; a non-integer file offset in a hand-built model no longer blanks the map; the screen-reader label
  names the host's inferences instead of counting "anomalies"; a model without loader mappings is headed "Section
  addresses (no loader mappings)".

### Changed
- prosector: the listing is read line by line, so `report` no longer holds every line when it shows 10,000; the page's
  policy drops `img-src data:`, and a bundle holding `<!--` is refused like one holding `</script`.
- viewer: the readout sticks to the bottom of the window while a tall map is in view (when it slides over the pointer,
  the hover it shows stays); it is no longer a live region (a short status line announces picks); `--lm-perm-r`
  defaults to teal (light `#0d9488`, dark `#2dd4bf`) so data and code bands differ; `highlights` defaults to a shared
  empty list.
- READMEs: the every-instruction-a-block model is about 14 MB; `from.kind` `fallthrough` is reserved; the time budget
  covers only the walk; relocatable files are not walked; how an ARM section root picks its mode; a wheel built without
  `npm run build` lacks the report's script.

### Added
- format-inspector: `read_file(path)` (a regular file's bytes, or `OSError`) and `shown(text)` (the name escaper).
- viewer: `fileExtent(region)` from `./scale`, optional `toScale` on `BandLayout`, `LayoutMapProps` exported.
- A browser test that opens a page written by `prosector report` and fails on any policy violation, page error or
  request (CI's viewer job sets up uv for it).

## 0.1.0 (2026-12-07)
First release.
- **format-inspector 0.1.0**, schema `format-inspector/layout@1`: the layout of an ELF file (32/64-bit, little and big
  endian) from its bytes alone: header tables, segments, sections, gaps, overlay, page slack, zero fill, loader
  mappings, entry; the parser's notes in `errors[]`, every cap in `limits[]`. Standard library only.
- **disassembler 0.1.0**, schemas `disassembler/listing@1` and `disassembler/listing-index@1`: the instructions a
  deterministic walk reaches from the entry point, FUNC symbols, init/fini arrays and code sections (Capstone 5.0.9;
  x86, x86-64, ARM/Thumb, AArch64, MIPS, PowerPC, SPARC), the executable bytes it never reached, indirect branches and
  conflicts; a tab-separated listing with a seek index.
- **prosector 0.1.0**, the command: `prosector inspect` and `disasm` (readable text, or the tool's own JSON with
  `--json`), and `prosector report` (one self-contained HTML page: the layout map and the listing; loads nothing,
  runs only its own script).
- **The viewer**: the layout map as a React component, with the TypeScript mirror of `format-inspector/layout@1` and a
  theming contract of `--lm-*` CSS variables (light and dark defaults).
