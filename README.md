# prosector

prosector looks at an ELF, PE or Mach-O file's bytes without running them and tells you what is there: how the file sits on disk
and how a loader would map it, and the instructions a deterministic walk reaches from its entry point, symbols and
init arrays. It prints readable text, versioned JSON, or one self-contained HTML page with a disk-to-memory map, a
hex view, the strings and the listing.

It reports facts only. It never runs, loads or emulates its input, and every header it reads is bounds-checked, so it
is meant for files you do not trust. A broken or crafted header becomes an entry in the model's `errors[]` or
`limits[]`, never a crash.

**[Try a live report](https://0x1da5.github.io/prosector/demo.html)**: the page `prosector report` writes, for a small
C program ([`site/demo.c`](site/demo.c)).

![The Anatomy tab: the file on disk beside how a loader maps it, the regions table and the selected region's fields](assets/anatomy.png)

| Part | Path | What |
|---|---|---|
| format-inspector | `tools/format-inspector/` | the layout of an ELF, PE or Mach-O file: regions, loader mappings, entry, page slack (ELF), gaps, overlay, and for PE the imports and exports; schemas `format-inspector/layout@1` (ELF), `@2` (ELF and PE) and `@3` (also Mach-O and universal files). Standard library only |
| disassembler | `tools/disassembler/` | the code a deterministic walk reaches ([Capstone](https://www.capstone-engine.org/) 5.0.9), and the executable bytes it never reached, in an ELF, PE or Mach-O file; schemas `disassembler/listing@1` (ELF), `@2` (ELF and PE) and `@3` (also Mach-O) |
| content-reader | `tools/content-reader/` | the digests (MD5, SHA-1, SHA-256) and the printable ASCII and UTF-16LE strings; schemas `content-reader/hashes@1`, `content-reader/strings@1`. Standard library only |
| the command | `src/prosector/` | `prosector inspect`, `disasm`, `report` over both tools; `app` and `desktop-install`, a window and a menu icon for `report` |
| viewer | `viewer/` | the layout map, a React component for `format-inspector/layout@1`, `@2` and `@3` (a universal file: one member at a time) |
| report page | `report/` | the script `prosector report` inlines: the viewer's views mounted on the page's data |

## Install
Not on PyPI yet. Python 3.12+ and [uv](https://docs.astral.sh/uv/).

### From a release
Each `v*` tag's [GitHub release](https://github.com/0x1da5/prosector/releases) carries the four wheels (the page's
script is inside). Put the release's version in `V` (releases made before the wheels were attached have none), and
install all four together:

```
V=<version>
B=https://github.com/0x1da5/prosector/releases/download/v$V
uv tool install $B/prosector-$V-py3-none-any.whl \
  --with $B/format_inspector-$V-py3-none-any.whl \
  --with $B/disassembler-$V-py3-none-any.whl \
  --with $B/content_reader-$V-py3-none-any.whl
prosector desktop-install        # optional: a menu entry and icon for `prosector app`, in your own folders
```

No Node is needed. `uv tool install` puts `prosector` in uv's tool bin folder (`uv tool update-shell` adds it to
your `PATH`).

### From a checkout
Node 20+ is also needed, for the report page:

```
git clone https://github.com/0x1da5/prosector && cd prosector
# main has the app; for a fixed version use the latest release tag that carries it: git checkout v<version>
uv sync --locked                 # the tools, the command and the dev tools, from uv.lock
npm ci && npm run build          # only for `prosector report` and `app`: builds the page's script into the package
uv run prosector --help
```

To install the command elsewhere, build the wheels (after `npm run build`, so the page's script is inside) and install
all four together:

```
uv build --all-packages --out-dir dist
uv venv ~/.local/prosector && VIRTUAL_ENV=~/.local/prosector uv pip install dist/*.whl
~/.local/prosector/bin/prosector --help
```

`uv build` does not run npm: a wheel built without `npm run build` installs, but its `prosector report` says the
page's script is missing. `scripts/check-wheel.sh` does all of the above (it replaces `dist/`) in a scratch directory,
fails when the script is not built, and runs the commands (and the content-reader module) on a generated ELF.

## Use

```
prosector inspect a.out                    # the layout as text: regions, loader mappings, the parser's notes
prosector inspect --json a.out             # format-inspector/layout@1
prosector disasm a.out                     # what the walk covered, then the listing with walk roots and gaps
prosector disasm --json a.out --tsv a.tsv --idx a.idx   # disassembler/listing@1, plus the listing and its index
prosector report a.out -o a.html           # one HTML page: map, hex, strings, listing (--lines N, default 10,000)
```

- `--json` hands over to the tool's own CLI, so the JSON is byte for byte what `python -m format_inspector layout` or
  `python -m disassembler listing` prints. The same bytes and tool version always give the same output.
- The walk covers only bytes a loader would map executable (a PT_LOAD with the X flag). A relocatable file (ET_REL:
  `.o`, `.ko`) has no loader mappings, so nothing in it is walked; `disasm` gives the reason.
- The text output is for people and may change between releases; the JSON is the contract (`CONTRACT.md`).
- Every string read from the file (a section name, a symbol, the file name) is shown as text: control, bidi and other
  invisible characters are written as `\x..` / `\u....` escapes, so a name cannot drive your terminal or reorder
  what you read.
- A path that cannot be read, or is not a regular file (a directory, FIFO or device is never read), exits 2, and so
  does an output file that cannot be written or names the input file. A file that is none of ELF, PE, Mach-O or a universal file is said so and exits 0.

### The report page
Two tabs. **Anatomy:** the disk-to-memory map and its key, the table of regions, the selected region's fields, and a
hex view placed at its bytes. **Body:** the digests (SHA-256; MD5 and SHA-1 under "more hashes"), the file's facts and
the page's limits, then three views: **Strings** (printable ASCII and UTF-16LE runs, a plain-text filter, a click on
an offset selects its region and shows the bytes there in Hex), **Hex** and **Disassembly** (the listing). The page
holds the file's first 4 MiB; a saved page says so for bytes past them, while in `prosector app` the page reads them
from the app.

![The Body tab: digests, facts, and the strings with each one's offset and region](assets/body.png)

One file with everything inline. It loads nothing: its Content-Security-Policy allows no request and runs only its own
script, by hash. Names from the file are escaped in the HTML, carried as JSON text to the map and written by React as
text nodes. The listing on the page stops at `--lines` instructions and says so; `prosector disasm` prints all of it.
The same input gives the same page (no timestamp).

### The app
`prosector app` opens a window for files you drop on it, so a terminal is not needed per file. `prosector
desktop-install` (Linux, freedesktop) writes a menu entry and icon into your own `~/.local/share` folders; `--uninstall`
removes them. Neither needs root.

```
prosector app                 # opens the window; Ctrl+C stops it
prosector app --help          # --port, --no-browser, --browser {auto,app,default}, --lines, --time-budget
```

- **Window:** with a Chromium-family browser installed you get an app window (no tabs, no address bar) with its own
  temporary profile; otherwise your default browser opens a tab.
- **The address shows no secret.** The server listens on 127.0.0.1 only, on a random port. A one-time launch token
  sits in a private launch page (mode 0600, in a 0700 folder) and in the URL fragment, never in a command line or
  on stdout; it is traded once for a session secret that stays in the page's `sessionStorage`.
- **The report** is the page `prosector report` writes (same bytes for the same file), shown in a sandboxed frame.
  There is no second renderer.
- **Problems** show in the window: a file over 512 MiB, a bundle that is not built, a dropped folder or a file the
  browser cannot read (the window never sees a device or FIFO as a file). A file dropped outside the drop zone is
  ignored.
- **Without a graphical session** (no `DISPLAY` or `WAYLAND_DISPLAY`) nothing is opened: the launch page's path is
  printed and the server keeps running. A browser that is a snap, or a script that starts one, is not used for the
  app window (it cannot read the launch page); a browser that ends at once falls back to the default browser.
- **Closing** the window stops the server (within about 150 s when it was a browser tab). Nothing is written to disk:
  a file lives in memory while its page is kept (the last 8 pages, at most 256 MiB), and a second start is its own
  instance.

## The models
Each model names itself in its `schema` field; the files are JSON Schema.

| Id | Schema | What |
|---|---|---|
| `format-inspector/layout@1` | `tools/format-inspector/schema/layout-1.schema.json` | an ELF file: regions (`ehdr`, `phdr_table`, `shdr_table`, `segment`, `section`, `gap`, `overlay`, `page_slack`, `zero_fill`), loader mappings, entry, limits, errors |
| `disassembler/listing@1` | `tools/disassembler/schema/listing-1.schema.json` | an ELF file: architecture, walk roots, blocks, gaps not walked, indirect branches, conflicts, limits, errors; the listing (tab-separated) and its index ride beside it |
| `format-inspector/layout@2` | `tools/format-inspector/schema/layout-2.schema.json` | the same, for ELF and PE; a PE file adds its sections, imports, exports and entry |
| `disassembler/listing@2` | `tools/disassembler/schema/listing-2.schema.json` | the same, for ELF and PE |
| `format-inspector/layout@3` | `tools/format-inspector/schema/layout-3.schema.json` | the same, for ELF, PE, Mach-O and universal files; a Mach-O file adds its segments, sections, dylibs, imports and exports |
| `disassembler/listing@3` | `tools/disassembler/schema/listing-3.schema.json` | the same, for ELF, PE and Mach-O |

A PE file (Windows executable or DLL) is read into `layout@2` and walked into `listing@2`: its sections, imports,
exports, entry point, TLS callbacks and `.pdata` function table. The default is ELF `@1` and PE `@2`; `--schema 1` or
`--schema 2` on `inspect` and `disasm` picks one (`@1` cannot hold a PE file, and says so). The rules follow
Microsoft's "PE Format" specification.

A Mach-O file (macOS or iOS executable, dylib or bundle) is read into `layout@3` and walked into `listing@3`, and the
default for it is `@3` (`--schema 1` or `--schema 2` gives an empty model that says `@3` is needed). A universal
file (several Mach-O files in one) has `format: "macho-fat"` and a `slices[]` list, each slice with its own layout;
`--slice N` on `inspect` and `disasm` reads member N alone, and its model equals that of the same member as a
separate file (the members in `slices[]` share one budget of table text, so a member there may list less). The report page has a member switch above its tabs; a member's listing shows offsets in the whole
file. The rules follow Apple's published headers.

Field by field: `tools/format-inspector/README.md` and `tools/disassembler/README.md`. What may change and how:
`CONTRACT.md`.

Architectures decoded: in an ELF file x86, x86-64, ARM (and Thumb), AArch64, MIPS32/64, PowerPC 32/64, SPARC; in a PE
file x86, x86-64, ARM64 and ARM Thumb-2; in a Mach-O file x86, x86-64 and ARM64 (32-bit ARM and PowerPC Mach-O files
are read for their layout, not walked).

## As a library

```python
from format_inspector import layout
from disassembler import Caps, disassemble

data = open("a.out", "rb").read()
model = layout(data)  # format-inspector/layout@1, a dict
walk = disassemble(data, model, Caps(time_s=60))  # .model (listing@1), .tsv, .index
```

## The viewer
`viewer/` is the layout map as a React 19 component (`LayoutMap`, `LayoutKey`), with `model.ts` the TypeScript
mirror of `format-inspector/layout@1` (`tests/test_layout_plug.py` fails when the two disagree). It imports only
`react` and its own folder, renders text as text, and never executes anything. It ships as TypeScript and CSS
sources, so the host needs a bundler that handles `.tsx` and CSS imports (`vite.config.mjs` shows one way).

It is not on npm. A project that hosts it installs this repository at a release tag (the package `prosector`, whose
files are the viewer's sources) and imports `prosector/viewer`:

```
npm install --save-exact "github:0x1da5/prosector#v0.4.0"
```

Theming: the map reads only `--lm-*` CSS variables, each defaulting to a host token of the same name and then to its
own light or dark palette (`tools/format-inspector/README.md`, "Theming contract").

## Develop
- Python: `uv run pytest`, `uv run pyright` (strict on the sources; the tests too), `uv run ruff check`,
  `uv run ruff format --check`. Each tool also checks alone from its own folder.
- Browser part: `npm run lint`, `npm run typecheck`, `npm test` (builds the page's script, then the viewer's unit tests
  and its browser tests on a harness page: the built script on an empty page, mounted on fixture models).
- Test ELFs are built with `struct` around hand-assembled bytes. No executable is committed; the only binary files
  are the README's two screenshots in `assets/`.
- The site: `scripts/site.sh <dir>` compiles `site/demo.c` (a C compiler and a built bundle are needed) and writes the
  front page and the demo report into `<dir>`; `node scripts/screenshots.mjs <dir>` remakes `assets/*.png` from it.
- CI (`.github/workflows/ci.yml`) runs all of it, builds the wheels and checks the page's script is inside. A `v*` tag
  also runs `.github/workflows/release.yml`, which does the same build and attaches the wheels to the release, and `.github/workflows/pages.yml`, which builds the site and publishes it on
  GitHub Pages.

## Roadmap
- **0.2:** lenses, small pure rules over the tools' facts (with the interface they plug into), once the facts they read
  ship here too.
- A neutral tool for entropy (strings and hashes are in content-reader).

## Security
See `SECURITY.md`. Please report problems privately.

## Licence
Apache-2.0 (`LICENSE`). Capstone is BSD-licensed.
