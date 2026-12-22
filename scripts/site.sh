#!/usr/bin/env bash
# Builds the project site into <out dir>: site/index.html and demo.html, the report of site/demo.c compiled here.
# Needs a C compiler and a built bundle (npm run build). Used by the Pages job and by scripts/screenshots.mjs.
set -euo pipefail
out=${1:?usage: scripts/site.sh <out dir>}
root=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$out"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
${CC:-cc} -O2 -fno-asynchronous-unwind-tables -o "$work/demo" "$root/site/demo.c"
(cd "$work" && uv run --project "$root" --no-sync prosector report demo -o "$out/demo.html")
# a Windows (PE) demo of the same program, when a mingw-w64 compiler is present
mingw=${MINGW_CC:-x86_64-w64-mingw32-gcc}
if command -v "$mingw" >/dev/null 2>&1; then
  "$mingw" -O2 -o "$work/demo.exe" "$root/site/demo.c"
  (cd "$work" && uv run --project "$root" --no-sync prosector report demo.exe -o "$out/demo-pe.html")
  pe=1
else
  echo "site.sh: $mingw not found; skipping the PE demo (no demo-pe.html)" >&2
  pe=0
fi
# a macOS (Mach-O, universal) demo: MACHO_DEMO names a file built elsewhere (the Pages job builds it on a macOS runner)
if [ -n "${MACHO_DEMO:-}" ] && [ -f "$MACHO_DEMO" ]; then
  cp "$MACHO_DEMO" "$work/demo-macho"
  (cd "$work" && uv run --project "$root" --no-sync prosector report demo-macho -o "$out/demo-macho.html")
  macho=1
else
  echo "site.sh: MACHO_DEMO is unset or not a file; skipping the Mach-O demo (no demo-macho.html)" >&2
  macho=0
fi
cp "$root/site/index.html" "$out/index.html"
[ "$pe" = 1 ] || sed -i '/demo-pe\.html/d' "$out/index.html"
[ "$macho" = 1 ] || sed -i '/demo-macho\.html/d' "$out/index.html"
cp "$root"/assets/*.png "$out/"
