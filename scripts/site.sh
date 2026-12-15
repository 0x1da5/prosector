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
cp "$root/site/index.html" "$out/index.html"
cp "$root"/assets/*.png "$out/"
