#!/usr/bin/env bash
# Builds the four wheels, checks the report's script is inside prosector's, installs them into a fresh venv and runs
# `prosector inspect`, `disasm` and `report` and the content-reader module on a test ELF built from source. Run after `npm run build`.
# Usage: scripts/check-wheel.sh [work dir]   (default: a temporary dir; the venv, the ELF and the page go there)
# It deletes and rebuilds dist/ in the checkout.
set -euo pipefail
cd "$(dirname "$0")/.."
work=${1:-$(mktemp -d)}
mkdir -p "$work"

test -s src/prosector/_bundle/report.js || { echo "the report's script is not built: npm ci && npm run build" >&2; exit 1; }
echo "check-wheel: replacing dist/ with fresh wheels"
rm -rf dist
uv build --all-packages --out-dir dist
whl=$(ls dist/prosector-*.whl)
python3 -m zipfile -l "$whl" | grep -E 'prosector/_bundle/report\.(js|css)' || { echo "no bundle in $whl" >&2; exit 1; }

uv venv --quiet --python 3.12 "$work/venv"
VIRTUAL_ENV="$work/venv" uv pip install --quiet dist/*.whl
# the test ELF: the disassembler's test builder (struct around hand-assembled bytes): call, ret, int3, nop, ret
uv run --no-sync python - "$work/a.elf" <<'PY'
import sys
sys.path.insert(0, "tools/disassembler/tests")
from elfbuild import BASE, CODE_OFF, Spec, Sym, build
syms = [Sym("main", BASE + CODE_OFF), Sym("helper", BASE + CODE_OFF + 7)]
open(sys.argv[1], "wb").write(build(Spec(code=b"\xe8\x02\x00\x00\x00\xc3\xcc\x90\xc3", symbols=syms)))
PY
bin=$work/venv/bin
"$bin/prosector" inspect "$work/a.elf"
"$bin/prosector" disasm "$work/a.elf"
"$bin/prosector" inspect --json "$work/a.elf" | "$bin/python" -c 'import json,sys; print("inspect --json:", json.load(sys.stdin)["schema"])'
"$bin/prosector" disasm --json "$work/a.elf" | "$bin/python" -c 'import json,sys; print("disasm --json:", json.load(sys.stdin)["schema"])'
"$bin/prosector" report "$work/a.elf" -o "$work/a.html"
grep -q 'prosectorReport' "$work/a.html" || { echo "the page has no viewer script" >&2; exit 1; }
"$bin/python" -m content_reader hashes "$work/a.elf" | "$bin/python" -c 'import json,sys; print("hashes:", json.load(sys.stdin)["schema"])'
"$bin/python" -m content_reader strings "$work/a.elf" | "$bin/python" -c 'import json,sys; print("strings:", json.load(sys.stdin)["schema"])'
echo "report: $work/a.html ($(wc -c <"$work/a.html") bytes), the viewer's script inside"
# the app and the menu entry from the installed wheel
XDG_DATA_HOME="$work/data" "$bin/prosector" desktop-install
test -f "$work/data/applications/prosector.desktop" -a -f "$work/data/icons/hicolor/scalable/apps/prosector.svg" ||
  { echo "desktop-install wrote no menu entry or icon" >&2; exit 1; }
"$bin/prosector" app --no-browser >"$work/app.out" &
app_pid=$!
trap 'kill "$app_pid" 2>/dev/null || true' EXIT
for _ in $(seq 50); do grep -q 'launch.html' "$work/app.out" && break; sleep 0.1; done
launch=$(sed -n 's/^prosector app: open \(.*\) (readable only by you)$/\1/p' "$work/app.out")
url=$(grep -o 'http://127.0.0.1:[0-9]*/' "$launch" | head -n 1)  # the launch page names the port
"$bin/python" -c 'import sys,urllib.request; print("app: GET / ->", urllib.request.urlopen(sys.argv[1], timeout=5).status)' "$url"
kill "$app_pid"
wait "$app_pid" || true
echo "check-wheel: ok"
