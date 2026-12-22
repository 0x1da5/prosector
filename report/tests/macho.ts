// The real-page specs for Mach-O and universal files, until the reader lands (0.5 Task 7 runs beside it): the bytes are
// built here (a Mach-O header's magic and cputype, a few instruction bytes, a string; a universal file's fat header and
// arch table around them), `prosector report` writes the page, and the page's layout data is swapped for the hand-built
// model (viewer/tests/machoModel.ts). The page's policy hashes only its script and style, so the swap keeps it whole.
// A universal page also gets one Body block per member (`data-slice`, `data-walk`), as report.py writes them.
import type { LayoutModel3 } from '../../viewer/model'
import { CSTRING_OFF, SLICE_AT, TEXT_OFF, THIN_SIZE } from '../../viewer/tests/machoModel'

const CPU: Record<string, number> = { x86_64: 0x1000007, arm64: 0x100000c }
const CODE: Record<string, number[]> = { x86_64: [0x31, 0xc0, 0xc3, 0x90], arm64: [0xc0, 0x03, 0x5f, 0xd6] }

/** One member's bytes: the 64-bit little-endian magic, its cputype, code at __text and `hello from <machine>` at
 * __cstring; a member that is not read (null) is zeros. */
export function thinBytes(machine: string | null): Buffer {
  const b = Buffer.alloc(THIN_SIZE)
  if (machine === null) return b
  b.writeUInt32LE(0xfeedfacf, 0)
  b.writeUInt32LE(CPU[machine] ?? 0, 4)
  Buffer.from(CODE[machine] ?? [0]).copy(b, TEXT_OFF)
  b.write(`hello from ${machine}\0`, CSTRING_OFF, 'latin1')
  return b
}

/** A universal file: the fat header and arch table (big-endian), each member at SLICE_AT(i). */
export function fatBytes(members: (string | null)[]): Buffer {
  const b = Buffer.alloc(SLICE_AT(members.length - 1) + THIN_SIZE)
  b.writeUInt32BE(0xcafebabe, 0)
  b.writeUInt32BE(members.length, 4)
  members.forEach((m, i) => {
    const at = 8 + 20 * i
    b.writeUInt32BE((m && CPU[m]) ?? 0x12, at)
    b.writeUInt32BE(SLICE_AT(i), at + 8)
    b.writeUInt32BE(THIN_SIZE, at + 12)
    b.writeUInt32BE(14, at + 16)
    thinBytes(m).copy(b, SLICE_AT(i))
  })
  return b
}

/** JSON that stays text inside a script element (report.py's `_json_text`). */
function jsonText(v: unknown): string {
  return JSON.stringify(v).replace(/[<>&\u2028\u2029]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)
}

/** `html` (a page `prosector report` wrote) with its layout data replaced by `model`; for a universal file, each member
 * a facts block and a listing block (`data-slice`); each listing block carries `data-walk` ("1" for `walked`). */
export function swapModel(html: string, model: LayoutModel3, walked: number[] = []): string {
  const open = '<script type="application/json" id="prosector-layout-data">'
  const at = html.indexOf(open)
  const end = html.indexOf('</script>', at)
  if (at < 0 || end < 0) throw new Error('no layout data in the page')
  let out = html.slice(0, at + open.length) + jsonText(model) + html.slice(end)
  for (const s of model.slices ?? []) {
    const walk = walked.includes(s.index) ? '1' : '0'
    const name = s.layout?.machine_name ?? 'not read'
    out = out
      .replace('<div class="r-views"', `<dl class="r-facts" data-slice="${s.index}"><dt>member</dt><dd>${s.index} ${name}</dd></dl>\n<div class="r-views"`)
      .replace('<div id="r-view-disassembly" class="r-view">', `<div id="r-view-disassembly" class="r-view">\n<p class="r-cap" data-slice="${s.index}" data-walk="${walk}">listing of member ${s.index}</p>`)
  }
  return out
}
