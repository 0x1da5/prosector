/** The minimap painter: the whole file, drawn from the host's block summary (per-block byte-class counts and the fine
 * entropy profile). No byte of the file is read here. */
import { CLASS_TOKENS } from './byteClass'
import type { BlockSummary } from './source'

export type RGB = [number, number, number]
export type MinimapMode = 'bytes' | 'entropy'

export interface MinimapColours {
  /** per byte class, in `CLASS_NAMES` order */
  cls: RGB[]
  bg: RGB
  /** entropy ramp at 0, 3, 5, 6.5, 7.6 and 8 bits per byte */
  ent: RGB[]
  /** section ticks */
  line: string
}

const GREY: RGB = [128, 128, 128]

/** A CSS colour as the palette writes it (#rgb, #rrggbb, #rrggbbaa, rgb()/rgba()) to RGB; alpha is dropped. */
export function parseColour(s: string): RGB {
  const t = s.trim()
  const m = /^rgba?\(\s*([\d.]+)[\s,]+([\d.]+)[\s,]+([\d.]+)/.exec(t)
  if (m) return [Number(m[1]), Number(m[2]), Number(m[3])]
  const h = t.replace('#', '')
  const x = h.length === 3 || h.length === 4 ? h.slice(0, 3).replace(/./g, (c) => c + c) : h.slice(0, 6)
  if (!/^[0-9a-f]{6}$/i.test(x)) return GREY
  const n = parseInt(x, 16)
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255]
}

/** The minimap colours from the palette tokens (`--lm-hx-mm-*`, `--lm-hx-ent-*`) in effect at `el`. */
export function readMinimapColours(el: Element): MinimapColours {
  const cs = getComputedStyle(el)
  const v = (k: string) => cs.getPropertyValue(k)
  return {
    cls: CLASS_TOKENS.map((n) => parseColour(v(`--lm-hx-mm-${n}`))),
    bg: parseColour(v('--lm-hx-mm-bg')),
    ent: [0, 1, 2, 3, 4, 5].map((i) => parseColour(v(`--lm-hx-ent-${i}`))),
    line: v('--lm-hx-mm-sec').trim() || '#808080',
  }
}

const STOPS = [0, 3, 5, 6.5, 7.6, 8]
export function entropyRgb(c: MinimapColours, e: number): RGB {
  let i = 0
  while (i < STOPS.length - 2 && e > STOPS[i + 1]) i++
  const t = Math.max(0, Math.min(1, (e - STOPS[i]) / (STOPS[i + 1] - STOPS[i])))
  const a = c.ent[i]
  const b = c.ent[i + 1]
  return [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, a[2] + (b[2] - a[2]) * t]
}

/** What the minimap can draw from this summary, given what the reader asked for; null when nothing is stored. */
export function minimapModeOf(b: BlockSummary | null | undefined, want: MinimapMode): MinimapMode | null {
  if (!b?.held || !b.size) return null
  if (want === 'bytes' && b.classes?.counts.length) return 'bytes'
  if (b.fine?.values.length || b.coarse?.length) return 'entropy'
  return null
}

/** Why the minimap shows less than asked, or nothing (null when it shows what was asked). */
export function minimapNote(b: BlockSummary | null | undefined, want: MinimapMode): string | null {
  if (b === undefined || (b && !b.held)) return null
  if (b === null) return 'block summary could not be read: no minimap'
  const mode = minimapModeOf(b, want)
  if (!mode) return 'no block profile stored: no minimap'
  const coarse = mode === 'entropy' && !b.fine?.values.length ? ' (the 64 stored points)' : ''
  if (want === 'bytes' && mode === 'entropy') return `no byte-class summary stored: minimap by entropy${coarse}`
  return coarse ? `minimap by entropy${coarse}` : null
}

// printable, control, high and 0xff first; 0x00 last, so padding reads as the quiet end of each bar
const ORDER = [1, 2, 4, 3, 0]

/** Paint the whole file (or `range` of it, a zoomed strip) into `img` (device pixels). `bytes`: each pixel row is a bar split by the class shares of the
 * blocks it covers, weighted by `classes.counts`. `entropy`: each pixel row is the `--lm-hx-ent-*` ramp colour of the mean
 * fine entropy of the blocks it covers, falling back to the 64 coarse points. Nothing stored: the background. */
export function paintMinimap(img: ImageData, colours: MinimapColours, blocks: BlockSummary, mode: MinimapMode, range?: { start: number; end: number }): void {
  const { width: w, height: h, data } = img
  const put = (x0: number, x1: number, y: number, c: RGB) => {
    for (let x = x0; x < x1; x++) {
      const k = (y * w + x) * 4
      data[k] = c[0]
      data[k + 1] = c[1]
      data[k + 2] = c[2]
      data[k + 3] = 255
    }
  }
  const size = blocks.size ?? 0
  const real = minimapModeOf(blocks, mode)
  for (let y = 0; y < h; y++) put(0, w, y, colours.bg)
  if (!size || !real) return
  const r0 = range ? Math.max(0, range.start) : 0
  const len = range ? Math.max(1, Math.min(size, range.end) - r0) : size
  const span = (y: number): [number, number] => {
    const a = r0 + Math.floor((y / h) * len)
    return [a, Math.max(a + 1, r0 + Math.floor(((y + 1) / h) * len))]
  }

  if (real === 'bytes') {
    const { block_size: bs, counts } = blocks.classes!
    const cnt = new Float64Array(5)
    for (let y = 0; y < h; y++) {
      const [a, b] = span(y)
      const i0 = Math.min(counts.length - 1, Math.floor(a / bs))
      const i1 = Math.min(counts.length - 1, Math.floor((b - 1) / bs))
      cnt.fill(0)
      let n = 0
      for (let i = i0; i <= i1; i++) {
        const row = counts[i]
        for (let k = 0; k < 5; k++) {
          cnt[k] += row[k] ?? 0
          n += row[k] ?? 0
        }
      }
      if (!n) continue
      let x = 0
      let acc = 0
      for (const k of ORDER) {
        if (!cnt[k]) continue
        acc += cnt[k]
        const x1 = k === 0 ? w : Math.round((acc / n) * w)
        put(x, x1, y, colours.cls[k])
        x = x1
      }
    }
    return
  }

  const fine = blocks.fine?.values.length ? blocks.fine : null
  const values = fine ? fine.values : blocks.coarse!
  const bs = fine ? fine.block_size : Math.ceil(size / values.length)
  for (let y = 0; y < h; y++) {
    const [a, b] = span(y)
    const i0 = Math.min(values.length - 1, Math.floor(a / bs))
    const i1 = Math.min(values.length - 1, Math.floor((b - 1) / bs))
    let sum = 0
    for (let i = i0; i <= i1; i++) sum += values[i]
    put(0, w, y, entropyRgb(colours, sum / (i1 - i0 + 1)))
  }
}
