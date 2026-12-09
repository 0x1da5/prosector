/** The one painter of the file-offset strip, for every view: the underlay (the byte image or entropy across the strip,
 * or an entropy spine down the left), the section rules (one per pixel row), and the host's binned ticks. Reads only
 * the block summary, the regions and the tick bins; never a byte of the file. */
import { ruleRows, type Range, type StripRegion } from './geometry'
import { paintMinimap, parseColour, readMinimapColours, type MinimapMode } from './minimap'
import type { BlockSummary, TickBins, TickStyle } from './source'

/** Image: the byte-class image or entropy across the strip. Spine: an entropy band down the left, marks to its right. */
export type Underlay = { kind: 'image'; mode: MinimapMode } | { kind: 'spine' }

/** CSS px of the spine band. */
export const SPINE_PX = 9
/** CSS px between the spine and the ticks, and right of them. */
const PAD = 3

export interface PaintInput {
  blocks: BlockSummary | null | undefined
  size: number
  range: Range
  underlay: Underlay
  regions: readonly StripRegion[]
  ticks?: TickBins | null
  /** each tick kind's colour and column (required with `ticks`) */
  tickStyle?: (kind: string) => TickStyle
  /** a filter is on: bins without a hit fade */
  filtered?: boolean
}

/** Paint the strip into `canvas`, sized to `host` (device pixels); colours from the palette tokens in effect at `host`. */
export function paintStrip(canvas: HTMLCanvasElement, host: HTMLElement, p: PaintInput): void {
  const dpr = window.devicePixelRatio || 1
  const w = Math.max(1, Math.round(host.clientWidth * dpr))
  const h = Math.max(1, Math.round(host.clientHeight * dpr))
  canvas.width = w
  canvas.height = h
  const ctx = canvas.getContext('2d')
  if (!ctx) return
  const colours = readMinimapColours(host)
  const whole = p.blocks ? { ...p.blocks, size: p.blocks.size ?? p.size } : null
  const [r, g, b] = colours.bg
  ctx.fillStyle = `rgb(${r} ${g} ${b})`
  ctx.fillRect(0, 0, w, h)
  if (p.underlay.kind === 'image') {
    if (whole) {
      const img = ctx.createImageData(w, h)
      paintMinimap(img, colours, whole, p.underlay.mode, p.range)
      ctx.putImageData(img, 0, 0)
    }
  } else {
    const sw = Math.max(1, Math.round(SPINE_PX * dpr))
    if (whole) {
      const img = ctx.createImageData(sw, h)
      paintMinimap(img, colours, whole, 'entropy', p.range)
      ctx.putImageData(img, 0, 0)
    }
    ctx.fillStyle = colours.line
    ctx.globalAlpha = 0.35
    ctx.fillRect(sw, 0, Math.max(1, Math.round(dpr)), h)
    ctx.globalAlpha = 1
  }
  const x0 = p.underlay.kind === 'spine' ? Math.round((SPINE_PX + PAD) * dpr) : 0
  // ticks binned for another range (a zoom or resize whose answer has not come) are not drawn in the wrong places
  const t = p.ticks && p.ticks.start === p.range.start && p.ticks.end === p.range.end ? p.ticks : null
  if (t && p.tickStyle) {
    paintTicks(ctx, host, t, p.tickStyle, x0, w - Math.round(PAD * dpr), h, dpr, !!p.filtered)
    if (t.truncated) paintUnrecorded(ctx, host, t.truncated.last_offset, p.range, x0, w, h, dpr)
  }
  // section rules: a faint line across and a short solid tick at the left of the area, one per pixel row
  ctx.fillStyle = colours.line
  const lh = Math.max(1, Math.round(dpr))
  for (const y of ruleRows(p.regions, p.range, h)) {
    ctx.globalAlpha = 0.5
    ctx.fillRect(x0, y, w - x0, lh)
    ctx.globalAlpha = 1
    ctx.fillRect(x0, y, Math.round(8 * dpr), Math.max(2, Math.round(2 * dpr)))
  }
}

/** One tick per bin and kind, in the kind's colour and column; with a filter on, bins without a hit fade. */
function paintTicks(ctx: CanvasRenderingContext2D, host: HTMLElement, t: TickBins, tickStyle: (kind: string) => TickStyle, x0: number, x1: number, h: number, dpr: number, filtered: boolean) {
  const cs = getComputedStyle(host)
  const fade = cs.getPropertyValue('--lm-muted').trim() || '#888'
  const styles = t.kinds.map((k) => {
    const s = tickStyle(k)
    const c = parseColour(cs.getPropertyValue(s.token) || '#888')
    return { ...s, css: `rgb(${c[0]} ${c[1]} ${c[2]})` }
  })
  const width = Math.max(1, x1 - x0)
  // at least 2 px tall, so one item of a kind reads at a glance
  const th = Math.max(Math.round(2 * dpr), Math.round(h / Math.max(1, t.rows)))
  for (const b of t.bins) {
    const y = Math.floor((b.row / Math.max(1, t.rows)) * h)
    const dim = filtered && b.hits === 0
    // the first kind (the catch-all) first, the others over it
    for (let k = 0; k < b.counts.length; k++) {
      if (!b.counts[k]) continue
      const s = styles[k] ?? styles[0]
      const a = x0 + Math.round(s.x0 * width)
      const z = x0 + Math.round(s.x1 * width)
      ctx.globalAlpha = dim ? 0.22 : k === 0 ? 0.85 : 1
      ctx.fillStyle = dim ? fade : s.css
      if (s.dashed) for (let x = a; x < z; x += 2 * Math.max(1, Math.round(dpr))) ctx.fillRect(x, y, Math.max(1, Math.round(dpr)), th)
      else ctx.fillRect(a, y, Math.max(1, z - a), th)
    }
  }
  ctx.globalAlpha = 1
}

/** Past the last recorded item nothing was recorded (the host's cap): a sparse cross-hatch over the tick area,
 * distinct from the faded ticks and the empty background, so it never reads as "none". */
function paintUnrecorded(ctx: CanvasRenderingContext2D, host: HTMLElement, last: number | null, r: Range, x0: number, w: number, h: number, dpr: number) {
  const from = last === null ? r.start : last + 1
  if (from >= r.end) return
  const y0 = Math.max(0, Math.floor(((from - r.start) / Math.max(1, r.end - r.start)) * h))
  const cs = getComputedStyle(host)
  ctx.save()
  ctx.beginPath()
  ctx.rect(x0, y0, w - x0, h - y0)
  ctx.clip()
  ctx.strokeStyle = cs.getPropertyValue('--lm-muted').trim() || '#888'
  ctx.globalAlpha = 0.55
  ctx.lineWidth = Math.max(1, Math.round(dpr))
  const step = Math.round(6 * dpr)
  ctx.beginPath()
  for (let k = -w; k < h + w; k += step) {
    ctx.moveTo(x0, y0 + k)
    ctx.lineTo(w, y0 + k - (w - x0))
    ctx.moveTo(x0, y0 + k)
    ctx.lineTo(w, y0 + k + (w - x0))
  }
  ctx.stroke()
  ctx.globalAlpha = 1
  ctx.fillStyle = ctx.strokeStyle
  ctx.fillRect(x0, y0, w - x0, Math.max(1, Math.round(dpr)))
  ctx.restore()
}
