/** The shared file-offset strip: the whole file (or one section, zoomed) top to bottom by byte offset, so a place means
 * the same in every view that shows it. It is the strip (one canvas painter: underlay, section rules, binned ticks),
 * section labels, a zoom to one section (double-click or z), the view's box, the mark lane, and the hover readout with a
 * peek.
 *
 * Use: the host builds a `StripModel`, keeps a `Zoom | null` in the view, and passes the visible byte range as
 * `viewport` and a seek handler as `onSeek`. Everything else is optional. */
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent as RKeyboardEvent, type PointerEvent as RPointerEvent, type ReactNode } from 'react'
import { offToY, placeLabels, regionAt, yToOff, type Range, type StripMark, type StripModel, type StripRegion } from './geometry'
import { hex } from './hexText'
import { showInvisible } from '../invisible'
import { MarkLane } from './MarkLane'
import { Readout } from './Readout'
import type { TickBins, TickStyle } from './source'
import { paintStrip, type Underlay } from './stripPaint'
import { useThemeTick } from './useThemeTick'
import './hex.css'
import './minimap.css'
import { useAnchoredPopover } from './useAnchoredPopover'

/** A zoomed strip: the section's range and its name (said in the bar and the readout). */
export type Zoom = Range & { name: string }

/** Ticks come with their style or not at all: a host cannot pass one without the other. */
export type FileStripProps = FileStripBase & ({ ticks?: null; tickStyle?: undefined } | { ticks: TickBins | null; tickStyle: (kind: string) => TickStyle })

interface FileStripBase {
  model: StripModel
  underlay: Underlay
  /** the bytes the view shows now (the box); none: no box */
  viewport?: Range | null
  /** move the view so `off` is at its top (a click, a drag of the box) */
  onSeek?: (off: number) => void
  /** marks the view adds (search or filter hits) */
  extra?: readonly StripMark[]
  /** a filter is on: ticks of bins without a hit fade */
  filtered?: boolean
  zoom: Zoom | null
  onZoom: (z: Zoom | null) => void
  /** the view's own readout lines for the hovered offset */
  readoutLines?: (off: number) => ReactNode
  /** keys on the strip (the hex view scrolls its rows); without it the arrows, Page Up / Down, Home and End seek through
   * `onSeek`. Escape and z (zoom) come first */
  onKeyDown?: (e: RKeyboardEvent<HTMLCanvasElement>) => void
  /** a paged list: a drag moves the view live (the view's seek reads a page once the pointer pauses), and the box
   * follows the pointer meanwhile, never snapping back while a page is on its way */
  paged?: boolean
  /** draw the box as an outline (what the strip paints under it stays readable) */
  boxOutline?: boolean
  /** the hex peek in the readout (default on; never on a phone) */
  peek?: boolean
  /** the strip's pixel height when it changes (a host that bins ticks asks for that many bins) */
  onHeight?: (h: number) => void
  testId?: string
  boxTestId?: string
  /** data-mode on the strip (the hex view: bytes / entropy / none) */
  mode?: string
  label?: string
  title?: string
  /** the offset the slider is at (aria-valuenow); default the viewport's start */
  valueNow?: number
}

const narrow = () => typeof window !== 'undefined' && window.matchMedia('(max-width: 720px)').matches

const STEP_SMALL = 100 // arrow keys: 1/100 of the shown range
const STEP_PAGE = 10 // Page Up / Down: 1/10

type Tip = { y: number; off: number; src: 'hover' | 'focus' | 'tap' }

export function FileStrip(p: FileStripProps) {
  const { model, zoom, onZoom, viewport, onSeek, onHeight } = p
  const size = Math.max(1, model.size)
  const range: Range = zoom ?? { start: 0, end: size }
  const host = useRef<HTMLDivElement>(null)
  const canvas = useRef<HTMLCanvasElement>(null)
  const [h, setH] = useState(0)
  const [tip, setTip] = useState<Tip | null>(null)
  const [drag, setDrag] = useState(false)
  // a paged list: the box follows the pointer while dragging, whatever page the view holds yet
  const [dragTop, setDragTop] = useState<number | null>(null)
  const grab = useRef(0)
  const [touch, setTouch] = useState(() => typeof window !== 'undefined' && window.matchMedia('(hover: none)').matches)
  const theme = useThemeTick()

  useLayoutEffect(() => {
    const el = host.current
    if (!el) return
    const measure = () => setH(el.clientHeight)
    measure()
    const ro = new ResizeObserver(measure)
    ro.observe(el)
    return () => ro.disconnect()
  }, [])
  useEffect(() => {
    if (h) onHeight?.(h)
  }, [h, onHeight])
  // a tapped readout stays until a tap elsewhere (or Escape): the one popover behaviour, the strip its box
  const sticky = tip?.src === 'tap'
  const { ref: wrapRef } = useAnchoredPopover(null, sticky, () => setTip(null), { place: false })

  const { ticks, tickStyle, filtered } = p
  // the underlay by value: a new object each render must not repaint the strip
  const under = p.underlay.kind === 'image' ? p.underlay.mode : 'spine'
  const rs = range.start
  const re = range.end
  useEffect(() => {
    const c = canvas.current
    const el = host.current
    if (!c || !el || !h) return
    const underlay: Underlay = under === 'spine' ? { kind: 'spine' } : { kind: 'image', mode: under }
    paintStrip(c, el, { blocks: model.blocks, size, range: { start: rs, end: re }, underlay, regions: model.regions, ticks, tickStyle, filtered })
  }, [model.blocks, model.regions, size, rs, re, under, ticks, tickStyle, filtered, h, theme])

  const labels = useMemo(() => (h ? placeLabels(model.regions, { start: rs, end: re }, h) : []), [model.regions, rs, re, h])

  // the box: the view's bytes, clipped to the shown range
  let box: { top: number; h: number } | null = null
  if (viewport && h && viewport.end > rs && viewport.start < re) {
    const top = Math.max(0, offToY(viewport.start, range, h))
    const bot = Math.min(h, offToY(viewport.end, range, h))
    box = { top, h: Math.max(8, bot - top) }
  }
  if (box && dragTop !== null) box = { ...box, top: Math.max(0, Math.min(h - box.h, dragTop)) }
  const yOf = (e: { clientY: number }) => e.clientY - (host.current?.getBoundingClientRect().top ?? 0)
  /** Move the box's top to `y`; a box reaching past the bottom of a whole-file strip shows the end of the file. */
  const seekTo = (y: number) => {
    if (!onSeek || !h) return
    if (!zoom && box && y + box.h >= h) onSeek(size - 1)
    else onSeek(yToOff(Math.max(0, y), range, h))
  }
  const moveBox = (y: number) => {
    if (p.paged) setDragTop(y)
    seekTo(y)
  }
  const onDown = (e: RPointerEvent<HTMLCanvasElement>) => {
    const isTouch = e.pointerType === 'touch'
    setTouch(isTouch)
    const y = yOf(e)
    if (h) setTip({ y, off: yToOff(y, range, h), src: isTouch ? 'tap' : 'hover' })
    if (!onSeek) return
    e.currentTarget.setPointerCapture(e.pointerId)
    setDrag(true)
    if (box && y >= box.top && y <= box.top + box.h) grab.current = y - box.top
    else {
      grab.current = box ? box.h / 2 : 0
      moveBox(y - grab.current)
    }
  }
  const onMove = (e: RPointerEvent) => {
    const y = yOf(e)
    if (drag) moveBox(y - grab.current)
    if (h && (!sticky || drag)) setTip({ y, off: yToOff(y, range, h), src: sticky ? 'tap' : 'hover' })
  }
  const onUp = (e: RPointerEvent<HTMLCanvasElement>) => {
    setDrag(false)
    setDragTop(null)
    if (e.currentTarget.hasPointerCapture(e.pointerId)) e.currentTarget.releasePointerCapture(e.pointerId)
  }
  /** Zoomed: back to the whole file; else zoom to the section holding `off` (the smallest), if any. */
  const toggleZoom = (off: number) => {
    if (zoom) return onZoom(null)
    const s = sectionAt(model.regions, off)
    if (s) onZoom({ start: s.off, end: Math.min(size, s.off + s.size), name: s.name })
  }
  const now = p.valueNow ?? viewport?.start ?? 0
  // the last key's target until the view's place moves (a paged view loads before it gets there)
  const pending = useRef<number | null>(null)
  useEffect(() => {
    pending.current = null
  }, [now])
  const onKey = (e: RKeyboardEvent<HTMLCanvasElement>) => {
    const plain = !e.ctrlKey && !e.metaKey && !e.altKey
    if (plain && ((e.key === 'Escape' && zoom) || e.key === 'z')) {
      e.preventDefault()
      toggleZoom(viewport?.start ?? rs)
      return
    }
    // a key shows the readout at the place when none shows (the pointer left after a click)
    if (!tip) setTip({ y: 0, off: now, src: 'focus' })
    if (p.onKeyDown) return p.onKeyDown(e)
    // no handler from the view: the keys seek through onSeek, in steps of the shown range
    if (!onSeek || !plain) return
    const span = re - rs
    const step: Record<string, number> = { ArrowUp: -1, ArrowLeft: -1, ArrowDown: 1, ArrowRight: 1 }
    const page: Record<string, number> = { PageUp: -1, PageDown: 1 }
    let to: number | null = null
    // a key held before the view caught up steps on from where the last key asked, not from the old place
    const from = pending.current ?? now
    if (e.key in step) to = from + step[e.key] * Math.max(1, Math.floor(span / STEP_SMALL))
    else if (e.key in page) to = from + page[e.key] * Math.max(1, Math.floor(span / STEP_PAGE))
    else if (e.key === 'Home') to = rs
    else if (e.key === 'End') to = re - 1
    if (to === null) return
    e.preventDefault()
    const target = Math.max(rs, Math.min(re - 1, to))
    pending.current = target
    onSeek(target)
  }
  const pick = (m: StripMark, y: number) => {
    onSeek?.(Math.max(rs, Math.min(re - 1, m.off)))
    if (h) setTip({ y, off: m.off, src: touch ? 'tap' : 'hover' })
  }
  // while the strip has focus (and no pointer is on it), the readout follows the place
  const shown: Tip | null = tip?.src === 'focus' && h ? { ...tip, off: Math.max(rs, Math.min(re - 1, now)), y: Math.max(0, Math.min(h, offToY(now, range, h))) } : tip

  return (
    <div className={`mm-wrap${drag ? ' drag' : ''}`} data-testid="mm-strip" ref={wrapRef}>
      <div className="mm-col">
        {zoom && (
          <div className="mm-zoom" data-testid="mm-zoom">
            <button
              type="button"
              className="ghost"
              onClick={() => {
                onZoom(null)
                canvas.current?.focus()
              }}
              title={`zoomed to ${showInvisible(zoom.name)} (${hex(zoom.start)}–${hex(zoom.end - 1)}): back to the whole file (Escape)`}
            >
              ‹ whole file
            </button>
          </div>
        )}
        <div className="mm-row">
          <div className={`hx-mm mm-strip${drag ? ' drag' : ''}`} ref={host} data-testid={p.testId} data-mode={p.mode} data-zoom={zoom ? `${zoom.start}-${zoom.end}` : undefined}>
            <canvas
              ref={canvas}
              role="slider"
              tabIndex={0}
              aria-label={p.label ?? 'file minimap'}
              aria-orientation="vertical"
              aria-valuemin={rs}
              aria-valuemax={re}
              aria-valuenow={now}
              aria-valuetext={`${hex(now)} of ${hex(size)}${zoom ? ` (zoomed to ${showInvisible(zoom.name)})` : ''}`}
              title={p.title ?? 'the whole file by byte offset: click or drag to move; double-click (or z) zooms to the section there'}
              onPointerDown={onDown}
              onPointerMove={onMove}
              onPointerUp={onUp}
              onPointerLeave={() => !drag && !sticky && setTip(null)}
              onKeyDown={onKey}
              onFocus={() => setTip((t) => (t ? t : { y: 0, off: now, src: 'focus' }))}
              onBlur={() => setTip((t) => (t?.src === 'focus' ? null : t))}
              onDoubleClick={(e) => {
                if (h) toggleZoom(yToOff(yOf(e), range, h))
              }}
            />
            <div className="mm-labels">
              {labels.map((l, i) =>
                l.fit || l.hoverY !== null ? (
                  <span key={i} className={`mm-label${l.fit ? ' fit' : ''}`} style={{ top: l.fit ? l.y : (l.hoverY ?? l.y) }} data-testid="mm-label">
                    {short(showInvisible(l.region.name))}
                  </span>
                ) : null,
              )}
            </div>
            {box && <div className={`hx-mm-box${p.boxOutline ? ' mm-box-outline' : ''}`} style={{ top: box.top, height: box.h }} data-testid={p.boxTestId} />}
          </div>
          <MarkLane marks={[...model.marks, ...(p.extra ?? [])]} styles={model.styles} range={range} h={h} onPick={pick} onPointerMove={onMove} onPointerLeave={() => !sticky && setTip(null)} />
        </div>
      </div>
      {shown && h > 0 && (
        <Readout
          model={model}
          off={shown.off}
          y={shown.y + (zoom ? 24 : 0)}
          h={h}
          range={range}
          zoomName={zoom?.name}
          extra={p.extra}
          announce={shown.src === 'focus'}
          lines={
            <>
              {p.readoutLines?.(shown.off)}
              <ZoomHint zoom={zoom} section={zoom ? null : sectionAt(model.regions, shown.off)} touch={touch} />
            </>
          }
          peek={p.peek !== false && !narrow()}
        />
      )}
    </div>
  )
}

function ZoomHint({ zoom, section, touch }: { zoom: Zoom | null; section: StripRegion | null; touch: boolean }) {
  if (!zoom && !section) return null
  const dbl = touch ? 'double-tap' : 'double-click'
  return <div className="mm-readout-m muted mm-zoom-hint">{zoom ? `${dbl} or Escape: the whole file` : `${dbl}: zoom to ${showInvisible(section!.name)}`}</div>
}

/** The smallest section holding `off` (zoom works on sections, not segments). */
function sectionAt(regions: readonly StripRegion[], off: number): StripRegion | null {
  const r = regionAt(regions.filter((x) => x.kind === 'section'), off)
  return r && r.size > 0 ? r : null
}

const short = (s: string) => (s.length > 9 ? `${s.slice(0, 8)}…` : s)
