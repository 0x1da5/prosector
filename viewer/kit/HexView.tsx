/** The hex view. Byte-class colours (the same in the hex column, the ASCII column, the legend and the minimap), an
 * optional tint by section, a minimap of the whole file drawn from the host's block summary, folded runs of one byte
 * value, and a virtualised grid whose bytes come only from bounded windows (the host's `HexSource`) around the visible
 * rows. Read-only: bytes are rendered as text nodes; nothing here downloads or runs anything. The host supplies the
 * data, the help content ("?") and any notes; the kit has no API client of its own. */
import {
  memo,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as RKeyboardEvent,
  type MouseEvent as RMouseEvent,
  type PointerEvent as RPointerEvent,
  type ReactNode,
} from 'react'
import { asciiOf, CLASS_LABELS, CLASS_NAMES, classOf } from './byteClass'
import { byteHex, hex } from './hexText'
import { FileStrip, type Zoom } from './FileStrip'
import type { StripModel } from './geometry'
import { cachedWindow, useHexWindows, windowErrorIn } from './hexCache'
import { buildRows, foldText, rowAt, rowEnd, rowOf, type FoldRow, type RowModel } from './hexRows'
import { jumpTop, maxTop, scrollScale, shiftFor, type ScrollScale } from './hexScroll'
import { BUFFER, windowFor } from './hexWindow'
import { showInvisible } from '../invisible'
import { minimapModeOf, minimapNote, type MinimapMode } from './minimap'
import { MAX_WINDOW, WIDTHS, type BlockSummary, type HexSource } from './source'
import './hex.css'

const ROW_H = 18
/** How long a step's scroll keeps later scrolls relative (see onScroll). */
const STEP_TAIL_MS = 120
/** How long after its input event a step's animation may run on (see `stepping`). */
const STEP_MAX_MS = 1000
/** A row's offset: `0x` and 8 hex digits. */
const off8 = (n: number) => `0x${n.toString(16).padStart(8, '0')}`
const OFF_CH = 10
/** Bytes per row: the widest of WIDTHS that fits, never more than 16. */
const MAX_BPR = 16
const h2 = (b: number | null) => (b === null ? '··' : byteHex(b))
const ch1 = (b: number | null) => (b === null ? ' ' : asciiOf(b))
/** characters the hex column takes for a row of n bytes: "xx " per byte, one extra space every 8 */
const hexChars = (n: number) => 3 * n - 1 + Math.max(0, Math.ceil(n / 8) - 1)
const byteCol = (i: number) => 3 * i + Math.floor(i / 8)
const sep = (i: number, len: number) => (i < len - 1 ? ((i + 1) % 8 === 0 ? '  ' : ' ') : '')

/** A named byte range of the file (a section of its layout): the tint by section and the hover line name it. */
export interface HexSection {
  offset: number
  size: number
  name: string
}
type Section = HexSection & { tint: number }
type ColourMode = 'bytes' | 'section'

/** The innermost section holding `off` (binary search for the last start ≤ off, then a short look back). */
function sectionAt(secs: Section[], off: number): Section | null {
  let lo = 0
  let hi = secs.length - 1
  let best = -1
  while (lo <= hi) {
    const m = (lo + hi) >> 1
    if (secs[m].offset <= off) {
      best = m
      lo = m + 1
    } else hi = m - 1
  }
  let hit: Section | null = null
  for (let i = best; i >= 0 && i >= best - 8; i--) {
    const s = secs[i]
    if (off < s.offset + s.size && (!hit || s.size < hit.size)) hit = s
  }
  return hit
}

interface RowProps {
  /** the windows the row's bytes lie in: `w0` starts at `ws`, `w1` right after it (a row may cross into it) */
  ws: number
  w0: Uint8Array | null
  w1: Uint8Array | null
  start: number
  len: number
  y: number
  secs: Section[] | null // set when tinting by section
  hover: number // -1 or an offset in this row
  mark: number // -1 or an offset in this row
  /** the host's shaded range [rlo, rhi) (e.g. a picked structure); -1, -1 for none */
  rlo: number
  rhi: number
  plain: boolean // fast scrolling: one text node per column, coloured again when the scroll settles
}

/** One byte row: consecutive bytes of one class (and section) share a span, so a row is a handful of text nodes. */
const ByteRow = memo(function ByteRow({ ws, w0, w1, start, len, y, secs, hover, mark, rlo, rhi, plain }: RowProps) {
  const byteAt = (off: number): number | null => {
    const i = off - ws
    const w = i < MAX_WINDOW ? w0 : w1
    const j = i < MAX_WINDOW ? i : i - MAX_WINDOW
    return w && j < w.length ? w[j] : null
  }
  if (plain) {
    let hexT = ''
    let ascT = ''
    for (let i = 0; i < len; i++) {
      const b = byteAt(start + i)
      hexT += h2(b) + sep(i, len)
      ascT += ch1(b)
    }
    return (
      <div className="hx-row plain" style={{ transform: `translateY(${y}px)` }} data-start={start} data-len={len}>
        <span className="o">{off8(start)}</span>
        <span className="h">{hexT}</span>
        <span className="a">{ascT}</span>
      </div>
    )
  }
  const hexParts: ReactNode[] = []
  const ascParts: ReactNode[] = []
  let cur = ''
  let hexBuf = ''
  let ascBuf = ''
  let k = 0
  let solo = -1
  const flush = () => {
    if (!hexBuf) return
    const off = solo >= 0 ? solo : undefined
    const cls = `${cur}${solo >= 0 && solo === mark ? ' hx-mark' : ''}${solo >= 0 && solo === hover ? ' hov' : ''}`
    hexParts.push(
      <span key={k} className={cls} data-off={off}>
        {hexBuf}
      </span>,
    )
    ascParts.push(
      <span key={k} className={cls}>
        {ascBuf}
      </span>,
    )
    k++
    hexBuf = ''
    ascBuf = ''
  }
  for (let i = 0; i < len; i++) {
    const off = start + i
    const b = byteAt(off)
    let cls = b === null ? 'c-miss' : `c-${CLASS_NAMES[classOf(b)]}`
    if (secs) {
      const s = sectionAt(secs, off)
      if (s) cls += ` hx-s${s.tint}`
    }
    if (off >= rlo && off < rhi) cls += ' hx-rng'
    const alone = off === hover || off === mark
    if (cls !== cur || alone) {
      flush()
      cur = cls
      solo = alone ? off : -1
    }
    hexBuf += h2(b)
    ascBuf += ch1(b)
    const gap = sep(i, len)
    if (alone) {
      flush()
      cur = ''
      solo = -1
      if (gap) hexParts.push(gap)
    } else hexBuf += gap // a separator joins its span, so a tinted section reads as one band
  }
  flush()
  return (
    <div className="hx-row" style={{ transform: `translateY(${y}px)` }} data-start={start} data-len={len}>
      <span className="o">{off8(start)}</span>
      <span className="h">{hexParts}</span>
      <span className="a">{ascParts}</span>
    </div>
  )
})

export interface HexViewProps {
  /** the file's bytes, read in bounded windows */
  source: HexSource
  /** the file's size in bytes */
  size: number
  /** the block summary: the minimap, the folds, and whether bytes are held at all; undefined while loading, null when
   * it could not be read (the bytes are still shown) */
  blocks: BlockSummary | null | undefined
  /** named ranges for the tint by section and the hover line */
  sections?: readonly HexSection[] | null
  /** the file-offset strip's model (regions, marks, their styles) */
  strip: StripModel
  /** the help ("?") the host puts first in the bar: legends and hints live there */
  help?: ReactNode
  /** shown after the fold switch, e.g. a note that the host's list of runs is cut */
  foldNote?: ReactNode
  /** the bytes' accessible name */
  bytesLabel?: string
  /** the "section" colour button's title, with and without sections (the host's words for where they come from) */
  sectionTitles?: { on: string; off: string }
  /** the offset to show (and mark, unless `markAt` is false) */
  at?: number
  /** false: `at` is the place kept from another view, shown at the top without a mark */
  markAt?: boolean
  /** the host's navigation entry: the same `at` is shown again when the entry changes but its query does not (a link
   * followed again after scrolling away); any other change that keeps `at` does not scroll */
  navigation?: { key: string; search: string }
  /** told the offset at the top of the view as it changes (the host's shared place) */
  onPlace?: (off: number) => void
  /** a host-driven jump: each new nonce shows `offset` a few rows below the top and marks it (a pick elsewhere on the
   * host's page); a null offset (a pick with no bytes in the file) only clears the mark */
  jump?: { offset: number | null; nonce: number }
  /** a range the host shades (e.g. a picked structure) */
  range?: { offset: number; size: number } | null
  /** what the marked byte (else the top row) lies in, as display-safe text (escaped by the host), or null for none */
  where?: (off: number) => string | null
  /** the host's pick has no bytes in the file: the bar names it (display-safe text) instead of a cursor */
  noBytes?: string | null
  /** a byte clicked (or Enter on the marked byte, or a go-to): the host picks what owns it */
  onPickByte?: (off: number, how: 'click' | 'enter' | 'go') => void
  /** a shorter view, for a host that shows it beside other panels */
  compact?: boolean
}

/** Renders nothing when the summary says no bytes are held (the host says so in its own words). */
export function HexView({
  source,
  size,
  blocks,
  sections,
  strip,
  help,
  foldNote,
  bytesLabel = 'bytes (text only)',
  sectionTitles = { on: 'tint the background by section (from the layout)', off: 'no section layout for this file' },
  at,
  markAt = true,
  navigation,
  onPlace,
  jump,
  range,
  where,
  noBytes = null,
  onPickByte,
  compact = false,
}: HexViewProps) {
  const sid = source.id
  const [zoom, setZoom] = useState<Zoom | null>(null)
  const held = blocks === undefined ? null : blocks === null || blocks.held
  const repeats = blocks?.repeats ?? null

  const secs: Section[] = useMemo(
    () =>
      (sections ?? [])
        .filter((s) => s.offset < size)
        .sort((a, b) => a.offset - b.offset || b.size - a.size)
        .map((s, i) => ({ ...s, tint: i % 6 })),
    [sections, size],
  )

  const scrollRef = useRef<HTMLDivElement>(null)
  const probeRef = useRef<HTMLSpanElement>(null)
  const [bpr, setBpr] = useState<number | null>(null)
  const chW = useRef(7.2) // px per character, for hover hit-testing
  const [viewH, setViewH] = useState(600)
  const [pos, setPos] = useState({ y: 0, shift: 0 }) // the virtual top (px of rows above the view) and the rows' shift
  const [colour, setColour] = useState<ColourMode>('bytes')
  const [mini, setMini] = useState<MinimapMode>('bytes')
  const [fold, setFold] = useState(true)
  const [expanded, setExpanded] = useState<Set<number>>(() => new Set())
  const [hover, setHover] = useState(-1)
  const [mark, setMark] = useState(-1)
  const markRef = useRef(mark)
  useLayoutEffect(() => {
    markRef.current = mark
  }, [mark])
  const [box, setBox] = useState('')

  // ---- measure: bytes per row from the width; the view and minimap heights
  useLayoutEffect(() => {
    const el = scrollRef.current
    const probe = probeRef.current
    if (!el || !probe) return
    const measure = () => {
      const ch = probe.getBoundingClientRect().width / 10 || 7.2
      chW.current = ch
      const narrow = window.innerWidth <= 720
      const gap = narrow ? 1 : 2
      const avail = el.clientWidth - 2 * (narrow ? 6 : 10) - 4
      let best: number = WIDTHS[0]
      for (const w of WIDTHS) if (w <= MAX_BPR && (OFF_CH + gap + hexChars(w) + gap + 1 + w) * ch <= avail) best = w
      setBpr(best)
      setViewH(el.clientHeight)
    }
    measure()
    const ro = new ResizeObserver(measure)
    ro.observe(el)
    return () => ro.disconnect()
  }, [held])

  const model: RowModel | null = useMemo(
    () => (bpr && held && blocks !== undefined ? buildRows(size, bpr, repeats?.items ?? [], expanded, fold) : null),
    [size, bpr, held, blocks, repeats, expanded, fold],
  )
  const count = model?.count ?? 0
  const folded = model?.folds.length ?? 0
  const modelRef = useRef(model)
  const bodyH = Math.max(0, viewH - ROW_H)
  const visible = Math.max(1, Math.floor(bodyH / ROW_H))
  // past MAX_SCROLL_PX of rows the scroll box is scaled (hexScroll): exact inside a page, proportional on a jump
  const scale = useMemo(() => scrollScale(count * ROW_H, bodyH), [count, bodyH])
  const scaleRef = useRef<ScrollScale>(scale)
  useLayoutEffect(() => {
    modelRef.current = model
    scaleRef.current = scale
  }, [model, scale])
  // the offset at the top of the view: kept across a reflow, a fold or an expand
  const topOff = useRef(0)
  // the place a link or the go-to box asked for, handed to the host until the reader moves the view
  const heldPlace = useRef<number | null>(null)
  const release = () => {
    heldPlace.current = null
  }
  const onPlaceRef = useRef(onPlace)
  useEffect(() => {
    onPlaceRef.current = onPlace
  }, [onPlace])
  const want = useRef<number | null>(null)
  const yRef = useRef(0)
  const lastST = useRef(0)
  const thumb = useRef(false) // the scrollbar is held: follow it proportionally, never move it
  const stepUntil = useRef(0) // until then (performance.now()) a scroll is a step: wheel, key or touch input caused it
  const stepCap = useRef(0) // the latest stepUntil a step's own scrolls may reach: a bound set by the input event

  /** Show virtual top `y`. `write`: set the scrollTop the page of `y` asks for (a jump, or a step into another page);
   * else the rows follow the scrollTop where it is. */
  const put = useCallback((el: HTMLDivElement, y: number, write: boolean) => {
    const s = scaleRef.current
    let v = Math.max(0, Math.min(maxTop(s), y))
    if (s.n <= 1) {
      if (write) el.scrollTop = Math.max(0, y)
      v = el.scrollTop // not scaled: the scrollTop is the top (the browser clamps it)
    } else if (write) {
      const st = v - shiftFor(s, v)
      if (Math.abs(el.scrollTop - st) > 0.5) el.scrollTop = st
    }
    lastST.current = el.scrollTop
    yRef.current = v
    const m = modelRef.current
    if (m?.count) topOff.current = rowAt(m, Math.floor(v / ROW_H)).offset
    const shift = v - el.scrollTop
    setPos((p) => (p.y === v && p.shift === shift ? p : { y: v, shift }))
  }, [])

  // ---- scrolling: one state update per frame. A fling (more than a third of the view in one frame) renders plain rows,
  // one text node per column, and the colours return 120 ms after the scroll settles: building the coloured spans of
  // every row that flies past costs more than a frame (spec §10: smooth at 2 MB); a wheel step stays coloured
  const raf = useRef(0)
  const [fast, setFast] = useState(false)
  const settle = useRef(0)
  const onScroll = useCallback(() => {
    cancelAnimationFrame(raf.current)
    raf.current = requestAnimationFrame(() => {
      const el = scrollRef.current
      if (!el) return
      const s = scaleRef.current
      const st = el.scrollTop
      const d = st - lastST.current
      // scaled: a step (wheel, key, touch, however far) moves the rows exactly as far; any other scroll is the scrollbar
      // dragged (classic or overlay), Home or End: proportional, so the scrollbar's ends are the file's ends, and the
      // scrollbar is left where the reader holds it
      const drag = s.n > 1 && (thumb.current || performance.now() > stepUntil.current)
      let y: number
      if (s.n <= 1) y = st
      else if (Math.abs(d) < 0.5) y = yRef.current // our own scrollTop write
      else y = drag ? jumpTop(s, st) : yRef.current + d
      // a step's own scroll keeps the window open by STEP_TAIL_MS: the browser animates a key or wheel step (smoothly,
      // ~150–200 ms), and its tail frames must stay steps too. Never past stepCap, though: STEP_MAX_MS after the last
      // wheel or key event (3 s after a touch ends), so a scroll that keeps going with no input (an overlay scrollbar
      // dragged right after a step) is taken as steps for at most that long, then follows the scrollbar
      if (!drag && s.n > 1) stepUntil.current = Math.max(stepUntil.current, Math.min(stepCap.current, performance.now() + STEP_TAIL_MS))
      if (Math.abs(y - yRef.current) > el.clientHeight / 3) {
        setFast(true)
        clearTimeout(settle.current)
        settle.current = window.setTimeout(() => setFast(false), 120)
      }
      put(el, y, !drag)
    })
  }, [put])
  useEffect(() => () => (cancelAnimationFrame(raf.current), clearTimeout(settle.current)), [])
  // the scrollbar itself (a press right of the content box): while held, the rows follow it; on release the scrollTop
  // settles on the page of where it was let go
  const onScrollDown = (e: RPointerEvent<HTMLDivElement>) => {
    const el = e.currentTarget
    if (e.clientX - el.getBoundingClientRect().left - el.clientLeft < el.clientWidth) return
    release()
    thumb.current = true
    stepUntil.current = 0
    stepCap.current = 0
    const up = () => {
      window.removeEventListener('pointerup', up)
      window.removeEventListener('pointercancel', up)
      thumb.current = false
      if (scrollRef.current) put(scrollRef.current, yRef.current, true)
    }
    window.addEventListener('pointerup', up)
    window.addEventListener('pointercancel', up)
  }
  /** Input that scrolls by steps: what it scrolls in the next `ms` is relative, and its animation's own scrolls may
   * extend that up to max(ms, STEP_MAX_MS) after the input. A touch fling coasts on after the finger lifts, hence the
   * 3 s after touchend; on a hybrid device (touch screen and mouse) a scrollbar drag begun within 3 s of a touch ending
   * is taken as steps until those 3 s are up, an accepted cost (the rows still move, 1:1, then follow the scrollbar). */
  const stepping = (ms: number) => () => {
    const now = performance.now()
    stepUntil.current = Math.max(stepUntil.current, now + ms)
    stepCap.current = Math.max(stepCap.current, now + Math.max(ms, STEP_MAX_MS))
  }
  const onScrollKey = (e: RKeyboardEvent) => {
    if (e.key !== 'Enter' && e.key !== 'Tab') release()
    if (onPickByte && e.key === 'Enter' && markRef.current >= 0) {
      e.preventDefault()
      onPickByte(markRef.current, 'enter')
      return
    }
    if (e.key === 'Home' || e.key === 'End') stepUntil.current = stepCap.current = 0 // a jump: proportional
    else stepping(150)()
  }

  const first = Math.min(Math.floor(pos.y / ROW_H), Math.max(0, count - 1))
  const from = Math.max(0, first - BUFFER)
  const to = Math.min(count, first + visible + BUFFER)
  const firstOff = model && count ? rowAt(model, first).offset : 0
  // the row under the view's last pixel: at the end of the file that is the last row, whatever part of a row the top hides
  const lastRow = Math.min(count - 1, Math.floor((pos.y + bodyH - 1) / ROW_H))
  const lastOff = model && count ? rowEnd(model, Math.max(0, lastRow)) : 0
  // the host's shared place: the offset the view was opened or sent to (a link, the go-to box) until the reader scrolls;
  // then the offset at the top, the first row in view that is not a fold (a folded repeat's start is no place)
  const placeOff = useMemo(() => {
    if (!model || !count) return 0
    for (let r = first; r <= Math.min(count - 1, lastRow); r++) {
      const row = rowAt(model, r)
      if (row.kind !== 'fold') return row.offset
    }
    return firstOff
  }, [model, count, first, lastRow, firstOff])
  useEffect(() => {
    if (model && count) onPlace?.(heldPlace.current ?? placeOff)
  }, [placeOff, model, count, onPlace])

  // ---- the bytes: only the windows under rows [from, to), never inside a fold
  const skip = useMemo(() => {
    const out: [number, number][] = []
    if (model) for (let r = from; r < to; r++) {
      const row = rowAt(model, r)
      if (row.kind === 'fold') out.push([row.offset, row.offset + row.length])
    }
    return out
  }, [model, from, to])
  const byteAt = useHexWindows(source, model && count ? rowAt(model, from).offset : 0, model && count ? rowEnd(model, to - 1) : 0, {
    size,
    skip,
    enabled: !!held && !!model,
  })

  // ---- jumping: the ?at= link, the go-to box, the minimap; the top offset survives a reflow, a fold or an expand
  const place = useCallback((el: HTMLDivElement, r: number) => put(el, Math.max(0, r) * ROW_H, true), [put])
  const lead = Math.min(3, Math.floor(visible / 4))
  /** Scroll so `goal` sits a few rows below the top; true when it lies inside a fold (which must open first). */
  const scrollTo = useCallback(
    (el: HTMLDivElement, m: RowModel, goal: number, top = false) => {
      const r = rowOf(m, goal)
      if (rowAt(m, r).kind === 'fold') return true
      place(el, r - (top ? 0 : lead))
      return false
    },
    [place, lead],
  )
  // a new model (reflow, fold, expand) or a new scale: keep the top offset, or finish a jump that had to open a fold
  useLayoutEffect(() => {
    const el = scrollRef.current
    if (!el || !model || !count) return
    const goal = want.current
    want.current = null
    if (goal === null || scrollTo(el, model, goal)) place(el, rowOf(model, topOff.current))
  }, [model, count, scale, place, scrollTo])

  /** Show `off` (a few rows below the top) and mark it; `asPlace`: show it at the top, unmarked (a kept place). */
  const reveal = useCallback(
    (off: number, asPlace = false) => {
      const el = scrollRef.current
      const m = modelRef.current
      if (!size || !el || !m?.count) return
      const o = Math.max(0, Math.min(size - 1, off))
      heldPlace.current = o
      onPlaceRef.current?.(o)
      if (!asPlace) setMark(o)
      if (scrollTo(el, m, o, asPlace)) {
        const fold = rowAt(m, rowOf(m, o))
        want.current = o
        setExpanded((e) => new Set(e).add(fold.offset)) // the next model shows the bytes; the effect above scrolls
      }
    },
    [size, scrollTo],
  )
  const ready = !!model && count > 0
  // reveal a new ?at=, and also the same link followed again (a new history entry with an identical URL), say after
  // scrolling away; other navigations that keep ?at= (the custody drawer, say) change the URL and do not scroll
  const navKey = navigation?.key ?? ''
  const navSearch = navigation?.search ?? ''
  const seenAt = useRef<number | undefined>(undefined)
  const seenLoc = useRef({ key: navKey, search: navSearch })
  useEffect(() => {
    const again = navKey !== seenLoc.current.key && navSearch === seenLoc.current.search
    seenLoc.current = { key: navKey, search: navSearch }
    if (!ready || at === undefined || (at === seenAt.current && !again)) return
    seenAt.current = at
    reveal(at, !markAt)
  }, [ready, at, markAt, reveal, navKey, navSearch])
  // the host's jump (a pick elsewhere on its page): made once per nonce, as soon as the rows are ready
  const seenJump = useRef(0)
  const jumpOff = jump?.offset
  const jumpNonce = jump?.nonce ?? 0
  useEffect(() => {
    if (!ready || jumpOff === undefined || jumpOff === null || jumpNonce === seenJump.current) return
    seenJump.current = jumpNonce
    reveal(jumpOff)
  }, [ready, jumpOff, jumpNonce, reveal])
  // a jump with no offset (the host's pick has no bytes in the file) only clears the mark
  const [clearSeen, setClearSeen] = useState(0)
  if (jumpOff === null && jumpNonce !== clearSeen) {
    setClearSeen(jumpNonce)
    setMark(-1)
  }
  // the go-to box is usable before the rows are (the bar renders while /blocks loads): a jump asked for then is kept
  // and made once the rows are ready, after any ?at= (the reader asked later), never dropped
  const queued = useRef<number | null>(null)
  useEffect(() => {
    if (!ready || queued.current === null) return
    const n = queued.current
    queued.current = null
    reveal(n)
  }, [ready, reveal])
  const go = () => {
    const t = box.trim().toLowerCase()
    const n = /^0x[0-9a-f]+$/.test(t) ? parseInt(t, 16) : /^\d+$/.test(t) ? parseInt(t, 10) : NaN
    if (!Number.isFinite(n)) return
    if (ready) reveal(n)
    else queued.current = n
    if (onPickByte && n < size) onPickByte(n, 'go')
  }

  // ---- the strip: a click or a drag moves the view; keys scroll it
  const mode = minimapModeOf(blocks, mini)
  const scrollToOff = (off: number) => {
    const el = scrollRef.current
    if (!el || !model) return
    release()
    place(el, rowOf(model, off))
  }
  const onMmKey = (e: RKeyboardEvent) => {
    const el = scrollRef.current
    if (!el || !model) return
    const step: Record<string, number> = { ArrowUp: -8, ArrowDown: 8, ArrowLeft: -8, ArrowRight: 8, PageUp: -visible, PageDown: visible }
    let r: number | null = null
    if (e.key in step) r = first + step[e.key]
    else if (e.key === 'Home') r = 0
    else if (e.key === 'End') r = count - 1
    if (r === null) return
    e.preventDefault()
    release()
    place(el, Math.max(0, Math.min(count - 1, r)))
  }

  // ---- hover: which byte is under the pointer (from the row and the character column)
  const byteOfEvent = (e: RMouseEvent): number => {
    const t = e.target as HTMLElement
    const row = t.closest('.hx-row') as HTMLElement | null
    const col = t.closest('.h, .a') as HTMLElement | null
    if (!row || !col || !row.dataset.start) return -1
    const start = Number(row.dataset.start)
    const len = Number(row.dataset.len)
    const x = (e.clientX - col.getBoundingClientRect().left) / chW.current
    let i = -1
    if (col.classList.contains('a')) i = Math.floor(x - 1)
    else for (let k = 0; k < len; k++) if (x >= byteCol(k) && x < byteCol(k) + 3) i = k
    return i >= 0 && i < len ? start + i : -1
  }
  const onRowsMove = (e: RMouseEvent) => setHover(byteOfEvent(e))
  // a host that picks by byte: a click marks the byte and names it to the host; without onPickByte clicks are ignored
  const onRowsClick = (e: RMouseEvent) => {
    const o = byteOfEvent(e)
    if (o < 0 || !onPickByte) return
    setMark(o)
    onPickByte(o, 'click')
  }

  // the structure the cursor byte (else the top row) lies in: asked once per offset, not per scroll frame or hover
  const cursorOff = mark >= 0 ? mark : firstOff
  const whereText = useMemo(() => (where && size > 0 && count > 0 ? where(cursorOff) : null), [where, cursorOff, size, count])

  if (held === false) return null

  const hoverLine = (() => {
    // a host that names the structure (`where`) shows it in the bar: the line keeps to the byte
    const o = hover >= 0 ? hover : mark
    if (o < 0) return null
    const b = byteAt(o)
    if (b === null) return hex(o)
    const s = sectionAt(secs, o)
    const shown = b >= 0x20 && b < 0x7f ? ` '${String.fromCharCode(b)}'` : ''
    return `${hex(o)} (${o.toLocaleString('en-US')}) · byte 0x${h2(b)}${shown} · ${CLASS_LABELS[classOf(b)]}${s && !where ? ` · in ${showInvisible(s.name)} (${hex(s.offset)}–${hex(s.offset + s.size - 1)})` : ''}`
  })()

  const rows: ReactNode[] = []
  if (model && bpr)
    for (let r = from; r < to; r++) {
      const row = rowAt(model, r)
      const y = r * ROW_H - pos.shift
      if (row.kind === 'fold') {
        const f: FoldRow = row
        rows.push(
          <div key={`f${f.offset}`} className="hx-row" style={{ transform: `translateY(${y}px)` }}>
            <button type="button" className="hx-fold" onClick={() => setExpanded((e) => new Set(e).add(f.offset))} title={`show these bytes: ${foldText(f)}`}>
              {/* a narrow pane drops the range and the dots (the title keeps them), so "expand" is never clipped (W31) */}
              <span className="hx-fold-dots">···</span> {byteHex(f.value)} × {f.length.toLocaleString('en-US')}{' '}
              <span className="hx-fold-range">
                ({hex(f.offset)}–{hex(f.offset + f.length)})
              </span>{' '}
              <span className="hx-fold-dots">···</span> expand
            </button>
          </div>,
        )
        continue
      }
      const len = Math.min(bpr, size - row.offset)
      const end = row.offset + len
      const ws = windowFor(row.offset)[0]
      rows.push(
        <ByteRow
          key={row.offset}
          ws={ws}
          w0={cachedWindow(sid, ws)}
          w1={end > ws + MAX_WINDOW ? cachedWindow(sid, ws + MAX_WINDOW) : null}
          start={row.offset}
          len={len}
          y={y}
          secs={colour === 'section' ? secs : null}
          plain={fast}
          hover={hover >= row.offset && hover < end ? hover : -1}
          mark={mark >= row.offset && mark < end ? mark : -1}
          rlo={range && range.offset < end && range.offset + range.size > row.offset ? range.offset : -1}
          rhi={range && range.offset < end && range.offset + range.size > row.offset ? range.offset + range.size : -1}
        />,
      )
    }

  const err = model && count ? windowErrorIn(sid, firstOff, lastOff) : null
  const note = minimapNote(blocks, mini)
  const status = !size || !count ? '' : `${hex(firstOff)}–${hex(Math.max(firstOff, lastOff - 1))} of ${size.toLocaleString('en-US')} bytes${folded ? ` · ${folded} repeat${folded === 1 ? '' : 's'} folded` : ''}`

  return (
    <div className={`hx${compact ? ' hx-compact' : ''}`} data-testid="hex-explorer" data-bpr={bpr ?? 0} data-top={firstOff}>
      <div className="hx-bar">
        {help}
        <span className="hx-seg" role="group" aria-label="colour by">
          <span className="lbl">colour by</span>
          {(['bytes', 'section'] as ColourMode[]).map((m) => (
            <button
              key={m}
              type="button"
              aria-pressed={colour === m}
              onClick={() => setColour(m)}
              disabled={m === 'section' && !secs.length}
              title={m === 'section' ? (secs.length ? sectionTitles.on : sectionTitles.off) : 'colour each byte by its class'}
            >
              {m}
            </button>
          ))}
        </span>
        <span className="hx-seg" role="group" aria-label="minimap">
          <span className="lbl">minimap</span>
          {(['bytes', 'entropy'] as MinimapMode[]).map((m) => (
            <button
              key={m}
              type="button"
              aria-pressed={mode === m}
              onClick={() => setMini(m)}
              disabled={m === 'bytes' ? !blocks?.classes : !blocks?.fine && !blocks?.coarse}
              title={m === 'bytes' ? 'byte-class shares per block' : 'entropy per block, bits per byte'}
            >
              {m}
            </button>
          ))}
        </span>
        <label className="hx-check" title="fold the whole rows inside a repeat (one byte value, 256 bytes or more)">
          <input type="checkbox" checked={fold} onChange={(e) => (setFold(e.target.checked), setExpanded(new Set()))} />
          fold repeats
        </label>
        {foldNote}
        <span className="hx-go">
          <input
            aria-label="go to offset"
            title="go to offset: 0x… or decimal"
            value={box}
            placeholder="0x…"
            onChange={(e) => setBox(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && go()}
          />
          <button type="button" className="ghost" onClick={go}>
            Go
          </button>
        </span>
        {where && size > 0 && count > 0 && (
          <span className="hx-where" data-testid="hx-where">
            {noBytes ? (
              <>
                <b className="mono hostile">{noBytes}</b>: no bytes in the file
              </>
            ) : (
              <>
                {mark >= 0 ? 'cursor in' : 'top row in'} <b className="mono hostile">{whereText ?? 'no structure'}</b>
              </>
            )}
          </span>
        )}
        <span className="hx-status" data-testid="hx-status">
          {status}
        </span>
      </div>
      {note && (
        <div className="hx-note" data-testid="hx-mm-note">
          {note}
        </div>
      )}
      {err && <div className="empty">{err}</div>}
      <div className="hx-body">
        <div
          className="hx-scroll"
          ref={scrollRef}
          onScroll={onScroll}
          onPointerDown={onScrollDown}
          onWheel={() => (release(), stepping(150)())}
          onKeyDown={onScrollKey}
          onTouchStart={() => (release(), stepping(150)())}
          onTouchMove={stepping(150)}
          onTouchEnd={stepping(3000)}
          tabIndex={0}
          aria-label={onPickByte ? `${bytesLabel}: the go-to box moves the cursor; Enter picks the structure that holds the cursor byte` : bytesLabel}
          role="region"
        >
          <span className="hx-probe" ref={probeRef} aria-hidden="true">
            0000000000
          </span>
          {bpr && (
            <div className="hx-row hx-head" aria-hidden="true">
              <span className="o">{'offset'.padEnd(OFF_CH, ' ')}</span>
              <span className="h">{Array.from({ length: bpr }, (_, i) => byteHex(i) + sep(i, bpr)).join('')}</span>
              <span className="a">{'ascii'.padEnd(bpr, ' ')}</span>
            </div>
          )}
          <div
            className={`hx-rows${onPickByte ? ' hx-pickable' : ''}`}
            style={{ height: scale.real }}
            onMouseMove={onRowsMove}
            onMouseLeave={() => setHover(-1)}
            onClick={onPickByte ? onRowsClick : undefined}
          >
            {rows}
          </div>
        </div>
        <FileStrip
          model={strip}
          underlay={{ kind: 'image', mode: mode ?? 'bytes' }}
          viewport={size && count ? { start: firstOff, end: Math.max(firstOff + 1, lastOff) } : null}
          onSeek={model ? scrollToOff : undefined}
          zoom={zoom}
          onZoom={setZoom}
          onKeyDown={onMmKey}
          testId="hex-minimap"
          boxTestId="hex-minimap-box"
          mode={mode ?? 'none'}
          label="file minimap"
          title="the whole file: click or drag to move, arrow keys and Page Up / Down scroll; double-click (or z) zooms to the section there"
          valueNow={firstOff}
        />
      </div>
      <div className="hx-hoverline" data-testid="hx-hoverline">{hoverLine ?? ''}</div>
    </div>
  )
}
