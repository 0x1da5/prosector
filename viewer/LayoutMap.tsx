import { memo, useId, useLayoutEffect, useMemo, useRef, useState, type JSX, type KeyboardEvent, type MouseEvent, type SyntheticEvent } from 'react'
import './inspector.css'
import type { AnyLayoutModel, AnyRegion as Region, Highlight } from './model'
import {
  BAND_BUDGET,
  bandLabel,
  bandRegions,
  fileExtent,
  fmtSize,
  hex,
  isLoadSegment,
  layoutBands,
  regionName,
  spanCount,
  toHex,
  type Band,
  type BandLayout,
  type Link,
  type SlotCounts,
} from './scale'

// A disk ↔ memory map of a file's layout model (ELF, PE, Mach-O; a universal file's container maps nothing, so its map
// is the file column alone, full width): file column left, memory column right, connectors from each loader-mapped segment's file bytes (an ELF LOAD,
// a PE section, a Mach-O segment) to where they land in memory. Draws facts only; inferences arrive from the host as
// `highlights` and are drawn as a dashed outline + tooltip ("inferred: …"). Imports nothing outside this folder.
//
// Crafted headers can declare tens of thousands of regions. The map draws at most BAND_BUDGET bands per column (runs
// of adjacent bands too small to draw one by one become one "N regions" group band that lists them all), the band
// layer is memoised so a hover re-renders only the readout, and pointer/focus events go through one delegated handler.

export type LayoutMapProps = {
  model: AnyLayoutModel
  highlights?: Highlight[]
  selected?: string | null
  onSelect?: (regionId: string) => void
  /** The map draws no key or how-to hint under itself: the host shows them (`LayoutKey`, e.g. behind a help button).
   * This reports what the key must list for what the map draws now: grouped bands, a drawn inference outline. It is
   * called when that changes (the latest callback is used, so an inline one cannot loop), not when the callback does. */
  onKey?: (key: LayoutKeyInfo) => void
  /** 'hover': the readout under the map names only what the pointer or focus is on (and the lists of folded or grouped
   * regions), not the host's selection, for a host that shows the selected region's details itself. Default 'all'. */
  readout?: 'all' | 'hover'
}

/** What the map's key must list for what it draws now. */
export type LayoutKeyInfo = { grouped: boolean; inferred: boolean }

const HINT = 'Hover, tap or Tab to a band for its offsets and sizes; click or Enter selects it.'

/** The map's key and how-to hint, shown by the host (the map reports `grouped` / `inferred` through `onKey`).
 * `grouped` lists the "N regions" group band, `inferred` the dashed outline of a host-supplied inference; `format` (the
 * model's) words the mapped segments (an ELF LOAD, a PE section, a Mach-O segment) and the padding (an ELF's page
 * slack, a universal file's alignment padding; none in a PE or a Mach-O file). */
export function LayoutKey({ grouped = false, inferred = false, format = null }: Partial<LayoutKeyInfo> & { format?: string | null }): JSX.Element {
  return (
    <div className="lm lm-key">
      <p className="lm-key-hint">{HINT}</p>
      <Legend grouped={grouped} inferred={inferred} format={format} />
    </div>
  )
}

const LOAD_WORD: Record<string, string> = {
  pe: 'section or headers, as the loader maps them',
  macho: 'segment, as the loader maps it',
}
const SLACK_WORD: Record<string, string | null> = { pe: null, macho: null, 'macho-fat': 'padding (to a member\u2019s alignment)' }

function Legend({ grouped, inferred, format }: { grouped: boolean; inferred: boolean; format: string | null }): JSX.Element {
  const slack = format && format in SLACK_WORD ? SLACK_WORD[format] : 'page slack'
  const fat = format === 'macho-fat'
  return (
    <ul className="lm-legend" aria-label="Legend">
      <li><i className="lm-sw header" />header</li>
      <li><i className="lm-sw code" />code (X)</li>
      <li><i className="lm-sw data" />data</li>
      <li><i className="lm-sw noload" />not loaded</li>
      {fat ? <li><i className="lm-sw data" />member (a Mach-O file of its own)</li> : <li><i className="lm-sw load" />{(format && LOAD_WORD[format]) || 'LOAD segment'}</li>}
      <li><i className="lm-sw gap" />gap (uncovered)</li>
      {slack && <li><i className="lm-sw slack" />{slack}</li>}
      <li><i className="lm-sw overlay" />overlay (after the last covered byte)</li>
      <li><i className="lm-sw zero" />zero-fill (memory only)</li>
      <li><i className="lm-sw entry" />entry point</li>
      <li><i className="lm-sw brk" />compressed, not to scale</li>
      {grouped && <li><i className="lm-sw group" />N regions, grouped (too small to draw one by one)</li>}
      {inferred && <li><i className="lm-sw hl" />dashed outline = an inference supplied by the host: hover for the rule</li>}
    </ul>
  )
}

type Column = 'file' | 'mem'

const NARROW = 520 // below this width labels are shortened
const HEAD_NARROW = 30 // column header height: one line on a phone
const HEAD_WIDE = 44 // two lines (title, then size / address bounds) so neither needs an ellipsis
const FOOT = 4
const CHAR_W = 6.7 // 11px monospace advance
const LINE = 13
const LIST_PAGE = 40 // folded / grouped regions listed (each selectable) per page in the readout
const ERRORS_SHOWN = 5 // parser notes shown before the rest fold into a disclosure
const LINK_PATHS = 256 // above this many LOAD connectors, the unselected ones are drawn as one path

const clamp = (v: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, v))

/** `text` cut to `width` px (an estimate: wide glyphs take more, so band labels are also clipped to their band). */
function fit(text: string, width: number): string {
  const n = Math.floor((width - 8) / CHAR_W)
  if (n <= 0) return ''
  if (text.length <= n) return text
  const cps = Array.from(text) // by code point: a surrogate pair is never split
  return cps.length <= n ? text : n <= 1 ? '' : cps.slice(0, n - 1).join('') + '…'
}

/** Visual role of a region; each role also differs by text, outline or pattern, never colour alone. */
function role(r: Region, format: string | null): string {
  switch (r.kind) {
    case 'ehdr':
    case 'phdr_table':
    case 'shdr_table':
    case 'dos_header':
    case 'dos_stub':
    case 'rich_header':
    case 'pe_header':
    case 'section_table':
    case 'mach_header':
    case 'load_commands':
    case 'fat_header':
    case 'fat_arch_table':
      return 'header'
    case 'segment':
      return isLoadSegment(r, format) ? 'load' : 'bracket'
    case 'section':
      if (!r.mem) return 'noload'
      if (!r.file) return 'zero' // NOBITS (.bss): memory only, drawn like zero-fill
      return r.perms?.includes('X') ? 'code' : 'data'
    case 'gap':
      return 'gap'
    case 'page_slack':
    case 'fat_padding':
      return 'slack'
    case 'overlay':
      return 'overlay'
    case 'zero_fill':
      return 'zero'
    case 'coff_symbols':
      return 'noload'
    case 'data_dir':
    case 'linkedit_data':
      return r.mem ? 'data' : 'noload' // the certificate table is in the file only
    default:
      return 'data'
  }
}

const PATTERNED = new Set(['gap', 'slack', 'overlay', 'zero'])

/** [start, end) of a region in one column; null when it has none there. */
function extent(r: Region, column: Column): [bigint, bigint] | null {
  if (column === 'file') return fileExtent(r)
  const a = hex(r.mem?.addr)
  const s = hex(r.mem?.size)
  return a === null || s === null ? null : [a, a + s]
}

/** A span's [start, end) in hex. A crafted header's addr + size can pass the end of the 64-bit space: then it says so. */
const hexSpan = (a: bigint, b: bigint): string => `${toHex(a)}–${toHex(b)}${b > 1n << 64n ? ' (past 2^64)' : ''}`

const spanText = (column: Column, a: bigint, b: bigint): string =>
  `${column === 'file' ? 'file' : 'memory'} ${hexSpan(a, b)} (${fmtSize(b - a)})`

function rangeText(r: Region, column: Column): string {
  const e = extent(r, column)
  return e ? spanText(column, e[0], e[1]) : ''
}

/** One line of facts about a region: name, kind, ranges, permissions. */
function details(r: Region): string {
  const name = regionName(r)
  const kind = r.kind.replace('_', ' ')
  // the kind only when it adds something ("overlay · overlay" says it twice)
  const parts = [name, kind === name.toLowerCase() ? '' : kind, rangeText(r, 'file'), rangeText(r, 'mem')]
  if (r.perms) parts.push(r.perms)
  return parts.filter(Boolean).join(' · ')
}

/** The lowest start and the highest end of some regions in one column; null when none has a range there. */
function bounds(regions: Iterable<Region | undefined>, column: Column): [bigint, bigint] | null {
  let out: [bigint, bigint] | null = null
  for (const r of regions) {
    const e = r ? extent(r, column) : null
    if (e) out = out ? [e[0] < out[0] ? e[0] : out[0], e[1] > out[1] ? e[1] : out[1]] : e
  }
  return out
}

/** The span a group band's regions cover in its column. */
function groupSpan(ids: string[], byId: Map<string, Region>, column: Column): string {
  const b = bounds(ids.map((id) => byId.get(id)), column)
  return b ? spanText(column, b[0], b[1]) : ''
}

type Geo = { x: number; w: number }

/** Horizontal lanes of one column. The outer lane (segments) sits at the far edge, the inner lane by the gutter. */
function lanes(column: Column, x0: number, colW: number, s: SlotCounts) {
  const outerW = s.outer ? clamp(colW * 0.24, 30, 84) : 0
  const outerMinorW = s.outerMinor * 7
  const innerMinorW = s.innerMinor ? clamp(colW * 0.15, 14, 56) : 0
  const innerW = Math.max(10, colW - outerW - outerMinorW - innerMinorW - 2)
  // order from the far edge towards the gutter
  const order: [keyof SlotCounts, number][] = [
    ['outer', outerW],
    ['outerMinor', outerMinorW],
    ['innerMinor', innerMinorW],
    ['inner', innerW],
  ]
  const at = {} as Record<keyof SlotCounts, Geo>
  let cursor = 0
  for (const [k, w] of order) {
    at[k] = column === 'file' ? { x: x0 + cursor, w } : { x: x0 + colW - cursor - w, w }
    cursor += w + (w ? 1 : 0)
  }
  return (b: Band): Geo => {
    const key: keyof SlotCounts = b.lane === 'outer' ? (b.minor ? 'outerMinor' : 'outer') : b.minor ? 'innerMinor' : 'inner'
    const g = at[key]
    // a band takes its share of the lane only where it overlaps others (its cluster), not the whole column
    const n = Math.max(1, b.cluster)
    const w = g.w / n
    // slot 0 is nearest the gutter for inner lanes and nearest the far edge for outer lanes
    const fromFar = b.lane === 'outer' ? b.slot : n - 1 - b.slot
    const x = column === 'file' ? g.x + fromFar * w : g.x + g.w - (fromFar + 1) * w
    return { x, w }
  }
}

/** A host-supplied inference, worded for the tooltip, readout and screen readers. */
const markPlain = (m: Highlight) => `${m.label}: ${m.title}`
const markText = (m: Highlight) => `inferred: ${markPlain(m)}`

function zigzag(x0: number, x1: number, y: number): string {
  const step = 6
  let d = `M${x0},${y}`
  let up = true
  for (let x = x0 + step / 2; x < x1; x += step / 2) {
    d += ` L${Math.min(x, x1)},${y + (up ? -2 : 2)}`
    up = !up
  }
  return d + ` L${x1},${y}`
}

/** A LOAD's connector from its file bytes (left column edge x1) to its memory (right column edge x2). */
function linkPath(l: Link, head: number, x1: number, x2: number): string {
  const mid = (x1 + x2) / 2
  const fy0 = head + l.fileY0
  const fy1 = head + Math.max(l.fileY1, l.fileY0 + 1)
  const my0 = head + l.memY0
  const my1 = head + Math.max(l.memY1, l.memY0 + 1)
  return `M${x1},${fy0} C${mid},${fy0} ${mid},${my0} ${x2},${my0} L${x2},${my1} C${mid},${my1} ${mid},${fy1} ${x1},${fy1} Z`
}

/** What every band needs and that changes only with the model or the drawing size. */
type Ctx = { HEAD: number; narrow: boolean; uid: string; byId: Map<string, Region>; format: string | null }

const nameOf = (byId: Map<string, Region>, id: string) => {
  const r = byId.get(id)
  return r ? `${regionName(r)} (${id})` : id
}

function listText(ids: string[], byId: Map<string, Region>, lead: string): string {
  const names = ids.slice(0, 10).map((id) => nameOf(byId, id))
  return `${lead}: ${names.join(', ')}${ids.length > 10 ? `, … ${ids.length - 10} more` : ''}`
}

const NO_MARKS: Highlight[] = []

const inferredAria = (hl: Highlight[]) => (hl.length ? `, ${hl.map(markText).join('; ')}` : '')

type BandProps = { b: Band; column: Column; x: number; w: number; hl: Highlight[]; sel: boolean; ctx: Ctx }

/** One band. Memoised: a hover, or a selection that is not this band's, never re-renders it. */
const BandView = memo(function BandView({ b, column, x, w, hl, sel, ctx }: BandProps): JSX.Element | null {
  const { HEAD, narrow, uid, byId, format } = ctx
  const members = b.members
  const reg = members ? undefined : byId.get(b.id)
  if (!members && !reg) return null
  const y = HEAD + b.y
  const h = Math.max(b.h, 1)
  const rl = reg ? role(reg, format) : 'group'
  const folded = b.folded ?? []
  const cls = `lm-hit${sel ? ' sel' : ''}${hl.length ? ' flagged' : ''}`
  let tip: string
  let aria: string
  let lines: string[] = []
  if (!reg) {
    const ids = members ?? []
    const span = groupSpan(ids, byId, column)
    tip = [
      `${ids.length} regions, each too small to draw one by one at this height${span ? ` · ${span}` : ''}`,
      ...hl.map(markText),
      listText(ids, byId, 'click to list them'),
    ].join('\n')
    aria = `${ids.length} regions grouped${span ? `, ${span}` : ''}${inferredAria(hl)}`
    lines = [narrow ? `${ids.length}` : b.label]
  } else {
    tip = [
      details(reg),
      ...(b.compressed ? ['drawn compressed: not to scale'] : []),
      ...hl.map(markText),
      ...(folded.length ? [listText(folded, byId, `+${folded.length} overlapping`)] : []),
    ].join('\n')
    aria = `${regionName(reg)}, ${rangeText(reg, column)}${reg.perms ? `, ${reg.perms}` : ''}${inferredAria(hl)}`
    if (rl === 'load') {
      // an ELF LOAD by its type (short of room: its perms); a PE section (no type) by its name (short of room: still that)
      const elf = typeof reg.attrs.type === 'string'
      const type = elf ? String(reg.attrs.type) : regionName(reg)
      const perms = reg.perms ?? ''
      const head = `${type} ${perms}`.trim().length * CHAR_W + 8 <= w ? `${type} ${perms}`.trim() : elf ? perms || type : type
      const size = column === 'file' ? fmtSize(reg.file?.size ?? 0) : fmtSize(hex(reg.mem?.size) ?? 0n)
      // a compressed band is not to scale, so its true size is printed even when narrow
      lines = narrow && !b.compressed ? [head] : [head, size]
    } else if (rl !== 'bracket') {
      lines = [b.minor ? regionName(reg, true) : narrow ? bandLabel(reg, column, true) : b.label]
      // a compressed band is not to scale, so its true size is always printed
      if (narrow && b.compressed && !b.minor) {
        const size = column === 'file' ? reg.file?.size : hex(reg.mem?.size)
        if (size !== undefined && size !== null) lines.push(fmtSize(size))
      }
    }
  }
  const room = h >= 11 ? Math.max(1, Math.floor((h - 1) / LINE)) : 0
  // the fold count leads the label; on its own line only when the band has room for it and the label
  if (folded.length) {
    if (!narrow && room > lines.length) lines = [`+${folded.length} overlapping`, ...lines]
    else lines = [`+${folded.length} ${lines[0] ?? ''}`.trim(), ...lines.slice(1)]
  }
  // label baselines inside the band, high enough that an underscore clears the band's lower edge
  const textY0 = h < LINE * 2 ? h / 2 + 3 : 11
  const dim = rl === 'noload' || PATTERNED.has(rl)

  return (
    <g
      className={cls}
      role="button"
      tabIndex={0}
      aria-label={aria}
      aria-pressed={sel}
      data-hit={b.id}
      data-region={b.id}
      data-column={column}
      data-folded={folded.length || undefined}
      data-group={members?.length}
    >
      <title>{tip}</title>
      {rl === 'bracket' ? (
        <>
          <rect x={x} y={y} width={w} height={h} className="lm-target" />
          <path
            className="lm-bracket lm-band"
            d={column === 'file' ? `M${x + w - 1},${y + 0.5} H${x + 1.5} V${y + h - 0.5} H${x + w - 1}` : `M${x + 1},${y + 0.5} H${x + w - 1.5} V${y + h - 0.5} H${x + 1}`}
          />
        </>
      ) : (
        <>
          <rect x={x + 0.5} y={y + 0.5} width={Math.max(0, w - 1)} height={Math.max(0, h - 1)} className={`lm-band lm-${rl}`} />
          {PATTERNED.has(rl) && (
            <rect x={x + 0.5} y={y + 0.5} width={Math.max(0, w - 1)} height={Math.max(0, h - 1)} fill={`url(#${uid}-${rl})`} className="lm-pat" />
          )}
        </>
      )}
      {room > 0 && (
        // the labels, clipped to the band: a name of wide glyphs never paints over another band
        <svg x={x} y={y} width={Math.max(0, w)} height={h} overflow="hidden">
          {lines.slice(0, room).flatMap((t, i) => {
            const s = fit(t, w)
            if (!s) return []
            const ty = textY0 + i * LINE
            const text = (
              <text key={`t${i}`} x={4} y={ty} className={`lm-t${dim ? ' dim' : ''}`}>
                {s}
              </text>
            )
            // patterned bands get a plain backing so the label stays readable
            const tw = Array.from(s).length * CHAR_W + 4
            return PATTERNED.has(rl) ? [<rect key={`b${i}`} x={2} y={ty - 10} width={tw} height={13} className="lm-tbg" />, text] : [text]
          })}
        </svg>
      )}
      {hl.length > 0 && (
        <rect x={x + 1.5} y={y + 1} width={Math.max(0, w - 3)} height={Math.max(1, h - 2)} className="lm-hl" />
      )}
    </g>
  )
})

/** Region ids as buttons (each selects that region), a page at a time: every id stays reachable. */
function RegionList({
  ids,
  byId,
  selected,
  onPick,
}: {
  ids: string[]
  byId: Map<string, Region>
  selected: string | null
  onPick: (id: string) => void
}) {
  const [n, setN] = useState(LIST_PAGE)
  const rest = ids.length - n
  return (
    <>
      {ids.slice(0, n).map((id) => (
        <button key={id} type="button" className="lm-fold" aria-pressed={selected === id} onClick={() => onPick(id)}>
          {nameOf(byId, id)}
        </button>
      ))}
      {rest > 0 && (
        <button type="button" className="lm-more" onClick={() => setN(n + LIST_PAGE * 5)}>
          list {Math.min(rest, LIST_PAGE * 5)} more ({rest} not listed yet)
        </button>
      )}
    </>
  )
}

/** The parser's own notes (facts read from the headers, e.g. a table cut off by the end of the file); never drawn as inferences. */
function ParserNotes({ errors }: { errors: string[] }) {
  if (!errors.length) return null
  const more = errors.slice(ERRORS_SHOWN)
  return (
    <div className="lm-errors" role="note">
      <span className="lm-errors-head">
        the parser reported{errors.length > 1 ? ` ${errors.length} notes` : ''} (facts read from the headers):
      </span>
      <ul>
        {errors.slice(0, ERRORS_SHOWN).map((e, i) => (
          <li key={i}>{e}</li>
        ))}
      </ul>
      {more.length > 0 && (
        <details>
          <summary>{more.length} more</summary>
          <ul>
            {more.map((e, i) => (
              <li key={i}>{e}</li>
            ))}
          </ul>
        </details>
      )}
    </div>
  )
}

// the last layout per model object: a remount, or a development double render, never lays out the same model twice
const layouts = new WeakMap<AnyLayoutModel, { key: string; lay: BandLayout }>()
function cachedLayout(model: AnyLayoutModel, colH: number, minBand: number): BandLayout {
  const key = `${colH}:${minBand}`
  const hit = layouts.get(model)
  if (hit?.key === key) return hit.lay
  const lay = layoutBands(model, colH, { minBand, maxBands: BAND_BUDGET })
  layouts.set(model, { key, lay })
  return lay
}

/** For each region id, the band that draws it in one column (its own, the band it is folded into, or its group). */
function owners(bands: Band[]): Map<string, Band> {
  const m = new Map<string, Band>()
  for (const b of bands) for (const id of bandRegions(b)) if (!m.has(id)) m.set(id, b)
  return m
}

const sortForTab = (bands: Band[]): Band[] =>
  [...bands].sort((a, b) => a.y - b.y || (a.lane === b.lane ? 0 : a.lane === 'outer' ? -1 : 1))

/** A device whose primary pointer cannot hover (a phone): a tap is the "hover". */
const noHover = (): boolean => typeof window !== 'undefined' && !!window.matchMedia?.('(hover: none)').matches
/** The band or marker (its data-hit element) an event came from. */
const hitEl = (e: SyntheticEvent): Element | null => (e.target as Element | null)?.closest?.('[data-hit]') ?? null
const hitOf = (e: SyntheticEvent): string | null => hitEl(e)?.getAttribute('data-hit') ?? null

/** A ref holding the latest value: a host's callback may change every render, and no effect or memo depends on it. */
function useLatest<T>(value: T) {
  const ref = useRef(value)
  useLayoutEffect(() => {
    ref.current = value
  })
  return ref
}

export function LayoutMap({ model, highlights = NO_MARKS, selected = null, onSelect, onKey, readout: readoutMode = 'all' }: LayoutMapProps): JSX.Element {
  const wrap = useRef<HTMLDivElement>(null)
  const [width, setWidth] = useState(0)
  const [hover, setHover] = useState<string | null>(null)
  const readoutEl = useRef<HTMLDivElement>(null)
  // the keyboard-focused band ("<column>-<id>"): one focus ring drawn over it, rather than a hidden ring in every band
  const [ring, setRing] = useState<string | null>(null)
  const [pick, setPick] = useState<string | null>(null) // last region, group band or "entry" picked here
  // when the host moves the selection elsewhere, a pick made here is no longer what the reader is looking at
  const [lastSelected, setLastSelected] = useState(selected)
  if (lastSelected !== selected) {
    setLastSelected(selected)
    const keep = pick === selected || (pick === 'entry' && selected === (model.entry_region ?? null))
    if (pick !== null && !keep) setPick(null)
  }
  const uid = useId().replace(/[^a-zA-Z0-9_-]/g, '')
  const onSelectRef = useLatest(onSelect)
  const onKeyRef = useLatest(onKey)

  useLayoutEffect(() => {
    const el = wrap.current
    if (!el) return
    setWidth(Math.floor(el.clientWidth))
    const ro = new ResizeObserver((entries) => {
      const w = entries[0]?.contentRect.width
      if (w !== undefined) setWidth(Math.floor(w))
    })
    ro.observe(el)
    return () => ro.disconnect()
  }, [])

  const narrow = width > 0 && width < NARROW
  const HEAD = narrow ? HEAD_NARROW : HEAD_WIDE
  const minBand = narrow ? 12 : 14
  // the column grows with the boundaries it draws; a file of a few regions (a header and an overlay) gets a short map,
  // not 380 px of hatching
  const colH = useMemo(() => {
    const spans = spanCount(model)
    return clamp(Math.round(spans * minBand * 1.5), Math.min(380, 80 + spans * 30), 8000)
  }, [model, minBand])
  const lay: BandLayout = useMemo(() => cachedLayout(model, colH, minBand), [model, colH, minBand])

  const byId = useMemo(() => new Map<string, Region>(model.regions.map((r) => [r.id, r])), [model])
  const marks = useMemo(() => {
    const m = new Map<string, Highlight[]>()
    for (const h of highlights) m.set(h.region, [...(m.get(h.region) ?? []), h])
    return m
  }, [highlights])
  const format = model.format
  const ctx: Ctx = useMemo(() => ({ HEAD, narrow, uid, byId, format }), [HEAD, narrow, uid, byId, format])

  const W = width
  // a universal file's container maps nothing (each member maps its own): the file column alone, full width
  const fileOnly = model.format === 'macho-fat' && !lay.mem.length
  const gutter = clamp(W * 0.14, 34, 140)
  const colW = fileOnly ? W : Math.max(40, (W - gutter) / 2)
  const memX = colW + gutter // the file column starts at x 0 and ends at colW
  const H = HEAD + colH + FOOT

  // bands with their geometry and highlights: recomputed only when the model, the drawing size or the highlights change
  const specs = useMemo(() => {
    const out: { b: Band; column: Column; x: number; w: number; hl: Highlight[] }[] = []
    const cols: [Column, Band[], (b: Band) => Geo][] = [
      ['file', lay.file, lanes('file', 0, colW, lay.slots.file)],
      ['mem', lay.mem, lanes('mem', memX, colW, lay.slots.mem)],
    ]
    for (const [column, bands, geo] of cols)
      for (const b of sortForTab(bands)) {
        const { x, w } = geo(b)
        const hl = bandRegions(b).flatMap((id) => marks.get(id) ?? [])
        // an unmarked band keeps one shared empty list, so a highlight change elsewhere never re-renders it
        out.push({ b, column, x, w, hl: hl.length ? hl : NO_MARKS })
      }
    return out
  }, [lay, colW, memX, marks])
  const specByKey = useMemo(() => new Map(specs.map((s) => [`${s.column}-${s.b.id}`, s])), [specs])
  const own = useMemo(() => ({ file: owners(lay.file), mem: owners(lay.mem) }), [lay])
  const bandById = useMemo(() => new Map([...lay.file, ...lay.mem].map((b) => [b.id, b])), [lay])
  const selFile = selected ? own.file.get(selected) : undefined
  const selMem = selected ? own.mem.get(selected) : undefined

  // re-renders only when the selected band changes; each BandView then re-renders only if its own `sel` flipped
  const bandLayer = useMemo(
    () =>
      // nothing to draw before the width is known (the first render, before the layout effect measures it)
      width <= 0
        ? null
        : specs.map((s) => (
        <BandView key={`${s.column}-${s.b.id}`} {...s} sel={s.b === (s.column === 'file' ? selFile : selMem)} ctx={ctx} />
      )),
    [width, specs, selFile, selMem, ctx],
  )

  const linkLayer = useMemo(() => {
    if (width <= 0) return null
    if (lay.links.length <= LINK_PATHS)
      return lay.links.map((l) => (
        <path
          key={`link-${l.segment}`}
          className={`lm-link${selected === l.segment ? ' sel' : ''}`}
          data-link={l.segment}
          d={linkPath(l, HEAD, colW, memX)}
        />
      ))
    // thousands of LOADs (crafted headers): one path for the connectors, the selected one on top
    const sel = lay.links.find((l) => l.segment === selected)
    return (
      <>
        <path className="lm-link" data-links={lay.links.length} d={lay.links.map((l) => linkPath(l, HEAD, colW, memX)).join(' ')} />
        {sel && <path className="lm-link sel" data-link={sel.segment} d={linkPath(sel, HEAD, colW, memX)} />}
      </>
    )
  }, [width, lay, selected, HEAD, colW, memX])
  const linkOf = useMemo(() => new Map(lay.links.map((l) => [l.segment, l])), [lay])
  const hoverLink = hover && hover !== selected ? linkOf.get(hover) : undefined

  const breakLayer = useMemo(() => {
    if (width <= 0) return null
    const holeLabel = (x0: number, y: number, h: number, size: bigint) => {
      const t = fit(narrow ? fmtSize(size) : `address hole · ${fmtSize(size)}`, colW)
      if (!t || h < 20) return null
      const tx = x0 + colW / 2
      const tw = t.length * CHAR_W + 6
      return (
        <>
          <rect x={tx - tw / 2} y={y + 3} width={tw} height={13} className="lm-tbg" />
          <text x={tx} y={y + 13} textAnchor="middle" className="lm-t dim">
            {t}
          </text>
        </>
      )
    }
    return (['file', 'mem'] as const).flatMap((column) => {
      const x0 = column === 'file' ? 0 : memX
      return lay.breaks[column].map((k, i) => {
        // in the lower part of the compressed span, clear of the band label on its first line
        const y = HEAD + k.y + Math.max(k.h / 2, k.h - 6)
        return (
          <g key={`${column}-brk-${i}`} className={`lm-break${k.hole ? ' hole' : ''}`} data-break={column}>
            <title>{`${k.hole ? 'address hole (nothing here)' : 'compressed span'} · ${fmtSize(k.size)} · not to scale`}</title>
            <rect x={x0} y={y - 2.5} width={colW} height={5} className="lm-break-gap" />
            <path d={zigzag(x0, x0 + colW, y - 3)} />
            <path d={zigzag(x0, x0 + colW, y + 3)} />
            {k.hole && holeLabel(x0, HEAD + k.y, k.h, k.size)}
          </g>
        )
      })
    })
  }, [width, lay, HEAD, narrow, colW, memX])

  const memSub = useMemo(() => {
    const b = bounds(model.regions, 'mem')
    return b ? hexSpan(b[0], b[1]) : ''
  }, [model])

  // legend shows the dashed outline only when a highlight was actually drawn (an id without a band is listed by the host)
  const drawnIds = useMemo(() => {
    const s = new Set<string>(own.file.keys())
    for (const id of own.mem.keys()) s.add(id)
    if (lay.entry.fileY !== null || lay.entry.memY !== null) s.add('entry')
    return s
  }, [own, lay])
  const groups = useMemo(() => {
    const count = (bands: Band[]) => {
      const g = bands.filter((b) => b.members)
      return { bands: g.length, regions: g.reduce((n, b) => n + (b.members?.length ?? 0), 0) }
    }
    const file = count(lay.file)
    const mem = count(lay.mem)
    return { file, mem, bands: file.bands + mem.bands }
  }, [lay])

  // what the host's key must list for what is drawn now (an empty model draws neither)
  const anyDrawn = highlights.some((h) => drawnIds.has(h.region))
  const grouped = groups.bands > 0
  useLayoutEffect(() => {
    onKeyRef.current?.({ grouped, inferred: anyDrawn })
  }, [onKeyRef, grouped, anyDrawn])

  const errors = model.errors ?? []
  const limits = model.limits ?? []

  if (!model.regions.length) {
    return (
      <div className="lm" ref={wrap}>
        <p className="lm-empty">No layout regions in this model.</p>
        <ParserNotes errors={errors} />
      </div>
    )
  }

  const select = (id: string) => {
    setPick(id)
    onSelectRef.current?.(id)
  }
  // the entry marker selects the region holding the entry point (if any) and pins the entry line in the readout
  const pickEntry = () => {
    setPick('entry')
    if (model.entry_region) onSelectRef.current?.(model.entry_region)
  }
  const choose = (id: string) => {
    if (id === 'entry') pickEntry()
    else if (bandById.get(id)?.members) setPick(id) // a group band: list its regions in the readout
    else select(id)
  }
  // one set of handlers for every band and marker (delegated through data-hit)
  const events = {
    onMouseOver: (e: SyntheticEvent) => {
      const id = hitOf(e)
      if (id !== null) setHover(id)
    },
    // the sticky readout can slide over the pointer: its hover then stays (else it empties, unsticks and comes back)
    onMouseLeave: (e: MouseEvent) => {
      if (!(e.relatedTarget instanceof Node && readoutEl.current?.contains(e.relatedTarget))) setHover(null)
    },
    onFocus: (e: SyntheticEvent) => {
      const el = hitEl(e)
      setHover(el?.getAttribute('data-hit') ?? null)
      const col = el?.getAttribute('data-column')
      setRing(el && col && el.matches(':focus-visible') ? `${col}-${el.getAttribute('data-hit')}` : null)
    },
    onBlur: () => {
      setHover(null)
      setRing(null)
    },
    onClick: (e: SyntheticEvent) => {
      const id = hitOf(e)
      if (id !== null) choose(id)
    },
    onKeyDown: (e: KeyboardEvent) => {
      if (e.key !== 'Enter' && e.key !== ' ') return
      const id = hitOf(e)
      if (id === null) return
      e.preventDefault()
      choose(id)
    },
  }

  const entryMarks = marks.get('entry') ?? []
  const entryRegion = model.entry_region ? byId.get(model.entry_region) : undefined
  const entryTip = [`entry point ${model.entry ?? ''}${entryRegion ? ` in ${regionName(entryRegion)}` : ''}`, ...entryMarks.map(markText)].join('\n')

  function entryMark(column: Column, yy: number | null) {
    if (yy === null) return null
    const y = HEAD + yy
    const x0 = column === 'file' ? 0 : memX
    const edge = column === 'file' ? colW : memX
    const dir = column === 'file' ? 1 : -1
    const tri = `M${edge},${y} L${edge + dir * 9},${y - 5} L${edge + dir * 9},${y + 5} Z`
    const showText = gutter >= 96
    return (
      <g
        className={`lm-entry lm-hit${entryMarks.length ? ' flagged' : ''}${pick === 'entry' ? ' sel' : ''}`}
        data-entry={column}
        data-hit="entry"
        role="button"
        tabIndex={0}
        aria-label={entryTip.replace(/\n/g, '; ')}
      >
        <title>{entryTip}</title>
        <rect x={column === 'file' ? edge - 4 : edge - 19} y={y - 9} width={23} height={18} className="lm-focus" />
        <rect x={column === 'file' ? edge : edge - 14} y={y - 7} width={14} height={14} className="lm-target" />
        <line x1={x0} x2={x0 + colW} y1={y} y2={y} />
        <path d={tri} />
        {showText && (
          <text x={edge + dir * 12} y={y + 4} textAnchor={column === 'file' ? 'start' : 'end'} className="lm-t">
            entry
          </text>
        )}
        {entryMarks.length > 0 && (
          <rect x={column === 'file' ? edge - 2 : edge - 13} y={y - 8} width={15} height={16} className="lm-hl" />
        )}
      </g>
    )
  }

  // a column whose spans all got the same height (too many to fit) says it is not to scale
  const scaleNote = (column: Column) => (lay.toScale?.[column] === false ? 'not to scale' : '')
  const fileSub = [fmtSize(model.file_size), scaleNote('file')].filter(Boolean).join(' · ')
  const memLine = [memSub, scaleNote('mem')].filter(Boolean).join(' · ')
  // a narrow map has no second head line: the note joins the title
  const narrowHead = (title: string, column: Column) => (scaleNote(column) ? `${title}, ${scaleNote(column)}` : title)
  // the model has no loader mappings (no LOAD read, e.g. ET_REL or a cut-off table): the column shows section addresses
  const loaded = model.mappings.length > 0
  const memTitle = loaded ? 'Memory (from headers)' : 'Section addresses (no loader mappings)'
  const headTip = (title: string, sub: string) => (sub ? `${title} · ${sub}` : title)

  // readout: hovered/focused first, else the entry or a group band if picked last, else the host's selection
  // (a host that does not echo `selected` back still gets the last pick, so a tap on a phone shows its details)
  const entryPinned = pick === 'entry' && (selected === null || selected === (model.entry_region ?? null))
  const pickedGroup = pick !== null ? bandById.get(pick)?.members : undefined
  const groupPinned = !!pickedGroup
  const shown = hover ?? (entryPinned ? 'entry' : groupPinned ? pick : (selected ?? (pick !== 'entry' ? pick : null)))
  const shownAsBand = shown ? bandById.get(shown) : undefined
  const shownGroup = shownAsBand?.members ? shownAsBand : undefined
  // a region folded into a band, or grouped, shows that band's list too, so its siblings stay one click away
  const shownBand = shown && shown !== 'entry' && !shownGroup ? (own.file.get(shown) ?? own.mem.get(shown)) : undefined
  const shownRegion = shown && shown !== 'entry' ? byId.get(shown) : undefined
  const readout: { text: string; hl?: boolean; list?: { key: string; ids: string[] } }[] = []
  if (shown === 'entry') {
    readout.push({ text: entryTip.split('\n')[0] })
    for (const m of entryMarks) readout.push({ text: markPlain(m), hl: true })
  } else if (shownGroup?.members) {
    const ids = shownGroup.members
    const span = groupSpan(ids, byId, lay.file.includes(shownGroup) ? 'file' : 'mem')
    readout.push({ text: `${ids.length} regions in one band, each too small to draw one by one at this height${span ? ` · ${span}` : ''}` })
    for (const id of ids) for (const m of marks.get(id) ?? []) readout.push({ text: `${nameOf(byId, id)}: ${markPlain(m)}`, hl: true })
    readout.push({ text: 'regions in it:', list: { key: shownGroup.id, ids } })
  } else if (shownRegion) {
    // the host shows the selected region's own details: the line stays only with its band's list (whose items it names)
    // on a touch screen a tap leaves the "hover" on the band it picked: that is the host's selection too
    const tapped = hover !== null && hover === selected && noHover()
    const quiet = readoutMode === 'hover' && (hover === null || tapped) && !shownBand?.members && !shownBand?.folded?.length
    if (!quiet) readout.push({ text: details(shownRegion) })
    const mine = marks.get(shownRegion.id) ?? []
    const extra =
      shownBand?.id === shownRegion.id ? bandRegions(shownBand).flatMap((id) => marks.get(id) ?? []).filter((m) => !mine.includes(m)) : []
    if (!quiet) for (const m of [...mine, ...extra]) readout.push({ text: markPlain(m), hl: true })
    if (shownBand?.members)
      readout.push({ text: `drawn in a band of ${shownBand.members.length} regions:`, list: { key: shownBand.id, ids: shownBand.members } })
    else if (shownBand?.folded?.length)
      readout.push({ text: `+${shownBand.folded.length} overlapping:`, list: { key: shownBand.id, ids: shownBand.folded } })
  }

  // announced to screen readers on a pick only (focus already speaks each band; a hover says nothing)
  const picked = pick !== null ? byId.get(pick) : undefined
  const announce = pick === 'entry' ? 'entry point picked' : pickedGroup ? `${pickedGroup.length} regions listed under the map` : picked ? `${regionName(picked)} selected` : ''

  const focusRing = ring ? specByKey.get(ring) : undefined
  const bandCount = lay.file.length + lay.mem.length

  return (
    <div className="lm" ref={wrap}>
      <ParserNotes errors={errors} />
      {limits.length > 0 && <p className="lm-limits">{limits.map((l) => `map shows ${l.shown} of ${l.total} ${l.what}`).join(' · ')}</p>}
      {groups.bands > 0 && (
        <p className="lm-groups">
          {bandCount} bands drawn. Regions too small to draw one by one at this height are grouped into bands labelled “N regions”
          (file: {groups.file.regions} regions in {groups.file.bands} bands; memory: {groups.mem.regions} in {groups.mem.bands}); pick one to
          list its regions.
        </p>
      )}
      {width > 0 && (
        <svg
          width={W}
          height={H}
          viewBox={`0 0 ${W} ${H}`}
          className="lm-svg"
          role="group"
          aria-label="Layout map: file offsets on the left, memory addresses on the right"
        >
          <defs>
            <pattern id={`${uid}-gap`} width={6} height={6} patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
              <line x1={0} y1={0} x2={0} y2={6} className="lm-hatch" />
            </pattern>
            <pattern id={`${uid}-slack`} width={5} height={5} patternUnits="userSpaceOnUse" patternTransform="rotate(-45)">
              <line x1={0} y1={0} x2={0} y2={5} className="lm-hatch light" />
            </pattern>
            <pattern id={`${uid}-overlay`} width={6} height={6} patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
              <line x1={0} y1={0} x2={0} y2={6} className="lm-hatch" />
              <line x1={0} y1={0} x2={6} y2={0} className="lm-hatch" />
            </pattern>
            <pattern id={`${uid}-zero`} width={5} height={5} patternUnits="userSpaceOnUse">
              <circle cx={2.5} cy={2.5} r={0.9} className="lm-dot" />
            </pattern>
          </defs>

          <text x={2} y={16} className="lm-head">
            <title>{headTip('File on disk', fileSub)}</title>
            {fit(narrow ? narrowHead('File', 'file') : 'File on disk', colW)}
          </text>
          {!fileOnly && (
            <text x={memX + 2} y={16} className="lm-head">
              <title>{headTip(memTitle, memLine)}</title>
              {fit(narrow ? narrowHead(loaded ? 'Memory' : 'Addresses', 'mem') : memTitle, colW)}
            </text>
          )}
          {!narrow && (
            <>
              <text x={2} y={31} className="lm-t dim">
                {fit(fileSub, colW)}
              </text>
              {!fileOnly && (
                <text x={memX + 2} y={31} className="lm-t dim">
                  {fit(memLine, colW)}
                </text>
              )}
            </>
          )}
          {!lay.mem.length && !fileOnly && (
            <text x={memX + 4} y={HEAD + 16} className="lm-t dim">
              {fit('nothing mapped', colW)}
            </text>
          )}

          {linkLayer}
          {hoverLink && <path className="lm-link sel" data-link-hover={hoverLink.segment} d={linkPath(hoverLink, HEAD, colW, memX)} />}

          <g className="lm-bands" {...events}>
            {bandLayer}
            {breakLayer}
            {entryMark('file', lay.entry.fileY)}
            {entryMark('mem', lay.entry.memY)}
          </g>
          {focusRing && (
            <rect
              x={focusRing.x - 1.5}
              y={HEAD + focusRing.b.y - 1.5}
              width={focusRing.w + 3}
              height={Math.max(focusRing.b.h, 1) + 3}
              className="lm-focus lm-ring"
            />
          )}
        </svg>
      )}
      <p className="lm-sr" role="status">
        {announce}
      </p>
      <div className="lm-readout" ref={readoutEl} onMouseLeave={() => setHover(null)}>
        {readout.length ? (
          readout.map((l, i) =>
            l.list ? (
              // regions folded into a band or grouped: each is selectable here (they have no band of their own)
              <div key={`${i}-${l.list.key}`} className="lm-folds">
                {l.text} <RegionList ids={l.list.ids} byId={byId} selected={selected} onPick={select} />
              </div>
            ) : (
              <div key={i} className={l.hl ? 'lm-readout-hl' : undefined}>
                {l.hl && <span className="lm-sr">inferred: </span>}
                {l.text}
              </div>
            ),
          )
        ) : null}
      </div>
    </div>
  )
}
