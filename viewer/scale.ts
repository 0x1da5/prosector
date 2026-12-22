import type { AnyLayoutModel, AnyRegion, Mapping } from './model'
import { showInvisible } from './invisible'

// Pure layout math for the map: one piecewise-linear scale per column (file offsets, memory addresses).
// Every region boundary is a breakpoint; each span between two breakpoints gets max(minBand, its proportional share)
// of the height, and a long span that holds no file content (an address hole, a huge zero-fill, a large overlay or
// gap) is drawn compressed at a fixed height with a break mark. Memory positions are BigInt (addresses may exceed
// 2^53); only span lengths are turned into Numbers, as ratios.

export type Lane = 'outer' | 'inner'

export type Band = {
  id: string
  y: number
  h: number
  /** outer = segments; inner = headers, sections, gaps, slack, overlay, zero-fill */
  lane: Lane
  label: string
  /** true when the band contains a compressed span (its height is not to scale; the label keeps the true size) */
  compressed?: boolean
  /** minor bands: segments the loader does not map (an ELF segment other than LOAD; outer) and page slack /
   * zero-fill (inner); drawn as narrow strips */
  minor: boolean
  /** stacking slot within (lane, minor), for regions that overlap; 0 … MAX_SLOTS-1 */
  slot: number
  /** slots used by this band's overlap cluster (1 when nothing overlaps it, so it may take the whole lane) */
  cluster: number
  /** ids of overlapping regions folded into this band because its cluster already had MAX_SLOTS slots */
  folded?: string[]
  /** a group band (id "group:<column>:<n>", no region of its own): the ids of adjacent regions too small to draw one
   * by one at this height, grouped because the column had more than `maxBands` bands. Every id stays listed here. */
  members?: string[]
}

export type Link = { segment: string; fileY0: number; fileY1: number; memY0: number; memY1: number }
/** A compressed span: its true size, and whether no region covers it (an address hole has no band of its own). */
type Break = { y: number; h: number; size: bigint; hole: boolean }
export type SlotCounts = { outer: number; outerMinor: number; inner: number; innerMinor: number }

export type BandLayout = {
  file: Band[]
  mem: Band[]
  links: Link[]
  breaks: { file: Break[]; mem: Break[] }
  slots: { file: SlotCounts; mem: SlotCounts }
  /** the entry point on each column, null when it falls outside it */
  entry: { fileY: number | null; memY: number | null }
  /** false for a column whose spans did not fit at the minimum band height: every span was drawn the same height, so
   * that column is not to scale (heights say nothing about sizes). */
  toScale?: { file: boolean; mem: boolean }
}

type LayoutOpts = {
  /** minimum band height in px (default 6) */
  minBand?: number
  /** a span holding no file content and longer than this fraction of its column is compressed (default 0.25) */
  compressAbove?: number
  /** ... and only when it is at least this many bytes (default 64 KiB), so a small gap or .bss stays to scale */
  compressMin?: number
  /** most bands drawn per column (default: no limit). Above it, runs of adjacent tiny bands become group bands. */
  maxBands?: number
}

/** Height of a compressed span: a label line plus the break mark (the brief's 24 px could not hold both). */
const COMPRESSED_H = 38
/** Most stacking slots per lane group; further overlapping regions are folded into the last slot's band. */
export const MAX_SLOTS = 4
/** Bands the map draws per column at most (crafted headers can declare tens of thousands of regions). */
export const BAND_BUDGET = 300

// parsed "0x…" values: a model repeats the same few sizes and addresses many times (bounded: cleared when large)
const parsed = new Map<string, bigint | null>()

/** Parses a "0x…" model value; null when it is not a number. */
/** The model's `entry` as an address to mark, or null. A Mach-O model gives one only when `macho.entry_found` says
 * its LC_MAIN or LC_UNIXTHREAD gave an address (otherwise `entry` is 0x0 and means none); ELF and PE: `entry`. */
export function entryAddress(model: AnyLayoutModel | null | undefined): bigint | null {
  if (!model) return null
  if (model.format === 'macho' && !('macho' in model && model.macho?.entry_found === true)) return null
  return hex(model.entry)
}

export function hex(s: string | null | undefined): bigint | null {
  if (typeof s !== 'string') return null
  const hit = parsed.get(s)
  if (hit !== undefined) return hit
  const v = /^0x[0-9a-f]+$/i.test(s) ? BigInt(s) : null
  if (parsed.size >= 100_000) parsed.clear()
  parsed.set(s, v)
  return v
}

const KIB = 1024
/** Human size for a byte count (bigint or number): IEC units, one decimal. */
export function fmtSize(n: bigint | number): string {
  const v = Number(n)
  if (v < KIB) return `${v} B`
  const units = ['KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB']
  let x = v / KIB
  let i = 0
  while (Math.round(x * 10) / 10 >= KIB && i < units.length - 1) {
    x /= KIB
    i++
  }
  return `${x.toFixed(1)} ${units[i]}`
}

export const toHex = (n: bigint | number): string => '0x' + n.toString(16)

/** A region's display name (`short`: compact names for narrow maps); a name from the file (section, segment type)
 * shows bidi/invisible characters as escapes. */
export function regionName(r: AnyRegion, short = false): string {
  return showInvisible(rawRegionName(r, short))
}

function rawRegionName(r: AnyRegion, short: boolean): string {
  switch (r.kind) {
    case 'ehdr':
      return short ? 'ELF hdr' : 'ELF header'
    case 'phdr_table':
      return short ? 'PHDRs' : 'program headers'
    case 'shdr_table':
      return short ? 'SHDRs' : 'section headers'
    case 'segment': {
      // an ELF segment by its type and perms ("LOAD R-X"); a PE section or a Mach-O segment by its name alone (its perms
      // are shown beside)
      if (typeof r.attrs.type !== 'string') return r.name || 'segment'
      const type = r.attrs.type
      if (short && type === 'LOAD') return r.perms ?? 'LOAD'
      return r.perms ? `${type} ${r.perms}` : type
    }
    case 'section':
      return r.name || `section ${r.id.split(':')[1] ?? ''}`.trim()
    case 'gap':
      return 'gap'
    case 'page_slack':
      return short ? 'slack' : 'page slack'
    case 'zero_fill':
      return short ? 'zero' : 'zero-fill'
    case 'overlay':
      return 'overlay'
    default:
      return r.name || r.id
  }
}

/** The region's band label in one column: name, section permissions as text, true size (dropped when `short`). */
export function bandLabel(r: AnyRegion, column: 'file' | 'mem', short = false): string {
  const name = regionName(r, short)
  const perms = r.kind === 'section' && r.perms ? r.perms : null
  if (short) return perms ? `${name} ${perms}` : name
  const size = column === 'file' ? r.file?.size : hex(r.mem?.size)
  return [name, perms, size === undefined || size === null ? null : fmtSize(size)].filter(Boolean).join(' · ')
}

type Item = { region: AnyRegion; start: bigint; end: bigint }

/** A model integer (file offset/size) as a non-negative BigInt. */
const big = (n: number): bigint => BigInt(Number.isFinite(n) ? Math.max(0, Math.trunc(n)) : 0)

/** [start, end) of a region's file bytes as BigInt, null when it has none. An offset or size that is not a
 * non-negative integer (a hand-built model) is truncated, or read as 0, never thrown on. */
export function fileExtent(r: AnyRegion): [bigint, bigint] | null {
  if (!r.file) return null
  const start = big(r.file.offset)
  return [start, start + big(r.file.size)]
}
type Interval = [bigint, bigint]

/** Whether a region is a segment the loader maps: an ELF LOAD; in a PE every segment (the headers and each section,
 * the units the loader maps); in a Mach-O file every segment (each `LC_SEGMENT`, `__PAGEZERO` included). */
export const isLoadSegment = (r: AnyRegion, format: string | null | undefined): boolean =>
  r.kind === 'segment' && (format === 'pe' || format === 'macho' || r.attrs.type === 'LOAD')

const isMinor = (r: AnyRegion, format: string | null | undefined): boolean =>
  r.kind === 'segment' ? !isLoadSegment(r, format) : r.kind === 'page_slack' || r.kind === 'zero_fill'

class ColumnScale {
  readonly bps: bigint[]
  readonly ys: number[]
  readonly compressed: boolean[]
  /** false when the spans did not fit at the minimum height and all got the same height */
  readonly toScale: boolean
  private readonly hole: boolean[]
  private readonly lens: bigint[]
  private readonly compPrefix: number[]
  private readonly index: Map<bigint, number>

  constructor(
    items: Item[],
    content: Interval[],
    extra: bigint[],
    heightPx: number,
    minBand: number,
    frac: number,
    floor: bigint,
  ) {
    const set = new Set<bigint>(extra)
    for (const it of items) set.add(it.start).add(it.end)
    for (const [s, e] of content) set.add(s).add(e)
    this.bps = [...set].sort(cmp)
    this.index = new Map(this.bps.map((p, i) => [p, i]))
    const n = Math.max(0, this.bps.length - 1)
    const lens: bigint[] = []
    for (let i = 0; i < n; i++) lens.push(this.bps[i + 1] - this.bps[i])
    this.lens = lens

    // coverage by file content (never compressed) and by any region (a span covered by none is an address hole)
    const empty = this.uncovered(content, n)
    this.hole = this.uncovered(
      items.map((it): Interval => [it.start, it.end]),
      n,
    )

    // compress the longest contentless spans first, each measured against what is still drawn to scale: once a
    // 1 GB zero-fill is compressed, a 2 MB address hole beside 8 KB of code is the next span that would flatten all
    const fracScaled = BigInt(Math.round(frac * 1e6))
    this.compressed = new Array<boolean>(n).fill(false)
    let total = lens.reduce((a, b) => a + b, 0n)
    const cand = [...Array(n).keys()].filter((i) => empty[i] && lens[i] >= floor).sort((a, b) => cmp(lens[b], lens[a]))
    for (const i of cand) {
      if (lens[i] * 1_000_000n <= total * fracScaled) break
      this.compressed[i] = true
      total -= lens[i]
    }
    this.compPrefix = [0]
    for (let i = 0; i < n; i++) this.compPrefix.push(this.compPrefix[i] + (this.compressed[i] ? 1 : 0))

    // heights: compressed spans fixed; the others get max(minBand, proportional share) (water-filling, smallest first)
    const h = new Array<number>(n).fill(0)
    const open = [...Array(n).keys()].filter((i) => !this.compressed[i])
    const nComp = n - open.length
    let compH = COMPRESSED_H
    let avail = heightPx - nComp * compH // px left for the spans drawn to scale
    this.toScale = avail >= open.length * minBand
    if (!this.toScale) {
      // not enough room for the minimum: shrink everything evenly so the column still fits (not to scale)
      const need = open.length * minBand + nComp * compH
      const k = need > 0 ? heightPx / need : 1
      compH *= k
      for (const i of open) h[i] = minBand * k
    } else {
      open.sort((a, b) => cmp(lens[a], lens[b]))
      let sum = open.reduce((acc, i) => acc + Number(lens[i]), 0)
      let k = 0
      for (; k < open.length; k++) {
        const i = open[k]
        const share = sum > 0 ? (Number(lens[i]) / sum) * avail : avail / (open.length - k)
        if (share >= minBand) break
        h[i] = minBand
        avail -= minBand
        sum -= Number(lens[i])
      }
      const rest = open.length - k
      for (; k < open.length; k++) {
        const i = open[k]
        h[i] = sum > 0 ? (Number(lens[i]) / sum) * avail : avail / rest
      }
    }
    for (let i = 0; i < n; i++) if (this.compressed[i]) h[i] = compH

    this.ys = [0]
    for (let i = 0; i < n; i++) this.ys.push(this.ys[i] + h[i])
    // float drift: never exceed the requested height
    const last = this.ys[n]
    if (last > heightPx && last > 0) for (let i = 0; i <= n; i++) this.ys[i] = (this.ys[i] * heightPx) / last
  }

  /** Per span: true when no interval covers it (difference array over breakpoint indices). */
  private uncovered(intervals: Interval[], n: number): boolean[] {
    const delta = new Array<number>(n + 1).fill(0)
    for (const [s, e] of intervals) {
      if (e <= s) continue
      delta[this.index.get(s)!]++
      delta[this.index.get(e)!]--
    }
    const out: boolean[] = []
    let depth = 0
    for (let i = 0; i < n; i++) {
      depth += delta[i]
      out.push(depth === 0)
    }
    return out
  }

  /** y of a position; positions between breakpoints are interpolated, outside the column clamped. */
  y(pos: bigint): number {
    const at = this.index.get(pos)
    if (at !== undefined) return this.ys[at]
    const bps = this.bps
    if (bps.length === 0) return 0
    if (pos <= bps[0]) return this.ys[0]
    if (pos >= bps[bps.length - 1]) return this.ys[bps.length - 1]
    let lo = 0
    let hi = bps.length - 1
    while (hi - lo > 1) {
      const mid = (lo + hi) >> 1
      if (bps[mid] <= pos) lo = mid
      else hi = mid
    }
    const len = bps[hi] - bps[lo]
    const t = Number(((pos - bps[lo]) * 1_000_000n) / len) / 1e6
    return this.ys[lo] + t * (this.ys[hi] - this.ys[lo])
  }

  contains(pos: bigint): boolean {
    return this.bps.length > 0 && pos >= this.bps[0] && pos <= this.bps[this.bps.length - 1]
  }

  /** Whether [start, end) contains a compressed span (O(1) through a prefix count). */
  hasCompressed(start: bigint, end: bigint): boolean {
    const a = this.index.get(start)
    const b = this.index.get(end)
    if (a === undefined || b === undefined || b <= a) return false
    return this.compPrefix[b] - this.compPrefix[a] > 0
  }

  breaks(): Break[] {
    const out: Break[] = []
    for (let i = 0; i < this.compressed.length; i++)
      if (this.compressed[i])
        out.push({ y: this.ys[i], h: this.ys[i + 1] - this.ys[i], size: this.lens[i], hole: this.hole[i] })
    return out
  }
}

const cmp = (a: bigint, b: bigint): number => (a < b ? -1 : a > b ? 1 : 0)

type Packed = { slot: number; cluster: number; host?: Item }

/**
 * Packs the overlapping items of one (lane, minor) group into at most MAX_SLOTS slots: lowest free slot, by start,
 * longest first. An item that finds every slot taken is folded into the band in the last slot (hostile headers can
 * declare thousands of regions at one offset; an ET_REL puts every section at address 0). O(n log n + n·MAX_SLOTS).
 */
function pack(items: Item[]): { packed: Map<Item, Packed>; count: number } {
  const sorted = [...items].sort((a, b) => (a.start !== b.start ? cmp(a.start, b.start) : cmp(b.end, a.end)))
  const packed = new Map<Item, Packed>()
  const ends: bigint[] = []
  const occ: Item[] = []
  let members: Packed[] = []
  let clusterEnd = -1n
  let clusterSlots = 0
  let count = 0
  const flush = () => {
    for (const p of members) p.cluster = clusterSlots
    count = Math.max(count, clusterSlots)
    members = []
    clusterSlots = 0
  }
  for (const it of sorted) {
    const end = it.end > it.start ? it.end : it.start + 1n
    if (members.length && it.start >= clusterEnd) flush()
    if (!members.length || end > clusterEnd) clusterEnd = end
    let s = -1
    for (let k = 0; k < ends.length; k++)
      if (ends[k] <= it.start) {
        s = k
        break
      }
    if (s === -1 && ends.length < MAX_SLOTS) s = ends.length
    const p: Packed = { slot: s === -1 ? MAX_SLOTS - 1 : s, cluster: 1 }
    if (s === -1) p.host = occ[MAX_SLOTS - 1]
    else {
      ends[s] = end
      occ[s] = it
      clusterSlots = Math.max(clusterSlots, s + 1)
    }
    members.push(p)
    packed.set(it, p)
  }
  flush()
  return { packed, count }
}

function bandsFor(items: Item[], scale: ColumnScale, format: string | null): { bands: Band[]; slots: SlotCounts } {
  const groups = { outer: [] as Item[], outerMinor: [] as Item[], inner: [] as Item[], innerMinor: [] as Item[] }
  for (const it of items) {
    const outer = it.region.kind === 'segment'
    const minor = isMinor(it.region, format)
    groups[outer ? (minor ? 'outerMinor' : 'outer') : minor ? 'innerMinor' : 'inner'].push(it)
  }
  const info = new Map<Item, Packed>()
  const counts: SlotCounts = { outer: 0, outerMinor: 0, inner: 0, innerMinor: 0 }
  for (const key of Object.keys(groups) as (keyof typeof groups)[]) {
    const p = pack(groups[key])
    counts[key] = p.count
    for (const [it, x] of p.packed) info.set(it, x)
  }
  const bandOf = new Map<Item, Band>()
  const bands: Band[] = []
  for (const it of items) {
    const p = info.get(it)!
    if (p.host) continue
    const y0 = scale.y(it.start)
    const y1 = scale.y(it.end)
    const empty = it.end <= it.start
    const band: Band = {
      id: it.region.id,
      y: empty ? Math.max(0, y0 - 1) : y0,
      h: empty ? 2 : Math.max(0, y1 - y0),
      lane: it.region.kind === 'segment' ? 'outer' : 'inner',
      label: '', // set once grouping has decided which bands are drawn (labelled below)
      minor: isMinor(it.region, format),
      slot: p.slot,
      cluster: p.cluster,
    }
    if (!empty && scale.hasCompressed(it.start, it.end)) band.compressed = true
    bandOf.set(it, band)
    bands.push(band)
  }
  for (const it of items) {
    const host = info.get(it)!.host
    if (!host) continue
    const b = bandOf.get(host)!
    ;(b.folded ??= []).push(it.region.id)
  }
  return { bands, slots: counts }
}

/** Every region id a band stands for: its own (none for a group band), those folded into it, a group's members. */
export const bandRegions = (b: Band): string[] =>
  b.members ? b.members : b.folded ? [b.id, ...b.folded] : [b.id]

/**
 * Keeps a column at or under `max` bands: in each (lane, minor, slot) track, adjacent bands shorter than `span` px
 * whose run stays within `span` px become one group band listing them all; `span` doubles until the column fits.
 * Bands at least `span` tall are never grouped. Deterministic; nothing is dropped.
 */
function group(bands: Band[], max: number, column: 'file' | 'mem', start: number, heightPx: number): Band[] {
  if (bands.length <= max) return bands
  const tracks = new Map<string, Band[]>()
  for (const b of bands) {
    const k = `${b.lane}|${b.minor}|${b.slot}`
    let t = tracks.get(k)
    if (!t) tracks.set(k, (t = []))
    t.push(b)
  }
  for (const t of tracks.values()) t.sort((a, b) => a.y - b.y)
  let span = Math.max(1, start)
  for (;;) {
    let n = 0
    const out: Band[] = []
    for (const t of tracks.values()) {
      let run: Band[] = []
      let top = 0
      let bot = 0
      const flush = () => {
        if (run.length === 1) out.push(run[0])
        else if (run.length > 1) {
          const members = run.flatMap(bandRegions)
          const g: Band = {
            id: `group:${column}:${n++}`,
            y: top,
            h: Math.max(bot - top, 1),
            lane: run[0].lane,
            label: `${members.length} regions`,
            minor: run[0].minor,
            slot: run[0].slot,
            cluster: Math.max(...run.map((b) => b.cluster)),
            members,
          }
          if (run.some((b) => b.compressed)) g.compressed = true
          out.push(g)
        }
        run = []
      }
      for (const b of t) {
        const tiny = b.h < span
        if (run.length && tiny && Math.max(bot, b.y + b.h) - top <= span) {
          run.push(b)
          bot = Math.max(bot, b.y + b.h)
          continue
        }
        flush()
        if (tiny) {
          run = [b]
          top = b.y
          bot = b.y + b.h
        } else out.push(b)
      }
      flush()
    }
    if (out.length <= max || span > heightPx * 2) return out
    span *= 2
  }
}

/**
 * The ids of the regions the map draws: each with a band of its own, folded into an overlapping band or listed in a
 * group band. A pure function of the model, the same rule layoutBands uses to pick a column's regions (file bytes, or
 * a readable memory range); a region with neither (e.g. a NULL section) has no band. A host uses this to list an
 * host inference whose region the map cannot show.
 */
export function drawnRegions(model: AnyLayoutModel): Set<string> {
  const out = new Set<string>()
  for (const r of model.regions)
    if (r.file || (r.mem && hex(r.mem.addr) !== null && hex(r.mem.size) !== null)) out.add(r.id)
  return out
}

/** Lays out both columns of the map for a model at the given column height. */
export function layoutBands(model: AnyLayoutModel, heightPx: number, opts: LayoutOpts = {}): BandLayout {
  const minBand = opts.minBand ?? 6
  const frac = opts.compressAbove ?? 0.25
  const floor = BigInt(Math.max(0, Math.trunc(opts.compressMin ?? 0x10000)))

  // file column: every region with file bytes; content = anything but gaps, slack and the overlay
  const fileItems: Item[] = []
  const fileContent: Interval[] = []
  for (const r of model.regions) {
    const e = fileExtent(r)
    if (!e) continue
    const it = { region: r, start: e[0], end: e[1] }
    fileItems.push(it)
    if (r.kind !== 'gap' && r.kind !== 'page_slack' && r.kind !== 'overlay') fileContent.push([it.start, it.end])
  }
  const fileExtra = fileItems.length ? [0n, big(model.file_size)] : []
  const fileScale = new ColumnScale(fileItems, fileContent, fileExtra, heightPx, minBand, frac, floor)

  // memory column: every region with a memory range; content = bytes that come from the file
  const memItems: Item[] = []
  const memContent: Interval[] = []
  for (const r of model.regions) {
    if (!r.mem) continue
    const addr = hex(r.mem.addr)
    const size = hex(r.mem.size)
    if (addr === null || size === null) continue
    const it = { region: r, start: addr, end: addr + size }
    memItems.push(it)
    if (r.file && r.kind !== 'segment' && r.kind !== 'page_slack') memContent.push([it.start, it.end])
  }
  const links: { m: Mapping; mem0: bigint; mem1: bigint }[] = []
  for (const m of model.mappings) {
    const addr = hex(m.mem.addr)
    if (addr === null) continue
    const mem1 = addr + big(m.file.size)
    links.push({ m, mem0: addr, mem1 })
    memContent.push([addr, mem1])
  }
  const memScale = new ColumnScale(memItems, memContent, [], heightPx, minBand, frac, floor)

  const file = bandsFor(fileItems, fileScale, model.format)
  const mem = bandsFor(memItems, memScale, model.format)

  // entry: memory position from e_entry; file position through the LOAD whose file-backed bytes contain it
  // No LOAD (e.g. ET_REL, where e_entry 0 means "no entry point") → no marker; likewise an entry of 0 that no
  // LOAD's memory contains.
  const entry = entryAddress(model)
  let memY: number | null = null
  let fileY: number | null = null
  const inLoad = (e: bigint) =>
    model.mappings.some((m) => {
      const a = hex(m.mem.addr)
      const sz = hex(m.mem.size)
      return a !== null && sz !== null && e >= a && e < a + sz
    })
  if (entry !== null && memItems.length && model.mappings.length && (entry !== 0n || inLoad(entry))) {
    if (memScale.contains(entry)) memY = memScale.y(entry)
    const hit = links.find((l) => entry >= l.mem0 && entry < l.mem1)
    if (hit && fileItems.length) fileY = fileScale.y(big(hit.m.file.offset) + (entry - hit.mem0))
  }

  const max = opts.maxBands ?? Infinity
  const byId = new Map<string, AnyRegion>(model.regions.map((r) => [r.id, r]))
  const labelled = (bands: Band[], column: 'file' | 'mem') => {
    for (const b of bands) if (!b.members) b.label = bandLabel(byId.get(b.id)!, column)
    return bands
  }
  return {
    file: labelled(group(file.bands, max, 'file', minBand, heightPx), 'file'),
    mem: labelled(group(mem.bands, max, 'mem', minBand, heightPx), 'mem'),
    links: links.map(({ m, mem0, mem1 }) => ({
      segment: m.segment,
      fileY0: fileScale.y(big(m.file.offset)),
      fileY1: fileScale.y(big(m.file.offset) + big(m.file.size)),
      memY0: memScale.y(mem0),
      memY1: memScale.y(mem1),
    })),
    breaks: { file: fileScale.breaks(), mem: memScale.breaks() },
    slots: { file: file.slots, mem: mem.slots },
    entry: { fileY, memY },
    toScale: { file: fileScale.toScale, mem: memScale.toScale },
  }
}

/** Number of spans in the busier column; the component sizes its height from it. */
export function spanCount(model: AnyLayoutModel): number {
  const f = new Set<number>()
  const m = new Set<bigint>()
  for (const r of model.regions) {
    if (r.file) f.add(r.file.offset).add(r.file.offset + r.file.size)
    if (r.mem) {
      const a = hex(r.mem.addr) ?? 0n
      m.add(a).add(a + (hex(r.mem.size) ?? 0n))
    }
  }
  return Math.max(f.size, m.size)
}


/**
 * Whether the map draws an entry marker for this model (in either column). The answer depends only on the model:
 * the marker exists when e_entry lies within the memory column's address breakpoints or inside a LOAD's file-backed
 * bytes, and neither depends on the drawing height, width or minimum band height (those only move the marker's y).
 * A host uses this to list an inference about the entry that the map cannot show.
 */
export function entryDrawn(model: AnyLayoutModel): boolean {
  // the same tests layoutBands makes, without laying anything out (a crafted model has tens of thousands of regions)
  const entry = entryAddress(model)
  if (entry === null || !model.mappings.length) return false
  let lo: bigint | null = null
  let hi: bigint | null = null
  let memItems = 0
  let fileItems = 0
  const widen = (s: bigint, e: bigint) => {
    if (lo === null || s < lo) lo = s
    if (hi === null || e > hi) hi = e
  }
  for (const r of model.regions) {
    if (r.file) fileItems++
    const a = hex(r.mem?.addr)
    const n = hex(r.mem?.size)
    if (!r.mem || a === null || n === null) continue
    memItems++
    widen(a, a + n)
  }
  if (!memItems) return false
  let inLoad = false
  let inLink = false
  for (const m of model.mappings) {
    const a = hex(m.mem.addr)
    if (a === null) continue
    const sz = hex(m.mem.size)
    if (sz !== null && entry >= a && entry < a + sz) inLoad = true
    const end = a + big(m.file.size)
    widen(a, end)
    if (entry >= a && entry < end) inLink = true
  }
  if (entry === 0n && !inLoad) return false
  const inMem = lo !== null && hi !== null && entry >= lo && entry <= hi
  return inMem || (inLink && fileItems > 0)
}
