import { useEffect, useRef, useState, type ReactNode } from 'react'
import { marksNear, regionAt, styleOf, type Range, type StripMark, type StripModel } from './geometry'
import { byteHex, hex } from './hexText'
import { showInvisible } from '../invisible'
import type { HexSource } from './source'

const PEEK_ROWS = 3
const PEEK_DEBOUNCE_MS = 80
const PEEK_CACHE = 64
type PeekRow = { offset: number; hex: string; ascii: string }
/** Rows of 16 bytes as the peek prints them: `7f 45 4c …`, and the ASCII with every unprintable byte as `.`. */
function peekRows(bytes: Uint8Array, start: number): PeekRow[] {
  const out: PeekRow[] = []
  for (let i = 0; i < bytes.length; i += 16) {
    const chunk = [...bytes.subarray(i, i + 16)]
    out.push({
      offset: start + i,
      hex: chunk.map(byteHex).join(' '),
      ascii: chunk.map((b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.')).join(''),
    })
  }
  return out
}

/** Peeks read, newest last (a small LRU): the same row is never read twice while the pointer rests around it. */
const peeks = new Map<string, Promise<PeekRow[]>>()
function peekAt(source: HexSource, start: number) {
  const k = `${source.id}:${start}`
  let p = peeks.get(k)
  if (p) peeks.delete(k)
  else
    p = source.read(start, PEEK_ROWS * 16).then(
      (bytes) => peekRows(bytes, start),
      () => {
        peeks.delete(k) // a failed read is tried again next time
        return []
      },
    )
  peeks.set(k, p)
  while (peeks.size > PEEK_CACHE) peeks.delete(peeks.keys().next().value!)
  return p
}

/** Three rows of 16 bytes around `off`, through the host's bounded source, once the pointer rests 80 ms. */
function usePeek(source: HexSource | null, off: number | null) {
  const [got, setGot] = useState<{ key: string; start: number; rows: PeekRow[] } | null>(null)
  const start = off === null || !source ? -1 : Math.max(0, Math.floor(off / 16) * 16 - 16)
  const id = source?.id ?? null
  const key = `${id ?? ''}:${start}`
  // the latest source with this id: a host may pass a new object for the same bytes each render (keyed on the id, so a
  // re-render never restarts the debounce)
  const src = useRef(source)
  useEffect(() => {
    src.current = source
  })
  useEffect(() => {
    const s = src.current
    if (start < 0 || id === null || !s) return
    const run = { live: true }
    const t = setTimeout(() => peekAt(s, start).then((rows) => run.live && setGot({ key, start, rows })), PEEK_DEBOUNCE_MS)
    return () => {
      run.live = false
      clearTimeout(t)
    }
  }, [id, start, key])
  return got?.key === key ? got : null
}

export interface ReadoutProps {
  model: StripModel
  off: number
  /** px from the strip's top, where the pointer is */
  y: number
  h: number
  range: Range
  /** the zoom's section, said in the header */
  zoomName?: string | null
  extra?: readonly StripMark[]
  /** lines the view adds for this offset (e.g. the strings there) */
  lines?: ReactNode
  peek?: boolean
  /** read it out (polite): the strip has keyboard focus; a pointer's readout is never announced */
  announce?: boolean
}

const MAX_LINES = 6

/** The strip's hover readout: "0x32b · .data · entropy 7.5 · 4 marks", a line per mark (an inference with its rule),
 * the view's own lines, and a three-row hex peek (not on a phone). The file's bytes and names are text nodes only. */
export function Readout({ model, off, y, h, range, zoomName, extra = [], lines, peek = true, announce = false }: ReadoutProps) {
  const pk = usePeek(model.source, peek ? off : null)
  const marks = marksNear([...model.marks, ...extra], model.styles, off, range, h)
  const reg = regionAt(model.regions, off)
  const e = model.entropyAt(off)
  const n = marks.reduce((k, m) => k + (m.count ?? 1), 0)
  return (
    <div className="mm-readout" style={{ top: Math.max(0, Math.min(h - 40, y - 12)) }} data-testid="mm-readout" aria-live={announce ? 'polite' : 'off'}>
      <div className="mm-readout-h">
        {hex(off)}
        {reg ? ` · ${showInvisible(reg.name)}` : ''}
        {e !== null ? ` · entropy ${e.toFixed(1)}` : ''}
        {n ? ` · ${n} mark${n === 1 ? '' : 's'}` : ''}
        {zoomName ? ` · zoomed to ${showInvisible(zoomName)}` : ''}
      </div>
      {marks.slice(0, MAX_LINES).map((m, i) => (
        <div key={i} className={`mm-readout-m k-${m.kind}${styleOf(model.styles, m.kind).inference ? ' inf' : ''}`}>
          <b>{styleOf(model.styles, m.kind).glyph}</b> {showInvisible(m.label)}
          {m.rule ? <span className="mm-rule"> · {m.rule}</span> : null}
        </div>
      ))}
      {marks.length > MAX_LINES && <div className="mm-readout-m muted">… {marks.length - MAX_LINES} more</div>}
      {lines}
      {pk && pk.rows.length > 0 && (
        <pre className="mm-peek" data-testid="mm-peek">
          {pk.rows.map((r) => (
            <span key={r.offset} className={off >= r.offset && off < r.offset + 16 ? 'cur' : undefined}>
              {`${r.offset.toString(16).padStart(8, '0')}  ${r.hex.padEnd(47, ' ')}  ${r.ascii}\n`}
            </span>
          ))}
        </pre>
      )}
    </div>
  )
}
