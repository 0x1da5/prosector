/** The strings of one file (strings@1, held in the page), 200 at a time. The filter is the kit's search box (a plain
 * substring, Aa: match case) with an encoding choice; its matches are lit in the rows. Each row shows the string, then
 * its offset, the region of the layout that owns it and its encoding. Beside the list, the file-offset strip: a tick
 * per string at its offset by encoding, the filter's hits in the lane, and the rows in view as the box; a click moves
 * the list there. `at`: open at that offset; `onOpen`: an offset is a button that hands it to the host. Every
 * value is shown as text. */
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { FileStrip, Hl, InertText, NO_SEARCH, Pager, SearchBar, type Range, type SearchSpec, type StripMark, type TickBins, type Zoom } from '../../kit'
import type { StringEncoding, StringItem, StringsData } from '../../content'
import type { AnyLayoutModel } from '../../model'
import { regionName, toHex } from '../../scale'
import { fmtCount, plural } from '../format'
import { useStripModel } from '../strip/useStripModel'
import { binTicks, KINDS, lastRecorded, matching, ofEncoding, ownerOf, PAGE, pageHolding, tickStyle } from './stringsModel'
import '../../inspector.css'
import '../views.css'

export interface StringsProps {
  data: StringsData
  layout?: AnyLayoutModel
  /** open at the first string at or after this offset; a later value moves the list there */
  at?: number
  /** told the offset of the first string in view as the reader scrolls (and the place a strip click asks for) */
  onPlace?: (off: number) => void
  /** a click on a string's offset (its button): the host shows the bytes there; without it the offset is text */
  onOpen?: (off: number) => void
  /** attributes the host adds to each row (`data-*`, `aria-*`) */
  rowAttrs?: (s: StringItem) => Record<string, string>
  help?: ReactNode
}

/** A limit in words: what the reader cut, as it recorded it. */
function limitWords(l: StringsData['limits'][number]): string {
  if (l.what === 'strings') return `the first ${fmtCount(l.shown)} strings kept${l.total === null ? '; the rest not counted' : ` of ${fmtCount(l.total)}`}`
  if (l.what === 'value') return `values clipped at ${fmtCount(l.shown)} characters${l.total === null ? '' : ` (the longest has ${fmtCount(l.total)})`}`
  return `the time budget ran out after ${plural(l.shown, 'string')}: later offsets not read`
}

export function Strings({ data, layout, at, onPlace, onOpen, rowAttrs, help }: StringsProps) {
  const [applied, setApplied] = useState<SearchSpec>(NO_SEARCH)
  const [enc, setEnc] = useState<StringEncoding | null>(null)
  // what to show: a page by index, or (`at`) the page holding a file offset, scrolled to it
  const [want, setWant] = useState<{ offset: number; at?: number }>(() => ({ offset: 0, at }))
  const listRef = useRef<HTMLUListElement>(null)
  const [zoom, setZoom] = useState<Zoom | null>(null)
  const [stripH, setStripH] = useState(0)
  const [seen, setSeen] = useState<Range | null>(null)
  const size = data.file_size
  const pick = useMemo(() => (at === undefined ? undefined : { at }), [at])
  const model = useStripModel({ size, layout, pick })
  const regions = useMemo(() => (layout?.regions ?? []).filter((r) => r.file?.size), [layout])

  const kept = useMemo(() => ofEncoding(data.strings, enc), [data.strings, enc])
  const list = useMemo(() => matching(kept, applied), [kept, applied])
  const filter = (s: SearchSpec) => (setApplied(s), setWant({ offset: 0 }))
  const encoding = (e: StringEncoding | null) => (setEnc(e), setWant({ offset: 0 }))
  const lastStart = Math.max(0, list.length - 1) - (Math.max(0, list.length - 1) % PAGE)
  const start = want.at === undefined ? Math.min(want.offset, lastStart) : pageHolding(list, want.at)
  const page = useMemo(() => list.slice(start, start + PAGE), [list, start])
  // each row's owning region, once per page (a crafted layout can hold thousands of regions)
  const owners = useMemo(() => page.map((s) => ownerOf(regions, s.offset)), [page, regions])

  // the host's callback, read at call time: a new function each host render never re-runs the scroll below
  const placeRef = useRef(onPlace)
  useEffect(() => {
    placeRef.current = onPlace
  })
  // a scroll we made (a new page, a seek) is not the reader moving: it keeps the place it was asked for
  const ours = useRef(false)
  /** The offsets of the first and last rows in view: the box; `place`: also the shared place (the reader scrolled). */
  const measure = useCallback(
    (place: boolean) => {
      const el = listRef.current
      if (!el) return
      const rows = el.querySelectorAll<HTMLLIElement>('li[data-off]')
      if (!rows.length) return setSeen(null)
      const top = el.scrollTop
      const bottom = top + el.clientHeight
      let first: HTMLLIElement | null = null
      let last: HTMLLIElement | null = null
      // a row counts as in view when at least half of it shows (a row clipped by a pixel would hold the place still)
      for (const r of Array.from(rows)) {
        const mid = r.offsetTop + r.offsetHeight / 2
        if (mid < top) continue
        if (mid > bottom) break
        first ??= r
        last = r
      }
      if (!first || !last) return
      const a = Number(first.dataset.off)
      const b = Number(last.dataset.off) + Math.max(1, Number(last.dataset.span))
      setSeen((s) => (s && s.start === a && s.end === b ? s : { start: a, end: b }))
      if (place) placeRef.current?.(a)
    },
    [],
  )
  const onListScroll = () => {
    const mine = ours.current
    ours.current = false
    measure(!mine)
  }
  /** Scroll the list to the first row at or after `g` (past the last row: the last row); `back`: the last row at or
   * before it, so a step up never lands on the row already at the top; null: the top. */
  const scrollToOffset = useCallback(
    (g: number | null, back = false) => {
      const el = listRef.current
      if (!el) return
      let top = 0
      if (g !== null) {
        const rows = Array.from(el.querySelectorAll<HTMLLIElement>('li[data-off]'))
        const row = back ? ([...rows].reverse().find((r) => Number(r.dataset.off) <= g) ?? rows[0]) : (rows.find((r) => Number(r.dataset.off) >= g) ?? rows.at(-1))
        top = row?.offsetTop ?? 0
      }
      if (Math.round(el.scrollTop) !== Math.round(top)) {
        ours.current = true
        el.scrollTop = top
      }
      measure(false)
    },
    [measure],
  )
  // a new page or a seek: scroll to the row it asked for (the first at or after it), else to the top
  const goal = want.at ?? null
  useLayoutEffect(() => scrollToOffset(goal), [page, goal, scrollToOffset])
  // a seek (the strip, its keys): on the shown page it only scrolls; else the page holding it is shown
  const seek = (o: number) => {
    onPlace?.(o)
    if (page.length && o >= page[0].offset && o <= page[page.length - 1].offset) return scrollToOffset(o, seen !== null && o < seen.start)
    setWant({ offset: start, at: o })
  }
  // a later `at` (a link to this view while it is open) moves it too
  const seenAt = useRef(at)
  useEffect(() => {
    if (at === undefined || at === seenAt.current) return
    seenAt.current = at
    setWant((w) => ({ offset: w.offset, at }))
  }, [at])

  // every string the encoding keeps, binned per strip pixel row (never one tick per string)
  const zs = zoom?.start ?? 0
  const ze = zoom?.end ?? Math.max(1, size)
  const last = useMemo(() => lastRecorded(data), [data])
  const ticks = useMemo(() => (stripH ? binTicks(kept, applied, zs, ze, Math.min(4096, Math.round(stripH)), last) : null), [kept, applied, zs, ze, stripH, last])
  const hits: StripMark[] = useMemo(() => {
    if (!ticks || !applied.q) return []
    const w = (ticks.end - ticks.start) / Math.max(1, ticks.rows)
    return ticks.bins
      .filter((b) => b.hits > 0)
      .map((b) => {
        const a = Math.floor(ticks.start + b.row * w)
        return { kind: 'hit', off: a, count: b.hits, label: `${plural(b.hits, 'filter match', 'filter matches')} in ${toHex(a)}–${toHex(Math.floor(ticks.start + (b.row + 1) * w - 1))}` }
      })
  }, [ticks, applied])
  const readoutLines = useCallback((off: number) => <StringsHere ticks={ticks} off={off} h={stripH} />, [ticks, stripH])

  return (
    <div className="lm lm-view strs" data-testid="strings-view">
      <div className="hexbar">
        {help}
        <SearchBar
          testId="strs-search"
          spec={applied}
          onChange={filter}
          flags={['case']}
          words={{ label: 'filter strings', placeholder: 'filter strings' }}
          count={applied.q ? { total: list.length } : null}
        />
        <select aria-label="encoding" data-testid="strs-encoding" value={enc ?? ''} onChange={(e) => encoding((e.target.value || null) as StringEncoding | null)}>
          <option value="">all encodings</option>
          {KINDS.map((k) => (
            <option key={k} value={k}>
              {k}
            </option>
          ))}
        </select>
        <Pager offset={start} size={PAGE} shown={page.length} total={list.length} onOffset={(o) => setWant({ offset: o })} testId="strs-range" />
      </div>
      {(data.limits.length > 0 || data.errors.length > 0) && (
        <div className="strs-notes" data-testid="strs-limits">
          {data.limits.map((l, i) => (
            <p key={`l${i}`}>{limitWords(l)}</p>
          ))}
          {data.errors.map((e, i) => (
            <p key={`e${i}`}>
              <InertText text={e} />
            </p>
          ))}
        </div>
      )}
      <div className="mm-body strs-body">
        {page.length === 0 ? (
          <div className="mm-main">
            <div className="lm-empty">{applied.q || enc ? 'no strings match' : `no strings of ${data.min_length} or more characters`}</div>
          </div>
        ) : (
          <ul ref={listRef} className="strs-list mm-main" onScroll={onListScroll} data-testid="strs-list">
            {page.map((s, i) => {
              const owner = owners[i]
              const where = owner ? regionName(owner) : null
              const meta = [toHex(s.offset), where, s.encoding].filter(Boolean).join(' · ')
              return (
                <li key={`${s.offset}:${s.encoding}`} title={meta} data-off={s.offset} data-span={s.bytes} data-testid="str-row" {...rowAttrs?.(s)}>
                  <span className="str-v">
                    <Hl className="mono brk" text={s.value} spec={applied} />
                    {s.chars > s.value.length && (
                      <span className="str-clip" title={`clipped: the string has ${fmtCount(s.chars)} characters`}>
                        … {fmtCount(s.chars)} chars
                      </span>
                    )}
                  </span>
                  <span className="str-meta">
                    {onOpen ? (
                      <button type="button" className="mono str-off" title="show the bytes here" onClick={() => onOpen(s.offset)}>
                        {toHex(s.offset)}
                      </button>
                    ) : (
                      <span className="mono str-off">{toHex(s.offset)}</span>
                    )}
                    {where !== null && (
                      <>
                        {' '}
                        <InertText className="str-where" text={where} />
                      </>
                    )}
                    {` · ${s.encoding}`}
                  </span>
                </li>
              )
            })}
          </ul>
        )}
        {size > 0 && (
          <FileStrip
            model={model}
            underlay={{ kind: 'spine' }}
            viewport={seen}
            onSeek={seek}
            paged
            boxOutline
            extra={hits}
            ticks={ticks}
            tickStyle={tickStyle}
            filtered={!!applied.q}
            zoom={zoom}
            onZoom={setZoom}
            onHeight={setStripH}
            readoutLines={readoutLines}
            peek={false}
            testId="strs-strip"
            boxTestId="strs-strip-box"
            label="strings minimap"
            title="every string by its file offset: click or drag to move the list there; double-click (or z) zooms to the section there"
          />
        )}
      </div>
    </div>
  )
}

/** The strings within 4 px of the pointer (the readout's extra line, the same reach as its marks), by encoding; past
 * the last recorded string (a cap bit), that none were recorded there. */
function StringsHere({ ticks, off, h }: { ticks: TickBins | null; off: number; h: number }) {
  if (!ticks || off < ticks.start || off >= ticks.end || !h) return null
  const cut = ticks.truncated
  if (cut && (cut.last_offset === null || off > cut.last_offset))
    return (
      <div className="mm-readout-m" data-testid="mm-strings-cut">
        strings past {cut.last_offset === null ? 'the start' : toHex(cut.last_offset)} not recorded (a limit of the reader)
      </div>
    )
  const per = (ticks.end - ticks.start) / Math.max(1, ticks.rows)
  const reach = Math.max(per, ((ticks.end - ticks.start) / h) * 4)
  const sum = new Array<number>(ticks.kinds.length).fill(0)
  let hits = 0
  for (const b of ticks.bins) {
    const a = ticks.start + b.row * per
    if (a + per < off - reach || a > off + reach) continue
    b.counts.forEach((n, i) => (sum[i] += n))
    hits += b.hits
  }
  const n = sum.reduce((a, b) => a + b, 0)
  if (!n) return <div className="mm-readout-m">no strings here</div>
  const parts = sum.map((k, i) => (k ? `${fmtCount(k)} ${ticks.kinds[i]}` : null)).filter(Boolean)
  return (
    <div className="mm-readout-m" data-testid="mm-strings-here">
      {plural(n, 'string')} here: {parts.join(', ')}
      {hits ? ` · ${fmtCount(hits)} matching` : ''}
    </div>
  )
}
