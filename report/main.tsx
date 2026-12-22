// The report page's script: two tabs over the data the page carries as JSON (report.py writes the markup). Anatomy: the
// layout map and its key, the regions (and a PE's or a Mach-O file's Imports | Exports), the selected region's fields
// and the hex view at its bytes. Body: the digests, then (beside the facts report.py wrote) the views Strings, Hex and
// Disassembly (the listing report.py wrote). A universal file: the member switch above the tabs; Anatomy shows the
// container's map, then the chosen member's; of the markup report.py wrote, an element with `data-slice="<index>"`
// shows only while that member is chosen (its facts, its listing). In the app, choosing a member whose listing block
// says `data-more="1"` asks the wrapper for that member's own page (whose body's `data-slice-page` chooses it). Built
// into one file the Python package embeds (`npm run build`, vite.config.mjs); the page never loads anything else.
import { useEffect, useMemo, useRef, useState, useSyncExternalStore, type JSX, type KeyboardEvent } from 'react'
import { createPortal } from 'react-dom'
import { createRoot } from 'react-dom/client'
import type { HashesData, StringsData } from '../viewer/content'
import { InertText, type HexSource } from '../viewer/kit'
import { LayoutKey, LayoutMap, type LayoutKeyInfo } from '../viewer/LayoutMap'
import type { AnyLayoutModel, Slice3 } from '../viewer/model'
import { showInvisible } from '../viewer/invisible'
import { toHex } from '../viewer/scale'
import { firstSlice, inFile, sliceLabels, slicesOf } from '../viewer/slices'
import { HashesCard, HexExplorer, ImportsExports, RegionDetail, RegionsTable, Strings } from '../viewer/views'
import { ownerOf } from '../viewer/views/strings/stringsModel'
import './page.css'

function MapAndKey({ model, selected, onSelect }: { model: AnyLayoutModel; selected: string | null; onSelect: (id: string | null) => void }): JSX.Element {
  const [key, setKey] = useState<LayoutKeyInfo>({ grouped: false, inferred: false })
  return (
    <>
      <LayoutMap model={model} selected={selected} onSelect={onSelect} onKey={setKey} readout="hover" />
      <details className="r-key">
        <summary>Key</summary>
        <LayoutKey {...key} format={model.format} />
      </details>
    </>
  )
}

function MapAlone({ model }: { model: AnyLayoutModel }): JSX.Element {
  const [selected, setSelected] = useState<string | null>(null)
  return <MapAndKey model={model} selected={selected} onSelect={setSelected} />
}

/** Draws the map of `model` (and its key) into `el`: the test harness's page calls it with a fixture model. */
export function mount(el: Element, model: AnyLayoutModel): void {
  createRoot(el).render(<MapAlone model={model} />)
}

// ---- the bytes: the page's own first bytes, then (in the app) the wrapper's proxy

/** The page's `prosector-bytes-data`: the file's first `length` bytes, base64. */
type Prefix = { offset: number; length: number; file_size: number; base64: string }

const NOT_IN_PAGE = 'These bytes are not in this saved page (it holds the first 4 MiB).'
const IN_FLIGHT = 8 // the wrapper answers a ninth request at once with "busy": the rest wait here
const BUSY_TRIES = 4 // a "busy" answer (a timed-out request may still count at the wrapper) is asked again, this many times
const WAIT_MS = 20_000 // a request the wrapper never answers fails after this

type Done = (b: Uint8Array | Error) => void

/** The app's wrapper around this page's frame, by postMessage. It says `hello` after each load of the frame (also a
 * blank one): that only means a proxy may answer, so each request still has its own answer or its own timeout.
 * Only messages from the parent window with `prosector: 1` are heard, and only replies to an id still waited on. */
class FrameProxy {
  private hello = false
  private listeners = new Set<() => void>()
  private next = 1
  private waiting = new Map<number, { offset: number; length: number; tries: number; done: Done; again: () => void }>()
  private queue: { offset: number; length: number; tries: number; done: Done }[] = []

  constructor() {
    if (window.parent === window) return // opened on its own: no wrapper
    addEventListener('message', (e) => {
      if (e.source !== window.parent) return
      const m: unknown = e.data
      if (!m || typeof m !== 'object' || (m as { prosector?: unknown }).prosector !== 1) return
      const msg = m as { hello?: unknown; id?: unknown; ok?: unknown; bytes?: unknown; reason?: unknown }
      if (msg.hello === true) {
        if (!this.hello) {
          this.hello = true
          this.listeners.forEach((f) => f())
        }
        return
      }
      const w = typeof msg.id === 'number' ? this.waiting.get(msg.id) : undefined
      if (!w) return
      this.waiting.delete(msg.id as number)
      if (msg.ok !== true && msg.reason === 'busy' && w.tries < BUSY_TRIES) w.again()
      else if (msg.ok === true && msg.bytes instanceof ArrayBuffer) w.done(new Uint8Array(msg.bytes).slice(0, w.length))
      else w.done(new Error(`the app could not read these bytes (${typeof msg.reason === 'string' ? msg.reason.slice(0, 80) : 'no reason given'})`))
      this.pump()
    })
  }

  subscribe = (f: () => void) => {
    this.listeners.add(f)
    return () => void this.listeners.delete(f)
  }
  available = () => this.hello

  read(offset: number, length: number): Promise<Uint8Array> {
    return new Promise((resolve, reject) => {
      this.queue.push({ offset, length, tries: 1, done: (b) => (b instanceof Error ? reject(b) : resolve(b)) })
      this.pump()
    })
  }

  private pump() {
    while (this.waiting.size < IN_FLIGHT && this.queue.length) {
      const { offset, length, tries, done } = this.queue.shift()!
      const id = this.next++
      const timer = setTimeout(() => {
        if (!this.waiting.delete(id)) return
        done(new Error('the app did not answer for these bytes'))
        this.pump()
      }, WAIT_MS)
      const again = () => {
        clearTimeout(timer)
        setTimeout(() => {
          this.queue.unshift({ offset, length, tries: tries + 1, done })
          this.pump()
        }, 150 * tries)
      }
      this.waiting.set(id, { offset, length, tries, done: (b) => (clearTimeout(timer), done(b)), again })
      // '*': the frame's origin is opaque (no origin to name); the request carries only an offset and a length, and the
      // wrapper checks the frame itself.
      window.parent.postMessage({ prosector: 1, id, kind: 'bytes', offset, length }, '*')
    }
  }
}

function decode(b64: string): Uint8Array {
  const s = atob(b64)
  const out = new Uint8Array(s.length)
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i)
  return out
}

/** The file's bytes: those the page holds itself; past them, through `proxy` when there is one, else a rejection that
 * says why (the hex view shows it). */
function pageSource(id: string, held: Uint8Array, size: number, proxy: FrameProxy | null): HexSource {
  return {
    id: proxy ? `${id}+app` : id,
    read(offset, length) {
      const end = Math.min(size, offset + length)
      if (end <= offset) return Promise.resolve(new Uint8Array(0))
      if (end <= held.length) return Promise.resolve(held.slice(offset, end))
      return proxy ? proxy.read(offset, end - offset) : Promise.reject(new Error(NOT_IN_PAGE))
    },
  }
}

// ---- the page

/** `walked`: the members whose listing the walk decoded (report.py marks them `data-walk="1"`); `start`: the member
 * the page was made for (the app's page of one member, `data-slice-page` on the body), else null; `cut`: the members
 * read whose model the page left out to fit its size (`data-cut="1"`): their null `layout` is the page's, not the
 * reader's. */
type Data = {
  model: AnyLayoutModel
  hashes: HashesData
  strings: StringsData
  held: Uint8Array
  walked: ReadonlySet<number>
  start: number | null
  cut: ReadonlySet<number>
}
type Slots = { hashes: Element; strings: Element; hex: Element; slices: Element | null }

/** The member switch of a universal file: tabs by the ARIA pattern (a click chooses; the arrow keys, Home and End move
 * and choose), one per member, named by its machine; it drives both panels. */
function SliceSwitch({ slices, pick, onPick }: { slices: Slice3[]; pick: number | null; onPick: (i: number) => void }): JSX.Element {
  const labels = sliceLabels(slices)
  const refs = useRef<(HTMLButtonElement | null)[]>([])
  const onKey = (e: KeyboardEvent) => {
    const i = slices.findIndex((s) => s.index === pick)
    const to = ({ ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: slices.length - 1 } as Record<string, number>)[e.key]
    if (to === undefined) return
    e.preventDefault()
    const j = (to + slices.length) % slices.length
    onPick(slices[j].index)
    refs.current[j]?.focus()
  }
  return (
    <div className="r-slices" role="tablist" aria-label="members of this universal file" onKeyDown={onKey} data-testid="slice-switch">
      {slices.map((s, j) => (
        <button
          key={s.index}
          ref={(b) => void (refs.current[j] = b)}
          type="button"
          role="tab"
          aria-selected={s.index === pick}
          aria-controls="r-anatomy r-body"
          tabIndex={s.index === pick ? 0 : -1}
          onClick={() => onPick(s.index)}
        >
          {labels[j]}
        </button>
      ))}
    </div>
  )
}

/** A thin model's Anatomy: its map and key, its regions (and Imports | Exports) beside the selected one's fields. */
function Parts({ model, selected, onSelect }: { model: AnyLayoutModel; selected: string | null; onSelect: (id: string | null) => void }): JSX.Element {
  const region = selected === null ? undefined : model.regions.find((r) => r.id === selected)
  return (
    <>
      <MapAndKey model={model} selected={selected} onSelect={onSelect} />
      <div className="r-regions">
        <div className="r-tables">
          <RegionsTable model={model} selected={selected} onSelect={onSelect} />
          <ImportsExports model={model} />
        </div>
        {region ? <RegionDetail region={region} model={model} /> : <p className="r-cap">Select a region in the map or the table for its fields.</p>}
      </div>
    </>
  )
}

const withBytes = (m: AnyLayoutModel | null | undefined) => (m?.regions ?? []).filter((r) => r.file?.size)

function Page({ data, slots, proxy, showView }: { data: Data; slots: Slots; proxy: FrameProxy; showView: (v: string) => void }): JSX.Element {
  const { model, hashes, strings, held, walked, start, cut } = data
  const size = hashes.file_size
  const slices = useMemo(() => slicesOf(model), [model])
  const fat = model.format === 'macho-fat'
  // a universal file: the chosen member (its arch table index), its model, and where its bytes start in the file
  const [pick, setPick] = useState<number | null>(() => (slices.some((s) => s.index === start) ? start : firstSlice(slices, walked)))
  const slice = fat ? slices.find((s) => s.index === pick) : undefined
  const member = fat ? (slice?.layout ?? null) : model
  const base = slice?.offset ?? 0
  const whole = useMemo(() => (slice && inFile(model, slice)) || model, [model, slice])
  const [selected, setSelected] = useState<string | null>(null) // a region of `member`
  const [outer, setOuter] = useState<string | null>(null) // a region of the container
  const [opened, setOpened] = useState<number | undefined>(undefined)
  const proxied = useSyncExternalStore(proxy.subscribe, proxy.available)
  const source = useMemo(() => pageSource(`page:${hashes.sha256}`, held, size, proxied ? proxy : null), [hashes.sha256, held, size, proxied, proxy])
  const region = selected === null ? undefined : member?.regions.find((r) => r.id === selected)
  const outerRegion = outer === null ? undefined : model.regions.find((r) => r.id === outer)
  // of report.py's markup, only the chosen member's parts are shown
  useEffect(() => {
    if (!fat) return
    for (const e of Array.from(document.querySelectorAll<HTMLElement>('#r-anatomy [data-slice], #r-body [data-slice]'))) e.hidden = e.dataset.slice !== String(pick)
  }, [fat, pick])
  const choose = (i: number) => {
    setPick(i)
    setSelected(null)
    // in the app, a member this page does not hold whole (`data-more`): the app makes its page (Ruling Z)
    if (proxied && document.querySelector(`#r-view-disassembly [data-slice="${i}"][data-more="1"]`)) {
      window.parent.postMessage({ prosector: 1, kind: 'slice', index: i }, '*')
    }
  }
  // one selection at a time: a container region (a member's chooses that member) or a region of the member
  const selectOuter = (id: string | null) => {
    setOuter(id)
    setSelected(null)
    const s = slices.find((x) => `slice:${x.index}` === id)
    if (s && s.index !== pick) choose(s.index)
  }
  const selectInner = (id: string | null) => {
    setSelected(id)
    setOuter(null)
  }
  /** A string's offset: its region selected (in the member that holds it, chosen), the Hex view shown there. */
  const open = (off: number) => {
    const s = fat ? slices.find((x) => x.layout && off >= x.offset && off < x.offset + x.size) : undefined
    if (s) {
      if (s.index !== pick) choose(s.index)
      selectInner(ownerOf(withBytes(s.layout), off - s.offset)?.id ?? null)
    } else if (fat) selectOuter(ownerOf(withBytes(model), off)?.id ?? null)
    else selectInner(ownerOf(withBytes(model), off)?.id ?? null)
    setOpened(off)
    showView('hex')
  }
  const at = region?.file ? region.file.offset + base : outerRegion?.file?.offset
  return (
    <>
      {fat && slots.slices && createPortal(<SliceSwitch slices={slices} pick={pick} onPick={choose} />, slots.slices)}
      {fat && (
        <section className="r-container" aria-label="the universal file" data-testid="container">
          <p className="r-cap">
            A universal file of {slices.length} member{slices.length === 1 ? '' : 's'}; the switch above the tabs chooses the one shown below.
          </p>
          <MapAndKey model={model} selected={outer} onSelect={selectOuter} />
          {outerRegion && <RegionDetail region={outerRegion} model={model} />}
        </section>
      )}
      {member ? (
        <section className="r-member" data-testid="member" data-slice-shown={pick ?? undefined}>
          {slice && (
            <p className="r-cap" data-testid="member-offsets">
              File offsets below are from this member&rsquo;s first byte (it starts at {toHex(slice.offset)}); Hex shows offsets in the whole file.
            </p>
          )}
          <Parts key={pick ?? -1} model={member} selected={selected} onSelect={selectInner} />
        </section>
      ) : (
        slice && cut.has(slice.index) ? (
          <p className="r-cap" data-testid="member-cut">
            {`This member's model is not in this page (the cap of this page); prosector inspect --slice ${slice.index} prints it.`}
          </p>
        ) : (
          <p className="r-cap" data-testid="member-reason">
            <InertText text={`This member is not read${slice?.reason ? `: ${showInvisible(slice.reason)}` : '.'}`} />
          </p>
        )
      )}
      <HexExplorer source={source} size={size} layout={whole} at={at} />
      {createPortal(<HashesCard hashes={hashes} />, slots.hashes)}
      {createPortal(<Strings data={strings} layout={whole} onOpen={open} />, slots.strings)}
      {createPortal(<HexExplorer source={source} size={size} layout={whole} at={opened} />, slots.hex)}
    </>
  )
}

/** Tabs by the ARIA pattern: a click (or Enter, Space) chooses one; the arrow keys, Home and End move between them,
 * choosing as they go. Only the chosen tab is in the Tab order; the other panels are hidden. */
function tablist(nav: HTMLElement): void {
  const tabs = Array.from(nav.querySelectorAll<HTMLElement>('[role=tab]'))
  const choose = (t: HTMLElement, focus = false) => {
    for (const x of tabs) {
      const on = x === t
      x.setAttribute('aria-selected', String(on))
      x.tabIndex = on ? 0 : -1
      const p = document.getElementById(x.getAttribute('aria-controls') ?? '')
      if (p) p.hidden = !on
    }
    if (focus) t.focus()
  }
  nav.addEventListener('click', (e) => {
    const t = (e.target as Element).closest<HTMLElement>('[role=tab]')
    if (t) choose(t)
  })
  nav.addEventListener('keydown', (e) => {
    const i = tabs.indexOf(e.target as HTMLElement)
    const to = i < 0 ? undefined : ({ ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 } as Record<string, number>)[e.key]
    if (to === undefined) return
    e.preventDefault()
    choose(tabs[(to + tabs.length) % tabs.length], true)
  })
  choose(tabs.find((t) => t.getAttribute('aria-selected') === 'true') ?? tabs[0])
  nav.hidden = false
}

/** The view buttons (`data-view`): one pressed, its `#r-view-<name>` shown, the others hidden. Returns `show`. */
function views(group: HTMLElement): (name: string) => void {
  const buttons = Array.from(group.querySelectorAll<HTMLElement>('button[data-view]'))
  const show = (name: string) => {
    for (const b of buttons) {
      const on = b.dataset.view === name
      b.setAttribute('aria-pressed', String(on))
      const v = document.getElementById(`r-view-${b.dataset.view}`)
      if (v) v.hidden = !on
    }
  }
  group.addEventListener('click', (e) => {
    const b = (e.target as Element).closest<HTMLElement>('button[data-view]')
    if (b?.dataset.view) show(b.dataset.view)
  })
  show(buttons.find((b) => b.getAttribute('aria-pressed') === 'true')?.dataset.view ?? 'strings')
  group.hidden = false
  return show
}

// the data are text inside JSON script elements (never markup): parsed, then rendered by React as text
function json<T>(id: string): T | null {
  const t = document.getElementById(id)?.textContent
  return t ? (JSON.parse(t) as T) : null
}
const byId = (id: string) => document.getElementById(id)
const el = byId('prosector-layout')
const model = json<AnyLayoutModel>('prosector-layout-data')
const hashes = json<HashesData>('prosector-hashes-data')
const strings = json<StringsData>('prosector-strings-data')
const prefix = json<Prefix>('prosector-bytes-data')
const nav = document.querySelector<HTMLElement>('nav[role=tablist]')
const group = document.querySelector<HTMLElement>('.r-views[role=group]')
const [hs, ss, xs] = [byId('prosector-hashes'), byId('prosector-strings'), byId('prosector-hex')]
if (el && model && hashes && strings && prefix && nav && group && hs && ss && xs) {
  tablist(nav)
  const showView = views(group)
  const held = prefix.offset === 0 ? decode(prefix.base64) : new Uint8Array(0)
  // the members report.py marks as walked (`data-walk="1"` on the member's listing block): the switch starts at the first
  const walked = new Set(Array.from(document.querySelectorAll<HTMLElement>('#r-body [data-slice][data-walk="1"]'), (e) => Number(e.dataset.slice)))
  const at = Number(document.body.dataset.slicePage ?? NaN)
  const cut = new Set(Array.from(document.querySelectorAll<HTMLElement>('#r-body [data-slice][data-cut="1"]'), (e) => Number(e.dataset.slice)))
  const data = { model, hashes, strings, held, walked, start: Number.isSafeInteger(at) ? at : null, cut }
  let sl: Element | null = null
  if (model.format === 'macho-fat') {
    sl = document.createElement('div')
    nav.before(sl)
  }
  createRoot(el).render(<Page data={data} slots={{ hashes: hs, strings: ss, hex: xs, slices: sl }} proxy={new FrameProxy()} showView={showView} />)
}
