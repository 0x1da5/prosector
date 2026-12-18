// The report page's script: two tabs over the data the page carries as JSON (report.py writes the markup). Anatomy: the
// layout map and its key, the regions (and a PE's Imports | Exports), the selected region's fields and the hex view at
// its bytes. Body: the digests, then (beside the facts report.py wrote) the views Strings, Hex and Disassembly (the
// listing report.py wrote). Built into one file the Python package embeds (`npm run build`, vite.config.mjs); the page
// never loads anything else.
import { useMemo, useState, useSyncExternalStore, type JSX } from 'react'
import { createPortal } from 'react-dom'
import { createRoot } from 'react-dom/client'
import type { HashesData, StringsData } from '../viewer/content'
import type { HexSource } from '../viewer/kit'
import { LayoutKey, LayoutMap, type LayoutKeyInfo } from '../viewer/LayoutMap'
import type { AnyLayoutModel } from '../viewer/model'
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

type Data = { model: AnyLayoutModel; hashes: HashesData; strings: StringsData; held: Uint8Array }
type Slots = { hashes: Element; strings: Element; hex: Element }

function Page({ data, slots, proxy, showView }: { data: Data; slots: Slots; proxy: FrameProxy; showView: (v: string) => void }): JSX.Element {
  const { model, hashes, strings, held } = data
  const size = hashes.file_size
  const [selected, setSelected] = useState<string | null>(null)
  const [opened, setOpened] = useState<number | undefined>(undefined)
  const proxied = useSyncExternalStore(proxy.subscribe, proxy.available)
  const source = useMemo(() => pageSource(`page:${hashes.sha256}`, held, size, proxied ? proxy : null), [hashes.sha256, held, size, proxied, proxy])
  const region = selected === null ? undefined : model.regions.find((r) => r.id === selected)
  const regions = useMemo(() => model.regions.filter((r) => r.file?.size), [model])
  /** A string's offset: its region selected, the Hex view shown there. */
  const open = (off: number) => {
    setSelected(ownerOf(regions, off)?.id ?? null)
    setOpened(off)
    showView('hex')
  }
  return (
    <>
      <MapAndKey model={model} selected={selected} onSelect={setSelected} />
      <div className="r-regions">
        <div className="r-tables">
          <RegionsTable model={model} selected={selected} onSelect={setSelected} />
          <ImportsExports model={model} />
        </div>
        {region ? <RegionDetail region={region} model={model} /> : <p className="r-cap">Select a region in the map or the table for its fields.</p>}
      </div>
      <HexExplorer source={source} size={size} layout={model} at={region?.file ? region.file.offset : undefined} />
      {createPortal(<HashesCard hashes={hashes} />, slots.hashes)}
      {createPortal(<Strings data={strings} layout={model} onOpen={open} />, slots.strings)}
      {createPortal(<HexExplorer source={source} size={size} layout={model} at={opened} />, slots.hex)}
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
  const data = { model, hashes, strings, held }
  createRoot(el).render(<Page data={data} slots={{ hashes: hs, strings: ss, hex: xs }} proxy={new FrameProxy()} showView={showView} />)
}
