/** Bounded byte windows for the hex view: only the windows that cover the visible rows plus a buffer are read, each
 * through the host's `HexSource` (≤ MAX_WINDOW bytes per read). The view never reads the whole file. */
import { useEffect, useMemo, useRef, useState } from 'react'
import { windowFor } from './hexWindow'
import { MAX_WINDOW, type HexSource } from './source'

/** Windows kept in memory, least recently used dropped first (64 × 4 KiB). */
const KEEP = 64

const cache = new Map<string, Uint8Array>() // insertion order is recency
const pending = new Set<string>()
const failed = new Map<string, string>()
const key = (id: string, start: number) => `${id}:${start}`

function remember(k: string, v: Uint8Array) {
  cache.delete(k)
  cache.set(k, v)
  while (cache.size > KEEP) cache.delete(cache.keys().next().value!)
}

/** The window that starts at `start`, if it has been read (rows take their bytes from it, so a row renders again only
 * when its own window arrives). */
export const cachedWindow = (id: string, start: number): Uint8Array | null => cache.get(key(id, start)) ?? null

/** The first reason any window under [start, end) could not be read, if any. */
export function windowErrorIn(id: string, start: number, end: number): string | null {
  for (let s = windowFor(start)[0]; s < Math.max(end, start + 1); s += MAX_WINDOW) {
    const e = failed.get(key(id, s))
    if (e) return e
  }
  return null
}

/** What each mounted hook wants right now. An answer for a window nobody wants is dropped (not remembered, not
 * recorded as failed), so a late answer never evicts a window that is in view; if it is wanted again it is read again. */
const wanted = new Map<symbol, Set<string>>()
const isWanted = (k: string) => [...wanted.values()].some((s) => s.has(k))
/** Each mounted hook's re-render: an answer re-renders every hook that wants its window (two views over one source
 * share a read, and the one that did not start it must still see it arrive). */
const renders = new Map<symbol, () => void>()

export type ByteAt = (offset: number) => number | null

export interface WindowOptions {
  /** the file size: the last window asks only for the bytes that exist */
  size?: number
  /** folded intervals [start, end) inside the range: windows wholly inside one are not read */
  skip?: readonly (readonly [number, number])[]
  /** false: read nothing (no bytes held, or not known yet) */
  enabled?: boolean
}

/** The bytes of [rangeStart, rangeEnd) as they arrive: `byteAt(offset)` is the byte, or null while its window is not read. */
export function useHexWindows(source: HexSource, rangeStart: number, rangeEnd: number, opts: WindowOptions = {}): ByteAt {
  const { size, skip = [], enabled = true } = opts
  const sid = source.id
  // the read function of the latest source with this id (a host may pass a new object each render)
  const read = useRef(source.read)
  useEffect(() => {
    read.current = source.read
  })
  const [ver, setVer] = useState(0)
  const id = useRef(Symbol('hex-windows'))
  useEffect(() => {
    const me = id.current
    renders.set(me, () => setVer((v) => v + 1))
    return () => {
      renders.delete(me)
      wanted.delete(me)
    }
  }, [])

  const want: number[] = []
  if (enabled && rangeEnd > rangeStart) {
    for (let s = windowFor(rangeStart)[0]; s < rangeEnd; s += MAX_WINDOW) {
      const f = skip.find(([a, b]) => a <= s && Math.min(s + MAX_WINDOW, size ?? Infinity) <= b)
      // inside a fold: go on from the last window wholly inside it (a fold may span megabytes)
      if (f) s = Math.max(s, windowFor(f[1])[0] - MAX_WINDOW)
      else want.push(s)
    }
  }
  const wantKey = want.join(',')

  useEffect(() => {
    // a later visit retries what failed before
    for (const k of [...failed.keys()]) if (k.startsWith(`${sid}:`)) failed.delete(k)
  }, [sid])

  useEffect(() => {
    const starts = wantKey ? wantKey.split(',').map(Number) : []
    wanted.set(id.current, new Set(starts.map((s) => key(sid, s))))
    for (const s of starts) {
      const k = key(sid, s)
      const have = cache.get(k)
      if (have) {
        remember(k, have) // in view: most recently used
        continue
      }
      if (pending.has(k) || failed.has(k)) continue
      const len = size != null ? Math.min(MAX_WINDOW, size - s) : MAX_WINDOW
      if (len <= 0) continue
      pending.add(k)
      read
        .current(s, len)
        .then((bytes) => {
          if (isWanted(k)) remember(k, bytes)
        })
        .catch((e: unknown) => {
          if (isWanted(k)) failed.set(k, e instanceof Error ? e.message : 'bytes unavailable')
        })
        .finally(() => {
          pending.delete(k)
          for (const [who, keys] of wanted) if (keys.has(k)) renders.get(who)?.()
        })
    }
  }, [sid, wantKey, size])

  return useMemo<ByteAt>(() => {
    void ver // a new function when a window arrives, so memoised rows render again
    const mine = new Map<number, Uint8Array>()
    const prefix = `${sid}:`
    for (const [k, v] of cache) if (k.startsWith(prefix)) mine.set(Number(k.slice(prefix.length)), v)
    return (offset: number) => {
      const s = offset - (offset % MAX_WINDOW)
      const w = mine.get(s)
      return w && offset - s < w.length ? w[offset - s] : null
    }
  }, [sid, ver])
}
