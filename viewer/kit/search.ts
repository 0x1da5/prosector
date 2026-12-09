/** The search part's model (pure): what a search box asks for, and the browser's reading of it, which lights the
 * matches in a view and filters lists held in the page. A regex is read by the browser (close to Python's `re`, which
 * the host's server uses, for what an analyst types); one the browser cannot read lights nothing. */

export interface SearchSpec {
  q: string
  /** match case */
  case: boolean
  /** `q` is a regular expression */
  regex: boolean
  /** rows that do not match (grep -v): lights nothing */
  invert: boolean
}
export type SearchFlag = 'case' | 'regex' | 'invert'
export const NO_SEARCH: SearchSpec = { q: '', case: false, regex: false, invert: false }

/** What the count says: the current match (null: none picked yet; left out: a list filter, which has no current one)
 * of `total`; `capped`: the count stopped there; `of`: the rows searched. */
export interface SearchCount {
  cur?: number | null
  total: number
  capped?: boolean
  of?: number
}

const n = (x: number) => x.toLocaleString('en-US')

/** "3 / 41", "– / 8", "1 / 2,000+", "3 / 41 of 8,203", a list filter's "41 matching"; none: `none`. */
export function countText(c: SearchCount, none = 'no match'): string {
  if (!c.total) return none
  const total = `${n(c.total)}${c.capped ? '+' : ''}`
  if (c.cur === undefined) return `${total} matching`
  return `${c.cur === null ? '–' : n(c.cur)} / ${total}${c.of != null ? ` of ${n(c.of)}` : ''}`
}

let memo: { key: string; rx: RegExp | null; err: string | null } = { key: '', rx: null, err: null }
function read(s: SearchSpec) {
  const key = `${s.case ? 1 : 0}${s.regex ? 1 : 0}${s.q}`
  if (memo.key !== key) {
    try {
      memo = { key, rx: new RegExp(s.regex ? s.q : s.q.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), s.case ? 'g' : 'gi'), err: null }
    } catch (e) {
      memo = { key, rx: null, err: `bad pattern: ${e instanceof Error ? e.message : String(e)}` }
    }
  }
  return memo
}

/** The browser's words for a regex it cannot read (null: fine, or not a regex). */
export const badPattern = (s: SearchSpec): string | null => (s.q && s.regex ? read(s).err : null)

/** The [start, end) ranges `s` matches in `text`, at most `max`; none for an empty search, an inverted one or a bad
 * pattern. An empty match is skipped. */
export function ranges(text: string, s: SearchSpec | undefined, max = 400): [number, number][] {
  if (!s || !s.q || s.invert) return []
  const rx = read(s).rx
  if (!rx) return []
  const out: [number, number][] = []
  rx.lastIndex = 0
  for (let m = rx.exec(text); m && out.length < max; m = rx.exec(text)) {
    if (m[0] === '') {
      rx.lastIndex++
      continue
    }
    out.push([m.index, m.index + m[0].length])
  }
  return out
}

/** Does `text` pass the search (a list filter held in the page)? An empty search or a bad pattern keeps every row. */
export function matchesSpec(text: string | string[], s: SearchSpec): boolean {
  if (!s.q) return true
  const rx = read(s).rx
  if (!rx) return true
  const hit = (Array.isArray(text) ? text : [text]).some((t) => {
    rx.lastIndex = 0
    return rx.test(t)
  })
  return hit !== s.invert
}

/** `text` cut at the matches: [piece, lit] pairs. */
export function pieces(text: string, s: SearchSpec | undefined): [string, boolean][] {
  const rs = ranges(text, s)
  if (!rs.length) return [[text, false]]
  const out: [string, boolean][] = []
  let at = 0
  for (const [a, b] of rs) {
    if (a > at) out.push([text.slice(at, a), false])
    out.push([text.slice(a, b), true])
    at = b
  }
  if (at < text.length) out.push([text.slice(at), false])
  return out
}
