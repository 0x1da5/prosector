import { useEffect, useRef, useState, type ReactNode } from 'react'
import { badPattern, countText, type SearchCount, type SearchFlag, type SearchSpec } from './search'
import './search.css'

/** The words a search box shows (its label names what is searched; the rest are the buttons' tips). */
export type SearchWords = Record<'label' | 'placeholder' | SearchFlag | 'prev' | 'next' | 'noMatch', string>
const WORDS: SearchWords = { label: 'search', placeholder: 'search', case: 'match case', regex: 'regular expression', invert: 'invert: what does not match', prev: 'previous match (Shift+Enter)', next: 'next match (Enter)', noMatch: 'no match' }
const GLYPH: Record<SearchFlag, string> = { case: 'Aa', regex: '.*', invert: '-v' }

export interface SearchBarProps<S extends SearchSpec> {
  spec: S
  onChange: (s: S) => void
  /** the toggles this view can honour (none by default): a view hides what it cannot support */
  flags?: SearchFlag[]
  /** the count beside the box; `status`: words in its place (busy, a note) */
  count?: SearchCount | null
  status?: string | null
  /** step to the next (previous) match: ↑ ↓, Enter / Shift+Enter and the arrow keys in the box */
  onStep?: (forward: boolean) => void
  /** why the search was refused (the server's words); a regex the browser cannot read is said without it */
  err?: string | null
  words?: Partial<SearchWords>
  /** test ids: the bar; `-q` the box, `-count`, `-err`, `-case`, `-regex`, `-invert`, `-prev`, `-next` */
  testId: string
  /** typing applies after this pause (ms); the toggles at once */
  commitMs?: number
  /** the view's own controls, on a second row */
  children?: ReactNode
  className?: string
}

/** One search box for every view: the text, the toggles the view supports (Aa, .*, -v), ↑ ↓ to step through the
 * matches, the count, and why a pattern was refused. Keys: Enter / Shift+Enter step (or apply what was typed), ↑ / ↓
 * step, Esc clears. */
export function SearchBar<S extends SearchSpec>(p: SearchBarProps<S>) {
  const { spec, onChange, flags = [], onStep } = p
  const w = { ...WORDS, ...p.words }
  const [draft, setDraft] = useState(spec.q)
  // the search changed from outside (an address, a shared link): the box shows it
  const [seen, setSeen] = useState(spec.q)
  if (seen !== spec.q) {
    setSeen(spec.q)
    setDraft(spec.q)
  }
  const latest = useRef({ spec, onChange })
  useEffect(() => {
    latest.current = { spec, onChange }
  })
  const commitMs = p.commitMs ?? 250
  useEffect(() => {
    if (draft === latest.current.spec.q) return
    const t = setTimeout(() => latest.current.onChange({ ...latest.current.spec, q: draft }), commitMs)
    return () => clearTimeout(t)
  }, [draft, commitMs])
  const set = (x: Partial<SearchSpec>) => onChange({ ...spec, q: draft, ...x })
  const err = p.err ?? (flags.includes('regex') ? badPattern(spec) : null)
  const canStep = !!onStep && !err && !!p.count?.total
  const id = p.testId
  return (
    <div className={`sb${p.className ? ` ${p.className}` : ''}`} role="search" data-testid={id}>
      <div className="sb-row">
        <input
          className="sb-q"
          type="search"
          value={draft}
          spellCheck={false}
          autoCapitalize="off"
          autoComplete="off"
          maxLength={512}
          placeholder={w.placeholder}
          aria-label={w.label}
          aria-invalid={err ? true : undefined}
          data-testid={`${id}-q`}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            const step = (fwd: boolean) => {
              e.preventDefault()
              if (draft !== spec.q) set({})
              else if (canStep) onStep(fwd)
            }
            if (e.key === 'Enter') step(!e.shiftKey)
            else if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && canStep && draft === spec.q) step(e.key === 'ArrowDown')
            else if (e.key === 'Escape' && draft) {
              e.preventDefault()
              e.stopPropagation()
              setDraft('')
              onChange({ ...spec, q: '' })
            }
          }}
        />
        {flags.map((f) => (
          <button key={f} type="button" className="sb-tg mono" aria-pressed={spec[f]} title={w[f]} aria-label={w[f]} data-testid={`${id}-${f}`} onClick={() => set({ [f]: !spec[f] })}>
            {GLYPH[f]}
          </button>
        ))}
        {onStep &&
          (['prev', 'next'] as const).map((k) => (
            <button key={k} type="button" className="sb-tg" title={w[k]} aria-label={w[k]} disabled={!canStep} data-testid={`${id}-${k}`} onClick={() => onStep(k === 'next')}>
              {k === 'next' ? '↓' : '↑'}
            </button>
          ))}
        <span className="sb-ct muted" role="status" aria-live="polite" data-testid={`${id}-count`}>
          {err ? '' : (p.status ?? (p.count ? countText(p.count, w.noMatch) : ''))}
        </span>
      </div>
      {p.children && <div className="sb-row sub">{p.children}</div>}
      {err && (
        <p className="err sb-err" role="alert" data-testid={`${id}-err`}>
          {err}
        </p>
      )}
    </div>
  )
}
