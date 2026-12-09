import type { ReactNode } from 'react'
import { styleOf, type MarkStyles } from './geometry'
import './minimap.css'

/** The mark lane's key, for the host's help popover: a picture per kind (its glyph, or a bar for a kind styled as one)
 * and one line each; the longer words sit in the row's title. The host supplies the kinds, their order and the words;
 * the kit draws them. */
export function MarkKey({ kinds, styles, lines }: { kinds: readonly string[]; styles: MarkStyles; lines: Readonly<Record<string, { line: ReactNode; more?: string }>> }) {
  return (
    <span className="mm-key" data-testid="mm-legend">
      {kinds.map((k) => {
        const s = styleOf(styles, k)
        return (
          <span key={k} title={`${s.word}: ${lines[k]?.more ?? ''}`}>
            {s.bar ? <i className={`mm-bar k-${k}`} /> : <b className={`k-${k}`}>{s.glyph}</b>} {lines[k]?.line ?? s.word}
          </span>
        )
      })}
    </span>
  )
}
