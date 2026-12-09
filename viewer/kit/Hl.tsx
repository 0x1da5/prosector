import { Fragment, type ReactNode } from 'react'
import { escapeOf, INVISIBLE_SPLIT } from '../invisible'
import { pieces, type SearchSpec } from './search'

/** `text` as React text with every hidden character shown as a marked escape (`⟨U+202E⟩`, the host's `inv` class). */
function shown(text: string): ReactNode {
  const parts = text.split(INVISIBLE_SPLIT)
  if (parts.length === 1) return text
  return parts.map((p, i) =>
    i % 2 === 1 ? (
      <span key={i} className="inv" title="an invisible or direction-changing character, shown as its code point">
        {escapeOf(p)}
      </span>
    ) : (
      <Fragment key={i}>{p}</Fragment>
    ),
  )
}

const cls = (c?: string) => (c ? `hostile ${c}` : 'hostile')

/** Untrusted text (a value from a file, a line of a trace): isolated from the surrounding text's direction (the host's
 * `hostile` class), its hidden characters shown as escapes. */
export function InertText({ text, className }: { text: string; className?: string }) {
  return <span className={cls(className)}>{shown(text)}</span>
}

/** The one match highlight: `text` as InertText with the places `spec` matches lit (`<mark class="sb-hit">`). No spec, or
 * no match here: the plain text. A host that scopes a search to one part of a row passes the spec to that part only. */
export function Hl({ text, spec, className }: { text: string; spec: SearchSpec | undefined; className?: string }) {
  const ps = pieces(text, spec)
  if (ps.length === 1 && !ps[0][1]) return <InertText text={text} className={className} />
  return (
    <span className={cls(className)}>
      {ps.map(([t, lit], i) =>
        lit ? (
          <mark key={i} className="sb-hit">
            {shown(t)}
          </mark>
        ) : (
          <Fragment key={i}>{shown(t)}</Fragment>
        ),
      )}
    </span>
  )
}
