import './hex.css'
import { CLASS_LABELS, CLASS_NAMES } from './byteClass'

const EXAMPLE = ['00', '41', '0a', 'ff', '9c']

/** The byte colours' key, for a hex view's "?" (the same colours in the hex column, the ASCII column and the minimap). */
export function ByteKey() {
  return (
    <ul className="hx-keylist" data-testid="byte-key" aria-label="byte colours">
      {CLASS_NAMES.map((n, i) => (
        <li key={n}>
          <b className={`c-${n}`} aria-hidden="true">
            {EXAMPLE[i]}
          </b>{' '}
          {CLASS_LABELS[i]}
        </li>
      ))}
    </ul>
  )
}
