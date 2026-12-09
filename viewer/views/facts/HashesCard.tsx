/** A file's digests and size (hashes@1): sha256 always, md5 and sha1 under "more hashes", each with a copy button;
 * the reader's errors, if any, after them. */
import { useEffect, useState } from 'react'
import { copyText, InertText } from '../../kit'
import type { HashesData } from '../../content'
import { fmtBytes } from '../format'
import '../../inspector.css'
import '../views.css'

/** A small copy button after a value: keyboard reachable, says "copied" (or that it failed) for a moment. */
function Copy({ value, what }: { value: string; what: string }) {
  const [said, setSaid] = useState<string | null>(null)
  useEffect(() => {
    if (!said) return
    const t = setTimeout(() => setSaid(null), 1500)
    return () => clearTimeout(t)
  }, [said])
  async function copy() {
    setSaid((await copyText(value)) ? 'copied' : 'copy failed')
  }
  return (
    <button type="button" className="ghost copy" onClick={copy} aria-label={`copy ${what}`} title={`copy ${what}`} data-testid={`copy-${what}`}>
      {said ?? 'copy'}
    </button>
  )
}

function Row({ name, value, mono = true, copy = false }: { name: string; value: string; mono?: boolean; copy?: boolean }) {
  return (
    <div className="kvrow" data-testid={`id-${name}`}>
      <dt>{name}</dt>
      <dd>
        <span className={mono ? 'mono brk' : undefined}>{value}</span>
        {copy && <Copy value={value} what={name} />}
      </dd>
    </div>
  )
}

export function HashesCard({ hashes }: { hashes: HashesData }) {
  // the other hashes render only while open, so closed they leave no hidden controls behind
  const [more, setMore] = useState(false)
  return (
    <div className="lm lm-view lm-hashes" data-testid="hashes-card">
      <dl className="kv">
        <Row name="sha256" value={hashes.sha256} copy />
      </dl>
      <details className="kv-more" data-testid="more-hashes" open={more} onToggle={(e) => setMore(e.currentTarget.open)}>
        <summary>more hashes</summary>
        {more && (
          <dl className="kv">
            <Row name="md5" value={hashes.md5} copy />
            <Row name="sha1" value={hashes.sha1} copy />
          </dl>
        )}
      </details>
      <dl className="kv">
        <Row name="size" value={fmtBytes(hashes.file_size, { exact: true })} mono={false} />
      </dl>
      {hashes.errors.length > 0 && (
        <ul className="lm-errors" data-testid="hashes-errors">
          {hashes.errors.map((e, i) => (
            <li key={i}>
              <InertText text={e} />
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}
