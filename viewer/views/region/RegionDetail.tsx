/** The selected region's own fields, from the layout model (facts read from the headers; nothing is run). `go` is the
 * host's slot in the foot (a way to the region's bytes, say). */
import type { ReactNode } from 'react'
import { InertText } from '../../kit'
import type { LayoutModel, Region } from '../../model'
import { fmtSize, hex as big, regionName, toHex } from '../../scale'
import '../../inspector.css'
import '../views.css'

/** A segment's p_flags as readelf prints them (`R E`); null when the value is not a number. */
function readelfFlags(flags: unknown): string | null {
  const v = typeof flags === 'string' && /^0x[0-9a-f]+$/i.test(flags) ? parseInt(flags, 16) : typeof flags === 'number' ? flags : NaN
  if (!Number.isFinite(v)) return null
  return `${v & 4 ? 'R' : ' '}${v & 2 ? 'W' : ' '}${v & 1 ? 'E' : ' '}`.trimEnd()
}

export function RegionDetail({ region: r, model, go }: { region: Region; model: LayoutModel; go?: ReactNode }) {
  const a = big(r.mem?.addr)
  const name = regionName(r)
  const kind = r.kind.replace('_', ' ')
  const n = big(r.mem?.size)
  const attrs = Object.entries(r.attrs)
  const flags = r.kind === 'segment' ? readelfFlags(r.attrs.flags) : null
  return (
    <div className="lm lm-view lm-detail" data-testid="layout-detail">
      <div className="lm-detail-head">
        <InertText className="mono lm-detail-name" text={name} /> <InertText className="lm-muted mono" text={r.id} />
        {/* the kind only when it adds something ("overlay · overlay" says it twice) */}
        {kind !== name.toLowerCase() && <span className="lm-muted"> · {kind}</span>}
        {r.perms && <span className="mono"> · {r.perms}</span>}
        {flags !== null && (
          <span className="lm-muted" data-testid="layout-perms-bridge">
            {' '}
            (p_flags {String(r.attrs.flags)}; readelf prints <span className="mono">{flags || '(none)'}</span>)
          </span>
        )}
      </div>
      <dl className="lm-detail-dl">
        <dt>file</dt>
        <dd className="mono">{r.file ? `${toHex(r.file.offset)}–${toHex(r.file.offset + r.file.size)} (${fmtSize(r.file.size)})` : 'no bytes in the file'}</dd>
        <dt>memory</dt>
        <dd className="mono">{a !== null && n !== null ? `${toHex(a)}–${toHex(a + n)} (${fmtSize(n)})` : 'not mapped'}</dd>
        {attrs.length > 0 && (
          <>
            <dt>fields</dt>
            <dd className="mono lm-detail-attrs">
              {attrs.map(([k, v]) => (
                <span key={k}>
                  <InertText text={`${k} ${String(v)}`} />
                </span>
              ))}
            </dd>
          </>
        )}
      </dl>
      <div className="lm-detail-foot">
        {go}
        <span className="lm-muted"> layout model ({model.parser ? `${model.parser.name} ${model.parser.version}` : model.schema})</span>
      </div>
    </div>
  )
}
