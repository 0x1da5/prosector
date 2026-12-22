/** The selected region's own fields, from the layout model (facts read from the headers; nothing is run). An ELF
 * segment's p_flags also as readelf prints them; a PE section's Characteristics by name and its virtual size; a Mach-O
 * segment's initprot and maxprot, a Mach-O section's type and attributes by name. `go` is the host's slot in the foot
 * (a way to the region's bytes, say). */
import type { ReactNode } from 'react'
import { InertText } from '../../kit'
import type { AnyLayoutModel, AnyRegion } from '../../model'
import { fmtSize, hex as big, regionName, toHex } from '../../scale'
import '../../inspector.css'
import '../views.css'
import { detailFields, MACHO_SECTION_OWN, MACHO_SEGMENT_OWN, PE_OWN } from './fields'

/** A segment's p_flags as readelf prints them (`R E`); null when the value is not a number. */
function readelfFlags(flags: unknown): string | null {
  const v = typeof flags === 'string' && /^0x[0-9a-f]+$/i.test(flags) ? parseInt(flags, 16) : typeof flags === 'number' ? flags : NaN
  if (!Number.isFinite(v)) return null
  return `${v & 4 ? 'R' : ' '}${v & 2 ? 'W' : ' '}${v & 1 ? 'E' : ' '}`.trimEnd()
}

export function RegionDetail({ region: r, model, go }: { region: AnyRegion; model: AnyLayoutModel; go?: ReactNode }) {
  const a = big(r.mem?.addr)
  const name = regionName(r)
  const kind = r.kind.replace('_', ' ')
  const n = big(r.mem?.size)
  // a PE section: its Characteristics names (a list in layout@2) get their own line, with the virtual size
  const names = r.kind === 'segment' && Array.isArray(r.attrs.characteristic_names) ? r.attrs.characteristic_names : null
  const vsize = names ? big(typeof r.attrs.virtual_size === 'string' ? r.attrs.virtual_size : null) : null
  // a Mach-O segment: its protections on a line of their own (no readelf line); a section: its type and attributes
  const macho = model.format === 'macho'
  const seg = macho && r.kind === 'segment'
  const sect = macho && r.kind === 'section'
  const attrs = detailFields(r.attrs, names ? PE_OWN : seg ? MACHO_SEGMENT_OWN : sect ? MACHO_SECTION_OWN : [])
  const flags = r.kind === 'segment' && !names && !macho ? readelfFlags(r.attrs.flags) : null
  const list = (v: unknown) => (Array.isArray(v) ? v.map(String) : v === undefined ? [] : [String(v)])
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
        {names && (
          <>
            <dt>Characteristics</dt>
            <dd className="mono" data-testid="pe-characteristics">
              <InertText text={[String(r.attrs.characteristics ?? ''), ...names].filter(Boolean).join(' ')} />
            </dd>
            <dt>virtual size</dt>
            <dd className="mono" data-testid="pe-virtual-size">
              {vsize !== null ? `${toHex(vsize)} (${fmtSize(vsize)})` : '–'}
            </dd>
          </>
        )}
        {seg && (
          <>
            <dt>protection</dt>
            <dd className="mono" data-testid="macho-prot">
              <InertText text={`initprot ${String(r.attrs.initprot ?? '–')}${r.perms ? ` (${r.perms})` : ''} · maxprot ${String(r.attrs.maxprot ?? '–')}`} />
            </dd>
          </>
        )}
        {sect && (
          <>
            <dt>type</dt>
            <dd className="mono" data-testid="macho-section-type">
              <InertText text={list(r.attrs.type).join(' ') || '–'} />
            </dd>
            <dt>attributes</dt>
            <dd className="mono" data-testid="macho-section-attributes">
              <InertText text={list(r.attrs.attributes).join(' ') || '(none)'} />
            </dd>
          </>
        )}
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
