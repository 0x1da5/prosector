/** A layout@2 or @3 model's import and export tables in two tabs (the ARIA tab pattern: click, or the arrow keys, Home
 * and End), 200 rows a page. A PE file's by DLL and table; a Mach-O file's by library and how it is loaded (the load
 * kind), its exports with no ordinal (`-`) and their offset from the header's address. Every name from the file
 * (library, entry, export, forwarder) is a text node, escaped. */
import { useId, useMemo, useRef, useState, type KeyboardEvent } from 'react'
import { InertText, Pager } from '../../kit'
import type { AnyLayoutModel } from '../../model'
import { fmtCount } from '../format'
import { importRows, ordinalText, tablesOf } from './importsExportsModel'
import '../../inspector.css'
import '../views.css'

export interface ImportsExportsProps {
  model: AnyLayoutModel
}

const PAGE = 200
type Tab = 'imports' | 'exports'

/** One page of `rows` (the page start kept per tab) with its pager. */
function usePage<T>(rows: readonly T[]) {
  const [offset, setOffset] = useState(0)
  const at = offset < rows.length ? offset : 0
  return { at, page: rows.slice(at, at + PAGE), setOffset }
}

export function ImportsExports({ model }: ImportsExportsProps) {
  const tables = tablesOf(model)
  const imports = useMemo(() => importRows(tables?.imports), [tables?.imports])
  const exports = tables?.exports ?? []
  const [tab, setTab] = useState<Tab>(imports.length || !exports.length ? 'imports' : 'exports')
  const ip = usePage(imports)
  const ep = usePage(exports)
  const uid = useId()
  const refs = { imports: useRef<HTMLButtonElement>(null), exports: useRef<HTMLButtonElement>(null) }
  if (!tables) return null
  const dlls = tables.imports.length
  const macho = model.format === 'macho'
  const libs = macho ? (dlls === 1 ? 'library' : 'libraries') : `DLL${dlls === 1 ? '' : 's'}`
  const choose = (t: Tab, focus = false) => {
    setTab(t)
    if (focus) refs[t].current?.focus()
  }
  const onKey = (e: KeyboardEvent) => {
    const to = ({ ArrowLeft: 'other', ArrowRight: 'other', Home: 'imports', End: 'exports' } as Record<string, string>)[e.key]
    if (!to) return
    e.preventDefault()
    choose(to === 'other' ? (tab === 'imports' ? 'exports' : 'imports') : (to as Tab), true)
  }
  const tabBtn = (t: Tab, label: string) => (
    <button
      type="button"
      role="tab"
      ref={refs[t]}
      id={`${uid}-${t}`}
      aria-selected={tab === t}
      aria-controls={`${uid}-${t}-panel`}
      tabIndex={tab === t ? 0 : -1}
      className="lm-ie-tab"
      onClick={() => choose(t)}
    >
      {label}
    </button>
  )
  return (
    <div className="lm lm-view lm-ie" data-testid="imports-exports">
      <div role="tablist" aria-label="import and export tables" className="lm-ie-tabs" onKeyDown={onKey}>
        {tabBtn('imports', `Imports (${fmtCount(imports.length)} from ${fmtCount(dlls)} ${libs})`)}
        {tabBtn('exports', `Exports (${fmtCount(exports.length)})`)}
      </div>
      <div role="tabpanel" id={`${uid}-imports-panel`} aria-labelledby={`${uid}-imports`} hidden={tab !== 'imports'}>
        {imports.length > PAGE && <Pager offset={ip.at} size={PAGE} shown={ip.page.length} total={imports.length} onOffset={ip.setOffset} testId="imports-range" />}
        {imports.length ? (
          <div className="lm-ie-scroll">
            <table className="lm-tbl">
              <thead>
                <tr>
                  <th>{macho ? 'library' : 'DLL'}</th>
                  <th>{macho ? 'load kind' : 'table'}</th>
                  <th>{macho ? 'name' : 'name or ordinal'}</th>
                  <th>{macho ? 'weak' : 'hint'}</th>
                </tr>
              </thead>
              <tbody>
                {ip.page.map((r, i) => (
                  <tr key={ip.at + i} data-testid="imp-row">
                    <td>
                      <InertText className="mono" text={r.dll} />
                    </td>
                    <td>{r.kind}</td>
                    <td className="mono">{r.entry === null ? <span className="lm-muted">(no entries)</span> : r.entry.name !== null ? <InertText text={r.entry.name} /> : ordinalText(r.entry.ordinal, '-')}</td>
                    <td className="mono num">{macho ? (r.entry?.weak ? 'weak' : '') : (r.entry?.hint ?? '')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="empty">No import table entries.</p>
        )}
      </div>
      <div role="tabpanel" id={`${uid}-exports-panel`} aria-labelledby={`${uid}-exports`} hidden={tab !== 'exports'}>
        {exports.length > PAGE && <Pager offset={ep.at} size={PAGE} shown={ep.page.length} total={exports.length} onOffset={ep.setOffset} testId="exports-range" />}
        {exports.length ? (
          <div className="lm-ie-scroll">
            <table className="lm-tbl">
              <thead>
                <tr>
                  <th>ordinal</th>
                  <th>name</th>
                  <th>{macho ? 'offset from header' : 'RVA'}</th>
                  <th>{macho ? 're-export' : 'forwarder'}</th>
                  {macho && <th>kind</th>}
                </tr>
              </thead>
              <tbody>
                {ep.page.map((x, i) => (
                  <tr key={ep.at + i} data-testid="exp-row">
                    <td className="mono num">{ordinalText(x.ordinal, '-')}</td>
                    <td className="mono">{x.name !== null ? <InertText text={x.name} /> : <span className="lm-muted">(no name)</span>}</td>
                    <td className="mono num">{x.rva}</td>
                    <td className="mono">{x.forwarder !== null ? <InertText text={x.forwarder} /> : ''}</td>
                    {macho && <td className="mono">{[x.kind ?? '', x.resolver ? `resolver ${x.resolver}` : ''].filter(Boolean).join(' · ')}</td>}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="empty">No export table entries.</p>
        )}
      </div>
    </div>
  )
}
