/** Every region of a layout model, one row each: name, kind, file offset, size, address, permissions; 200 rows a
 * page (a crafted header can make thousands), the selected region's page shown when the selection moves. A click on a
 * row (or its name button, from the keyboard) selects it; a click on the selected row clears the selection. */
import { useState } from 'react'
import { InertText, Pager } from '../../kit'
import type { AnyLayoutModel } from '../../model'
import { fmtSize, hex as big, regionName, toHex } from '../../scale'
import '../../inspector.css'
import '../views.css'

export interface RegionsTableProps {
  model: AnyLayoutModel
  selected: string | null
  onSelect: (id: string | null) => void
}

const PAGE = 200

export function RegionsTable({ model, selected, onSelect }: RegionsTableProps) {
  const pick = (id: string) => onSelect(selected === id ? null : id)
  const all = model.regions
  /** The page start holding region `id`; null when it is in no row. */
  const pageOf = (id: string | null): number | null => {
    const i = id === null ? -1 : all.findIndex((r) => r.id === id)
    return i < 0 ? null : i - (i % PAGE)
  }
  const [offset, setOffset] = useState(() => pageOf(selected) ?? 0)
  // a selection made elsewhere (the map) turns the table to its page
  const [seenSel, setSeenSel] = useState(selected)
  if (seenSel !== selected) {
    setSeenSel(selected)
    const p = pageOf(selected)
    if (p !== null && p !== offset) setOffset(p)
  }
  const rows = all.slice(offset, offset + PAGE)
  return (
    <div className="lm lm-view lm-regions" data-testid="regions-table">
      {all.length > PAGE && <Pager offset={offset} size={PAGE} shown={rows.length} total={all.length} onOffset={setOffset} testId="regions-range" />}
      <table className="lm-tbl">
        <thead>
          <tr>
            <th>name</th>
            <th>kind</th>
            <th>file offset</th>
            <th>size</th>
            <th>address</th>
            <th>perms</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => {
            const a = big(r.mem?.addr)
            const on = r.id === selected
            return (
              <tr key={r.id} data-region={r.id} className={on ? 'sel' : undefined} onClick={(e) => !(e.target as HTMLElement).closest('button') && pick(r.id)}>
                <td>
                  <button type="button" className="lm-row-pick" aria-pressed={on} onClick={() => pick(r.id)}>
                    <InertText className="mono" text={regionName(r)} />
                  </button>
                </td>
                <td>{r.kind.replace('_', ' ')}</td>
                <td className="mono num">{r.file ? toHex(r.file.offset) : '–'}</td>
                <td className="num">{r.file ? fmtSize(r.file.size) : '–'}</td>
                <td className="mono num">{a !== null ? toHex(a) : '–'}</td>
                <td className="mono">{r.perms ?? ''}</td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}
