// A host around the viewer written the ordinary React way (inline callbacks, a new highlights list every render), for
// the browser tests (harness.ts `openHost`). Built by vite.host.mjs into a scratch folder; never part of the report.
import { useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { LayoutMap, type LayoutKeyInfo } from '../../viewer/LayoutMap'
import type { Highlight, LayoutModel } from '../../viewer/model'

function Host({ model, marks }: { model: LayoutModel; marks: Highlight[] }) {
  const [key, setKey] = useState<LayoutKeyInfo | null>(null)
  const [selected, setSelected] = useState<string | null>(null)
  useEffect(() => {
    const w = window as unknown as { hostRenders?: number }
    w.hostRenders = (w.hostRenders ?? 0) + 1 // one per commit
  })
  return (
    <>
      <LayoutMap model={model} highlights={[...marks]} selected={selected} onSelect={(id) => setSelected(id)} onKey={(k) => setKey(k)} />
      <output data-testid="host-key">{JSON.stringify(key)}</output>
    </>
  )
}

export function mount(el: Element, model: LayoutModel, marks: Highlight[] = []): void {
  createRoot(el).render(<Host model={model} marks={marks} />)
}
