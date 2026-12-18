// A host around the viewer written the ordinary React way (inline callbacks, a new highlights list every render), for
// the browser tests (harness.ts `openHost`). Built by vite.host.mjs into a scratch folder; never part of the report.
import { useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { LayoutMap, type LayoutKeyInfo } from '../../viewer/LayoutMap'
import type { Highlight, LayoutModel } from '../../viewer/model'
import { exampleModel } from '../../viewer/example'
import { hostileModel } from '../../viewer/hostileModel'
import { HashesCard, HexExplorer, ImportsExports, RegionDetail, RegionsTable, Strings } from '../../viewer/views'
import { peModel } from '../../viewer/tests/peModel'
import '../../viewer/inspector.css'
import { fixtureBytes, fixtureHashes, fixtureStrings, HEX_SIZE, memorySource } from './fixtures'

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

// The views over fixture sources (fixtures.ts): one per page, with the host's place and selection kept in state.
export type ViewName = 'hex' | 'strings' | 'hashes' | 'region' | 'hostile' | 'pe' | 'pe-dense' | 'pe-hostile'
const SOURCE = memorySource(fixtureBytes())
// the crafted-header layout (thousands of regions), one section renamed with a direction override
const HOSTILE = hostileModel() as unknown as LayoutModel
HOSTILE.regions[3] = { ...HOSTILE.regions[3], name: '.te\u202ext<b>' }
const HOSTILE_STRINGS = { ...fixtureStrings(), file_size: HOSTILE.file_size, strings: [{ offset: HOSTILE.regions[3].file!.offset, encoding: 'ascii' as const, chars: 4, bytes: 4, value: 'abcd' }] }
const STRINGS = fixtureStrings()
// layout@2 models of a PE file (viewer/tests/peModel.ts): small, dense (3,000 sections, 20,000 exports), hostile names
const PE = { pe: peModel(), 'pe-dense': peModel({ dense: true }), 'pe-hostile': peModel({ hostile: '.te\u202ext<b>' }) }

function PeViews({ name }: { name: keyof typeof PE }) {
  const model = PE[name]
  const [selected, setSelected] = useState<string | null>('sec:0')
  const region = model.regions.find((r) => r.id === selected)
  return (
    <>
      <RegionsTable model={model} selected={selected} onSelect={setSelected} />
      {region && <RegionDetail region={region} model={model} />}
      <ImportsExports model={model} />
      <output data-testid="host-selected">{selected ?? ''}</output>
    </>
  )
}

function Views({ name }: { name: ViewName }) {
  const [place, setPlace] = useState<number | null>(null)
  const [opened, setOpened] = useState<number | null>(null)
  const [selected, setSelected] = useState<string | null>('shdr:1')
  const region = exampleModel.regions.find((r) => r.id === selected)
  return (
    <>
      {name === 'hex' && <HexExplorer source={SOURCE} size={HEX_SIZE} layout={exampleModel} onPlace={setPlace} help={<span>fixture help</span>} />}
      {name === 'strings' && <Strings data={STRINGS} layout={exampleModel} onPlace={setPlace} onOpen={setOpened} rowAttrs={(s) => ({ 'data-host': String(s.offset) })} />}
      {name === 'hashes' && <HashesCard hashes={fixtureHashes} />}
      {name === 'region' && (
        <>
          <RegionsTable model={exampleModel} selected={selected} onSelect={setSelected} />
          {region && <RegionDetail region={region} model={exampleModel} go={<button type="button">go</button>} />}
        </>
      )}
      {name === 'hostile' && (
        <>
          <RegionsTable model={HOSTILE} selected={selected} onSelect={setSelected} />
          {selected && HOSTILE.regions.some((r) => r.id === selected) && <RegionDetail region={HOSTILE.regions.find((r) => r.id === selected)!} model={HOSTILE} />}
          <Strings data={HOSTILE_STRINGS} layout={HOSTILE} />
        </>
      )}
      <output data-testid="host-open">{opened ?? ''}</output>
      <output data-testid="host-place">{place ?? ''}</output>
      <output data-testid="host-selected">{selected ?? ''}</output>
    </>
  )
}

export function mountView(el: Element, name: ViewName): void {
  createRoot(el).render(name === 'pe' || name === 'pe-dense' || name === 'pe-hostile' ? <PeViews name={name} /> : <Views name={name} />)
}
