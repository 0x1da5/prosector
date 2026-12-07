// The report page's script: the layout map viewer (../viewer) mounted on the model the page carries as JSON. Built into
// one file the Python package embeds (`npm run build`, vite.config.mjs); the page never loads anything else.
import { useState, type JSX } from 'react'
import { createRoot } from 'react-dom/client'
import { LayoutKey, LayoutMap, type LayoutKeyInfo } from '../viewer/LayoutMap'
import type { LayoutModel } from '../viewer/model'
import './page.css'

function Map({ model }: { model: LayoutModel }): JSX.Element {
  const [selected, setSelected] = useState<string | null>(null)
  const [key, setKey] = useState<LayoutKeyInfo>({ grouped: false, inferred: false })
  return (
    <>
      <LayoutMap model={model} selected={selected} onSelect={setSelected} onKey={setKey} />
      <details className="r-key">
        <summary>Key</summary>
        <LayoutKey {...key} />
      </details>
    </>
  )
}

/** Draws `model` into `el`. The page calls it on its own data; a test page calls it with a fixture model. */
export function mount(el: Element, model: LayoutModel): void {
  createRoot(el).render(<Map model={model} />)
}

// the model is text inside a JSON script element (never markup): parsed, then rendered by React as text
const data = document.getElementById('prosector-layout-data')
const el = document.getElementById('prosector-layout')
if (data?.textContent && el) mount(el, JSON.parse(data.textContent) as LayoutModel)
