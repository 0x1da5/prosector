import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { Page } from '@playwright/test'
import type { LayoutModel } from '../../viewer/model'

// The harness page: the report's own built script and CSS (the same files `prosector report` inlines) on an empty page,
// with the map mounted on a fixture model. `npm run build` at the repository root writes them.
const BUNDLE = join(__dirname, '..', '..', 'src', 'prosector', '_bundle')
const read = (f: string) => readFileSync(join(BUNDLE, f), 'utf8')

/** The harness page with nothing drawn yet; `head` adds markup to its head (a host's tokens, say). */
export async function openPage(page: Page, head = ''): Promise<void> {
  await page.setContent(
    `<!DOCTYPE html><html><head><meta charset="utf-8"><style>${read('report.css')}</style>${head}</head>` +
      `<body><div id="prosector-layout" class="r-map" data-testid="layout-map"></div><script>${read('report.js')}</script></body></html>`,
  )
}

/** Draws `model` on the harness page, as the report does with its own. */
export async function mount(page: Page, model: unknown): Promise<void> {
  await page.evaluate((m) => {
    const w = window as unknown as { prosectorReport: { mount: (el: Element, m: LayoutModel) => void } }
    w.prosectorReport.mount(document.getElementById('prosector-layout')!, m as LayoutModel)
  }, model)
  await page.locator('[data-testid="layout-map"] .lm').first().waitFor()
}

/** The map of `model` alone on the harness page. */
export async function openMap(page: Page, model: unknown, head = ''): Promise<void> {
  await openPage(page, head)
  await mount(page, model)
}

export const band = (page: Page, region: string, column: 'file' | 'mem' = 'file') =>
  page.locator(`[data-testid="layout-map"] [data-region="${region}"][data-column="${column}"]`)
