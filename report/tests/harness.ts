import { execFileSync } from 'node:child_process'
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

// host.tsx built once per run (vite.host.mjs): the viewer inside a host that passes inline callbacks
const HOST = join(__dirname, '..', '..', 'node_modules', '.cache', 'prosector-test-host') // vite.host.mjs writes it
let hostBuilt = false
const VITE = join(__dirname, '..', '..', 'node_modules', 'vite', 'bin', 'vite.js')

/** The test host's page (host.tsx built once per run), with nothing mounted yet; errors and console errors are
 * collected in the returned list. `color-scheme` lets a dark preference paint the page dark, as the report page does. */
async function hostPage(page: Page): Promise<string[]> {
  if (!hostBuilt) {
    execFileSync(process.execPath, [VITE, 'build', '-c', join(__dirname, 'vite.host.mjs')], { stdio: 'inherit' })
    hostBuilt = true
  }
  const errors: string[] = []
  page.on('pageerror', (e) => errors.push(e.message))
  page.on('console', (m) => {
    if (m.type() === 'error') errors.push(m.text())
  })
  const read = (f: string) => readFileSync(join(HOST, f), 'utf8')
  await page.setContent(
    `<!DOCTYPE html><html><head><meta charset="utf-8"><style>:root { color-scheme: light dark; }${read('host.css')}</style></head>` +
      `<body><div id="host" data-testid="layout-map"></div><script>${read('host.js')}</script></body></html>`,
  )
  return errors
}

/** The map of `model` inside the test host (host.tsx); errors and console errors are collected in `errors`. */
export async function openHost(page: Page, model: unknown, marks: unknown[] = []): Promise<string[]> {
  const errors = await hostPage(page)
  await page.evaluate(([m, h]) => {
    const w = window as unknown as { prosectorHost: { mount: (el: Element, m: unknown, h: unknown) => void } }
    w.prosectorHost.mount(document.getElementById('host')!, m, h)
  }, [model, marks] as const)
  await page.locator('[data-testid="layout-map"] .lm').first().waitFor()
  return errors
}

/** One view (host.tsx `mountView`) over its fixture source, inside the test host. */
export async function openView(page: Page, name: 'hex' | 'strings' | 'hashes' | 'region' | 'hostile' | 'pe' | 'pe-dense' | 'pe-hostile'): Promise<string[]> {
  const errors = await hostPage(page)
  await page.evaluate((n) => {
    const w = window as unknown as { prosectorHost: { mountView: (el: Element, n: string) => void } }
    w.prosectorHost.mountView(document.getElementById('host')!, n)
  }, name)
  await page.locator('#host .lm').first().waitFor()
  return errors
}
