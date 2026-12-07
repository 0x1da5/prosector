import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { expect, test, type Page } from '@playwright/test'
import { exampleModel } from '../../viewer/example'
import { openMap } from './harness'

// The viewer's theming contract (tools/format-inspector/README.md, "Theming contract"): inspector.css reads only --lm-*
// variables, which default to the host's tokens, else to its own palette: light, or dark under prefers-color-scheme.
const DIR = join(__dirname, '..', '..')
const README = () => readFileSync(join(DIR, 'tools', 'format-inspector', 'README.md'), 'utf8')
const CSS = () => readFileSync(join(DIR, 'viewer', 'inspector.css'), 'utf8')
const contractVars = () => [...new Set([...README().matchAll(/^\| `(--lm-[\w-]+)`/gm)].map((m) => m[1]))]

/** The defaults blocks (`:where(.lm) { ... }`, light and inside the dark media query): variable -> fallback colour. */
function fallbacks(dark: boolean): Map<string, string> {
  const css = CSS()
  const media = css.indexOf('@media (prefers-color-scheme: dark)')
  const block = dark ? css.slice(media) : css.slice(0, media)
  const body = block.match(/:where\(\.lm\)\s*\{([^}]*)\}/)![1]
  return new Map([...body.matchAll(/(--lm-[\w-]+):\s*var\(--[\w-]+,\s*([^;]+)\);/g)].map((m) => [m[1], m[2].trim()]))
}

/** How the browser paints colour `c` (a probe element). */
const paint = (page: Page, c: string) =>
  page.evaluate((v) => {
    const e = document.createElement('i')
    e.style.color = v
    document.body.append(e)
    const out = getComputedStyle(e).color
    e.remove()
    return out
  }, c)
const varColour = (page: Page, v: string) =>
  page.locator('[data-testid="layout-map"] .lm').first().evaluate((e, n) => {
    const p = document.createElement('i')
    p.style.color = `var(${n})`
    e.append(p)
    const c = getComputedStyle(p).color
    p.remove()
    return c
  }, v)

test('inspector.css reads only --lm-* outside its defaults blocks', () => {
  const rest = CSS().replace(/:where\(\.lm\)\s*\{[^}]*\}/g, '')
  const names = [...rest.matchAll(/var\(\s*(--[\w-]+)/g)].map((m) => m[1])
  expect(names.length).toBeGreaterThan(20)
  for (const n of names) expect(n.startsWith('--lm-'), `${n} read outside the defaults blocks`).toBe(true)
})

test('the dark defaults name the same variables as the light ones, the contract less the font', () => {
  const light = [...fallbacks(false).keys()].filter((v) => v !== '--lm-mono').sort()
  expect([...fallbacks(true).keys()].sort()).toEqual(light)
  expect(light).toEqual(contractVars().filter((v) => v !== '--lm-mono').sort())
})

for (const colorScheme of ['light', 'dark'] as const)
  test(`with no host tokens the map uses its own ${colorScheme} palette`, async ({ page }) => {
    await page.emulateMedia({ colorScheme })
    await openMap(page, exampleModel)
    for (const [v, c] of fallbacks(colorScheme === 'dark')) expect(await varColour(page, v), v).toBe(await paint(page, c))
  })

test('host tokens win over the defaults, and every --lm-* overrides the map', async ({ page }) => {
  await page.emulateMedia({ colorScheme: 'dark' })
  await openMap(page, exampleModel, '<style>:root { --fg: rgb(9, 8, 7); }</style>')
  expect(await varColour(page, '--lm-fg')).toBe('rgb(9, 8, 7)')
  await page.getByTestId('layout-map').locator('details.r-key summary').click()
  const vars = contractVars()
  expect(vars.length).toBe(13)
  const SENTINEL = 'rgb(1, 2, 3)'
  await page.locator('.lm').evaluateAll((es, [names, c]) => {
    for (const e of es) for (const n of names) if (n !== '--lm-mono') (e as HTMLElement).style.setProperty(n, c)
  }, [vars, SENTINEL] as const)
  const css = (sel: string, prop: string) =>
    page.locator(`[data-testid="layout-map"] ${sel}`).first().evaluate((e, p) => getComputedStyle(e).getPropertyValue(p), prop)
  for (const [sel, prop] of [
    ['.lm-head', 'fill'],
    ['.lm-t:not(.dim)', 'fill'],
    ['.lm-load', 'stroke'],
    ['.lm-load', 'fill'],
    ['.lm-header', 'fill'],
    ['.lm-code', 'stroke'],
    ['.lm-readout', 'color'],
    ['.lm-legend', 'color'],
    ['.lm-sw.header', 'background-color'],
  ])
    expect(await css(sel, prop), `${sel} ${prop}`).toBe(SENTINEL)
})
