import { expect, test } from '@playwright/test'
import { exampleModel } from '../../viewer/example'
import { hostileModel } from '../../viewer/hostileModel'
import type { LayoutModel } from '../../viewer/model'
import { band, openMap, openPage } from './harness'

// The layout map viewer alone, on the harness page with fixture models.

test('file and memory columns with one connector per LOAD', async ({ page }) => {
  await openMap(page, exampleModel)
  const map = page.getByTestId('layout-map')
  await expect(map.locator('svg text', { hasText: /^File on disk/ })).toBeVisible()
  await expect(map.locator('svg text', { hasText: /^Memory \(from headers\)/ })).toBeVisible()
  await expect(map.locator('[data-link]')).toHaveCount(2)
  await expect(map.locator('[data-link="phdr:0"]')).toHaveCount(1)
  await expect(band(page, 'shdr:1', 'file')).toHaveCount(1)
  await expect(band(page, 'shdr:1', 'mem')).toHaveCount(1)
  // .shstrtab is not loaded: file column only; .bss has no file bytes: memory only
  await expect(band(page, 'shdr:4', 'file')).toHaveCount(1)
  await expect(band(page, 'shdr:4', 'mem')).toHaveCount(0)
  await expect(band(page, 'shdr:3', 'file')).toHaveCount(0)
})

test('a click or Enter selects a band and the readout names it', async ({ page }) => {
  await openMap(page, exampleModel)
  const readout = page.getByTestId('layout-map').locator('.lm-readout')
  await band(page, 'shdr:1').click()
  await expect(band(page, 'shdr:1')).toHaveAttribute('aria-pressed', 'true')
  await expect(readout).toContainText('.text')
  // a pick is announced in a short status line; the readout itself is not a live region (hovers say nothing)
  const status = page.getByTestId('layout-map').getByRole('status')
  await expect(status).toHaveText('.text selected')
  await expect(readout).not.toHaveAttribute('aria-live')
  await band(page, 'shdr:2').hover()
  await expect(status).toHaveText('.text selected')
  await band(page, 'shdr:2').focus()
  await page.keyboard.press('Enter')
  await expect(band(page, 'shdr:2')).toHaveAttribute('aria-pressed', 'true')
  await expect(band(page, 'shdr:1')).toHaveAttribute('aria-pressed', 'false')
})

test('without loader mappings the memory column is headed by the fact', async ({ page }) => {
  await openMap(page, { ...structuredClone(exampleModel), mappings: [] })
  await expect(page.getByTestId('layout-map').locator('svg text.lm-head', { hasText: 'Section addresses (no loader mappings)' })).toBeVisible()
})

test('a model without regions says so', async ({ page }) => {
  await openMap(page, { schema: 'format-inspector/layout@1', format: null, file_size: 10, errors: ['not an ELF file'], regions: [], mappings: [] })
  await expect(page.getByTestId('layout-map').locator('.lm-empty')).toHaveText('No layout regions in this model.')
})

test('names from the file are text, never markup', async ({ page }) => {
  const evil = '<img src=x onerror="document.title=1">'
  const m = structuredClone(exampleModel)
  m.regions = m.regions.map((r) => (r.id === 'shdr:1' ? { ...r, name: evil } : r))
  await openMap(page, m)
  await band(page, 'shdr:1').click()
  await expect(page.getByTestId('layout-map').locator('.lm-readout')).toContainText(evil)
  await expect(page.locator('img')).toHaveCount(0)
  expect(await page.title()).toBe('')
})

test('a range past the end of the 64-bit space says so; an off-schema file offset still draws', async ({ page }) => {
  const m = structuredClone(exampleModel)
  m.regions = m.regions.map((r) =>
    r.id === 'shdr:2' ? { ...r, mem: { addr: '0xfffffffffffff000', size: '0x2000' } } : r.id === 'shdr:1' ? { ...r, file: { offset: 4096.5, size: 512 } } : r,
  )
  await openMap(page, m)
  await expect(band(page, 'shdr:2', 'mem')).toHaveAttribute('aria-label', /memory 0xfffffffffffff000–0x10000000000001000 \(past 2\^64\) \(8\.0 KiB\)/)
  await expect(band(page, 'shdr:1', 'file')).toHaveAttribute('aria-label', /file 0x1000–0x1200/)
})

test('labels stay inside their band and never split a surrogate pair', async ({ page }) => {
  const m = structuredClone(exampleModel)
  const wide = '漢字'.repeat(80)
  const astral = '\u{1F600}'.repeat(80)
  m.regions = m.regions.map((r) => (r.id === 'shdr:1' ? { ...r, name: wide } : r.id === 'shdr:2' ? { ...r, name: astral } : r))
  await openMap(page, m)
  for (const id of ['shdr:1', 'shdr:2']) {
    const g = band(page, id)
    // the label's viewport (a nested svg, which clips what overflows it) lies within the band's rectangle
    const box = (sel: string) => g.locator(sel).first().evaluate((e) => ['x', 'width'].map((a) => Number(e.getAttribute(a))))
    const [[cx, cw], [rx, rw]] = await Promise.all([box('svg'), box('rect.lm-band')])
    expect(cx).toBeGreaterThanOrEqual(rx - 1)
    expect(cx + cw).toBeLessThanOrEqual(rx + rw + 1)
    expect(await g.locator('svg').first().evaluate((e) => getComputedStyle(e).overflow)).toBe('hidden')
    const label = (await g.locator('text').first().textContent()) ?? ''
    expect(label.endsWith('…')).toBe(true)
    expect(/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/.test(label)).toBe(false)
  }
})

test('no horizontal overflow at 390, 1366 and 2560, light and dark', async ({ page }) => {
  for (const colorScheme of ['light', 'dark'] as const) {
    await page.emulateMedia({ colorScheme })
    for (const width of [390, 1366, 2560]) {
      await page.setViewportSize({ width, height: 900 })
      await openMap(page, exampleModel)
      await band(page, 'phdr:1').click()
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true)
      const box = (await page.getByTestId('layout-map').locator('svg').first().boundingBox())!
      expect(box.x + box.width).toBeLessThanOrEqual(width)
    }
  }
})

// A crafted ELF's model (65534 sections and LOADs, capped by the package at ~19.5k regions) once froze the map. The
// render budget here is loose (a freeze, not a slowdown) so a loaded machine does not flake.
test('a crafted 19.5k-region model renders, hovers and clicks inside budget, nothing dropped', async ({ page }) => {
  test.setTimeout(120_000)
  await page.setViewportSize({ width: 1280, height: 900 })
  const model = hostileModel()
  await openPage(page)
  // the model is handed over first, so the timer inside the page counts mount → painted, not the 3.8 MB transfer
  await page.evaluate((m) => ((window as unknown as { model: unknown }).model = m), model)
  const renderMs = await page.evaluate(async () => {
    const w = window as unknown as { model: LayoutModel; prosectorReport: { mount: (el: Element, m: LayoutModel) => void } }
    const t = performance.now()
    w.prosectorReport.mount(document.getElementById('prosector-layout')!, w.model)
    while (!document.querySelector('[data-testid="layout-map"] svg.lm-svg')) await new Promise((r) => setTimeout(r, 5))
    await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))
    return performance.now() - t
  })
  const drawn = await page.locator('[data-testid="layout-map"] svg [data-region]').count()
  const [hoverMs, clickMs] = await page.evaluate(async () => {
    const frame = () => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))
    const gs = Array.from(document.querySelectorAll('[data-testid="layout-map"] svg [data-region]'))
    const hover: number[] = []
    for (const g of gs.slice(0, 10)) {
      const t = performance.now()
      g.dispatchEvent(new MouseEvent('mouseover', { bubbles: true }))
      await frame()
      hover.push(performance.now() - t)
    }
    const t = performance.now()
    gs[Math.min(50, gs.length - 1)].dispatchEvent(new MouseEvent('click', { bubbles: true }))
    await frame()
    return [Math.max(...hover), performance.now() - t]
  })
  // the map is far taller than the window: the readout of a pick near its top is still on screen
  const readout = (await page.getByTestId('layout-map').locator('.lm-readout').boundingBox())!
  expect(readout.height).toBeGreaterThan(0)
  expect(readout.y + readout.height).toBeLessThanOrEqual(900)
  console.log(JSON.stringify({ renderMs: Math.round(renderMs), drawn, hoverMs: Math.round(hoverMs), clickMs: Math.round(clickMs) }))
  expect(renderMs).toBeLessThanOrEqual(3_000) // a freeze test: about 0.25 s on a quiet host
  expect(drawn).toBeLessThanOrEqual(2000)
  expect(hoverMs).toBeLessThanOrEqual(100)
  expect(clickMs).toBeLessThanOrEqual(100)
  const map = page.getByTestId('layout-map')
  await expect(map.locator('.lm-limits')).toContainText('map shows 7000 of 65534 sections')
  await expect(map.locator('svg text', { hasText: /not to scale/ }).first()).toBeVisible()
  const fileRegions = model.regions.filter((r) => r.file).length
  const listed = await map.locator('svg [data-group][data-column="file"]').evaluateAll((gs) => gs.reduce((n, g) => n + Number(g.getAttribute('data-group')), 0))
  const own = await map.locator('svg [data-region][data-column="file"]:not([data-group])').evaluateAll((gs) =>
    gs.reduce((n, g) => n + 1 + Number(g.getAttribute('data-folded') ?? 0), 0),
  )
  expect(listed + own).toBe(fileRegions)
})
