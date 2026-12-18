import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { expect, test, type Page } from '@playwright/test'
import { fixtureHashes, STRINGS_N } from './fixtures'
import { openView } from './harness'

// The views (viewer/views) inside the test host over fixture sources (fixtures.ts): hex bytes from a memory source,
// strings@1 and hashes@1 data, the example layout model.

const rows = (page: Page) => page.getByTestId('str-row')

test('hex: the first row shows offset 0x00000000 and the fixture bytes', async ({ page }) => {
  const errors = await openView(page, 'hex')
  const first = page.locator('.hx-row[data-start="0"]').first()
  await expect(first.locator('.o')).toHaveText('0x00000000')
  await expect(first.locator('.h')).toContainText('7f 45 4c 46 04 05 06 07  08 09 0a 0b')
  await expect(page.locator('#host .lm').first()).toHaveAttribute('data-testid', 'hex-view')
  expect(errors).toEqual([])
})

test('strings: pages of 200, the filter narrows the count, the case toggle narrows it more', async ({ page }) => {
  const errors = await openView(page, 'strings')
  await expect(page.getByTestId('strs-range')).toHaveText(`1–200 of ${STRINGS_N}`)
  await expect(rows(page)).toHaveCount(200)
  await page.getByTestId('strs-search-q').fill('abc')
  await expect(page.getByTestId('strs-search-count')).toHaveText('90 matching')
  await expect(page.getByTestId('strs-range')).toHaveText('1–90 of 90')
  await page.getByTestId('strs-search-case').click()
  await expect(page.getByTestId('strs-search-count')).toHaveText('45 matching')
  await expect(page.getByTestId('strs-search-regex')).toHaveCount(0) // no regex in this version
  await page.getByTestId('strs-search-q').fill('')
  await page.getByTestId('strs-encoding').selectOption('utf-16le')
  await expect(page.getByTestId('strs-range')).toHaveText(`1–150 of 150`)
  expect(errors).toEqual([])
})

test('strings: the next page, the owning region, markup shown as text, a clipped value, the host attrs', async ({ page }) => {
  const errors = await openView(page, 'strings')
  await page.getByRole('button', { name: 'next →' }).click()
  await expect(page.getByTestId('strs-range')).toHaveText(`201–400 of ${STRINGS_N}`)
  const text = rows(page).filter({ hasText: 'str-241' })
  await expect(text.locator('.str-meta')).toContainText('0x1010')
  await expect(text.locator('.str-meta')).toContainText('.text')
  await expect(text.locator('.str-meta')).toContainText('ascii')
  await page.getByRole('button', { name: '← previous' }).click()
  const markup = rows(page).filter({ hasText: '<b>bold</b>' })
  await expect(markup).toHaveCount(1)
  await expect(markup.locator('b')).toHaveCount(0)
  await expect(rows(page).filter({ hasText: 'abc-0' }).first()).toHaveAttribute('data-host', '256')
  await expect(rows(page).nth(9).locator('.str-clip')).toHaveText('… 5,000 chars')
  await expect(page.getByTestId('strs-limits')).toContainText('4,096')
  expect(errors).toEqual([])
})

test('strings: a click on an offset tells the host (onOpen); without onOpen the offset is plain text', async ({ page }) => {
  const errors = await openView(page, 'strings')
  await rows(page).filter({ hasText: 'abc-0' }).first().getByRole('button', { name: '0x100' }).click()
  await expect(page.getByTestId('host-open')).toHaveText('256')
  expect(errors).toEqual([])
  await openView(page, 'hostile')
  await expect(page.getByTestId('str-row').locator('.str-off')).toHaveText(/^0x[0-9a-f]+$/)
  await expect(page.getByTestId('str-row').getByRole('button')).toHaveCount(0)
})

test('strings: the strip shows the ticks and a click there moves the list', async ({ page }) => {
  const errors = await openView(page, 'strings')
  const strip = page.getByTestId('strs-strip')
  await expect(strip).toBeVisible()
  const box = (await strip.boundingBox())!
  await page.mouse.click(box.x + box.width / 2, box.y + box.height * 0.9)
  await expect(page.getByTestId('host-place')).not.toHaveText('')
  expect(errors).toEqual([])
})

test('hashes: sha256 at once, md5 and sha1 under more hashes, the size, copy buttons', async ({ page }) => {
  const errors = await openView(page, 'hashes')
  await expect(page.getByTestId('id-sha256')).toContainText(fixtureHashes.sha256)
  await expect(page.getByTestId('id-md5')).toHaveCount(0)
  await page.getByTestId('more-hashes').locator('summary').click()
  await expect(page.getByTestId('id-md5')).toContainText(fixtureHashes.md5)
  await expect(page.getByTestId('id-sha1')).toContainText(fixtureHashes.sha1)
  await expect(page.getByTestId('id-size')).toHaveText(/10\.0 KiB \(10,240 bytes\)/)
  await expect(page.getByTestId('copy-sha256')).toBeVisible()
  expect(errors).toEqual([])
})

test('region: the detail of .text, and a row click selects another region', async ({ page }) => {
  const errors = await openView(page, 'region')
  const detail = page.getByTestId('layout-detail')
  await expect(detail.locator('.lm-detail-head')).toContainText('.text')
  await expect(detail).toContainText('0x1000–0x1200 (512 B)')
  await expect(detail).toContainText('0x401000–0x401200 (512 B)')
  await expect(detail).toContainText('sh_type PROGBITS')
  await expect(detail.getByRole('button', { name: 'go' })).toBeVisible()
  const table = page.getByTestId('regions-table')
  await expect(table.locator('tr.sel')).toContainText('.text')
  await table.locator('tr[data-region="shdr:2"] button').click()
  await expect(page.getByTestId('host-selected')).toHaveText('shdr:2')
  await expect(detail.locator('.lm-detail-head')).toContainText('.data')
  await table.locator('tr[data-region="shdr:2"] button').click()
  await expect(page.getByTestId('host-selected')).toHaveText('')
  expect(errors).toEqual([])
})

test('a crafted layout (thousands of regions, a direction override in a name): paged, escaped, no errors', async ({ page }) => {
  const errors = await openView(page, 'hostile')
  const table = page.getByTestId('regions-table')
  await expect(table.getByTestId('regions-range')).toHaveText(/^1–200 of \d{5}$/)
  await expect(table.locator('tbody tr')).toHaveCount(200)
  await table.locator('tr[data-region="shdr:0"] button').click()
  const name = page.getByTestId('layout-detail').locator('.lm-detail-name')
  await expect(name).toHaveText('.te⟨U+202E⟩xt<b>')
  await expect(page.getByTestId('layout-detail').locator('b')).toHaveCount(0)
  await expect(page.getByTestId('str-row').locator('.str-meta')).toContainText('.te⟨U+202E⟩xt<b>')
  await table.getByRole('button', { name: 'next →' }).click()
  await expect(table.getByTestId('regions-range')).toHaveText(/^201–400 of /)
  expect(errors).toEqual([])
})

test('PE region detail: Characteristics by name and the virtual size, no readelf line', async ({ page }) => {
  const errors = await openView(page, 'pe')
  const detail = page.getByTestId('layout-detail')
  await expect(detail.locator('.lm-detail-name')).toHaveText('.text')
  await expect(detail.getByTestId('pe-characteristics')).toHaveText('0x60000020 CNT_CODE MEM_EXECUTE MEM_READ')
  await expect(detail.getByTestId('pe-virtual-size')).toHaveText('0x1f0 (496 B)')
  await expect(detail.getByTestId('layout-perms-bridge')).toHaveCount(0)
  await expect(detail.locator('.lm-detail-attrs')).not.toContainText('characteristic_names')
  const table = page.getByTestId('regions-table')
  await expect(table.locator('tr[data-region="sec:0"] td').first()).toHaveText('.text')
  await expect(table.locator('tr[data-region="sec:0"] td').nth(5)).toHaveText('R-X')
  await table.locator('tr[data-region="dir:import"] button').click()
  await expect(detail.getByTestId('pe-characteristics')).toHaveCount(0)
  expect(errors).toEqual([])
})

test('Imports | Exports: two tabs, an ordinal as #n, a forwarder as text, the delay table named', async ({ page }) => {
  const errors = await openView(page, 'pe')
  const ie = page.getByTestId('imports-exports')
  await expect(ie.getByRole('tab', { name: /Imports/ })).toHaveAttribute('aria-selected', 'true')
  const imp = ie.getByTestId('imp-row')
  await expect(imp).toHaveCount(3)
  await expect(imp.nth(0)).toContainText('KERNEL32.dll')
  await expect(imp.nth(0)).toContainText('ExitProcess')
  await expect(imp.nth(1)).toContainText('#7')
  await expect(imp.nth(2)).toContainText('delay')
  await ie.getByRole('tab', { name: /Exports/ }).click()
  await expect(ie.getByRole('tab', { name: /Exports/ })).toHaveAttribute('aria-selected', 'true')
  const exp = ie.getByTestId('exp-row')
  await expect(exp).toHaveCount(3)
  await expect(exp.nth(0)).toContainText('#1')
  await expect(exp.nth(0)).toContainText('fn_0')
  await expect(exp.nth(1)).toContainText('OTHER.fn_one')
  await expect(exp.nth(2)).toContainText('(no name)')
  // the arrow keys move between the tabs
  await ie.getByRole('tab', { name: /Exports/ }).press('ArrowLeft')
  await expect(ie.getByRole('tab', { name: /Imports/ })).toBeFocused()
  await expect(ie.getByRole('tab', { name: /Imports/ })).toHaveAttribute('aria-selected', 'true')
  expect(errors).toEqual([])
})

test('PE dense: 3,000 sections and 20,000 exports, 200 rows a page', async ({ page }) => {
  const errors = await openView(page, 'pe-dense')
  await expect(page.getByTestId('regions-table').getByTestId('regions-range')).toHaveText(/^1–200 of 30\d\d$/)
  const ie = page.getByTestId('imports-exports')
  await ie.getByRole('tab', { name: /Exports/ }).click()
  await expect(ie.getByTestId('exports-range')).toHaveText('1–200 of 20000')
  await expect(ie.getByTestId('exp-row')).toHaveCount(200)
  await ie.getByRole('button', { name: 'next →' }).click()
  await expect(ie.getByTestId('exports-range')).toHaveText('201–400 of 20000')
  await expect(ie.getByTestId('exp-row').first()).toContainText('#201')
  expect(errors).toEqual([])
})

test('PE hostile: markup and a direction override in names shown as text, escaped', async ({ page }) => {
  const errors = await openView(page, 'pe-hostile')
  await expect(page.getByTestId('layout-detail').locator('.lm-detail-name')).toHaveText('.te⟨U+202E⟩xt<b>')
  const ie = page.getByTestId('imports-exports')
  await expect(ie.getByTestId('imp-row').first()).toContainText('.te⟨U+202E⟩xt<b>')
  await ie.getByRole('tab', { name: /Exports/ }).click()
  await expect(ie.getByTestId('exp-row').first()).toContainText('.te⟨U+202E⟩xt<b>')
  await expect(page.locator('#host b')).toHaveCount(0)
  expect(errors).toEqual([])
})

test('views.css reads only --lm-* variables', () => {
  const css = readFileSync(join(__dirname, '..', '..', 'viewer', 'views', 'views.css'), 'utf8')
  const names = [...css.matchAll(/var\(\s*(--[\w-]+)/g)].map((m) => m[1])
  expect(names.length).toBeGreaterThan(5)
  for (const n of names) expect(n.startsWith('--lm-'), n).toBe(true)
})

/** WCAG contrast of two computed `rgb(...)` colours. */
function contrast(a: string, b: string): number {
  const lum = (c: string) => {
    const [r, g, bl] = (c.match(/[\d.]+/g) ?? ['0', '0', '0']).slice(0, 3).map((x) => {
      const v = Number(x) / 255
      return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4
    })
    return 0.2126 * r + 0.7152 * g + 0.0722 * bl
  }
  const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x)
  return (hi + 0.05) / (lo + 0.05)
}

/** The text colour of `sel` and the first opaque background behind it (the page's canvas at the end). */
const colours = (page: Page, sel: string) =>
  page.locator(sel).first().evaluate((e) => {
    const fg = getComputedStyle(e).color
    for (let n: Element | null = e; n; n = n.parentElement) {
      const bg = getComputedStyle(n).backgroundColor
      if (bg && !/^rgba\(.*,\s*0\)$/.test(bg) && bg !== 'transparent') return { fg, bg }
    }
    const canvas = document.createElement('i')
    canvas.style.color = 'Canvas'
    document.body.append(canvas)
    const bg = getComputedStyle(canvas).color
    canvas.remove()
    return { fg, bg }
  })

const TEXT: Record<'hex' | 'strings' | 'hashes' | 'region' | 'pe', string> = {
  hex: '.hx-row .o',
  strings: '[data-testid="str-row"] .str-v .mono',
  hashes: '[data-testid="id-sha256"] dd .mono',
  region: '[data-testid="layout-detail"] .lm-detail-dl dd',
  pe: '[data-testid="imp-row"] td',
}

for (const colorScheme of ['light', 'dark'] as const)
  for (const view of ['hex', 'strings', 'hashes', 'region', 'pe'] as const)
    test(`${view} in ${colorScheme}: drawn without errors, its text readable on its background`, async ({ page }) => {
      await page.emulateMedia({ colorScheme })
      const errors = await openView(page, view)
      await page.locator(TEXT[view]).first().waitFor()
      expect((await page.screenshot()).length).toBeGreaterThan(1000)
      // the colours come from the view's own root `.lm` (the kit's --lm-* resolve only under it)
      const lmFg = await page.locator(TEXT[view]).first().evaluate((e) => [e.closest('.lm') !== null, getComputedStyle(e).getPropertyValue('--lm-fg').trim()])
      expect(lmFg[0]).toBe(true)
      expect(lmFg[1]).not.toBe('')
      const { fg, bg } = await colours(page, TEXT[view])
      expect(fg).not.toBe(bg)
      expect(contrast(fg, bg), `${fg} on ${bg}`).toBeGreaterThanOrEqual(4.5)
      expect(errors).toEqual([])
    })
