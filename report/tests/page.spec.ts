import { execFileSync, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { expect, test, type Page } from '@playwright/test'
import { ELF } from './elf'
import { MACHO, SLICE_AT } from './macho'
import { PE } from './pe'

// Real pages: `prosector report` on files built here (a small ELF made with struct by the format inspector's test
// helper, and plain byte patterns), opened over file:// with their own CSP. Each fails on any policy violation, page
// error, console error or request. The harness page (harness.ts) has no CSP, so only these tests see what the real
// page's policy blocks.
const ROOT = join(__dirname, '..', '..')
const hasUv = spawnSync('uv', ['--version']).status === 0
const uv = (...args: string[]) => execFileSync('uv', ['run', '--no-sync', ...args], { cwd: ROOT, stdio: ['ignore', 'ignore', 'inherit'] })

type MachoKind = 'thin' | 'thin-noentry' | 'thin-x86_64' | 'fat' | 'fat2' | 'fat3' | 'hostile'

/** Writes `bytes` (the small ELF when omitted, the PE recipe's `pe` kind, or the Mach-O recipe's `macho` kind) and its
 * report page into a new folder; the page's file:// URL. */
function reportOf(name: string, bytes?: Buffer, pe?: 'small' | 'dense' | 'hostile', macho?: MachoKind): string {
  const dir = mkdtempSync(join(tmpdir(), 'prosector-page-'))
  const file = join(dir, name)
  const html = join(dir, `${name}.html`)
  const tests = join(ROOT, 'tools', 'format-inspector', 'tests')
  if (bytes) writeFileSync(file, bytes)
  else if (pe) uv('python', '-I', '-c', PE, tests, file, pe)
  else if (macho) uv('python', '-I', '-c', MACHO, tests, file, macho)
  else uv('python', '-I', '-c', ELF, tests, file)
  uv('prosector', 'report', file, '-o', html)
  return pathToFileURL(html).href
}

/** The page `prosector report` writes for `<file>` under the largest size cap (a step of 1,000 bytes below the page's
 * own size) that leaves exactly one member's model out: the last member's, the page's cut (run as
 * `python -I -c CUT <file> <page>`). */
const CUT = `
import sys
import prosector.report as rep
data = open(sys.argv[1], "rb").read()
whole = len(rep.report(data, "cut.macho").encode())
for k in range(1, 400):
    rep.PAGE_BYTES = whole - 1000 * k
    page = rep.report(data, "cut.macho")
    if page.count('data-cut="1">') == 1:
        break
open(sys.argv[2], "w", encoding="utf-8").write(page)
`

/** The page `prosector report` writes for the Mach-O recipe's `kind`. */
const machoPage = (name: string, kind: MachoKind) => reportOf(name, undefined, undefined, kind)

/** Opens `url`, collecting every policy violation, page error, console error and other request into the list. */
async function open(page: Page, url: string): Promise<string[]> {
  const problems: string[] = []
  page.on('pageerror', (e) => problems.push(`page error: ${e.message}`))
  page.on('console', (m) => {
    if (m.type() === 'error') problems.push(`console: ${m.text()}`)
  })
  page.on('request', (r) => {
    if (r.url() !== url) problems.push(`request: ${r.url()}`)
  })
  await page.addInitScript(() =>
    document.addEventListener('securitypolicyviolation', (e) => console.error(`policy violation: ${e.violatedDirective} ${e.blockedURI}`)),
  )
  await page.goto(url)
  return problems
}

const tab = (page: Page, name: 'Anatomy' | 'Body') => page.getByRole('tablist').getByRole('tab', { name })
const panel = (page: Page, name: 'Anatomy' | 'Body') => page.locator(`[role=tabpanel][aria-labelledby="r-tab-${name.toLowerCase()}"]`)
const view = (page: Page, name: 'Strings' | 'Hex' | 'Disassembly') => panel(page, 'Body').getByRole('group', { name: 'view' }).getByRole('button', { name })

/** The sentence a saved page shows for bytes past the ones it holds. */
const NOT_HELD = 'These bytes are not in this saved page (it holds the first 4 MiB).'
const MiB = 1024 * 1024

test.describe('real pages', () => {
  test.skip(!hasUv, 'uv is not installed: these tests write their pages with `uv run prosector report`')

  test('a page written by prosector report loads nothing and breaks no rule of its policy', async ({ page }) => {
    const problems = await open(page, reportOf('small.elf'))
    // Anatomy first and selected: the map, its key, the regions, the selected one's detail, the hex there
    await expect(tab(page, 'Anatomy')).toHaveAttribute('aria-selected', 'true')
    const anatomy = panel(page, 'Anatomy')
    const map = anatomy.locator('#prosector-layout .lm').first()
    await expect(map.locator('svg.lm-svg')).toBeVisible()
    await map.locator('[data-region^="shdr:"][data-column="file"]').first().click()
    await expect(anatomy.getByTestId('layout-detail').locator('.lm-detail-name')).toHaveText('.text')
    await expect(anatomy.getByTestId('regions-table').locator('tr.sel')).toContainText('.text')
    await expect(anatomy.getByTestId('hex-explorer').getByTestId('hx-hoverline')).toContainText('0x78 (120)')
    await anatomy.getByTestId('regions-table').locator('tr[data-region="shdr:2"] button').click()
    await expect(anatomy.getByTestId('layout-detail').locator('.lm-detail-name')).toHaveText('.shstrtab')
    await page.locator('details.r-key summary').click()
    await expect(page.locator('.lm-key')).toBeVisible()
    // Body: the digests, the facts, then the views; the listing is today's table
    await tab(page, 'Body').click()
    await expect(anatomy).toBeHidden()
    const body = panel(page, 'Body')
    await expect(body.getByTestId('id-sha256')).toBeVisible()
    await expect(body.locator('dl.r-facts').first()).toContainText('ELF')
    await expect(view(page, 'Strings')).toHaveAttribute('aria-pressed', 'true')
    await expect(body.getByTestId('str-row')).toHaveCount(2)
    await view(page, 'Disassembly').click()
    await expect(body.getByTestId('strings-view')).toBeHidden()
    await expect(body.locator('table.r-listing')).toContainText('xor')
    await view(page, 'Hex').click()
    await expect(body.getByTestId('hex-explorer').locator('.hx-row[data-start="0"] .h')).toContainText('7f 45 4c 46')
    expect(problems).toEqual([])
  })

  test('the tabs switch by click and by arrow keys within the tablist', async ({ page }) => {
    const problems = await open(page, reportOf('small.elf'))
    await expect(page.getByRole('tab')).toHaveCount(2)
    await expect(tab(page, 'Anatomy')).toHaveAttribute('tabindex', '0')
    await expect(tab(page, 'Body')).toHaveAttribute('tabindex', '-1')
    await expect(panel(page, 'Body')).toBeHidden()
    await tab(page, 'Anatomy').focus()
    await page.keyboard.press('ArrowRight')
    await expect(tab(page, 'Body')).toBeFocused()
    await expect(tab(page, 'Body')).toHaveAttribute('aria-selected', 'true')
    await expect(tab(page, 'Anatomy')).toHaveAttribute('aria-selected', 'false')
    await expect(panel(page, 'Body')).toBeVisible()
    await expect(panel(page, 'Anatomy')).toBeHidden()
    await page.keyboard.press('ArrowRight') // wraps
    await expect(tab(page, 'Anatomy')).toBeFocused()
    await expect(panel(page, 'Anatomy')).toBeVisible()
    await page.keyboard.press('ArrowLeft')
    await expect(tab(page, 'Body')).toBeFocused()
    await page.keyboard.press('Home')
    await expect(tab(page, 'Anatomy')).toHaveAttribute('aria-selected', 'true')
    await page.keyboard.press('End')
    await expect(tab(page, 'Body')).toHaveAttribute('aria-selected', 'true')
    await tab(page, 'Anatomy').click()
    await expect(panel(page, 'Anatomy')).toBeVisible()
    expect(problems).toEqual([])
  })

  test('a string offset selects its region and places Hex there', async ({ page }) => {
    const problems = await open(page, reportOf('small.elf'))
    await tab(page, 'Body').click()
    const body = panel(page, 'Body')
    await body.getByTestId('str-row').filter({ hasText: '.text' }).getByRole('button', { name: '0x179' }).click()
    await expect(view(page, 'Hex')).toHaveAttribute('aria-pressed', 'true')
    await expect(body.getByTestId('hex-explorer').getByTestId('hx-hoverline')).toContainText("0x179 (377) · byte 0x2e '.'")
    await tab(page, 'Anatomy').click()
    await expect(panel(page, 'Anatomy').getByTestId('layout-detail').locator('.lm-detail-name')).toHaveText('.shstrtab')
    expect(problems).toEqual([])
  })

  test('hex past the prefix: a saved page says it does not hold those bytes', async ({ page }) => {
    const bytes = Buffer.alloc(4 * MiB + 0x2000)
    bytes.write('tail-of-the-file', 4 * MiB + 0x1000, 'latin1')
    bytes.write('head', 0x10, 'latin1')
    const problems = await open(page, reportOf('big.bin', bytes))
    await tab(page, 'Body').click()
    const body = panel(page, 'Body')
    await expect(body.locator('.r-notes')).toContainText('bytes in the page: 4,194,304 of 4,202,496 shown')
    await body.getByTestId('str-row').filter({ hasText: 'tail-of-the-file' }).getByRole('button', { name: '0x401000' }).click()
    const hex = body.getByTestId('hex-explorer')
    await expect(hex.locator('.empty')).toHaveText(NOT_HELD)
    // inside the prefix the bytes are there
    await hex.getByRole('textbox', { name: 'go to offset' }).fill('0x10')
    await hex.getByRole('textbox', { name: 'go to offset' }).press('Enter')
    await expect(hex.locator('.hx-row[data-start="16"] .h')).toContainText('68 65 61 64')
    await expect(hex.locator('.empty')).toHaveCount(0)
    expect(problems).toEqual([])
  })

  const A0 = Buffer.alloc(MiB)
  A0.fill('A\x00', 'latin1')
  for (const [name, bytes, check] of [
    ['empty', Buffer.alloc(0), { strings: 'no strings of 4 or more characters', hex: null }],
    ['one byte', Buffer.from([0x7f]), { strings: 'no strings of 4 or more characters', hex: '7f' }],
    ['1 MiB of A\\x00', A0, { strings: '… 524,288 chars', hex: '41 00 41 00' }],
  ] as const)
    test(`tiny and dense files: ${name}`, async ({ page }) => {
      const problems = await open(page, reportOf('file.bin', bytes))
      await expect(panel(page, 'Anatomy').locator('#prosector-layout .lm').first()).toBeVisible()
      await expect(panel(page, 'Anatomy').getByTestId('hex-view')).toBeVisible()
      await tab(page, 'Body').click()
      const body = panel(page, 'Body')
      await expect(body.getByTestId('id-sha256')).toContainText(createHash('sha256').update(bytes).digest('hex'))
      await expect(body.getByTestId('strings-view')).toContainText(check.strings)
      await view(page, 'Hex').click()
      const hex = body.getByTestId('hex-explorer')
      await expect(hex).toBeVisible()
      if (check.hex) await expect(hex.locator('.hx-row[data-start="0"] .h')).toContainText(check.hex)
      else await expect(hex.getByTestId('hx-status')).toHaveText('')
      await view(page, 'Disassembly').click()
      await expect(body.getByText('No instructions were decoded.')).toBeVisible()
      expect(problems).toEqual([])
    })

  test('pe-small: sections drawn as mapped segments, Characteristics in the detail, Imports | Exports under the regions', async ({ page }) => {
    const problems = await open(page, reportOf('small.dll', undefined, 'small'))
    const anatomy = panel(page, 'Anatomy')
    const map = anatomy.locator('#prosector-layout .lm').first()
    for (const column of ['file', 'mem'])
      await expect(map.locator(`[data-region="sec:0"][data-column="${column}"]`)).toContainText('.text R-X')
    await map.locator('[data-region="sec:0"][data-column="file"]').click()
    const detail = anatomy.getByTestId('layout-detail')
    await expect(detail.locator('.lm-detail-name')).toHaveText('.text')
    await expect(detail.getByTestId('pe-characteristics')).toHaveText('0x60000020 CNT_CODE MEM_EXECUTE MEM_READ')
    await expect(detail.getByTestId('layout-perms-bridge')).toHaveCount(0)
    const ie = anatomy.getByTestId('imports-exports')
    await expect(ie.getByTestId('imp-row')).toHaveCount(3)
    await expect(ie.getByTestId('imp-row').nth(1)).toContainText('#7')
    await ie.getByRole('tab', { name: /Exports/ }).click()
    await expect(ie.getByTestId('exp-row').nth(1)).toContainText('OTHER.Target')
    await expect(ie.getByTestId('exp-row').nth(2)).toContainText('(no name)')
    await page.locator('details.r-key summary').click()
    await expect(page.locator('.lm-key')).toContainText('section or headers, as the loader maps them')
    await tab(page, 'Body').click()
    await expect(panel(page, 'Body').locator('dl.r-facts').first()).toContainText('PE32+')
    expect(problems).toEqual([])
  })

  test('pe-dense: 3,000 sections and 20,000 exports, paged, no errors', async ({ page }) => {
    const problems = await open(page, reportOf('dense.dll', undefined, 'dense'))
    const anatomy = panel(page, 'Anatomy')
    await expect(anatomy.locator('#prosector-layout svg.lm-svg')).toBeVisible()
    await expect(anatomy.getByTestId('regions-table').getByTestId('regions-range')).toHaveText(/^1–200 of 3\d{3}$/)
    const ie = anatomy.getByTestId('imports-exports')
    await ie.getByRole('tab', { name: /Exports/ }).click()
    await expect(ie.getByTestId('exports-range')).toHaveText('1–200 of 20000')
    await expect(ie.getByTestId('exp-row')).toHaveCount(200)
    expect(problems).toEqual([])
  })

  test('pe-hostile: markup and U+202E in a section, DLL and export name stay text, escaped', async ({ page }) => {
    const problems = await open(page, reportOf('hostile.dll', undefined, 'hostile'))
    const anatomy = panel(page, 'Anatomy')
    await anatomy.getByTestId('regions-table').locator('tr[data-region="sec:0"] button').click()
    await expect(anatomy.getByTestId('layout-detail').locator('.lm-detail-name')).toHaveText('<b>⟨U+202E⟩.t')
    const ie = anatomy.getByTestId('imports-exports')
    await expect(ie.getByTestId('imp-row').first()).toContainText('<b>')
    await ie.getByRole('tab', { name: /Exports/ }).click()
    await expect(ie.getByTestId('exp-row').first()).toContainText('<b>')
    // the hex view's status line has <b>s of its own; the map, the tables and the detail have none
    await expect(anatomy.locator('svg.lm-svg b, [data-testid="imports-exports"] b, [data-testid="regions-table"] b, [data-testid="layout-detail"] b')).toHaveCount(0)
    expect(problems).toEqual([])
  })

  for (const colorScheme of ['light', 'dark'] as const)
    test(`pe-small in ${colorScheme}: the tables take the page's colours`, async ({ page }) => {
      await page.emulateMedia({ colorScheme })
      const problems = await open(page, reportOf('small.dll', undefined, 'small'))
      const cell = panel(page, 'Anatomy').getByTestId('imp-row').first().locator('td').first()
      const [fg, tabOn, tabOff] = await Promise.all([
        cell.evaluate((e) => getComputedStyle(e).color),
        page.getByRole('tab', { name: /Imports/ }).evaluate((e) => getComputedStyle(e).borderBottomColor),
        page.getByRole('tab', { name: /Exports/ }).evaluate((e) => getComputedStyle(e).borderBottomColor),
      ])
      const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor)
      expect(bg).toBe(colorScheme === 'dark' ? 'rgb(24, 28, 36)' : 'rgb(255, 255, 255)')
      expect(fg).not.toBe(bg)
      expect(tabOn).not.toBe(tabOff) // the chosen table's tab is marked by more than its text
      expect(problems).toEqual([])
    })

  for (const colorScheme of ['light', 'dark'] as const)
    test(`the tabs and panels in ${colorScheme}: the page's own colours`, async ({ page }) => {
      await page.emulateMedia({ colorScheme })
      const problems = await open(page, reportOf('small.elf'))
      const on = await tab(page, 'Anatomy').evaluate((e) => getComputedStyle(e).borderBottomColor)
      const off = await tab(page, 'Body').evaluate((e) => getComputedStyle(e).borderBottomColor)
      expect(on).not.toBe(off) // the selected tab is marked by more than its text
      const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor)
      expect(bg).toBe(colorScheme === 'dark' ? 'rgb(24, 28, 36)' : 'rgb(255, 255, 255)')
      expect(problems).toEqual([])
    })
  const sw = (page: Page) => page.getByTestId('slice-switch')
  const member = (page: Page) => panel(page, 'Anatomy').getByTestId('member')

  test('macho-thin: segments drawn as mapped, protections and section attributes in the detail, load kinds in Imports', async ({ page }) => {
    const problems = await open(page, machoPage('thin.macho', 'thin'))
    const anatomy = panel(page, 'Anatomy')
    await expect(sw(page)).toHaveCount(0)
    const map = anatomy.locator('#prosector-layout .lm').first()
    for (const column of ['file', 'mem']) await expect(map.locator(`[data-region="seg:1"][data-column="${column}"]`)).toContainText('__TEXT R-X')
    await expect(map.locator('[data-region="seg:0"][data-column="mem"]')).toContainText('__PAGEZERO')
    await expect(map.locator('.lm-entry')).not.toHaveCount(0) // LC_MAIN gave the entry
    await map.locator('[data-region="sect:1.0"][data-column="file"]').click()
    const detail = anatomy.getByTestId('layout-detail')
    await expect(detail.locator('.lm-detail-name')).toHaveText('__TEXT,__text')
    await expect(detail.getByTestId('macho-section-type')).toHaveText('S_REGULAR')
    await expect(detail.getByTestId('macho-section-attributes')).toHaveText('S_ATTR_PURE_INSTRUCTIONS S_ATTR_SOME_INSTRUCTIONS')
    await expect(anatomy.getByTestId('hex-explorer').getByTestId('hx-hoverline')).toContainText('0x3f00')
    await anatomy.getByTestId('regions-table').locator('tr[data-region="seg:1"] button').click()
    await expect(detail.getByTestId('macho-prot')).toHaveText('initprot 0x5 (R-X) · maxprot 0x5')
    await expect(detail.getByTestId('layout-perms-bridge')).toHaveCount(0)
    await expect(detail).not.toContainText('maxprot 0x5 initprot') // not repeated in the fields
    const ie = anatomy.getByTestId('imports-exports')
    await expect(ie.getByRole('tab', { name: /Imports/ })).toHaveText('Imports (4 from 3 libraries)')
    await expect(ie.locator('th').nth(1)).toHaveText('load kind')
    await expect(ie.getByTestId('imp-row')).toHaveCount(4)
    await expect(ie.getByTestId('imp-row').nth(2)).toContainText('/usr/lib/libmaybe.dylibweak_maybeweak')
    await ie.getByRole('tab', { name: /Exports/ }).click()
    await expect(ie.getByTestId('exp-row').first().locator('td').first()).toHaveText('-')
    await expect(ie.getByTestId('exp-row').nth(1)).toContainText('1:_elsewhere')
    await expect(ie.getByTestId('exp-row').nth(3)).toContainText('resolver 0x3f20')
    await expect(ie.getByTestId('exp-row').nth(4)).toContainText('thread_local')
    await page.locator('details.r-key summary').click()
    await expect(page.locator('.lm-key')).toContainText('segment, as the loader maps it')
    await expect(page.locator('.lm-key')).not.toContainText('page slack')
    // Body: the facts in Mach-O words; the listing
    await tab(page, 'Body').click()
    const body = panel(page, 'Body')
    await expect(body.locator('dl.r-facts').first()).toContainText('Mach-O 64-bit little endian, EXECUTE, arm64 (arm64_all), flags DYLDLINK NOUNDEFS PIE TWOLEVEL')
    await view(page, 'Disassembly').click()
    await expect(body.locator('table.r-listing')).toContainText('ret')
    expect(problems).toEqual([])
  })

  test('macho-thin with no LC_MAIN or LC_UNIXTHREAD: no entry marker on the map (entry 0x0 is none), the facts say none', async ({ page }) => {
    const problems = await open(page, machoPage('noentry.macho', 'thin-noentry'))
    const map = panel(page, 'Anatomy').locator('#prosector-layout .lm').first()
    await expect(map.locator('[data-region="seg:0"][data-column="mem"]')).toContainText('__PAGEZERO') // mapped at 0
    await expect(map.locator('.lm-entry')).toHaveCount(0)
    await tab(page, 'Body').click()
    await expect(panel(page, 'Body').locator('dl.r-facts').first()).toContainText('none (no LC_MAIN or LC_UNIXTHREAD read)')
    expect(problems).toEqual([])
  })

  test('macho-universal: the container map, a member switch above the tabs driving Anatomy, Body and Hex offsets', async ({ page }) => {
    const problems = await open(page, machoPage('fat.macho', 'fat'))
    const anatomy = panel(page, 'Anatomy')
    // the switch sits before the tabs; the first walked member is chosen
    await expect(sw(page).getByRole('tab')).toHaveText(['x86_64', 'arm64'])
    expect(await page.evaluate(() => document.querySelector('[data-testid="slice-switch"]')!.compareDocumentPosition(document.querySelector('nav.r-tabs')!) & Node.DOCUMENT_POSITION_FOLLOWING)).toBeTruthy()
    await expect(sw(page).getByRole('tab', { name: 'x86_64' })).toHaveAttribute('aria-selected', 'true')
    await sw(page).getByRole('tab', { name: 'arm64' }).click()
    const container = anatomy.getByTestId('container')
    await expect(container).toContainText('A universal file of 2 members')
    await expect(container.locator('[data-region="slice:0"][data-column="file"]')).toBeVisible()
    await expect(container.locator('[data-region="fat_header"][data-column="file"]')).toHaveCount(1)
    // the container maps nothing: its map is the file column alone
    await expect(container.locator('svg text.lm-head')).toHaveCount(1)
    await expect(container.locator('svg text.lm-head')).toContainText('File on disk')
    await expect(container).not.toContainText('nothing mapped')
    await container.locator('details.r-key summary').click()
    await expect(container.locator('.lm-key')).toContainText('member (a Mach-O file of its own)')
    // the member's own offsets are said to be its own
    await expect(member(page).getByTestId('member-offsets')).toHaveText(
      `File offsets below are from this member\u2019s first byte (it starts at 0x${SLICE_AT(1).toString(16)}); Hex shows offsets in the whole file.`,
    )
    // the member's map; its region's bytes in Hex at the member's offset plus its own
    await member(page).locator('[data-region="sect:1.0"][data-column="file"]').click()
    await expect(member(page).getByTestId('layout-detail').locator('.lm-detail-name')).toHaveText('__TEXT,__text')
    const hex = anatomy.getByTestId('hex-explorer').last()
    await expect(hex.getByTestId('hx-hoverline')).toContainText(`0x${(SLICE_AT(1) + 0x3f00).toString(16)}`)
    await expect(hex.locator(`.hx-row[data-start="${SLICE_AT(1) + 0x3f00}"] .h`)).toContainText('c0 03 5f d6')
    // Body: only the chosen member's blocks; its listing at whole-file offsets, said above it (Ruling X)
    await tab(page, 'Body').click()
    const body = panel(page, 'Body')
    await expect(body.locator('div[data-slice="1"]:not(.r-walk) > dl.r-facts')).toBeVisible()
    await expect(body.locator('div[data-slice="0"]:not(.r-walk) > dl.r-facts')).toBeHidden()
    await expect(body.locator('div[data-slice="1"]:not(.r-walk) > dl.r-facts')).toContainText('1, at 0xc000 in the file')
    await view(page, 'Disassembly').click()
    const at = (i: number) => body.locator(`.r-walk[data-slice="${i}"]`)
    await expect(at(1)).toBeVisible()
    await expect(at(1)).toContainText('member 1 starts at 0xc000')
    await expect(at(1).locator('table.r-listing td').first()).toHaveText('c000')
    await expect(at(0)).toBeHidden()
    // the switch by keys: ArrowLeft goes to x86_64, both panels follow
    await sw(page).getByRole('tab', { name: 'arm64' }).focus()
    await page.keyboard.press('ArrowLeft')
    await expect(sw(page).getByRole('tab', { name: 'x86_64' })).toBeFocused()
    await expect(sw(page).getByRole('tab', { name: 'x86_64' })).toHaveAttribute('aria-selected', 'true')
    await expect(at(0)).toBeVisible()
    await expect(at(0)).toContainText('xor eax, eax')
    await expect(at(1)).toBeHidden()
    await page.keyboard.press('End')
    await expect(sw(page).getByRole('tab', { name: 'arm64' })).toHaveAttribute('aria-selected', 'true')
    // a string in member 0: that member chosen, its region selected, Hex at the string's file offset
    await view(page, 'Strings').click()
    const str = SLICE_AT(0) + 0x3f80
    await body.getByTestId('str-row').filter({ hasText: 'hello from x86_64' }).getByRole('button', { name: `0x${str.toString(16)}` }).click()
    await expect(sw(page).getByRole('tab', { name: 'x86_64' })).toHaveAttribute('aria-selected', 'true')
    await expect(body.getByTestId('hex-explorer').getByTestId('hx-hoverline')).toContainText(`0x${str.toString(16)}`)
    await tab(page, 'Anatomy').click()
    await expect(member(page).getByTestId('layout-detail').locator('.lm-detail-name')).toHaveText('__TEXT,__cstring')
    // a member chosen from the container map
    await container.locator('[data-region="slice:1"][data-column="file"]').click()
    await expect(sw(page).getByRole('tab', { name: 'arm64' })).toHaveAttribute('aria-selected', 'true')
    expect(problems).toEqual([])
  })

  test('macho-universal: a member that is not read says why; the first read member is chosen', async ({ page }) => {
    const problems = await open(page, machoPage('fat2.macho', 'fat2'))
    await expect(sw(page).getByRole('tab')).toHaveText(['0x0', 'arm64'])
    await expect(sw(page).getByRole('tab', { name: 'arm64' })).toHaveAttribute('aria-selected', 'true')
    await sw(page).getByRole('tab', { name: '0x0' }).click()
    await expect(panel(page, 'Anatomy').getByTestId('member-reason')).toHaveText('This member is not read: the member does not start with a Mach-O header')
    await expect(member(page)).toHaveCount(0)
    await tab(page, 'Body').click()
    await view(page, 'Disassembly').click()
    await expect(panel(page, 'Body').locator('.r-walk[data-slice="0"]')).toHaveText('Not walked: the member is not read (the member does not start with a Mach-O header).')
    expect(problems).toEqual([])
  })

  test('macho-universal: a member the page leaves out is said to be the page\'s cut, not unread', async ({ page }) => {
    const url = machoPage('cut.macho', 'fat3')
    const html = fileURLToPath(url)
    uv('python', '-I', '-c', CUT, html.slice(0, -'.html'.length), html)
    const problems = await open(page, url)
    const anatomy = panel(page, 'Anatomy')
    await expect(sw(page).getByRole('tab')).toHaveText(['0x0', 'x86_64', 'ARM64'])
    await sw(page).getByRole('tab', { name: 'ARM64' }).click()
    await expect(anatomy.getByTestId('member-cut')).toHaveText("This member's model is not in this page (the cap of this page); prosector inspect --slice 2 prints it.")
    await expect(anatomy.getByTestId('member-reason')).toHaveCount(0)
    await expect(anatomy).not.toContainText('not read')
    await sw(page).getByRole('tab', { name: '0x0' }).click()
    await expect(anatomy.getByTestId('member-reason')).toHaveText('This member is not read: the member does not start with a Mach-O header')
    await expect(anatomy.getByTestId('member-cut')).toHaveCount(0)
    expect(problems).toEqual([])
  })

  test('macho-hostile: markup and U+202E in names, a library and an export stay text; 16 of 17 members', async ({ page }) => {
    const problems = await open(page, machoPage('hostile.macho', 'hostile'))
    const anatomy = panel(page, 'Anatomy')
    await expect(sw(page).getByRole('tab')).toHaveCount(16)
    await expect(sw(page).getByRole('tab', { name: 'x86_64' })).toHaveAttribute('aria-selected', 'true')
    await sw(page).getByRole('tab').nth(2).click()
    await anatomy.getByTestId('regions-table').locator('tr[data-region="seg:2"] button').click()
    await expect(member(page).getByTestId('layout-detail').locator('.lm-detail-name')).toHaveText('<b>⟨U+202E⟩')
    const ie = member(page).getByTestId('imports-exports')
    await expect(ie.getByTestId('imp-row').first()).toContainText('/usr/lib/<b>')
    await ie.getByRole('tab', { name: /Exports/ }).click()
    await expect(ie.getByTestId('exp-row').filter({ hasText: '_<b>' })).toHaveCount(1)
    await sw(page).getByRole('tab').nth(1).click()
    await expect(anatomy.getByTestId('member-reason')).toHaveText('This member is not read: the member does not start with a Mach-O header')
    await expect(page.locator('[data-testid="slice-switch"] b, svg.lm-svg b, [data-testid="imports-exports"] b, [data-testid="regions-table"] b, [data-testid="layout-detail"] b, [data-testid="member-reason"] b, #r-body b')).toHaveCount(0)
    await tab(page, 'Body').click()
    await expect(panel(page, 'Body').locator('.r-notes').first()).toContainText('slices: 16 of 17 shown')
    expect(problems).toEqual([])
  })

  for (const colorScheme of ['light', 'dark'] as const)
    test(`macho-universal in ${colorScheme}: the member switch takes the page's colours`, async ({ page }) => {
      await page.emulateMedia({ colorScheme })
      const problems = await open(page, machoPage('fat.macho', 'fat'))
      const [on, off] = await Promise.all([
        sw(page).getByRole('tab', { name: 'x86_64' }).evaluate((e) => getComputedStyle(e).backgroundColor),
        sw(page).getByRole('tab', { name: 'arm64' }).evaluate((e) => getComputedStyle(e).backgroundColor),
      ])
      const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor)
      expect(bg).toBe(colorScheme === 'dark' ? 'rgb(24, 28, 36)' : 'rgb(255, 255, 255)')
      expect(on).not.toBe(off) // the chosen member is marked by more than its text
      expect(on).toBe(colorScheme === 'dark' ? 'rgb(110, 160, 255)' : 'rgb(37, 99, 235)')
      await expect(panel(page, 'Anatomy').getByTestId('container').locator('svg.lm-svg')).toBeVisible()
      expect(problems).toEqual([])
    })

  for (const colorScheme of ['light', 'dark'] as const)
    test(`macho-thin in ${colorScheme}: the tables take the page's colours`, async ({ page }) => {
      await page.emulateMedia({ colorScheme })
      const problems = await open(page, machoPage('thin.macho', 'thin-x86_64'))
      const cell = panel(page, 'Anatomy').getByTestId('imp-row').first().locator('td').first()
      const fg = await cell.evaluate((e) => getComputedStyle(e).color)
      const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor)
      expect(bg).toBe(colorScheme === 'dark' ? 'rgb(24, 28, 36)' : 'rgb(255, 255, 255)')
      expect(fg).not.toBe(bg)
      expect(problems).toEqual([])
    })
})
