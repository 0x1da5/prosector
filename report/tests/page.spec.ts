import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { expect, test } from '@playwright/test'
import { ELF } from './elf'

// A real page: `prosector report` on a small ELF built here with struct (the format inspector's test helper), opened
// over file:// with its own CSP. Fails on any policy violation, page error, console error or request. The harness page
// (harness.ts) has no CSP, so only this test sees what the real page's policy blocks.
const ROOT = join(__dirname, '..', '..')
const hasUv = spawnSync('uv', ['--version']).status === 0

test('a page written by prosector report loads nothing and breaks no rule of its policy', async ({ page }) => {
  test.skip(!hasUv, 'uv is not installed: this test writes its page with `uv run prosector report`')
  const dir = mkdtempSync(join(tmpdir(), 'prosector-page-'))
  const elf = join(dir, 'small.elf')
  const html = join(dir, 'small.html')
  const uv = (...args: string[]) => execFileSync('uv', ['run', '--no-sync', ...args], { cwd: ROOT, stdio: ['ignore', 'ignore', 'inherit'] })
  uv('python', '-I', '-c', ELF, join(ROOT, 'tools', 'format-inspector', 'tests'), elf)
  uv('prosector', 'report', elf, '-o', html)

  const url = pathToFileURL(html).href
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
  const map = page.locator('#prosector-layout .lm')
  await expect(map.locator('svg.lm-svg')).toBeVisible()
  // a pick and the key, so their code paths run under the policy too
  await map.locator('[data-region^="shdr:"][data-column="file"]').first().click()
  await expect(map.getByRole('status')).toHaveText('.text selected')
  await page.locator('details.r-key summary').click()
  await expect(page.locator('.lm-key')).toBeVisible()
  expect(problems).toEqual([])
})
