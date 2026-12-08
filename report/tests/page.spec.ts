import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { expect, test } from '@playwright/test'

// A real page: `prosector report` on a small ELF built here with struct (the format inspector's test helper), opened
// over file:// with its own CSP. Fails on any policy violation, page error, console error or request. The harness page
// (harness.ts) has no CSP, so only this test sees what the real page's policy blocks.
const ROOT = join(__dirname, '..', '..')
const hasUv = spawnSync('uv', ['--version']).status === 0

// one R-X LOAD over the headers and .text (xor eax, eax; ret), the entry at .text
const ELF = `
import sys
sys.path.insert(0, sys.argv[1])
from elfgen import body_start, build
b0 = body_start(64, 1)
text = bytes.fromhex("31c0c3") + bytes(0x100 - 3)
seg = dict(type=1, flags=5, offset=0, vaddr=0x400000, filesz=b0 + 0x100, memsz=b0 + 0x100)
sec = dict(name=".text", type=1, flags=6, addr=0x400000 + b0, offset=b0, size=0x100)
open(sys.argv[2], "wb").write(build(entry=0x400000 + b0, segments=[seg], sections=[sec], body=text))
`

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
