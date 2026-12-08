import { type ChildProcess, spawn, spawnSync } from 'node:child_process'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { expect, test } from '@playwright/test'
import { ELF } from './elf'

// The app end to end: `prosector app --no-browser`, its launch page opened over file://, a file chosen, the report in
// the frame. Fails on any policy violation, page error, console error (the frame's too) or request off 127.0.0.1.
const ROOT = join(__dirname, '..', '..')
const hasUv = spawnSync('uv', ['--version']).status === 0
const uv = (...args: string[]) => spawnSync('uv', ['run', '--no-sync', ...args], { cwd: ROOT, stdio: ['ignore', 'ignore', 'inherit'] })

let app: ChildProcess | undefined
let launch = ''
let elf = ''

test.beforeAll(async () => {
  if (!hasUv) return
  const dir = mkdtempSync(join(tmpdir(), 'prosector-app-'))
  elf = join(dir, 'small.elf')
  const made = uv('python', '-I', '-c', ELF, join(ROOT, 'tools', 'format-inspector', 'tests'), elf)
  expect(made.status).toBe(0)
  app = spawn('uv', ['run', '--no-sync', 'prosector', 'app', '--no-browser'], { cwd: ROOT, detached: true, stdio: ['ignore', 'pipe', 'inherit'] })
  launch = await new Promise<string>((resolve, reject) => {
    let out = ''
    const timer = setTimeout(() => reject(new Error(`no launch line from the app, got: ${out}`)), 30000)
    app!.once('exit', (code) => reject(new Error(`the app exited early (${code}), got: ${out}`)))
    app!.stdout!.on('data', (d) => {
      out += d
      const m = /^prosector app: open (.*) \(readable only by you\)$/m.exec(out)
      if (m) {
        clearTimeout(timer)
        resolve(m[1])
      }
    })
  })
})

test.afterAll(() => {
  if (app?.pid) {
    try {
      process.kill(-app.pid, 'SIGTERM')
    } catch {
      // already gone
    }
  }
})

test('from the launch page to a report, under the pages\' policies', async ({ page }) => {
  test.skip(!hasUv, 'uv is not installed: this test starts `uv run prosector app`')
  const url = pathToFileURL(launch).href
  const problems: string[] = []
  const watch = (where: string) => (m: { type(): string; text(): string }) => {
    if (m.type() === 'error') problems.push(`${where} console: ${m.text()}`)
  }
  page.on('pageerror', (e) => problems.push(`page error: ${e.message}`))
  page.on('console', watch('page'))
  page.on('request', (r) => {
    const u = r.url()
    if (u === url) return // the one file:// load
    if (u.startsWith('about:') || u.startsWith('data:') || u.startsWith('blob:')) return
    if (new URL(u).hostname !== '127.0.0.1') problems.push(`request: ${u}`)
  })
  await page.addInitScript(() =>
    document.addEventListener('securitypolicyviolation', (e) => console.error(`policy violation: ${e.violatedDirective} ${e.blockedURI}`)),
  )

  await page.goto(url)
  await page.waitForURL(/^http:\/\/127\.0\.0\.1:\d+\/$/)
  expect(page.url()).not.toContain('#')
  await expect(page.getByText('Drop a file here, or')).toBeVisible()

  await page.locator('input[type=file]').setInputFiles(elf)
  await page.waitForURL(/\/r\/[A-Za-z0-9_-]+$/)
  await expect(page.getByRole('link', { name: '← another file' })).toBeVisible()
  await expect(page.locator('#nm')).toHaveText('small.elf')
  const frame = page.frameLocator('iframe[title=report]')
  await expect(page.locator('#save')).toBeEnabled()
  await expect(frame.locator('h1')).toContainText('small.elf')
  await expect(frame.locator('#prosector-layout .lm svg.lm-svg')).toBeVisible()

  await page.getByRole('link', { name: '← another file' }).click()
  await page.waitForURL(/^http:\/\/127\.0\.0\.1:\d+\/$/)
  await expect(page.locator('.recent')).toContainText('Opened in this window')
  await expect(page.locator('.recent a', { hasText: 'small.elf' })).toBeVisible()

  // a drop outside the zone must not take the window away
  const outside = await page.evaluate(() => {
    const e = new DragEvent('drop', { bubbles: true, cancelable: true, dataTransfer: new DataTransfer() })
    document.body.dispatchEvent(e)
    return e.defaultPrevented
  })
  expect(outside).toBe(true)
  // a folder (a File whose bytes cannot be read) gets its own words, not "the app may have stopped"
  await page.evaluate(() => {
    const slice = Blob.prototype.slice
    Blob.prototype.slice = function (...a) {
      return (this as File).name === 'folder.bin' ? ({ arrayBuffer: () => Promise.reject(new DOMException('x', 'NotReadableError')) } as Blob) : slice.apply(this, a)
    }
  })
  await page.locator('input[type=file]').setInputFiles({ name: 'folder.bin', mimeType: 'application/octet-stream', buffer: Buffer.from('x') })
  await expect(page.getByText('This is a folder, or a file the browser cannot read')).toBeVisible()
  await expect(page.getByText('could not reach its app')).toHaveCount(0)
  expect(problems).toEqual([])
})
