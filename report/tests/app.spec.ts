import { type ChildProcess, spawn, spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { expect, test } from '@playwright/test'
import { ELF } from './elf'
import { MACHO } from './macho'

// The app end to end: `prosector app --no-browser`, its launch page opened over file://, a file chosen, the report in
// the frame. Fails on any policy violation, page error, console error (the frame's too) or request off 127.0.0.1.
const ROOT = join(__dirname, '..', '..')
const hasUv = spawnSync('uv', ['--version']).status === 0
const uv = (...args: string[]) => spawnSync('uv', ['run', '--no-sync', ...args], { cwd: ROOT, stdio: ['ignore', 'ignore', 'inherit'] })

let app: ChildProcess | undefined
let launch = ''
let elf = ''
let fat = '' // a universal file whose second member's listing is not in its first page
let big = '' // past the 4 MiB a saved page holds: the frame reads its tail through the wrapper
let size = -1 // the file's length, for the one request that is refused on purpose

test.beforeAll(async () => {
  if (!hasUv) return
  const dir = mkdtempSync(join(tmpdir(), 'prosector-app-'))
  elf = join(dir, 'small.elf')
  const made = uv('python', '-I', '-c', ELF, join(ROOT, 'tools', 'format-inspector', 'tests'), elf)
  expect(made.status).toBe(0)
  fat = join(dir, 'fat-long.macho')
  expect(uv('python', '-I', '-c', MACHO, join(ROOT, 'tools', 'format-inspector', 'tests'), fat, 'fat-long').status).toBe(0)
  big = join(dir, 'big.bin')
  const bytes = Buffer.alloc(4 * 1024 * 1024 + 0x2000)
  bytes.write('tail-of-the-file', 4 * 1024 * 1024 + 0x1000, 'latin1')
  writeFileSync(big, bytes)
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
    if (m.type() === 'error' && !(m.text().includes('status of 416') && m.location().url.endsWith(`offset=${size}&length=1`))) problems.push(`${where} console: ${m.text()}`)
  }
  page.on('pageerror', (e) => problems.push(`page error: ${e.message}`))
  page.on('console', watch('page'))
  page.on('request', (r) => {
    const u = r.url()
    if (u === url) return // the one file:// load
    if (u.startsWith('about:') || u.startsWith('data:') || u.startsWith('blob:')) return
    if (new URL(u).hostname !== '127.0.0.1') problems.push(`request: ${u}`)
  })
  await page.addInitScript(() => {
    const seen: unknown[] = []
    Object.assign(window, { seen })
    addEventListener('message', (e) => seen.push(e.data))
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

  // the byte proxy: the frame (opaque origin, no session) asks its wrapper, which asks the app
  const bytesRequests: string[] = []
  page.on('request', (r) => r.url().includes('/bytes?') && bytesRequests.push(r.url()))
  const inner = page.frames().find((f) => f.parentFrame() === page.mainFrame())!
  const seen = (f: typeof inner) => f.evaluate(() => (window as unknown as { seen: { prosector?: number; id?: number; hello?: boolean; ok?: boolean; reason?: string; bytes?: ArrayBuffer }[] }).seen.map((m) => ({ ...m, bytes: m.bytes && Array.from(new Uint8Array(m.bytes)) })))
  const ask = (f: typeof inner, msg: object) => f.evaluate((m) => parent.postMessage(m, '*'), msg)
  expect((await seen(inner)).filter((m) => m.hello)).toEqual([{ prosector: 1, hello: true }])
  const file = readFileSync(elf)
  size = file.length
  await ask(inner, { prosector: 1, id: 7, kind: 'bytes', offset: 2, length: 9 })
  await expect.poll(async () => (await seen(inner)).filter((m) => m.id === 7)).toEqual([{ prosector: 1, id: 7, ok: true, bytes: [...file.subarray(2, 11)] }])
  await ask(inner, { prosector: 1, id: 8, kind: 'bytes', offset: file.length, length: 1 })
  await ask(inner, { prosector: 1, id: 9, kind: 'bytes', offset: 0, length: 4097 })
  await expect.poll(async () => (await seen(inner)).filter((m) => m.id === 8 || m.id === 9).sort((a, b) => a.id! - b.id!).map((m) => [m.id, m.ok, m.reason])).toEqual([
    [8, false, 'past the end'],
    [9, false, 'bad request'],
  ])
  expect(bytesRequests).toHaveLength(2)

  // strangers get nothing: a wrong kind, a malformed envelope, and another window of the same origin
  const [other] = await Promise.all([page.waitForEvent('popup'), page.evaluate(() => void window.open('/'))])
  await other.waitForLoadState()
  await other.evaluate(() => {
    Object.assign(window, { got: 0 })
    addEventListener('message', () => ((window as unknown as { got: number }).got += 1))
  })
  await other.evaluate(() => opener.postMessage({ prosector: 1, id: 21, kind: 'bytes', offset: 0, length: 4 }, '*'))
  await ask(inner, { prosector: 1, id: 22, kind: 'page', offset: 0, length: 4 })
  await ask(inner, { prosector: 1, id: 23, kind: 'bytes', offset: 0.5, length: 4 }) // answered as a bad request
  await ask(inner, { prosector: 1, id: 'x', kind: 'bytes', offset: 0, length: 4 })
  await ask(inner, { prosector: 2, id: 24, kind: 'bytes', offset: 0, length: 4 })
  await ask(inner, 'bytes')
  await ask(inner, { prosector: 1, id: 25, kind: 'bytes', offset: 0, length: 4 })
  await expect.poll(async () => (await seen(inner)).filter((m) => m.id !== undefined && m.id > 20).sort((a, b) => a.id! - b.id!).map((m) => [m.id, m.ok])).toEqual([
    [23, false],
    [25, true],
  ])
  expect(bytesRequests).toHaveLength(3)
  expect(await other.evaluate(() => (window as unknown as { got: number }).got)).toBe(0)
  await other.close()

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

  // hex past the prefix: a page holds the first 4 MiB; in the app its frame reads the rest through the wrapper
  await page.goto(new URL('/', page.url()).href)
  await page.locator('input[type=file]').setInputFiles(big)
  await page.waitForURL(/\/r\/[A-Za-z0-9_-]+$/)
  const before = bytesRequests.length
  await frame.getByRole('tab', { name: 'Body' }).click()
  const body = frame.locator('[role=tabpanel][aria-labelledby="r-tab-body"]')
  await body.getByTestId('str-row').filter({ hasText: 'tail-of-the-file' }).getByRole('button', { name: '0x401000' }).click()
  const hex = body.getByTestId('hex-explorer')
  await expect(hex.locator(`.hx-row[data-start="${0x401000}"] .h`)).toContainText('74 61 69 6c 2d 6f 66 2d')
  await expect(hex.locator('.empty')).toHaveCount(0)
  const asked = bytesRequests.slice(before)
  expect(asked.length).toBeGreaterThan(0)
  // only what the page does not hold is asked for
  for (const u of asked) expect(Number(new URL(u).searchParams.get('offset'))).toBeGreaterThanOrEqual(4 * 1024 * 1024)

  // a universal file: choosing a member its page does not hold whole brings that member's page (Ruling Z)
  const pages: string[] = []
  page.on('request', (r) => /\/r\/[^/]+\/page/.test(r.url()) && pages.push(new URL(r.url()).search))
  await page.goto(new URL('/', page.url()).href)
  await page.locator('input[type=file]').setInputFiles(fat)
  await page.waitForURL(/\/r\/[A-Za-z0-9_-]+$/)
  const sw = frame.getByTestId('slice-switch')
  await expect(sw.getByRole('tab', { name: 'x86_64' })).toHaveAttribute('aria-selected', 'true')
  await expect(frame.locator('body')).not.toHaveAttribute('data-slice-page', /./)
  await sw.getByRole('tab', { name: 'arm64' }).click()
  await expect(frame.locator('body')).toHaveAttribute('data-slice-page', '1')
  await expect(sw.getByRole('tab', { name: 'arm64' })).toHaveAttribute('aria-selected', 'true')
  await frame.getByRole('tab', { name: 'Body' }).click()
  await frame.getByRole('group', { name: 'view' }).getByRole('button', { name: 'Disassembly' }).click()
  await expect(frame.locator('.r-walk[data-slice="1"]')).toContainText('member 1 starts at 0xc000')
  await expect(frame.locator('.r-walk[data-slice="1"] table.r-listing')).toContainText('ret')
  expect(pages).toEqual(['', '?slice=1'])
  expect(problems).toEqual([])
})


