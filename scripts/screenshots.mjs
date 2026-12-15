// Makes the README's pictures (assets/*.png) from the site's demo report: node scripts/screenshots.mjs <site dir>.
// Run scripts/site.sh <site dir> first. Light theme, 1366 px wide; the page must log no error.
import { chromium } from 'playwright'
import { fileURLToPath } from 'node:url'

const site = process.argv[2]
if (!site) throw new Error('usage: node scripts/screenshots.mjs <site dir>')
const assets = fileURLToPath(new URL('../assets/', import.meta.url))
const browser = await chromium.launch()
const page = await browser.newPage({ viewport: { width: 1366, height: 1100 }, colorScheme: 'light' })
const errors = []
page.on('pageerror', (e) => errors.push(String(e)))
page.on('console', (m) => m.type() === 'error' && errors.push(m.text()))
await page.goto(`file://${site}/demo.html`)
await page.waitForTimeout(500)
await page.getByRole('row', { name: /\.text/ }).first().click()
await page.evaluate(() => window.scrollTo(0, 0))
await page.waitForTimeout(400)
await page.screenshot({ path: `${assets}anatomy.png` })
await page.getByRole('tab', { name: 'Body' }).click()
await page.waitForTimeout(400)
await page.screenshot({ path: `${assets}body.png` })
await browser.close()
if (errors.length) throw new Error(`the page logged errors: ${errors.join('; ')}`)
