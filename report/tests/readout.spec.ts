import { expect, test } from '@playwright/test'
import { exampleModel } from '../../viewer/example'
import { hostileModel } from '../../viewer/hostileModel'
import { openMap } from './harness'

// The readout sticks to the bottom of the window. Hovering a band near the bottom fills it, and it may slide over the
// pointer: the hover must stay, or the readout empties, unsticks, uncovers the band and fills again, over and over.
for (const [name, model, height] of [
  ['the crafted model', hostileModel(), 500],
  ['the example model', exampleModel, 250],
] as const) {
  test(`the readout does not flicker under a resting pointer (${name})`, async ({ page }) => {
    await page.setViewportSize({ width: 1280, height })
    await openMap(page, model)
    const svg = (await page.locator('[data-testid="layout-map"] svg.lm-svg').boundingBox())!
    const y = Math.min(height - 5, svg.y + svg.height - 5)
    const x = await page.evaluate((yy) => {
      for (let xx = 10; xx < 1280; xx += 10) if (document.elementFromPoint(xx, yy)?.closest('[data-hit]')) return xx
      return -1
    }, y)
    expect(x).toBeGreaterThan(0)
    await page.evaluate(() => {
      const w = window as unknown as { flips: number }
      w.flips = 0
      new MutationObserver(() => w.flips++).observe(document.querySelector('.lm-readout')!, { childList: true, subtree: true, characterData: true })
    })
    await page.mouse.move(x, y - 3)
    await page.mouse.move(x, y)
    await page.waitForTimeout(1500)
    const flips = await page.evaluate(() => (window as unknown as { flips: number }).flips)
    expect(flips).toBeLessThanOrEqual(2)
    await expect(page.locator('.lm-readout')).not.toBeEmpty()
  })
}
