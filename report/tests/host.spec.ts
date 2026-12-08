import { expect, test } from '@playwright/test'
import { exampleModel } from '../../viewer/example'
import { band, openHost } from './harness'

// The viewer inside a host written the ordinary React way (host.tsx): inline callbacks, a new highlights list each render.

test('inline onKey and onSelect callbacks settle: no update loop, the key and the selection arrive', async ({ page }) => {
  const errors = await openHost(page, exampleModel, [{ region: 'shdr:1', label: 'L', title: 'T' }])
  await expect(page.getByTestId('host-key')).toHaveText('{"grouped":false,"inferred":true}')
  const renders = await page.evaluate(() => (window as unknown as { hostRenders: number }).hostRenders)
  expect(renders).toBeLessThanOrEqual(3)
  await band(page, 'shdr:2').click()
  await expect(band(page, 'shdr:2')).toHaveAttribute('aria-pressed', 'true')
  expect(errors).toEqual([])
})
