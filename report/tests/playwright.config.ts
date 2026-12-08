import { join } from 'node:path'
import { defineConfig } from '@playwright/test'

// Browser tests of the layout map viewer on the harness page (harness.ts): the built report script (../../src/prosector/
// _bundle, `npm run build` first) mounted on fixture models. No server, no network: the page is set from a string.
export default defineConfig({
  testDir: '.',
  testMatch: '*.spec.ts',
  outputDir: join(__dirname, '..', '..', 'node_modules', '.cache', 'prosector-report-browser'),
  workers: 1,
  use: { browserName: 'chromium' },
})
