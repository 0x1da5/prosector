import { join } from 'node:path'
import { defineConfig } from '@playwright/test'

// Node-only unit tests of the viewer's pure helpers (scale.ts, model.ts, example.ts, kit/, views/). Uses Playwright's runner
// only as a test runner: no browser, no web server. The component's browser tests are in report/tests (the harness page).
export default defineConfig({
  testDir: '.',
  testMatch: ['*.spec.ts', 'kit/*.spec.ts', 'views/*.spec.ts'],
  outputDir: join(__dirname, '..', '..', 'node_modules', '.cache', 'inspector-unit'),
  workers: 1,
})
