// Builds host.tsx (a test host around the viewer) into one script for the browser tests: `harness.ts` runs it.
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = (p) => fileURLToPath(new URL(p, import.meta.url))

export default {
  root: here('.'),
  logLevel: 'warn',
  define: { 'process.env.NODE_ENV': '"development"' },
  build: {
    outDir: join(tmpdir(), 'prosector-test-host'),
    emptyOutDir: true,
    target: 'es2022',
    minify: false,
    lib: { entry: here('host.tsx'), formats: ['iife'], name: 'prosectorHost', fileName: () => 'host.js', cssFileName: 'host' },
  },
}
