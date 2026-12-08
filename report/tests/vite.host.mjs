// Builds host.tsx (a test host around the viewer) into one script for the browser tests: `harness.ts` runs it.
import { fileURLToPath } from 'node:url'

const here = (p) => fileURLToPath(new URL(p, import.meta.url))

export default {
  root: here('.'),
  logLevel: 'warn',
  define: { 'process.env.NODE_ENV': '"development"' },
  build: {
    outDir: here('../../node_modules/.cache/prosector-test-host'), // in this checkout: two checkouts never share it
    emptyOutDir: true,
    target: 'es2022',
    minify: false,
    lib: { entry: here('host.tsx'), formats: ['iife'], name: 'prosectorHost', fileName: () => 'host.js', cssFileName: 'host' },
  },
}
