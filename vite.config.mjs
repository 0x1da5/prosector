// Builds the report page's script (report/main.tsx, with the viewer and React) into one file, plus its CSS, for the
// Python package to inline into `prosector report` pages: src/prosector/_bundle/report.{js,css} (not committed).
// Run `npm run build` here.
import { fileURLToPath } from 'node:url'

const here = (p) => fileURLToPath(new URL(p, import.meta.url))

export default {
  root: here('report'),
  logLevel: 'warn',
  define: { 'process.env.NODE_ENV': '"production"' },
  build: {
    outDir: here('src/prosector/_bundle'),
    emptyOutDir: true,
    target: 'es2022',
    lib: { entry: here('report/main.tsx'), formats: ['iife'], name: 'prosectorReport', fileName: () => 'report.js', cssFileName: 'report' },
  },
}
