/// <reference types="vitest/config" />
import path from 'node:path'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

// monaco-editor vendors its own pinned DOMPurify copy
// (esm/vs/base/browser/dompurify/dompurify.js), so an npm `overrides` entry alone does not
// change what ships. Redirect that import to the (overridden, >=3.5.0) npm package. SUPPLY-3.
const monacoDompurify = {
  name: 'tailvault:monaco-dompurify',
  enforce: 'pre' as const,
  async resolveId(this: any, source: string, importer?: string) {
    if (source === './dompurify/dompurify.js' && importer?.includes('monaco-editor/esm/vs/base/browser/')) {
      return this.resolve('dompurify', importer, { skipSelf: true })
    }
    return null
  },
}

// The Go server serves the build under /ui/* via go:embed (internal/ui/dist).
export default defineConfig({
  base: '/ui/',
  plugins: [monacoDompurify, react(), tailwindcss()],
  resolve: { alias: { '@': path.resolve(__dirname, 'src') } },
  build: {
    outDir: '../internal/ui/dist',
    emptyOutDir: true,
  },
  server: { proxy: { '/v1': `http://127.0.0.1:${process.env.PORT ?? 8787}` }, fs: { allow: ['..'] } },
  test: { environment: 'jsdom', include: ['src/**/*.test.{ts,tsx}'] },
})
