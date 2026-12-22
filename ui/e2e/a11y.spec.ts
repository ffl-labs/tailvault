import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { chromium, expect, test } from '@playwright/test'
import lighthouse from 'lighthouse'
import { resetMock } from './helpers'

// Lighthouse accessibility score must be >= 95 on the auth screens and two app
// screens, in both themes.
const CDP_PORT = Number(process.env.CDP_PORT ?? 9333) // Chrome debugging port for Lighthouse; set it too when running concurrently
const PORT = Number(process.env.PORT ?? 8787) // the mock server's port (see playwright.config.ts)
const base = `http://localhost:${PORT}`
const pages = [
  { name: 'login', path: '/ui/login', auth: false },
  { name: 'register', path: '/ui/register', auth: false },
  { name: 'pulse', path: '/ui/', auth: true },
  { name: 'settings', path: '/ui/settings', auth: true },
  // ~300 secrets with `prod` and `prod/web` expanded through localStorage (Lighthouse navigation mode reloads the page).
  { name: 'secrets', path: '/ui/secrets', auth: true, large: true },
]

for (const theme of ['dark', 'light'] as const) {
  for (const p of pages) {
    test(`lighthouse a11y >= 95: ${p.name} (${theme})`, async ({ page }) => {
      test.setTimeout(120_000)
      await resetMock(page)
      // A persistent context is the browser's default context, which is where
      // Lighthouse opens its tab, so the cookie and theme preference apply to it.
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-lh-'))
      const ctx = await chromium.launchPersistentContext(dir, { args: [`--remote-debugging-port=${CDP_PORT}`] })
      try {
        if (p.auth) {
          const r = await ctx.request.post(base + '/__session')
          if (!r.ok()) throw new Error('mock session failed')
        }
        await ctx.addInitScript((t) => localStorage.setItem('tv-theme', t), theme)
        if (p.large) {
          const s = await ctx.request.post(base + '/__seed/large-secrets')
          if (!s.ok()) throw new Error('large secrets seed failed')
          await ctx.addInitScript(() =>
            localStorage.setItem('tailvault.secrets.tree.v1', JSON.stringify({ expanded: ['prod', 'prod/web'], collapsed: [], sort: 'name', group: 'folders' })),
          )
        }
        const tab = ctx.pages()[0] ?? (await ctx.newPage())
        await tab.goto(base + p.path)
        await tab.waitForLoadState('networkidle')
        await expect(tab.locator('html')).toHaveClass(theme === 'dark' ? /dark/ : /^(?!.*dark)/)
        const result = await lighthouse(
          base + p.path,
          { port: CDP_PORT, onlyCategories: ['accessibility'], output: 'json', logLevel: 'error', disableStorageReset: true },
          undefined,
        )
        const score = (result?.lhr.categories.accessibility.score ?? 0) * 100
        const failed = Object.values(result?.lhr.audits ?? {})
          .filter((a) => a.score === 0)
          .map((a) => a.id)
        const bad = (result?.lhr.audits['label-content-name-mismatch']?.details as any)?.items?.map((i: any) => i.node?.snippet)
        if (bad?.length) console.log(bad)
        console.log(`${p.name}/${theme}: a11y=${score} failed=${failed.join(',') || 'none'}`)
        // Not bounced to /login (which would make the auth'd page score meaningless).
        expect(new URL(result!.lhr.finalDisplayedUrl).pathname).toBe(p.path)
        expect(score).toBeGreaterThanOrEqual(95)
      } finally {
        await ctx.close()
        fs.rmSync(dir, { recursive: true, force: true })
      }
    })
  }
}
