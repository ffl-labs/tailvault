import { expect, test } from '@playwright/test'
import { measureOverflow, resetMock, seedRich } from './helpers'

// Every route must fit the viewport: no sideways scroll or wobble on phones. The measurement switches off
// the `overflow-x: clip` safety net in index.css first (see measureOverflow), so a wide child fails here
// instead of being silently clipped.
const WIDTHS = [320, 375, 390, 430]
const ROUTES = ['/ui/', '/ui/approvals', '/ui/agents', '/ui/services', '/ui/secrets', '/ui/policy', '/ui/audit', '/ui/settings']
const AUTH_ROUTES = ['/ui/login', '/ui/register', '/ui/recover']

for (const width of WIDTHS) {
  test(`no horizontal overflow at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 })
    await seedRich(page)
    for (const route of ROUTES) {
      await page.goto(route)
      await page.waitForLoadState('networkidle')
      const m = await measureOverflow(page)
      expect(m.scroll, `${route} scrollWidth`).toBeLessThanOrEqual(m.inner)
      expect(m.offenders, `${route} elements outside the viewport`).toEqual([])
    }
  })

  test(`auth screens do not overflow at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 })
    await resetMock(page)
    for (const route of AUTH_ROUTES) {
      await page.goto(route)
      await page.waitForLoadState('networkidle')
      const m = await measureOverflow(page)
      expect(m.scroll, `${route} scrollWidth`).toBeLessThanOrEqual(m.inner)
      expect(m.offenders, `${route} elements outside the viewport`).toEqual([])
    }
  })
}
