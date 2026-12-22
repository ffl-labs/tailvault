import { expect, test, type Locator, type Page } from '@playwright/test'
import { measureOverflow, resetMock, seedRich } from './helpers'

// Mobile layout: with seeded data (wide tables, long targets, an access request, many audit rows) no route
// overflows sideways (measured with the clip safety net off, see measureOverflow), the stacked tables carry
// labels, the nav drawer behaves, controls are 44px tall and dialogs stay inside the viewport.
// TV_SHOTS=<dir> also saves a screenshot of every route.
const ROUTES = ['/ui/', '/ui/approvals', '/ui/agents', '/ui/services', '/ui/secrets', '/ui/policy', '/ui/audit', '/ui/settings']

const signIn = seedRich
const hscroll = (page: Page) => page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, inner: window.innerWidth }))

for (const width of [320, 375, 390, 430, 768, 1024]) {
  test(`seeded routes fit the viewport at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 })
    await signIn(page)
    for (const route of ROUTES) {
      await page.goto(route)
      await page.waitForLoadState('networkidle')
      const m = await measureOverflow(page)
      expect(m.scroll, `${route} scrollWidth`).toBeLessThanOrEqual(m.inner)
      expect(m.offenders, `${route} elements outside the viewport`).toEqual([])
    }
  })
}

/** True when no word of any button label is split across lines (a Range over each word has one client rect). */
async function brokenButtonWords(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const bad: string[] = []
    for (const b of document.querySelectorAll('button, [role=button], [role=tab], summary, a.inline-flex')) {
      const w = document.createTreeWalker(b, NodeFilter.SHOW_TEXT)
      for (let n = w.nextNode(); n; n = w.nextNode()) {
        const text = n.textContent ?? ''
        for (const m of text.matchAll(/[^\s\-–—/]+/g)) {
          const r = document.createRange()
          r.setStart(n, m.index!)
          r.setEnd(n, m.index! + m[0].length)
          if (new Set([...r.getClientRects()].map((c) => Math.round(c.top))).size > 1) bad.push(`${m[0]} in "${(b.textContent ?? '').trim()}"`)
        }
      }
    }
    return bad
  })
}

test('approval buttons keep their words whole at 320px', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 568 })
  await signIn(page)
  await page.goto('/ui/approvals')
  await expect(page.getByRole('button', { name: 'Approve once' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Approve 15m' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Approve activation' })).toBeVisible()
  expect(await brokenButtonWords(page)).toEqual([])
  for (const name of ['Approve once', 'Approve 15m', 'Approve activation', 'Deny']) {
    const b = (await page.getByRole('button', { name }).first().boundingBox())!
    expect(b.x, name).toBeGreaterThanOrEqual(0)
    expect(b.x + b.width, name).toBeLessThanOrEqual(320)
    expect(b.height, name).toBeGreaterThanOrEqual(44)
  }
})

test('no button, tab or link label breaks mid-word on any route at 320px', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 568 })
  await signIn(page)
  for (const route of ROUTES) {
    await page.goto(route)
    await page.waitForLoadState('networkidle')
    expect(await brokenButtonWords(page), route).toEqual([])
  }
})

test('stacked tables: cells carry labels and headers stay available to screen readers', async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 })
  await signIn(page)
  for (const route of ['/ui/', '/ui/agents', '/ui/audit', '/ui/policy']) {
    await page.goto(route)
    await page.waitForLoadState('networkidle')
    const tables = page.locator('table.tv-stack')
    if ((await tables.count()) === 0) continue
    const bad = await tables.first().evaluate((t) => [...t.querySelectorAll('tbody td:not([colspan])')].filter((td) => !td.hasAttribute('data-label')).length)
    // Only the (label-less) actions cell may be unlabelled on policy.
    if (route !== '/ui/policy') expect(bad, route).toBe(0)
    expect(await tables.first().locator('thead th').count()).toBeGreaterThan(0)
    expect(await tables.first().evaluate((t) => getComputedStyle(t).display)).toBe('block')
  }
})

test('mobile nav: opens as a modal drawer, locks scroll, closes on navigation and Escape', async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 667 })
  await signIn(page)
  await page.goto('/ui/')
  await expect(page.getByRole('navigation', { name: 'Main' })).toBeHidden()
  const menu = page.getByRole('button', { name: 'Open menu' })
  const box = await menu.boundingBox()
  expect(box!.width).toBeGreaterThanOrEqual(44)
  expect(box!.height).toBeGreaterThanOrEqual(44)

  await menu.click()
  const drawer = page.getByRole('dialog', { name: 'Tailvault' })
  await expect(drawer).toBeVisible()
  expect(await page.evaluate(() => getComputedStyle(document.body).overflow)).toBe('hidden')
  expect((await hscroll(page)).scroll).toBe(375)
  const links = drawer.getByRole('navigation', { name: 'Mobile' }).getByRole('link')
  await expect(links).toHaveText(['Pulse', 'Approvals', 'Agents', 'Services', 'Secrets', 'Policy', 'Audit', 'Settings'])
  for (const l of await links.all()) expect((await l.boundingBox())!.height).toBeGreaterThanOrEqual(44)
  await expect(drawer.getByRole('link', { name: 'Pulse' })).toHaveAttribute('aria-current', 'page')

  await page.keyboard.press('Escape')
  await expect(drawer).toBeHidden()
  await expect(menu).toBeFocused()

  await menu.click()
  await drawer.getByRole('link', { name: 'Audit' }).click()
  await expect(page).toHaveURL(/\/ui\/audit$/)
  await expect(drawer).toBeHidden()
  expect(await page.evaluate(() => getComputedStyle(document.body).overflow)).not.toBe('hidden')
})

test('mobile nav closes when the viewport grows to the desktop layout', async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 667 })
  await signIn(page)
  await page.goto('/ui/')
  await page.getByRole('button', { name: 'Open menu' }).click()
  await expect(page.getByRole('dialog', { name: 'Tailvault' })).toBeVisible()
  await page.setViewportSize({ width: 1024, height: 700 })
  await expect(page.getByRole('dialog', { name: 'Tailvault' })).toBeHidden()
  await expect(page.getByRole('navigation', { name: 'Main' })).toBeVisible()
})

test('header controls are at least 44px on phones', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 568 })
  await signIn(page)
  await page.goto('/ui/')
  for (const name of ['Open menu', 'Search or jump to', /theme/, 'Sign out']) {
    const b = (await page.getByRole('button', { name }).first().boundingBox())!
    expect(b.width, String(name)).toBeGreaterThanOrEqual(44)
    expect(b.height, String(name)).toBeGreaterThanOrEqual(44)
  }
  expect((await hscroll(page)).scroll).toBe(320)
})

test('Update policy dialog is a sheet that keeps Save reachable on a short phone', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 568 })
  await signIn(page)
  await page.goto('/ui/policy')
  await page.waitForLoadState('networkidle')
  const update = page.getByRole('button', { name: /update policy/i }).first()
  if (!(await update.count())) test.skip(true, 'mock policy has no update action')
  await update.click()
  const dlg = page.getByRole('dialog', { name: 'Update policy' })
  await expect(dlg).toBeVisible()
  const r = (await dlg.boundingBox())!
  expect(r.y + r.height).toBeLessThanOrEqual(568)
  expect(r.x).toBeGreaterThanOrEqual(0)
  expect(r.x + r.width).toBeLessThanOrEqual(320)
  await expect(dlg.getByRole('button', { name: 'Save' })).toBeInViewport()
})

const TAP_TARGETS: { route: string; name: string; find: (p: Page) => Locator }[] = [
  { route: '/ui/agents', name: 'agent name button', find: (p) => p.getByRole('button', { name: 'builder-1' }) },
  { route: '/ui/agents', name: 'access request badge', find: (p) => p.getByTestId('agent-request-badge').first() },
  { route: '/ui/', name: 'Open inbox link', find: (p) => p.getByRole('link', { name: 'Open inbox' }) },
  { route: '/ui/policy', name: 'Policy tabs (Profiles)', find: (p) => p.getByRole('tab').first() },
  { route: '/ui/policy', name: 'Policy tabs (Services)', find: (p) => p.getByRole('tab').nth(1) },
  { route: '/ui/policy', name: 'Policy tabs (Advanced)', find: (p) => p.getByRole('tab').nth(2) },
  { route: '/ui/policy', name: 'Tailscale grant summary', find: (p) => p.getByTestId('tailscale-grant').locator('summary').first() },
  { route: '/ui/secrets', name: 'Search secrets input', find: (p) => p.getByRole('searchbox', { name: 'Search secrets' }) },
  { route: '/ui/services', name: 'Manage in Policy link', find: (p) => p.getByRole('link', { name: /Manage github in Policy/ }) },
]

const MORE_TAP_TARGETS: typeof TAP_TARGETS = [
  { route: '/ui/secrets', name: 'Sort secrets select', find: (p) => p.getByLabel('Sort secrets') },
  { route: '/ui/secrets', name: 'Group by select', find: (p) => p.getByLabel('Group by') },
  { route: '/ui/secrets', name: 'Collapse all', find: (p) => p.getByRole('button', { name: /collapse all/i }) },
  { route: '/ui/secrets', name: 'Expand all', find: (p) => p.getByRole('button', { name: /expand all/i }) },
  { route: '/ui/secrets', name: 'first tree row', find: (p) => p.getByRole('treeitem').first() },
  { route: '/ui/agents', name: 'enrolment radio label (attach)', find: (p) => p.locator('label', { hasText: 'Share the profile' }) },
  { route: '/ui/agents', name: 'enrolment radio label (copy)', find: (p) => p.locator('label', { hasText: 'Own copy' }) },
]
TAP_TARGETS.push(...MORE_TAP_TARGETS)

// Phone mode = narrow OR short (same as the `max-shell:` variant): portrait phones and landscape phones.
for (const [width, height] of [[320, 800], [375, 800], [844, 390], [932, 430]]) {
  test(`interactive controls are at least 44px tall at ${width}x${height}`, async ({ page }) => {
    await page.setViewportSize({ width, height })
    await signIn(page)
    for (const t of TAP_TARGETS) {
      await page.goto(t.route)
      await page.waitForLoadState('networkidle')
      const el = t.find(page)
      await expect(el, t.name).toBeVisible()
      const b = (await el.boundingBox())!
      expect(b.height, `${t.name} height`).toBeGreaterThanOrEqual(43.5)
    }
  })
}

/** True when every point of the 44x44 box centred on the element hits the element (or a child): its tap area. */
async function tapAreaHits(el: Locator): Promise<boolean> {
  return el.evaluate((node) => {
    const r = node.getBoundingClientRect()
    const cx = r.left + r.width / 2
    const cy = r.top + r.height / 2
    return [[-21, -21], [21, -21], [-21, 21], [21, 21], [0, 0]].every(([dx, dy]) => {
      const hit = document.elementFromPoint(cx + dx, cy + dy)
      return !!hit && node.contains(hit)
    })
  })
}

// The folder "+" is visually 20px; its ::after tap area must be 44px whenever the shell is in phone mode
// (narrow or short), and the signed-out auth screens' links and theme toggle must be 44px tall too.
for (const [width, height] of [[375, 800], [844, 390], [932, 430]]) {
  test(`folder + buttons have a 44px tap area at ${width}x${height}`, async ({ page }) => {
    await page.setViewportSize({ width, height })
    await signIn(page)
    await page.goto('/ui/secrets')
    await page.waitForLoadState('networkidle')
    const plus = page.getByRole('button', { name: /^Create secret in / })
    expect(await plus.count()).toBeGreaterThan(0)
    const first = plus.first()
    await first.scrollIntoViewIfNeeded()
    expect(await tapAreaHits(first)).toBe(true)
  })

  test(`auth screens: links and theme toggle are 44px tall at ${width}x${height}`, async ({ page }) => {
    await page.setViewportSize({ width, height })
    await resetMock(page)
    let checked = 0
    for (const route of ['/ui/login', '/ui/register', '/ui/recover']) {
      await page.goto(route)
      await page.waitForLoadState('networkidle')
      const els = page.locator('main a, main button, a, button').filter({ hasText: /\S/ })
      for (const e of await els.all()) {
        if (!(await e.isVisible())) continue
        const name = (await e.innerText()).trim().slice(0, 30)
        const b = (await e.boundingBox())!
        expect(b.height, `${route} "${name}"`).toBeGreaterThanOrEqual(43.5)
        checked++
      }
    }
    expect(checked).toBeGreaterThan(4)
  })
}

// Landscape phones are wider than md but far too short for a sticky desktop sidebar.
for (const [width, height] of [[844, 390], [932, 430], [667, 375]]) {
  test(`landscape phone ${width}x${height} gets the menu drawer, uniform 44px header controls and no overflow`, async ({ page }) => {
    await page.setViewportSize({ width, height })
    await signIn(page)
    await page.goto('/ui/')
    await page.waitForLoadState('networkidle')
    await expect(page.getByRole('navigation', { name: 'Main' })).toBeHidden()
    await expect(page.getByRole('button', { name: 'Open menu' })).toBeVisible()
    for (const name of ['Open menu', 'Search or jump to', /theme/, 'Sign out']) {
      const b = (await page.getByRole('button', { name }).first().boundingBox())!
      expect(b.height, String(name)).toBeGreaterThanOrEqual(44)
      expect(b.width, `${String(name)} is icon-only`).toBeLessThan(60)
    }
    const m = await measureOverflow(page)
    expect(m.offenders).toEqual([])
    await page.keyboard.press('Control+k')
    const rows = page.getByRole('dialog', { name: 'Command palette' }).getByRole('option')
    await expect(rows.first()).toBeVisible()
    for (const r of await rows.all()) expect((await r.boundingBox())!.height).toBeGreaterThanOrEqual(43.5)
  })
}

test('a tablet-sized landscape viewport (1024x768) keeps the desktop sidebar', async ({ page }) => {
  await page.setViewportSize({ width: 1024, height: 768 })
  await signIn(page)
  await page.goto('/ui/')
  await expect(page.getByRole('navigation', { name: 'Main' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Open menu' })).toBeHidden()
})

test('desktop page titles stay 20px', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 })
  await signIn(page)
  await page.goto('/ui/audit')
  expect(await page.getByRole('heading', { level: 1 }).evaluate((h) => getComputedStyle(h).fontSize)).toBe('20px')
})

test('200% text zoom keeps every header control inside the viewport', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 568 })
  await signIn(page)
  await page.goto('/ui/')
  await page.waitForLoadState('networkidle')
  await page.evaluate(() => (document.documentElement.style.fontSize = '32px'))
  const names = ['Open menu', 'Search or jump to', /theme/, 'Sign out']
  for (const name of names) {
    const b = (await page.getByRole('button', { name }).first().boundingBox())!
    expect(b.width, String(name)).toBeGreaterThanOrEqual(44)
    expect(b.x, String(name)).toBeGreaterThanOrEqual(0)
    expect(b.x + b.width, String(name)).toBeLessThanOrEqual(320)
  }
  expect((await measureOverflow(page)).offenders).toEqual([])
})

test('an open modal also stops overscroll on the page behind it (iOS rubber-banding)', async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 667 })
  await signIn(page)
  await page.goto('/ui/')
  const overscroll = () => page.evaluate(() => [document.documentElement, document.body].map((e) => getComputedStyle(e).overscrollBehaviorY))
  expect(await overscroll()).toEqual(['auto', 'auto'])
  await page.getByRole('button', { name: 'Open menu' }).click()
  await expect(page.getByRole('dialog', { name: 'Tailvault' })).toBeVisible()
  expect(await overscroll()).toEqual(['none', 'none'])
  await page.keyboard.press('Escape')
  await expect.poll(overscroll).toEqual(['auto', 'auto'])
})

test('the menu drawer opens from the inline-start edge (RTL)', async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 667 })
  await signIn(page)
  await page.goto('/ui/')
  await page.evaluate(() => (document.documentElement.dir = 'rtl'))
  await page.getByRole('button', { name: 'Open menu' }).click()
  const b = (await page.getByRole('dialog', { name: 'Tailvault' }).boundingBox())!
  expect(b.x + b.width).toBeCloseTo(375, 0)
})

/** Words of table cells and badges that are split across lines (a Range over each word has several line boxes). */
async function brokenTableWords(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const bad: string[] = []
    for (const el of document.querySelectorAll('th, td, span[class*="rounded"]')) {
      if (el.getClientRects().length === 0) continue
      const w = document.createTreeWalker(el, NodeFilter.SHOW_TEXT)
      for (let n = w.nextNode(); n; n = w.nextNode()) {
        // Mono tokens (ids, paths, rule names) are included: they may break only at / - . (never mid-word).
        const text = n.textContent ?? ''
        for (const m of text.matchAll(/[^\s\-–—/.]+/g)) {
          const r = document.createRange()
          r.setStart(n, m.index!)
          r.setEnd(n, m.index! + m[0].length)
          if (new Set([...r.getClientRects()].map((c) => Math.round(c.top))).size > 1) bad.push(`${m[0]} in <${el.tagName.toLowerCase()}> "${(el.textContent ?? '').trim().slice(0, 30)}"`)
        }
      }
    }
    return bad
  })
}

// Tablet and desktop tables keep every word whole: a table wider than its column scrolls inside its
// overflow-x-auto wrapper instead of squeezing columns until words break (`overflow-wrap: anywhere` on td/th).
for (const [width, height] of [[768, 1024], [1024, 800], [1280, 800]]) {
  test(`table headers, cells and badges keep their words whole at ${width}x${height}`, async ({ page }) => {
    await page.setViewportSize({ width, height })
    await signIn(page)
    for (const route of ROUTES) {
      await page.goto(route)
      await page.waitForLoadState('networkidle')
      expect(await brokenTableWords(page), route).toEqual([])
    }
  })
}

// Where the shell applies, a Policy row's YAML / Edit / Delete stay on one line (wrapping is for max-shell only).
for (const [width, height] of [[768, 1024], [1024, 800], [1280, 800]]) {
  test(`policy row actions stay on one line on both tabs at ${width}x${height}`, async ({ page }) => {
    await page.setViewportSize({ width, height })
    await signIn(page)
    await page.goto('/ui/policy')
    await page.waitForLoadState('networkidle')
    for (const tab of ['Profiles', 'Services']) {
      await page.getByRole('tab', { name: tab }).click()
      const rows = page.getByRole('tabpanel', { name: tab }).locator('tbody tr')
      await expect(rows.first()).toBeVisible()
      const tops = await rows.evaluateAll((trs) =>
        trs.map((tr) => [...new Set([...tr.querySelectorAll('button')].filter((b) => /^(YAML|Edit|Delete)/.test(b.getAttribute('aria-label') ?? '')).map((b) => Math.round(b.getBoundingClientRect().top)))]),
      )
      expect(tops.length, tab).toBeGreaterThan(0)
      for (const t of tops) expect(t.length, `${tab} row action lines`).toBeLessThanOrEqual(1)
      expect(tops.some((t) => t.length === 1), tab).toBe(true)
    }
  })
}

// iOS zooms on focus into any text control under 16px; this must hold whenever the shell is in phone mode,
// including landscape phones that are wider than md.
for (const [width, height] of [[375, 800], [844, 390], [932, 430]]) {
  test(`form controls are at least 16px at ${width}x${height}`, async ({ page }) => {
    await page.setViewportSize({ width, height })
    await signIn(page)
    const small = () =>
      page.evaluate(() =>
        [...document.querySelectorAll('input, select, textarea')]
          .filter((e) => !['checkbox', 'radio', 'hidden', 'file'].includes((e as HTMLInputElement).type) && e.getClientRects().length > 0)
          .map((e) => ({ e, px: parseFloat(getComputedStyle(e).fontSize) }))
          .filter((x) => x.px < 16)
          .map((x) => `${x.e.tagName.toLowerCase()}[${x.e.getAttribute('aria-label') ?? x.e.getAttribute('name') ?? x.e.id}] ${x.px}px`),
      )
    for (const route of ROUTES) {
      await page.goto(route)
      await page.waitForLoadState('networkidle')
      expect(await small(), route).toEqual([])
    }
    await page.keyboard.press('Control+k')
    await expect(page.getByRole('dialog', { name: 'Command palette' })).toBeVisible()
    expect(await small(), 'command palette').toEqual([])
  })
}

test('screenshots of every route', async ({ page }) => {
  const dir = process.env.TV_SHOTS
  test.skip(!dir, 'set TV_SHOTS=<dir> to save screenshots')
  await page.setViewportSize({ width: 375, height: 800 })
  await signIn(page)
  for (const route of ROUTES) {
    await page.goto(route)
    await page.waitForLoadState('networkidle')
    await page.screenshot({ path: `${dir}/${route.replace('/ui', '').replace(/\//g, '') || 'pulse'}-375.png`, fullPage: true })
  }
})
