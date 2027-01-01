import { expect, test, type Page } from '@playwright/test'
import { resetMock, seedLargeSecrets } from './helpers'

async function signIn(page: Page, { large = false } = {}) {
  await resetMock(page)
  if (!(await page.request.post('/__session')).ok()) throw new Error('mock session failed')
  if ((await page.request.post('/__seed')).status() !== 204) throw new Error('seed failed')
  if (large) await seedLargeSecrets(page)
}

// Returns the elements that stick out past the viewport (empty when the page fits). The app nav and scroll containers are exempt.
const overflowing = (page: Page) =>
  page.evaluate(() => {
    const out: string[] = document.documentElement.scrollWidth > window.innerWidth ? ['page scrolls sideways'] : []
    for (const e of document.querySelectorAll('body *')) {
      const r = e.getBoundingClientRect().right
      if (r > window.innerWidth + 1 && !e.closest('nav, .overflow-x-auto, .overflow-hidden')) out.push(`${e.tagName}.${String(e.className).slice(0, 60)} ${Math.round(r)}`)
    }
    return out.slice(0, 5)
  })
// Screenshots for review: only when TV_SHOTS names a directory.
const shot = async (page: Page, name: string) => {
  const dir = process.env.TV_SHOTS
  if (dir) await page.screenshot({ path: `${dir}/${name}.png`, fullPage: true })
}

test('secret: "Who can use this" shows tiers, agents, via popover and who has no access', async ({ page }) => {
  await signIn(page)
  await page.goto('/ui/secrets')
  await page.getByRole('treeitem', { name: /pat-acme/ }).click()
  const who = page.getByTestId('who-can-use')
  await expect(who.getByRole('heading', { name: 'Who can use this' })).toBeVisible()

  const ccb = who.getByTestId('who-claude-code-builder')
  await expect(ccb.getByTestId('tier-ask')).toHaveText('Ask me each time')
  await expect(ccb).toContainText('2 agents: builder-1, builder-2')
  const ci = who.getByTestId('who-ci-runner')
  await expect(ci.getByTestId('tier-immediate')).toHaveText('Immediately')
  await expect(ci).toContainText('no agents bound')
  await expect(who.getByTestId('protected-badge')).toBeVisible()
  await expect(who.getByTestId('no-access')).toHaveText('Nobody else. 1 other profile (reporting) has no access.')

  // via popover names the profile and the entry
  await ccb.getByRole('button', { name: /via github\/pat-acme/ }).click()
  await expect(page.getByTestId('via-panel')).toContainText('Profile claude-code-builder lists github/pat-acme under secrets.use.approve_operator_paths')
  await page.keyboard.press('Escape')
  await expect(page.getByTestId('via-panel')).toHaveCount(0)

  // the only edit entry in this section is the grant dialog (C5); nothing here edits in place
  await expect(who.getByRole('button', { name: 'Give access' })).toBeVisible()
  await expect(who.getByRole('button', { name: /change/i })).toHaveCount(0)
  // the rest of the detail card is still there, after the new section
  await expect(page.getByText('Services that reference this secret')).toBeVisible()
  await shot(page, `secret-${page.viewportSize()?.width ?? 0}`)
})

test('secret: an agent-written secret is shown as agent-written', async ({ page }) => {
  await signIn(page)
  await page.goto('/ui/secrets')
  await page.getByRole('treeitem', { name: /db-password/ }).click()
  await expect(page.getByTestId('who-claude-code-builder').getByTestId('tier-agent_written')).toHaveText('Agent-written')
})

test('folder: count summary per profile, expands to per-secret rows, subfolders listed', async ({ page }) => {
  await signIn(page, { large: true })
  await page.goto('/ui/secrets')
  await page.getByRole('treeitem', { name: 'prod, 96 secrets' }).locator('> div').click()
  await expect(page.getByRole('treeitem', { name: 'prod, 96 secrets' })).toHaveAttribute('aria-selected', 'true')
  const who = page.getByTestId('who-can-use')
  await expect(page.getByRole('heading', { name: 'prod/' })).toBeVisible()
  await expect(who).toContainText('Subfolders are not covered: cache, db, queue, web')
  // a whole top-level folder cannot be granted (the server refuses it), so the button is not offered
  await expect(who.getByRole('button', { name: 'Give access' })).toHaveCount(0)
  await expect(who.getByTestId('nobody')).toBeVisible() // prod/* covers nothing directly

  await page.getByRole('treeitem', { name: 'web, 24 secrets' }).first().locator('> div').click()
  const ccb = who.getByTestId('who-claude-code-builder')
  await expect(ccb).toContainText('24 of 24 immediately')
  await expect(ccb.getByText('prod/web/key-3')).toBeHidden() // collapsed
  await ccb.locator('summary').click()
  await expect(ccb.getByText('prod/web/key-3')).toBeVisible()
  await expect(who.getByTestId('no-access')).toContainText('ci-runner, reporting')

  await page.getByRole('treeitem', { name: 'cache, 24 secrets' }).first().locator('> div').click()
  await expect(who.getByTestId('who-claude-code-builder')).toContainText('24 of 24 ask')
  await expect(who.getByTestId('protected-badge').first()).toBeVisible()

  // selecting a secret afterwards swaps back to the secret detail
  await page.getByLabel('Search secrets').fill('prod/web/key-3')
  await page.getByRole('treeitem', { name: 'key-3', exact: true }).last().click()
  await expect(page.getByRole('heading', { name: 'prod/web/key-3' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Reveal value' })).toBeVisible()
})

test('agent: Access section groups by tier, ask first, with via and extras', async ({ page }) => {
  await signIn(page, { large: true })
  await page.goto('/ui/agents')
  await page.getByRole('button', { name: 'builder-1' }).click()
  const access = page.getByTestId('agent-access')
  await expect(access.getByRole('heading', { name: 'Access' })).toBeVisible()
  await expect(access.getByTestId('access-header')).toContainText('Profile claude-code-builder shared with builder-2')

  const groups = access.getByTestId(/^tier-group-/)
  await expect(groups).toHaveCount(3)
  expect(await groups.evaluateAll((els) => els.map((e) => e.getAttribute('data-testid')))).toEqual(['tier-group-ask', 'tier-group-immediate', 'tier-group-agent_written'])

  // ask: github/pat-acme (1) + prod/cache/* (24), collapsed to folders past 10 rows
  const ask = access.getByTestId('tier-group-ask')
  await expect(ask).toContainText('25')
  await expect(ask.locator('details')).toHaveCount(2)
  await ask.locator('details', { hasText: 'github' }).locator('summary').click()
  await ask.getByRole('button', { name: /via github\/pat-acme/ }).click()
  await expect(page.getByTestId('via-panel')).toContainText('each use needs your approval')
  await expect(ask.getByTestId('protected-badge').first()).toBeVisible()

  await expect(access.getByTestId('tier-group-agent_written')).toContainText('agent/db-password')
  await expect(access.getByTestId('access-extras')).toContainText('Can create agents/builder/**: new versions go live after you approve')
  await expect(access.getByTestId('access-extras')).toContainText('1 service')
  // C5: the entry points exist (Add access, a Remove per operator row); nothing here edits in place or changes the profile
  await expect(access.getByRole('button', { name: 'Add access' })).toBeVisible()
  await expect(access.getByRole('button', { name: 'Let it write in its own folder' })).toBeVisible()
  await expect(access.getByRole('button', { name: /change profile/i })).toHaveCount(0)
  await expect(access.getByTestId('tier-group-agent_written').getByRole('button', { name: /remove/i })).toHaveCount(0)
  await shot(page, `agent-${page.viewportSize()?.width ?? 0}`)
})

test('phone width: both views fit without horizontal scroll', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await signIn(page, { large: true })
  await page.goto('/ui/secrets')
  await page.getByRole('treeitem', { name: 'prod, 96 secrets' }).locator('> div').click()
  await page.getByRole('treeitem', { name: 'web, 24 secrets' }).first().locator('> div').click()
  await page.getByTestId('who-claude-code-builder').locator('summary').click()
  await expect(page.getByText('prod/web/key-3')).toBeVisible()
  expect(await overflowing(page)).toEqual([])
  await shot(page, 'secret-folder-390')

  await page.getByLabel('Search secrets').fill('github/pat')
  await page.getByRole('treeitem', { name: /pat-acme/ }).click()
  await page.getByTestId('who-claude-code-builder').getByRole('button', { name: /via/ }).click()
  await expect(page.getByTestId('via-panel')).toBeVisible()
  expect(await overflowing(page)).toEqual([])
  await shot(page, 'secret-390')

  await page.goto('/ui/agents')
  await page.getByRole('button', { name: 'builder-1' }).click()
  await expect(page.getByTestId('agent-access')).toBeVisible()
  expect(await overflowing(page)).toEqual([])
  await shot(page, 'agent-390')
})
