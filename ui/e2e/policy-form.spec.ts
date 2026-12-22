import { expect, test, type Page } from '@playwright/test'
import { signCount, signInWithPasskeys } from './helpers'

// The policy page without a line of YAML: list, create, edit and delete profiles and services through
// forms, with real passkey step-up for every write (virtual authenticator).

const row = (page: Page, name: string) => page.getByRole('row', { name })

test('policy: create, edit and delete a profile and a service through forms only', async ({ page, context }) => {
  const key = await signInWithPasskeys(page, context)
  const before = await signCount(key)
  await page.goto('/ui/policy')

  // existing policy shows as a list with a summary and what it links to
  const builder = row(page, 'Profile claude-code-builder')
  await expect(builder).toContainText('approve to enrol · 1 service')
  await expect(builder.getByRole('list', { name: 'Linked to' })).toContainText('tag:agent-claude')
  await expect(page.getByTestId('policy-editor')).toHaveCount(0) // no YAML editor on this view

  // the Tailscale grant for the profile is shown, pasteable, and copyable
  await context.grantPermissions(['clipboard-read', 'clipboard-write'])
  await builder.getByText('Tailscale grant for claude-code-builder').click()
  const listGrant = builder.getByLabel('Tailscale grant snippet')
  await expect(listGrant).toContainText('"tailvault.local/cap/agent"')
  await expect(listGrant).toContainText('"claude-code-builder"')
  await expect(listGrant).toContainText('"tag:agent-claude"')
  await builder.getByRole('button', { name: 'Copy grant' }).click()
  await expect(builder.getByRole('status')).toHaveText('Copied.')
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe((await listGrant.textContent()) ?? '')

  // ---- create a service (preset + secret picker) ----
  await page.getByRole('tab', { name: 'Services' }).click()
  await expect(row(page, 'Service github')).toContainText('https://api.github.com')
  await page.getByRole('button', { name: 'New service' }).click()
  await page.getByRole('button', { name: 'Stripe' }).click()
  await expect(page.getByLabel('Upstream URL')).toHaveValue('https://api.stripe.com')
  await page.getByLabel('Secret').click()
  await page.getByRole('listbox', { name: 'Secret' }).getByRole('option', { name: /github\/pat-acme/ }).click()
  await page.getByLabel('Value format').fill('Bearer')
  await expect(page.getByTestId('error-inject.format')).toContainText('exactly once') // inline, as you type
  await expect(page.getByRole('button', { name: 'Create service' })).toBeDisabled()
  await page.getByLabel('Value format').fill('Bearer {{secret}}')
  await page.getByRole('button', { name: 'Create service' }).click()
  await expect(page.getByRole('status', { name: 'Saved' })).toContainText('Service stripe created.')
  await expect(row(page, 'Service stripe')).toBeVisible()

  // ---- create a profile with a linked service ----
  await page.getByRole('tab', { name: 'Profiles' }).click()
  await page.getByRole('button', { name: 'New profile' }).click()
  await page.getByLabel('Profile name').fill('Bad Name')
  await expect(page.getByTestId('error-name')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Create profile' })).toBeDisabled()
  await page.getByLabel('Profile name').fill('reviewer')
  await page.getByRole('button', { name: 'Add tag' }).click()
  await page.getByRole('listbox', { name: 'Tailscale tags options' }).getByRole('option', { name: /tag:agent-claude/ }).click()
  // the grant panel follows the draft: name and tag appear in the snippet as they are chosen
  await page.getByText('Tailscale grant for reviewer').click()
  await expect(page.getByLabel('Tailscale grant snippet')).toContainText('"profiles": ["reviewer"]')
  await expect(page.getByLabel('Tailscale grant snippet')).toContainText('"src": ["tag:agent-claude"]')
  await page.getByRole('button', { name: 'Add service access' }).click()
  await page.getByLabel('Service', { exact: true }).click()
  await page.getByRole('listbox', { name: 'Service' }).getByRole('option', { name: /stripe/ }).click()
  await page.getByLabel('Paths 1').first().fill('/v1/charges/**')
  await page.getByRole('button', { name: 'Check with server' }).click()
  await expect(page.getByLabel('Server check')).toContainText('reviewer gains GET on stripe')
  await page.getByRole('button', { name: 'Create profile' }).click()
  await expect(page.getByRole('status', { name: 'Saved' })).toContainText('Profile reviewer created.')
  await expect(row(page, 'Profile reviewer')).toContainText('1 service')
  await expect(row(page, 'Profile reviewer').getByRole('list', { name: 'Linked to' })).toContainText('stripe')

  // ---- edit it: the saved profile opens pre-filled; add POST ----
  await page.getByRole('button', { name: 'Edit reviewer' }).click()
  await expect(page.getByLabel('Profile name')).toHaveValue('reviewer')
  await expect(page.getByLabel('Paths 1').first()).toHaveValue('/v1/charges/**')
  await page.getByLabel('POST').first().check({ force: true })
  await page.getByRole('button', { name: 'Save changes' }).click()
  await expect(page.getByRole('status', { name: 'Saved' })).toContainText('reviewer gains POST on stripe')

  // ---- the same policy is visible in the advanced YAML view ----
  await page.getByRole('tab', { name: 'Advanced (YAML)' }).click()
  await expect(page.getByTestId('policy-editor')).toBeVisible()
  await page.getByRole('tab', { name: 'Profiles' }).click()

  // ---- delete: confirmation, no dependents ----
  await page.getByRole('button', { name: 'Delete reviewer' }).click()
  const dlg = page.getByRole('dialog')
  await expect(dlg).toContainText('Delete profile reviewer?')
  await dlg.getByRole('button', { name: 'Delete profile' }).click()
  await expect(page.getByRole('status', { name: 'Saved' })).toContainText('Profile reviewer deleted.')
  await expect(row(page, 'Profile reviewer')).toHaveCount(0)

  // ---- delete with a dependency warning: the active agent must be acknowledged ----
  await page.getByRole('button', { name: 'Delete claude-code-builder' }).click()
  const warn = page.getByRole('alert', { name: 'Dependency warning' })
  await expect(warn).toContainText('builder-1')
  await expect(dlg.getByRole('button', { name: 'Delete profile' })).toBeDisabled()
  await dlg.getByLabel(/Delete anyway/).check()
  await dlg.getByRole('button', { name: 'Delete profile' }).click()
  await expect(page.getByRole('status', { name: 'Saved' })).toContainText('Profile claude-code-builder deleted.')

  // ---- an unused service can be deleted ----
  await page.getByRole('tab', { name: 'Services' }).click()
  await page.getByRole('button', { name: 'Delete stripe' }).click()
  await dlg.getByRole('button', { name: 'Delete service' }).click()
  await expect(page.getByRole('status', { name: 'Saved' })).toContainText('Service stripe deleted.')

  expect(await signCount(key)).toBeGreaterThan(before) // every write went through a passkey step-up
})

// C9: the advanced form says plainly what each list does; screenshots with TV_SHOTS=<dir>.
for (const vp of [{ name: 'desktop', width: 1280, height: 900 }, { name: 'phone', width: 390, height: 844 }]) {
  test.describe(`profile form relabel (${vp.name})`, () => {
    test.use({ viewport: { width: vp.width, height: vp.height } })
    test('lists are named by what they do, entries carry a tier chip, header counts agents', async ({ page }) => {
      await page.request.post('/__reset')
      if (!(await page.request.post('/__session')).ok()) throw new Error('mock session failed')
      if ((await page.request.post('/__seed')).status() !== 204) throw new Error('seed failed')
      await page.goto('/ui/policy')
      await page.getByRole('button', { name: 'Edit claude-code-builder' }).click()
      await expect(page.getByTestId('affects-agents')).toContainText('Affects 2 agents')
      await expect(page.getByTestId('prefer-dialogs')).toContainText('Give access')
      await page.getByText('Agent secret writes').click()
      const now = page.getByRole('group', { name: 'Released immediately' })
      const ask = page.getByRole('group', { name: 'Ask me each time' })
      await expect(page.getByTestId('key-secrets.use.operator_paths')).toHaveText('operator_paths')
      await expect(page.getByTestId('key-secrets.use.approve_operator_paths')).toHaveText('approve_operator_paths')
      await now.getByRole('button', { name: 'Add path' }).click()
      await now.locator('input').last().fill('shared/prod/*')
      await now.getByRole('button', { name: 'Add path' }).click()
      await now.locator('input').last().fill('shared/prod/root-key')
      await ask.getByRole('button', { name: 'Add path' }).click()
      await ask.locator('input').last().fill('shared/prod/root-key')
      // shared/prod/* has a child overridden to ask: mixed; root-key is asked (listed, and covered by the glob below)
      await expect(now.getByTestId('tier-mixed')).toHaveCount(1)
      await expect(now.getByTestId('tier-ask')).toHaveCount(1)
      await expect(now.getByTestId('tier-immediate')).toHaveCount(0)
      await expect(ask.getByTestId('tier-ask')).toHaveCount(1)
      // a glob under "Ask me each time" covers a literal operator entry
      await ask.getByRole('button', { name: 'Add path' }).click()
      await ask.locator('input').last().fill('shared/prod/*')
      await now.locator('input').nth(1).fill('shared/prod/other-key')
      await expect(now.getByTestId('tier-ask')).toHaveCount(2)
      await expect(now.getByTestId('tier-mixed')).toHaveCount(0)
      await ask.scrollIntoViewIfNeeded()
      const sideways = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth)
      expect(sideways).toBe(false)
      const dir = process.env.TV_SHOTS
      if (dir) {
        await page.getByTestId('profile-header').screenshot({ path: `${dir}/c9-header-${vp.name}.png` })
        await page.getByTestId('section-secrets').screenshot({ path: `${dir}/c9-lists-${vp.name}.png` })
        await page.screenshot({ path: `${dir}/c9-form-${vp.name}.png`, fullPage: true })
      }
    })
  })
}
