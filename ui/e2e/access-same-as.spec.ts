// "Same access as…" and "Tidy up: share a list" (policy UX C8) against the mock server. Passkeys are real
// virtual-authenticator ceremonies: signCount proves exactly one assertion per apply. TV_SHOTS=<dir> saves screenshots.
import { expect, test, type BrowserContext, type Page } from '@playwright/test'
import { signCount, signInWithPasskeys } from './helpers'

const shot = async (page: Page, name: string) => {
  const dir = process.env.TV_SHOTS
  if (dir) await page.screenshot({ path: `${dir}/${name}-${page.viewportSize()?.width ?? 0}.png` })
}
// The default mock seed plus the C8 fixture: near-identical lists on hermes and claude-code-builder, and an agent on ci-runner.
async function signIn(page: Page, context: BrowserContext) {
  const key = await signInWithPasskeys(page, context)
  if ((await page.request.post('/__seed/c8')).status() !== 204) throw new Error('c8 seed failed')
  return key
}
const sideways = (page: Page) => page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth)

for (const vp of [{ name: 'desktop', width: 1280, height: 900 }, { name: 'phone', width: 390, height: 844 }]) {
  test.describe(`same access as / tidy up, ${vp.name}`, () => {
    test.use({ viewport: { width: vp.width, height: vp.height } })

    test('tidy up: hermes and claude-code-builder share one list; the preview says no agent’s access changes; one passkey', async ({ page, context }) => {
      const key = await signIn(page, context)
      await page.goto('/ui/policy')
      await page.getByRole('button', { name: 'Edit hermes' }).click()
      const tidy = page.getByTestId('tidy-up')
      await expect(tidy).toContainText('claude-code-builder')
      await expect(tidy).toContainText('7 of the same secrets')
      await shot(page, 'tidy-up-profile-form')
      await tidy.getByRole('button', { name: 'Tidy up: share a list' }).click()

      const dlg = page.getByTestId('access-change-dialog')
      await expect(dlg.getByRole('heading', { name: 'Tidy up: share a list with hermes' })).toBeVisible()
      await expect(dlg.getByLabel('claude-code-builder')).toBeChecked() // the heavy-overlap partner is pre-picked, the operator can still untick it
      await expect(dlg.getByTestId('no-access-change')).toContainText('No agent’s access changes')
      await expect(dlg.getByTestId('plan-notes')).toContainText('7 entries move into the shared list shared-secrets (5 immediate, 2 ask first)')
      await expect(dlg.getByTestId('confirm-line')).toContainText("hermes, claude-code-builder share the list shared-secrets. No agent's access changes.")
      await expect(dlg.getByTestId('reach-new')).toHaveCount(0)
      await expect(dlg.getByTestId('reach-gone')).toHaveCount(0)
      await shot(page, 'tidy-up-dialog')
      expect(await sideways(page)).toBe(false)

      const before = await signCount(key)
      await dlg.getByRole('button', { name: 'Confirm with passkey' }).click()
      await expect(dlg.getByRole('heading', { name: 'Done' })).toBeVisible()
      expect(await signCount(key)).toBe(before + 1)
      await shot(page, 'tidy-up-done')
      await dlg.getByRole('button', { name: 'Close' }).click()

      // the form closed (its copy of the document was stale); reopening shows the list as a read-only set, once
      await page.getByRole('button', { name: 'Edit claude-code-builder' }).click()
      await page.locator('summary', { hasText: 'Agent secret writes' }).click()
      await expect(page.getByTestId('section-secrets')).toContainText('shared-secrets')
      await expect(page.getByTestId('tidy-up')).toHaveCount(0) // nothing left in common to move
    })

    test('same access as, copy: the stricter tier wins, and services, leases and re-derived write rules are offered unticked', async ({ page, context }) => {
      const key = await signIn(page, context)
      await page.goto('/ui/agents')
      await page.getByRole('button', { name: 'ci-1' }).click()
      const access = page.getByTestId('agent-access')
      await access.getByRole('button', { name: 'Same access as…' }).click()

      const dlg = page.getByTestId('access-change-dialog')
      await expect(dlg.getByRole('heading', { name: /Same access as…: ci-1/ })).toBeVisible()
      // nothing is chosen for the operator
      await expect(dlg.getByRole('radio', { name: /Keep following it/ })).not.toBeChecked()
      await expect(dlg.getByRole('radio', { name: /Start from it/ })).not.toBeChecked()
      await expect(dlg.getByRole('button', { name: 'Confirm with passkey' })).toBeDisabled()
      await expect(dlg.getByTestId('plan')).toHaveCount(0)
      await dlg.getByLabel('Same access as profile').selectOption('claude-code-builder')
      await expect(dlg.getByTestId('plan')).toHaveCount(0) // a profile alone is not a choice of mode
      await dlg.getByRole('radio', { name: /Start from it, then diverge/ }).check()

      await expect(dlg.getByTestId('plan')).toBeVisible()
      await expect(dlg.getByTestId('no-access-change')).toHaveCount(0) // ci-1 does gain access
      await expect(dlg.getByTestId('plan-notes')).toContainText('github/pat-acme: both profiles list it; the narrower tier (ask first) wins')
      await expect(dlg.getByTestId('reach-tier')).toContainText('github/pat-acme')
      await expect(dlg.getByTestId('same-as-include')).toContainText('agents/ci-1/**')
      for (const box of await dlg.getByTestId('same-as-include').getByRole('checkbox').all()) await expect(box).not.toBeChecked()
      await shot(page, 'same-as-copy-dialog')
      expect(await sideways(page)).toBe(false)

      await expect(dlg.getByTestId('confirm-line')).toBeVisible()
      const before = await signCount(key)
      await dlg.getByRole('button', { name: 'Confirm with passkey' }).click()
      await expect(dlg.getByRole('heading', { name: 'Done' })).toBeVisible()
      expect(await signCount(key)).toBe(before + 1)
      await dlg.getByRole('button', { name: 'Close' }).click()
      await expect(access.getByTestId('tier-group-ask')).toContainText('github/pat-acme')
    })

    test('same access as, share: asks which profile and how, previews, and a refused plan is shown as an error', async ({ page, context }) => {
      await signIn(page, context)
      await page.goto('/ui/agents')
      await page.getByRole('button', { name: 'builder-1' }).click()
      await page.getByTestId('agent-access').getByRole('button', { name: 'Same access as…' }).click()
      const dlg = page.getByTestId('access-change-dialog')
      const choices = await dlg.getByLabel('Same access as profile').locator('option').allTextContents()
      expect(choices).not.toContain('claude-code-builder') // the agent's own profile is not offered
      expect(choices).toContain('hermes')
      await dlg.getByLabel('Same access as profile').selectOption('reporting') // reporting has no list to share
      await dlg.getByRole('radio', { name: /Keep following it/ }).check()
      await expect(dlg.getByRole('alert').first()).toContainText('has no secret list to share')
      await expect(dlg.getByRole('button', { name: 'Confirm with passkey' })).toBeDisabled()
      await shot(page, 'same-as-share-refused')
      await dlg.getByRole('button', { name: 'Cancel' }).click()
      await expect(dlg).toHaveCount(0)
    })
  })
}
