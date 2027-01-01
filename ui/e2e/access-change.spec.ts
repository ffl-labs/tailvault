// Grant / revoke / own-folder dialogs (policy-ux C5) against the mock server. Passkeys are real virtual-authenticator
// ceremonies: signCount proves one assertion per action. TV_SHOTS=<dir> saves a screenshot of each dialog.
import { expect, test, type Page, type Route } from '@playwright/test'
import { signCount, signInWithPasskeys } from './helpers'

const shot = async (page: Page, name: string) => {
  const dir = process.env.TV_SHOTS
  if (dir) await page.screenshot({ path: `${dir}/${name}-${page.viewportSize()?.width ?? 0}.png` })
}

// Elements sticking out past the viewport (the dialog scrolls vertically, never sideways).
const sideways = (page: Page) => page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth)

const applies = (page: Page) => {
  const seen: string[] = []
  page.on('request', (r) => { if (r.method() === 'POST' && r.url().includes('/v1/access/changes/apply')) seen.push(r.url()) })
  return seen
}

for (const vp of [{ name: 'desktop', width: 1280, height: 900 }, { name: 'phone', width: 390, height: 844 }]) {
  test.describe(`access change dialogs, ${vp.name}`, () => {
    test.use({ viewport: { width: vp.width, height: vp.height } })

    test('journey: grant ask-me on a protected path, revoke it, then give an agent its own folder, one passkey each', async ({ page, context }) => {
      const key = await signInWithPasskeys(page, context)
      await page.goto('/ui/secrets')
      await page.getByRole('treeitem', { name: /pat-acme/ }).click()
      const who = page.getByTestId('who-can-use')
      await expect(who.getByTestId('protected-badge')).toBeVisible()

      // --- grant: reporting may use the protected secret, asking each time ---
      let before = await signCount(key)
      await who.getByRole('button', { name: 'Give access' }).click()
      const many = page.getByTestId('grant-many-dialog')
      const dlg = page.getByTestId('access-change-dialog')
      await expect(many.getByRole('heading', { name: /Give access: github\/pat-acme/ })).toBeVisible()
      // protected: "ask me each time" is already chosen, and the dialog says why
      await expect(many.getByRole('radio', { name: /Ask me each time/ })).toBeChecked()
      await expect(many.getByRole('radio', { name: /Immediately/ })).not.toBeChecked()
      await expect(many.getByTestId('protected-note')).toBeVisible()
      await expect(many.getByRole('button', { name: 'Grant access' })).toBeDisabled() // nobody ticked yet
      await expect(many.getByRole('checkbox', { name: 'claude-code-builder' })).toBeDisabled() // already has it
      await many.getByRole('checkbox', { name: 'reporting' }).check()
      await expect(many.getByTestId('note-reporting')).toContainText('Can use 1 more secret')
      // the change in words is readable before the passkey
      await many.getByTestId('change-reporting').getByText('Show change').click()
      await expect(many.getByTestId('diff-text-reporting')).toContainText('+ reporting may now request approved injection of operator-imported secrets at: github/pat-acme')
      await expect(many.getByTestId('confirm-line-reporting')).toContainText('reporting can use 1 secret, asking you each time')
      await expect(many.getByRole('button', { name: 'Grant access' })).toBeEnabled()
      await shot(page, 'grant-dialog')
      expect(await sideways(page)).toBe(false)
      await many.getByRole('button', { name: 'Grant access' }).click()
      await expect(many.getByTestId('result-reporting')).toHaveAttribute('data-outcome', 'granted')
      expect(await signCount(key)).toBe(before + 1)
      await many.getByRole('button', { name: 'Close' }).click()
      await expect(who.getByTestId('who-reporting').getByTestId('tier-ask')).toBeVisible()

      // --- revoke: take it away again (narrowing needs the passkey too) ---
      before = await signCount(key)
      await who.getByRole('button', { name: 'Remove access for reporting' }).click()
      await expect(dlg.getByRole('heading', { name: /Remove access: github\/pat-acme/ })).toBeVisible()
      await expect(dlg.getByRole('radio')).toHaveCount(0) // a removal has no tier to pick
      await expect(dlg.getByTestId('diff-text')).toContainText('- reporting may no longer use operator-imported secrets at: github/pat-acme')
      await expect(dlg.getByTestId('confirm-line')).toContainText('reporting can no longer use 1 secret')
      await shot(page, 'revoke-dialog')
      expect(await sideways(page)).toBe(false)
      await dlg.getByRole('button', { name: 'Confirm with passkey' }).click()
      await expect(dlg.getByTestId('applied-diff')).toContainText('may no longer use')
      expect(await signCount(key)).toBe(before + 1)
      await dlg.getByRole('button', { name: 'Close' }).click()
      await expect(who.getByTestId('who-reporting')).toHaveCount(0)

      // --- own folder, from the agent screen ---
      await page.goto('/ui/agents')
      await page.getByRole('button', { name: 'builder-1' }).click()
      const access = page.getByTestId('agent-access')
      before = await signCount(key)
      await access.getByRole('button', { name: 'Let this agent write here' }).click()
      await expect(dlg.getByRole('heading', { name: 'Let builder-1 write here' })).toBeVisible()
      await expect(dlg.getByRole('radio', { name: /Its own folder/ })).toBeChecked()
      await expect(dlg.getByRole('radio', { name: /New versions go live after I approve them/ })).toBeChecked()
      await expect(dlg.getByTestId('diff-text')).toContainText('agents/builder-1/**')
      await expect(dlg.getByTestId('affects')).toContainText('This also affects: builder-2')
      await shot(page, 'own-folder-dialog')
      expect(await sideways(page)).toBe(false)
      await dlg.getByRole('button', { name: 'Confirm with passkey' }).click()
      await expect(dlg.getByTestId('applied-diff')).toContainText('agents/builder-1/**')
      expect(await signCount(key)).toBe(before + 1)
      await dlg.getByRole('button', { name: 'Close' }).click()
      await expect(access.getByTestId('access-extras')).toContainText('agents/builder-1/**')
    })

    test('write here: a typed folder names every agent that shares the profile, one passkey applies it, and a later change of activation is refused next to the choice', async ({ page, context }) => {
      const key = await signInWithPasskeys(page, context)
      await page.goto('/ui/agents')
      await page.getByRole('button', { name: 'builder-1' }).click()
      const access = page.getByTestId('agent-access')
      const dlg = page.getByTestId('access-change-dialog')
      await access.getByRole('button', { name: 'Let this agent write here' }).click()
      await dlg.getByRole('radio', { name: /A folder path I type/ }).check()
      await dlg.getByRole('textbox', { name: 'Folder path' }).fill('team/builds')
      await expect(dlg.getByTestId('write-sentence')).toHaveText('builder-1, builder-2 can create, rotate and use secrets under `team/builds/**`. New versions go live after you approve them.')
      await expect(dlg.getByTestId('diff-text')).toContainText('team/builds/**')
      await expect(dlg.getByRole('radio', { name: /go live after I approve them/ })).toBeChecked()
      await shot(page, 'write-here-dialog')
      expect(await sideways(page)).toBe(false)
      const before = await signCount(key)
      await dlg.getByRole('button', { name: 'Confirm with passkey' }).click()
      await expect(dlg.getByTestId('applied-diff')).toContainText('team/builds/**')
      expect(await signCount(key)).toBe(before + 1)
      await dlg.getByRole('button', { name: 'Close' }).click()
      await expect(access.getByTestId('access-extras')).toContainText('team/builds/**')

      // the profile now writes with approve; asking for auto elsewhere is refused, and the message sits by the activation choice
      await access.getByRole('button', { name: 'Let this agent write here' }).click()
      await dlg.getByRole('radio', { name: /A folder path I type/ }).check()
      await dlg.getByRole('textbox', { name: 'Folder path' }).fill('team/more')
      await dlg.getByRole('radio', { name: /New versions go live at once/ }).check()
      await expect(dlg.getByTestId('activate-choice').getByTestId('activate-refusal')).toContainText('activate=approve')
      await expect(dlg.getByRole('button', { name: 'Confirm with passkey' })).toBeDisabled()
      await shot(page, 'write-here-conflict')
    })

    test('agent screen: Add access picks the path from the secrets tree, and a revoke from a row carves the secret out of its folder entry', async ({ page, context }) => {
      const key = await signInWithPasskeys(page, context)
      await page.goto('/ui/agents')
      await page.getByRole('button', { name: 'builder-1' }).click()
      const access = page.getByTestId('agent-access')
      await access.getByRole('button', { name: 'Add access' }).click()
      const dlg = page.getByTestId('access-change-dialog')
      // profile is prefilled from the agent; the path is picked, never typed
      await expect(dlg).toContainText('Profile claude-code-builder')
      await expect(dlg.getByRole('radio', { name: /Immediately/ })).not.toBeChecked()
      await dlg.getByLabel('Secret or folder').selectOption({ label: 'agent/db-password' })
      await expect(dlg.getByRole('radio', { name: /Ask me each time/ })).not.toBeChecked()
      await expect(dlg.getByRole('button', { name: 'Confirm with passkey' })).toBeDisabled()
      await shot(page, 'agent-add-access-dialog')
      await dlg.getByRole('button', { name: 'Cancel' }).click()
      await expect(dlg).toHaveCount(0)

      // github/pat-acme is reached through the github/* entry: the server carves it out, keeping the other children as literals
      const before = await signCount(key)
      await access.getByRole('button', { name: 'Remove access to github/pat-acme' }).click()
      await expect(dlg.getByRole('heading', { name: /Remove access: github\/pat-acme/ })).toBeVisible()
      await expect(dlg.getByTestId('plan-notes')).toContainText('Replaced github/* (immediately) with 1 literal entries')
      await expect(dlg.getByTestId('diff-text')).toContainText('- claude-code-builder may no longer use operator-imported secrets at: github/pat-acme')
      await shot(page, 'revoke-carve-out')
      await dlg.getByRole('button', { name: 'Confirm with passkey' }).click()
      await expect(dlg.getByTestId('applied-diff')).toBeVisible()
      expect(await signCount(key)).toBe(before + 1)
      await dlg.getByRole('button', { name: 'Close' }).click()
      // the sibling is still reachable, the revoked secret is not
      await expect(access.getByRole('button', { name: 'Remove access to github/pat-acme' })).toHaveCount(0)
      await expect(access.getByRole('button', { name: 'Remove access to github/pat-staging' })).toBeVisible()
    })

    test('protected ask to immediate on a secret with no new reach: confirmation names the move, and the number is the secrets that become immediate', async ({ page, context }) => {
      const key = await signInWithPasskeys(page, context)
      await page.goto('/ui/secrets')
      await page.getByRole('treeitem', { name: /pat-acme/ }).click()
      await page.getByTestId('who-can-use').getByRole('button', { name: 'Give access' }).click()
      await page.getByTestId('grant-many-dialog').getByRole('button', { name: 'Change how claude-code-builder uses it' }).click()
      const dlg = page.getByTestId('access-change-dialog')
      await dlg.getByRole('radio', { name: /Immediately/ }).check()
      await expect(dlg.getByTestId('plan')).toBeVisible()
      await expect(dlg.getByTestId('confirm-line')).toContainText('github/pat-acme moves from ask each time to immediately for claude-code-builder')
      await expect(dlg.getByTestId('confirm-line')).not.toContainText('matches none')
      await dlg.getByLabel(/This is protected/).check()
      await dlg.getByLabel('Type 1 to confirm').fill('1')
      const before = await signCount(key)
      await dlg.getByRole('button', { name: 'Confirm with passkey' }).click()
      await expect(dlg.getByTestId('applied-diff')).toBeVisible()
      expect(await signCount(key)).toBe(before + 1)
    })

    test('a top-level folder has no Give access and no Remove all access (the server refuses both), only a Policy-editor hint', async ({ page, context }) => {
      await signInWithPasskeys(page, context)
      await page.goto('/ui/secrets')
      await page.getByRole('treeitem', { name: /^github, / }).locator('> div').click()
      const who = page.getByTestId('who-can-use')
      await expect(who.getByTestId('who-claude-code-builder')).toBeVisible()
      // "Remove all access to this folder" lives inside the collapsed <details>; expand it so a hidden button can't pass the count check.
      await who.getByTestId('who-claude-code-builder').locator('summary').click()
      await expect(who.getByTestId('who-claude-code-builder').getByText('github/*')).toBeVisible()
      await expect(who.getByRole('button', { name: 'Give access' })).toHaveCount(0)
      await expect(who.getByRole('button', { name: /Remove/ })).toHaveCount(0)
      await expect(who.getByTestId('edit-in-policy')).toBeVisible()
    })

    test('v22: with no tier picked on an unprotected path the confirm button is disabled and nothing is applied', async ({ page, context }) => {
      await signInWithPasskeys(page, context)
      const sent = applies(page)
      await page.goto('/ui/secrets')
      await page.getByRole('treeitem', { name: /db-password/ }).click()
      await page.getByTestId('who-can-use').getByRole('button', { name: 'Give access' }).click()
      const many = page.getByTestId('grant-many-dialog')
      await expect(many.getByRole('radio', { name: /Immediately/ })).not.toBeChecked()
      for (const r of await many.getByRole('radio').all()) await expect(r).not.toBeChecked()
      await many.getByRole('checkbox', { name: 'ci-runner' }).check()
      const grantBtn = many.getByRole('button', { name: 'Grant access' })
      await expect(grantBtn).toBeDisabled() // no tier chosen
      await grantBtn.click({ force: true }) // a forced click on a disabled button does nothing
      expect(sent).toHaveLength(0)
      await shot(page, 'grant-no-tier')
      expect(await sideways(page)).toBe(false)

      // choosing one enables it; cancel leaves the policy untouched
      await many.getByRole('radio', { name: /Immediately/ }).check()
      await expect(many.getByTestId('note-ci-runner')).toContainText('Can use 1 more secret')
      await expect(grantBtn).toBeEnabled()
      await many.getByRole('button', { name: 'Cancel' }).click()
      expect(sent).toHaveLength(0)
      await page.reload()
      await page.getByRole('treeitem', { name: /db-password/ }).click()
      await expect(page.getByTestId('who-ci-runner')).toHaveCount(0)
    })

    test('a protected path made immediate needs the acknowledgement and the typed count', async ({ page, context }) => {
      const key = await signInWithPasskeys(page, context)
      await page.goto('/ui/secrets')
      await page.getByRole('treeitem', { name: /pat-acme/ }).click()
      await page.getByTestId('who-can-use').getByRole('button', { name: 'Give access' }).click()
      const many = page.getByTestId('grant-many-dialog')
      await many.getByRole('radio', { name: /Immediately/ }).check()
      await many.getByRole('checkbox', { name: 'reporting' }).check()
      // the batch never ticks an acknowledgement for you: this one is handed to the full dialog
      await expect(many.getByTestId('note-reporting')).toContainText('own confirmation')
      await expect(many.getByRole('button', { name: 'Grant access' })).toBeDisabled()
      await many.getByRole('button', { name: 'Review and grant reporting' }).click()
      const dlg = page.getByTestId('access-change-dialog')
      await expect(dlg.getByRole('radio', { name: /Immediately/ })).toBeChecked()
      const confirm = dlg.getByRole('button', { name: 'Confirm with passkey' })
      await expect(dlg.getByTestId('plan')).toBeVisible()
      await expect(confirm).toBeDisabled()
      await dlg.getByLabel(/This is protected/).check()
      await expect(confirm).toBeDisabled() // still needs the typed number
      await dlg.getByLabel('Type 1 to confirm').fill('2')
      await expect(confirm).toBeDisabled()
      await dlg.getByLabel('Type 1 to confirm').fill('1')
      await expect(confirm).toBeEnabled()
      await shot(page, 'grant-protected-immediate')
      const before = await signCount(key)
      await confirm.click()
      await expect(dlg.getByTestId('applied-diff')).toContainText('may now inject')
      expect(await signCount(key)).toBe(before + 1)
    })

    test('a policy change that leaves the plan as read does not break the grant: previewed fresh at click time, same words, applied', async ({ page, context }) => {
      const key = await signInWithPasskeys(page, context)
      await page.goto('/ui/secrets')
      await page.getByRole('treeitem', { name: /db-password/ }).click()
      await page.getByTestId('who-can-use').getByRole('button', { name: 'Give access' }).click()
      const many = page.getByTestId('grant-many-dialog')
      await many.getByRole('radio', { name: /Ask me each time/ }).check()
      await many.getByRole('checkbox', { name: 'reporting' }).check()
      await expect(many.getByTestId('note-reporting')).toContainText('Can use 1 more secret')

      // someone else changes the policy elsewhere: the digest moves, what the operator read does not
      expect((await page.request.post('/__access/bump')).status()).toBe(204)
      const before = await signCount(key)
      await many.getByRole('button', { name: 'Grant access' }).click()
      await expect(many.getByTestId('result-reporting')).toHaveAttribute('data-outcome', 'granted')
      expect(await signCount(key)).toBe(before + 1)
      await shot(page, 'grant-results')
    })

    test('409: a plan that changed since it was read is not applied; the operator reads the new one and confirms again', async ({ page, context }) => {
      const key = await signInWithPasskeys(page, context)
      const sent = applies(page)
      await page.goto('/ui/secrets')
      await page.getByRole('treeitem', { name: /db-password/ }).click()
      await page.getByTestId('who-can-use').getByRole('button', { name: 'Give access' }).click()
      const many = page.getByTestId('grant-many-dialog')
      await many.getByRole('radio', { name: /Ask me each time/ }).check()
      await many.getByRole('checkbox', { name: 'reporting' }).check()
      await expect(many.getByTestId('note-reporting')).toContainText('Can use 1 more secret')

      // the policy changes under the operator: every later preview says the grant now opens 5 secrets
      const widen = async (route: import('@playwright/test').Route) => {
        const res = await route.fetch()
        const plan = await res.json()
        plan.reach.total_newly_usable = 5
        await route.fulfill({ response: res, json: plan })
      }
      await page.route('**/v1/access/changes/preview', widen)
      const before = await signCount(key)
      await many.getByRole('button', { name: 'Grant access' }).click()
      const row = many.getByTestId('result-reporting')
      await expect(row).toHaveAttribute('data-outcome', 'changed')
      await expect(row).toContainText('The policy changed since you looked')
      expect(sent).toHaveLength(0) // nothing applied, no passkey asked
      expect(await signCount(key)).toBe(before)
      await shot(page, 'grant-stale')

      // back to the list: the note is refreshed to the new plan, and only then is it granted
      await many.getByRole('button', { name: 'Back to the list' }).click()
      await expect(many.getByTestId('note-reporting')).toContainText('Can use 5 more secrets')
      await page.unroute('**/v1/access/changes/preview', widen)
      await many.getByRole('checkbox', { name: 'reporting' }).uncheck()
      await many.getByRole('checkbox', { name: 'reporting' }).check()
      await expect(many.getByTestId('note-reporting')).toContainText('Can use 1 more secret')
      await many.getByRole('button', { name: 'Grant access' }).click()
      await expect(many.getByTestId('result-reporting')).toHaveAttribute('data-outcome', 'granted')
      expect(sent).toHaveLength(1)
      expect(await signCount(key)).toBe(before + 1)
    })

    test('Escape while a batch is running does not close the dialog or drop the remaining profiles', async ({ page, context }) => {
      const key = await signInWithPasskeys(page, context)
      const sent = applies(page)
      await page.goto('/ui/secrets')
      await page.getByRole('treeitem', { name: /db-password/ }).click()
      await page.getByTestId('who-can-use').getByRole('button', { name: 'Give access' }).click()
      const many = page.getByTestId('grant-many-dialog')
      await many.getByRole('radio', { name: /Ask me each time/ }).check()
      await many.getByRole('checkbox', { name: 'Select all' }).check()
      await expect(many.getByRole('button', { name: /^Grant access/ })).toBeEnabled()
      // Hold the first apply so the batch is still running when Escape is pressed. Without the hold the mock can
      // finish the whole batch first, and Escape then closes the results view, as it should.
      let release: () => void = () => {}
      const gate = new Promise<void>((r) => { release = r })
      let held = false
      const hold = async (route: Route) => {
        if (!held) { held = true; await gate }
        await route.continue()
      }
      await page.route('**/v1/access/changes/apply', hold)
      const before = await signCount(key)
      const first = page.waitForRequest((r) => r.method() === 'POST' && r.url().includes('/v1/access/changes/apply'))
      await many.getByRole('button', { name: /^Grant access/ }).click()
      await first
      await page.keyboard.press('Escape')
      await expect(many).toBeVisible()
      await expect(many.getByTestId('grant-results')).toHaveCount(0) // still running: the list, not the results
      release()
      await expect(many.getByTestId('grant-results')).toBeVisible()
      await page.unroute('**/v1/access/changes/apply', hold)
      const granted = await many.locator('[data-outcome="granted"]').count()
      expect(granted).toBeGreaterThanOrEqual(2)
      expect(sent).toHaveLength(granted)
      expect(await signCount(key)).toBe(before + granted)
    })

    test('several profiles in one go: select all, one click, one result row each', async ({ page, context }) => {
      const key = await signInWithPasskeys(page, context)
      const sent = applies(page)
      await page.goto('/ui/secrets')
      await page.getByRole('treeitem', { name: /db-password/ }).click()
      await page.getByTestId('who-can-use').getByRole('button', { name: 'Give access' }).click()
      const many = page.getByTestId('grant-many-dialog')
      await many.getByRole('radio', { name: /Ask me each time/ }).check()
      await many.getByRole('checkbox', { name: 'Select all' }).check()
      const grant = many.getByRole('button', { name: /^Grant access/ })
      await expect(grant).toBeEnabled()
      await shot(page, 'grant-many-selected')
      expect(await sideways(page)).toBe(false)
      const before = await signCount(key)
      await grant.click()
      await expect(many.getByTestId('grant-results')).toBeVisible()
      const rows = await many.getByTestId('grant-results').locator('li').all()
      expect(rows.length).toBeGreaterThanOrEqual(2)
      for (const r of rows) await expect(r).toHaveAttribute('data-outcome', 'granted')
      const granted = await many.locator('[data-outcome="granted"]').count()
      expect(granted).toBeGreaterThanOrEqual(2)
      expect(sent).toHaveLength(granted)
      expect(await signCount(key)).toBe(before + granted)
      await shot(page, 'grant-many-results')
    })
  })
}
