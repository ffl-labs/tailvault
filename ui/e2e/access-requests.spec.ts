import { expect, test, type Page } from '@playwright/test'
import { signCount, signInWithPasskeys } from './helpers'

// Agent access requests (policy UX C11) in the console, against the mock (a rough model of the real routes:
// the real API is covered by internal/api and e2e/suite, the real passkey + real CLI by
// e2e-journey/access-request-journey.spec.ts). The passkey ceremonies here are real WebAuthn on a
// virtual authenticator: signCount proves exactly one assertion per approval and none for a deny.
// TV_SHOTS=<dir> saves screenshots for review.
const shot = async (page: Page, name: string) => {
  const dir = process.env.TV_SHOTS
  if (dir) await page.screenshot({ path: `${dir}/${name}-${page.viewportSize()?.width ?? 0}.png`, fullPage: true })
}

const HOSTILE = 'Need the staging token <img src=x onerror="window.__pwned=1"> **now** [click](javascript:window.__pwned=1)\n<script>window.__pwned=1</script>'

async function setup(page: Page, context: Parameters<typeof signInWithPasskeys>[1]) {
  const key = await signInWithPasskeys(page, context)
  expect((await page.request.post('/__seed/c8')).status()).toBe(204) // adds ci-1 (profile ci-runner) and github/* secrets
  return key
}
const file = async (page: Page, id: string, paths: object[], reason: string, agent_id = 'ag_ci') =>
  expect((await page.request.post('/__request', { data: { id, agent_id, paths, reason } })).status()).toBe(204)

test('inbox card: reason is text, tier defaults to ask, one passkey approves, the agent badge clears', async ({ page, context }) => {
  const key = await setup(page, context)
  await file(page, 'acr_stg', [{ path: 'github/pat-staging' }], HOSTILE)

  // The Agents screen shows the badge on the requesting agent only.
  await page.goto('/ui/agents')
  await expect(page.getByTestId('agent-request-badge')).toHaveCount(1)
  await expect(page.getByRole('row', { name: /ci-1/ }).getByTestId('agent-request-badge')).toBeVisible()
  await expect(page.getByRole('row', { name: /builder-1/ }).getByTestId('agent-request-badge')).toHaveCount(0)
  await shot(page, 'agents-badge')
  await page.getByRole('button', { name: 'ci-1' }).click()
  await expect(page.getByTestId('agent-detail-request-badge')).toContainText('access request pending')
  await page.keyboard.press('Escape')

  // The card in the Approvals inbox.
  await page.getByTestId('agent-request-badge').click()
  await expect(page).toHaveURL(/\/ui\/approvals$/)
  await expect(page.getByRole('heading', { name: 'Access requests (1)' })).toBeVisible()
  const card = page.getByTestId('access-request-card')
  await expect(card).toHaveCount(1)
  await expect(card.getByTestId('access-request-agent')).toHaveText('ci-1')
  await expect(card.getByTestId('access-request-paths')).toContainText('github/pat-staging')

  // The agent's words are plain text: every character is visible, nothing executed or rendered as markup.
  const quote = card.getByTestId('access-request-reason')
  expect(await quote.textContent()).toBe(HOSTILE)
  expect(await quote.locator('*').count()).toBe(0)
  expect(await page.evaluate(() => (window as unknown as { __pwned?: number }).__pwned)).toBeUndefined()
  await expect(card.locator('img, script, a[href^="javascript"]')).toHaveCount(0)
  await expect(card).toContainText('unverified, written by the agent')

  // Tier chooser defaults to "Ask me each time"; the plan is the server's, in plain English.
  await expect(card.getByLabel(/Ask me each time/)).toBeChecked()
  await expect(card.getByLabel(/Immediately/)).not.toBeChecked()
  await expect(card.getByTestId('diff-text')).toContainText('ci-runner may now request approved injection of operator-imported secrets at: github/pat-staging')
  await expect(card.getByTestId('confirm-line')).toHaveText('Confirm: ci-1 can use 1 secret, asking you each time.')
  await shot(page, 'access-request-card')

  // Switching the tier asks the server for that tier's plan; switching back restores the default.
  await card.getByLabel(/Immediately/).check()
  await expect(card.getByTestId('diff-text')).toContainText('ci-runner may now inject operator-imported secrets at: github/pat-staging')
  await expect(card.getByTestId('confirm-line')).toContainText('immediately, with no approval')
  await shot(page, 'access-request-card-immediate')
  await card.getByLabel(/Ask me each time/).check()
  await expect(card.getByTestId('confirm-line')).toContainText('asking you each time')

  // One passkey assertion approves it as "ask".
  const before = await signCount(key)
  await card.getByRole('button', { name: /Approve with passkey/ }).click()
  await expect(page.getByTestId('access-request-card')).toHaveCount(0)
  expect(await signCount(key)).toBe(before + 1)
  await expect(page.getByRole('heading', { name: /Access requests/ })).toHaveCount(0)

  // The policy now carries exactly that path at "ask", and the badge is gone.
  await page.goto('/ui/secrets')
  await page.getByRole('treeitem', { name: /pat-staging/ }).click()
  const who = page.getByTestId('who-can-use')
  await expect(who.getByTestId('who-ci-runner').getByTestId('tier-ask')).toHaveText('Ask me each time')
  await page.goto('/ui/agents')
  await expect(page.getByTestId('agent-request-badge')).toHaveCount(0)
})

test('deny: no passkey, no policy change, the card and the badge go away', async ({ page, context }) => {
  const key = await setup(page, context)
  await file(page, 'acr_no', [{ path: 'github/pat-staging' }], 'Refresh the staging token for the nightly job')
  await page.goto('/ui/approvals')
  const card = page.getByTestId('access-request-card')
  await expect(card).toHaveCount(1)
  const before = await signCount(key)
  await card.getByRole('button', { name: /^Deny/ }).click()
  await expect(page.getByTestId('access-request-card')).toHaveCount(0)
  expect(await signCount(key)).toBe(before) // narrowing needs no ceremony
  await page.goto('/ui/secrets')
  await page.getByRole('treeitem', { name: /pat-staging/ }).click()
  await expect(page.getByTestId('who-can-use').getByTestId('who-ci-runner')).toHaveCount(0)
  await page.goto('/ui/agents')
  await expect(page.getByTestId('agent-request-badge')).toHaveCount(0)
  const audit = await page.request.get('/v1/audit?limit=100')
  expect(JSON.stringify(await audit.json())).toContain('access.request.reject')
})

test('a folder request lists its literal children with their flags; flagged paths cannot be approved', async ({ page, context }) => {
  await setup(page, context)
  await file(page, 'acr_dir', [{ folder: 'github' }], 'Rotate every GitHub token this job uses')
  await file(page, 'acr_bad', [{ path: 'restricted/ops/key' }, { path: 'github/nope' }], 'Please let me read the ops key')
  await page.goto('/ui/approvals')
  await expect(page.getByRole('heading', { name: 'Access requests (2)' })).toBeVisible()

  const dir = page.getByTestId('access-request-card').filter({ hasText: 'acr_dir' })
  await expect(dir.getByTestId('access-request-paths')).toContainText('github/')
  await expect(dir.getByTestId('access-request-paths')).toContainText('github/pat-staging')
  await expect(dir.getByTestId('access-request-paths')).toContainText('already granted')
  await expect(dir.getByTestId('access-request-paths')).toContainText('protected')
  await expect(dir.getByTestId('confirm-line')).toHaveText('Confirm: ci-1 can use 1 secret, asking you each time.')
  await expect(dir.getByRole('button', { name: /Approve with passkey/ })).toBeEnabled()

  const bad = page.getByTestId('access-request-card').filter({ hasText: 'acr_bad' })
  await expect(bad.getByText('restricted: never granted')).toBeVisible()
  await expect(bad.getByText('no such secret')).toBeVisible()
  await expect(bad.getByTestId('access-request-blocked')).toBeVisible()
  await expect(bad.getByRole('button', { name: /Approve with passkey/ })).toBeDisabled()
  await shot(page, 'access-requests-flagged')
  await bad.getByRole('button', { name: /^Deny/ }).click()
  await expect(page.getByRole('heading', { name: 'Access requests (1)' })).toBeVisible()
})

test('a policy change between view and tap is a 409: nothing is applied, the plan reloads', async ({ page, context }) => {
  await setup(page, context)
  await file(page, 'acr_race', [{ path: 'github/pat-staging' }], 'Refresh the staging token for the nightly job')
  await page.goto('/ui/approvals')
  const card = page.getByTestId('access-request-card')
  await expect(card.getByTestId('confirm-line')).toBeVisible()
  expect((await page.request.post('/__access/bump')).status()).toBe(204) // a concurrent policy edit
  await card.getByRole('button', { name: /Approve with passkey/ }).click()
  await expect(page.getByTestId('access-request-conflict')).toBeVisible()
  await expect(card).toHaveCount(1)
  await shot(page, 'access-request-conflict')
  // The reloaded plan is approvable again.
  await card.getByRole('button', { name: /Approve with passkey/ }).click()
  await expect(page.getByTestId('access-request-card')).toHaveCount(0)
})

test('a request for a write folder only: the folder block shows, one passkey approves it, and the folder is reported as given', async ({ page, context }) => {
  const key = await setup(page, context)
  expect((await page.request.post('/__request', { data: { id: 'acr_wf', agent_id: 'ag_ci', paths: [], write_folder: 'team/builds', reason: 'Keep build output where the team can find it' } })).status()).toBe(204)
  await page.goto('/ui/approvals')
  const card = page.getByTestId('access-request-card').filter({ hasText: 'acr_wf' })
  await expect(card.getByTestId('access-request-write')).toContainText('team/builds/')
  await expect(card.getByTestId('access-request-write-agents')).toContainText('ci-1')
  await expect(card.getByRole('radio', { name: /go live after I approve them/ })).toBeChecked()
  await expect(card.getByTestId('confirm-line')).toContainText('ci-1 can create, rotate and use secrets under `team/builds/**`')
  await shot(page, 'access-request-write-folder')
  const before = await signCount(key)
  await card.getByRole('button', { name: /Approve with passkey/ }).click()
  await expect(page.getByTestId('access-request-given')).toContainText('write access to team/builds/ given')
  expect(await signCount(key)).toBe(before + 1)
  await expect(page.getByTestId('access-request-card')).toHaveCount(0)
})
