import { expect, test } from '@playwright/test'
import { readFile } from 'node:fs/promises'
import { signCount, signInWithPasskeys } from './helpers'

// Each journey runs the real WebAuthn ceremonies (virtual authenticator) for sign-in
// and for every step-up; signCount proves the step-up actually asked the authenticator.

test('journey: approve an agent enrollment (with step-up)', async ({ page, context }) => {
  const key = await signInWithPasskeys(page, context)
  const before = await signCount(key)
  await page.goto('/ui/agents')
  const queue = page.getByRole('region', { name: /Enrollment queue/ })
  await expect(queue).toContainText('builder-2')
  await expect(queue).toContainText('SHA256:pendingfp')
  await page.getByRole('button', { name: 'Approve enrollment of builder-2' }).click()
  await expect(page.getByRole('region', { name: /Enrollment queue/ })).toHaveCount(0)
  await expect(page.getByRole('row', { name: /builder-2/ })).toContainText('active')
  expect(await signCount(key)).toBeGreaterThan(before)
  await page.goto('/ui/audit')
  await expect(page.getByRole('row', { name: /agent\.approve/ })).toBeVisible()
})

test('journey: Services page points to Policy → Services (only policy services are grantable)', async ({ page, context }) => {
  await signInWithPasskeys(page, context)
  await page.goto('/ui/services')
  await expect(page.getByTestId('service-card')).toHaveCount(1) // seeded github
  // The old create path is gone: it produced services no profile could be granted.
  await expect(page.getByRole('button', { name: 'New from preset' })).toHaveCount(0)
  const note = page.getByRole('note', { name: 'Where to create services' })
  await expect(note).toContainText('Only services defined in the policy can be granted')
  await note.getByRole('link', { name: 'Policy → Services' }).click()
  await expect(page).toHaveURL(/\/ui\/policy/)
  await page.getByRole('tab', { name: 'Services' }).click()
  await expect(page.getByRole('button', { name: 'New service' })).toBeVisible() // creating one, with presets, is covered in policy-form.spec.ts

  // the card's test-call panel stays honest, and operators are refused by the broker as in internal/broker
  await page.goto('/ui/services')
  const card = page.getByTestId('service-card').filter({ hasText: 'github' })
  await card.getByRole('button', { name: 'Test call' }).click()
  const panel = card.getByRole('region', { name: 'Test call for github' })
  await expect(panel).toContainText('enrolled agents')
  await expect(panel).toContainText('/b/github/')
  await expect(card).not.toContainText(/HTTP \d{3}/)
  const r = await page.request.get('/b/github/')
  expect(r.status()).toBe(403)
  expect((await r.json()).code).toBe('not_granted')
})

test('journey: a stored-only service is flagged as not grantable and deletable; a policy service is not deletable here', async ({ page, context }) => {
  const key = await signInWithPasskeys(page, context)
  await page.goto('/ui/services')
  const gh = page.getByTestId('service-card').filter({ hasText: 'github' })
  // policy service: no badge, no Delete (the server would answer 404), a link to Policy instead
  await expect(gh).toHaveCount(1)
  await expect(gh.getByText('Stored only')).toHaveCount(0)
  await expect(gh.getByRole('button', { name: /^Delete/ })).toHaveCount(0)
  await expect(gh.getByRole('link', { name: /Manage github in Policy/ })).toBeVisible()

  expect((await page.request.post('/__stored_service', { data: { name: 'legacy' } })).status()).toBe(204)
  await page.goto('/ui/services')
  const legacy = page.getByTestId('service-card').filter({ hasText: 'legacy' })
  await expect(legacy.getByText('Stored only')).toBeVisible()
  await expect(legacy.getByRole('note')).toContainText('cannot be granted to a profile')
  const before = await signCount(key)
  await legacy.getByRole('button', { name: 'Delete legacy' }).click()
  await expect(page.getByTestId('service-card').filter({ hasText: 'legacy' })).toHaveCount(0)
  await expect(page.getByTestId('service-card').filter({ hasText: 'github' })).toHaveCount(1)
  expect(await signCount(key)).toBeGreaterThan(before)
})

test('journey: approve a DELETE with the A key (step-up), and deny with D', async ({ page, context }) => {
  const key = await signInWithPasskeys(page, context)
  await page.goto('/ui/approvals')
  const card = page.getByTestId('approval-card')
  await expect(card).toHaveCount(1)
  await expect(card).toContainText('DELETE github/repos/acme/app/git/refs/heads/old-branch')
  await expect(card).toContainText('Cleaning up the merged branch')
  await expect(card).toContainText('claude-code-builder/github/approve[0]')

  const before = await signCount(key)
  await page.keyboard.press('a')
  await expect(page.getByRole('heading', { name: 'No approvals waiting on you' })).toBeVisible()
  expect(await signCount(key)).toBeGreaterThan(before)

  await page.goto('/ui/audit')
  await expect(page.getByRole('row', { name: /approval\.decide.*allow/ })).toBeVisible()

  // Second request: deny via D. Seed again to get a fresh pending approval.
  await page.request.post('/__seed')
  await page.goto('/ui/approvals')
  await expect(page.getByTestId('approval-card')).toHaveCount(1)
  await page.keyboard.press('d')
  await expect(page.getByRole('heading', { name: 'No approvals waiting on you' })).toBeVisible()
  await page.goto('/ui/audit')
  await expect(page.getByRole('row', { name: /approval\.decide.*deny/ })).toBeVisible()
})

test('approvals: a request arriving while another is selected cannot be approved by A', async ({ page, context }) => {
  const key = await signInWithPasskeys(page, context)
  await page.goto('/ui/approvals')
  const cards = page.getByTestId('approval-card')
  await expect(cards).toHaveCount(1)
  await expect(cards.first()).toHaveAttribute('aria-current', 'true') // ap_delete is the selected one
  // A newer request arrives; the server lists newest first, so it lands at index 0.
  await page.request.post('/__approval', { data: { id: 'ap_new', path: '/repos/acme/app/git/refs/heads/prod', reason: 'Surprise' } })
  await expect(cards).toHaveCount(2)
  await expect(cards.first()).toContainText('heads/prod') // newest first
  await expect(cards.first()).not.toHaveAttribute('aria-current', 'true')
  await expect(cards.nth(1)).toHaveAttribute('aria-current', 'true')
  const before = await signCount(key)
  await page.keyboard.press('a')
  await expect(cards).toHaveCount(1)
  expect(await signCount(key)).toBeGreaterThan(before)
  // The one that was read and selected was decided; the newcomer is still pending, untouched.
  await expect(cards.first()).toContainText('heads/prod')
  const pending = await (await page.request.get('/v1/approvals?status=pending')).json()
  expect(pending.map((a: { id: string }) => a.id)).toEqual(['ap_new'])
  // After a decision nothing is selected, so a stray A does nothing until the operator picks a card.
  await page.keyboard.press('a')
  await expect(cards).toHaveCount(1)
  await cards.first().click()
  await expect(cards.first()).toHaveAttribute('aria-current', 'true')
})

test('journey: reveal a secret with step-up; it auto-hides after 30 s', async ({ page, context }) => {
  await page.clock.install()
  const key = await signInWithPasskeys(page, context)
  await page.goto('/ui/secrets')
  await page.getByRole('treeitem', { name: /pat-acme/ }).click()
  await expect(page.getByTestId('revealed-value')).toHaveCount(0) // masked until asked

  const before = await signCount(key)
  await page.getByRole('button', { name: 'Reveal value' }).click()
  await expect(page.getByTestId('revealed-value')).toHaveText('ghp_mock_value_v2')
  expect(await signCount(key)).toBeGreaterThan(before)
  await expect(page.getByRole('status').filter({ hasText: 'Hides in' })).toBeVisible()

  await page.clock.fastForward(29_000)
  await expect(page.getByTestId('revealed-value')).toBeVisible()
  await page.clock.fastForward(2_000)
  await expect(page.getByTestId('revealed-value')).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Reveal value' })).toBeVisible()
})

test('journey: copy a secret with step-up; never rendered; a cleared passkey copies nothing', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write'])
  const key = await signInWithPasskeys(page, context)
  await page.goto('/ui/secrets')
  await page.getByRole('treeitem', { name: /pat-acme/ }).click()
  const clip = () => page.evaluate(() => navigator.clipboard.readText())
  await page.evaluate(() => navigator.clipboard.writeText('before-copy'))

  const before = await signCount(key)
  await page.getByRole('button', { name: 'Copy value' }).click()
  await expect(page.getByText('Copied to the clipboard')).toBeAttached()
  expect(await signCount(key)).toBeGreaterThan(before)
  expect(await clip()).toBe('ghp_mock_value_v2')
  await expect(page.locator('body')).not.toContainText('ghp_mock_value_v2')
  await expect(page.getByTestId('revealed-value')).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Copy value' })).toBeFocused()

  await page.evaluate(() => navigator.clipboard.writeText('unchanged'))
  // The mock (like the server) keeps a step-up fresh for 5 min per session, so start a new session
  // (no step-up yet) and remove the passkey: the next Copy has to run a ceremony that cannot succeed.
  expect((await page.request.post('/__session')).status()).toBe(200)
  await key.clear()
  await page.getByRole('button', { name: 'Copy value' }).click()
  await expect(page.getByRole('alert')).toBeVisible()
  expect(await clip()).toBe('unchanged')
  await expect(page.locator('body')).not.toContainText('ghp_mock_value_v2')
})

test('secrets: rotate adds a version; navigating away clears a revealed value', async ({ page, context }) => {
  await signInWithPasskeys(page, context)
  await page.goto('/ui/secrets')
  await page.getByRole('treeitem', { name: /pat-acme/ }).click()
  await expect(page.getByText('v2 · current')).toBeVisible()
  await expect(page.getByText('Services that reference this secret')).toBeVisible()
  await page.getByLabel('New value').fill('ghp_rotated')
  await page.getByRole('button', { name: 'Rotate' }).click()
  await expect(page.getByText('v3 · current')).toBeVisible()
  await page.getByRole('button', { name: 'Reveal value' }).click()
  await expect(page.getByTestId('revealed-value')).toHaveText('ghp_rotated')
  await page.getByRole('link', { name: 'Audit' }).click()
  await page.getByRole('link', { name: 'Secrets' }).click()
  await expect(page.locator('body')).not.toContainText('ghp_rotated')
})

test('policy: schema errors, semantic diff, dry-run and apply', async ({ page, context }) => {
  await signInWithPasskeys(page, context)
  await page.goto('/ui/policy')
  await page.getByRole('tab', { name: 'Advanced (YAML)' }).click()
  const editor = page.getByTestId('policy-editor')
  await expect(editor).toBeVisible()
  await expect(page.getByText('Schema valid')).toBeVisible()

  const setText = async (t: string) => {
    await editor.click()
    await page.keyboard.press('Control+a')
    await page.keyboard.insertText(t) // insertText avoids Monaco auto-indent
  }
  await setText('version: nope\n')
  await expect(page.getByRole('group').or(page.getByLabel('Validation problems'))).toContainText('version')

  // One-line flow-style YAML: typing multi-line text into Monaco would auto-indent.
  const base = (methods: string) =>
    `{ version: 1, profiles: { claude-code-builder: { tailnet: { tags: ["tag:agent-claude"] }, services: { github: { allow: [{ methods: [${methods}], paths: ["/repos/acme/**"] }], approve: [{ methods: [DELETE], paths: ["/**"] }] } } } }, services: { github: { upstream: "https://api.github.com", inject: { header: Authorization, format: "Bearer {{secret}}" }, secret: github/pat-acme } } }`
  // A typo and a missing required key are rejected by the schema itself: no "Schema valid", no Apply.
  await setText(base('GET').replace('allow:', 'alow:'))
  await expect(page.getByLabel('Validation problems')).toContainText('alow')
  await expect(page.getByText('Schema valid')).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Apply policy' })).toBeDisabled()
  await setText(base('GET').replace('tailnet: { tags: ["tag:agent-claude"] }, ', ''))
  await expect(page.getByLabel('Validation problems')).toContainText('tailnet')
  await expect(page.getByRole('button', { name: 'Apply policy' })).toBeDisabled()
  await setText(base('GET, POST'))
  await expect(page.getByLabel('Semantic diff')).toContainText('claude-code-builder gains POST on github')
  await page.getByRole('button', { name: 'Dry-run' }).click()
  await expect(page.getByLabel('Dry-run result')).toContainText('gains POST')
  await page.getByRole('button', { name: 'Apply policy' }).click()
  await expect(page.getByRole('status').filter({ hasText: 'Applied as version' })).toBeVisible()
})

test('audit: timeline, filter, chain badge and step-up-gated full export', async ({ page, context }) => {
  const key = await signInWithPasskeys(page, context)
  await page.goto('/ui/audit')
  await expect(page.getByRole('row', { name: /broker\.request/ })).toHaveCount(2)
  await page.getByLabel('Decision').selectOption('allow')
  await expect(page.getByRole('row', { name: /broker\.request/ })).toHaveCount(1)
  await page.getByRole('button', { name: 'Verify chain' }).click()
  await expect(page.getByRole('status').filter({ hasText: 'Chain verified' })).toBeVisible()
  // Export needs a fresh passkey assertion on the real server (SPEC §4), so the UI must ask for it.
  const before = await signCount(key)
  const dl = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Export JSONL' }).click()
  const d = await dl
  expect(d.suggestedFilename()).toBe('tailvault-audit.jsonl')
  expect(await signCount(key)).toBeGreaterThan(before)
  const lines = (await readFile((await d.path())!, 'utf8')).split('\n').filter(Boolean).map((l) => JSON.parse(l))
  expect(lines.map((l) => l.seq).slice(0, 2)).toEqual([1, 2])
})

test('audit export pages through the whole chain, not just the first 1000 events', async ({ page, context }) => {
  await signInWithPasskeys(page, context)
  await page.request.post('/__audit_fill', { data: { n: 2300 } })
  await page.goto('/ui/audit')
  const dl = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Export JSONL' }).click()
  const seqs = (await readFile((await (await dl).path())!, 'utf8')).split('\n').filter(Boolean).map((l) => JSON.parse(l).seq as number)
  expect(seqs.length).toBeGreaterThanOrEqual(2302)
  expect(new Set(seqs).size).toBe(seqs.length) // no duplicates or gaps between pages
  expect(seqs).toEqual(seqs.map((_, i) => i + 1))
})

test('pulse shows pending approvals pinned on top and the seal chip; agent drawer can revoke', async ({ page, context }) => {
  await signInWithPasskeys(page, context)
  await page.goto('/ui/')
  await expect(page.getByLabel('Pending approvals')).toContainText('DELETE github/repos/acme/app')
  await expect(page.getByText('Unsealed')).toBeVisible()
  await expect(page.getByRole('row', { name: /broker\.request/ }).first()).toBeVisible()

  await page.goto('/ui/agents')
  await page.getByRole('button', { name: 'builder-1' }).click()
  await expect(page.getByRole('dialog')).toContainText('SHA256:activefp')
  await page.getByRole('button', { name: 'Revoke agent' }).click()
  await expect(page.getByRole('row', { name: /builder-1/ })).toContainText('revoked')
})

test('settings: keyd status, node info, recovery and backup commands, add passkey', async ({ page, context }) => {
  await signInWithPasskeys(page, context)
  await page.goto('/ui/settings')
  await expect(page.getByRole('region', { name: 'keyd status' })).toContainText('healthy')
  await expect(page.getByRole('region', { name: 'Tailscale node' })).toContainText('mock-node')
  await expect(page.getByRole('region', { name: 'Recovery kit' })).toContainText('tailvault recovery regenerate')
  await expect(page.getByRole('region', { name: 'Backups' })).toContainText('tailvault backup')
})

test('journey: security alerts show in the inbox until acknowledged', async ({ page, context }) => {
  await signInWithPasskeys(page, context)
  const seed = await page.request.post('/__alerts', {
    data: { alerts: [
      { seq: 3, ts: new Date().toISOString(), action: 'operator.passkey.removed', decision: 'allow', summary: 'A passkey was removed (passkey pk_1) and its sessions were revoked.', persistent: false },
      { seq: 5, ts: new Date().toISOString(), action: 'operator.recovery', decision: 'allow', summary: 'Operator recovery used the recovery kit.', persistent: true },
    ] },
  })
  expect(seed.ok()).toBeTruthy()
  for (const path of ['/ui/', '/ui/approvals']) {
    await page.goto(path)
    const alerts = page.getByTestId('security-alert')
    await expect(alerts).toHaveCount(2)
    await expect(alerts.first()).toHaveAttribute('data-action', 'operator.recovery')
    await expect(alerts.nth(1)).toHaveAttribute('data-action', 'operator.passkey.removed')
  }
  await page.reload() // not dismissed by merely seeing it
  await expect(page.getByTestId('security-alert')).toHaveCount(2)
  await page.getByRole('button', { name: 'Acknowledge all' }).click()
  await expect(page.getByTestId('security-alert')).toHaveCount(0)
})

// ---- one-request enrollment card (docs/design/agent-enrollment-one-request.md §4.3) ----

test('journey: approve an enrollment request with a passkey step-up', async ({ page, context }) => {
  const key = await signInWithPasskeys(page, context)
  await page.goto('/ui/agents')
  const region = page.getByRole('region', { name: 'Enrollment requests (1)' })
  await expect(region).toContainText('claude-devbox')
  await expect(region).toContainText('alice@example.com')
  await expect(region).toContainText('SHA256:enrollfp3')
  await expect(region).toContainText('unverified')
  await expect(region.getByTestId('widen-shared_profile')).toBeVisible()
  await expect(region.getByTestId('widen-pin_bypass')).toBeVisible()
  await expect(region.getByTestId('enrollment-expiry')).toContainText('expires in')
  const before = await signCount(key)
  await region.getByRole('button', { name: /Approve with passkey/ }).click()
  await expect(page.getByRole('region', { name: /Enrollment requests/ })).toHaveCount(0)
  await expect(page.getByRole('row', { name: /claude-devbox/ })).toContainText('active')
  expect(await signCount(key)).toBeGreaterThan(before)
  await page.goto('/ui/audit')
  await expect(page.getByRole('row', { name: /enrollment\.approve/ })).toBeVisible()
})

test('journey: reject an enrollment request with a reason, no passkey needed', async ({ page, context }) => {
  const key = await signInWithPasskeys(page, context)
  await page.goto('/ui/agents')
  const before = await signCount(key)
  await page.getByRole('button', { name: 'Reject claude-devbox' }).click()
  await page.getByLabel(/Reason/).fill('not one of ours')
  await page.getByRole('button', { name: /Confirm reject/ }).click()
  await expect(page.getByRole('region', { name: /Enrollment requests/ })).toHaveCount(0)
  await expect(page.getByRole('row', { name: /claude-devbox/ })).toHaveCount(0)
  expect(await signCount(key)).toBe(before)
  await page.goto('/ui/audit')
  await expect(page.getByRole('row', { name: /enrollment\.reject/ })).toBeVisible()
})

test('journey: a policy edit after the preview gives a conflict, the fresh plan is shown, nothing is auto-approved', async ({ page, context }) => {
  await signInWithPasskeys(page, context)
  await page.goto('/ui/agents')
  const region = page.getByRole('region', { name: 'Enrollment requests (1)' })
  await expect(region).toContainText('claude-devbox')
  expect((await page.request.post('/__policy_bump')).status()).toBe(204)
  await region.getByRole('button', { name: /Approve with passkey/ }).click()
  await expect(region.getByTestId('enrollment-conflict')).toContainText('policy changed')
  // still pending: the operator has to decide again on the re-fetched plan
  await expect(page.getByRole('row', { name: /claude-devbox/ })).toHaveCount(0)
  await region.getByRole('button', { name: /Approve with passkey/ }).click()
  await expect(page.getByRole('region', { name: /Enrollment requests/ })).toHaveCount(0)
  await expect(page.getByRole('row', { name: /claude-devbox/ })).toContainText('active')
})

test('journey: changing the mode after the preview re-previews and approval applies exactly that plan', async ({ page, context }) => {
  await signInWithPasskeys(page, context)
  await page.goto('/ui/agents')
  const region = page.getByRole('region', { name: 'Enrollment requests (1)' })
  await expect(region.getByRole('region', { name: 'Plan' })).toContainText('existing profile claude-code-builder')
  await region.getByLabel('Own copy').check()
  await expect(region.getByRole('region', { name: 'Plan' })).toContainText('new profile claude-code-builder--claude-devbox')
  await region.getByLabel('github').check()
  await expect(region.getByTestId('plan-diff')).toContainText('left out of the copy')
  await region.getByRole('button', { name: /Approve with passkey/ }).click()
  await expect(page.getByRole('region', { name: /Enrollment requests/ })).toHaveCount(0)
  const profiles = await (await page.request.get('/v1/policy/profiles')).json()
  const copy = profiles.profiles.find((p: { name: string }) => p.name === 'claude-code-builder--claude-devbox')
  expect(copy).toBeTruthy()
  expect(Object.keys(copy.services ?? {})).toEqual([])
  await page.getByRole('button', { name: 'claude-devbox' }).click()
  await expect(page.getByRole('dialog')).toContainText('claude-code-builder--claude-devbox')
})

test('settings: the join credential is set with a passkey, shows only its status, and can be removed', async ({ page, context }) => {
  await signInWithPasskeys(page, context)
  await page.goto('/ui/settings')
  const note = page.getByRole('region', { name: 'Agent enrollment' })
  await expect(note).toContainText('tag:tailvault-agent')
  await expect(note).toContainText('15 minutes')
  const panel = note.getByTestId('join-credential')
  await expect(panel.getByTestId('join-status')).toHaveText('not configured')
  await expect(panel.getByRole('button', { name: 'Remove credential' })).toHaveCount(0)

  // A client with too many scopes is refused and nothing is stored.
  await panel.getByLabel('OAuth client ID').fill('example-client-id')
  await panel.getByLabel('OAuth client secret').fill('tskey-client-wide-scope-example')
  await panel.getByRole('button', { name: 'Save credential' }).click()
  await expect(panel.getByRole('alert')).toContainText('auth_keys')
  await expect(panel.getByLabel('OAuth client secret')).toHaveValue('')
  await expect(panel.getByTestId('join-status')).toHaveText('not configured')

  await panel.getByLabel('OAuth client ID').fill('example-client-id')
  await panel.getByLabel('OAuth client secret').fill('tskey-client-example-secret')
  await panel.getByRole('button', { name: 'Save credential' }).click()
  await expect(panel.getByTestId('join-status')).toHaveText('configured')
  await expect(panel.getByLabel('OAuth client secret')).toHaveValue('')
  await expect(page.getByText('tskey-client-example-secret')).toHaveCount(0)
  await expect(panel.getByRole('button', { name: 'Rotate credential' })).toBeDisabled()

  await panel.getByRole('button', { name: 'Remove credential' }).click()
  await panel.getByRole('button', { name: 'Confirm remove' }).click()
  await expect(panel.getByTestId('join-status')).toHaveText('not configured')
})
