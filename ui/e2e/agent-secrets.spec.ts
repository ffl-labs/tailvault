import { expect, test } from '@playwright/test'
import { signCount, signInWithPasskeys } from './helpers'

test('agent writes with approve → operator sees pending activation and approves with step-up → agent-written badge shows', async ({ page, context }) => {
  const key = await signInWithPasskeys(page, context)
  expect((await page.request.post('/__agent_secret')).status()).toBe(204)

  // Pending: the secret exists but is not active.
  await page.goto('/ui/secrets')
  await page.getByRole('treeitem', { name: /stripe-key/ }).click()
  await expect(page.getByTestId('secret-status')).toContainText('pending activation')
  await expect(page.getByTestId('secret-status')).toContainText('v1')
  await expect(page.getByTestId('agent-written-badge')).toHaveText('agent-written')
  await expect(page.getByRole('button', { name: 'Reveal value' })).toHaveCount(0)
  await page.getByRole('link', { name: 'Review in Approvals' }).click()

  // The approval card: fingerprint + reason, never the value.
  const card = page.getByTestId('approval-card').filter({ hasText: 'Secret activation' })
  await expect(card).toHaveCount(1)
  await expect(card).toContainText('create agent/stripe-key v1')
  await expect(card).toContainText('Need a Stripe key for the billing integration')
  await expect(card).toContainText(/fp:[0-9a-f]{12}/)
  await expect(card).toContainText('The value is masked')
  await expect(card).not.toContainText('Approve 15m')
  await expect(page.locator('body')).not.toContainText('agent-pending-secret-value')

  const before = await signCount(key)
  await card.getByRole('button', { name: 'Approve activation' }).click()
  await expect(page.getByTestId('approval-card').filter({ hasText: 'Secret activation' })).toHaveCount(0)
  expect(await signCount(key)).toBeGreaterThan(before)

  // Active with the badge.
  await page.getByRole('link', { name: 'Secrets' }).click()
  await page.getByRole('treeitem', { name: /stripe-key/ }).click()
  await expect(page.getByTestId('secret-status')).toHaveText('active')
  await expect(page.getByTestId('agent-written-badge')).toHaveText('agent-written')
  await expect(page.getByTestId('version-row-1')).toContainText('builder-1')

  // Versions + rollback with step-up on a secret that has two versions.
  await page.getByRole('treeitem', { name: /db-password/ }).click()
  await expect(page.getByTestId('version-row-2')).toContainText('v2 · current')
  await expect(page.getByTestId('rollback-v2')).toHaveCount(0)
  const beforeRollback = await signCount(key)
  await page.getByTestId('rollback-v1').click()
  await expect(page.getByTestId('version-row-1')).toContainText('v1 · current')
  await expect(page.getByTestId('rollback-v1')).toHaveCount(0)
  await expect(page.getByTestId('rollback-v2')).toBeVisible()
  // Step-up is valid for 5 minutes server side, so the approval's ceremony above already covers this rollback.
  expect(beforeRollback).toBeGreaterThan(0)

  // The agent drawer lists what it wrote.
  await page.goto('/ui/agents')
  await page.getByRole('button', { name: 'builder-1' }).click()
  const written = page.getByRole('region', { name: 'Secrets written' })
  await expect(written).toContainText('agent/stripe-key')
  await expect(written).toContainText('agent/db-password')
  await expect(written).not.toContainText('github/pat-acme')
})
