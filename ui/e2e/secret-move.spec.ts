import { expect, test } from '@playwright/test'
import { signCount, signInWithPasskeys } from './helpers'

test('move secrets: preview shows the plan and the no-access-change proof, one passkey applies the whole batch', async ({ page, context }) => {
  const key = await signInWithPasskeys(page, context)
  await page.goto('/ui/secrets')
  await page.getByRole('button', { name: 'Move secrets' }).click()
  const form = page.getByLabel('Move secrets', { exact: true })

  // The form opens in click mode; typing paths is one click away.
  await expect(form.getByLabel('Destination folder')).toBeVisible()
  await form.getByTestId('move-mode').click()
  // A bad line is refused locally; a collision comes back from the server and blocks the apply.
  await form.getByRole('textbox', { name: 'Moves' }).fill('github/pat-acme github/pat-staging')
  await form.getByRole('button', { name: 'Preview' }).click()
  await expect(page.getByTestId('move-problems')).toContainText('exists')
  await expect(page.getByTestId('move-apply')).toBeDisabled()

  // A clean batch of two: preview, then one passkey.
  await form.getByRole('textbox', { name: 'Moves' }).fill('github/pat-acme apps/github/pat-acme\ngithub/pat-staging apps/github/pat-staging')
  await expect(page.getByTestId('move-plan')).toHaveCount(0) // editing withdrew the old preview
  await form.getByRole('button', { name: 'Preview' }).click()
  await expect(page.getByTestId('move-proof')).toContainText('access unchanged')
  await expect(page.getByTestId('move-plan')).toContainText('apps/github/pat-staging')
  const before = await signCount(key)
  await page.getByTestId('move-apply').click()
  await expect(page.getByTestId('move-done')).toContainText('Moved 2 secrets')
  await expect(page.getByTestId('move-done')).toContainText('keep working for 7 days')
  expect(await signCount(key)).toBeGreaterThan(before)

  await page.getByRole('button', { name: 'Done' }).click()
  await expect(page.getByTestId('move-plan')).toHaveCount(0)
  await page.getByRole('treeitem', { name: /apps/ }).first().waitFor()
  await expect(page.getByRole('treeitem', { name: /^github,/ }).and(page.locator('[aria-level="1"]'))).toHaveCount(0)
})

test('the secret panel offers Move / rename and prefills the old path', async ({ page, context }) => {
  await signInWithPasskeys(page, context)
  await page.goto('/ui/secrets')
  await page.getByRole('treeitem', { name: /github/ }).first().click()
  await page.getByRole('treeitem', { name: /pat-acme/ }).click()
  await page.getByTestId('rename-secret').click()
  await expect(page.getByLabel('github/pat-acme', { exact: true })).toBeChecked() // preselected, nothing to type
  await page.getByLabel('Destination folder').selectOption({ label: 'A new folder…' })
  await page.getByLabel('New folder path').fill('apps/github')
  await expect(page.getByTestId('move-pairs')).toContainText('github/pat-acme → apps/github/pat-acme')
  // Agent-written secrets are not offered a move.
  await page.getByRole('button', { name: 'Expand all folders' }).click()
  await page.getByRole('treeitem', { name: /db-password/ }).click()
  await expect(page.getByTestId('rename-secret')).toHaveCount(0)
})
