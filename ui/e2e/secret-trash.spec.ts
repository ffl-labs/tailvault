import { expect, test, type Page } from '@playwright/test'
import { signCount, signInWithPasskeys } from './helpers'

const openSecret = async (page: Page, name: RegExp) => {
  await page.goto('/ui/secrets')
  await page.getByRole('treeitem', { name }).click()
  await page.getByRole('button', { name: 'Delete secret', exact: true }).click()
  return page.getByTestId('delete-confirm')
}

test('delete moves the secret to the Trash; restoring it with the passkey puts it back at the same path', async ({ page, context }) => {
  const key = await signInWithPasskeys(page, context)
  const dlg = await openSecret(page, /pat-staging/)
  await expect(dlg.getByTestId('delete-trash-note')).toContainText('Moves to Trash and is destroyed after 7 days; restore it any time until then')
  await expect(dlg.getByRole('radio', { name: /Move to Trash/ })).toBeChecked()
  const before = await signCount(key)
  await dlg.getByRole('button', { name: 'Move to Trash with passkey' }).click()
  await expect(page.getByRole('treeitem', { name: /pat-staging/ })).toHaveCount(0)
  expect(await signCount(key)).toBeGreaterThan(before)

  // It is listed under Trash, with when it goes.
  await page.getByTestId('open-trash').click()
  await expect(page).toHaveURL(/\/ui\/secrets\/trash$/)
  const row = page.getByTestId('trash-row').filter({ hasText: 'github/pat-staging' })
  await expect(row).toContainText('deleted just now by operator@example, destroyed automatically in 7 days')
  await expect(row).toContainText('1 version')

  // Restore: preview first, then apply (the delete's passkey step-up is still fresh, so no second prompt is needed).
  await row.getByRole('button', { name: /^Restore / }).click()
  const restore = page.getByTestId('trash-dialog')
  await expect(restore.getByTestId('restore-row')).toContainText('github/pat-staging')
  await restore.getByTestId('restore-apply').click()
  await expect(restore.getByTestId('restore-done')).toContainText('github/pat-staging')
  await restore.getByRole('button', { name: 'Done' }).click()
  await expect(page.getByText('The Trash is empty')).toBeVisible()

  // Back at the same path, with its version.
  const live = await (await page.request.get('/v1/secrets')).json()
  expect(live.map((s: { path: string }) => s.path)).toContain('github/pat-staging')
  await page.goto('/ui/secrets')
  await expect(page.getByRole('treeitem', { name: /pat-staging/ })).toBeVisible()
})

test('Destroy now in the delete dialog skips the Trash', async ({ page, context }) => {
  const key = await signInWithPasskeys(page, context)
  const dlg = await openSecret(page, /pat-staging/)
  await dlg.getByRole('radio', { name: /Destroy now/ }).check()
  await expect(dlg.getByTestId('delete-destroy-note')).toContainText('Use this if the value leaked')
  const go = dlg.getByRole('button', { name: 'Destroy now with passkey' })
  await expect(go).toBeEnabled()
  const before = await signCount(key)
  await go.click()
  await expect(page.getByRole('treeitem', { name: /pat-staging/ })).toHaveCount(0)
  expect(await signCount(key)).toBeGreaterThan(before)
  const trash = await (await page.request.get('/v1/secrets/trash')).json()
  expect(trash.items).toEqual([])
})

test('restoring needs one passkey touch, after a preview that changes nothing', async ({ page, context }) => {
  const key = await signInWithPasskeys(page, context)
  expect((await page.request.post('/__seed/trash')).status()).toBe(204)
  await page.goto('/ui/secrets/trash')
  const before = await signCount(key)
  await page.getByRole('button', { name: 'Restore github/pat-staging' }).click()
  const restore = page.getByTestId('trash-dialog')
  await expect(restore.getByTestId('restore-row')).toContainText('github/pat-staging')
  expect(await signCount(key)).toBe(before)
  await restore.getByTestId('restore-apply').click()
  await expect(restore.getByTestId('restore-done')).toContainText('github/pat-staging')
  expect(await signCount(key)).toBeGreaterThan(before)
})

test('restore never overwrites: a live secret at the path is a conflict', async ({ page, context }) => {
  await signInWithPasskeys(page, context)
  expect((await page.request.post('/__seed/trash')).status()).toBe(204)
  expect((await page.request.post('/v1/secrets', { data: { path: 'github/pat-staging', kind: 'api_key', value: 'example-value' } })).status()).toBe(201)
  await page.goto('/ui/secrets/trash')
  await page.getByRole('button', { name: 'Restore github/pat-staging' }).click()
  await expect(page.getByTestId('restore-problems')).toContainText('conflict')
  await expect(page.getByTestId('restore-apply')).toBeDisabled()
})

test('Destroy now from the Trash removes the value for good, after a preview and a passkey', async ({ page, context }) => {
  const key = await signInWithPasskeys(page, context)
  expect((await page.request.post('/__seed/trash')).status()).toBe(204) // github/pat-staging is already in the Trash
  await page.goto('/ui/secrets/trash')
  const row = page.getByTestId('trash-row').filter({ hasText: 'github/pat-staging' })
  await row.getByRole('button', { name: /^Destroy .* now$/ }).click()
  const confirm = page.getByTestId('trash-dialog')
  await expect(confirm).toContainText('This removes the value for good.')
  await expect(confirm.getByTestId('destroy-row')).toContainText('github/pat-staging')
  const before = await signCount(key)
  await confirm.getByTestId('destroy-apply').click()
  await expect(confirm.getByTestId('destroy-done')).toContainText('Destroyed 1 secret')
  expect(await signCount(key)).toBeGreaterThan(before)
  await confirm.getByRole('button', { name: 'Done' }).click()
  await expect(page.getByText('The Trash is empty')).toBeVisible()
  const live = await (await page.request.get('/v1/secrets')).json()
  expect(live.map((s: { path: string }) => s.path)).not.toContain('github/pat-staging')
})

test('bulk delete: Destroy now asks for a new preview, and Trash items can be restored together', async ({ page, context }) => {
  await signInWithPasskeys(page, context)
  await page.goto('/ui/secrets')
  await page.getByRole('button', { name: 'Delete secrets' }).click()
  const form = page.getByLabel('Delete secrets', { exact: true })
  await form.getByLabel('All in github').check()
  await form.getByRole('button', { name: 'Preview' }).click()
  await expect(page.getByTestId('delete-plan')).toBeVisible()
  await expect(page.getByTestId('delete-apply')).toHaveText('Move 2 secrets to Trash with one passkey')
  await form.getByRole('radio', { name: /Destroy now/ }).check()
  await expect(page.getByTestId('delete-plan')).toHaveCount(0) // the plan was for the Trash
  await form.getByRole('radio', { name: /Move to Trash/ }).check()
  await form.getByRole('button', { name: 'Preview' }).click()
  await page.getByTestId('delete-anyway').check() // one of the two secrets is in use
  await page.getByTestId('delete-apply').click()
  await expect(page.getByTestId('delete-done')).toContainText('Moved 2 secrets to the Trash')
  await page.getByRole('button', { name: 'Done' }).click()

  await page.getByTestId('open-trash').click()
  await expect(page.getByTestId('trash-row')).toHaveCount(2)
  await page.getByTestId('trash-all').check()
  await page.getByTestId('trash-restore-selected').click()
  const restore = page.getByTestId('trash-dialog')
  await expect(restore.getByTestId('restore-row')).toHaveCount(2)
  await restore.getByTestId('restore-apply').click()
  await expect(restore.getByTestId('restore-done')).toContainText('Restored 2 secrets')
})
