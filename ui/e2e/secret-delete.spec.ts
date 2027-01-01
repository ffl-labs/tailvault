import { expect, test, type Page } from '@playwright/test'
import { signCount, signInWithPasskeys } from './helpers'

const openDelete = async (page: Page) => {
  await page.goto('/ui/secrets')
  await page.getByRole('button', { name: 'Delete secrets' }).click()
  return page.getByLabel('Delete secrets', { exact: true })
}

for (const [name, size] of [['desktop', { width: 1280, height: 800 }], ['phone', { width: 375, height: 700 }]] as const) {
  test(`delete secrets by ticking boxes: preview, then one passkey deletes only what was previewed (${name})`, async ({ page, context }) => {
    await page.setViewportSize(size)
    const key = await signInWithPasskeys(page, context)
    const form = await openDelete(page)

    // The form opens with tick boxes; typing paths is one click away. Nothing is offered under restricted/.
    await expect(form.getByLabel('github/pat-acme', { exact: true })).toBeVisible()
    await expect(form.getByRole('textbox', { name: 'Secrets' })).toHaveCount(0)
    await expect(form.getByRole('button', { name: 'Preview' })).toBeDisabled()
    await expect(form.getByLabel(/^restricted\//)).toHaveCount(0)

    await form.getByLabel('github/pat-staging', { exact: true }).check()
    await expect(form.getByTestId('delete-selected')).toContainText('1 secret selected')
    await form.getByRole('button', { name: 'Preview' }).click()
    await expect(page.getByTestId('delete-plan')).toContainText('github/pat-staging')
    await expect(page.getByTestId('delete-plan')).not.toContainText('github/pat-acme')

    // Changing the ticks withdraws the preview.
    await form.getByLabel('github/pat-acme', { exact: true }).check()
    await expect(page.getByTestId('delete-plan')).toHaveCount(0)
    await form.getByLabel('github/pat-acme', { exact: true }).uncheck()
    await form.getByRole('button', { name: 'Preview' }).click()

    // The form fits the viewport at this width.
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
    expect(overflow).toBeLessThanOrEqual(0)

    const before = await signCount(key)
    await page.getByTestId('delete-apply').click()
    await expect(page.getByTestId('delete-done')).toContainText('Moved 1 secret to the Trash')
    expect(await signCount(key)).toBeGreaterThan(before)
    await page.getByRole('button', { name: 'Done' }).click()

    // The other secret in the same folder is still there.
    const again = await openDelete(page)
    await expect(again.getByLabel('github/pat-acme', { exact: true })).toBeVisible()
    await expect(again.getByLabel('github/pat-staging', { exact: true })).toHaveCount(0)
  })
}

test('delete secrets: a folder box ticks every secret in it, and the paste box is still available', async ({ page, context }) => {
  await signInWithPasskeys(page, context)
  const form = await openDelete(page)
  await form.getByLabel('All in github').check()
  await expect(form.getByLabel('github/pat-acme', { exact: true })).toBeChecked()
  await expect(form.getByLabel('github/pat-staging', { exact: true })).toBeChecked()
  await form.getByTestId('delete-mode').click()
  await expect(form.getByRole('textbox', { name: 'Secrets' })).toHaveValue('github/pat-acme\ngithub/pat-staging')
  await form.getByRole('textbox', { name: 'Secrets' }).fill('github/')
  await form.getByRole('button', { name: 'Preview' }).click()
  await expect(page.getByTestId('delete-plan')).toContainText('github/pat-acme')
  await expect(page.getByRole('button', { name: 'Type or paste paths instead' })).toHaveCount(0)
  await form.getByTestId('delete-mode').click()
  await expect(form.getByLabel('github/pat-acme', { exact: true })).toBeChecked()
})

test('the secret page shows last use, the idle filter lists unused secrets, and delete asks first when a profile can use the secret', async ({ page, context }) => {
  await signInWithPasskeys(page, context)
  await page.goto('/ui/secrets')
  await page.getByRole('treeitem', { name: /pat-acme/ }).click()
  await expect(page.getByTestId('secret-last-used')).toContainText('Last used 3d ago by agent-a (run)')

  // The filter keeps only secrets with no recorded use.
  await page.getByTestId('idle-filter').check()
  await expect(page.getByRole('treeitem', { name: /pat-staging/ })).toBeVisible()
  await expect(page.getByRole('treeitem', { name: /pat-acme/ })).toHaveCount(0)
  await page.getByTestId('idle-filter').uncheck()

  // Single delete: the warning must be ticked before the passkey button works.
  await page.getByRole('treeitem', { name: /pat-acme/ }).click()
  await page.getByRole('button', { name: 'Delete secret', exact: true }).click()
  const confirm = page.getByTestId('delete-confirm')
  await expect(confirm).toContainText('claude-code-builder')
  await expect(confirm.getByRole('button', { name: 'Move to Trash with passkey' })).toBeDisabled()
  await confirm.getByRole('checkbox').check()
  await expect(confirm.getByRole('button', { name: 'Move to Trash with passkey' })).toBeEnabled()
})

test('delete secrets: the policy entries that name the secret go with it, in the same passkey touch', async ({ page, context }) => {
  const key = await signInWithPasskeys(page, context)
  expect((await page.request.post('/__seed/delete-policy')).status()).toBe(204) // literal entries for github/pat-staging
  const form = await openDelete(page)
  await form.getByLabel('github/pat-staging', { exact: true }).check()
  await form.getByRole('button', { name: 'Preview' }).click()
  await expect(page.getByTestId('delete-policy-edits')).toContainText('2 policy entries go with it')
  await expect(page.getByTestId('delete-policy-entry')).toHaveCount(2)
  await expect(page.getByTestId('delete-policy')).not.toContainText('github/pat-acme')
  await expect(page.getByTestId('delete-activate-cleared')).toContainText('profile claude-code-builder rotate')

  const before = await signCount(key)
  await page.getByTestId('delete-apply').click()
  await expect(page.getByTestId('delete-done')).toContainText('The policy is now version')
  expect(await signCount(key)).toBeGreaterThan(before)

  const text = await (await page.request.get('/v1/policy')).text()
  expect(text).not.toContain('github/pat-staging')
  expect(text).toContain('github/pat-acme') // the entry of a secret that stays is untouched
  expect(text).not.toContain('activate') // the last rotate path went, so did its activate setting
})

test('delete one secret: the same plan is shown before the passkey', async ({ page, context }) => {
  await signInWithPasskeys(page, context)
  expect((await page.request.post('/__seed/delete-policy')).status()).toBe(204)
  await page.goto('/ui/secrets')
  await page.getByRole('treeitem', { name: /pat-staging/ }).click()
  await page.getByRole('button', { name: 'Delete secret', exact: true }).click()
  const dlg = page.getByTestId('delete-confirm')
  await expect(dlg.getByTestId('delete-policy-entry')).toHaveCount(2)
  await dlg.getByRole('button', { name: 'Move to Trash with passkey' }).click()
  await expect(page.getByRole('treeitem', { name: /pat-staging/ })).toHaveCount(0)
  const text = await (await page.request.get('/v1/policy')).text()
  expect(text).not.toContain('github/pat-staging')
})
