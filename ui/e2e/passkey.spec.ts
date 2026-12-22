import { expect, test } from '@playwright/test'
import { addVirtualAuthenticator, resetMock } from './helpers'

test.beforeEach(async ({ page }) => {
  await resetMock(page)
})

test('unauthenticated visitors are sent to the login screen', async ({ page }) => {
  await page.goto('/ui/secrets')
  await expect(page).toHaveURL(/\/ui\/login$/)
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
})

test('login before setup explains that passkeys must be registered', async ({ page, context }) => {
  await addVirtualAuthenticator(context, page)
  await page.goto('/ui/login')
  await page.getByRole('button', { name: 'Sign in with passkey' }).click()
  await expect(page.getByRole('alert')).toContainText('Register 2 passkeys')
  await expect(page).toHaveURL(/\/ui\/login$/)
})

test('registering twice on the same authenticator is refused (excludeCredentials)', async ({ page, context }) => {
  await addVirtualAuthenticator(context, page)
  await page.goto('/ui/register')
  await page.getByLabel('Passkey name').fill('Laptop')
  await page.getByRole('button', { name: 'Register passkey 1' }).click()
  await expect(page.getByText('1 of 2')).toBeVisible()
  await page.getByLabel('Passkey name').fill('Laptop again')
  await page.getByRole('button', { name: 'Register passkey 2' }).click()
  await expect(page.getByRole('alert')).toContainText('already holds a Tailvault passkey')
  await expect(page.getByText('1 of 2')).toBeVisible()
})

test('register two passkeys, sign in, survive reload, sign out', async ({ page, context }) => {
  // Two distinct authenticators, like a laptop passkey plus a hardware key.
  // (An authenticator that already holds one of our credentials is excluded.)
  const first = await addVirtualAuthenticator(context, page)
  await page.goto('/ui/register')
  await expect(page.getByText('0 of 2')).toBeVisible()

  await page.getByLabel('Passkey name').fill('This laptop')
  await page.getByRole('button', { name: 'Register passkey 1' }).click()
  await expect(page.getByText('1 of 2')).toBeVisible()
  expect(await first.credentials()).toHaveLength(1)
  await first.remove()

  const second = await addVirtualAuthenticator(context, page)
  await page.getByLabel('Passkey name').fill('Hardware key')
  await page.getByRole('button', { name: 'Register passkey 2' }).click()
  await expect(page.getByText('2 of 2')).toBeVisible()
  expect(await second.credentials()).toHaveLength(1)

  await page.getByRole('button', { name: 'Continue to sign in' }).click()
  await expect(page).toHaveURL(/\/ui\/login$/)
  await page.getByRole('button', { name: 'Sign in with passkey' }).click()

  await expect(page).toHaveURL(/\/ui\/$/)
  await expect(page.getByRole('heading', { name: 'Pulse' })).toBeVisible()
  await expect(page.getByText('operator@example')).toBeVisible()

  await page.reload()
  await expect(page.getByRole('heading', { name: 'Pulse' })).toBeVisible()

  // A signed-in user is bounced away from /login.
  await page.goto('/ui/login')
  await expect(page).toHaveURL(/\/ui\/$/)

  await page.getByRole('button', { name: 'Sign out' }).click()
  await expect(page).toHaveURL(/\/ui\/login$/)
  await page.goto('/ui/')
  await expect(page).toHaveURL(/\/ui\/login$/)
})

test('login fails cleanly when the authenticator has no matching passkey', async ({ page, context }) => {
  const a = await addVirtualAuthenticator(context, page)
  await page.goto('/ui/register')
  await page.getByLabel('Passkey name').fill('One')
  await page.getByRole('button', { name: 'Register passkey 1' }).click()
  await expect(page.getByText('1 of 2')).toBeVisible()
  await a.remove()
  const b = await addVirtualAuthenticator(context, page)
  await page.getByLabel('Passkey name').fill('Two')
  await page.getByRole('button', { name: 'Register passkey 2' }).click()
  await expect(page.getByText('2 of 2')).toBeVisible()

  await b.clear()
  await page.goto('/ui/login')
  await page.getByRole('button', { name: 'Sign in with passkey' }).click()
  await expect(page.getByRole('alert')).not.toBeEmpty()
  await expect(page).toHaveURL(/\/ui\/login$/)
})
