import { expect, test } from '@playwright/test'
import { addVirtualAuthenticator, registerFirstPasskey, resetMock, setUpTwoPasskeys, setupCode } from './helpers'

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
  await expect(page.getByRole('alert')).toContainText('Register a passkey')
  await expect(page).toHaveURL(/\/ui\/login$/)
})

test('the first passkey needs the setup code, once', async ({ page, context, request }) => {
  await addVirtualAuthenticator(context, page)
  const code = await setupCode(page)
  await page.goto('/ui/register')
  await page.getByLabel('Passkey name').fill('Laptop')

  // Missing and wrong codes are refused with a clear error and register nothing.
  await page.getByRole('button', { name: 'Register passkey' }).click()
  await expect(page.getByRole('alert')).toContainText('setup_code')
  await page.getByLabel('Setup code').fill('AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH')
  await page.getByRole('button', { name: 'Register passkey' }).click()
  await expect(page.getByRole('alert')).toContainText('setup_code')
  await expect(page.getByTestId('second-passkey-advice')).toHaveCount(0)

  // The code never rides in the URL: a query-string code does not work.
  const viaQuery = await request.post(`/v1/auth/passkey/register/begin?setup_code=${code}`, { data: { name: 'q' } })
  expect(viaQuery.status()).toBe(403)

  await page.getByLabel('Setup code').fill(code)
  await page.getByRole('button', { name: 'Register passkey' }).click()
  await expect(page.getByTestId('second-passkey-advice')).toBeVisible()

  // Spent: the same code does nothing for a second registration.
  const replay = await request.post('/v1/auth/passkey/register/begin', { data: { name: 'again', setup_code: code } })
  expect(replay.status()).toBe(401)
})

test('one passkey is enough, but a second is strongly recommended', async ({ page, context }) => {
  await addVirtualAuthenticator(context, page)
  await registerFirstPasskey(page, 'Laptop')
  const advice = page.getByTestId('second-passkey-advice')
  await expect(advice).toContainText('Strongly recommended')
  await expect(advice).toContainText('recovery kit')
  await expect(advice).toContainText('do not need a hardware key')
  await expect(page.getByRole('button', { name: 'Sign in and add a second' })).toBeVisible()

  await page.getByRole('button', { name: 'Continue with one passkey' }).click()
  await expect(page).toHaveURL(/\/ui\/login$/)
  await page.getByRole('button', { name: 'Sign in with passkey' }).click()
  await expect(page.getByRole('heading', { name: 'Pulse' })).toBeVisible()
  await page.goto('/ui/settings')
  await expect(page.getByTestId('passkey-warning')).toContainText('Only 1 passkey')
})

test('registering twice on the same authenticator is refused (excludeCredentials)', async ({ page, context }) => {
  await addVirtualAuthenticator(context, page)
  await registerFirstPasskey(page, 'Laptop')
  await page.getByRole('button', { name: 'Sign in and add a second' }).click()
  await expect(page).toHaveURL(/\/ui\/settings/)
  await page.getByLabel('Passkey name').fill('Laptop again')
  await page.getByRole('button', { name: 'Add passkey' }).click()
  await expect(page.getByText('already holds a Tailvault passkey')).toBeVisible()
  await expect(page.getByTestId('passkey-row')).toHaveCount(1)
})

test('registering again without a session points to sign-in', async ({ page, context }) => {
  await addVirtualAuthenticator(context, page)
  await registerFirstPasskey(page, 'Laptop')
  await page.reload()
  await page.getByLabel('Passkey name').fill('Another')
  await page.getByRole('button', { name: 'Register passkey' }).click()
  await expect(page.getByRole('alert')).toContainText('already has a passkey')
})

test('register two passkeys, open the console, survive reload, sign out', async ({ page, context }) => {
  // Two distinct authenticators, like a laptop passkey plus a phone or hardware key.
  // (An authenticator that already holds one of our credentials is excluded.)
  const second = await setUpTwoPasskeys(page, context)
  expect(await second.credentials()).toHaveLength(1)
  await expect(page).toHaveURL(/\/ui\/$/)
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
  await registerFirstPasskey(page, 'One')

  await a.clear()
  await page.goto('/ui/login')
  await page.getByRole('button', { name: 'Sign in with passkey' }).click()
  await expect(page.getByRole('alert')).not.toBeEmpty()
  await expect(page).toHaveURL(/\/ui\/login$/)
})
