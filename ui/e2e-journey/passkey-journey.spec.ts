import { expect, request, test } from '@playwright/test'
import { addVirtualAuthenticator, registerFirstPasskey, setUpTwoPasskeys } from '../e2e/helpers'

// Against the throwaway vault in e2e/passkeyjourney (see playwright.journey.config.ts).
// Journey: add a third key -> remove one using a different key -> the old session
// dies -> recovery with the kit -> re-register one, then a second from Settings.
test('add third key, remove one with another key, old session dies, recover with kit, re-register', async ({ page, context, baseURL }) => {
  // --- first-run setup: one passkey, then the suggested second one; then sign in with the second.
  const b = await setUpTwoPasskeys(page, context, ['Laptop', 'Hardware key'])
  await page.getByRole('button', { name: 'Sign out' }).click()
  await page.getByRole('button', { name: 'Sign in with passkey' }).click()
  await expect(page.getByRole('heading', { name: 'Pulse' })).toBeVisible()

  // The session cookie of this login (created with the Hardware key). Replayed later.
  const sessionCookie = (await context.cookies()).find((c) => c.name === '__Host-tailvault_session')
  expect(sessionCookie).toBeTruthy()
  const cookieHeader = `${sessionCookie!.name}=${sessionCookie!.value}`
  const replay = async (path: string) => {
    const ctx = await request.newContext({ baseURL, extraHTTPHeaders: { Cookie: cookieHeader } })
    const r = await ctx.get(path)
    await ctx.dispose()
    return r.status()
  }
  expect(await replay('/v1/operator/passkeys')).toBe(200)

  // --- add a third key (new authenticator: one that already holds a Tailvault credential is excluded).
  await b.remove()
  const c = await addVirtualAuthenticator(context, page)
  await page.goto('/ui/settings')
  await page.getByLabel('Passkey name').fill('Third key')
  await page.getByRole('button', { name: 'Add passkey' }).click()
  await expect(page.getByText('Passkey added (3 registered).')).toBeVisible()
  const rows = page.getByTestId('passkey-row')
  await expect(rows).toHaveCount(3)
  await expect(page.getByTestId('this-device')).toHaveCount(1)
  await expect(rows.filter({ hasText: 'Hardware key' }).getByTestId('this-device')).toBeVisible()

  // --- remove the key behind this session. The step-up must come from a different key
  // (the third one, which is the only authenticator attached).
  await page.getByRole('button', { name: 'Remove Hardware key' }).click()
  await expect(page.getByRole('alertdialog')).toContainText('different')
  await page.getByRole('button', { name: 'Remove passkey', exact: true }).click()

  // The session was created with the removed key: the console sends us to sign in...
  await expect(page).toHaveURL(/\/ui\/login$/)
  // ...and the old cookie is dead on the server.
  expect(await replay('/v1/operator/passkeys')).toBe(401)

  // --- lost all passkeys: recover with the kit.
  const kit = await (await page.request.get('/__kit')).text()
  expect(kit).toContain('AGE-SECRET-KEY-')
  await page.getByRole('link', { name: 'Lost all passkeys?' }).click()
  await expect(page.getByRole('heading', { name: 'Recover access' })).toBeVisible()
  await page.getByLabel('Recovery kit').fill('AGE-SECRET-KEY-1WRONGWRONGWRONG')
  await page.getByRole('button', { name: 'Recover access' }).click()
  await expect(page.getByRole('alert')).toContainText('recovery kit rejected')
  await page.getByLabel('Recovery kit').fill(kit)
  await page.getByRole('button', { name: 'Recover access' }).click()
  await expect(page.getByRole('status')).toContainText('2 passkeys and 0 sessions revoked')

  // Old keys no longer sign in (their credentials are revoked server side).
  await page.goto('/ui/login')
  await page.getByRole('button', { name: 'Sign in with passkey' }).click()
  await expect(page.getByRole('alert')).not.toBeEmpty()

  // --- re-register inside the window: one new passkey is enough to get back in, and it closes the window.
  await c.remove()
  const d = await addVirtualAuthenticator(context, page)
  await registerFirstPasskey(page, 'New key 1')
  const late = await request.newContext({ baseURL })
  expect((await late.post('/v1/auth/passkey/register/begin', { data: { name: 'late' } })).status()).toBe(401)
  await late.dispose()
  await page.getByRole('button', { name: 'Continue with one passkey' }).click()
  await page.getByRole('button', { name: 'Sign in with passkey' }).click()
  await expect(page.getByRole('heading', { name: 'Pulse' })).toBeVisible()

  // The console inbox shows the removal and the recovery; the recovery stays until acknowledged.
  const alerts = page.getByTestId('security-alert')
  await expect(alerts).toHaveCount(3) // recovery (allow), the wrong-kit attempt (deny), the removal
  await expect(alerts.first()).toHaveAttribute('data-action', 'operator.recovery')
  await expect(alerts.first()).toContainText('revoked')
  await expect(alerts.nth(1)).toContainText('wrong recovery kit')
  await expect(alerts.nth(2)).toHaveAttribute('data-action', 'operator.passkey.removed')
  await page.reload()
  await expect(alerts).toHaveCount(3)
  await page.getByRole('button', { name: 'Acknowledge all' }).click()
  await expect(alerts).toHaveCount(0)
  await page.reload()
  await expect(alerts).toHaveCount(0)

  // Only the new passkey exists. Settings keeps suggesting a second until there is one.
  await page.goto('/ui/settings')
  await expect(page.getByTestId('passkey-row')).toHaveCount(1)
  await expect(page.getByTestId('passkey-warning')).toContainText('Only 1 passkey')
  await d.remove()
  await addVirtualAuthenticator(context, page)
  await page.getByLabel('Passkey name').fill('New key 2')
  await page.getByRole('button', { name: 'Add passkey' }).click()
  await expect(page.getByTestId('passkey-row')).toHaveCount(2)
  await expect(page.getByTestId('passkey-warning')).toHaveCount(0)
  await expect(page.getByTestId('passkey-row').filter({ hasText: 'New key' })).toHaveCount(2)
  expect(await replay('/v1/operator/passkeys')).toBe(401)
  const anon = await request.newContext({ baseURL })
  const closed = await anon.post('/v1/auth/passkey/register/begin', { data: { name: 'late' } })
  await anon.dispose()
  expect(closed.status()).toBe(401)
})
