import { expect, test, type Page } from '@playwright/test'
import { resetMock } from './helpers'

async function signIn(page: Page, kind: 'operator' | 'agent' = 'operator') {
  await resetMock(page)
  const r = await page.request.post(`/__session?kind=${kind}`) // Set-Cookie lands in the context jar
  if (!r.ok()) throw new Error('mock session failed')
}

const bg = (page: Page) => page.evaluate(() => getComputedStyle(document.body).backgroundColor)

test('dark by default, light on toggle, preference persists', async ({ page }) => {
  await signIn(page)
  await page.goto('/ui/')
  await expect(page.locator('html')).toHaveClass(/dark/)
  expect(await bg(page)).toBe('rgb(11, 11, 15)') // #0B0B0F

  await page.getByRole('button', { name: 'Switch to light theme' }).click()
  await expect(page.locator('html')).not.toHaveClass(/dark/)
  expect(await bg(page)).not.toBe('rgb(11, 11, 15)')

  await page.reload()
  await expect(page.locator('html')).not.toHaveClass(/dark/)
  await page.getByRole('button', { name: 'Switch to dark theme' }).click()
  await expect(page.locator('html')).toHaveClass(/dark/)
})

test('login screen also themes', async ({ page }) => {
  await resetMock(page)
  await page.goto('/ui/login')
  await expect(page.locator('html')).toHaveClass(/dark/)
  await page.getByRole('button', { name: 'Use light theme' }).click()
  await expect(page.locator('html')).not.toHaveClass(/dark/)
})

test('all 8 screens are reachable from the nav and show a teaching empty state', async ({ page }) => {
  await signIn(page)
  await page.goto('/ui/')
  const nav = page.getByRole('navigation', { name: 'Main' })
  const labels = ['Pulse', 'Approvals', 'Agents', 'Services', 'Secrets', 'Policy', 'Audit', 'Settings']
  await expect(nav.getByRole('link')).toHaveText(labels)
  for (const l of labels) {
    await nav.getByRole('link', { name: l }).click()
    await expect(page.getByRole('heading', { level: 1, name: l })).toBeVisible()
    await expect(page.getByRole('heading', { level: 2 }).first()).toBeVisible()
    await expect(nav.getByRole('link', { name: l })).toHaveAttribute('aria-current', 'page')
  }
})

test('⌘K / Ctrl+K palette navigates, switches theme and closes on Escape', async ({ page }) => {
  await signIn(page)
  await page.goto('/ui/')
  await page.keyboard.press('Control+k')
  const input = page.getByRole('combobox', { name: 'Type a command' })
  await expect(input).toBeFocused()
  await input.fill('audit')
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(/\/ui\/audit$/)
  await expect(input).toBeHidden()

  await page.keyboard.press('Control+k')
  await page.getByRole('combobox', { name: 'Type a command' }).fill('theme')
  await page.keyboard.press('Enter')
  await expect(page.locator('html')).not.toHaveClass(/dark/)

  await page.keyboard.press('Control+k')
  await expect(input).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(input).toBeHidden()
})

test('a non-operator (agent) whoami does not get the operator shell', async ({ page }) => {
  await signIn(page, 'agent')
  await page.goto('/ui/')
  await expect(page).toHaveURL(/\/ui\/login$/)
  await expect(page.getByRole('navigation', { name: 'Main' })).toHaveCount(0)
})
