import { expect, test, type Page } from '@playwright/test'
import { measureOverflow, seedRich } from './helpers'

// Settings → Updates and the mark on the Settings entry. The mock plays the vault and the release server;
// nothing here reaches the real GitHub.
const setMock = (page: Page, data: object) => page.request.post('/__updates', { data })

test('a newer release: notice with links in Settings and a mark on the menu entry', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 })
  await seedRich(page)
  await page.goto('/ui/')
  await expect(page.getByRole('navigation', { name: 'Main' }).getByTestId('update-mark')).toBeVisible()
  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: /Settings/ }).click()
  const region = page.getByRole('region', { name: 'Updates' })
  const notice = region.getByTestId('update-notice')
  await expect(notice).toContainText('v0.2.1')
  await expect(notice.getByRole('link', { name: 'Release notes' })).toHaveAttribute('href', 'https://github.com/ffl-labs/tailvault/releases/tag/v0.2.1')
  await expect(notice.getByRole('link', { name: 'How to upgrade' })).toHaveAttribute('href', /\/v0\.2\.1\/docs\/upgrading\.md$/)
  await expect(notice).toContainText('keyd is behind')
  await expect(region.getByTestId('update-error')).toContainText('could not reach the release server')
})

test('no mark and no notice when up to date', async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 })
  await seedRich(page)
  await setMock(page, { running_version: '0.2.1', keyd_version: '0.2.1', error: '' })
  await page.goto('/ui/settings')
  const region = page.getByRole('region', { name: 'Updates' })
  await expect(region.getByTestId('update-verdict')).toHaveText('up to date')
  await expect(region.getByTestId('update-notice')).toHaveCount(0)
  await expect(page.getByTestId('update-mark')).toHaveCount(0)
})

test('an unstamped build says it cannot compare', async ({ page }) => {
  await seedRich(page)
  await setMock(page, { running_version: 'dev', keyd_version: '' })
  await page.goto('/ui/settings')
  const region = page.getByRole('region', { name: 'Updates' })
  await expect(region.getByTestId('update-verdict')).toHaveText('cannot compare')
  await expect(page.getByTestId('update-mark')).toHaveCount(0)
})

test('interval is changed from the page and survives a reload; Off says so', async ({ page }) => {
  await seedRich(page)
  await page.goto('/ui/settings')
  const region = page.getByRole('region', { name: 'Updates' })
  const sel = region.getByRole('combobox', { name: 'Check automatically' })
  await expect(sel).toHaveValue('daily')
  await expect(sel.locator('option')).toHaveText(['Off', 'Every 6 hours', 'Daily', 'Weekly'])
  await sel.selectOption('weekly')
  await page.reload()
  await expect(region.getByRole('combobox', { name: 'Check automatically' })).toHaveValue('weekly')
  await region.getByRole('combobox', { name: 'Check automatically' }).selectOption('off')
  await expect(region).toContainText('automatic checks are off')
  const audit = await (await page.request.get('/v1/audit?limit=100')).json()
  expect(audit.filter((e: { action: string }) => e.action === 'system.update_check.interval')).toHaveLength(2)
})

test('Check now: shows the answer, then a calm message inside the minute, never a passkey prompt', async ({ page }) => {
  await seedRich(page)
  await setMock(page, { latest_version: '', checked_at: null, error: '', keyd_version: '' })
  await page.goto('/ui/settings')
  const region = page.getByRole('region', { name: 'Updates' })
  await expect(region.getByTestId('update-verdict')).toHaveText('not checked yet')
  await region.getByRole('button', { name: 'Check now' }).click()
  await expect(region.getByTestId('update-notice')).toContainText('v0.2.1')
  await expect(page.getByTestId('update-mark')).toBeVisible()
  await region.getByRole('button', { name: 'Check now' }).click()
  await expect(region.getByText(/Try again in a minute/)).toBeVisible()
  await expect(region.getByRole('alert')).toHaveCount(0)
})

test('Check now: a failed check is shown in Settings and the last answer stays', async ({ page }) => {
  await seedRich(page)
  await setMock(page, { fail: 'could not reach the release server', error: '', latest_version: 'v0.2.1', keyd_version: '' })
  await page.goto('/ui/settings')
  const region = page.getByRole('region', { name: 'Updates' })
  await region.getByRole('button', { name: 'Check now' }).click()
  await expect(region.getByTestId('update-error')).toContainText('could not reach the release server')
  await expect(region.getByTestId('update-notice')).toContainText('v0.2.1')
  await expect(page.getByRole('alert')).toHaveCount(0)
})

for (const width of [320, 375, 1280]) {
  test(`Updates card fits at ${width}px and its controls are usable`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 })
    await seedRich(page)
    await page.goto('/ui/settings')
    const region = page.getByRole('region', { name: 'Updates' })
    await expect(region.getByTestId('update-notice')).toBeVisible()
    const m = await measureOverflow(page)
    expect(m.scroll).toBeLessThanOrEqual(m.inner)
    expect(m.offenders).toEqual([])
    if (width < 500) {
      for (const el of [region.getByRole('combobox'), region.getByRole('button', { name: 'Check now' })]) {
        expect((await el.boundingBox())!.height).toBeGreaterThanOrEqual(36)
      }
    }
    if (process.env.TV_SHOTS) await page.screenshot({ path: `${process.env.TV_SHOTS}/settings-updates-${width}.png`, fullPage: true })
  })
}

test('the mark shows on the phone menu entry too', async ({ page }) => {
  await page.setViewportSize({ width: 375, height: 800 })
  await seedRich(page)
  await page.goto('/ui/')
  await page.getByRole('button', { name: /menu/i }).click()
  const drawer = page.getByRole('dialog', { name: 'Tailvault' })
  await expect(drawer.getByTestId('update-mark')).toBeVisible()
})

