import { expect, test, type Page } from '@playwright/test'
import { resetMock, seedLargeSecrets } from './helpers'

async function signIn(page: Page, { seed = false, large = false } = {}) {
  await resetMock(page)
  const r = await page.request.post('/__session')
  if (!r.ok()) throw new Error('mock session failed')
  if (seed && (await page.request.post('/__seed')).status() !== 204) throw new Error('seed failed')
  if (large) await seedLargeSecrets(page)
}

const folder = (page: Page, name: string) => page.getByRole('treeitem', { name })

test('large vault: collapsed groups with counts, expand/collapse, search, persistence, selection', async ({ page }) => {
  await signIn(page, { large: true })
  await page.goto('/ui/secrets')
  await expect(page.getByRole('status').filter({ hasText: 'secrets' })).toHaveText('301 secrets')

  // collapsed groups with subtree counts; children are not rendered
  await expect(folder(page, 'prod, 96 secrets')).toHaveAttribute('aria-expanded', 'false')
  await expect(folder(page, 'aws, 7 secrets')).toHaveAttribute('aria-expanded', 'false')
  await expect(folder(page, 'Ungrouped secrets, 6 secrets')).toHaveAttribute('aria-expanded', 'false')
  expect(await page.getByRole('treeitem').count()).toBe(5)

  // toggle one group by click, and by keyboard
  await folder(page, 'prod, 96 secrets').locator('> div').click()
  await expect(folder(page, 'prod, 96 secrets')).toHaveAttribute('aria-expanded', 'true')
  await expect(folder(page, 'web, 24 secrets').first()).toBeVisible()
  await folder(page, 'aws, 7 secrets').focus()
  await page.keyboard.press('Enter')
  await expect(folder(page, 'aws, 7 secrets')).toHaveAttribute('aria-expanded', 'true')
  await page.keyboard.press('Space')
  await expect(folder(page, 'aws, 7 secrets')).toHaveAttribute('aria-expanded', 'false')

  // all at once
  await page.getByRole('button', { name: 'Expand all folders' }).click()
  await expect(page.locator('[role=treeitem][aria-expanded=false]')).toHaveCount(0)
  await page.getByRole('button', { name: 'Collapse all folders' }).click()
  await expect(page.locator('[role=treeitem][aria-expanded=true]')).toHaveCount(0)

  // persistence across reload
  await folder(page, 'staging, 96 secrets').locator('> div').click()
  await page.reload()
  await expect(folder(page, 'staging, 96 secrets')).toHaveAttribute('aria-expanded', 'true')
  await expect(folder(page, 'prod, 96 secrets')).toHaveAttribute('aria-expanded', 'false')

  // search auto-expands and hides empty groups; clearing restores
  await page.getByLabel('Search secrets').fill('loose-3')
  await expect(page.getByRole('status').filter({ hasText: 'match' })).toHaveText('1 of 301 match')
  await expect(folder(page, 'prod, 96 secrets')).toHaveCount(0)
  await expect(page.getByRole('treeitem', { name: /loose-3/ })).toBeVisible()
  await page.getByRole('button', { name: 'Clear search text' }).click()
  await expect(folder(page, 'prod, 96 secrets')).toHaveAttribute('aria-expanded', 'false')
  await expect(folder(page, 'staging, 96 secrets')).toHaveAttribute('aria-expanded', 'true')

  // selecting a leaf still opens the detail card with its actions
  await page.getByLabel('Search secrets').fill('dev/queue/key-7')
  await page.getByRole('treeitem', { name: /key-7/ }).click()
  await expect(page.getByRole('heading', { name: 'dev/queue/key-7' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Reveal value' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Rotate' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Delete secret', exact: true })).toBeVisible()
})

for (const theme of ['dark', 'light'] as const) {
  test(`search highlight: <mark> contrast >= 4.5:1 (${theme})`, async ({ page }) => {
    await signIn(page, { seed: true })
    await page.addInitScript((t) => localStorage.setItem('tv-theme', t), theme)
    await page.goto('/ui/secrets')
    await page.getByLabel('Search secrets').fill('db')
    await expect(page.getByRole('status').filter({ hasText: 'match' })).toContainText('of')
    const ratios = await page.evaluate(() => {
      const canvas = document.createElement('canvas')
      canvas.width = canvas.height = 1
      const ctx = canvas.getContext('2d', { willReadFrequently: true })!
      const rgba = (css: string): [number, number, number, number] => {
        ctx.clearRect(0, 0, 1, 1)
        ctx.fillStyle = '#000'
        ctx.fillStyle = css
        ctx.fillRect(0, 0, 1, 1)
        const d = ctx.getImageData(0, 0, 1, 1).data
        return [d[0], d[1], d[2], d[3] / 255]
      }
      const over = (top: number[], bottom: number[]) => {
        const a = top[3] + bottom[3] * (1 - top[3])
        return [0, 1, 2].map((i) => (top[i] * top[3] + bottom[i] * bottom[3] * (1 - top[3])) / (a || 1)).concat(a)
      }
      const lum = (c: number[]) => {
        const [r, g, b] = c.slice(0, 3).map((v) => {
          const s = v / 255
          return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4
        })
        return 0.2126 * r + 0.7152 * g + 0.0722 * b
      }
      return [...document.querySelectorAll('mark')].map((m) => {
        // stack backgrounds from the mark up to the first opaque ancestor, composite bottom-up
        const layers: number[][] = []
        for (let el: Element | null = m; el; el = el.parentElement) {
          const c = rgba(getComputedStyle(el).backgroundColor)
          if (c[3] > 0) layers.push(c)
          if (c[3] >= 0.999) break
        }
        let bg: number[] = [255, 255, 255, 1]
        for (const l of layers.reverse()) bg = over(l, bg)
        const fg = over(rgba(getComputedStyle(m).color), bg)
        const [l1, l2] = [lum(fg), lum(bg)].sort((a, b) => b - a)
        return (l1 + 0.05) / (l2 + 0.05)
      })
    })
    // must not pass vacuously: the default seed's agent/db-password contains "db"
    expect(ratios.length).toBeGreaterThanOrEqual(1)
    for (const r of ratios) expect(r).toBeGreaterThanOrEqual(4.5)
  })
}

test("folder '+' opens New secret prefilled, focused, and stores under the prefix", async ({ page }) => {
  await signIn(page, { large: true })
  await page.goto('/ui/secrets')
  await folder(page, 'prod, 96 secrets').locator('> div').click()
  const web = page.getByRole('treeitem', { name: 'web, 24 secrets' }).and(page.locator('[title="prod/web"]'))
  await expect(web).toHaveAttribute('aria-expanded', 'false')

  await page.getByRole('button', { name: 'Create secret in prod/web/' }).click()
  await expect(web).toHaveAttribute('aria-expanded', 'false') // not toggled
  await expect(web).toHaveAttribute('aria-selected', 'false') // the + does not select the folder (clicking prod above did select prod)
  await expect(page.getByRole('heading', { name: 'prod/web/' })).toHaveCount(0)
  const path = page.getByLabel('Path')
  await expect(path).toHaveValue('prod/web/')
  await expect(path).toBeFocused()

  // the prefix alone cannot be stored: hint + disabled button
  await page.getByLabel('Value').fill('s3cret')
  await expect(page.getByRole('note')).toContainText('Add a name after the folder')
  await expect(page.getByRole('button', { name: 'Store secret' })).toBeDisabled()

  const name = 'quick-create-1'
  await path.focus()
  await page.keyboard.press('End')
  await page.keyboard.type(name)
  await expect(path).toHaveValue(`prod/web/${name}`)
  const post = page.waitForRequest((r) => r.method() === 'POST' && new URL(r.url()).pathname === '/v1/secrets')
  await page.getByRole('button', { name: 'Store secret' }).click()
  expect((await post).postDataJSON().path).toBe(`prod/web/${name}`)
  await expect(page.getByRole('heading', { name: `prod/web/${name}` })).toBeVisible()
})

test("folder '+' by keyboard does not toggle the folder; header New secret keeps an open form's input", async ({ page }) => {
  await signIn(page, { large: true })
  await page.goto('/ui/secrets')
  const aws = folder(page, 'aws, 7 secrets')
  await aws.getByRole('button', { name: 'Create secret in aws/' }).focus()
  await page.keyboard.press('Enter')
  await expect(page.getByLabel('Path')).toHaveValue('aws/')
  await expect(aws).toHaveAttribute('aria-expanded', 'false') // Enter on the button must not bubble to the row

  await page.getByLabel('Value').fill('keep-me')
  await page.getByLabel('Path').fill('aws/mine')
  await page.getByRole('button', { name: 'New secret' }).click()
  await expect(page.getByLabel('Path')).toHaveValue('aws/mine')
  await expect(page.getByLabel('Value')).toHaveValue('keep-me')
})
