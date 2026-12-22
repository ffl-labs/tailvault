import { expect, test, type Page } from '@playwright/test'
import { spawn, execFileSync } from 'node:child_process'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { addVirtualAuthenticator } from '../e2e/helpers'

// Agent-requested access, browser half (card C11; design docs/design/policy-ux.md §8). The REAL
// `tailvault access request` binary runs on an enrolled agent host against the throwaway vault in
// e2e/passkeyjourney (real API, go-webauthn, SQLite in a temp dir). The operator uses the real console
// and a real WebAuthn ceremony on a virtual authenticator: ONE passkey assertion approves the request
// as "ask me each time", the agent then uses the secret and is told pending_approval; a second
// request is denied with no ceremony. The server-side matrix is internal/api/access_requests_test.go
// and e2e/suite/access_request_test.go.
// TV_SHOTS=<dir> saves screenshots for review.

const PORT = Number(process.env.ACCESS_JOURNEY_PORT ?? 8790)
const BASE = `http://localhost:${PORT}`
const repo = resolve(process.cwd(), '..')
const bin = join(mkdtempSync(join(tmpdir(), 'tvj-bin-')), 'tailvault')
const SECRET = 'shared/prod/example/TOKEN'
const OTHER = 'shared/prod/example/OTHER'
const CANARY = 'tvcanary_journey_access_request_9d41c0aa'
const HOSTILE = 'Refresh the demo token <img src=x onerror="window.__pwned=1"> **now**'

const shot = async (page: Page, name: string) => {
  const dir = process.env.TV_SHOTS
  if (dir) await page.screenshot({ path: `${dir}/${name}.png`, fullPage: true })
}

interface Run {
  out: () => string
  err: () => string
  done: Promise<number>
}

function cleanHost() {
  const home = mkdtempSync(join(tmpdir(), 'tvj-host-'))
  const env = {
    PATH: process.env.PATH ?? '/usr/bin:/bin',
    HOME: home,
    TAILVAULT_CONFIG: join(home, 'config'),
    TAILVAULT_STATE_DIR: join(home, 'state'),
    TAILVAULT_KEYSTORE: 'file',
  }
  const run = (...args: string[]): Run => {
    const p = spawn(bin, args, { env, stdio: ['ignore', 'pipe', 'pipe'] })
    let out = ''
    let err = ''
    p.stdout.on('data', (d) => (out += d))
    p.stderr.on('data', (d) => (err += d))
    const done = new Promise<number>((res) => p.on('close', (c) => res(c ?? -1)))
    return { out: () => out, err: () => err, done }
  }
  return { run }
}

test.beforeAll(() => {
  execFileSync('go', ['build', '-o', bin, './cmd/tailvault'], { cwd: repo, stdio: 'inherit' })
})

test('agent files a request, one passkey approves it as ask, the agent is told pending_approval; a second is denied', async ({ page, context }) => {
  // --- the operator: first-run passkeys, then signed in.
  const first = await addVirtualAuthenticator(context, page)
  await page.goto('/ui/register')
  await page.getByLabel('Passkey name').fill('Laptop')
  await page.getByRole('button', { name: 'Register passkey 1' }).click()
  await expect(page.getByText('1 of 2')).toBeVisible()
  await first.remove()
  const key = await addVirtualAuthenticator(context, page)
  await page.getByLabel('Passkey name').fill('Hardware key')
  await page.getByRole('button', { name: 'Register passkey 2' }).click()
  await expect(page.getByText('2 of 2')).toBeVisible()
  await page.getByRole('button', { name: 'Continue to sign in' }).click()
  await page.getByRole('button', { name: 'Sign in with passkey' }).click()
  await expect(page.getByRole('heading', { name: 'Pulse' })).toBeVisible()

  // --- the agent enrolls in one command; the operator approves with one passkey (the same journey as
  // enrollment-journey.spec.ts, here only to get a real enrolled agent).
  const a = cleanHost()
  const enroll = a.run('enroll', BASE, '--template', 'builder-namespace-only', '--name', 'journey-bot', '--reason', 'journey: needs a demo token')
  await page.goto('/ui/agents')
  await expect(page.getByTestId('enrollment-card')).toHaveCount(1, { timeout: 30_000 })
  await page.getByTestId('enrollment-card').getByRole('button', { name: /Approve with passkey/ }).click()
  expect(await enroll.done, enroll.out() + enroll.err()).toBe(0)

  // --- an operator secret the agent has no access to (the approval's step-up is still fresh).
  for (const path of [SECRET, OTHER]) {
    const mk = await page.request.post('/v1/secrets', { data: { path, kind: 'api_key', value: CANARY } })
    expect(mk.status(), await mk.text()).toBe(201)
  }

  // --- refused: path_not_allowed, so the agent files a request instead of stopping.
  const refused = a.run('run', '--secret', SECRET, '--reason', 'journey: use the demo token', '--', 'true')
  expect(await refused.done).toBe(17)

  const req = a.run('access', 'request', SECRET, '--reason', HOSTILE, '--wait')
  await expect.poll(() => req.out(), { timeout: 30_000 }).toMatch(/access request (acr_\w+) filed/)
  const id = /access request (acr_\w+) filed/.exec(req.out())![1]
  expect(req.out()).toContain(`Tell the operator: "I asked Tailvault for access to ${SECRET}; please open Approvals in the Tailvault console and approve access request ${id} with your passkey`)

  // --- the operator: the card, the agent's words as text, ask preselected, the plain-English plan.
  await page.goto('/ui/agents')
  await expect(page.getByTestId('agent-request-badge')).toHaveCount(1, { timeout: 30_000 })
  await shot(page, 'journey-agents-badge')
  await page.getByTestId('agent-request-badge').click()
  const card = page.getByTestId('access-request-card')
  await expect(card).toHaveCount(1)
  await expect(card.getByTestId('access-request-reason')).toHaveText(HOSTILE)
  expect(await card.getByTestId('access-request-reason').locator('*').count()).toBe(0)
  expect(await page.evaluate(() => (window as unknown as { __pwned?: number }).__pwned)).toBeUndefined()
  await expect(card.getByLabel(/Ask me each time/)).toBeChecked()
  await expect(card.getByTestId('diff-text')).toContainText(SECRET)
  await expect(card.getByTestId('confirm-line')).toContainText('asking you each time')
  expect(req.out()).not.toMatch(/approved/) // nothing happens before the approval
  await shot(page, 'journey-access-request-card')

  // --- one passkey assertion approves it as ask; the agent's --wait returns 0.
  const before = (await key.credentials())[0].signCount as number
  await card.getByRole('button', { name: /Approve with passkey/ }).click()
  expect(await req.done, req.out() + req.err()).toBe(0)
  expect(req.out()).toContain(`access request ${id} approved`)
  expect(((await key.credentials())[0].signCount as number) - before).toBeLessThanOrEqual(1)
  await expect(card).toHaveCount(0)

  // --- the agent uses the secret: it is tier "ask", so pending_approval (19), and the child never runs.
  const use = a.run('run', '--secret', SECRET, '--reason', 'journey: use the demo token', '--', 'sh', '-c', 'echo ran > /dev/null; exit 0')
  expect(await use.done, use.out() + use.err()).toBe(19)
  expect(use.err()).toMatch(/approval apr_\w+ is pending/)
  // the other secret was not requested and stays refused
  expect(await a.run('run', '--secret', OTHER, '--reason', 'journey: not requested', '--', 'true').done).toBe(17)
  await page.goto('/ui/approvals')
  await expect(page.getByTestId('approval-card').filter({ hasText: 'Secret use' })).toHaveCount(1, { timeout: 30_000 })
  await shot(page, 'journey-use-awaits-approval')

  // --- deny path: no ceremony, the agent is told no, nothing changes.
  const req2 = a.run('access', 'request', OTHER, '--reason', 'journey: please let me use the other token', '--wait')
  await expect(page.getByTestId('access-request-card')).toHaveCount(1, { timeout: 30_000 })
  const signs = (await key.credentials())[0].signCount as number
  await page.getByTestId('access-request-card').getByRole('button', { name: /^Deny/ }).click()
  expect(await req2.done).toBe(20) // approval_denied
  expect(req2.err()).toContain('rejected')
  expect(((await key.credentials())[0].signCount as number) - signs).toBe(0)
  await expect(page.getByTestId('access-request-card')).toHaveCount(0)
  expect(await a.run('run', '--secret', OTHER, '--reason', 'journey: still refused', '--', 'true').done).toBe(17)

  // --- every transition is on the audit chain; no secret anywhere.
  const audit = await page.request.get('/v1/audit?limit=500')
  expect(audit.status()).toBe(200)
  const events = (await audit.json()) as { action: string; decision: string }[]
  const seen = events.map((e) => `${e.action}:${e.decision}`)
  for (const want of ['access.request.create:pending', 'access.request.approve:allow', 'policy.apply:allow', 'access.request.reject:deny']) {
    expect(seen, `audit has ${want}`).toContain(want)
  }
  const everything = JSON.stringify(events) + req.out() + req.err() + use.out() + use.err() + req2.out() + req2.err()
  expect(everything).not.toContain(CANARY)
})
