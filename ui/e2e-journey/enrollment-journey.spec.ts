import { expect, test } from '@playwright/test'
import { spawn, execFileSync } from 'node:child_process'
import { mkdtempSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { addVirtualAuthenticator } from '../e2e/helpers'

// One-step agent enrollment, browser half (design
// docs/design/agent-enrollment-one-request.md). The REAL `tailvault enroll <url>` binary runs on a
// clean host against the throwaway vault in e2e/passkeyjourney (real API, go-webauthn, SQLite in a
// temp dir). The operator uses the real console and a real WebAuthn ceremony on a virtual
// authenticator: ONE passkey assertion approves the request, another request is rejected. The agent
// reaches the vault as a tagged agent node holding the
// {"enroll": true} grant (enrollment path A, no private tailscaled needed). The server-side matrix
// (expired, same-as, unauthorised nodes, concurrent policy edit, audit, secret scans) is
// e2e/suite/enroll_test.go.

const PORT = Number(process.env.ENROLL_JOURNEY_PORT ?? 8789)
const BASE = `http://localhost:${PORT}`
const AGENT_URL = BASE // authority localhost:PORT, the one the vault signs requests for

const repo = resolve(process.cwd(), '..')
const bin = join(mkdtempSync(join(tmpdir(), 'tvj-bin-')), 'tailvault')

interface Run {
  out: () => string
  err: () => string
  done: Promise<number>
}

/** A clean host: its own empty config and state directories, no key, no tailscale of any kind. */
function cleanHost() {
  const home = mkdtempSync(join(tmpdir(), 'tvj-host-'))
  const env = {
    PATH: process.env.PATH ?? '/usr/bin:/bin',
    HOME: home,
    TAILVAULT_CONFIG: join(home, 'config'),
    TAILVAULT_STATE_DIR: join(home, 'state'),
    TAILVAULT_KEYSTORE: 'file',
    TS_AUTHKEY: 'tskey-auth-MUST-NOT-BE-USED', // must never be read, forwarded or printed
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
  const files = (): string => {
    const walk = (d: string): string[] =>
      readdirSync(d).flatMap((n) => {
        const f = join(d, n)
        return statSync(f).isDirectory() ? walk(f) : [f]
      })
    try {
      return walk(home).map((f) => readFileSync(f, 'utf8')).join('\n')
    } catch {
      return ''
    }
  }
  return { home, run, files }
}

async function waitFor(r: Run, text: string | RegExp) {
  await expect.poll(() => r.out() + r.err(), { timeout: 30_000 }).toMatch(text)
}

test.beforeAll(() => {
  execFileSync('go', ['build', '-o', bin, './cmd/tailvault'], { cwd: repo, stdio: 'inherit' })
})

test('one request is rejected, another is approved with one passkey assertion', async ({ page, context }) => {
  // --- the operator: first-run passkeys, then signed in. The second authenticator stays attached and
  // answers every later ceremony.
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
  await page.goto('/ui/agents')
  await expect(page.getByTestId('enrollment-card')).toHaveCount(0)

  // --- a request that is NOT approved comes first (while the agent node is still unbound): the
  // operator rejects it, the agent is told to stop in the fixed words.
  const b = cleanHost()
  const enrollB = b.run('enroll', AGENT_URL, '--template', 'builder-namespace-only', '--name', 'journey-rejected', '--reason', 'journey: please refuse me')
  await waitFor(enrollB, /request (enr_\w+) filed/)
  const idB = /request (enr_\w+) filed/.exec(enrollB.out())![1]
  await expect(page.getByRole('heading', { name: 'Enrollment requests (1)' })).toBeVisible({ timeout: 30_000 })
  await page.getByRole('button', { name: 'Reject journey-rejected' }).click()
  await page.getByRole('button', { name: /Confirm reject/ }).click()
  expect(await enrollB.done).toBe(20) // approval_denied
  expect(enrollB.err()).toContain(`The operator rejected request ${idB}. Report that to the operator and stop. Do not file another request or work around it.`)
  expect(enrollB.err() + enrollB.out()).not.toMatch(/\.yaml|advertise-tags|tailscale up|auth ?key/i)
  await expect(page.getByTestId('enrollment-card')).toHaveCount(0)

  // --- the agent: ONE command on a clean host. Nothing else is done on that host or in the tailnet.
  const a = cleanHost()
  const enroll = a.run('enroll', AGENT_URL, '--template', 'builder-namespace-only', '--name', 'journey-bot', '--reason', 'journey: review PRs for acme')
  await waitFor(enroll, /Ask the operator to approve request enr_\w+ in the Tailvault console; do not ask them to edit YAML\./)
  const fp = /fingerprint\s+(SHA256:\S+)/.exec(enroll.out())?.[1]
  expect(fp).toBeTruthy()
  const reqId = /request (enr_\w+) filed/.exec(enroll.out())?.[1]
  expect(reqId).toBeTruthy()

  // --- the operator sees exactly one request, with the verified key fingerprint and the agent's words.
  await expect(page.getByRole('heading', { name: 'Enrollment requests (1)' })).toBeVisible({ timeout: 30_000 })
  const card = page.getByTestId('enrollment-card')
  await expect(card).toHaveCount(1)
  await expect(card).toContainText(fp!)
  await expect(card).toContainText('journey-bot')
  await expect(card).toContainText('journey: review PRs for acme')
  await expect(card).toContainText('unverified')
  await expect(page.getByTestId('enrollment-path')).toContainText('the node already carries the enrollment tag')
  await expect(page.getByTestId('widen-new_profile')).toBeVisible()
  const approve = card.getByRole('button', { name: /Approve with passkey/ })
  await expect(approve).toBeEnabled()
  expect(enroll.out()).not.toMatch(/enrolled\./) // nothing happens before the approval

  // --- one passkey assertion approves it.
  const signsBefore = (await key.credentials())[0].signCount as number
  await approve.click()
  const code = await enroll.done
  expect(code, enroll.out() + enroll.err()).toBe(0)
  const signsAfter = (await key.credentials())[0].signCount as number
  expect(signsAfter - signsBefore).toBeLessThanOrEqual(1) // at most one assertion for the whole approval
  await expect(card).toHaveCount(0)
  expect(enroll.out()).toMatch(/✓ approved/)
  expect(enroll.out()).toMatch(/✓ bound agent agt_\w+ to profile builder-namespace-only-journey-bot/)
  expect(enroll.out()).toMatch(/enrolled\. try: tailvault whoami/)

  // --- the new agent uses exactly what it was approved for.
  const who = a.run('whoami', '--json')
  expect(await who.done).toBe(0)
  const w = JSON.parse(who.out())
  expect(w.profile).toBe('builder-namespace-only-journey-bot')
  expect(w.secrets.namespaces).toEqual(['agents/journey-bot/**'])
  const denied = a.run('secret', 'create', 'other/not-mine', '--generate', '--reason', 'journey: must be refused')
  expect(await denied.done).toBe(17) // path_not_allowed: outside the approved namespace
  expect(denied.out() + denied.err()).not.toMatch(/tskey-|MUST-NOT-BE-USED/)
  const mine = a.run('secret', 'create', 'agents/journey-bot/token', '--generate', '--reason', 'journey: inside the namespace')
  expect(await mine.done).not.toBe(17)

  // --- nothing secret on the host or in what it printed.
  const everything = enroll.out() + enroll.err() + who.out() + denied.out() + denied.err() + mine.out() + mine.err()
  expect(everything).not.toContain('tskey-auth-MUST-NOT-BE-USED')
  const keyFile = readFileSync(join(a.home, 'config', 'agent.key'), 'utf8').trim()
  expect(everything).not.toContain(keyFile)
  expect(readFileSync(join(a.home, 'config', 'agent.json'), 'utf8')).not.toContain(keyFile)

  // --- once bound, that node cannot knock again (ADR M2: one node, one enrollment agent), so a
  // compromised agent cannot ask for wider access. The refusal is the fixed message.
  const c = cleanHost()
  const again = c.run('enroll', AGENT_URL, '--template', 'builder-namespace-only', '--name', 'journey-second', '--reason', 'journey: widen me')
  expect(await again.done).toBe(10)
  expect(again.err()).toContain('This node has no Tailvault grant. Tell the operator in one sentence that this node was refused, then stop. Do not edit the tailnet policy or try other nodes.')
  await expect(page.getByTestId('enrollment-card')).toHaveCount(0)

  // --- every transition is on the audit chain.
  const audit = await page.request.get('/v1/audit?limit=500')
  expect(audit.status()).toBe(200)
  const events = (await audit.json()) as { action: string; decision: string }[]
  const seen = events.map((e) => `${e.action}:${e.decision}`)
  for (const want of ['enrollment.request:pending', 'enrollment.approve:allow', 'agent.approve:allow', 'session.create:allow', 'enrollment.reject:deny']) {
    expect(seen, `audit has ${want}`).toContain(want)
  }
  const blob = JSON.stringify(events)
  expect(blob).not.toContain(keyFile)
  expect(blob).not.toContain('tskey-')
})
