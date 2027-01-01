import type { BrowserContext, Page } from '@playwright/test'

/** Attach a CTAP2 virtual authenticator (resident keys + UV) to the page. */
export async function addVirtualAuthenticator(context: BrowserContext, page: Page) {
  const cdp = await context.newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  })
  return {
    credentials: async () => (await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials,
    remove: () => cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId }),
    clear: () => cdp.send('WebAuthn.clearCredentials', { authenticatorId }),
  }
}

export async function resetMock(page: Page) {
  const r = await page.request.post('/__reset')
  if (r.status() !== 204) throw new Error('mock reset failed')
}

/** The one-time setup code of the mock / throwaway vault (the real server prints it at `server --init`). */
export async function setupCode(page: Page) {
  const r = await page.request.get('/__setup_code')
  if (r.status() !== 200) throw new Error('no setup code endpoint')
  return (await r.text()).trim()
}

/**
 * Register the first passkey on the setup screen, with whatever authenticator is attached. The one-time setup code is
 * read from the test server unless given; after a kit recovery the server ignores it.
 */
export async function registerFirstPasskey(page: Page, name: string, code?: string) {
  const c = code ?? (await setupCode(page))
  await page.goto('/ui/register')
  await page.getByLabel('Passkey name').fill(name)
  await page.getByLabel('Setup code').fill(c)
  await page.getByRole('button', { name: 'Register passkey' }).click()
  await page.getByTestId('second-passkey-advice').waitFor()
}

/**
 * First-run setup as the console recommends it: register one passkey, sign in with it, add a second from Settings on
 * another virtual authenticator, open Pulse. The second authenticator stays attached and answers every later
 * ceremony; the session itself was signed in with the first.
 */
export async function setUpTwoPasskeys(page: Page, context: BrowserContext, names: [string, string] = ['This laptop', 'Hardware key']) {
  const first = await addVirtualAuthenticator(context, page)
  await registerFirstPasskey(page, names[0])
  await page.getByRole('button', { name: 'Sign in and add a second' }).click()
  await page.waitForURL(/\/ui\/settings/)
  await page.getByLabel('Passkey name').waitFor()
  await first.remove()
  const key = await addVirtualAuthenticator(context, page)
  await page.getByLabel('Passkey name').fill(names[1])
  await page.getByRole('button', { name: 'Add passkey' }).click()
  await page.getByText('Passkey added (2 registered).').waitFor()
  await page.goto('/ui/')
  await page.getByRole('heading', { name: 'Pulse' }).waitFor()
  return key
}

/** Real passkey sign-in against the mock (two passkeys), then seed the fixture data. */
export async function signInWithPasskeys(page: Page, context: BrowserContext, { seed = true } = {}) {
  await resetMock(page)
  const key = await setUpTwoPasskeys(page, context)
  if (seed && (await page.request.post('/__seed')).status() !== 204) throw new Error('seed failed')
  return key
}

export const signCount = async (a: Awaited<ReturnType<typeof addVirtualAuthenticator>>) => (await a.credentials())[0].signCount as number

/** Opt-in ~300-secret fixture for the grouped secrets list (cleared by resetMock). */
export async function seedLargeSecrets(page: Page) {
  const r = await page.request.post('/__seed/large-secrets')
  if (r.status() !== 204) throw new Error('large secrets seed failed')
}

/**
 * Seed the mock with the content that stresses mobile layouts: the long HTTP approval, a pending access
 * request for an agent, a pending agent secret activation and enough audit rows to fill a page.
 */
export async function seedRich(page: Page) {
  await resetMock(page)
  if ((await page.request.post('/__seed')).status() !== 204) throw new Error('seed failed')
  const post = async (url: string, data?: object) => {
    if ((await page.request.post(url, { data })).status() !== 204) throw new Error(`${url} failed`)
  }
  await post('/__request', { id: 'acr_mobile', agent_id: 'ag_active', paths: [{ path: 'github/pat-staging' }], reason: 'Need the staging token for the nightly deploy job' })
  await post('/__agent_secret')
  await post('/__audit_fill', { n: 30 })
  // The worst case for the Settings → Updates card: a newer release, keyd behind, and a last error.
  await post('/__updates', { keyd_version: '0.1.9', latest_version: 'v0.2.1', checked_at: new Date().toISOString(), error: 'could not reach the release server', error_at: new Date().toISOString() })
  if (!(await page.request.post('/__session?kind=operator')).ok()) throw new Error('mock session failed')
}

export interface Overflow {
  /** documentElement.scrollWidth with the clip safety net disabled. */
  scroll: number
  inner: number
  /** Visible elements whose box pokes outside [0, innerWidth] and that no scroll container ancestor contains. */
  offenders: string[]
}

/**
 * Measure horizontal overflow honestly. index.css keeps `html, body { overflow-x: clip }` as a last-resort
 * safety net, which makes `scrollWidth === innerWidth` true for any content. So the net is switched off
 * (inline `!important`) before measuring, and every element's rect is checked as well.
 */
export async function measureOverflow(page: Page): Promise<Overflow> {
  return page.evaluate(() => {
    const style = document.createElement('style')
    style.id = 'tv-test-no-safety-net'
    style.textContent = 'html,body{overflow:visible!important;overflow-x:visible!important}'
    document.head.append(style)
    try {
      const inner = window.innerWidth
      const offenders: string[] = []
      const scrolls = (el: Element) => {
        for (let p = el.parentElement; p && p !== document.body && p !== document.documentElement; p = p.parentElement) {
          // Only a real scroller contains overflow; hidden/clip ancestors just cut the content off.
          const ox = getComputedStyle(p).overflowX
          if (ox === 'auto' || ox === 'scroll') return true
        }
        return false
      }
      for (const el of document.querySelectorAll('body *')) {
        const cs = getComputedStyle(el)
        if (cs.display === 'none' || cs.visibility === 'hidden') continue
        const r = el.getBoundingClientRect()
        if (r.width <= 1 || r.height <= 1) continue
        if (r.right > inner + 0.5 || r.left < -0.5) {
          if (!scrolls(el)) offenders.push(`${el.tagName.toLowerCase()}${el.className && typeof el.className === 'string' ? '.' + el.className.split(/\s+/).slice(0, 3).join('.') : ''} [${Math.round(r.left)}..${Math.round(r.right)}] ${(el.textContent ?? '').trim().slice(0, 40)}`)
        }
      }
      return { scroll: document.documentElement.scrollWidth, inner, offenders: offenders.slice(0, 8) }
    } finally {
      style.remove()
    }
  })
}
