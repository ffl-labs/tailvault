// Every console path that writes the policy must send the If-Match of the document the operator was shown, not the
// ETag of a list that was refetched in the background while the form/dialog stayed open. Otherwise a stale form is
// applied over a newer policy (the v11 import -> v12 revert bug class).
import { focusManager, QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { api, type PolicyProfile } from './api'
import { PolicyScreen } from './policy'
import { TARGETS } from './policy-fixtures'

interface Call { method: string; path: string; headers: Record<string, string> }

const PROFILE: PolicyProfile = {
  id: 'prf_1',
  name: 'builder',
  tailnet: { tags: ['tag:agent-claude'] },
  enrollment: 'approve',
  services: {},
  links: [],
  dependents: [],
}

// The list's sha256 is the document ETag; `bump` simulates another operator changing the policy.
function backend() {
  const calls: Call[] = []
  let version = 1
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
  const apply = () => ({ version: ++version, sha256: `sha${version}`, changes: [], warnings: [] })
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    const u = new URL(url, 'http://x')
    const method = init?.method ?? 'GET'
    calls.push({ method, path: u.pathname + u.search, headers: (init?.headers ?? {}) as Record<string, string> })
    if (u.pathname === '/v1/policy/link-targets') return json(200, TARGETS)
    if (u.pathname === '/v1/policy/profiles' && method === 'GET') return json(200, { version, sha256: `sha${version}`, profiles: [structuredClone(PROFILE)] })
    if (u.pathname === '/v1/policy/services' && method === 'GET') return json(200, { version, sha256: `sha${version}`, services: [] })
    if (method === 'PUT') return json(200, { profile: PROFILE, apply: apply() })
    if (method === 'DELETE') return json(200, { deleted: 'builder', apply: apply() })
    return json(404, { code: 'not_found', detail: 'nope' })
  }))
  return { calls, bump: () => void version++ }
}

const mount = () => render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><PolicyScreen /></QueryClientProvider>)
const btn = (name: string | RegExp) => screen.getByRole('button', { name }) as HTMLButtonElement

// Someone else changes the policy, then the lists refetch on window focus while the operator's form stays open.
async function changedBehindTheForm(be: ReturnType<typeof backend>) {
  const gets = () => be.calls.filter((c) => c.method === 'GET' && c.path === '/v1/policy/profiles').length
  const before = gets()
  be.bump()
  act(() => {
    focusManager.setFocused(false)
    focusManager.setFocused(true)
  })
  await waitFor(() => expect(gets()).toBeGreaterThan(before))
  await new Promise((r) => setTimeout(r, 20)) // let the refetched list render
}

afterEach(() => {
  focusManager.setFocused(undefined)
  cleanup()
  vi.unstubAllGlobals()
})

describe('If-Match comes from the document the operator opened', () => {
  it('form editor', async () => {
    const be = backend()
    mount()
    fireEvent.click(await screen.findByRole('button', { name: 'Edit builder' }))
    await screen.findByRole('form', { name: 'Edit profile builder' })
    await changedBehindTheForm(be)
    fireEvent.click(btn('Save changes'))
    await waitFor(() => expect(be.calls.some((c) => c.method === 'PUT')).toBe(true))
    expect(be.calls.find((c) => c.method === 'PUT')!.headers['If-Match']).toBe('"sha1"')
  })

  it('Update policy modal', async () => {
    const be = backend()
    mount()
    fireEvent.click(await screen.findByRole('button', { name: 'YAML: update policy builder' }))
    await screen.findByRole('dialog')
    await changedBehindTheForm(be)
    fireEvent.click(btn('Save'))
    await waitFor(() => expect(be.calls.some((c) => c.method === 'PUT')).toBe(true))
    expect(be.calls.find((c) => c.method === 'PUT')!.headers['If-Match']).toBe('"sha1"')
  })

  it('delete dialog', async () => {
    const be = backend()
    mount()
    fireEvent.click(await screen.findByRole('button', { name: 'Delete builder' }))
    const dlg = await screen.findByRole('dialog')
    await changedBehindTheForm(be)
    fireEvent.click(within(dlg).getByRole('button', { name: 'Delete profile' }))
    await waitFor(() => expect(be.calls.some((c) => c.method === 'DELETE')).toBe(true))
    expect(be.calls.find((c) => c.method === 'DELETE')!.headers['If-Match']).toBe('"sha1"')
  })
})

describe('api.applyPolicy', () => {
  it('refuses to send a whole-document PUT without exactly one precondition', async () => {
    const f = vi.fn()
    vi.stubGlobal('fetch', f)
    const bad = [{}, { ifMatch: '' }, { ifMatch: '"a"', ifNoneMatch: true }] as unknown as Parameters<typeof api.applyPolicy>[1][]
    for (const pre of bad) await expect(api.applyPolicy('version: 1\n', pre)).rejects.toThrow(/precondition/)
    expect(f).not.toHaveBeenCalled()
  })
})
