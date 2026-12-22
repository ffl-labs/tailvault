// Regression: a stale Policy YAML editor must never silently revert a newer policy (v11 import, then a v12 that
// is byte-identical to v10). The real API client talks to a fake backend that enforces If-Match like the server.
import { focusManager, QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { PolicyScreen } from './policy'

// Monaco does not run in jsdom; a textarea with the same label stands in for it.
vi.mock('./yaml-editor', () => ({
  default: ({ value, onChange }: { value: string; onChange: (v: string) => void }) => (
    <textarea aria-label="Policy YAML" value={value} onChange={(e) => onChange(e.target.value)} />
  ),
}))

const V10 = 'version: 1\nprofiles:\n  b:\n    tailnet: { tags: ["tag:agent-claude"] }\n    enrollment: approve\n    key_ttl: 1h\nservices: {}\n'
const IMPORT = 'version: 1\nprofiles:\n  claude-code-builder:\n    tailnet: { tags: ["tag:agent-builder"] }\n    enrollment: approve\n    key_ttl: 1h\n'
const OTHER = V10.replace('tag:agent-claude', 'tag:agent-other')

interface Put { ifMatch?: string; body: string; status: number }

function backend() {
  const s = { text: V10, version: 10, puts: [] as Put[], history: [V10] }
  const etag = () => `"sha${s.version}"`
  const yaml = (status: number, body: string, headers: Record<string, string> = {}) => new Response(body, { status, headers: { 'Content-Type': 'application/yaml', ...headers } })
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
  const result = (dry: boolean) => ({ version: s.version, sha256: `sha${s.version}`, changes: [], warnings: [], dry_run: dry })
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    const u = new URL(url, 'http://x')
    const method = init?.method ?? 'GET'
    const h = (init?.headers ?? {}) as Record<string, string>
    if (u.pathname === '/v1/policy' && method === 'GET') await new Promise((r) => setTimeout(r, 30)) // network latency
    if (u.pathname === '/v1/policy' && method === 'GET') return yaml(200, s.text, { ETag: etag() })
    if (u.pathname === '/v1/policy/diff') return json(200, result(true))
    if (u.pathname === '/v1/policy' && method === 'PUT') {
      if (u.searchParams.get('dry_run')) return json(200, result(true))
      const body = init!.body as string
      const im = h['If-Match']
      if (im !== undefined && im !== etag()) {
        s.puts.push({ ifMatch: im, body, status: 409 })
        return json(409, { code: 'conflict', detail: 'policy changed since it was read; reload and retry' })
      }
      s.puts.push({ ifMatch: im, body, status: 200 })
      s.text = body
      s.version++
      s.history.push(body)
      return json(200, result(false))
    }
    return json(200, u.pathname.endsWith('link-targets') ? { profiles: [], services: [], secrets: [], tags: [] } : { version: s.version, sha256: `sha${s.version}`, profiles: [], services: [] })
  }))
  return s
}

function mount() {
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 0 } } })}>
      <PolicyScreen />
    </QueryClientProvider>,
  )
}
const editor = () => screen.findByLabelText('Policy YAML') as Promise<HTMLTextAreaElement>

beforeEach(() => vi.unstubAllGlobals())
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('stale Policy YAML editor', () => {
  it('after an import the editor shows the imported policy, and Apply cannot re-apply the pre-import document', async () => {
    const s = backend()
    mount()
    fireEvent.click(await screen.findByRole('tab', { name: /Advanced/ }))
    expect((await editor()).value).toBe(V10)

    fireEvent.click(screen.getByText(/^Advanced ▾/))
    fireEvent.change(screen.getByLabelText('YAML to import'), { target: { value: IMPORT } })
    fireEvent.click(screen.getByText('Preview import'))
    await screen.findByTestId('import-preview')
    fireEvent.click(screen.getByText('Confirm import'))
    await waitFor(() => expect(s.version).toBe(11))

    // The editor must have been reloaded with the imported document (not the v10 it opened with).
    await waitFor(async () => expect((await editor()).value).toContain('claude-code-builder'))

    // Operator presses Apply on that editor ~8s later: the v11 import must survive.
    fireEvent.click(screen.getByText('Apply policy'))
    await waitFor(() => expect(s.puts.length).toBeGreaterThanOrEqual(2))
    expect(s.text).toContain('claude-code-builder')
    expect(s.text).not.toBe(V10)
    // No version may be byte-identical to the pre-import document except v10 itself.
    expect(s.history.filter((t) => t === V10)).toHaveLength(1)
  })

  it('an editor opened before another change is rejected with 409, says so, and does not retry', async () => {
    const s = backend()
    mount()
    fireEvent.click(await screen.findByRole('tab', { name: /Advanced/ }))
    const ta = await editor()
    expect(ta.value).toBe(V10)

    // Someone else changes the policy after this editor loaded.
    s.text = OTHER
    s.version = 11
    s.history.push(OTHER)

    fireEvent.change(ta, { target: { value: V10 + '# edited\n' } })
    fireEvent.click(screen.getByText('Apply policy'))
    const alert = await screen.findByLabelText('Policy changed')
    expect(alert.textContent).toMatch(/changed since you opened it/i)
    expect(alert.textContent).toMatch(/Reload/)

    expect(s.puts).toHaveLength(1)
    expect(s.puts[0]).toMatchObject({ ifMatch: '"sha10"', status: 409 })
    expect(s.text).toBe(OTHER) // nothing was stored
    expect(s.version).toBe(11)
    await new Promise((r) => setTimeout(r, 50))
    expect(s.puts).toHaveLength(1) // never auto-retried with the fresh ETag

    // The explicit Reload loads the current document and its ETag together.
    fireEvent.click(screen.getByText('Reload'))
    await waitFor(async () => expect((await editor()).value).toBe(OTHER))
    expect(screen.queryByLabelText('Policy changed')).toBeNull()
    fireEvent.click(screen.getByText('Apply policy'))
    await waitFor(() => expect(s.puts).toHaveLength(2))
    expect(s.puts[1]).toMatchObject({ ifMatch: '"sha11"', status: 200 })
  })

  it('a background refetch does not hand a stale draft the fresh ETag', async () => {
    const s = backend()
    mount()
    fireEvent.click(await screen.findByRole('tab', { name: /Advanced/ }))
    const ta = await editor()
    expect(ta.value).toBe(V10)

    s.text = OTHER
    s.version = 11
    s.history.push(OTHER)
    // The cached policy is refetched (window focus) while the draft stays open: the cache now holds v11 + sha11.
    const gets = () => (fetch as unknown as { mock: { calls: [string, RequestInit?][] } }).mock.calls.filter(([u, i]) => u === '/v1/policy' && (i?.method ?? 'GET') === 'GET').length
    const before = gets()
    act(() => {
      focusManager.setFocused(false)
      focusManager.setFocused(true)
    })
    await waitFor(() => expect(gets()).toBeGreaterThan(before))
    await new Promise((r) => setTimeout(r, 60))
    focusManager.setFocused(undefined)
    expect(ta.value).toBe(V10) // the draft is not silently swapped

    fireEvent.click(screen.getByText('Apply policy'))
    await screen.findByLabelText('Policy changed')
    expect(s.puts).toEqual([expect.objectContaining({ ifMatch: '"sha10"', status: 409 })])
    expect(s.text).toBe(OTHER)
  })
})
