// The server answers 428 precondition_required to a policy write with no If-Match / If-None-Match. The console's
// YAML editor (api.applyPolicy) and form editor (the structured writes) must always send one; with no policy stored
// there is no ETag to echo, so the structured writes must go out create-only rather than bare.
import { afterEach, describe, expect, it, vi } from 'vitest'
import { api } from './api'

interface Call { method: string; path: string; headers: Record<string, string> }

function stub() {
  const calls: Call[] = []
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    const u = new URL(url, 'http://x')
    calls.push({ method: init?.method ?? 'GET', path: u.pathname + u.search, headers: (init?.headers ?? {}) as Record<string, string> })
    return new Response(JSON.stringify({ apply: { version: 1, sha256: 'a', changes: [], warnings: [] }, version: 1, sha256: 'a', changes: [], warnings: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } })
  }))
  return calls
}

const profile = { name: 'builder', tailnet: { tags: ['tag:agent'] }, enrollment: 'approve' as const, services: {}, links: [] }
const service = { name: 'web', upstream: 'https://example.com', secret: 's', inject: { header: 'Authorization', format: 'Bearer {{secret}}' } }

afterEach(() => vi.unstubAllGlobals())

describe('every console policy write carries a precondition', () => {
  it('structured writes send If-Match with the ETag they were opened from', async () => {
    const calls = stub()
    await api.savePolicyProfile(profile as never, { create: false, etag: 'sha1' })
    await api.savePolicyService(service as never, { create: true, etag: 'sha1' })
    await api.deletePolicyProfile('builder', { etag: 'sha1' })
    await api.deletePolicyService('web', { etag: 'sha1' })
    expect(calls.map((c) => c.method)).toEqual(['PUT', 'POST', 'DELETE', 'DELETE'])
    for (const c of calls) {
      expect(c.headers['If-Match']).toBe('"sha1"')
      expect(c.headers['If-None-Match']).toBeUndefined()
    }
  })

  it('with no policy stored (no ETag served) a structured write is create-only, never bare', async () => {
    const calls = stub()
    await api.savePolicyProfile(profile as never, { create: true })
    await api.savePolicyService(service as never, { create: true })
    expect(calls).toHaveLength(2)
    for (const c of calls) {
      expect(c.headers['If-None-Match']).toBe('*')
      expect(c.headers['If-Match']).toBeUndefined()
    }
  })

  it('a dry run needs no precondition and sends none without an ETag', async () => {
    const calls = stub()
    await api.savePolicyProfile(profile as never, { create: true, dryRun: true })
    expect(calls[0].path).toContain('dry_run=true')
    expect(calls[0].headers?.['If-None-Match']).toBeUndefined()
    expect(calls[0].headers?.['If-Match']).toBeUndefined()
  })

  it('the YAML editor apply sends exactly one precondition and refuses to send none', async () => {
    const calls = stub()
    await api.applyPolicy('version: 1\n', { ifMatch: '"sha1"' })
    await api.applyPolicy('version: 1\n', { ifNoneMatch: true })
    expect(calls[0].headers['If-Match']).toBe('"sha1"')
    expect(calls[1].headers['If-None-Match']).toBe('*')
    await expect(api.applyPolicy('version: 1\n', {} as never)).rejects.toMatchObject({ code: 'invalid_request' })
    expect(calls).toHaveLength(2)
  })
})
