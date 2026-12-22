// One passkey per access change: every apply is preceded by its own step-up ceremony, and the preview never is.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const getPasskey = vi.hoisted(() => vi.fn(async () => ({ id: 'cred' })))
vi.mock('@/lib/webauthn', async (orig) => ({ ...(await orig<typeof import('@/lib/webauthn')>()), getPasskey }))
import { api } from './api'

const calls: string[] = []
beforeEach(() => {
  calls.length = 0
  getPasskey.mockClear()
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    calls.push(`${init?.method ?? 'GET'} ${url}`)
    const json = (b: unknown) => new Response(JSON.stringify(b), { status: 200, headers: { 'Content-Type': 'application/json' } })
    if (url.endsWith('/stepup/begin')) return json({ challenge_id: 'c1', options: { publicKey: { challenge: 'abc' } } })
    if (url.endsWith('/stepup/finish')) return new Response(null, { status: 204 })
    return json({ policy_version: 4, policy_sha256: 's', plan_digest: 'p', diff: [], diff_text: '' })
  }))
})
afterEach(() => vi.unstubAllGlobals())

const intent = { action: 'revoke' as const, profile: 'hermes', targets: [{ path: 'a/b', kind: 'secret' as const }] }

describe('api.applyAccessChange', () => {
  it('asks for a passkey, then applies with the digest and the intent', async () => {
    await api.applyAccessChange(intent, 'digest1')
    expect(calls).toEqual(['POST /v1/auth/passkey/stepup/begin', 'POST /v1/auth/passkey/stepup/finish', 'POST /v1/access/changes/apply'])
    const body = JSON.parse((vi.mocked(fetch).mock.calls[2][1] as RequestInit).body as string)
    expect(body).toEqual({ intent, plan_digest: 'digest1' })
  })
  it('a second apply asks again, even though the first step-up is still valid (narrowing included)', async () => {
    await api.applyAccessChange(intent, 'd1')
    await api.applyAccessChange(intent, 'd2')
    expect(getPasskey).toHaveBeenCalledTimes(2)
    expect(calls.filter((c) => c.endsWith('/apply'))).toHaveLength(2)
  })
  it('preview needs no passkey', async () => {
    await api.previewAccessChange(intent)
    expect(getPasskey).not.toHaveBeenCalled()
    expect(calls).toEqual(['POST /v1/access/changes/preview'])
  })
})
