import { afterEach, describe, expect, it, vi } from 'vitest'
import { registerPasskey } from './api'

// The setup code goes in the JSON body of register/begin, never in the URL, and is optional (kit recovery needs none).
describe('registerPasskey setup code', () => {
  afterEach(() => vi.restoreAllMocks())

  const run = async (code?: string) => {
    const calls: { url: string; body: unknown }[] = []
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string, init?: RequestInit) => {
        calls.push({ url: String(url), body: init?.body ? JSON.parse(String(init.body)) : undefined })
        return new Response(JSON.stringify({ type: 'x', title: 'x', status: 403, code: 'not_granted', detail: 'stop here' }), { status: 403, headers: { 'Content-Type': 'application/json' } })
      }),
    )
    await registerPasskey('Laptop', code).catch(() => undefined)
    return calls[0]
  }

  it('sends the trimmed code in the body only', async () => {
    const c = await run('  ABCD-EFGH  ')
    expect(c.body).toEqual({ name: 'Laptop', setup_code: 'ABCD-EFGH' })
    expect(c.url).not.toContain('ABCD')
    expect(c.url).not.toContain('?')
  })

  it('omits the field when empty', async () => {
    expect((await run('   ')).body).toEqual({ name: 'Laptop' })
    expect((await run()).body).toEqual({ name: 'Laptop' })
  })
})
