import { QueryClient } from '@tanstack/react-query'
import { describe, expect, it, vi } from 'vitest'

import { currentSession } from './router'

function client(status: number, body: object): QueryClient {
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/problem+json' } })),
  )
  return new QueryClient()
}

// A signed-out browser on an untagged operator device gets 403 not_agent_node from the cookie-less
// GET /v1/whoami; the console must treat that as signed out so /login stays reachable.
describe('currentSession', () => {
  it('treats 401 session_expired as signed out', async () => {
    expect(await currentSession(client(401, { code: 'session_expired', title: 'x' }))).toBeNull()
  })
  it('treats 403 not_agent_node as signed out', async () => {
    expect(await currentSession(client(403, { code: 'not_agent_node', title: 'x' }))).toBeNull()
  })
  it('still surfaces other errors', async () => {
    await expect(currentSession(client(500, { code: 'internal', title: 'x' }))).rejects.toThrow()
  })
})
