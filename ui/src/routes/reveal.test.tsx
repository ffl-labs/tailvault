import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MutationCache, QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, describe, expect, it, vi } from 'vitest'

vi.mock('./api', async (orig) => ({
  ...(await orig<typeof import('./api')>()),
  api: { revealSecret: vi.fn(async () => ({ id: 's1', version: 2, value: 'PLAINTEXT-SENTINEL' })) },
}))
import { Reveal, REVEAL_SECONDS } from './secrets'

const secret = { id: 's1', path: 'a/b', kind: 'api_key' as const, current_version: 2, created_at: new Date().toISOString() }
const dump = (c: MutationCache) => JSON.stringify(c.getAll().map((m) => m.state))

afterEach(() => {
  cleanup()
  vi.useRealTimers()
})

describe('Reveal', () => {
  it('drops the plaintext from react-query mutation state when it auto-hides', async () => {
    const mutations = new MutationCache()
    const qc = new QueryClient({ mutationCache: mutations })
    render(
      <QueryClientProvider client={qc}>
        <Reveal secret={secret} />
      </QueryClientProvider>,
    )
    vi.useFakeTimers({ shouldAdvanceTime: true })
    fireEvent.click(screen.getByText('Reveal value'))
    await waitFor(() => expect(screen.getByTestId('revealed-value').textContent).toBe('PLAINTEXT-SENTINEL'))
    expect(dump(mutations)).toContain('PLAINTEXT-SENTINEL') // it is there while shown…
    await act(async () => {
      await vi.advanceTimersByTimeAsync(REVEAL_SECONDS * 1000 + 100)
    })
    expect(screen.queryByTestId('revealed-value')).toBeNull()
    expect(dump(mutations)).not.toContain('PLAINTEXT-SENTINEL') // …and gone after the 30 s hide
  })

  it('drops it on unmount too', async () => {
    const mutations = new MutationCache()
    const qc = new QueryClient({ mutationCache: mutations })
    const { unmount } = render(
      <QueryClientProvider client={qc}>
        <Reveal secret={secret} />
      </QueryClientProvider>,
    )
    fireEvent.click(screen.getByText('Reveal value'))
    await waitFor(() => expect(screen.getByTestId('revealed-value')).toBeTruthy())
    unmount()
    await new Promise((r) => setTimeout(r, 10)) // gcTime: 0 removes it on the next timer tick
    expect(dump(mutations)).not.toContain('PLAINTEXT-SENTINEL')
  })
})
