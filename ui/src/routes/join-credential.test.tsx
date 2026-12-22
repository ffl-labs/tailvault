import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const api = vi.hoisted(() => ({ joinCredential: vi.fn(), setJoinCredential: vi.fn(), removeJoinCredential: vi.fn() }))
vi.mock('./api', async (orig) => ({ ...(await orig<typeof import('./api')>()), api }))
import { ApiError } from './api'
import { JoinCredentialPanel } from './join-credential'

afterEach(cleanup)
beforeEach(() => vi.resetAllMocks())

const show = () => {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } })
  render(<QueryClientProvider client={qc}><JoinCredentialPanel /></QueryClientProvider>)
}
const fill = (id: string, secret: string) => {
  fireEvent.change(screen.getByLabelText('OAuth client ID'), { target: { value: id } })
  fireEvent.change(screen.getByLabelText('OAuth client secret'), { target: { value: secret } })
}

describe('JoinCredentialPanel', () => {
  it('shows only whether a credential is configured, never a value', async () => {
    api.joinCredential.mockResolvedValue({ configured: true, configured_at: '2026-01-01T12:00:00Z' })
    show()
    expect((await screen.findByTestId('join-status')).textContent).toBe('configured')
    expect(screen.getByText(/sealed and cannot be shown/)).toBeTruthy()
    expect((screen.getByLabelText('OAuth client secret') as HTMLInputElement).type).toBe('password')
    expect((screen.getByLabelText('OAuth client secret') as HTMLInputElement).value).toBe('')
    expect(screen.getByRole('button', { name: 'Rotate credential' })).toBeTruthy()
  })

  it('needs both fields, sends them once, and forgets the secret', async () => {
    api.joinCredential.mockResolvedValue({ configured: false })
    api.setJoinCredential.mockResolvedValue({ configured: true })
    show()
    await screen.findByText('not configured')
    const save = screen.getByRole('button', { name: 'Save credential' }) as HTMLButtonElement
    expect(save.disabled).toBe(true)
    fill('example-client', 'tskey-client-example')
    expect(save.disabled).toBe(false)
    fireEvent.click(save)
    await waitFor(() => expect(api.setJoinCredential).toHaveBeenCalledWith('example-client', 'tskey-client-example'))
    await waitFor(() => expect((screen.getByLabelText('OAuth client secret') as HTMLInputElement).value).toBe(''))
    expect((screen.getByLabelText('OAuth client ID') as HTMLInputElement).value).toBe('')
  })

  it('keeps the error, clears the secret, keeps the id when the vault refuses the client', async () => {
    api.joinCredential.mockResolvedValue({ configured: false })
    api.setJoinCredential.mockRejectedValue(new ApiError(400, 'invalid_request', 'the OAuth client has scopes beyond auth_keys'))
    show()
    await screen.findByText('not configured')
    fill('example-client', 'tskey-client-example')
    fireEvent.click(screen.getByRole('button', { name: 'Save credential' }))
    expect((await screen.findByRole('alert')).textContent).toContain('scopes beyond auth_keys')
    expect((screen.getByLabelText('OAuth client secret') as HTMLInputElement).value).toBe('')
    expect((screen.getByLabelText('OAuth client ID') as HTMLInputElement).value).toBe('example-client')
  })

  it('removal asks for confirmation first', async () => {
    api.joinCredential.mockResolvedValue({ configured: true })
    api.removeJoinCredential.mockResolvedValue(undefined)
    show()
    fireEvent.click(await screen.findByRole('button', { name: 'Remove credential' }))
    expect(api.removeJoinCredential).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Confirm remove' }))
    await waitFor(() => expect(api.removeJoinCredential).toHaveBeenCalledTimes(1))
  })
})
