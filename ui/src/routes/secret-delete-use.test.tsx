import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, describe, expect, it, vi } from 'vitest'

const previewDeleteSecrets = vi.fn()
const applyDeleteSecrets = vi.fn()
const deleteSecret = vi.fn()
vi.mock('./api', async (orig) => ({
  ...(await orig<typeof import('./api')>()),
  api: {
    previewDeleteSecrets: (...a: unknown[]) => previewDeleteSecrets(...a),
    applyDeleteSecrets: (...a: unknown[]) => applyDeleteSecrets(...a),
    deleteSecret: (...a: unknown[]) => deleteSecret(...a),
  },
}))
vi.mock('./access-view', () => ({ WhoCanUse: () => <p>who</p> }))
import type { SecretBulkDeleteResult } from './api'
import { DeleteSecrets } from './secret-delete'
import { Detail } from './secrets'

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

const client = () => new QueryClient({ defaultOptions: { mutations: { retry: false }, queries: { retry: false } } })
const warned = (): SecretBulkDeleteResult => ({
  dry_run: true,
  ok: true,
  secrets: [
    { id: 'sec_1', path: 'old/a', last_used_at: new Date(Date.now() - 86_400_000).toISOString(), last_used_by: 'agent-a', last_used_via: 'run', profiles: ['builder'], warnings: ['profile builder can use it', 'used in the last 30 days (by agent-a, run)'] },
    { id: 'sec_2', path: 'old/b', profiles: [], warnings: [] },
  ],
  problems: [],
})

describe('delete preview warnings', () => {
  it('bulk: shows last use and profiles, and needs the Delete anyway tick before the apply button works', async () => {
    previewDeleteSecrets.mockResolvedValue(warned())
    applyDeleteSecrets.mockResolvedValue({ ...warned(), dry_run: false })
    render(
      <QueryClientProvider client={client()}>
        <DeleteSecrets secrets={[{ path: 'old/a' }, { path: 'old/b' }]} onDone={() => {}} />
      </QueryClientProvider>,
    )
    fireEvent.click(screen.getByLabelText('All in old'))
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
    const rows = await screen.findAllByTestId('delete-row')
    expect(rows[0].textContent).toContain('last used 1d ago by agent-a')
    expect(rows[0].textContent).toContain('builder')
    expect(rows[1].textContent).toContain('no use recorded')
    const apply = screen.getByTestId('delete-apply') as HTMLButtonElement
    expect(apply.disabled).toBe(true)
    fireEvent.click(screen.getByTestId('delete-anyway'))
    expect(apply.disabled).toBe(false)
    fireEvent.click(screen.getByTestId('delete-anyway'))
    expect(apply.disabled).toBe(true)
  })

  it('bulk: no tick is asked for when nothing warns', async () => {
    previewDeleteSecrets.mockResolvedValue({ ...warned(), secrets: [{ id: 'sec_2', path: 'old/b', profiles: [], warnings: [] }] })
    render(
      <QueryClientProvider client={client()}>
        <DeleteSecrets secrets={[{ path: 'old/a' }, { path: 'old/b' }]} onDone={() => {}} />
      </QueryClientProvider>,
    )
    fireEvent.click(screen.getByLabelText('old/b'))
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
    await screen.findAllByTestId('delete-row')
    expect(screen.queryByTestId('delete-anyway')).toBeNull()
    expect((screen.getByTestId('delete-apply') as HTMLButtonElement).disabled).toBe(false)
  })

  it('single: the passkey button stays off until the warning is ticked', async () => {
    previewDeleteSecrets.mockResolvedValue({ ...warned(), secrets: [warned().secrets[0]] })
    deleteSecret.mockResolvedValue(undefined)
    const secret = { id: 'sec_1', path: 'old/a', kind: 'api_key' as const, current_version: 0, created_at: new Date().toISOString(), rotated_at: new Date().toISOString() }
    render(
      <QueryClientProvider client={client()}>
        <Detail secret={secret} usedBy={[]} />
      </QueryClientProvider>,
    )
    fireEvent.click(screen.getByRole('button', { name: 'Delete secret' }))
    const warnings = await screen.findByTestId('delete-warnings')
    expect(warnings.textContent).toContain('builder')
    const go = screen.getByRole('button', { name: 'Move to Trash with passkey' }) as HTMLButtonElement
    expect(go.disabled).toBe(true)
    fireEvent.click(screen.getByRole('checkbox'))
    expect(go.disabled).toBe(false)
    expect(previewDeleteSecrets).toHaveBeenCalledWith({ paths: ['old/a'], prefixes: [] })
  })

  it('single: a failed preview is shown and the delete needs the tick or a retry', async () => {
    previewDeleteSecrets.mockRejectedValueOnce(new Error('nope'))
    const secret = { id: 'sec_1', path: 'old/a', kind: 'api_key' as const, current_version: 0, created_at: new Date().toISOString(), rotated_at: new Date().toISOString() }
    render(
      <QueryClientProvider client={client()}>
        <Detail secret={secret} usedBy={[]} />
      </QueryClientProvider>,
    )
    fireEvent.click(screen.getByRole('button', { name: 'Delete secret' }))
    const err = await screen.findByTestId('delete-preview-error')
    expect(err.textContent).toContain('nope')
    const go = screen.getByRole('button', { name: 'Move to Trash with passkey' }) as HTMLButtonElement
    expect(go.disabled).toBe(true)
    fireEvent.click(screen.getByRole('checkbox'))
    expect(go.disabled).toBe(false)
    fireEvent.click(screen.getByRole('checkbox'))
    expect(go.disabled).toBe(true)
    // A retry that loads clears the error and brings back the normal warnings.
    previewDeleteSecrets.mockResolvedValue({ ...warned(), secrets: [{ id: 'sec_1', path: 'old/a', profiles: [], warnings: [] }] })
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    await screen.findByTestId('delete-warnings')
    expect(screen.queryByTestId('delete-preview-error')).toBeNull()
    expect((screen.getByRole('button', { name: 'Move to Trash with passkey' }) as HTMLButtonElement).disabled).toBe(false)
  })

  it('labels a reference that is only historical as earlier, not as current', () => {
    const secret = { id: 'sec_1', path: 'old/a', kind: 'api_key' as const, current_version: 0, created_at: new Date().toISOString(), rotated_at: new Date().toISOString() }
    const use = { id: 'sec_1', path: 'old/a', uses_90d: 0, referenced_by: [], earlier_references: ['service gone'], idle: false }
    render(
      <QueryClientProvider client={client()}>
        <Detail secret={secret} usedBy={[]} use={use} />
      </QueryClientProvider>,
    )
    expect(screen.getByTestId('secret-earlier-reference').textContent).toContain('service gone')
    expect(screen.queryByTestId('secret-used-by-service')).toBeNull()
    expect(screen.getByText('No service references this secret.')).toBeTruthy()
  })
})
