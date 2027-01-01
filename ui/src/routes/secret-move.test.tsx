import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, describe, expect, it, vi } from 'vitest'

const previewMoveSecrets = vi.fn()
const applyMoveSecrets = vi.fn()
vi.mock('./api', async (orig) => ({
  ...(await orig<typeof import('./api')>()),
  api: { previewMoveSecrets: (...a: unknown[]) => previewMoveSecrets(...a), applyMoveSecrets: (...a: unknown[]) => applyMoveSecrets(...a) },
}))
import type { SecretMoveResult } from './api'
import { MoveSecrets } from './secret-move'

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

const plan = (over: Partial<SecretMoveResult> = {}): SecretMoveResult => ({
  dry_run: true,
  ok: true,
  moves: [{ secret_id: 'sec_1', from: 'shared/prod/dns/A', to: 'shared/dns/A', kind: 'api_key', versions: 2, resealed: 2 }],
  problems: [],
  collisions: [],
  policy_sha256: 'e'.repeat(64),
  policy_version: 9,
  plan_digest: 'digest-1',
  grace_days: 7,
  alias_expires_at: '2026-12-21T12:00:00Z',
  changes: [],
  diff_text: '',
  policy_edits: [{ where: 'profile hermes secrets.use.operator_paths', old: 'shared/prod/dns/*', new: ['shared/dns/*'] }],
  warnings: [],
  access_unchanged: true,
  profiles_checked: ['hermes'],
  ...over,
})

const mount = (initial = '') => {
  const onDone = vi.fn()
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { mutations: { retry: false } } })}>
      <MoveSecrets initial={initial} onDone={onDone} />
    </QueryClientProvider>,
  )
  return { onDone }
}
const type = (v: string) => fireEvent.change(screen.getByRole('textbox', { name: 'Moves' }), { target: { value: v } })

describe('MoveSecrets', () => {
  it('previews, shows the plan and the no-access-change proof, then applies once with the preview it showed', async () => {
    previewMoveSecrets.mockResolvedValue(plan())
    applyMoveSecrets.mockResolvedValue(plan({ dry_run: false, policy_version: 9 }))
    mount()
    expect((screen.getByRole('button', { name: 'Preview' }) as HTMLButtonElement).disabled).toBe(true)
    expect((screen.getByTestId('move-apply') as HTMLButtonElement).disabled).toBe(true) // nothing to apply before a preview
    type('shared/prod/dns/A shared/dns/A')
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
    await screen.findByTestId('move-plan')
    expect(previewMoveSecrets).toHaveBeenCalledWith([{ from: 'shared/prod/dns/A', to: 'shared/dns/A' }], undefined)
    expect(screen.getByText('shared/prod/dns/A')).toBeTruthy()
    expect(screen.getByText('shared/dns/A')).toBeTruthy()
    expect(screen.getByTestId('move-proof').textContent).toContain('access unchanged')
    expect(screen.getByText(/2 re-sealed/)).toBeTruthy()

    fireEvent.click(screen.getByTestId('move-apply'))
    await screen.findByTestId('move-done')
    expect(applyMoveSecrets).toHaveBeenCalledTimes(1) // one call: the one passkey ceremony lives inside it
    expect(applyMoveSecrets.mock.calls[0][0]).toEqual([{ from: 'shared/prod/dns/A', to: 'shared/dns/A' }])
    expect(applyMoveSecrets.mock.calls[0][2].plan_digest).toBe('digest-1')
    expect(screen.getByTestId('move-done').textContent).toContain('keep working for 7 days')
  })

  it('a plan with problems lists them and offers no apply', async () => {
    previewMoveSecrets.mockResolvedValue(
      plan({ ok: false, plan_digest: undefined, problems: [{ from: 'a/b/c', to: 'd/e/f', code: 'exists', detail: 'a secret already exists at the new path' }] }),
    )
    mount('a/b/c d/e/f')
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
    const p = await screen.findByTestId('move-problems')
    expect(p.textContent).toContain('exists')
    expect(p.textContent).toContain('a/b/c')
    expect((screen.getByTestId('move-apply') as HTMLButtonElement).disabled).toBe(true)
    expect(screen.queryByTestId('move-proof')).toBeNull()
  })

  it('editing the input after a preview withdraws it: what is applied is what was shown', async () => {
    previewMoveSecrets.mockResolvedValue(plan())
    mount('shared/prod/dns/A shared/dns/A')
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
    await screen.findByTestId('move-plan')
    expect((screen.getByTestId('move-apply') as HTMLButtonElement).disabled).toBe(false)
    type('shared/prod/dns/A shared/dns/B')
    await waitFor(() => expect(screen.queryByTestId('move-plan')).toBeNull())
    expect((screen.getByTestId('move-apply') as HTMLButtonElement).disabled).toBe(true)
  })

  it('refuses to preview unparsable lines and an out-of-range grace period', () => {
    mount()
    type('shared/prod/dns/A shared/dns/A\nnonsense')
    expect(screen.getByRole('alert').textContent).toContain('Line 2')
    expect((screen.getByRole('button', { name: 'Preview' }) as HTMLButtonElement).disabled).toBe(true)
    type('shared/prod/dns/A shared/dns/A')
    expect((screen.getByRole('button', { name: 'Preview' }) as HTMLButtonElement).disabled).toBe(false)
    fireEvent.change(screen.getByRole('spinbutton'), { target: { value: '91' } })
    expect((screen.getByRole('button', { name: 'Preview' }) as HTMLButtonElement).disabled).toBe(true)
    expect(previewMoveSecrets).not.toHaveBeenCalled()
  })

  it('picks with clicks: tick secrets, choose a folder, the preview gets the generated pairs', async () => {
    previewMoveSecrets.mockResolvedValue(plan())
    const onDone = vi.fn()
    const secrets = [{ path: 'github/pat-acme' }, { path: 'github/pat-staging' }, { path: 'apps/x' }, { path: 'agent/y', origin: 'agent' as const }]
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MoveSecrets secrets={secrets} onDone={onDone} />
      </QueryClientProvider>,
    )
    expect(screen.queryByLabelText('agent/y')).toBeNull() // agent-written secrets are not offered
    expect((screen.getByRole('button', { name: 'Preview' }) as HTMLButtonElement).disabled).toBe(true)
    fireEvent.click(screen.getByLabelText('All in github'))
    expect(screen.getByTestId('move-selected').textContent).toContain('2 secrets')
    fireEvent.change(screen.getByLabelText('Destination folder'), { target: { value: 'apps' } })
    expect(screen.getByTestId('move-pairs').textContent).toContain('github/pat-acme → apps/pat-acme')
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
    await screen.findByTestId('move-plan')
    expect(previewMoveSecrets).toHaveBeenCalledWith(
      [{ from: 'github/pat-acme', to: 'apps/pat-acme' }, { from: 'github/pat-staging', to: 'apps/pat-staging' }],
      undefined,
    )
  })

  it('moving one secret offers a new name and a new folder; the typed form is still one click away', () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MoveSecrets initial="github/pat-acme " secrets={[{ path: 'github/pat-acme' }]} onDone={vi.fn()} />
      </QueryClientProvider>,
    )
    expect((screen.getByLabelText('github/pat-acme') as HTMLInputElement).checked).toBe(true) // preselected from the secret panel
    fireEvent.change(screen.getByLabelText('Destination folder'), { target: { value: '\u0000new' } })
    fireEvent.change(screen.getByLabelText('New folder path'), { target: { value: 'apps/github' } })
    fireEvent.change(screen.getByLabelText('New name'), { target: { value: 'acme' } })
    expect(screen.getByTestId('move-pairs').textContent).toContain('github/pat-acme → apps/github/acme')
    fireEvent.click(screen.getByTestId('move-mode'))
    expect((screen.getByRole('textbox', { name: 'Moves' }) as HTMLTextAreaElement).value).toBe('github/pat-acme apps/github/acme')
  })

  it('shows a refused apply (for example a stale plan) and stays on the form', async () => {
    previewMoveSecrets.mockResolvedValue(plan())
    const { ApiError } = await import('./api')
    applyMoveSecrets.mockRejectedValue(new ApiError(409, 'conflict', 'the plan is stale: the secrets, the policy or the request changed since the preview; preview again'))
    mount('shared/prod/dns/A shared/dns/A')
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
    await screen.findByTestId('move-plan')
    fireEvent.click(screen.getByTestId('move-apply'))
    await screen.findByText(/plan is stale/)
    expect(screen.queryByTestId('move-done')).toBeNull()
  })

  it('shows a warning that the new place is a folder an agent writes in, in the preview and after the move', async () => {
    const w = { kind: 'agent_writable' as const, scope: 'secret' as const, secret: 'team/builds/A', summary: 'team/builds/A is in a folder where an agent can write new versions' }
    previewMoveSecrets.mockResolvedValue(plan({ warnings: [w] }))
    applyMoveSecrets.mockResolvedValue(plan({ dry_run: false, warnings: [w] }))
    mount()
    type('shared/prod/dns/A team/builds/A')
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
    await screen.findByTestId('move-plan')
    expect(screen.getByTestId('move-plan').textContent).toContain('where an agent can write new versions')
    fireEvent.click(screen.getByTestId('move-apply'))
    await screen.findByTestId('move-done')
    expect(screen.getByTestId('move-done-warnings').textContent).toContain('where an agent can write new versions')
  })
})
