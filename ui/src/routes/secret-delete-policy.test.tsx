import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, describe, expect, it, vi } from 'vitest'

const previewDeleteSecrets = vi.fn()
const applyDeleteSecrets = vi.fn()
vi.mock('./api', async (orig) => ({
  ...(await orig<typeof import('./api')>()),
  api: { previewDeleteSecrets: (...a: unknown[]) => previewDeleteSecrets(...a), applyDeleteSecrets: (...a: unknown[]) => applyDeleteSecrets(...a) },
}))
import type { SecretBulkDeleteResult } from './api'
import { DeleteSecrets } from './secret-delete'

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

// A delete that edits the policy: one literal entry per list, a shared set, a folder entry left covering nothing.
const plan = (over: Partial<SecretBulkDeleteResult> = {}): SecretBulkDeleteResult => ({
  dry_run: true,
  ok: true,
  secrets: [{ id: 'sec_1', path: 'team/app/one' }],
  problems: [],
  policy_sha256: 'a'.repeat(64),
  policy_version: 8,
  plan_digest: 'd'.repeat(64),
  policy_edits: [
    { list: 'use.operator_paths', entry: 'team/app/one', tier: 'immediate', profile: 'builder', paths: ['team/app/one'] },
    { list: 'create.paths', entry: 'team/app/one', tier: 'auto', profile: 'builder', paths: ['team/app/one'] },
    { list: 'operator_paths', entry: 'team/app/one', tier: 'immediate', set: 'shared', profiles: ['builder', 'reviewer'], paths: ['team/app/one'] },
  ],
  empty_entries: [{ list: 'use.operator_paths', entry: 'team/app/*', tier: 'immediate', profile: 'builder', paths: ['team/app/one'] }],
  kept_entries: [{ list: 'use.approve_operator_paths', entry: 'team/app/one', tier: 'approve', profile: 'builder', paths: ['team/app/one'] }],
  activate_cleared: ['profile builder create'],
  drops_comments: true,
  notes: ['The policy is re-written as a whole, so the comments in the stored YAML are dropped.'],
  ...over,
})

const mount = () =>
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { mutations: { retry: false } } })}>
      <DeleteSecrets secrets={[{ path: 'team/app/one' }]} onDone={() => {}} />
    </QueryClientProvider>,
  )
const previewIt = async () => {
  fireEvent.click(screen.getByLabelText('team/app/one', { exact: true }))
  fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
  await screen.findByTestId('delete-policy')
}

describe('delete: the policy side of the plan', () => {
  it('lists the entries that go with the secret, the shared set with its profiles, the kept entries and the comments note', async () => {
    previewDeleteSecrets.mockResolvedValue(plan())
    mount()
    await previewIt()
    const entries = screen.getAllByTestId('delete-policy-entry').map((e) => e.textContent ?? '')
    expect(entries).toHaveLength(3)
    expect(entries.join('\n')).toContain('set shared (used by builder, reviewer)')
    expect(screen.getByTestId('delete-policy-edits').textContent).toContain('policy version 7 → 8')
    expect(screen.getByTestId('delete-activate-cleared').textContent).toContain('profile builder create')
    expect(screen.getByTestId('delete-kept').textContent).toContain('use.approve_operator_paths')
    expect(screen.getByTestId('delete-policy-notes').textContent).toContain('comments')
  })

  it('sends the preview digest and the policy ETag with the apply, and only the folder entries that were ticked', async () => {
    previewDeleteSecrets.mockResolvedValue(plan())
    applyDeleteSecrets.mockResolvedValue(plan({ dry_run: false }))
    mount()
    await previewIt()
    // A folder entry is never removed unless ticked.
    const tick = screen.getByTestId('delete-empty-entry') as HTMLInputElement
    expect(tick.checked).toBe(false)
    fireEvent.click(tick)
    await waitFor(() => expect((screen.getByTestId('delete-apply') as HTMLButtonElement).disabled).toBe(false))
    fireEvent.click(screen.getByTestId('delete-apply'))
    await screen.findByTestId('delete-done')
    expect(applyDeleteSecrets).toHaveBeenCalledTimes(1)
    const [ids, sent, choices] = applyDeleteSecrets.mock.calls[0]
    expect(ids).toEqual(['sec_1'])
    expect(sent).toMatchObject({ plan_digest: 'd'.repeat(64), policy_sha256: 'a'.repeat(64) })
    expect(choices).toEqual({ keepCreate: false, clearEmpty: [{ list: 'use.operator_paths', entry: 'team/app/*', profile: 'builder' }] })
    expect(screen.getByTestId('delete-done').textContent).toContain('policy is now version 8')
  })

  it('applies with nothing ticked by default', async () => {
    previewDeleteSecrets.mockResolvedValue(plan())
    applyDeleteSecrets.mockResolvedValue(plan({ dry_run: false }))
    mount()
    await previewIt()
    fireEvent.click(screen.getByTestId('delete-apply'))
    await waitFor(() => expect(applyDeleteSecrets).toHaveBeenCalled())
    expect(applyDeleteSecrets.mock.calls[0][2]).toEqual({ keepCreate: false, clearEmpty: [] })
  })

  it('Keep the create entries asks for a new preview and is sent along', async () => {
    previewDeleteSecrets.mockResolvedValue(plan())
    mount()
    await previewIt()
    previewDeleteSecrets.mockResolvedValue(plan({ policy_edits: plan().policy_edits!.filter((e) => e.list !== 'create.paths'), activate_cleared: [] }))
    fireEvent.click(screen.getByTestId('delete-keep-create'))
    expect(screen.queryByTestId('delete-policy')).toBeNull() // the preview is withdrawn
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
    await screen.findByTestId('delete-policy')
    expect(previewDeleteSecrets).toHaveBeenLastCalledWith({ paths: ['team/app/one'], prefixes: [] }, { keepCreate: true })
    expect(screen.getAllByTestId('delete-policy-entry')).toHaveLength(2)
    expect((screen.getByTestId('delete-keep-create') as HTMLInputElement).checked).toBe(true)
  })

  it('a tick previews again with the ticked entry, shows that plan, and Delete waits for it', async () => {
    // Nothing literal goes: only the ticked folder entry changes the policy, so only the second plan has a version and the note.
    const bare = plan({ policy_edits: [], activate_cleared: [], policy_version: undefined, drops_comments: false, notes: [] })
    const ticked = plan({ policy_edits: [], activate_cleared: ['profile builder create'], policy_version: 9, empty_entries: [{ ...plan().empty_entries![0], selected: true }] })
    previewDeleteSecrets.mockResolvedValueOnce(bare)
    mount()
    await previewIt()
    expect(screen.queryByTestId('delete-policy-version')).toBeNull()
    expect(screen.queryByTestId('delete-policy-notes')).toBeNull()
    let release: (p: SecretBulkDeleteResult) => void = () => {}
    previewDeleteSecrets.mockReturnValueOnce(new Promise<SecretBulkDeleteResult>((r) => (release = r)))
    fireEvent.click(screen.getByTestId('delete-empty-entry'))
    await waitFor(() => expect(previewDeleteSecrets).toHaveBeenCalledTimes(2))
    expect(previewDeleteSecrets.mock.calls[1]).toEqual([{ paths: ['team/app/one'], prefixes: [] }, { clearEmpty: [{ list: 'use.operator_paths', entry: 'team/app/*', profile: 'builder' }] }])
    expect((screen.getByTestId('delete-apply') as HTMLButtonElement).disabled).toBe(true)
    release(ticked)
    await screen.findByTestId('delete-policy-version')
    expect(screen.getByTestId('delete-policy-version').textContent).toContain('version 9')
    expect(screen.getByTestId('delete-activate-cleared').textContent).toContain('profile builder create')
    expect(screen.getByTestId('delete-policy-notes').textContent).toContain('comments')
    expect((screen.getByTestId('delete-empty-entry') as HTMLInputElement).checked).toBe(true)
    await waitFor(() => expect((screen.getByTestId('delete-apply') as HTMLButtonElement).disabled).toBe(false))
    // Unticking previews again without the entry.
    previewDeleteSecrets.mockResolvedValueOnce(bare)
    fireEvent.click(screen.getByTestId('delete-empty-entry'))
    await waitFor(() => expect(previewDeleteSecrets).toHaveBeenCalledTimes(3))
    expect(previewDeleteSecrets.mock.calls[2]).toEqual([{ paths: ['team/app/one'], prefixes: [] }])
    await waitFor(() => expect(screen.queryByTestId('delete-policy-version')).toBeNull())
  })

  it('shows nothing extra when the policy does not change', async () => {
    previewDeleteSecrets.mockResolvedValue({ dry_run: true, ok: true, secrets: [{ id: 'sec_1', path: 'team/app/one' }], problems: [], policy_sha256: 'a'.repeat(64), plan_digest: 'd'.repeat(64), policy_edits: [], empty_entries: [], kept_entries: [], notes: [] })
    mount()
    fireEvent.click(screen.getByLabelText('team/app/one', { exact: true }))
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
    await screen.findByTestId('delete-plan')
    expect(screen.queryByTestId('delete-policy')).toBeNull()
  })
})
