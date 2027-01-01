// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, describe, expect, it, vi } from 'vitest'

const deleteSecret = vi.fn()
const applyDeleteSecrets = vi.fn()
const previewDeleteSecrets = vi.fn().mockResolvedValue({ dry_run: true, ok: true, secrets: [], problems: [] })
vi.mock('./api', async (orig) => ({
  ...(await orig<typeof import('./api')>()),
  api: { deleteSecret: (...a: unknown[]) => deleteSecret(...a), applyDeleteSecrets: (...a: unknown[]) => applyDeleteSecrets(...a), previewDeleteSecrets: (...a: unknown[]) => previewDeleteSecrets(...a) },
}))
vi.mock('./access-view', () => ({ WhoCanUse: () => <p>who</p> }))
import { Detail } from './secrets'

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

const secret = { id: 'sec_1', path: 'shared/old/example-secret', kind: 'api_key' as const, current_version: 0, created_at: new Date().toISOString(), rotated_at: new Date().toISOString() }
const mount = () =>
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { mutations: { retry: false } } })}>
      <Detail secret={secret} usedBy={[]} />
    </QueryClientProvider>,
  )

describe('single secret delete', () => {
  it('asks first, naming the path and that it is gone for every agent, and calls the API only on confirm', async () => {
    applyDeleteSecrets.mockResolvedValue({ dry_run: false, ok: true, secrets: [{ id: 'sec_1', path: 'shared/old/example-secret' }], problems: [] })
    mount()
    fireEvent.click(screen.getByRole('button', { name: 'Delete secret' }))
    expect(applyDeleteSecrets).not.toHaveBeenCalled()
    const dlg = screen.getByRole('alertdialog')
    expect(dlg.textContent).toContain('shared/old/example-secret')
    expect(dlg.textContent).toContain('gone for every agent')
    // The delete waits for the server's preview (warnings) before it can be pressed.
    await waitFor(() => expect((screen.getByRole('button', { name: 'Move to Trash with passkey' }) as HTMLButtonElement).disabled).toBe(false))
    fireEvent.click(screen.getByRole('button', { name: 'Move to Trash with passkey' }))
    await waitFor(() => expect(applyDeleteSecrets).toHaveBeenCalledWith(['sec_1'], expect.anything(), { keepCreate: false, clearEmpty: [] }))
  })

  it('Cancel closes the confirm without deleting and restores the button', async () => {
    mount()
    fireEvent.click(screen.getByRole('button', { name: 'Delete secret' }))
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Cancel' })) // focus moves into the confirm
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(screen.queryByRole('alertdialog')).toBeNull()
    expect(screen.getByRole('button', { name: 'Delete secret' })).toBeTruthy()
    await new Promise((r) => setTimeout(r, 20)) // a mutation started by Cancel would have run by now
    expect(applyDeleteSecrets).not.toHaveBeenCalled()
  })

  it('a tick on a folder entry previews again with it, and Delete waits for that plan', async () => {
    const entry = { list: 'use.operator_paths', entry: 'shared/old/*', tier: 'immediate', profile: 'builder', paths: ['shared/old/example-secret'] }
    const base = { dry_run: true, ok: true, secrets: [{ id: 'sec_1', path: 'shared/old/example-secret' }], problems: [], policy_sha256: 'a'.repeat(64), plan_digest: 'd'.repeat(64), policy_edits: [], kept_entries: [] }
    previewDeleteSecrets.mockResolvedValueOnce({ ...base, empty_entries: [entry], activate_cleared: [], notes: [] })
    applyDeleteSecrets.mockResolvedValue({ dry_run: false, ok: true, secrets: [{ id: 'sec_1', path: 'shared/old/example-secret' }], problems: [] })
    mount()
    fireEvent.click(screen.getByRole('button', { name: 'Delete secret' }))
    const tick = (await screen.findByTestId('delete-empty-entry')) as HTMLInputElement
    let release: (v: unknown) => void = () => {}
    previewDeleteSecrets.mockReturnValueOnce(new Promise((r) => (release = r)))
    fireEvent.click(tick)
    await waitFor(() => expect(previewDeleteSecrets).toHaveBeenCalledTimes(2))
    expect(previewDeleteSecrets.mock.calls[1]).toEqual([{ paths: ['shared/old/example-secret'], prefixes: [] }, { clearEmpty: [{ list: 'use.operator_paths', entry: 'shared/old/*', profile: 'builder' }] }])
    expect((screen.getByRole('button', { name: 'Move to Trash with passkey' }) as HTMLButtonElement).disabled).toBe(true)
    release({ ...base, policy_version: 9, empty_entries: [{ ...entry, selected: true }], activate_cleared: ['profile builder create'], drops_comments: true, notes: ['The policy is re-written as a whole, so the comments in the stored YAML are dropped.'] })
    await screen.findByTestId('delete-policy-version')
    expect(screen.getByTestId('delete-policy-version').textContent).toContain('version 9')
    expect(screen.getByTestId('delete-policy-notes').textContent).toContain('comments')
    expect(screen.getByTestId('delete-activate-cleared').textContent).toContain('profile builder create')
    await waitFor(() => expect((screen.getByRole('button', { name: 'Move to Trash with passkey' }) as HTMLButtonElement).disabled).toBe(false))
    fireEvent.click(screen.getByRole('button', { name: 'Move to Trash with passkey' }))
    await waitFor(() => expect(applyDeleteSecrets).toHaveBeenCalledWith(['sec_1'], expect.objectContaining({ policy_version: 9 }), { keepCreate: false, clearEmpty: [{ list: 'use.operator_paths', entry: 'shared/old/*', profile: 'builder' }] }))
  })

  it('no delete control says Remove', () => {
    mount()
    for (const b of screen.getAllByRole('button')) if (/delete/i.test(b.textContent ?? '')) expect(b.textContent).not.toMatch(/remove/i)
  })
})
