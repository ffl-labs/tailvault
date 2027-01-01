// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

// The delete dialogs: Move to Trash is the default, Destroy now is an explicit second choice that previews again,
// and a server without a Trash offers only a permanent delete.
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, describe, expect, it, vi } from 'vitest'

const previewDeleteSecrets = vi.fn()
const applyDeleteSecrets = vi.fn()
vi.mock('./api', async (orig) => ({
  ...(await orig<typeof import('./api')>()),
  api: { previewDeleteSecrets: (...a: unknown[]) => previewDeleteSecrets(...a), applyDeleteSecrets: (...a: unknown[]) => applyDeleteSecrets(...a) },
}))
vi.mock('./access-view', () => ({ WhoCanUse: () => <p>who</p> }))
import type { SecretBulkDeleteResult } from './api'
import { DeleteSecrets } from './secret-delete'
import { Detail } from './secrets'
import { retentionText } from './secret-delete-mode'

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

const plan = (over: Partial<SecretBulkDeleteResult> = {}): SecretBulkDeleteResult => ({
  dry_run: true,
  ok: true,
  secrets: [{ id: 'sec_1', path: 'shared/old/example-secret' }],
  problems: [],
  plan_digest: 'digest-trash',
  trash: true,
  retention_hours: 168,
  ...over,
})
const wrap = (ui: React.ReactNode) => render(<QueryClientProvider client={new QueryClient({ defaultOptions: { mutations: { retry: false } } })}>{ui}</QueryClientProvider>)
const secret = { id: 'sec_1', path: 'shared/old/example-secret', kind: 'api_key' as const, current_version: 0, created_at: new Date().toISOString(), rotated_at: new Date().toISOString() }

describe('retentionText', () => {
  it('says days from two days up and hours below', () => {
    expect(retentionText(168)).toBe('7 days')
    expect(retentionText(48)).toBe('2 days')
    expect(retentionText(47)).toBe('47 hours')
    expect(retentionText(1)).toBe('1 hour')
  })
})

describe('single delete: Trash or Destroy now', () => {
  it('defaults to Move to Trash with the retention copy, and no irreversible wording', async () => {
    previewDeleteSecrets.mockResolvedValue(plan())
    wrap(<Detail secret={secret} usedBy={[]} />)
    fireEvent.click(screen.getByRole('button', { name: 'Delete secret' }))
    await waitFor(() => expect(screen.getByTestId('delete-trash-note').textContent).toContain('Moves to Trash and is destroyed after 7 days; restore it any time until then'))
    expect((screen.getByRole('radio', { name: /Move to Trash/ }) as HTMLInputElement).checked).toBe(true)
    expect(screen.getByTestId('delete-destroy-note').textContent).toContain('Use this if the value leaked: the Trash keeps the value in the database and in new backups until it is destroyed.')
    expect(screen.getByRole('alertdialog').textContent).not.toContain('cannot be undone')
    expect(previewDeleteSecrets).toHaveBeenCalledWith({ paths: ['shared/old/example-secret'], prefixes: [] })
  })

  it('says hours when the retention is under 48 hours', async () => {
    previewDeleteSecrets.mockResolvedValue(plan({ retention_hours: 36 }))
    wrap(<Detail secret={secret} usedBy={[]} />)
    fireEvent.click(screen.getByRole('button', { name: 'Delete secret' }))
    await waitFor(() => expect(screen.getByTestId('delete-trash-note').textContent).toContain('destroyed after 36 hours'))
  })

  it('Destroy now previews again with destroy:true and applies with the new plan digest', async () => {
    previewDeleteSecrets.mockImplementation(async (_sel, c?: { destroy?: boolean }) => (c?.destroy ? plan({ trash: false, plan_digest: 'digest-destroy' }) : plan()))
    applyDeleteSecrets.mockResolvedValue(plan({ dry_run: false }))
    wrap(<Detail secret={secret} usedBy={[]} />)
    fireEvent.click(screen.getByRole('button', { name: 'Delete secret' }))
    await screen.findByTestId('delete-trash-note')
    fireEvent.click(screen.getByRole('radio', { name: /Destroy now/ }))
    await waitFor(() => expect(previewDeleteSecrets).toHaveBeenCalledWith({ paths: ['shared/old/example-secret'], prefixes: [] }, { destroy: true }))
    const go = await screen.findByRole('button', { name: 'Destroy now with passkey' })
    await waitFor(() => expect((go as HTMLButtonElement).disabled).toBe(false))
    // A destroy preview on a Trash server still offers both choices.
    expect(screen.getByRole('radio', { name: /Move to Trash/ })).toBeTruthy()
    fireEvent.click(go)
    await waitFor(() => expect(applyDeleteSecrets).toHaveBeenCalledWith(['sec_1'], expect.objectContaining({ plan_digest: 'digest-destroy' }), { keepCreate: false, clearEmpty: [], destroy: true }))
  })

  it('offers only Delete permanently when the server keeps no Trash', async () => {
    previewDeleteSecrets.mockResolvedValue(plan({ trash: false, retention_hours: 0 }))
    wrap(<Detail secret={secret} usedBy={[]} />)
    fireEvent.click(screen.getByRole('button', { name: 'Delete secret' }))
    const note = await screen.findByTestId('delete-permanent')
    expect(note.textContent).toContain('Deleting cannot be undone')
    expect(screen.queryByRole('radio')).toBeNull()
    expect(screen.queryByText('Destroy now')).toBeNull()
    expect(screen.getByRole('button', { name: 'Delete permanently with passkey' })).toBeTruthy()
  })
})

describe('bulk delete: Trash or Destroy now', () => {
  const type = (v: string) => fireEvent.change(screen.getByRole('textbox', { name: 'Secrets' }), { target: { value: v } })

  it('previews, moves to the Trash by default, and reports it', async () => {
    previewDeleteSecrets.mockResolvedValue(plan())
    applyDeleteSecrets.mockResolvedValue(plan({ dry_run: false }))
    wrap(<DeleteSecrets onDone={() => {}} />)
    type('shared/old/example-secret')
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
    await screen.findByTestId('delete-plan')
    expect(screen.getByTestId('delete-trash-note').textContent).toContain('destroyed after 7 days')
    fireEvent.click(screen.getByRole('button', { name: 'Move 1 secret to Trash with one passkey' }))
    await screen.findByTestId('delete-done')
    expect(applyDeleteSecrets).toHaveBeenCalledWith(['sec_1'], expect.anything(), { keepCreate: false, clearEmpty: [] })
    expect(screen.getByTestId('delete-done').textContent).toContain('Moved 1 secret to the Trash')
  })

  it('switching to Destroy now withdraws the plan; the new preview carries destroy:true and its own digest', async () => {
    previewDeleteSecrets.mockImplementation(async (_sel, c?: { destroy?: boolean }) => (c?.destroy ? plan({ trash: false, plan_digest: 'digest-destroy' }) : plan()))
    applyDeleteSecrets.mockResolvedValue(plan({ dry_run: false, trash: false }))
    wrap(<DeleteSecrets onDone={() => {}} />)
    type('shared/old/example-secret')
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
    await screen.findByTestId('delete-plan')
    fireEvent.click(screen.getByRole('radio', { name: /Destroy now/ }))
    await waitFor(() => expect(screen.queryByTestId('delete-plan')).toBeNull())
    expect((screen.getByTestId('delete-apply') as HTMLButtonElement).disabled).toBe(true)
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
    await screen.findByTestId('delete-plan')
    expect(previewDeleteSecrets).toHaveBeenLastCalledWith({ paths: ['shared/old/example-secret'], prefixes: [] }, { destroy: true })
    fireEvent.click(screen.getByRole('button', { name: 'Destroy 1 secret now with one passkey' }))
    await screen.findByTestId('delete-done')
    expect(applyDeleteSecrets).toHaveBeenCalledWith(['sec_1'], expect.objectContaining({ plan_digest: 'digest-destroy' }), { keepCreate: false, clearEmpty: [], destroy: true })
    expect(screen.getByTestId('delete-done').textContent).toContain('Deleted 1 secret')
  })

  it('shows only Delete permanently when the server keeps no Trash', async () => {
    previewDeleteSecrets.mockResolvedValue(plan({ trash: false, retention_hours: 0 }))
    wrap(<DeleteSecrets onDone={() => {}} />)
    type('shared/old/example-secret')
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
    await screen.findByTestId('delete-permanent')
    expect(screen.queryByRole('radio')).toBeNull()
    expect(screen.getByRole('button', { name: 'Delete 1 secret permanently with one passkey' })).toBeTruthy()
  })
})
