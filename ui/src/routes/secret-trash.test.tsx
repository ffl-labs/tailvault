// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({
  trash: vi.fn(),
  previewRestoreTrash: vi.fn(),
  applyRestoreTrash: vi.fn(),
  previewDestroyTrash: vi.fn(),
  applyDestroyTrash: vi.fn(),
}))
vi.mock('./api', async (orig) => ({ ...(await orig<typeof import('./api')>()), api: h }))
// The screen links back to Secrets; a plain anchor is enough here.
vi.mock('@tanstack/react-router', () => ({ Link: ({ to, children, ...r }: { to: string; children: React.ReactNode }) => <a href={to} {...r}>{children}</a> }))
import type { TrashItem, TrashList, TrashRestoreResult } from './api'
import { TrashScreen, lifeText, spanText } from './secret-trash'

const HOUR = 3_600_000
const item = (id: string, path: string, over: Partial<TrashItem> = {}): TrashItem => ({
  id, path, kind: 'api_key', origin: 'operator', created_at: new Date(Date.now() - 10 * 24 * HOUR).toISOString(),
  deleted_at: new Date(Date.now() - 2 * 24 * HOUR).toISOString(), deleted_by: 'operator@example', expires_at: new Date(Date.now() + 5 * 24 * HOUR).toISOString(),
  versions: 3, current_version: 3, removed_entries: [], ...over,
})
const list = (over: Partial<TrashList> = {}): TrashList => ({ enabled: true, retention_hours: 168, items: [item('sec_1', 'shared/example-secret'), item('sec_2', 'shared/other-secret')], ...over })
const restorePlan = (over: Partial<TrashRestoreResult> = {}): TrashRestoreResult => ({
  dry_run: true, ok: true, plan_digest: 'd'.repeat(64), notes: [], problems: [],
  secrets: [{ id: 'sec_1', path: 'shared/example-secret', kind: 'api_key', origin: 'operator', deleted_at: new Date().toISOString(), versions: 3, profiles: ['builder'], warnings: [], removed_entries: [] }],
  ...over,
})
const mount = () => render(<QueryClientProvider client={new QueryClient({ defaultOptions: { mutations: { retry: false } } })}><TrashScreen /></QueryClientProvider>)

beforeEach(() => {
  Object.values(h).forEach((f) => f.mockReset())
  h.trash.mockResolvedValue(list())
})
afterEach(cleanup)

describe('trash text', () => {
  it('rounds spans down to the largest whole unit', () => {
    expect(spanText(30_000)).toBe('under a minute')
    expect(spanText(5 * 60_000)).toBe('5 minutes')
    expect(spanText(3 * HOUR)).toBe('3 hours')
    expect(spanText(47 * HOUR)).toBe('47 hours')
    expect(spanText(5 * 24 * HOUR)).toBe('5 days')
    expect(spanText(5 * 24 * HOUR - 1000)).toBe('4 days')
    expect(spanText(5 * 24 * HOUR - 1000, true)).toBe('5 days')
  })
  it('says when it was deleted, by whom, and when it is destroyed', () => {
    const now = Date.now()
    expect(lifeText({ deleted_at: new Date(now - 2 * 24 * HOUR).toISOString(), deleted_by: 'operator@example', expires_at: new Date(now + 5 * 24 * HOUR).toISOString() }, now)).toBe('deleted 2 days ago by operator@example, destroyed automatically in 5 days')
  })
})

describe('TrashScreen', () => {
  it('lists the trashed secrets with age, time left and version count', async () => {
    mount()
    const rows = await screen.findAllByTestId('trash-row')
    expect(rows).toHaveLength(2)
    expect(rows[0].textContent).toContain('shared/example-secret')
    expect(rows[0].textContent).toContain('deleted 2 days ago by operator@example, destroyed automatically in 5 days')
    expect(rows[0].textContent).toContain('3 versions')
  })

  it('shows the empty state, and the off state when the server keeps no Trash', async () => {
    h.trash.mockResolvedValue(list({ items: [] }))
    mount()
    expect(await screen.findByText('The Trash is empty')).toBeTruthy()
    expect(screen.queryByTestId('trash-off')).toBeNull()
    cleanup()
    h.trash.mockResolvedValue(list({ enabled: false, retention_hours: 0, items: [] }))
    mount()
    expect((await screen.findByTestId('trash-off')).textContent).toBe('Trash is off on this server; deleted secrets are destroyed at once.')
  })

  it('restores: preview shows warnings, profiles and removed policy entries; one apply with the preview digest', async () => {
    const plan = restorePlan()
    plan.secrets[0].warnings = ['The secret is older than the last rotation window.']
    plan.secrets[0].removed_entries = [{ list: 'use.operator_paths', entry: 'shared/example-secret', tier: 'immediate', profile: 'builder' }]
    h.previewRestoreTrash.mockResolvedValue(plan)
    h.applyRestoreTrash.mockResolvedValue({ ...plan, dry_run: false, restored: ['shared/example-secret'] })
    mount()
    await screen.findAllByTestId('trash-row')
    fireEvent.click(screen.getByRole('button', { name: 'Restore shared/example-secret' }))
    const row = await screen.findByTestId('restore-row')
    expect(h.previewRestoreTrash).toHaveBeenCalledWith({ ids: ['sec_1'] })
    expect(within(row).getByTestId('restore-profiles').textContent).toContain('builder')
    expect(within(row).getByTestId('restore-warnings').textContent).toContain('older than the last rotation window')
    expect(within(row).getByTestId('restore-removed').textContent).toContain('not put back automatically; grant access again from the access page if needed')
    expect(within(row).getByTestId('restore-removed').textContent).toContain('profile builder use.operator_paths: shared/example-secret (immediate)')
    expect(screen.queryByRole('checkbox', { name: /grant/i })).toBeNull()
    expect(h.applyRestoreTrash).not.toHaveBeenCalled()
    fireEvent.click(screen.getByTestId('restore-apply'))
    await screen.findByTestId('restore-done')
    expect(h.applyRestoreTrash).toHaveBeenCalledWith(['sec_1'], expect.objectContaining({ plan_digest: 'd'.repeat(64) }))
    expect(screen.getByTestId('restore-done').textContent).toContain('shared/example-secret')
  })

  it('a conflict blocks the restore and names the path', async () => {
    h.previewRestoreTrash.mockResolvedValue(restorePlan({ ok: false, problems: [{ id: 'sec_1', path: 'shared/example-secret', code: 'conflict', detail: 'a secret already exists at this path' }] }))
    mount()
    await screen.findAllByTestId('trash-row')
    fireEvent.click(screen.getByRole('button', { name: 'Restore shared/example-secret' }))
    const problems = await screen.findByTestId('restore-problems')
    expect(problems.textContent).toContain('conflict')
    expect(problems.textContent).toContain('a secret already exists at this path')
    expect((screen.getByTestId('restore-apply') as HTMLButtonElement).disabled).toBe(true)
    expect(h.applyRestoreTrash).not.toHaveBeenCalled()
  })

  it('restores a ticked selection in one call', async () => {
    h.previewRestoreTrash.mockResolvedValue(restorePlan())
    mount()
    await screen.findAllByTestId('trash-row')
    expect((screen.getByTestId('trash-restore-selected') as HTMLButtonElement).disabled).toBe(true)
    fireEvent.click(screen.getByTestId('trash-all'))
    expect(screen.getByTestId('trash-selected').textContent).toContain('2 secrets selected')
    fireEvent.click(screen.getByTestId('trash-restore-selected'))
    await screen.findByTestId('restore-row')
    expect(h.previewRestoreTrash).toHaveBeenCalledWith({ ids: ['sec_1', 'sec_2'] })
  })

  it('Destroy now: the confirm says the value goes for good, lists what goes, then one apply', async () => {
    h.previewDestroyTrash.mockResolvedValue({ dry_run: true, ok: true, secrets: [item('sec_2', 'shared/other-secret')], problems: [] })
    h.applyDestroyTrash.mockResolvedValue({ dry_run: false, ok: true, secrets: [item('sec_2', 'shared/other-secret')], problems: [] })
    mount()
    await screen.findAllByTestId('trash-row')
    fireEvent.click(screen.getByRole('button', { name: 'Destroy shared/other-secret now' }))
    const dlg = await screen.findByTestId('trash-dialog')
    await within(dlg).findByTestId('destroy-row')
    expect(dlg.textContent).toContain('This removes the value for good.')
    expect(within(dlg).getByTestId('destroy-row').textContent).toContain('shared/other-secret')
    expect(h.previewDestroyTrash).toHaveBeenCalledWith({ ids: ['sec_2'] })
    expect(h.applyDestroyTrash).not.toHaveBeenCalled()
    fireEvent.click(within(dlg).getByTestId('destroy-apply'))
    await within(dlg).findByTestId('destroy-done')
    expect(h.applyDestroyTrash).toHaveBeenCalledWith(['sec_2'])
  })

  it('Cancel leaves the Trash alone', async () => {
    h.previewDestroyTrash.mockResolvedValue({ dry_run: true, ok: true, secrets: [item('sec_1', 'shared/example-secret')], problems: [] })
    mount()
    await screen.findAllByTestId('trash-row')
    fireEvent.click(screen.getByRole('button', { name: 'Destroy shared/example-secret now' }))
    const dlg = await screen.findByTestId('trash-dialog')
    await within(dlg).findByTestId('destroy-row')
    fireEvent.click(within(dlg).getByRole('button', { name: 'Cancel' }))
    await waitFor(() => expect(screen.queryByTestId('trash-dialog')).toBeNull())
    expect(h.applyDestroyTrash).not.toHaveBeenCalled()
  })
})
