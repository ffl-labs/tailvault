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
    expect(h.previewRestoreTrash).toHaveBeenCalledWith({ ids: ['sec_1'] }, [])
    expect(within(row).getByTestId('restore-profiles').textContent).toContain('builder')
    expect(within(row).getByTestId('restore-warnings').textContent).toContain('older than the last rotation window')
    expect(within(row).getByTestId('restore-removed').textContent).toContain('None is put back unless you tick it')
    expect(within(row).getByTestId('restore-removed').textContent).toContain('profile builder use.operator_paths: shared/example-secret (immediate)')
    expect(screen.queryByRole('checkbox', { name: /grant/i })).toBeNull()
    expect(h.applyRestoreTrash).not.toHaveBeenCalled()
    fireEvent.click(screen.getByTestId('restore-apply'))
    await screen.findByTestId('restore-done')
    expect(h.applyRestoreTrash).toHaveBeenCalledWith(['sec_1'], expect.objectContaining({ plan_digest: 'd'.repeat(64) }), { regrant: [], acknowledge: [] })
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
    expect(h.previewRestoreTrash).toHaveBeenCalledWith({ ids: ['sec_1', 'sec_2'] }, [])
  })

  it('Destroy now: the confirm says the value goes for good, lists what goes, then one apply', async () => {
    h.previewDestroyTrash.mockResolvedValue({ dry_run: true, ok: true, plan_digest: 'x'.repeat(64), secrets: [item('sec_2', 'shared/other-secret')], problems: [] })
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
    expect(h.applyDestroyTrash).toHaveBeenCalledWith(['sec_2'], expect.objectContaining({ plan_digest: 'x'.repeat(64) }))
  })

  it('Cancel leaves the Trash alone', async () => {
    h.previewDestroyTrash.mockResolvedValue({ dry_run: true, ok: true, plan_digest: 'x'.repeat(64), secrets: [item('sec_1', 'shared/example-secret')], problems: [] })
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

describe('restore with ticked policy entries', () => {
  const entry = { list: 'use.operator_paths', entry: 'shared/example-secret', tier: 'immediate', profile: 'builder' }
  const ref = { list: 'use.operator_paths', entry: 'shared/example-secret', profile: 'builder' }
  const withEntries = (over: Partial<TrashRestoreResult> = {}, entries: TrashRestoreResult['secrets'][0]['removed_entries'] = [entry]): TrashRestoreResult => {
    const p = restorePlan({ policy_sha256: 'e'.repeat(64), ...over })
    p.secrets[0].removed_entries = entries
    return p
  }
  const regrant = (over: Partial<NonNullable<TrashRestoreResult['regrant']>> = {}): NonNullable<TrashRestoreResult['regrant']> => ({
    selected: 1, policy_version: 8, diff_text: '+ profile builder use shared/example-secret', drops_comments: false, flags: [], confirm_required: false, profiles: ['builder'],
    reach: { newly_usable: [], total_newly_usable: 1, truncated: false, warn: false }, ...over,
  })
  const open = async () => {
    mount()
    await screen.findAllByTestId('trash-row')
    fireEvent.click(screen.getByRole('button', { name: 'Restore shared/example-secret' }))
    return screen.findByTestId('restore-row')
  }

  it('offers each removed entry unticked; ticking previews again and the apply carries the tick', async () => {
    h.previewRestoreTrash.mockImplementation(async (_sel: unknown, ticks: unknown[]) =>
      ticks.length ? withEntries({ plan_digest: 't'.repeat(64), regrant: regrant() }, [{ ...entry, selected: true }]) : withEntries())
    h.applyRestoreTrash.mockResolvedValue({ ...withEntries(), dry_run: false, restored: ['shared/example-secret'], regrant: regrant() })
    const row = await open()
    const box = within(row).getByRole('checkbox', { name: 'Put back shared/example-secret in profile builder' }) as HTMLInputElement
    expect(box.checked).toBe(false)
    expect(screen.queryByTestId('restore-regrant')).toBeNull()
    fireEvent.click(box)
    const section = await screen.findByTestId('restore-regrant')
    expect(section.textContent).toContain('The policy is saved as version 8 with 1 entry put back for builder')
    expect(h.previewRestoreTrash).toHaveBeenLastCalledWith({ ids: ['sec_1'] }, [ref])
    await waitFor(() => expect((screen.getByTestId('restore-apply') as HTMLButtonElement).disabled).toBe(false))
    fireEvent.click(screen.getByTestId('restore-apply'))
    await screen.findByTestId('restore-done')
    expect(h.applyRestoreTrash).toHaveBeenCalledWith(['sec_1'], expect.objectContaining({ plan_digest: 't'.repeat(64), policy_sha256: 'e'.repeat(64) }), { regrant: [ref], acknowledge: [] })
    expect(screen.getByTestId('restore-done-policy').textContent).toContain('version 8')
  })

  it('shows an entry whose profile is gone as unavailable, with no tick', async () => {
    h.previewRestoreTrash.mockResolvedValue(withEntries({}, [{ ...entry, profile: 'gone', unavailable: 'profile gone no longer exists' }]))
    const row = await open()
    expect(within(row).queryByRole('checkbox')).toBeNull()
    expect(within(row).getByTestId('restore-entry-unavailable').textContent).toContain('cannot be put back (profile gone no longer exists)')
  })

  it('a wide re-grant needs the acknowledgement and the typed count before the passkey', async () => {
    h.previewRestoreTrash.mockImplementation(async (_s: unknown, ticks: unknown[]) =>
      ticks.length ? withEntries({ regrant: regrant({ flags: ['wide_reach', 'protected_immediate'], confirm_required: true, reach: { newly_usable: [], total_newly_usable: 51, truncated: false, warn: true } }) }, [{ ...entry, selected: true }]) : withEntries())
    h.applyRestoreTrash.mockResolvedValue({ ...withEntries(), dry_run: false, restored: ['shared/example-secret'] })
    const row = await open()
    fireEvent.click(within(row).getByTestId('restore-entry'))
    await screen.findByTestId('restore-ack-wide')
    const apply = screen.getByTestId('restore-apply') as HTMLButtonElement
    await waitFor(() => expect(apply.disabled).toBe(true))
    fireEvent.click(screen.getByTestId('restore-ack-wide'))
    fireEvent.click(screen.getByTestId('restore-ack-protected'))
    fireEvent.change(screen.getByTestId('restore-confirm-count'), { target: { value: '7' } })
    expect(apply.disabled).toBe(true)
    fireEvent.change(screen.getByTestId('restore-confirm-count'), { target: { value: '51' } })
    await waitFor(() => expect(apply.disabled).toBe(false))
    fireEvent.click(apply)
    await screen.findByTestId('restore-done')
    expect(h.applyRestoreTrash).toHaveBeenCalledWith(['sec_1'], expect.anything(), { regrant: [ref], acknowledge: ['wide_reach', 'protected_immediate'], confirmCount: 51 })
  })

  it('unticking goes back to a plan that changes no policy', async () => {
    h.previewRestoreTrash.mockImplementation(async (_s: unknown, ticks: unknown[]) =>
      ticks.length ? withEntries({ regrant: regrant() }, [{ ...entry, selected: true }]) : withEntries())
    const row = await open()
    fireEvent.click(within(row).getByTestId('restore-entry'))
    await screen.findByTestId('restore-regrant')
    fireEvent.click(within(screen.getByTestId('restore-row')).getByTestId('restore-entry'))
    await waitFor(() => expect(screen.queryByTestId('restore-regrant')).toBeNull())
  })

  it('ticking the immediate entry also ticks the entries that put the path behind an approval', async () => {
    const approve = { list: 'use.approve_operator_paths', entry: 'shared/example-secret', tier: 'ask', profile: 'builder' }
    const approveSet = { list: 'approve_operator_paths', entry: 'shared/example-secret', tier: 'ask', set: 'shared' }
    const gone = { list: 'use.approve_operator_paths', entry: 'shared/example-secret', tier: 'ask', profile: 'gone', unavailable: 'profile gone no longer exists' }
    h.previewRestoreTrash.mockImplementation(async (_s: unknown, ticks: unknown[]) => withEntries(ticks.length ? { regrant: regrant({ selected: ticks.length }) } : {}, [entry, approve, approveSet, gone]))
    const row = await open()
    const boxes = within(row).getAllByTestId('restore-entry') as HTMLInputElement[]
    expect(boxes).toHaveLength(3) // the entry of the missing profile has no tick
    fireEvent.click(boxes[0])
    const want = [ref, { list: 'use.approve_operator_paths', entry: 'shared/example-secret', profile: 'builder' }, { list: 'approve_operator_paths', entry: 'shared/example-secret', set: 'shared' }]
    await waitFor(() => expect(h.previewRestoreTrash).toHaveBeenLastCalledWith({ ids: ['sec_1'] }, want))
    await waitFor(() => expect((within(screen.getByTestId('restore-row')).getAllByTestId('restore-entry') as HTMLInputElement[]).map((b) => b.checked)).toEqual([true, true, true]))
    // Ticking only an approval entry brings nothing else along.
    fireEvent.click(within(screen.getByTestId('restore-row')).getAllByTestId('restore-entry')[0])
    await waitFor(() => expect(h.previewRestoreTrash).toHaveBeenLastCalledWith({ ids: ['sec_1'] }, want.slice(1)))
  })
})
