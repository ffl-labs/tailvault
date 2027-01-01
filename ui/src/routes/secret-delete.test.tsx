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
import { DeleteSecrets, parseDeleteLines, pathsNamedBy } from './secret-delete'

afterEach(() => {
  cleanup()
  vi.clearAllMocks()
})

const plan = (over: Partial<SecretBulkDeleteResult> = {}): SecretBulkDeleteResult => ({
  dry_run: true,
  ok: true,
  secrets: [{ id: 'sec_1', path: 'old/a' }, { id: 'sec_2', path: 'old/b' }],
  problems: [],
  ...over,
})

const mount = () => {
  const onDone = vi.fn()
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { mutations: { retry: false } } })}>
      <DeleteSecrets onDone={onDone} />
    </QueryClientProvider>,
  )
  return { onDone }
}
const type = (v: string) => fireEvent.change(screen.getByRole('textbox', { name: 'Secrets' }), { target: { value: v } })

describe('parseDeleteLines', () => {
  it('splits folders from paths, drops comments and duplicates', () => {
    expect(parseDeleteLines('# x\n\nold/\nold/a  note\nold/a\n  tmp/T\n')).toEqual({ paths: ['old/a', 'tmp/T'], prefixes: ['old/'] })
  })
})

describe('DeleteSecrets', () => {
  it('previews, then deletes with one call, and invalidates the plan when the list changes', async () => {
    previewDeleteSecrets.mockResolvedValue(plan())
    applyDeleteSecrets.mockResolvedValue(plan({ dry_run: false }))
    mount()
    expect((screen.getByRole('button', { name: 'Preview' }) as HTMLButtonElement).disabled).toBe(true)
    type('old/')
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
    await screen.findByTestId('delete-plan')
    expect(previewDeleteSecrets).toHaveBeenCalledWith({ paths: [], prefixes: ['old/'] })
    type('old/\nextra/x')
    await waitFor(() => expect(screen.queryByTestId('delete-plan')).toBeNull())
    type('old/')
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
    await screen.findByTestId('delete-plan')
    fireEvent.click(screen.getByTestId('delete-apply'))
    await screen.findByTestId('delete-done')
    expect(applyDeleteSecrets).toHaveBeenCalledTimes(1)
    // The previewed ids, not the folder: a secret added since the preview must survive.
    expect(applyDeleteSecrets).toHaveBeenCalledWith(['sec_1', 'sec_2'], expect.objectContaining({ ok: true }), { keepCreate: false, clearEmpty: [] })
    expect(screen.getByTestId('delete-done').textContent).toContain('Moved 2 secrets to the Trash')
  })

  it('offers no delete button while the plan has problems', async () => {
    previewDeleteSecrets.mockResolvedValue(plan({ ok: false, problems: [{ path: 'old/b', code: 'conflict', detail: 'old/b is referenced by service x' }] }))
    mount()
    type('old/a\nold/b')
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
    await screen.findByTestId('delete-problems')
    expect((screen.getByTestId('delete-apply') as HTMLButtonElement).disabled).toBe(true)
    expect(applyDeleteSecrets).not.toHaveBeenCalled()
  })
})

const listed = [
  { path: 'old/a' },
  { path: 'old/b' },
  { path: 'keep/c' },
  { path: 'agent/written', origin: 'agent' as const },
  { path: 'restricted/hidden' },
]
const mountPick = () => {
  const onDone = vi.fn()
  render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { mutations: { retry: false } } })}>
      <DeleteSecrets secrets={listed} onDone={onDone} />
    </QueryClientProvider>,
  )
  return { onDone }
}

describe('pathsNamedBy', () => {
  it('keeps only listed secrets, expanding folders', () => {
    expect(pathsNamedBy({ paths: ['keep/c', 'gone/x'], prefixes: ['old/'] }, ['old/a', 'old/b', 'keep/c', 'other/d'])).toEqual(['keep/c', 'old/a', 'old/b'])
  })
})

describe('DeleteSecrets with the tick-box list', () => {
  it('opens in click mode, offers agent-written secrets but never restricted/', () => {
    mountPick()
    expect(screen.getByLabelText('old/a')).toBeTruthy()
    expect(screen.getByLabelText('agent/written')).toBeTruthy()
    expect(screen.queryByLabelText('restricted/hidden')).toBeNull()
    expect(screen.queryByRole('textbox', { name: 'Secrets' })).toBeNull()
    expect((screen.getByRole('button', { name: 'Preview' }) as HTMLButtonElement).disabled).toBe(true)
  })

  it('ticks a folder, previews those paths, and deletes exactly the previewed ids with one apply', async () => {
    previewDeleteSecrets.mockResolvedValue(plan())
    applyDeleteSecrets.mockResolvedValue(plan({ dry_run: false }))
    mountPick()
    fireEvent.click(screen.getByLabelText('All in old'))
    expect(screen.getByTestId('delete-selected').textContent).toContain('2 secrets selected')
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
    await screen.findByTestId('delete-plan')
    expect(previewDeleteSecrets).toHaveBeenCalledWith({ paths: ['old/a', 'old/b'], prefixes: [] })
    // Un-ticking one secret withdraws the preview.
    fireEvent.click(screen.getByLabelText('old/b'))
    await waitFor(() => expect(screen.queryByTestId('delete-plan')).toBeNull())
    fireEvent.click(screen.getByLabelText('old/b'))
    fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
    await screen.findByTestId('delete-plan')
    fireEvent.click(screen.getByTestId('delete-apply'))
    await screen.findByTestId('delete-done')
    expect(applyDeleteSecrets).toHaveBeenCalledTimes(1)
    expect(applyDeleteSecrets).toHaveBeenCalledWith(['sec_1', 'sec_2'], expect.objectContaining({ ok: true }), { keepCreate: false, clearEmpty: [] })
  })

  it('filters, selects all shown, and clears', () => {
    mountPick()
    fireEvent.change(screen.getByLabelText('Filter secrets'), { target: { value: 'keep' } })
    expect(screen.queryByLabelText('old/a')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Select all shown' }))
    expect(screen.getByTestId('delete-selected').textContent).toContain('1 secret selected')
    fireEvent.click(screen.getByRole('button', { name: 'Clear' }))
    expect(screen.getByTestId('delete-selected').textContent).toContain('0 secrets selected')
  })

  it('carries the selection to the paste box and back, expanding typed folders', () => {
    mountPick()
    fireEvent.click(screen.getByLabelText('keep/c'))
    fireEvent.click(screen.getByTestId('delete-mode'))
    const box = screen.getByRole('textbox', { name: 'Secrets' }) as HTMLTextAreaElement
    expect(box.value).toBe('keep/c')
    fireEvent.change(box, { target: { value: 'old/\nrestricted/hidden' } })
    fireEvent.click(screen.getByTestId('delete-mode'))
    expect((screen.getByLabelText('old/a') as HTMLInputElement).checked).toBe(true)
    expect((screen.getByLabelText('old/b') as HTMLInputElement).checked).toBe(true)
    expect((screen.getByLabelText('keep/c') as HTMLInputElement).checked).toBe(false)
  })

  it('has no mode switch without a secret list', () => {
    mount()
    expect(screen.queryByTestId('delete-mode')).toBeNull()
  })
})
