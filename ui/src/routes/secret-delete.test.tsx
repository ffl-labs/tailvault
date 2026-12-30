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
import { DeleteSecrets, parseDeleteLines } from './secret-delete'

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
    expect(applyDeleteSecrets).toHaveBeenCalledWith(['sec_1', 'sec_2'])
    expect(screen.getByTestId('delete-done').textContent).toContain('Deleted 2 secrets')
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
