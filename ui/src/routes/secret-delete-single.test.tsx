// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, describe, expect, it, vi } from 'vitest'

const deleteSecret = vi.fn()
vi.mock('./api', async (orig) => ({
  ...(await orig<typeof import('./api')>()),
  api: { deleteSecret: (...a: unknown[]) => deleteSecret(...a) },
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
    deleteSecret.mockResolvedValue(undefined)
    mount()
    fireEvent.click(screen.getByRole('button', { name: 'Delete secret' }))
    expect(deleteSecret).not.toHaveBeenCalled()
    const dlg = screen.getByRole('alertdialog')
    expect(dlg.textContent).toContain('shared/old/example-secret')
    expect(dlg.textContent).toContain('gone for every agent')
    fireEvent.click(screen.getByRole('button', { name: 'Delete with passkey' }))
    await waitFor(() => expect(deleteSecret).toHaveBeenCalledWith('sec_1'))
  })

  it('Cancel closes the confirm without deleting and restores the button', () => {
    mount()
    fireEvent.click(screen.getByRole('button', { name: 'Delete secret' }))
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(screen.queryByRole('alertdialog')).toBeNull()
    expect(screen.getByRole('button', { name: 'Delete secret' })).toBeTruthy()
    expect(deleteSecret).not.toHaveBeenCalled()
  })

  it('no delete control says Remove', () => {
    mount()
    for (const b of screen.getAllByRole('button')) if (/delete/i.test(b.textContent ?? '')) expect(b.textContent).not.toMatch(/remove/i)
  })
})
