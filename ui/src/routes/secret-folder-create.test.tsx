import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const createSecret = vi.fn()
vi.mock('./api', async (orig) => ({ ...(await orig<typeof import('./api')>()), api: { createSecret: (...a: unknown[]) => createSecret(...a) } }))
import type { Secret } from './api'
import { NewSecret } from './secrets'
import { SecretTree } from './secret-tree-view'
import { folderPrefix } from './secret-tree'

const sec = (path: string): Secret => ({ id: `id:${path}`, path, kind: 'api_key', current_version: 1, created_at: '2026-01-01T00:00:00Z' })

beforeEach(() => localStorage.clear())
afterEach(cleanup)

const mount = (secrets: Secret[], onCreateIn?: (p: string) => void) => {
  const onSelect = vi.fn()
  render(<SecretTree secrets={secrets} onSelect={onSelect} onCreateIn={onCreateIn} />)
  return { onSelect }
}
const wrap = (ui: React.ReactNode) => render(<QueryClientProvider client={new QueryClient()}>{ui}</QueryClientProvider>)

describe('folderPrefix', () => {
  it.each([
    ['apps/web', 'apps/web/'],
    ['apps/web/', 'apps/web/'],
    ['//apps//web//', 'apps/web/'],
    ['apps', 'apps/'],
    ['', ''],
  ])('%j -> %j', (i, o) => expect(folderPrefix(i)).toBe(o))
})

describe('folder "+" button', () => {
  it('is absent without onCreateIn', () => {
    mount([sec('a/x'), sec('z')])
    expect(screen.queryByRole('button', { name: /Create secret in/ })).toBeNull()
  })

  it('appears on every folder but not on the Ungrouped bucket, with a tooltip, outside the tab order', () => {
    mount([sec('apps/web/x'), sec('apps/api/y'), sec('z')], vi.fn())
    const btns = screen.getAllByRole('button', { name: /Create secret in/ })
    expect(btns.map((b) => b.getAttribute('aria-label')).sort()).toEqual(['Create secret in apps/', 'Create secret in apps/api/', 'Create secret in apps/web/'])
    for (const b of btns) {
      expect(b.getAttribute('title')).toBe(b.getAttribute('aria-label'))
      expect(b.getAttribute('tabindex')).toBe('-1')
    }
  })

  it('passes the full nested prefix and neither toggles the folder nor selects', () => {
    const onCreateIn = vi.fn()
    const { onSelect } = mount([sec('apps/web/x'), sec('apps/web/y')], onCreateIn)
    fireEvent.click(screen.getByRole('button', { name: 'Create secret in apps/web/' }))
    expect(onCreateIn).toHaveBeenCalledTimes(1)
    expect(onCreateIn).toHaveBeenCalledWith('apps/web/')
    expect(screen.getByRole('treeitem', { name: 'web, 2 secrets' }).getAttribute('aria-expanded')).toBe('true')
    expect(onSelect).not.toHaveBeenCalled()
  })

  it('normalises stray slashes in stored paths', () => {
    const onCreateIn = vi.fn()
    mount([sec('//apps//web/x')], onCreateIn)
    fireEvent.click(screen.getByRole('button', { name: 'Create secret in apps/web/' }))
    expect(onCreateIn).toHaveBeenCalledWith('apps/web/')
  })

  it('"+" key on a focused folder starts creation', () => {
    const onCreateIn = vi.fn()
    mount([sec('apps/web/x')], onCreateIn)
    fireEvent.keyDown(screen.getByRole('treeitem', { name: 'web, 1 secret' }), { key: '+' })
    expect(onCreateIn).toHaveBeenCalledWith('apps/web/')
  })
})

describe('NewSecret initialPath', () => {
  it('prefills an editable path, focused with the caret at the end, and saves the combined path', async () => {
    const created = sec('apps/web/db')
    createSecret.mockResolvedValue(created)
    const onDone = vi.fn()
    wrap(<NewSecret onDone={onDone} initialPath="apps/web/" />)
    const input = screen.getByLabelText('Path') as HTMLInputElement
    expect(input.value).toBe('apps/web/')
    expect(document.activeElement).toBe(input)
    expect(input.selectionStart).toBe(9)
    fireEvent.change(input, { target: { value: 'apps/web/db' } })
    fireEvent.change(screen.getByLabelText('Value'), { target: { value: 'v' } })
    fireEvent.click(screen.getByRole('button', { name: 'Store secret' }))
    await waitFor(() => expect(onDone).toHaveBeenCalledWith(created))
    expect(createSecret).toHaveBeenCalledWith('apps/web/db', 'api_key', 'v')
  })

  it('without a prefix starts empty and does not steal focus', () => {
    wrap(<NewSecret onDone={() => {}} />)
    const input = screen.getByLabelText('Path') as HTMLInputElement
    expect(input.value).toBe('')
    expect(document.activeElement).not.toBe(input)
  })
})

describe('NewSecret warnings', () => {
  it('shows the server warnings after a create and closes only on Done; the secret was created either way', async () => {
    const created = { ...sec('agents/builder/db'), warnings: ['An agent can write new versions under agents/builder/, so it could replace this secret.'] }
    createSecret.mockResolvedValue(created)
    const onDone = vi.fn()
    wrap(<NewSecret onDone={onDone} />)
    fireEvent.change(screen.getByLabelText('Path'), { target: { value: 'agents/builder/db' } })
    fireEvent.change(screen.getByLabelText('Value'), { target: { value: 'v' } })
    fireEvent.click(screen.getByRole('button', { name: 'Store secret' }))
    const w = await screen.findByTestId('create-warnings')
    expect(w.textContent).toContain('An agent can write new versions under agents/builder/')
    expect(onDone).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Done' }))
    expect(onDone).toHaveBeenCalledWith(created)
  })

  it('without warnings it closes at once, as before', async () => {
    const created = sec('apps/web/db')
    createSecret.mockResolvedValue({ ...created, warnings: [] })
    const onDone = vi.fn()
    wrap(<NewSecret onDone={onDone} />)
    fireEvent.change(screen.getByLabelText('Path'), { target: { value: 'apps/web/db' } })
    fireEvent.change(screen.getByLabelText('Value'), { target: { value: 'v' } })
    fireEvent.click(screen.getByRole('button', { name: 'Store secret' }))
    await waitFor(() => expect(onDone).toHaveBeenCalled())
    expect(screen.queryByTestId('create-warnings')).toBeNull()
  })
})
