import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const createSecret = vi.fn()
vi.mock('./api', async (orig) => ({ ...(await orig<typeof import('./api')>()), api: { createSecret: (...a: unknown[]) => createSecret(...a) } }))
import type { Secret } from './api'
import { NewSecret } from './secrets'
import { SecretTree } from './secret-tree-view'
import { STORAGE_KEY } from './secret-tree'

const sec = (path: string, o: Partial<Secret> = {}): Secret => ({ id: `id:${path}`, path, kind: 'api_key', current_version: 1, created_at: '2026-01-01T00:00:00Z', ...o })
const big = (): Secret[] => [
  ...Array.from({ length: 100 }, (_, i) => sec(`prod/web/key-${String(i).padStart(3, '0')}`)),
  ...Array.from({ length: 50 }, (_, i) => sec(`prod/db/key-${i}`)),
  sec('prod/db/replica-db'),
  ...Array.from({ length: 70 }, (_, i) => sec(`staging/svc${i % 5}/key-${i}`)),
  sec('aws'),
  ...Array.from({ length: 74 }, (_, i) => sec(`aws/key-${i}`)),
  ...Array.from({ length: 4 }, (_, i) => sec(`loose-${i}`)),
]

beforeEach(() => localStorage.clear())
afterEach(cleanup)

const mount = (secrets = big(), extra: Partial<React.ComponentProps<typeof SecretTree>> = {}) => {
  const onSelect = vi.fn()
  const view = render(<SecretTree secrets={secrets} onSelect={onSelect} {...extra} />)
  return { onSelect, ...view }
}
const folder = (name: RegExp | string) => screen.getByRole('treeitem', { name })
/** Type a query and wait out the debounce, i.e. until the status line shows the expected count. */
const typeSearch = async (text: string, status: string) => {
  fireEvent.change(screen.getByLabelText('Search secrets'), { target: { value: text } })
  await waitFor(() => expect(screen.getByRole('status').textContent).toBe(status))
}
const clickRow = (li: HTMLElement) => fireEvent.click(li.firstElementChild as HTMLElement)
const stored = () => JSON.parse(localStorage.getItem(STORAGE_KEY) ?? '{}')

describe('SecretTree: initial render', () => {
  it('shows only collapsed top-level groups with subtree counts for a 300-secret vault', () => {
    const secrets = big()
    expect(secrets.length).toBe(300)
    mount(secrets)
    const items = screen.getAllByRole('treeitem')
    expect(items.map((i) => i.getAttribute('aria-label'))).toEqual(['aws, 75 secrets', 'prod, 151 secrets', 'staging, 70 secrets', 'Ungrouped secrets, 4 secrets'])
    for (const i of items) expect(i.getAttribute('aria-expanded')).toBe('false')
    expect(screen.queryByText('key-000')).toBeNull() // children are not mounted
    expect(document.querySelectorAll('li').length).toBe(4)
    expect(screen.getByRole('status').textContent).toBe('300 secrets')
  })

  it('opens everything for a small vault', () => {
    mount([sec('a/x'), sec('a/b/y'), sec('z')])
    expect(screen.getAllByRole('treeitem')).toHaveLength(6)
    expect(folder('a, 2 secrets').getAttribute('aria-expanded')).toBe('true')
  })

  it('renders the ARIA tree structure with one tab stop and no buttons inside treeitems unless onCreateIn is set', () => {
    mount([sec('a/x'), sec('a/y'), sec('b/z')])
    const tree = screen.getByRole('tree', { name: 'Secrets' })
    expect(within(tree).getAllByRole('group').length).toBe(2)
    for (const item of within(tree).getAllByRole('treeitem')) {
      expect(item.getAttribute('aria-level')).toBeTruthy()
      expect(item.getAttribute('aria-setsize')).toBeTruthy()
      expect(item.getAttribute('aria-posinset')).toBeTruthy()
      expect(item.querySelector('button')).toBeNull()
    }
    expect(tree.querySelectorAll('[tabindex="0"]')).toHaveLength(1)
    const a = folder('a, 2 secrets')
    expect(a.getAttribute('aria-level')).toBe('1')
    expect(a.getAttribute('aria-setsize')).toBe('2')
    expect(a.getAttribute('aria-posinset')).toBe('1')
    expect(within(a).getByText('x').closest('li')!.getAttribute('aria-level')).toBe('2')
  })

  it('shows skeleton rows while loading', () => {
    mount([], { loading: true })
    expect(document.querySelector('[aria-busy="true"]')).toBeTruthy()
    expect(screen.queryByRole('tree')).toBeNull()
  })

  it('renders only the Ungrouped rows, without a header, when no secret has a path delimiter', () => {
    mount([sec('b'), sec('a')])
    expect(screen.getAllByRole('treeitem').map((i) => i.textContent)).toEqual(['a', 'b'])
    expect((screen.getByRole('button', { name: 'Expand all folders' }) as HTMLButtonElement).disabled).toBe(true)
  })
})

describe('SecretTree: toggling', () => {
  it('toggles on click and flips aria-expanded to match the real state', () => {
    mount()
    const prod = folder('prod, 151 secrets')
    fireEvent.click(within(prod).getAllByText('prod')[0])
    expect(folder('prod, 151 secrets').getAttribute('aria-expanded')).toBe('true')
    expect(within(prod).getByText('db')).toBeTruthy()
    fireEvent.click(within(prod).getAllByText('prod')[0])
    expect(prod.getAttribute('aria-expanded')).toBe('false')
    expect(within(prod).queryByText('db')).toBeNull()
  })

  it('toggles with Enter and Space and does not scroll on Space', () => {
    mount()
    const prod = folder('prod, 151 secrets')
    prod.focus()
    fireEvent.keyDown(prod, { key: 'Enter' })
    expect(prod.getAttribute('aria-expanded')).toBe('true')
    const notPrevented = fireEvent.keyDown(prod, { key: ' ' })
    expect(notPrevented).toBe(false)
    expect(prod.getAttribute('aria-expanded')).toBe('false')
  })

  it('selects a leaf by click and keyboard', () => {
    const { onSelect } = mount([sec('a/x'), sec('a/y')])
    fireEvent.click(screen.getByText('x'))
    expect(onSelect).toHaveBeenLastCalledWith(expect.objectContaining({ path: 'a/x' }))
    const y = screen.getByText('y').closest('li')!
    y.focus()
    fireEvent.keyDown(y, { key: 'Enter' })
    expect(onSelect).toHaveBeenLastCalledWith(expect.objectContaining({ path: 'a/y' }))
  })

  it('keeps the selected secret visible by opening its ancestors by default', () => {
    const secrets = big()
    mount(secrets, { selectedId: 'id:prod/web/key-001' })
    expect(folder('prod, 151 secrets').getAttribute('aria-expanded')).toBe('true')
    expect(folder('staging, 70 secrets').getAttribute('aria-expanded')).toBe('false')
  })

  it('Group by None keeps persisted folder state (reload in None mode, then None -> Folders)', () => {
    localStorage.setItem(STORAGE_KEY, JSON.stringify({ expanded: ['prod'], collapsed: ['aws'], sort: 'name', group: 'none' }))
    const { unmount } = mount()
    expect(stored().expanded).toEqual(['prod'])
    expect(stored().collapsed).toEqual(['aws'])
    unmount()
    mount()
    fireEvent.change(screen.getByLabelText('Group by'), { target: { value: 'folders' } })
    expect(stored().expanded).toEqual(['prod'])
    expect(folder('prod, 151 secrets').getAttribute('aria-expanded')).toBe('true')
  })

  it('a folder that is also a secret has no control in its row; its own leaf is reachable by keyboard', () => {
    const { onSelect } = mount()
    const aws = folder('aws, 75 secrets')
    expect(aws.querySelector('button')).toBeNull()
    aws.focus()
    fireEvent.keyDown(aws, { key: 'ArrowRight' })
    expect(aws.getAttribute('aria-expanded')).toBe('true')
    fireEvent.keyDown(aws, { key: 'ArrowRight' })
    const own = within(aws).getByText(/\(secret\)/).closest('li')!
    expect(own.textContent).toContain('(secret)')
    expect(document.activeElement).toBe(own)
    fireEvent.keyDown(own, { key: 'Enter' })
    expect(onSelect).toHaveBeenLastCalledWith(expect.objectContaining({ path: 'aws' }))
    expect(own.getAttribute('aria-selected')).toBe('false') // selection comes from the parent
  })
})

describe('SecretTree: expand all / collapse all', () => {
  it('opens and closes every folder', () => {
    mount()
    fireEvent.click(screen.getByRole('button', { name: 'Expand all folders' }))
    const folders = screen.getAllByRole('treeitem').filter((i) => i.hasAttribute('aria-expanded'))
    expect(folders.length).toBe(11)
    expect(folders.every((f) => f.getAttribute('aria-expanded') === 'true')).toBe(true)
    fireEvent.click(screen.getByRole('button', { name: 'Collapse all folders' }))
    const top = screen.getAllByRole('treeitem')
    expect(top).toHaveLength(4)
    expect(top.every((f) => f.getAttribute('aria-expanded') === 'false')).toBe(true)
  })

  it('Expand all / Collapse all work above the 1000-entry storage cap and persist via base', () => {
    const many = Array.from({ length: 1300 }, (_, i) => sec(`proj${i % 50}/env${i % 3}/f${i}/sub/KEY_${i}`))
    const leaves = () => document.querySelectorAll('[role=treeitem]:not([aria-expanded])').length
    const first = mount(many)
    expect(leaves()).toBe(0)
    fireEvent.click(screen.getByRole('button', { name: 'Expand all folders' }))
    expect(leaves()).toBe(1300)
    expect(stored()).toMatchObject({ base: 'expanded', expanded: [], collapsed: [] })
    first.unmount()
    const second = mount(many)
    expect(leaves()).toBe(1300)
    // an exception after Expand all is kept as an exception
    clickRow(document.querySelector('[aria-label^="proj0, "]') as HTMLElement)
    expect(stored().collapsed).toEqual(['proj0'])
    fireEvent.click(screen.getByRole('button', { name: 'Collapse all folders' }))
    expect(leaves()).toBe(0)
    expect(stored()).toMatchObject({ base: 'collapsed', expanded: [], collapsed: [] })
    second.unmount()
    mount(many)
    expect(leaves()).toBe(0)
  }, 30_000)

  it('is disabled when grouping is None', () => {
    mount()
    fireEvent.change(screen.getByLabelText('Group by'), { target: { value: 'none' } })
    expect((screen.getByRole('button', { name: 'Expand all folders' }) as HTMLButtonElement).disabled).toBe(true)
    expect((screen.getByRole('button', { name: 'Collapse all folders' }) as HTMLButtonElement).disabled).toBe(true)
    expect(screen.getAllByRole('treeitem')).toHaveLength(300)
  })
})

describe('SecretTree: persistence', () => {
  it('restores the same folders after a re-mount, and untouched folders keep following the default', () => {
    const first = mount()
    fireEvent.click(within(folder('prod, 151 secrets')).getAllByText('prod')[0])
    expect(stored().expanded).toEqual(['prod'])
    first.unmount()
    mount()
    expect(folder('prod, 151 secrets').getAttribute('aria-expanded')).toBe('true')
    expect(folder('aws, 75 secrets').getAttribute('aria-expanded')).toBe('false')
    expect(folder('staging, 70 secrets').getAttribute('aria-expanded')).toBe('false')
  })

  it('persists Expand all and Collapse all', () => {
    const first = mount()
    fireEvent.click(screen.getByRole('button', { name: 'Expand all folders' }))
    first.unmount()
    const second = mount()
    expect(folder('aws, 75 secrets').getAttribute('aria-expanded')).toBe('true')
    fireEvent.click(screen.getByRole('button', { name: 'Collapse all folders' }))
    second.unmount()
    mount()
    expect(screen.getAllByRole('treeitem')).toHaveLength(4)
  })

  it('persists sort and drops stored folders that no longer exist', () => {
    localStorage.setItem(STORAGE_KEY, JSON.stringify({ expanded: ['gone', 'prod'], collapsed: [], sort: 'name-desc', group: 'folders' }))
    mount()
    expect((screen.getByLabelText('Sort secrets') as HTMLSelectElement).value).toBe('name-desc')
    expect(stored().expanded).toEqual(['prod'])
    expect(screen.getAllByRole('treeitem')[0].getAttribute('aria-label')).toBe('staging, 70 secrets')
  })

  it('survives unavailable or corrupt storage', () => {
    localStorage.setItem(STORAGE_KEY, '{bad')
    expect(() => mount()).not.toThrow()
    expect(screen.getAllByRole('treeitem')).toHaveLength(4)
  })
})

describe('SecretTree: sort', () => {
  it('reorders siblings and shows relative time for date sorts', () => {
    const secrets = [sec('a/old', { created_at: '2020-01-01T00:00:00Z' }), sec('a/new', { created_at: '2026-01-01T00:00:00Z' })]
    mount(secrets)
    const order = () => screen.getAllByRole('treeitem').slice(1).map((i) => i.querySelector('.truncate')?.textContent)
    expect(order()).toEqual(['new', 'old'])
    fireEvent.change(screen.getByLabelText('Sort secrets'), { target: { value: 'name-desc' } })
    expect(order()).toEqual(['old', 'new'])
    fireEvent.change(screen.getByLabelText('Sort secrets'), { target: { value: 'created' } })
    expect(order()).toEqual(['new', 'old'])
    expect(screen.getAllByRole('treeitem')[1].textContent).toMatch(/ago|just now|\d/)
    expect(stored().sort).toBe('created')
  })
})

describe('SecretTree: search', () => {
  const fixture = () => [
    ...['admin', 'backup', 'migrate', 'readonly', 'replica-db'].map((n) => sec(`prod/db/${n}`)),
    sec('staging/db-url'),
    sec('staging/cache/db-pass'),
    ...Array.from({ length: 60 }, (_, i) => sec(`other${i % 3}/item-${i}`)),
  ]

  it('filters, force-expands, hides empty groups, highlights and announces the count', async () => {
    mount(fixture())
    expect(screen.getAllByRole('treeitem').every((i) => i.getAttribute('aria-expanded') !== 'true')).toBe(true)
    await typeSearch('db', '7 of 67 match')
    expect(screen.getByRole('status').textContent).toBe('7 of 67 match')
    expect(screen.getAllByRole('treeitem').map((i) => i.getAttribute('aria-label') ?? i.textContent)).toEqual([
      'prod, 5 secrets', 'db, 5 secrets', 'admin', 'backup', 'migrate', 'readonly', 'replica-db',
      'staging, 2 secrets', 'cache, 1 secret', 'db-pass', 'db-url',
    ])
    expect(screen.queryByText(/other0/)).toBeNull()
    const marks = [...document.querySelectorAll('mark')].map((m) => m.textContent)
    expect(marks.length).toBeGreaterThanOrEqual(1)
    expect(marks.every((m) => m === 'db')).toBe(true)
    expect(marks).toHaveLength(4) // db folder, replica-db, db-pass, db-url
    expect(localStorage.getItem(STORAGE_KEY)).toBe(JSON.stringify({ expanded: [], collapsed: [], sort: 'name', group: 'folders' }))
  })

  it('lets the user collapse inside a search without touching storage; a new query resets to expanded', async () => {
    mount(fixture())
    await typeSearch('db', '7 of 67 match')
    const before = localStorage.getItem(STORAGE_KEY)
    fireEvent.click(within(folder('prod, 5 secrets')).getAllByText('prod')[0])
    expect(folder('prod, 5 secrets').getAttribute('aria-expanded')).toBe('false')
    fireEvent.click(screen.getByRole('button', { name: 'Expand all folders' }))
    expect(folder('prod, 5 secrets').getAttribute('aria-expanded')).toBe('true')
    fireEvent.click(screen.getByRole('button', { name: 'Collapse all folders' }))
    expect(screen.getAllByRole('treeitem')).toHaveLength(2)
    expect(localStorage.getItem(STORAGE_KEY)).toBe(before)
    await typeSearch('db-', '2 of 67 match')
    expect(folder('staging, 2 secrets').getAttribute('aria-expanded')).toBe('true')
    expect(localStorage.getItem(STORAGE_KEY)).toBe(before)
    expect(localStorage.getItem(STORAGE_KEY)).not.toContain('db-')
  })

  it('restores the exact pre-search state when cleared', async () => {
    mount(fixture())
    fireEvent.click(within(folder(/^other1/)).getAllByText('other1')[0])
    const before = localStorage.getItem(STORAGE_KEY)
    const visible = screen.getAllByRole('treeitem').map((i) => `${i.getAttribute('aria-label')}|${i.getAttribute('aria-expanded')}`)
    await typeSearch('db', '7 of 67 match')
    fireEvent.click(screen.getByRole('button', { name: 'Clear search text' }))
    await waitFor(() => expect((screen.getByLabelText('Search secrets') as HTMLInputElement).value).toBe(''))
    await waitFor(() => expect(screen.getByRole('status').textContent).toBe('67 secrets'))
    expect(screen.getAllByRole('treeitem').map((i) => `${i.getAttribute('aria-label')}|${i.getAttribute('aria-expanded')}`)).toEqual(visible)
    expect(localStorage.getItem(STORAGE_KEY)).toBe(before)
  })

  it('shows an empty state with Clear search when nothing matches', async () => {
    mount(fixture())
    fireEvent.change(screen.getByLabelText('Search secrets'), { target: { value: 'zzz' } })
    await screen.findByText(/No secrets match/)
    expect(screen.getByRole('status').textContent).toBe('0 of 67 match')
    expect(screen.queryByRole('tree')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Clear search' }))
    await screen.findByRole('tree')
  })

  it('Escape clears the query, and "/" focuses the search box', async () => {
    mount(fixture())
    fireEvent.keyDown(document.body, { key: '/' })
    expect(document.activeElement).toBe(screen.getByLabelText('Search secrets'))
    await typeSearch('db', '7 of 67 match')
    fireEvent.keyDown(screen.getByLabelText('Search secrets'), { key: 'Escape' })
    await waitFor(() => expect(screen.getByRole('status').textContent).toBe('67 secrets'))
    expect((screen.getByLabelText('Search secrets') as HTMLInputElement).value).toBe('')
  })

  it('"/" on a focused treeitem (folder and leaf) focuses the search box and types nothing', () => {
    mount(fixture())
    for (const name of [/^staging, /]) {
      const row = folder(name)
      row.focus()
      expect(document.activeElement).toBe(row)
      fireEvent.keyDown(row, { key: '/' })
      expect(document.activeElement).toBe(screen.getByLabelText('Search secrets'))
    }
    clickRow(folder(/^staging, /))
    const leaf = screen.getAllByRole('treeitem').find((i) => !i.hasAttribute('aria-expanded') && i.textContent?.includes('db-url')) as HTMLElement
    leaf.focus()
    fireEvent.keyDown(leaf, { key: '/' })
    expect(document.activeElement).toBe(screen.getByLabelText('Search secrets'))
  })

  it('folders named like Object.prototype members keep aria-expanded and toggle while searching', async () => {
    const names = ['constructor', 'toString', '__proto__', 'valueOf', 'hasOwnProperty']
    mount(names.map((n) => sec(`${n}/a`)))
    await typeSearch('/', `${names.length} of ${names.length} match`)
    const folders = screen.getAllByRole('treeitem').filter((i) => i.getAttribute('aria-level') === '1')
    expect(folders).toHaveLength(names.length)
    expect(folders.every((f) => f.getAttribute('aria-expanded') === 'true')).toBe(true)
    clickRow(folder(/^constructor, /))
    expect(folder(/^constructor, /).getAttribute('aria-expanded')).toBe('false')
    expect(folder(/^__proto__, /).getAttribute('aria-expanded')).toBe('true')
    fireEvent.click(screen.getByRole('button', { name: 'Collapse all folders' }))
    expect(screen.getAllByRole('treeitem').every((f) => f.getAttribute('aria-expanded') === 'false')).toBe(true)
    fireEvent.click(screen.getByRole('button', { name: 'Expand all folders' }))
    expect(screen.getAllByRole('treeitem').filter((i) => i.getAttribute('aria-level') === '1').every((f) => f.getAttribute('aria-expanded') === 'true')).toBe(true)
  })

  it('"1 of M match" for a single result, case-insensitive', async () => {
    mount(fixture())
    await typeSearch('MIGRATE', '1 of 67 match')
    expect(screen.getByRole('status').textContent).toBe('1 of 67 match')
  })
})

describe('SecretTree: keyboard', () => {
  it('moves with arrows, Home and End, and uses a roving tabindex', () => {
    mount([sec('a/x'), sec('a/y'), sec('b/z')])
    const tree = screen.getByRole('tree')
    const a = folder('a, 2 secrets')
    a.focus()
    fireEvent.keyDown(a, { key: 'ArrowDown' })
    const x = screen.getByText('x').closest('li')!
    expect(document.activeElement).toBe(x)
    expect(tree.querySelectorAll('[tabindex="0"]')).toHaveLength(1)
    expect(x.getAttribute('tabindex')).toBe('0')
    fireEvent.keyDown(x, { key: 'ArrowLeft' })
    expect(document.activeElement).toBe(a)
    fireEvent.keyDown(a, { key: 'End' })
    expect(document.activeElement).toBe(screen.getByText('z').closest('li'))
    fireEvent.keyDown(document.activeElement!, { key: 'Home' })
    expect(document.activeElement).toBe(a)
    fireEvent.keyDown(a, { key: 'ArrowLeft' }) // open folder: collapse
    expect(a.getAttribute('aria-expanded')).toBe('false')
    fireEvent.keyDown(a, { key: 'ArrowLeft' }) // closed top level: nothing, stays
    expect(document.activeElement).toBe(a)
  })

  it('moves focus to the nearest visible ancestor when Collapse all hides the focused row', () => {
    mount([sec('a/b/x'), sec('c/y')])
    const x = screen.getByText('x').closest('li')!
    x.focus()
    fireEvent.click(screen.getByRole('button', { name: 'Collapse all folders' }))
    expect(document.activeElement).not.toBe(document.body)
    expect(document.activeElement?.getAttribute('role')).toBe('treeitem')
    expect(document.activeElement?.getAttribute('aria-label')).toBe('a, 1 secret')
  })

  it('type-ahead focuses the next matching row', () => {
    mount([sec('a/apple'), sec('a/banana'), sec('a/blueberry')])
    const a = folder('a, 3 secrets')
    a.focus()
    fireEvent.keyDown(a, { key: 'b' })
    expect(document.activeElement?.textContent).toBe('banana')
  })

  it('ArrowDown in the search box moves into the tree', () => {
    mount([sec('a/x')])
    const input = screen.getByLabelText('Search secrets')
    input.focus()
    fireEvent.keyDown(input, { key: 'ArrowDown' })
    expect(document.activeElement?.getAttribute('role')).toBe('treeitem')
  })
})

describe('SecretTree: reveal a created secret', () => {
  it('clears the query and opens and persists the ancestors', async () => {
    const secrets = big()
    const r = mount(secrets)
    await typeSearch('db', '51 of 300 match')
    secrets.push(sec('staging/svc9/new-one'))
    r.rerender(<SecretTree secrets={[...secrets]} onSelect={r.onSelect} reveal={{ path: 'staging/svc9/new-one', n: 1 }} />)
    await waitFor(() => expect((screen.getByLabelText('Search secrets') as HTMLInputElement).value).toBe(''))
    expect(screen.getByText('new-one')).toBeTruthy()
    expect(stored().expanded).toEqual(['staging', 'staging/svc9'])
  })
})

describe('SecretTree: performance', () => {
  it('does not mount children of collapsed groups', () => {
    mount()
    expect(document.querySelectorAll('li').length).toBeLessThan(10)
    act(() => {})
  })
})

describe('NewSecret onDone', () => {
  const wrap = (ui: React.ReactNode) => render(<QueryClientProvider client={new QueryClient()}>{ui}</QueryClientProvider>)
  it('passes the created secret, and nothing on Cancel', async () => {
    const created = sec('stripe/key')
    createSecret.mockResolvedValue(created)
    const onDone = vi.fn()
    wrap(<NewSecret onDone={onDone} />)
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(onDone).toHaveBeenLastCalledWith()
    fireEvent.change(screen.getByLabelText('Path'), { target: { value: 'stripe/key' } })
    fireEvent.change(screen.getByLabelText('Value'), { target: { value: 'v' } })
    fireEvent.click(screen.getByRole('button', { name: 'Store secret' }))
    await waitFor(() => expect(onDone).toHaveBeenCalledTimes(2))
    expect(onDone).toHaveBeenLastCalledWith(created)
  })
})
