import { describe, expect, it } from 'vitest'
import type { Secret } from './api'
import {
  buildFlat, buildTree, defaultOpen, emptyPersisted, filterTree, flatten, folderKeys, isOpenFn, loadPersisted, matchRanges, nodeRanges, prunePersisted,
  savePersisted, segmentRanges, setAll, setOpen, STORAGE_CAP, STORAGE_KEY, UNGROUPED_KEY, type FolderNode, type TreeNode,
} from './secret-tree'

export const sec = (path: string, o: Partial<Secret> = {}): Secret => ({
  id: `id:${path}`, path, kind: 'api_key', current_version: 1, created_at: '2026-01-01T00:00:00Z', ...o,
})
const folder = (n: TreeNode | undefined) => n as FolderNode
const names = (nodes: TreeNode[]) => nodes.map((n) => n.name)

describe('buildTree', () => {
  it('groups nested paths with subtree counts', () => {
    const t = buildTree([sec('a/b/c'), sec('a/b/d'), sec('a/e')])
    expect(names(t)).toEqual(['a'])
    const a = folder(t[0])
    expect(a.count).toBe(3)
    expect(names(a.children)).toEqual(['b', 'e'])
    expect(folder(a.children[0]).count).toBe(2)
    expect(a.children[1].kind).toBe('leaf')
  })

  it('puts names without a delimiter into Ungrouped, which is last in every sort mode and absent when empty', () => {
    const secrets = [sec('zzz'), sec('alpha'), sec('prod/x'), sec('aaa/y')]
    for (const sort of ['name', 'name-desc', 'rotated', 'created'] as const) {
      const t = buildTree(secrets, sort)
      const last = folder(t[t.length - 1])
      expect(last.ungrouped).toBe(true)
      expect(last.key).toBe(UNGROUPED_KEY)
      expect(last.count).toBe(2)
    }
    expect(buildTree([sec('a/b')]).some((n) => folder(n).ungrouped)).toBe(false)
  })

  it('returns an empty list for empty input', () => {
    expect(buildTree([])).toEqual([])
    expect(buildFlat([])).toEqual([])
    expect(filterTree([], 'x')).toEqual([])
  })

  it('does not merge a real folder named Ungrouped with the bucket', () => {
    const t = buildTree([sec('Ungrouped/a'), sec('loose')])
    expect(t).toHaveLength(2)
    expect(folder(t[0]).ungrouped).toBe(false)
    expect(folder(t[0]).key).toBe('Ungrouped')
    expect(folder(t[1]).ungrouped).toBe(true)
  })

  it('keeps duplicate prefixes in one folder', () => {
    const t = buildTree([sec('prod/db/a'), sec('prod/db/b'), sec('prod/web/a'), sec('prod-x/a')])
    expect(names(t)).toEqual(['prod', 'prod-x'])
    expect(folder(t[0]).count).toBe(3)
    expect(names(folder(t[0]).children)).toEqual(['db', 'web'])
    expect(folder(folder(t[0]).children[0]).path).toBe('prod/db')
  })

  it('tolerates empty segments', () => {
    const t = buildTree([sec('a//b'), sec('c/')])
    expect(folder(t[0]).name).toBe('a')
    expect(names(folder(t[0]).children)).toEqual(['b'])
    expect(folder(t[1]).ungrouped).toBe(true)
    expect(names(folder(t[1]).children)).toEqual(['c'])
  })

  it('renders a path that is both secret and folder as one folder with a synthetic first leaf', () => {
    for (const sort of ['name', 'name-desc', 'rotated', 'created'] as const) {
      const t = buildTree([sec('aws/key'), sec('aws'), sec('aws/aaa')], sort)
      expect(t).toHaveLength(1)
      const aws = folder(t[0])
      expect(aws.count).toBe(3)
      const first = aws.children[0]
      expect(first.kind === 'leaf' && first.own).toBe(true)
      expect(first.kind === 'leaf' && first.secret.path).toBe('aws')
      expect(aws.children).toHaveLength(3)
    }
  })

  it('handles a nested secret that is also a folder', () => {
    const t = buildTree([sec('a/b'), sec('a/b/c')])
    const b = folder(folder(t[0]).children[0])
    expect(b.kind).toBe('folder')
    expect(b.count).toBe(2)
    expect(b.children[0].kind === 'leaf' && b.children[0].own).toBe(true)
  })
})

describe('sorting', () => {
  it('uses numeric collation, folders before leaves', () => {
    const t = buildTree([sec('x/key10'), sec('x/key2'), sec('x/zdir/a'), sec('x/adir/a')])
    expect(names(folder(t[0]).children)).toEqual(['adir', 'zdir', 'key2', 'key10'])
    const desc = buildTree([sec('x/key10'), sec('x/key2')], 'name-desc')
    expect(names(folder(desc[0]).children)).toEqual(['key10', 'key2'])
  })

  it('is deterministic regardless of input order', () => {
    const a = [sec('b/x'), sec('a/y'), sec('c'), sec('a/x')]
    expect(buildTree(a)).toEqual(buildTree([...a].reverse()))
  })

  it('date modes use rotated_at ?? created_at descending, name tiebreak, folder key = subtree max', () => {
    const secrets = [
      sec('old/a', { created_at: '2020-01-01T00:00:00Z' }),
      sec('new/a', { created_at: '2020-01-01T00:00:00Z', rotated_at: '2026-06-01T00:00:00Z' }),
      sec('mid/a', { created_at: '2023-01-01T00:00:00Z' }),
      sec('mid/b', { created_at: '2023-01-01T00:00:00Z' }),
    ]
    const t = buildTree(secrets, 'rotated')
    expect(names(t)).toEqual(['new', 'mid', 'old'])
    expect(names(folder(t[1]).children)).toEqual(['a', 'b'])
    expect(folder(t[0]).dateKey).toBe(Date.parse('2026-06-01T00:00:00Z'))
    // "created" ignores rotated_at
    expect(names(buildTree(secrets, 'created'))).toEqual(['mid', 'new', 'old'])
  })
})

describe('filterTree', () => {
  const fixture = [
    ...['admin', 'backup', 'migrate', 'readonly', 'replica-db'].map((n) => sec(`prod/db/${n}`)),
    sec('staging/db-url'),
    sec('staging/cache/db-pass'),
    ...Array.from({ length: 305 }, (_, i) => sec(`other${i % 7}/item-${i}`)),
  ]
  it('keeps matching secrets and ancestors with matching counts', () => {
    const t = filterTree(fixture, 'db')
    expect(names(t)).toEqual(['prod', 'staging'])
    expect(t.map((n) => folder(n).count)).toEqual([5, 2])
    expect(t.reduce((n, x) => n + folder(x).count, 0)).toBe(7)
    expect(fixture).toHaveLength(312)
  })
  it('matches case-insensitively on the full path, so a folder name matches everything below', () => {
    expect(folder(filterTree([sec('Prod/a'), sec('prod/b/c'), sec('x/y')], 'PROD')[0]).count).toBe(1)
    const t = filterTree(fixture, 'prod')
    expect(folder(t[0]).count).toBe(5)
    expect(t).toHaveLength(1)
  })
  it('empty query returns everything; no match returns nothing', () => {
    expect(filterTree(fixture, '')).toEqual(buildTree(fixture))
    expect(filterTree(fixture, 'zzz-nope')).toEqual([])
  })
  it('treats spaces and regex characters literally', () => {
    expect(filterTree([sec('a/b.c'), sec('a/bxc')], 'b.c').map((n) => folder(n).count)).toEqual([1])
    expect(filterTree([sec('prod/db')], 'prod db')).toEqual([])
  })
})

describe('highlight ranges', () => {
  it('splits a match that spans a separator and never marks separators', () => {
    const full = 'prod/db/admin'
    expect(matchRanges(full, 'db/ad')).toEqual([[5, 10]])
    expect(segmentRanges(full, 'prod'.length, 4, 'db/ad')).toEqual([])
    expect(segmentRanges(full, 'prod/db'.length, 2, 'db/ad')).toEqual([[0, 2]])
    expect(segmentRanges(full, full.length, 'admin'.length, 'db/ad')).toEqual([[0, 2]])
  })
  it('finds every non-overlapping occurrence, case-insensitively', () => {
    expect(matchRanges('DB-db', 'db')).toEqual([[0, 2], [3, 5]])
    expect(matchRanges('abc', '')).toEqual([])
  })
  it('nodeRanges highlights folder and leaf text within their own segment', () => {
    const t = filterTree([sec('prod/db/replica-db')], 'db')
    const db = folder(folder(t[0]).children[0])
    expect(nodeRanges(db, 'db')).toEqual([[0, 2]])
    const leaf = db.children[0]
    expect(nodeRanges(leaf, 'db')).toEqual([[8, 10]])
    expect(nodeRanges(t[0], 'db')).toEqual([])
  })
})

describe('flatten', () => {
  const t = buildTree([sec('a/b/c'), sec('a/d'), sec('e/f')])
  it('lists visible rows with level, setsize and posinset', () => {
    const rows = flatten(t, (k) => k === 'a')
    expect(rows.map((r) => `${r.level}:${r.node.name}`)).toEqual(['1:a', '2:b', '2:d', '1:e'])
    expect(rows[1]).toMatchObject({ setsize: 2, posinset: 1, parentKey: 'a', open: false })
    expect(rows[3]).toMatchObject({ setsize: 2, posinset: 2 })
  })
  it('drops the header when only Ungrouped exists', () => {
    const rows = flatten(buildTree([sec('x'), sec('y')]), () => true)
    expect(rows.map((r) => `${r.level}:${r.node.name}`)).toEqual(['1:x', '1:y'])
  })
  it('folderKeys lists every folder', () => {
    expect(folderKeys(t)).toEqual(['a', 'a/b', 'e'])
  })
})

describe('defaultOpen', () => {
  it('opens everything at 30 secrets and closes everything at 31 except the selection ancestors', () => {
    expect(defaultOpen(30)('prod/web')).toBe(true)
    const f = defaultOpen(31, 'prod/web/key')
    expect(f('prod')).toBe(true)
    expect(f('prod/web')).toBe(true)
    expect(f('prod/db')).toBe(false)
    expect(f('aws')).toBe(false)
    expect(defaultOpen(31)('prod')).toBe(false)
    expect(defaultOpen(31, 'loose')(UNGROUPED_KEY)).toBe(true)
  })
})

describe('persistence', () => {
  const mem = () => {
    const m = new Map<string, string>()
    return { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v), m }
  }
  it('round-trips', () => {
    const s = mem()
    const p = { expanded: ['a', 'a/b'], collapsed: ['c'], sort: 'rotated' as const, group: 'none' as const }
    savePersisted(p, s)
    expect(loadPersisted(s)).toEqual(p)
  })
  it('falls back on corrupt JSON, wrong shapes and throwing storage', () => {
    const def = { expanded: [], collapsed: [], sort: 'name', group: 'folders' }
    const s = mem()
    s.m.set(STORAGE_KEY, '{nope')
    expect(loadPersisted(s)).toEqual(def)
    s.m.set(STORAGE_KEY, '"str"')
    expect(loadPersisted(s)).toEqual(def)
    s.m.set(STORAGE_KEY, JSON.stringify({ expanded: [1, 'ok', null], collapsed: 'x', sort: 'bogus', group: 'x' }))
    expect(loadPersisted(s)).toEqual({ ...def, expanded: ['ok'] })
    const bad = { getItem: () => { throw new Error('denied') }, setItem: () => { throw new Error('quota') } }
    expect(loadPersisted(bad)).toEqual(def)
    expect(() => savePersisted(def as never, bad)).not.toThrow()
  })
  it('caps lists at 1000 and prunes unknown paths', () => {
    const s = mem()
    const many = Array.from({ length: 1500 }, (_, i) => `f${i}`)
    savePersisted({ expanded: many, collapsed: many, sort: 'name', group: 'folders' }, s)
    const back = loadPersisted(s)
    expect(back.expanded).toHaveLength(STORAGE_CAP)
    expect(back.collapsed).toHaveLength(STORAGE_CAP)
    const p = { expanded: ['a', 'gone'], collapsed: ['b', 'gone2'], sort: 'name' as const, group: 'folders' as const }
    expect(prunePersisted(p, ['a', 'b'])).toMatchObject({ expanded: ['a'], collapsed: ['b'] })
    expect(prunePersisted(p, ['a', 'b', 'gone', 'gone2'])).toBe(p)
  })
  it('setOpen and setAll keep the two lists disjoint', () => {
    let p = loadPersisted(mem())
    p = setOpen(p, 'a', true)
    p = setOpen(p, 'b', false)
    p = setOpen(p, 'a', false)
    expect(p).toMatchObject({ expanded: [], collapsed: ['b', 'a'] })
    expect(setAll(p, true)).toMatchObject({ base: 'expanded', expanded: [], collapsed: [] })
    expect(setAll(p, false)).toMatchObject({ base: 'collapsed', expanded: [], collapsed: [] })
  })
  it('base: isOpenFn precedence is lists, then base, then fallback; load round-trips it; corrupt base is ignored', () => {
    const fb = (k: string) => k === 'fb'
    const ex = isOpenFn(setOpen(setAll(emptyPersisted(), true), 'x', false), fb)
    expect([ex('x'), ex('anything'), ex('fb')]).toEqual([false, true, true])
    const co = isOpenFn(setOpen(setAll(emptyPersisted(), false), 'y', true), fb)
    expect([co('y'), co('anything'), co('fb')]).toEqual([true, false, false])
    expect(isOpenFn(emptyPersisted(), fb)('anything')).toBe(false)
    const m = mem()
    savePersisted(setAll(emptyPersisted(), true), m)
    expect(loadPersisted(m).base).toBe('expanded')
    expect(prunePersisted({ ...setAll(emptyPersisted(), false), expanded: ['gone'] }, []).base).toBe('collapsed')
    for (const bad of ['open', 1, null, {}, ['expanded']]) {
      m.setItem(STORAGE_KEY, JSON.stringify({ base: bad, expanded: [], collapsed: [], sort: 'name', group: 'folders' }))
      expect(loadPersisted(m).base).toBeUndefined()
    }
  })
})

describe('performance', () => {
  it('build + filter + flatten of 2000 secrets is fast', () => {
    const secrets = Array.from({ length: 2000 }, (_, i) => sec(`env${i % 9}/svc${i % 40}/key-${i}`))
    const t0 = performance.now()
    const t = filterTree(secrets, 'key-1')
    flatten(t, () => true)
    flatten(buildTree(secrets), () => true)
    expect(performance.now() - t0).toBeLessThan(250)
  })
})
