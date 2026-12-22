// Pure logic for the grouped secrets list (docs/ux/secrets-list.md). No React, no DOM.
import type { Secret } from './api'

export const UNGROUPED_KEY = '\u0000ungrouped'
export const UNGROUPED_LABEL = 'Ungrouped'
export const STORAGE_KEY = 'tailvault.secrets.tree.v1'
export const STORAGE_CAP = 1000
/** At or below this many secrets every folder starts open; above it every folder starts closed. */
export const DEFAULT_OPEN_MAX = 30

export type SortMode = 'name' | 'name-desc' | 'rotated' | 'created'
export type GroupMode = 'folders' | 'none'
export const SORT_MODES: { value: SortMode; label: string }[] = [
  { value: 'name', label: 'Name A–Z' },
  { value: 'name-desc', label: 'Name Z–A' },
  { value: 'rotated', label: 'Recently rotated' },
  { value: 'created', label: 'Recently created' },
]

export interface FolderNode {
  kind: 'folder'
  /** Stable identity: the folder path, or UNGROUPED_KEY for the synthetic bucket. */
  key: string
  name: string
  /** Real folder path ('' for the Ungrouped bucket). */
  path: string
  ungrouped: boolean
  /** Secrets in the whole subtree, including the folder's own secret. */
  count: number
  children: TreeNode[]
  /** Max date in the subtree, ms. */
  dateKey: number
}
export interface LeafNode {
  kind: 'leaf'
  key: string
  name: string
  /** Normalised full path (segments joined by '/'). */
  path: string
  secret: Secret
  /** True for the synthetic leaf of a path that is both a secret and a folder. */
  own: boolean
  dateKey: number
}
export type TreeNode = FolderNode | LeafNode

export const segments = (path: string) => path.split('/').filter(Boolean)

/** Prefix for creating a secret inside a folder: normalised segments plus one trailing '/'. '' for the root. */
export const folderPrefix = (path: string) => {
  const s = segments(path)
  return s.length ? `${s.join('/')}/` : ''
}
const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' })
export const compareNames = (a: string, b: string) => collator.compare(a, b)

const dateOf = (s: Secret) => {
  const t = Date.parse(s.rotated_at ?? s.created_at)
  return Number.isNaN(t) ? 0 : t
}
const createdOf = (s: Secret) => {
  const t = Date.parse(s.created_at)
  return Number.isNaN(t) ? 0 : t
}

interface Trie {
  name: string
  path: string
  kids: Map<string, Trie>
  secret?: Secret
}

/** Group a flat secrets array into folders by '/'-separated path. Single-segment secrets go to the
 *  synthetic "Ungrouped" bucket, unless a folder of the same name exists (then they are that folder's own leaf). */
export function buildTree(secrets: Secret[], sort: SortMode = 'name'): TreeNode[] {
  const root: Trie = { name: '', path: '', kids: new Map() }
  for (const s of secrets) {
    const segs = segments(s.path)
    if (segs.length === 0) continue
    let n = root
    segs.forEach((seg, i) => {
      let k = n.kids.get(seg)
      if (!k) {
        k = { name: seg, path: segs.slice(0, i + 1).join('/'), kids: new Map() }
        n.kids.set(seg, k)
      }
      n = k
    })
    n.secret = s
  }
  const dateOfSecret = sort === 'created' ? createdOf : dateOf
  const leaf = (t: Trie, own: boolean): LeafNode => ({
    kind: 'leaf', key: own ? `own:${t.path}` : t.path, name: t.name, path: t.path, secret: t.secret!, own, dateKey: dateOfSecret(t.secret!),
  })
  const folder = (t: Trie): FolderNode => {
    const children: TreeNode[] = []
    if (t.secret) children.push(leaf(t, true))
    for (const k of t.kids.values()) children.push(k.kids.size ? folder(k) : leaf(k, false))
    return {
      kind: 'folder', key: t.path, name: t.name, path: t.path, ungrouped: false,
      count: children.reduce((n, c) => n + (c.kind === 'folder' ? c.count : 1), 0),
      children, dateKey: children.reduce((m, c) => Math.max(m, c.dateKey), 0),
    }
  }
  const top: TreeNode[] = []
  const loose: LeafNode[] = []
  for (const t of root.kids.values()) {
    if (t.kids.size) top.push(folder(t))
    else loose.push(leaf(t, false))
  }
  if (loose.length) {
    top.push({
      kind: 'folder', key: UNGROUPED_KEY, name: UNGROUPED_LABEL, path: '', ungrouped: true,
      count: loose.length, children: loose, dateKey: loose.reduce((m, c) => Math.max(m, c.dateKey), 0),
    })
  }
  return sortTree(top, sort)
}

/** Flat (no grouping) list: each leaf is labelled with its full path. */
export function buildFlat(secrets: Secret[], sort: SortMode = 'name'): LeafNode[] {
  const dateOfSecret = sort === 'created' ? createdOf : dateOf
  const leaves = secrets
    .map((s) => ({ s, p: segments(s.path).join('/') }))
    .filter((x) => x.p)
    .map<LeafNode>(({ s, p }) => ({ kind: 'leaf', key: p, name: p, path: p, secret: s, own: false, dateKey: dateOfSecret(s) }))
  return leaves.sort(siblingCompare(sort))
}

const siblingCompare = (sort: SortMode) => (a: TreeNode, b: TreeNode): number => {
  if (a.kind === 'leaf' && a.own) return -1
  if (b.kind === 'leaf' && b.own) return 1
  if (a.kind === 'folder' && a.ungrouped) return 1
  if (b.kind === 'folder' && b.ungrouped) return -1
  if (a.kind !== b.kind) return a.kind === 'folder' ? -1 : 1
  if (sort === 'name') return compareNames(a.name, b.name) || cmpStr(a.key, b.key)
  if (sort === 'name-desc') return compareNames(b.name, a.name) || cmpStr(b.key, a.key)
  return b.dateKey - a.dateKey || compareNames(a.name, b.name) || cmpStr(a.key, b.key)
}
const cmpStr = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0)

/** Returns a sorted copy. Folders before leaves; the own-secret leaf first; Ungrouped last. */
export function sortTree(nodes: TreeNode[], sort: SortMode): TreeNode[] {
  const cmp = siblingCompare(sort)
  return nodes
    .map((n) => (n.kind === 'folder' ? { ...n, children: sortTree(n.children, sort) } : n))
    .sort(cmp)
}

/** Case-insensitive substring match on the normalised full path. Empty query matches everything. */
export const matches = (path: string, query: string) => !query || path.toLowerCase().includes(query.toLowerCase())

/** Secrets whose full path contains the query. Rebuild the tree from the result so counts are matching counts. */
export function filterSecrets(secrets: Secret[], query: string): Secret[] {
  if (!query) return secrets
  return secrets.filter((s) => matches(segments(s.path).join('/'), query))
}
export const filterTree = (secrets: Secret[], query: string, sort: SortMode = 'name') => buildTree(filterSecrets(secrets, query), sort)

/** Match ranges [start, end) of the query within the full path string. */
export function matchRanges(fullPath: string, query: string): [number, number][] {
  if (!query) return []
  const hay = fullPath.toLowerCase()
  const q = query.toLowerCase()
  const out: [number, number][] = []
  for (let i = hay.indexOf(q); i !== -1; i = hay.indexOf(q, i + q.length)) out.push([i, i + q.length])
  return out
}

/** Part of each full-path match range that overlaps one segment, as ranges relative to the segment text.
 *  `segmentEnd` is the index just past the segment in the full path; separators are never included. */
export function segmentRanges(fullPath: string, segmentEnd: number, segmentLen: number, query: string): [number, number][] {
  const start = segmentEnd - segmentLen
  const out: [number, number][] = []
  for (const [s, e] of matchRanges(fullPath, query)) {
    const a = Math.max(s, start)
    const b = Math.min(e, segmentEnd)
    if (a < b) out.push([a - start, b - start])
  }
  return out
}

/** Highlight ranges for a node's own text. */
export function nodeRanges(node: TreeNode, query: string): [number, number][] {
  if (!query) return []
  if (node.kind === 'folder' && node.ungrouped) return []
  const full = node.kind === 'folder' ? node.path : node.path
  return segmentRanges(full, full.length, node.name.length, query)
}

export interface Row {
  node: TreeNode
  level: number
  setsize: number
  posinset: number
  parentKey: string | null
  open: boolean
}

/** Flatten the visible rows. When the only top-level node is the Ungrouped bucket its rows are shown without a header. */
export function flatten(nodes: TreeNode[], isOpen: (key: string) => boolean): Row[] {
  const out: Row[] = []
  const walk = (list: TreeNode[], level: number, parentKey: string | null) => {
    list.forEach((node, i) => {
      const open = node.kind === 'folder' && isOpen(node.key)
      out.push({ node, level, setsize: list.length, posinset: i + 1, parentKey, open })
      if (node.kind === 'folder' && open) walk(node.children, level + 1, node.key)
    })
  }
  if (nodes.length === 1 && nodes[0].kind === 'folder' && nodes[0].ungrouped) walk(nodes[0].children, 1, null)
  else walk(nodes, 1, null)
  return out
}

/** Every folder key in the tree. */
export function folderKeys(nodes: TreeNode[]): string[] {
  const out: string[] = []
  const walk = (list: TreeNode[]) => {
    for (const n of list) {
      if (n.kind === 'folder') {
        out.push(n.key)
        walk(n.children)
      }
    }
  }
  walk(nodes)
  return out
}

/** Folder keys that must be open to show the secret at `path`. */
export function ancestorKeys(path: string): string[] {
  const segs = segments(path)
  const out: string[] = []
  for (let i = 1; i <= segs.length; i++) out.push(segs.slice(0, i).join('/'))
  if (segs.length === 1) out.push(UNGROUPED_KEY)
  return out
}

/** Default open state when the user never toggled a folder. */
export function defaultOpen(total: number, selectedPath?: string): (key: string) => boolean {
  if (total <= DEFAULT_OPEN_MAX) return () => true
  const keep = new Set(selectedPath ? ancestorKeys(selectedPath) : [])
  return (key) => keep.has(key)
}

// ---- persistence ----

export interface Persisted {
  expanded: string[]
  collapsed: string[]
  /** Set by Expand all / Collapse all: the state of every folder not in an exception list. */
  base?: 'expanded' | 'collapsed'
  sort: SortMode
  group: GroupMode
}
export const emptyPersisted = (): Persisted => ({ expanded: [], collapsed: [], sort: 'name', group: 'folders' })

const strList = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string').slice(0, STORAGE_CAP) : [])

type StorageLike = Pick<Storage, 'getItem' | 'setItem'>
const defaultStorage = (): StorageLike | undefined => {
  try {
    return globalThis.localStorage
  } catch {
    return undefined
  }
}

export function loadPersisted(storage: StorageLike | undefined = defaultStorage()): Persisted {
  try {
    const raw = storage?.getItem(STORAGE_KEY)
    if (!raw) return emptyPersisted()
    const v = JSON.parse(raw) as Record<string, unknown>
    if (!v || typeof v !== 'object') return emptyPersisted()
    const base = v.base === 'expanded' || v.base === 'collapsed' ? v.base : undefined
    return {
      ...(base ? { base } : {}),
      expanded: strList(v.expanded),
      collapsed: strList(v.collapsed),
      sort: SORT_MODES.some((m) => m.value === v.sort) ? (v.sort as SortMode) : 'name',
      group: v.group === 'none' ? 'none' : 'folders',
    }
  } catch {
    return emptyPersisted()
  }
}

export function savePersisted(p: Persisted, storage: StorageLike | undefined = defaultStorage()): void {
  try {
    storage?.setItem(
      STORAGE_KEY,
      JSON.stringify({ ...p, expanded: p.expanded.slice(0, STORAGE_CAP), collapsed: p.collapsed.slice(0, STORAGE_CAP) }),
    )
  } catch {
    /* private mode / quota: keep working with in-memory state */
  }
}

/** Drop stored folder paths that no longer exist. Returns the same object when nothing changed. */
export function prunePersisted(p: Persisted, validKeys: Iterable<string>): Persisted {
  const valid = new Set(validKeys)
  const expanded = p.expanded.filter((k) => valid.has(k))
  const collapsed = p.collapsed.filter((k) => valid.has(k))
  if (expanded.length === p.expanded.length && collapsed.length === p.collapsed.length) return p
  return { ...p, expanded, collapsed }
}

export function isOpenFn(p: Persisted, fallback: (key: string) => boolean): (key: string) => boolean {
  const ex = new Set(p.expanded)
  const co = new Set(p.collapsed)
  return (key) => (ex.has(key) ? true : co.has(key) ? false : p.base ? p.base === 'expanded' : fallback(key))
}

/** Record an explicit user choice for one folder. */
export function setOpen(p: Persisted, key: string, open: boolean): Persisted {
  const rest = (l: string[]) => l.filter((k) => k !== key)
  return open
    ? { ...p, expanded: [...rest(p.expanded), key].slice(-STORAGE_CAP), collapsed: rest(p.collapsed) }
    : { ...p, collapsed: [...rest(p.collapsed), key].slice(-STORAGE_CAP), expanded: rest(p.expanded) }
}

/**
 * Expand all / Collapse all: sets the persisted base state and clears the exception lists, so it
 * works for any number of folders (the lists are capped for storage, the base is not).
 */
export function setAll(p: Persisted, open: boolean): Persisted {
  return { ...p, base: open ? 'expanded' : 'collapsed', expanded: [], collapsed: [] }
}
