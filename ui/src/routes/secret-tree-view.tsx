import { memo, useEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from 'react'
import { ChevronRight, ChevronsDownUp, ChevronsUpDown, Folder, FolderOpen, Inbox, KeyRound, Plus, Search, X } from 'lucide-react'
import { timeAgo, type Secret } from './api'
import { Mono } from './kit'
import {
  ancestorKeys, buildFlat, buildTree, defaultOpen, filterSecrets, flatten, folderKeys, folderPrefix, isOpenFn, loadPersisted, nodeRanges,
  prunePersisted, savePersisted, setAll, setOpen, SORT_MODES, type FolderNode, type GroupMode, type LeafNode,
  type Persisted, type Row, type SortMode, type TreeNode,
} from './secret-tree'

const DEBOUNCE_MS = 150
const pad = (level: number) => 8 + Math.min(level - 1, 5) * 14
const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? '' : 's'}`

function Marked({ text, ranges }: { text: string; ranges: [number, number][] }) {
  if (!ranges.length) return <>{text}</>
  const out: ReactNode[] = []
  let at = 0
  ranges.forEach(([s, e], i) => {
    if (s > at) out.push(text.slice(at, s))
    out.push(<mark key={i} className="rounded-sm bg-accent/20 text-fg">{text.slice(s, e)}</mark>)
    at = e
  })
  if (at < text.length) out.push(text.slice(at))
  return <>{out}</>
}

const rowFocus = '[li:focus-visible>&]:outline [li:focus-visible>&]:outline-2 [li:focus-visible>&]:outline-accent'

interface Handlers {
  onRowClick: (node: TreeNode) => void
  onKey: (e: KeyboardEvent<HTMLLIElement>, key: string) => void
  setRef: (key: string, el: HTMLLIElement | null) => void
  onFocusRow: (key: string) => void
  onCreate?: (prefix: string) => void
}

const Leaf = memo(function Leaf({ node, level, setsize, posinset, selected, query, sortDates, tabbable, h }: {
  node: LeafNode; level: number; setsize: number; posinset: number; selected: boolean; query: string; sortDates: boolean; tabbable: boolean; h: Handlers
}) {
  const ranges = nodeRanges(node, query)
  const s = node.secret
  return (
    <li
      ref={(el) => h.setRef(node.key, el)}
      role="treeitem"
      aria-level={level}
      aria-setsize={setsize}
      aria-posinset={posinset}
      aria-selected={selected}
      tabIndex={tabbable ? 0 : -1}
      title={node.path}
      className="outline-none focus-visible:outline-none"
      onKeyDown={(e) => h.onKey(e, node.key)}
      onFocus={(e) => e.target === e.currentTarget && h.onFocusRow(node.key)}
    >
      <div
        onClick={() => h.onRowClick(node)}
        className={`flex w-full cursor-pointer items-center gap-2 rounded-md py-1.5 pr-2 text-left text-sm max-shell:min-h-11 hover:bg-surface-2 ${rowFocus} ${selected ? 'bg-surface-2 text-fg' : 'text-muted'}`}
        style={{ paddingLeft: pad(level) + 14 }}
      >
        <KeyRound aria-hidden className="size-3.5 shrink-0 text-accent-text" />
        <Mono className="truncate"><Marked text={node.name} ranges={ranges} />{node.own && <span className="ml-1 text-muted">(secret)</span>}</Mono>
        {s.status === 'pending_activation' ? (
          <span className="ml-auto text-xs text-accent-text">pending</span>
        ) : sortDates ? (
          <span className="ml-auto text-xs text-muted">{timeAgo(node.dateKey ? new Date(node.dateKey).toISOString() : s.created_at)}</span>
        ) : null}
      </div>
    </li>
  )
})

export interface RevealRequest {
  path: string
  n: number
}

export function SecretTree({ secrets, loaded = true, loading = false, selectedId, onSelect, selectedFolder, onSelectFolder, reveal, onCreateIn }: {
  secrets: Secret[]
  loaded?: boolean
  loading?: boolean
  selectedId?: string | null
  onSelect: (s: Secret) => void
  /** Folder path whose detail is open (a folder row is selected as well as toggled). */
  selectedFolder?: string | null
  onSelectFolder?: (path: string) => void
  /** Ask the tree to show (and persist the ancestors of) a path, e.g. a just-created secret. */
  reveal?: RevealRequest
  /** Shows a "+" on each folder; called with the folder's path prefix (e.g. "apps/web/"). */
  onCreateIn?: (prefix: string) => void
}) {
  const [ps, setPs] = useState<Persisted>(loadPersisted)
  const [input, setInput] = useState('')
  const [query, setQuery] = useState('')
  const [overlay, setOverlay] = useState<Map<string, boolean>>(() => new Map())
  const [sticky, setSticky] = useState<Set<string>>(() => new Set())
  const [focusKey, setFocusKey] = useState<string | null>(null)
  const refs = useRef(new Map<string, HTMLLIElement>())
  const searchRef = useRef<HTMLInputElement>(null)
  const lastFocused = useRef<string | null>(null)
  const prevParents = useRef(new Map<string, string | null>())
  const typeahead = useRef({ text: '', at: 0 })

  const searching = query !== ''
  const grouped = ps.group === 'folders'
  const total = secrets.length

  useEffect(() => savePersisted(ps), [ps])

  // debounce the query; clearing is instant. A new query always restarts fully expanded.
  useEffect(() => {
    if (input === query) return
    const t = setTimeout(() => {
      setQuery(input)
      setOverlay(new Map())
    }, input === '' ? 0 : DEBOUNCE_MS)
    return () => clearTimeout(t)
  }, [input, query])

  const shown = useMemo(() => filterSecrets(secrets, query), [secrets, query])
  const tree = useMemo(() => (grouped ? buildTree(shown, ps.sort) : []), [grouped, shown, ps.sort])
  const flat = useMemo(() => (grouped ? [] : buildFlat(shown, ps.sort)), [grouped, shown, ps.sort])
  const fullKeys = useMemo(() => folderKeys(buildTree(secrets)), [secrets])

  // forget stored folder paths that no longer exist
  useEffect(() => {
    if (loaded) setPs((p) => prunePersisted(p, fullKeys))
  }, [loaded, fullKeys])

  const selectedPath = useMemo(() => secrets.find((s) => s.id === selectedId)?.path, [secrets, selectedId])

  const isOpen = useMemo(() => {
    if (searching) return (key: string) => overlay.get(key) ?? true
    const base = defaultOpen(total, selectedPath)
    return isOpenFn(ps, (key) => base(key) || sticky.has(key))
  }, [searching, overlay, ps, total, sticky, selectedPath])

  const rows: Row[] = useMemo(
    () =>
      grouped
        ? flatten(tree, isOpen)
        : flat.map((node, i) => ({ node, level: 1, setsize: flat.length, posinset: i + 1, parentKey: null, open: false })),
    [grouped, tree, flat, isOpen],
  )
  const index = useMemo(() => new Map(rows.map((r, i) => [r.node.key, i])), [rows])

  const selectedKey = useMemo(() => rows.find((r) => r.node.kind === 'leaf' && r.node.secret.id === selectedId)?.node.key, [rows, selectedId])
  const tabKey = focusKey && index.has(focusKey) ? focusKey : selectedKey ?? rows[0]?.node.key

  const onlyUngrouped = grouped && tree.length === 1 && tree[0].kind === 'folder' && tree[0].ungrouped
  const expandable = grouped && !onlyUngrouped && folderKeys(tree).length > 0

  // keep focus inside the tree when the focused row disappears (collapse, filter)
  useEffect(() => {
    const last = lastFocused.current
    if (last && !index.has(last) && prevParents.current.has(last) && document.activeElement === document.body) {
      let k: string | null | undefined = prevParents.current.get(last)
      while (k && !index.has(k)) k = prevParents.current.get(k)
      const target = k ?? rows[0]?.node.key
      if (target) {
        lastFocused.current = target
        setFocusKey(target)
        refs.current.get(target)?.focus()
      } else searchRef.current?.focus()
    }
    prevParents.current = new Map(rows.map((r) => [r.node.key, r.parentKey]))
  }, [rows, index])

  // reveal a just-created secret
  const latest = useRef({ secrets })
  latest.current = { secrets }
  useEffect(() => {
    if (!reveal) return
    setInput('')
    setQuery('')
    setOverlay(new Map())
    const keys = new Set(folderKeys(buildTree(latest.current.secrets)))
    const want = ancestorKeys(reveal.path).filter((k) => keys.has(k))
    setPs((p) => want.reduce((acc, k) => setOpen(acc, k, true), p))
  }, [reveal?.n]) // eslint-disable-line react-hooks/exhaustive-deps

  // "/" focuses search
  useEffect(() => {
    const onDoc = (e: globalThis.KeyboardEvent) => {
      if (e.key !== '/' || e.ctrlKey || e.metaKey || e.altKey) return
      const t = e.target as HTMLElement | null
      if (t && (/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName) || t.isContentEditable)) return
      e.preventDefault()
      searchRef.current?.focus()
    }
    document.addEventListener('keydown', onDoc)
    return () => document.removeEventListener('keydown', onDoc)
  }, [])

  const toggle = (key: string, open: boolean) => {
    if (searching) setOverlay((o) => new Map(o).set(key, open))
    else setPs((p) => setOpen(p, key, open))
  }
  const setEvery = (open: boolean) => {
    if (searching) setOverlay(new Map(folderKeys(tree).map((k) => [k, open] as const)))
    else setPs((p) => setAll(p, open))
  }
  const select = (n: LeafNode) => {
    onSelect(n.secret)
    setSticky((s) => new Set([...s, ...ancestorKeys(n.secret.path)]))
  }
  const focusRow = (key: string | undefined) => {
    if (!key) return
    setFocusKey(key)
    lastFocused.current = key
    refs.current.get(key)?.focus()
  }
  const clearSearch = () => {
    setInput('')
    setQuery('')
    setOverlay(new Map())
  }

  const live: Handlers = {
    onRowClick: (n) => {
      focusRow(n.key)
      if (n.kind === 'folder') {
        toggle(n.key, !isOpen(n.key))
        if (!n.ungrouped) onSelectFolder?.(n.path)
      } else select(n)
    },
    setRef: (key, el) => {
      if (el) refs.current.set(key, el)
      else refs.current.delete(key)
    },
    onCreate: onCreateIn,
    onFocusRow: (key) => {
      lastFocused.current = key
      setFocusKey(key)
    },
    onKey: (e, key) => {
      if (e.target !== e.currentTarget || e.ctrlKey || e.metaKey || e.altKey) return
      if (e.key === '/') {
        e.preventDefault()
        e.stopPropagation()
        searchRef.current?.focus()
        return
      }
      e.stopPropagation()
      const i = index.get(key)
      if (i === undefined) return
      const row = rows[i]
      const node = row.node
      const folder = node.kind === 'folder' ? node : null
      const stop = () => e.preventDefault()
      switch (e.key) {
        case 'ArrowDown': stop(); focusRow(rows[i + 1]?.node.key); return
        case 'ArrowUp': stop(); focusRow(rows[i - 1]?.node.key); return
        case 'Home': stop(); focusRow(rows[0]?.node.key); return
        case 'End': stop(); focusRow(rows[rows.length - 1]?.node.key); return
        case 'ArrowRight':
          stop()
          if (folder) {
            if (!row.open) toggle(key, true)
            else focusRow(folder.children[0]?.key)
          }
          return
        case 'ArrowLeft':
          stop()
          if (folder && row.open) toggle(key, false)
          else if (row.parentKey) focusRow(row.parentKey)
          return
        case 'Enter':
        case ' ':
          stop()
          if (folder) {
            toggle(key, !row.open)
            if (!folder.ungrouped) onSelectFolder?.(folder.path)
          } else select(node as LeafNode)
          return
        case '+':
          if (folder && !folder.ungrouped && onCreateIn) {
            stop()
            onCreateIn(folderPrefix(folder.path))
          }
          return
        case '*':
          stop()
          for (const r of rows) if (r.parentKey === row.parentKey && r.node.kind === 'folder' && !r.open) toggle(r.node.key, true)
          return
      }
      if (e.key.length === 1) {
        const now = Date.now()
        const ta = typeahead.current
        ta.text = (now - ta.at > 500 ? '' : ta.text) + e.key.toLowerCase()
        ta.at = now
        const order = [...rows.slice(i + (ta.text.length > 1 ? 0 : 1)), ...rows.slice(0, i + 1)]
        focusRow(order.find((r) => r.node.name.toLowerCase().startsWith(ta.text))?.node.key)
      }
    },
  }
  // Stable identity so memo(Leaf) can skip unchanged rows; always delegates to the latest closures.
  const liveRef = useRef(live)
  liveRef.current = live
  const h = useMemo<Handlers>(
    () => ({
      onRowClick: (n) => liveRef.current.onRowClick(n),
      onKey: (e, key) => liveRef.current.onKey(e, key),
      setRef: (key, el) => liveRef.current.setRef(key, el),
      onFocusRow: (key) => liveRef.current.onFocusRow(key),
      onCreate: onCreateIn ? (p) => liveRef.current.onCreate?.(p) : undefined,
    }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [!!onCreateIn],
  )
  const sortDates = ps.sort === 'rotated' || ps.sort === 'created'

  const renderList = (nodes: TreeNode[], level: number): ReactNode =>
    nodes.map((node, i) => {
      if (node.kind === 'leaf') {
        return (
          <Leaf key={node.key} node={node} level={level} setsize={nodes.length} posinset={i + 1}
            selected={node.secret.id === selectedId} query={query} sortDates={sortDates} tabbable={tabKey === node.key} h={h} />
        )
      }
      return <FolderItem key={node.key} node={node} selected={!node.ungrouped && node.path === selectedFolder} level={level} setsize={nodes.length} posinset={i + 1} open={isOpen(node.key)} query={query} tabbable={tabKey === node.key} h={h}>
        {isOpen(node.key) && <ul role="group">{renderList(node.children, level + 1)}</ul>}
      </FolderItem>
    })

  const summary = searching ? `${shown.length} of ${total} match` : plural(total, 'secret')

  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-col gap-2 px-1 pt-1">
        <div className="relative">
          <Search aria-hidden className="pointer-events-none absolute left-2.5 top-2.5 size-4 text-muted" />
          <input
            ref={searchRef}
            type="search"
            aria-label="Search secrets"
            placeholder="Search secrets…"
            autoComplete="off"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Escape' && input) {
                e.preventDefault()
                clearSearch()
              } else if (e.key === 'ArrowDown') {
                e.preventDefault()
                focusRow(tabKey)
              }
            }}
            className="h-9 w-full rounded-md border border-border bg-surface max-shell:h-11 pl-8 pr-8 text-sm text-fg placeholder:text-muted [&::-webkit-search-cancel-button]:hidden"
          />
          {input && (
            <button type="button" aria-label="Clear search text" onClick={clearSearch} className="absolute right-1.5 top-1.5 grid size-6 max-shell:right-1 max-shell:top-1 max-shell:size-9 cursor-pointer place-items-center rounded text-muted hover:text-fg">
              <X aria-hidden className="size-4" />
            </button>
          )}
        </div>
        <div className="flex items-center gap-1">
          <select
            aria-label="Sort secrets"
            value={ps.sort}
            onChange={(e) => setPs((p) => ({ ...p, sort: e.target.value as SortMode }))}
            className="h-8 max-shell:h-11 min-w-0 flex-1 rounded-md border border-border bg-surface px-2 text-xs text-fg"
          >
            {SORT_MODES.map((m) => <option key={m.value} value={m.value}>{m.label}</option>)}
          </select>
          <select
            aria-label="Group by"
            value={ps.group}
            onChange={(e) => setPs((p) => ({ ...p, group: e.target.value as GroupMode }))}
            className="h-8 max-shell:h-11 rounded-md border border-border bg-surface px-2 text-xs text-fg"
          >
            <option value="folders">Folders</option>
            <option value="none">None</option>
          </select>
          <button type="button" aria-label="Collapse all folders" title="Collapse all folders" disabled={!expandable} onClick={() => setEvery(false)}
            className="grid size-8 max-shell:size-11 cursor-pointer place-items-center rounded-md border border-border text-muted hover:text-fg disabled:cursor-not-allowed disabled:opacity-40">
            <ChevronsDownUp aria-hidden className="size-4" />
          </button>
          <button type="button" aria-label="Expand all folders" title="Expand all folders" disabled={!expandable} onClick={() => setEvery(true)}
            className="grid size-8 max-shell:size-11 cursor-pointer place-items-center rounded-md border border-border text-muted hover:text-fg disabled:cursor-not-allowed disabled:opacity-40">
            <ChevronsUpDown aria-hidden className="size-4" />
          </button>
        </div>
        <p role="status" aria-live="polite" className="text-xs text-muted">{loading ? '' : summary}</p>
      </div>
      {loading ? (
        <div aria-busy="true" aria-label="Loading secrets" className="flex flex-col gap-1.5 p-1">
          {Array.from({ length: 8 }, (_, i) => <div key={i} className="h-6 animate-pulse rounded-md bg-surface-2" />)}
        </div>
      ) : searching && shown.length === 0 ? (
        <div className="flex flex-col items-start gap-2 px-2 py-3 text-sm text-muted">
          <p>No secrets match “{query}”</p>
          <button type="button" onClick={clearSearch} className="cursor-pointer rounded-md border border-border px-3 py-1 text-xs text-fg max-shell:min-h-11 hover:bg-surface-2">Clear search</button>
        </div>
      ) : (
        <ul role="tree" aria-label="Secrets">
          {grouped
            ? renderList(onlyUngrouped ? (tree[0] as FolderNode).children : tree, 1)
            : flat.map((n, i) => (
                <Leaf key={n.key} node={n} level={1} setsize={flat.length} posinset={i + 1} selected={n.secret.id === selectedId}
                  query={query} sortDates={sortDates} tabbable={tabKey === n.key} h={h} />
              ))}
        </ul>
      )}
    </div>
  )
}

function FolderItem({ node, selected, level, setsize, posinset, open, query, tabbable, h, children }: {
  node: FolderNode; selected: boolean; level: number; setsize: number; posinset: number; open: boolean; query: string; tabbable: boolean; h: Handlers; children: ReactNode
}) {
  const ranges = nodeRanges(node, query)
  const label = node.ungrouped ? `Ungrouped secrets, ${plural(node.count, 'secret')}` : `${node.name}, ${plural(node.count, 'secret')}`
  const Icon = node.ungrouped ? Inbox : open ? FolderOpen : Folder
  return (
    <li
      ref={(el) => h.setRef(node.key, el)}
      role="treeitem"
      aria-level={level}
      aria-setsize={setsize}
      aria-posinset={posinset}
      aria-expanded={open}
      aria-selected={selected}
      aria-label={label}
      tabIndex={tabbable ? 0 : -1}
      title={node.ungrouped ? undefined : node.path}
      className="outline-none focus-visible:outline-none"
      onKeyDown={(e) => h.onKey(e, node.key)}
      onFocus={(e) => e.target === e.currentTarget && h.onFocusRow(node.key)}
    >
      <div
        onClick={() => h.onRowClick(node)}
        className={`flex w-full cursor-pointer items-center gap-2 rounded-md py-1.5 pr-2 text-sm max-shell:min-h-11 hover:bg-surface-2 ${selected ? 'bg-surface-2 text-fg' : 'text-muted'} ${rowFocus}`}
        style={{ paddingLeft: pad(level) }}
      >
        <ChevronRight aria-hidden className={`size-3 shrink-0 ${open ? 'rotate-90' : ''}`} />
        <Icon aria-hidden className="size-3.5 shrink-0" />
        <Mono className={`truncate ${node.ungrouped ? 'italic' : ''}`}><Marked text={node.name} ranges={ranges} /></Mono>
        <span aria-hidden className="ml-auto rounded-full bg-surface-2 px-1.5 text-xs tabular-nums text-muted">{node.count}</span>
        {h.onCreate && !node.ungrouped && (
          <button
            type="button"
            tabIndex={-1}
            aria-label={`Create secret in ${folderPrefix(node.path)}`}
            title={`Create secret in ${folderPrefix(node.path)}`}
            onClick={(e) => { e.stopPropagation(); h.onCreate?.(folderPrefix(node.path)) }}
            className="tv-tap grid size-5 shrink-0 cursor-pointer place-items-center rounded text-muted hover:bg-surface hover:text-fg focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent"
          >
            <Plus aria-hidden className="size-3.5" />
          </button>
        )}
      </div>
      {children}
    </li>
  )
}

