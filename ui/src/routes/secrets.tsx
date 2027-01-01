import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, Copy, KeyRound, Plus } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Link } from '@tanstack/react-router'
import { api, timeAgo, type Agent, type PolicyEntryRef, type Secret, type SecretKind, type SecretUse, type SecretUseReport, type SecretVersion } from './api'
import { idlePaths, lastUsedText, noUseText } from './secret-use-model'
import { Badge, Empty, ErrorNote, Field, Mono, PageHeader } from './kit'
import { authorName } from './secret-meta'
import { useNow } from './hooks'
import { SecretTree, type RevealRequest } from './secret-tree-view'
import { WhoCanUse } from './access-view'
import { MoveSecrets } from './secret-move'
import { DeleteSecrets } from './secret-delete'
import { DeletePolicyPlan } from './secret-delete-policy'
import { DeleteModeChoice } from './secret-delete-mode'

export const REVEAL_SECONDS = 30
const COPIED_MS = 2000

/** Legacy copy without touching the DOM: a one-shot `copy` listener supplies the data, so the
 *  plaintext never sits in a node (a MutationObserver could read it) and focus is not moved. */
function execCommandCopy(text: string): void {
  let handled = false
  const onCopy = (e: ClipboardEvent) => {
    if (!e.clipboardData) return
    e.clipboardData.setData('text/plain', text)
    e.preventDefault()
    handled = true
  }
  document.addEventListener('copy', onCopy, { once: true })
  try {
    if (!document.execCommand('copy') || !handled) throw new Error('The clipboard is unavailable in this browser.')
  } finally {
    document.removeEventListener('copy', onCopy)
  }
}

/** Writes the value (resolved later) to the clipboard. Must be CALLED synchronously from the click
 *  handler: Firefox and Safari need transient activation, which a passkey ceremony outlasts. When
 *  ClipboardItem exists the write is started immediately with a promise of the Blob; otherwise we
 *  wait for the value and use writeText, then the copy-event fallback. */
export async function writeClipboard(value: Promise<string>): Promise<void> {
  const clip = typeof navigator === 'undefined' ? undefined : navigator.clipboard
  if (clip?.write && typeof ClipboardItem !== 'undefined') {
    const blob = value.then((v) => new Blob([v], { type: 'text/plain' }))
    try {
      await clip.write([new ClipboardItem({ 'text/plain': blob })])
      return
    } catch {
      // A reveal failure (wrong or cancelled passkey) must surface as itself, not as a clipboard error.
      await value
    }
  }
  const text = await value
  try {
    if (!clip?.writeText) throw new Error('no async clipboard')
    await clip.writeText(text)
  } catch {
    execCommandCopy(text)
  }
}

/** Plaintext lives only in component state: it is cleared after 30 s, on unmount, and when the
 *  secret changes. The mutation result is reset at the same moments and gcTime is 0, so it never
 *  lingers in react-query's mutation cache either. */
export function Reveal({ secret }: { secret: Secret }) {
  const [shown, setShown] = useState<{ value: string; version: number; until: number } | null>(null)
  const now = useNow(250)
  const reveal = useMutation({
    mutationFn: () => api.revealSecret(secret.id),
    gcTime: 0,
    onSuccess: (r) => setShown({ value: r.value, version: r.version, until: Date.now() + REVEAL_SECONDS * 1000 }),
  })
  const { reset } = reveal
  // Same api.revealSecret call (and so the same passkey step-up and its server-side caching) as Reveal.
  // The plaintext goes straight to the clipboard; the mutation resolves to void so it is never kept in
  // state, the mutation cache or the DOM.
  // The write is started synchronously in the click (see writeClipboard). aria-disabled + a guard
  // instead of `disabled`, so the focused button keeps focus.
  const [copyState, setCopyState] = useState<{ status: 'idle' | 'pending' | 'done' | 'error'; error?: unknown }>({ status: 'idle' })
  const copying = useRef(false)
  const live = useRef({ mounted: true, id: secret.id })
  live.current.id = secret.id
  useEffect(() => {
    const l = live.current
    l.mounted = true
    return () => {
      l.mounted = false
    }
  }, [])
  const startCopy = () => {
    if (copying.current) return
    copying.current = true
    reset()
    setCopyState({ status: 'pending' })
    const id = secret.id
    const stale = () => !live.current.mounted || live.current.id !== id
    const value = api.revealSecret(id).then((r) => {
      if (stale()) throw new Error('cancelled') // component gone or another secret: never write it
      return r.value
    })
    value.catch(() => {}) // the rejection is reported through writeClipboard below
    writeClipboard(value).then(
      () => {
        copying.current = false
        if (!stale()) setCopyState({ status: 'done' })
      },
      (error) => {
        copying.current = false
        if (!stale()) setCopyState({ status: 'error', error })
      },
    )
  }
  const copyDone = copyState.status === 'done'
  useEffect(() => {
    if (!copyDone) return
    const t = setTimeout(() => setCopyState({ status: 'idle' }), COPIED_MS)
    return () => clearTimeout(t)
  }, [copyDone])
  const hide = useCallback(() => {
    setShown(null)
    reset()
  }, [reset])
  useEffect(() => {
    if (!shown) return
    const t = setTimeout(hide, Math.max(0, shown.until - Date.now()))
    return () => clearTimeout(t)
  }, [shown, hide])
  useEffect(() => hide, [hide, secret.id])
  const left = shown ? Math.max(0, Math.ceil((shown.until - now) / 1000)) : 0
  const copyButton = (
    <>
      <Button size="sm" variant="secondary" aria-disabled={copyState.status === 'pending' || undefined} onClick={startCopy}>
        {copyDone ? <Check aria-hidden className="size-4" /> : <Copy aria-hidden className="size-4" />}
        Copy value
      </Button>
      <span role="status" className="sr-only">{copyDone ? 'Copied to the clipboard' : ''}</span>
    </>
  )
  return (
    <div>
      <ErrorNote error={reveal.error ?? copyState.error} />
      {shown ? (
        <div className="flex flex-col gap-2">
          <code data-testid="revealed-value" className="break-all rounded-md border border-border bg-surface-2 p-3 font-mono text-sm">{shown.value}</code>
          <div className="flex items-center gap-3 text-xs text-muted">
            <span role="status">Hides in {left}s</span>
            <Button size="sm" variant="secondary" onClick={hide}>Hide now</Button>
            {copyButton}
          </div>
        </div>
      ) : (
        <div className="flex items-center gap-2">
          <Button size="sm" variant="secondary" onClick={() => {
              setCopyState((c) => (c.status === 'error' ? { status: 'idle' } : c))
              reveal.mutate()
            }} disabled={reveal.isPending}>Reveal value</Button>
          {copyButton}
        </div>
      )}
    </div>
  )
}

/** Presentational: one row per version. Roll back is offered only where the server says can_rollback. */
export function VersionsList({
  versions,
  agents,
  onRollback,
  busy,
}: {
  versions: SecretVersion[]
  agents: Pick<Agent, 'id' | 'name'>[]
  onRollback: (version: number) => void
  busy?: boolean
}) {
  return (
    <div className="overflow-x-auto">
    <table className="w-full text-sm">
      <caption className="sr-only">Secret versions, newest first</caption>
      <thead className="border-b border-border text-left text-xs text-muted">
        <tr>
          <th className="py-1.5 pr-3 font-medium">Version</th>
          <th className="py-1.5 pr-3 font-medium">Status</th>
          <th className="py-1.5 pr-3 font-medium">Author</th>
          <th className="py-1.5 pr-3 font-medium">Created</th>
          <th className="py-1.5 pr-3 font-medium">Fingerprint</th>
          <th className="py-1.5 font-medium"><span className="sr-only">Actions</span></th>
        </tr>
      </thead>
      <tbody>
        {versions.map((v) => (
          <tr key={v.version} className="border-b border-border last:border-0" data-testid={`version-row-${v.version}`}>
            <td className="py-1.5 pr-3"><Badge tone={v.current ? 'ok' : 'mute'}>v{v.version}{v.current ? ' · current' : ''}</Badge></td>
            <td className="py-1.5 pr-3">{v.status === 'pending_activation' ? 'pending activation' : v.status}</td>
            <td className="py-1.5 pr-3">{authorName(v.created_by, agents)}</td>
            <td className="py-1.5 pr-3 text-muted">{timeAgo(v.created_at)}</td>
            <td className="py-1.5 pr-3">{v.fingerprint ? <Mono>{v.fingerprint}</Mono> : <span className="text-muted">—</span>}</td>
            <td className="py-1.5 text-right">
              {v.can_rollback && (
                <Button size="sm" variant="secondary" data-testid={`rollback-v${v.version}`} aria-label={`Roll back to v${v.version}`} disabled={busy} onClick={() => onRollback(v.version)}>
                  Roll back
                </Button>
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
    </div>
  )
}

function VersionsPanel({ secret }: { secret: Secret }) {
  const qc = useQueryClient()
  const versions = useQuery({ queryKey: ['secrets', secret.id, 'versions', secret.current_version, secret.pending_version ?? 0], queryFn: () => api.secretVersions(secret.id) })
  const agents = useQuery({ queryKey: ['agents'], queryFn: api.agents })
  const rollback = useMutation({
    mutationFn: (v: number) => api.rollbackSecret(secret.id, v),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['secrets'] }),
  })
  return (
    <section aria-label="Versions">
      <h3 className="mb-2 text-sm font-medium">Versions</h3>
      <ErrorNote error={versions.error ?? rollback.error} />
      {versions.data && <VersionsList versions={versions.data} agents={agents.data ?? []} busy={rollback.isPending} onRollback={(v) => rollback.mutate(v)} />}
      <p className="mt-2 text-xs text-muted">An older version stays available to roll back to for 30 days after a rotation.</p>
    </section>
  )
}

function FolderDetail({ path, count }: { path: string; count: number }) {
  return (
    <Card className="relative flex min-w-0 flex-col gap-5 overflow-x-auto p-5" aria-label={`Folder ${path}`}>
      <div>
        <h2 className="font-mono text-sm font-medium">{path}/</h2>
        <p className="mt-1 text-xs text-muted">Folder · {count} {count === 1 ? 'secret' : 'secrets'} in total</p>
      </div>
      <WhoCanUse key={path} path={path} scope="folder" />
    </Card>
  )
}

export function Detail({ secret, usedBy, use, useReport, onMove }: { secret: Secret; usedBy: string[]; use?: SecretUse; useReport?: SecretUseReport; onMove?: () => void }) {
  const qc = useQueryClient()
  const [value, setValue] = useState('')
  const referencedBy = use ? use.referenced_by : usedBy
  const rotate = useMutation({
    mutationFn: () => api.rotateSecret(secret.id, value),
    onSuccess: async () => {
      setValue('')
      await qc.invalidateQueries({ queryKey: ['secrets'] })
    },
  })
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [deleteAnyway, setDeleteAnyway] = useState(false)
  const [keepCreate, setKeepCreate] = useState(false)
  const [cleared, setCleared] = useState<PolicyEntryRef[]>([])
  // The server says what to warn about (who can reach the secret, recent use) and which policy entries go with the
  // secret; the console only shows it. The delete is the same plan as the batch delete, for one secret.
  // The ticked folder entries are part of the preview: a tick asks for a new one, and Delete waits for it.
  const [destroy, setDestroy] = useState(false)
  const clearedKey = JSON.stringify(cleared)
  const delPreview = useQuery({
    queryKey: ['secrets', secret.id, 'delete-preview', keepCreate, clearedKey, destroy],
    queryFn: () => {
      const sel = { paths: [secret.path], prefixes: [] as string[] }
      const choices = { ...(destroy ? { destroy } : {}), ...(keepCreate ? { keepCreate } : {}), ...(cleared.length ? { clearEmpty: cleared } : {}) }
      return Object.keys(choices).length ? api.previewDeleteSecrets(sel, choices) : api.previewDeleteSecrets(sel)
    },
    enabled: confirmDelete,
    retry: false,
    gcTime: 0,
    placeholderData: keepPreviousData,
  })
  const del = useMutation({
    mutationFn: () => api.applyDeleteSecrets([secret.id], delPreview.data, { keepCreate, clearEmpty: cleared, ...(destroy ? { destroy } : {}) }),
    onSuccess: () => Promise.all([qc.invalidateQueries({ queryKey: ['secrets'] }), qc.invalidateQueries({ queryKey: ['policy'] }), qc.invalidateQueries({ queryKey: ['access'] })]),
  })
  const delWarnings = delPreview.data?.secrets.find((s) => s.id === secret.id)?.warnings ?? []
  const delProfiles = delPreview.data?.secrets.find((s) => s.id === secret.id)?.profiles ?? []
  // A preview that failed is not "no warnings": the delete stays off until it loads (Retry) or the operator ticks Delete anyway.
  // A plan that is still the one for the previous ticks is not the plan on screen: Delete waits for the new one.
  const delReady = !delPreview.isPending && !delPreview.isPlaceholderData && (delPreview.isError ? deleteAnyway : delWarnings.length === 0 || deleteAnyway)
  const onRotate = (e: FormEvent) => {
    e.preventDefault()
    rotate.mutate()
  }
  const pending = secret.status === 'pending_activation'
  return (
    <Card className="relative flex min-w-0 flex-col gap-5 overflow-x-auto p-5" aria-label={`Secret ${secret.path}`}>
      <div>
        <h2 className="font-mono text-sm font-medium">{secret.path}</h2>
        <p className="mt-1 text-xs text-muted">{secret.kind} · created {timeAgo(secret.created_at)} · rotated {timeAgo(secret.rotated_at)}</p>
        <div className="mt-2 flex flex-wrap items-center gap-1.5">
          <Badge data-testid="secret-origin">origin: {secret.origin ?? 'operator'}</Badge>
          {pending ? (
            <Badge tone="warn" data-testid="secret-status">pending activation{secret.pending_version ? ` · v${secret.pending_version}` : ''}</Badge>
          ) : (
            <Badge tone="ok" data-testid="secret-status">active</Badge>
          )}
          {secret.agent_written && <Badge tone="warn" data-testid="agent-written-badge">agent-written</Badge>}
        </div>
        {pending && (
          <p className="mt-2 text-sm">
            An agent wrote this secret. It is not usable until you approve it.{' '}
            {secret.pending_approval_id ? <Link to="/approvals" className="text-accent-text underline underline-offset-2">Review in Approvals</Link> : null}
          </p>
        )}
      </div>
      <WhoCanUse key={secret.path} path={secret.path} scope="secret" />
      <VersionsPanel secret={secret} />
      <section>
        <h3 className="mb-2 text-sm font-medium">Last used</h3>
        <p className="text-sm" data-testid="secret-last-used">{lastUsedText(use, useReport)}</p>
        {use && use.uses_90d > 0 && <p className="mt-1 text-xs text-muted">{use.uses_90d} {use.uses_90d === 1 ? 'use' : 'uses'} in the last 90 days{use.last_used_via === 'reveal' ? ' (a reveal by an operator counts as use)' : ''}.</p>}
        {use && use.referenced_by.length > 0 && <p className="mt-1 text-xs text-muted" data-testid="secret-used-by-service">Used by a service: a service or lease reads it through the broker, and that use is not recorded per secret, so it is never listed as unused.</p>}
        {use && use.earlier_references.length > 0 && <p className="mt-1 text-xs text-muted" data-testid="secret-earlier-reference">Referenced earlier in this period by {use.earlier_references.join(', ')}, which no longer does, so it is not listed as unused.</p>}
      </section>
      <section>
        <h3 className="mb-2 text-sm font-medium">Services that reference this secret</h3>
        {referencedBy.length ? <div className="flex flex-wrap gap-1.5">{referencedBy.map((s) => <Badge key={s}>{s}</Badge>)}</div> : <p className="text-sm text-muted">No service references this secret.</p>}
      </section>
      {secret.current_version > 0 && (
        <section>
          <h3 className="mb-2 text-sm font-medium">Reveal</h3>
          <Reveal key={secret.id + ':' + secret.current_version} secret={secret} />
        </section>
      )}
      <section>
        <h3 className="mb-2 text-sm font-medium">Rotate</h3>
        <form onSubmit={onRotate} className="flex gap-2">
          <Input type="password" autoComplete="off" aria-label="New value" placeholder="New value" value={value} onChange={(e) => setValue(e.target.value)} required />
          <Button type="submit" size="sm" disabled={rotate.isPending}>Rotate</Button>
        </form>
        <div className="mt-2"><ErrorNote error={rotate.error} /></div>
      </section>
      <div className="flex flex-wrap items-center gap-2">
        {!confirmDelete && <Button size="sm" variant="ghost" className="text-bad" onClick={() => { del.reset(); setDeleteAnyway(false); setKeepCreate(false); setCleared([]); setDestroy(false); setConfirmDelete(true) }}>Delete secret</Button>}
        {onMove && secret.origin !== 'agent' && !secret.path.startsWith('restricted/') && <Button size="sm" variant="secondary" data-testid="rename-secret" onClick={onMove}>Move / rename…</Button>}
        <ErrorNote error={del.error} />
      </div>
      {confirmDelete && (
        <div role="alertdialog" aria-labelledby="del-h" data-testid="delete-confirm" className="flex flex-col gap-2 rounded-md border border-bad/40 bg-bad/10 p-3 text-sm">
          <p id="del-h" className="font-medium">Delete <Mono>{secret.path}</Mono>? It is gone for every agent.</p>
          <p className="text-xs text-muted">All versions go together. To keep the secret and only take access away from an agent, use Remove access under Who can use this.</p>
          <DeleteModeChoice plan={delPreview.data} destroy={destroy} onDestroy={setDestroy} disabled={del.isPending} name="delete-mode-single" />
          {delPreview.isError && (
            <div data-testid="delete-preview-error" className="flex flex-col gap-1 text-xs">
              <ErrorNote error={delPreview.error} />
              <p>The check of who can use this secret and when it was last used did not load.</p>
              <div className="flex flex-wrap items-center gap-3">
                <Button size="sm" variant="secondary" onClick={() => { setDeleteAnyway(false); void delPreview.refetch() }} disabled={delPreview.isFetching}>Retry</Button>
                <label className="flex items-center gap-2 font-medium text-bad">
                  <input type="checkbox" checked={deleteAnyway} onChange={(e) => setDeleteAnyway(e.target.checked)} />
                  Delete anyway, without that check
                </label>
              </div>
            </div>
          )}
          {delPreview.data && (
            <div data-testid="delete-warnings" className="flex flex-col gap-1 text-xs">
              <p>{delProfiles.length ? <>Profiles that can use it now: {delProfiles.map((p) => <Badge key={p}>{p}</Badge>)}</> : 'No profile can use it now.'}</p>
              {delWarnings.length > 0 && (
                <label className="flex items-center gap-2 font-medium text-bad">
                  <input type="checkbox" checked={deleteAnyway} onChange={(e) => setDeleteAnyway(e.target.checked)} />
                  Delete anyway: {delWarnings.join('; ')}
                </label>
              )}
            </div>
          )}
          {delPreview.data && <DeletePolicyPlan plan={delPreview.data} keepCreate={keepCreate} onKeepCreate={(v) => { setKeepCreate(v); setCleared([]) }} cleared={cleared} onCleared={setCleared} />}
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="ghost" className="text-bad" onClick={() => del.mutate()} disabled={del.isPending || !delReady}>{del.isPending ? 'Waiting for passkey…' : destroy ? 'Destroy now with passkey' : delPreview.data?.trash === false ? 'Delete permanently with passkey' : 'Move to Trash with passkey'}</Button>
            <Button size="sm" variant="ghost" autoFocus onClick={() => setConfirmDelete(false)} disabled={del.isPending}>Cancel</Button>
          </div>
        </div>
      )}
    </Card>
  )
}

const KINDS: SecretKind[] = ['api_key', 'password', 'db_admin', 'ssh_ca', 'generic']
export function NewSecret({ onDone, initialPath = '', focusNonce = 0 }: { onDone: (created?: Secret) => void; initialPath?: string; focusNonce?: number }) {
  const qc = useQueryClient()
  const [path, setPath] = useState(initialPath)
  const [kind, setKind] = useState<SecretKind>('api_key')
  const [value, setValue] = useState('')
  const [notes, setNotes] = useState<{ created: Secret; warnings: string[] } | null>(null)
  const pathRef = useRef<HTMLInputElement>(null)
  // Coming from a folder's "+" (on mount, or again while the form is open): put the prefix in the path
  // and focus it with the caret after the prefix. Kind and value typed so far are kept.
  const firstRun = useRef(true)
  useEffect(() => {
    const el = pathRef.current
    const first = firstRun.current
    firstRun.current = false
    if (!initialPath || !el) return
    if (!first) setPath(initialPath)
    el.focus()
    el.setSelectionRange(initialPath.length, initialPath.length)
  }, [focusNonce]) // eslint-disable-line react-hooks/exhaustive-deps
  const folderOnly = path.endsWith('/')
  const create = useMutation({
    mutationFn: () => api.createSecret(path, kind, value),
    onSuccess: async (created) => {
      await Promise.all([qc.invalidateQueries({ queryKey: ['secrets'] }), qc.invalidateQueries({ queryKey: ['services'] })])
      // The secret exists either way. With notes to read, stay on them until the operator moves on.
      if (created.warnings?.length) setNotes({ created, warnings: created.warnings })
      else onDone(created)
    },
  })
  if (notes) {
    return (
      <Card className="mb-6 flex flex-col gap-3 p-4" aria-label="Secret created">
        <p role="status" className="text-sm">Stored <Mono>{notes.created.path}</Mono>.</p>
        <ul role="alert" data-testid="create-warnings" className="list-disc rounded-md border border-accent/50 bg-accent/10 py-2 pl-7 pr-3 text-sm">
          {notes.warnings.map((w, i) => <li key={i}>{w}</li>)}
        </ul>
        <div><Button type="button" size="sm" onClick={() => onDone(notes.created)}>Done</Button></div>
      </Card>
    )
  }
  return (
    <Card className="mb-6 p-4">
      <form onSubmit={(e) => { e.preventDefault(); create.mutate() }} className="grid gap-3 sm:grid-cols-3">
        <Field label="Path"><Input ref={pathRef} value={path} onChange={(e) => setPath(e.target.value)} placeholder="github/pat-acme" required /></Field>
        <Field label="Kind">
          <select value={kind} onChange={(e) => setKind(e.target.value as SecretKind)} className="h-9 rounded-md border border-border bg-surface px-3 text-sm text-fg">
            {KINDS.map((k) => <option key={k}>{k}</option>)}
          </select>
        </Field>
        <Field label="Value"><Input type="password" autoComplete="off" value={value} onChange={(e) => setValue(e.target.value)} required /></Field>
        {folderOnly && <p role="note" className="text-xs text-muted sm:col-span-3">Add a name after the folder, e.g. {path}name.</p>}
        <div className="sm:col-span-3"><ErrorNote error={create.error} /></div>
        <div className="flex gap-2 sm:col-span-3">
          <Button type="submit" disabled={create.isPending || folderOnly}>Store secret</Button>
          <Button type="button" variant="ghost" onClick={() => onDone()}>Cancel</Button>
        </div>
      </form>
    </Card>
  )
}

export function SecretsScreen() {
  const secrets = useQuery({ queryKey: ['secrets'], queryFn: api.secrets })
  const services = useQuery({ queryKey: ['services'], queryFn: api.services })
  const useQ = useQuery({ queryKey: ['secrets', 'use'], queryFn: api.secretUse, retry: false })
  const [onlyIdle, setOnlyIdle] = useState(false)
  const [selId, setSelId] = useState<string | null>(null)
  const [selFolder, setSelFolder] = useState<string | null>(null)
  const [adding, setAdding] = useState(false)
  const [prefix, setPrefix] = useState('')
  const [nonce, setNonce] = useState(0)
  const [moving, setMoving] = useState<string | null>(null)
  const [moveNonce, setMoveNonce] = useState(0)
  const [deleting, setDeleting] = useState(false)
  const openMove = (initial: string) => {
    setMoving(initial)
    setMoveNonce((n) => n + 1)
  }
  // Header "New secret" never disturbs an open form; a folder's "+" re-prefills the path (keeping kind and value).
  const openNew = (p = '') => {
    if (adding && !p) return
    setPrefix(p)
    setNonce((n) => n + 1)
    setAdding(true)
  }
  const list = secrets.data ?? []
  const [reveal, setReveal] = useState<RevealRequest | undefined>()
  const sel = list.find((s) => s.id === selId)
  const usedBy = (services.data ?? []).filter((s) => s.secret === sel?.path).map((s) => s.name)
  const useOf = (id?: string) => useQ.data?.secrets.find((u) => u.id === id)
  const idle = idlePaths(useQ.data)
  const shown = onlyIdle ? list.filter((s) => idle.has(s.path)) : list
  return (
    <>
      <PageHeader title="Secrets">
        <Button size="sm" variant="secondary" asChild><Link to="/secrets/trash" data-testid="open-trash">Trash</Link></Button>
        <Button size="sm" variant="secondary" onClick={() => openMove('')}>Move secrets</Button>
        <Button size="sm" variant="secondary" onClick={() => setDeleting(true)}>Delete secrets</Button>
        <Button size="sm" onClick={() => openNew()}><Plus aria-hidden className="size-4" />New secret</Button>
      </PageHeader>
      <ErrorNote error={secrets.error} />
      {moving !== null && <MoveSecrets key={moving + ':' + moveNonce} initial={moving} secrets={secrets.data} onDone={() => setMoving(null)} />}
      {deleting && <DeleteSecrets secrets={secrets.data} onDone={() => setDeleting(false)} />}
      {adding && (
        <NewSecret
          initialPath={prefix}
          focusNonce={nonce}
          onDone={(created) => {
            setAdding(false)
            if (created) {
              setSelId(created.id)
              setSelFolder(null)
              setReveal((r) => ({ path: created.path, n: (r?.n ?? 0) + 1 }))
            }
          }}
        />
      )}
      {list.length === 0 && !adding && !secrets.isLoading ? (
        <Empty icon={KeyRound} title="The vault is empty" hint="Store a first secret under a path like github/token. Agents never see the value; the broker injects it." />
      ) : (
        <div className="grid grid-cols-[minmax(0,1fr)] gap-4 md:grid-cols-[18rem_minmax(0,1fr)]">
          <div className="flex flex-col gap-2 self-start">
            {useQ.data && (
              <Card className="flex flex-col gap-1 p-3 text-xs">
                <label className="flex items-center gap-2 font-medium">
                  <input type="checkbox" data-testid="idle-filter" checked={onlyIdle} onChange={(e) => setOnlyIdle(e.target.checked)} />
                  Not used in {useQ.data.idle_days} days{onlyIdle ? ` (${shown.length})` : ''}
                </label>
                {onlyIdle && <p className="text-muted" data-testid="idle-note">{useQ.data.covers_idle_window ? 'Secrets with no recorded use, not counting those a service or lease references, or referenced in this period (a service removed before this version recorded its secret cannot be known).' : noUseText(useQ.data)} A reveal by an operator counts as use.</p>}
              </Card>
            )}
            <Card className="p-2"><SecretTree secrets={shown} loaded={secrets.data !== undefined} loading={secrets.isLoading} selectedId={selFolder ? null : selId} onSelect={(s) => { setSelId(s.id); setSelFolder(null) }} selectedFolder={selFolder} onSelectFolder={(f) => setSelFolder(f)} reveal={reveal} onCreateIn={openNew} /></Card>
          </div>
          {selFolder ? <FolderDetail path={selFolder} count={list.filter((s) => s.path.startsWith(selFolder + '/')).length} /> : sel ? <Detail key={sel.id} secret={sel} usedBy={usedBy} use={useOf(sel.id)} useReport={useQ.data} onMove={() => openMove(sel.path + ' ')} /> : <Card className="grid place-items-center p-10 text-sm text-muted">Select a secret or folder to see its versions and who can use it.</Card>}
        </div>
      )}
    </>
  )
}
