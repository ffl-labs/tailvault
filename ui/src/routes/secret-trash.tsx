// The Trash: secrets that were deleted and wait to be destroyed automatically. Restore and Destroy now both preview
// first (no passkey, nothing changes), show what the server found, then ONE passkey applies exactly that plan.
// No value is read or shown anywhere on this screen.
import { useMemo, useState } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { Trash2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { api, type TrashItem, type TrashRemovedEntry } from './api'
import { Badge, Empty, ErrorNote, Mono, PageHeader } from './kit'

const plural = (n: number, one: string, many = one + 's') => `${n} ${n === 1 ? one : many}`
const unit = (n: number, u: string) => `${n} ${u}${n === 1 ? '' : 's'}`

/** "5 minutes", "3 hours", "2 days": a span in its largest whole unit; `up` rounds up (time left) instead of down (time gone). */
export function spanText(ms: number, up = false): string {
  const r = up ? Math.ceil : Math.floor
  const m = r(Math.max(0, ms) / 60_000)
  if (m < 1) return 'under a minute'
  if (m < 60) return unit(m, 'minute')
  if (m < 48 * 60) return unit(r(m / 60), 'hour')
  return unit(r(m / 1440), 'day')
}

/** "deleted 2 days ago by operator@example, destroyed automatically in 5 days". */
export function lifeText(it: Pick<TrashItem, 'deleted_at' | 'deleted_by' | 'expires_at'>, now = Date.now()): string {
  const gone = now - new Date(it.deleted_at).getTime()
  const left = new Date(it.expires_at).getTime() - now
  const ago = gone < 60_000 ? 'just now' : `${spanText(gone)} ago`
  return `deleted ${ago}${it.deleted_by ? ` by ${it.deleted_by}` : ''}, ${left <= 0 ? 'destroyed automatically very soon' : `destroyed automatically in ${spanText(left, true)}`}`
}

const entryText = (e: TrashRemovedEntry) => `${e.set ? `set ${e.set}` : `profile ${e.profile ?? ''}`} ${e.list}: ${e.entry}${e.tier ? ` (${e.tier})` : ''}`

type Action = { kind: 'restore' | 'destroy'; ids: string[] }

export function TrashScreen() {
  const list = useQuery({ queryKey: ['secrets', 'trash'], queryFn: api.trash })
  const [ticked, setTicked] = useState<string[]>([])
  const [action, setAction] = useState<Action | null>(null)
  const items = useMemo(() => list.data?.items ?? [], [list.data])
  const picked = ticked.filter((id) => items.some((i) => i.id === id))
  const allOn = items.length > 0 && picked.length === items.length
  const toggle = (id: string, on: boolean) => setTicked(on ? [...new Set([...ticked, id])] : ticked.filter((x) => x !== id))
  const off = list.data && !list.data.enabled
  return (
    <>
      <PageHeader title="Trash">
        <Button size="sm" variant="secondary" asChild><Link to="/secrets">Back to secrets</Link></Button>
      </PageHeader>
      <ErrorNote error={list.error} />
      {off && <p role="note" data-testid="trash-off" className="mb-4 rounded-md border border-border bg-surface-2 px-3 py-2 text-sm">Trash is off on this server; deleted secrets are destroyed at once.</p>}
      {list.data && items.length === 0 ? (
        <Empty icon={Trash2} title="The Trash is empty" hint={off ? 'Nothing is waiting here.' : `Deleted secrets wait here for ${list.data.retention_hours >= 48 ? `${Math.round(list.data.retention_hours / 24)} days` : unit(list.data.retention_hours, 'hour')} and can be restored until then.`} />
      ) : list.data ? (
        <Card className="flex flex-col gap-3 p-4" aria-label="Trashed secrets">
          <div className="flex flex-wrap items-center gap-3 text-sm">
            <label className="flex items-center gap-2">
              <input type="checkbox" data-testid="trash-all" checked={allOn} onChange={(e) => setTicked(e.target.checked ? items.map((i) => i.id) : [])} />
              Select all
            </label>
            <span className="text-xs text-muted" data-testid="trash-selected">{plural(picked.length, 'secret')} selected</span>
            <Button size="sm" variant="secondary" disabled={picked.length === 0} data-testid="trash-restore-selected" onClick={() => setAction({ kind: 'restore', ids: picked })}>Restore selected</Button>
            <Button size="sm" variant="ghost" className="text-bad" disabled={picked.length === 0} data-testid="trash-destroy-selected" onClick={() => setAction({ kind: 'destroy', ids: picked })}>Destroy selected now</Button>
          </div>
          <ul className="flex flex-col divide-y divide-border">
            {items.map((it) => (
              <li key={it.id} data-testid="trash-row" className="flex flex-wrap items-start gap-3 py-3">
                <input type="checkbox" className="mt-1" aria-label={`Select ${it.path}`} checked={picked.includes(it.id)} onChange={(e) => toggle(it.id, e.target.checked)} />
                <div className="min-w-0 flex-1">
                  <p className="break-all"><Mono>{it.path}</Mono> <Badge>{it.kind}</Badge></p>
                  <p className="text-xs text-muted" data-testid="trash-life">{lifeText(it)}; {plural(it.versions, 'version')}</p>
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button size="sm" variant="secondary" aria-label={`Restore ${it.path}`} onClick={() => setAction({ kind: 'restore', ids: [it.id] })}>Restore</Button>
                  <Button size="sm" variant="ghost" className="text-bad" aria-label={`Destroy ${it.path} now`} onClick={() => setAction({ kind: 'destroy', ids: [it.id] })}>Destroy now</Button>
                </div>
              </li>
            ))}
          </ul>
        </Card>
      ) : null}
      <TrashDialog action={action} onClose={() => { setAction(null); setTicked([]) }} />
    </>
  )
}

function TrashDialog({ action, onClose }: { action: Action | null; onClose: () => void }) {
  const [busy, setBusy] = useState(false)
  const keep = (e: Event) => { if (busy) e.preventDefault() }
  return (
    <Dialog.Root open={!!action} onOpenChange={(o) => !o && !busy && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-[60] bg-black/50" />
        <Dialog.Content
          data-testid="trash-dialog"
          aria-describedby="trash-dialog-desc"
          onEscapeKeyDown={keep}
          onPointerDownOutside={keep}
          onInteractOutside={keep}
          className="fixed inset-x-2 top-[max(0.5rem,env(safe-area-inset-top))] bottom-[max(0.5rem,env(safe-area-inset-bottom))] z-[70] flex flex-col gap-3 overflow-y-auto rounded-xl border border-border bg-surface p-4 shadow-2xl focus:outline-none sm:inset-x-auto sm:top-[6dvh] sm:bottom-auto sm:left-1/2 sm:max-h-[88dvh] sm:w-[min(640px,94vw)] sm:-translate-x-1/2 sm:p-5"
        >
          {action && (action.kind === 'restore' ? <RestoreBody key={action.ids.join()} ids={action.ids} onClose={onClose} onBusy={setBusy} /> : <DestroyBody key={action.ids.join()} ids={action.ids} onClose={onClose} onBusy={setBusy} />)}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}

function useInvalidateAfter() {
  const qc = useQueryClient()
  return () => Promise.all([qc.invalidateQueries({ queryKey: ['secrets'] }), qc.invalidateQueries({ queryKey: ['policy'] }), qc.invalidateQueries({ queryKey: ['access'] }), qc.invalidateQueries({ queryKey: ['services'] })])
}

function RestoreBody({ ids, onClose, onBusy }: { ids: string[]; onClose: () => void; onBusy: (b: boolean) => void }) {
  const refresh = useInvalidateAfter()
  const preview = useQuery({ queryKey: ['secrets', 'trash', 'restore-preview', ids], queryFn: () => api.previewRestoreTrash({ ids }), retry: false, gcTime: 0 })
  const apply = useMutation({
    mutationFn: () => api.applyRestoreTrash(ids, preview.data!),
    onMutate: () => onBusy(true),
    onSettled: () => onBusy(false),
    onSuccess: () => refresh(),
  })
  const plan = preview.data
  const done = apply.data
  const warned = plan?.secrets.some((s) => s.warnings.length > 0)
  const canApply = !!plan && plan.ok && !!plan.plan_digest && plan.secrets.length > 0 && !apply.isPending && !done
  return (
    <>
      <Dialog.Title className="text-lg font-semibold">Restore {plural(ids.length, 'secret')}</Dialog.Title>
      <Dialog.Description id="trash-dialog-desc" className="text-sm text-muted">
        A restored secret comes back at its old path with every version. Nothing is overwritten: a secret that already holds the path refuses the restore. No value is read or shown.
      </Dialog.Description>
      {preview.isPending && <p className="text-sm text-muted">Checking…</p>}
      <ErrorNote error={preview.error} />
      {plan && plan.problems.length > 0 && (
        <div role="alert" data-testid="restore-problems" className="rounded-md border border-bad/40 bg-bad/10 px-3 py-2 text-sm text-bad">
          <p className="font-medium">{plural(plan.problems.length, 'problem')}: nothing is restored until these are fixed.</p>
          <ul className="mt-1 list-disc pl-5">
            {plan.problems.map((p, i) => <li key={i}><Mono>{p.path ?? p.id ?? ''}</Mono> <Badge tone="bad">{p.code}</Badge> {p.detail}</li>)}
          </ul>
        </div>
      )}
      {plan && plan.secrets.length > 0 && !done && (
        <ul className="flex flex-col gap-3 text-sm" aria-label="Secrets to restore">
          {plan.secrets.map((s) => (
            <li key={s.id} data-testid="restore-row" className="rounded-md border border-border p-3">
              <p className="break-all"><Mono>{s.path}</Mono> <span className="text-xs text-muted">{plural(s.versions, 'version')}</span></p>
              <p className="mt-1 text-xs" data-testid="restore-profiles">{s.profiles.length ? <>Profiles that can use it once it is back: {s.profiles.map((p) => <Badge key={p}>{p}</Badge>)}</> : 'No profile can use it once it is back.'}</p>
              {s.warnings.length > 0 && (
                <ul className="mt-1 list-disc pl-5 text-xs text-accent-text" data-testid="restore-warnings">
                  {s.warnings.map((w, i) => <li key={i}>{w}</li>)}
                </ul>
              )}
              {s.removed_entries.length > 0 && (
                <div className="mt-1 text-xs" data-testid="restore-removed">
                  <p>{plural(s.removed_entries.length, 'policy entry', 'policy entries')} went when it was deleted. They are not put back automatically; grant access again from the access page if needed.</p>
                  <ul className="list-disc pl-5 text-muted">
                    {s.removed_entries.map((e, i) => <li key={i}>{entryText(e)}</li>)}
                  </ul>
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
      {plan && plan.notes.length > 0 && !done && (
        <ul className="list-disc pl-5 text-xs text-muted" data-testid="restore-notes">{plan.notes.map((n, i) => <li key={i}>{n}</li>)}</ul>
      )}
      <ErrorNote error={apply.error} />
      {done && (
        <div role="status" data-testid="restore-done" className="text-sm">
          <p>{(done.restored?.length ?? done.secrets.length) === 0 ? 'Nothing is live again.' : `Restored ${plural(done.restored?.length ?? done.secrets.length, 'secret')}; live at:`}</p>
          <ul className="mt-1 list-disc pl-5">{(done.restored ?? done.secrets.map((s) => s.path)).map((p) => <li key={p}><Mono>{p}</Mono></li>)}</ul>
          {done.restored && done.restored.length < done.secrets.length && <p className="mt-1 text-xs text-muted">{plural(done.secrets.length - done.restored.length, 'secret')} did not go live: a pending version was settled when it came back.</p>}
        </div>
      )}
      <div className="flex flex-wrap gap-2">
        {!done && (
          <Button size="sm" disabled={!canApply} data-testid="restore-apply" onClick={() => apply.mutate()}>
            {apply.isPending ? 'Waiting for passkey…' : `Restore ${plural(plan?.secrets.length ?? ids.length, 'secret')} with one passkey`}
          </Button>
        )}
        <Button size="sm" variant={done ? 'primary' : 'ghost'} autoFocus={!!done} onClick={onClose} disabled={apply.isPending}>{done ? 'Done' : 'Cancel'}</Button>
      </div>
      {warned && !done && <p className="sr-only">Warnings do not block the restore.</p>}
    </>
  )
}

function DestroyBody({ ids, onClose, onBusy }: { ids: string[]; onClose: () => void; onBusy: (b: boolean) => void }) {
  const refresh = useInvalidateAfter()
  const preview = useQuery({ queryKey: ['secrets', 'trash', 'destroy-preview', ids], queryFn: () => api.previewDestroyTrash({ ids }), retry: false, gcTime: 0 })
  const apply = useMutation({
    mutationFn: () => api.applyDestroyTrash(ids),
    onMutate: () => onBusy(true),
    onSettled: () => onBusy(false),
    onSuccess: () => refresh(),
  })
  const plan = preview.data
  const done = apply.data
  const canApply = !!plan && plan.ok && plan.secrets.length > 0 && !apply.isPending && !done
  return (
    <>
      <Dialog.Title className="text-lg font-semibold">Destroy {plural(ids.length, 'secret')} now</Dialog.Title>
      <Dialog.Description id="trash-dialog-desc" className="text-sm font-medium text-bad">This removes the value for good.</Dialog.Description>
      {preview.isPending && <p className="text-sm text-muted">Checking…</p>}
      <ErrorNote error={preview.error} />
      {plan && plan.problems.length > 0 && (
        <div role="alert" data-testid="destroy-problems" className="rounded-md border border-bad/40 bg-bad/10 px-3 py-2 text-sm text-bad">
          <p className="font-medium">{plural(plan.problems.length, 'problem')}: nothing is destroyed until these are fixed.</p>
          <ul className="mt-1 list-disc pl-5">
            {plan.problems.map((p, i) => <li key={i}><Mono>{p.path ?? p.id ?? ''}</Mono> <Badge tone="bad">{p.code}</Badge> {p.detail}</li>)}
          </ul>
        </div>
      )}
      {plan && plan.secrets.length > 0 && !done && (
        <ul className="max-h-64 overflow-auto rounded-md border border-border p-2 text-xs" aria-label="Secrets to destroy">
          {plan.secrets.map((s) => <li key={s.id} data-testid="destroy-row"><Mono>{s.path}</Mono> <span className="text-muted">{plural(s.versions, 'version')}</span></li>)}
        </ul>
      )}
      <ErrorNote error={apply.error} />
      {done && <p role="status" data-testid="destroy-done" className="text-sm">Destroyed {plural(done.secrets.length, 'secret')}. The values are gone for good.</p>}
      <div className="flex flex-wrap gap-2">
        {!done && (
          <Button size="sm" variant="secondary" className="text-bad" disabled={!canApply} data-testid="destroy-apply" onClick={() => apply.mutate()}>
            {apply.isPending ? 'Waiting for passkey…' : `Destroy ${plural(plan?.secrets.length ?? ids.length, 'secret')} with one passkey`}
          </Button>
        )}
        <Button size="sm" variant={done ? 'primary' : 'ghost'} autoFocus={!!done} onClick={onClose} disabled={apply.isPending}>{done ? 'Done' : 'Cancel'}</Button>
      </div>
    </>
  )
}
