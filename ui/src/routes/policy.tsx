import { sheet } from '@/components/ui/sheet'
import { lazy, Suspense, useEffect, useMemo, useState } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Bot, FileCode, Pencil, Plus, ScrollText, Search, Trash2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { cn } from '@/lib/utils'
import { useTheme } from '@/lib/theme'
import {
  api,
  ApiError,
  FieldFailure,
  ValidationFailure,
  type PolicyDependent,
  type PolicyLink,
  type PolicyMutation,
  type PolicyProfile,
  type PolicyResult,
  type PolicyService,
} from './api'
import { Badge, Empty, ErrorNote, inputCls, Mono, PageHeader } from './kit'
import { Changes } from './policy-changes'
import { ProfileForm, ServiceForm } from './policy-form'
import { emptyProfile, emptyService, profileFromServer, profileSummary, serviceFromServer, serviceSummary } from './policy-model'
import { validatePolicy, type Issue } from './policy-schema'
import { PolicyAdvanced } from './policy-advanced'
import { GrantPanel, type NetworkNames } from './policy-grant'
import { AddAgentDialog } from './add-agent'
import { AccessChangeDialog } from './access-change'
import { overlaps, type ChangeSpec } from './access-change-model'
import { UpdatePolicyDialog, type UpdateTarget } from './policy-update'

export { Changes }

const YamlEditor = lazy(() => import('./yaml-editor'))

const STARTER = `version: 1
profiles: {}
services: {}
`

type Tab = 'profiles' | 'services' | 'yaml'
type Mode = { kind: 'list' } | { kind: 'new' } | { kind: 'edit'; name: string }

const KEYS = [['policy-profiles'], ['policy-services'], ['policy-targets'], ['policy'], ['services'], ['secrets']]

// ---- list pieces ----

function LinkBadges({ links, max = 6 }: { links: PolicyLink[]; max?: number }) {
  if (links.length === 0) return <span className="text-muted">—</span>
  const shown = links.slice(0, max)
  return (
    <ul className="flex flex-wrap gap-1" aria-label="Linked to">
      {shown.map((l, i) => (
        <li key={`${l.kind}:${l.name}:${i}`}>
          <Badge tone={l.exists ? 'mute' : 'warn'} className="gap-1">
            <span className="text-muted">{l.kind}</span>
            <span className="font-mono">{l.name}</span>
            {!l.exists && <span title="This target does not exist yet">· missing</span>}
          </Badge>
        </li>
      ))}
      {links.length > max && <li className="text-xs text-muted">+{links.length - max} more</li>}
    </ul>
  )
}

function RowActions({ name, onEdit, onDelete, onUpdate }: { name: string; onEdit: () => void; onDelete: () => void; onUpdate?: () => void }) {
  return (
    <div className="flex justify-end gap-1 max-shell:flex-wrap max-shell:justify-start">
      {onUpdate && (
        <Button size="sm" variant="ghost" onClick={onUpdate} aria-label={`YAML: update policy ${name}`} title={`Edit ${name} as YAML`} className="whitespace-nowrap">
          <FileCode aria-hidden className="size-4" />
          YAML
        </Button>
      )}
      <Button size="sm" variant="ghost" onClick={onEdit} aria-label={`Edit ${name}`}>
        <Pencil aria-hidden className="size-4" />
        Edit
      </Button>
      <Button size="sm" variant="ghost" className="text-bad" onClick={onDelete} aria-label={`Delete ${name}`}>
        <Trash2 aria-hidden className="size-4" />
        Delete
      </Button>
    </div>
  )
}

function Toolbar({ q, onQ, children, label }: { q: string; onQ: (v: string) => void; children?: React.ReactNode; label: string }) {
  return (
    <div className="mb-3 flex flex-wrap items-center gap-2">
      <div className="relative min-w-0 flex-1 basis-56">
        <Search aria-hidden className="pointer-events-none absolute top-2.5 left-3 size-4 text-muted max-shell:top-3.5" />
        <input type="search" aria-label={label} placeholder="Search…" value={q} onChange={(e) => onQ(e.target.value)} className={cn(inputCls, 'pl-9')} />
      </div>
      {children}
    </div>
  )
}

const Th = ({ children, className }: { children?: React.ReactNode; className?: string }) => <th className={cn('px-3 py-2 text-left text-xs font-medium text-muted', className)}>{children}</th>

export function ProfileList({ profiles, network, onEdit, onDelete, onUpdate }: { profiles: PolicyProfile[]; network?: NetworkNames; onEdit: (p: PolicyProfile) => void; onDelete: (p: PolicyProfile) => void; onUpdate?: (p: PolicyProfile) => void }) {
  const [q, setQ] = useState('')
  const [enrol, setEnrol] = useState('')
  const shown = useMemo(() => {
    const n = q.trim().toLowerCase()
    return profiles.filter((p) => {
      if (enrol && (p.enrollment || 'approve') !== enrol) return false
      if (!n) return true
      const hay = [p.name, ...(p.tailnet?.tags ?? []), ...Object.keys(p.services ?? {}), ...Object.keys(p.leases ?? {}), ...(p.links ?? []).map((l) => l.name)].join(' ').toLowerCase()
      return hay.includes(n)
    })
  }, [profiles, q, enrol])
  return (
    <>
      <Toolbar q={q} onQ={setQ} label="Search profiles">
        <select aria-label="Filter by enrolment" value={enrol} onChange={(e) => setEnrol(e.target.value)} className="h-9 max-shell:h-11 rounded-md border border-border bg-surface-2 px-3 text-sm max-sm:w-full">
          <option value="">All enrolment</option>
          <option value="approve">Approve to enrol</option>
          <option value="auto">Auto-enrol</option>
        </select>
      </Toolbar>
      <Card className="overflow-x-auto">
        <div className="overflow-x-auto">
        <table className="tv-stack w-full text-sm">
          <thead className="border-b border-border">
            <tr>
              <Th>Profile</Th>
              <Th>Summary</Th>
              <Th>Linked to</Th>
              <Th>Agents</Th>
              <Th className="text-right">Actions</Th>
            </tr>
          </thead>
          <tbody>
            {shown.map((p) => (
              <tr key={p.name} data-testid="policy-row" aria-label={`Profile ${p.name}`} className="border-b border-border/60 align-top last:border-0">
                <td className="px-3 py-3 font-medium" data-label="Profile">{p.name}</td>
                <td className="px-3 py-3 text-muted" data-label="Summary">
                  {profileSummary(p)}
                  <div className="mt-2 font-normal"><GrantPanel name={p.name} tags={p.tailnet?.tags ?? []} network={network} /></div>
                </td>
                <td className="px-3 py-3" data-label="Linked to"><LinkBadges links={p.links?.length ? p.links : (p.tailnet?.tags ?? []).map((t) => ({ field: 'tailnet.tags', kind: 'tag' as const, name: t, exists: true }))} /></td>
                <td className="px-3 py-3 text-muted" data-label="Agents">{(p.dependents ?? []).length}</td>
                <td className="px-3 py-3"><RowActions name={p.name} onEdit={() => onEdit(p)} onDelete={() => onDelete(p)} onUpdate={onUpdate && (() => onUpdate(p))} /></td>
              </tr>
            ))}
            {shown.length === 0 && (
              <tr><td colSpan={5} className="px-3 py-6 text-center text-muted">No profile matches the search.</td></tr>
            )}
          </tbody>
        </table>
        </div>
      </Card>
    </>
  )
}

export function ServiceList({ services, onEdit, onDelete, onUpdate }: { services: PolicyService[]; onEdit: (s: PolicyService) => void; onDelete: (s: PolicyService) => void; onUpdate?: (s: PolicyService) => void }) {
  const [q, setQ] = useState('')
  const shown = useMemo(() => {
    const n = q.trim().toLowerCase()
    return services.filter((s) => !n || [s.name, s.upstream, s.secret].join(' ').toLowerCase().includes(n))
  }, [services, q])
  return (
    <>
      <Toolbar q={q} onQ={setQ} label="Search services" />
      <Card className="overflow-x-auto">
        <div className="overflow-x-auto">
        <table className="tv-stack w-full text-sm">
          <thead className="border-b border-border">
            <tr>
              <Th>Service</Th>
              <Th>Summary</Th>
              <Th>Linked to</Th>
              <Th>Granted to</Th>
              <Th className="text-right">Actions</Th>
            </tr>
          </thead>
          <tbody>
            {shown.map((s) => (
              <tr key={s.name} data-testid="policy-row" aria-label={`Service ${s.name}`} className="border-b border-border/60 align-top last:border-0">
                <td className="px-3 py-3 font-medium" data-label="Service">{s.name}</td>
                <td className="px-3 py-3 text-muted" data-label="Summary">{serviceSummary(s)}</td>
                <td className="px-3 py-3" data-label="Linked to"><LinkBadges links={s.links?.length ? s.links : [{ field: 'secret', kind: 'secret', name: s.secret, exists: true }]} /></td>
                <td className="px-3 py-3 text-muted" data-label="Granted to">{(s.dependents ?? []).length ? (s.dependents ?? []).map((d) => d.name).join(', ') : 'no profile'}</td>
                <td className="px-3 py-3"><RowActions name={s.name} onEdit={() => onEdit(s)} onDelete={() => onDelete(s)} onUpdate={onUpdate && (() => onUpdate(s))} /></td>
              </tr>
            ))}
            {shown.length === 0 && (
              <tr><td colSpan={5} className="px-3 py-6 text-center text-muted">No service matches the search.</td></tr>
            )}
          </tbody>
        </table>
        </div>
      </Card>
    </>
  )
}

// ---- delete confirmation ----

export interface DeleteTarget {
  kind: 'profile' | 'service'
  name: string
  dependents: PolicyDependent[]
}

/** A 409 from an If-Match mismatch: someone changed the policy after the list was read. */
export const isStalePolicy = (e: unknown) => e instanceof ApiError && e.status === 409 && !(e instanceof FieldFailure) && /changed since/i.test(e.message)

export function DeleteDialog({ target, onClose, onDeleted, onStale, etag }: { target: DeleteTarget; onClose: () => void; onDeleted: (r: PolicyMutation) => void; onStale?: () => void; etag?: string }) {
  const [deps, setDeps] = useState<PolicyDependent[]>(target.dependents)
  const [force, setForce] = useState(false)
  const del = useMutation({
    mutationFn: () => (target.kind === 'profile' ? api.deletePolicyProfile(target.name, { force, etag }) : api.deletePolicyService(target.name, { etag })),
    onSuccess: onDeleted,
    onError: (e) => {
      if (isStalePolicy(e)) onStale?.()
      if (e instanceof FieldFailure && e.dependents.length) setDeps(e.dependents)
    },
  })
  const isProfile = target.kind === 'profile'
  const blocked = !isProfile && deps.length > 0
  const needsForce = isProfile && deps.length > 0
  const serverBlocked = del.error instanceof FieldFailure && del.error.dependents.length > 0
  return (
    <Dialog.Root open onOpenChange={(o) => !o && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-40 bg-black/50" />
        <Dialog.Content className={sheet('sm:w-[min(520px,92vw)]')} aria-describedby="delete-desc">
          <Dialog.Title className="text-base font-semibold">Delete {target.kind} {target.name}?</Dialog.Title>
          <Dialog.Description id="delete-desc" className="mt-1 text-sm text-muted">
            {isProfile ? 'Agents using this profile lose all access granted by it. This is applied to the active policy immediately and is recorded in the audit log.' : 'Calls to this service stop working once it is removed from the active policy.'}
          </Dialog.Description>
          {deps.length > 0 && (
            <div role="alert" aria-label="Dependency warning" className="mt-3 rounded-md border border-accent/50 bg-accent/10 p-3 text-sm">
              <p className="mb-1 font-medium text-accent-text">
                {isProfile
                  ? `${deps.length} enrolled agent${deps.length === 1 ? ' is' : 's are'} using this profile:`
                  : `${deps.length} profile${deps.length === 1 ? ' grants' : 's grant'} access to this service. Remove it from ${deps.length === 1 ? 'that profile' : 'those profiles'} first:`}
              </p>
              <ul className="list-inside list-disc">
                {deps.map((d) => <li key={`${d.kind}:${d.id}`}>{d.name} <span className="text-muted">({d.kind})</span></li>)}
              </ul>
            </div>
          )}
          {needsForce && (
            <label className="mt-3 flex items-start gap-2 text-sm">
              <input type="checkbox" checked={force} onChange={(e) => setForce(e.target.checked)} className="mt-0.5" />
              <span>Delete anyway. These agents will be denied from now on.</span>
            </label>
          )}
          {!serverBlocked && del.error && (
            <div className="mt-3 space-y-1">
              <ErrorNote error={del.error} />
              {del.error instanceof FieldFailure && Object.keys(del.error.fields).length > 0 && (
                <ul role="alert" aria-label="Server problems" className="list-inside list-disc text-xs text-bad">
                  {Object.entries(del.error.fields).map(([k, m]) => <li key={k}>{k === '_' ? m : `${k}: ${m}`}</li>)}
                </ul>
              )}
              {isStalePolicy(del.error) && <p className="text-xs text-muted">The policy list has been reloaded. Press Delete again to retry against the latest version.</p>}
            </div>
          )}
          <div className="mt-4 flex justify-end gap-2">
            <Button variant="ghost" onClick={onClose}>Cancel</Button>
            <Button variant="primary" className="bg-bad text-white" disabled={blocked || (needsForce && !force) || del.isPending} onClick={() => del.mutate()}>
              {del.isPending ? 'Deleting…' : `Delete ${target.kind}`}
            </Button>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}

// ---- YAML (advanced) ----

function PolicyYaml() {
  const qc = useQueryClient()
  const { theme } = useTheme()
  const active = useQuery({ queryKey: ['policy'], queryFn: api.policy, retry: false })
  const [text, setText] = useState<string | null>(null)
  // What the draft was loaded from: whether a policy existed, and the ETag served with that document. It is set
  // together with the text (load) and nowhere else, so Apply can never pair a stale document with a fresh If-Match.
  const [base, setBase] = useState<{ exists: boolean; etag: string | null } | null>(null)
  const [diff, setDiff] = useState<PolicyResult | null>(null)
  const [dry, setDry] = useState<PolicyResult | null>(null)
  const [serverIssues, setServerIssues] = useState<Issue[]>([])

  const noPolicy = active.error instanceof ApiError && active.error.code === 'not_found'
  const load = (d: { text: string; etag: string | null } | undefined) => {
    setBase({ exists: d !== undefined, etag: d?.etag ?? null })
    setText(d?.text ?? STARTER)
  }
  useEffect(() => {
    if (text === null && (active.data !== undefined || noPolicy)) load(active.data)
  }, [active.data, noPolicy, text])

  // Refetch everything, then reload the editor from that one response (document and ETag together). Reading the
  // cache after the awaited refetch, rather than re-seeding from a render, avoids reseeding from the pre-refetch copy.
  const refetchAndLoad = async () => {
    await Promise.all(KEYS.map((k) => qc.invalidateQueries({ queryKey: k })))
    setDiff(null)
    setDry(null)
    setServerIssues([])
    load(qc.getQueryData<{ text: string; etag: string | null }>(['policy']))
  }

  const clientIssues = useMemo(() => (text === null ? [] : validatePolicy(text)), [text])
  const issues = [...clientIssues, ...serverIssues]

  const fail = (e: unknown) => {
    if (e instanceof ValidationFailure) setServerIssues(e.errors.map((x) => ({ line: x.line ?? 1, col: 1, message: `${x.path ? x.path + ': ' : ''}${x.message}` })))
  }
  const diffM = useMutation({ mutationFn: (t: string) => api.diffPolicy(t), onSuccess: (r) => { setServerIssues([]); setDiff(r) }, onError: fail })
  const dryM = useMutation({ mutationFn: (t: string) => api.dryRunPolicy(t), onSuccess: (r) => { setServerIssues([]); setDry(r) }, onError: fail })
  const applyM = useMutation({
    mutationFn: async (t: string) => {
      // Guarded by the version this draft was loaded from. A changed policy is a 409 and is never retried.
      if (base?.exists && !base.etag) throw new ApiError(0, 'invalid_request', 'The server did not return a version tag for the active policy, so it cannot be changed safely. Reload and try again.')
      return api.applyPolicy(t, base?.exists ? { ifMatch: base.etag! } : { ifNoneMatch: true })
    },
    onSuccess: refetchAndLoad,
    onError: fail,
  })
  const stale = applyM.error instanceof ApiError && applyM.error.status === 409 && !(applyM.error instanceof ValidationFailure)
  const reload = async () => {
    applyM.reset()
    await refetchAndLoad()
  }

  // Semantic diff follows the draft (debounced) once it is structurally valid.
  useEffect(() => {
    if (text === null || clientIssues.length) return
    setDry(null)
    const t = setTimeout(() => diffM.mutate(text), 500)
    return () => clearTimeout(t)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [text])

  const err = !noPolicy ? active.error : null
  const busy = applyM.isPending || dryM.isPending
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="max-w-2xl text-sm text-muted">The whole policy as one YAML document, for people who prefer text or want to review everything at once. Changes here and in the forms are the same policy.</p>
        <div className="flex items-center gap-2">
          <Button size="sm" variant="secondary" disabled={busy || text === null || clientIssues.length > 0} onClick={() => dryM.mutate(text!)}>Dry-run</Button>
          <Button size="sm" disabled={busy || text === null || clientIssues.length > 0} onClick={() => applyM.mutate(text!)}>Apply policy</Button>
        </div>
      </div>
      {stale && (
        <div role="alert" aria-label="Policy changed" className="flex flex-wrap items-center gap-3 rounded-md border border-bad/40 bg-bad/10 px-3 py-2 text-sm text-bad">
          <span>The policy changed since you opened it. Nothing was saved. Reload to see the latest version, then redo your edit.</span>
          <Button size="sm" variant="secondary" onClick={() => void reload()}>Reload</Button>
        </div>
      )}
      <ErrorNote error={err ?? (applyM.error instanceof ValidationFailure || stale ? null : applyM.error) ?? (dryM.error instanceof ValidationFailure ? null : dryM.error)} />
      {text === null ? (
        active.isLoading ? <p className="text-sm text-muted">Loading policy…</p> : null
      ) : (
        <div className="space-y-4">
          <PolicyAdvanced activeText={active.data?.text ?? null} activeEtag={active.data?.etag ?? null} onApplied={refetchAndLoad} onStale={() => { void qc.invalidateQueries({ queryKey: ['policy'] }) }} />
          <Suspense fallback={<p className="text-sm text-muted">Loading editor…</p>}>
            <YamlEditor value={text} onChange={setText} issues={issues} dark={theme === 'dark'} />
          </Suspense>
          <div aria-live="polite">
            {issues.length > 0 ? (
              <Card className="border-bad/40 p-4" aria-label="Validation problems">
                <h3 className="mb-2 text-sm font-medium text-bad">{issues.length} problem{issues.length === 1 ? '' : 's'}</h3>
                <ul className="space-y-1 text-sm">
                  {issues.map((i, n) => (<li key={n}><Mono className="text-muted">line {i.line}</Mono> {i.message}</li>))}
                </ul>
              </Card>
            ) : (
              <Badge tone="ok">Schema valid</Badge>
            )}
          </div>
          {diff && issues.length === 0 && <Changes result={diff} label="Semantic diff" />}
          {dry && <Changes result={dry} label="Dry-run result" />}
          {applyM.isSuccess && (
            <p role="status" className="text-sm text-ok">
              Applied as version {applyM.data.version}.
              {(applyM.data.warnings?.length ?? 0) > 0 && <span className="text-accent-text"> {applyM.data.warnings!.length} referenced secret(s) still need to be created.</span>}
            </p>
          )}
        </div>
      )}
    </div>
  )
}

// ---- screen ----

function Saved({ what, r, onDismiss }: { what: string; r: PolicyMutation; onDismiss: () => void }) {
  const warnings = r.apply.warnings ?? []
  return (
    <div role="status" aria-label="Saved" className="mb-4 rounded-md border border-ok/40 bg-ok/10 px-3 py-2 text-sm">
      <div className="flex items-start justify-between gap-2">
        <p className="text-ok">{what} Applied as policy version {r.apply.version}.</p>
        <button type="button" onClick={onDismiss} className="cursor-pointer text-xs text-muted hover:text-fg">Dismiss</button>
      </div>
      {r.apply.changes.length > 0 && (
        <ul className="mt-1 space-y-0.5 text-fg">
          {r.apply.changes.map((c, i) => <li key={i}><Badge tone={c.direction === 'widened' ? 'warn' : c.direction === 'narrowed' ? 'ok' : 'mute'} className="mr-1.5">{c.direction}</Badge>{c.summary}</li>)}
        </ul>
      )}
      {warnings.length > 0 && <p className="mt-1 text-accent-text">{warnings.length} referenced secret{warnings.length === 1 ? '' : 's'} do not exist yet: {warnings.map((w) => w.secret).join(', ')}</p>}
    </div>
  )
}

export function PolicyScreen() {
  const qc = useQueryClient()
  const [tab, setTab] = useState<Tab>('profiles')
  const [mode, setMode] = useState<Mode>({ kind: 'list' })
  const [etag, setEtag] = useState<string | undefined>()
  const [saved, setSaved] = useState<{ what: string; r: PolicyMutation } | null>(null)
  const [del, setDel] = useState<(DeleteTarget & { etag?: string }) | null>(null)
  const [adding, setAdding] = useState(false)
  const [upd, setUpd] = useState<(UpdateTarget & { etag?: string }) | null>(null)
  const [tidySpec, setTidySpec] = useState<ChangeSpec | null>(null)
  const profiles = useQuery({ queryKey: ['policy-profiles'], queryFn: api.policyProfiles })
  const services = useQuery({ queryKey: ['policy-services'], queryFn: api.policyServices })
  const targets = useQuery({ queryKey: ['policy-targets'], queryFn: api.policyLinkTargets })

  const refresh = () => Promise.all(KEYS.map((k) => qc.invalidateQueries({ queryKey: k })))
  // A stale If-Match: reload the lists so reopening picks up the new ETag, and tell the user what to do.
  const guard = <T,>(p: Promise<T>) =>
    p.catch(async (e: unknown) => {
      if (!isStalePolicy(e)) throw e
      await refresh()
      throw new ApiError(409, 'conflict', 'The policy changed since you opened this form. The latest version is loaded: cancel, reopen the entry, and reapply your edit.')
    })
  const list = tab === 'profiles' ? profiles : services
  const sha = (tab === 'profiles' ? profiles.data?.sha256 : services.data?.sha256) || undefined
  const go = (t: Tab) => {
    setTab(t)
    setMode({ kind: 'list' })
  }
  const open = (m: Mode) => {
    setSaved(null)
    setEtag(sha)
    setMode(m)
  }
  const done = async (what: string, r: PolicyMutation) => {
    setSaved({ what, r })
    setMode({ kind: 'list' })
    setDel(null)
    await refresh()
  }

  const editingProfile = mode.kind === 'edit' && tab === 'profiles' ? profiles.data?.profiles.find((p) => p.name === mode.name) : undefined
  // "Tidy up: share a list" is offered when this profile and another list mostly the same secrets.
  const tidyFor = (p: PolicyProfile) => {
    const best = overlaps(p, profiles.data?.profiles ?? [])[0]
    return best ? { partner: best.name, common: best.common, onOpen: () => setTidySpec({ action: 'dedupe', profile: p.name, with: [best.name] }) } : undefined
  }
  const editingService = mode.kind === 'edit' && tab === 'services' ? services.data?.services.find((s) => s.name === mode.name) : undefined
  const formReady = targets.data !== undefined
  const noun = tab === 'profiles' ? 'profile' : 'service'

  return (
    <>
      <PageHeader title="Policy">
        {tab === 'profiles' && mode.kind === 'list' && (
          <Button size="sm" variant="secondary" onClick={() => { setSaved(null); setAdding(true) }}>
            <Bot aria-hidden className="size-4" />
            Add agent
          </Button>
        )}
        {tab !== 'yaml' && mode.kind === 'list' && (
          <Button size="sm" onClick={() => open({ kind: 'new' })} disabled={!formReady}>
            <Plus aria-hidden className="size-4" />
            New {noun}
          </Button>
        )}
      </PageHeader>
      <div role="tablist" aria-label="Policy sections" className="mb-4 flex gap-1 border-b border-border">
        {([['profiles', 'Profiles'], ['services', 'Services'], ['yaml', 'Advanced (YAML)']] as const).map(([t, label]) => (
          <button
            key={t}
            role="tab"
            type="button"
            aria-selected={tab === t}
            onClick={() => go(t)}
            className={cn('-mb-px cursor-pointer border-b-2 px-3 py-2 text-sm font-medium max-shell:min-h-11', tab === t ? 'border-accent text-fg' : 'border-transparent text-muted hover:text-fg')}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === 'yaml' ? (
        <PolicyYaml />
      ) : (
        <div role="tabpanel" aria-label={tab === 'profiles' ? 'Profiles' : 'Services'}>
          {saved && <Saved what={saved.what} r={saved.r} onDismiss={() => setSaved(null)} />}
          <ErrorNote error={list.error ?? targets.error} />
          {mode.kind === 'new' && formReady && tab === 'profiles' && (
            <div>
              <h2 className="mb-3 text-base font-semibold">New profile</h2>
              <ProfileForm key="new" initial={emptyProfile()} creating targets={targets.data!} secretSets={profiles.data?.secret_sets} save={(body, dryRun) => guard(api.savePolicyProfile(body, { create: true, dryRun, etag }))} onSaved={(r) => void done(`Profile ${r.profile?.name ?? ''} created.`, r)} onCancel={() => setMode({ kind: 'list' })} />
            </div>
          )}
          {mode.kind === 'new' && formReady && tab === 'services' && (
            <div>
              <h2 className="mb-3 text-base font-semibold">New service</h2>
              <ServiceForm key="new" initial={emptyService()} creating targets={targets.data!} save={(body, dryRun) => guard(api.savePolicyService(body, { create: true, dryRun, etag }))} onSaved={(r) => void done(`Service ${r.service?.name ?? ''} created.`, r)} onCancel={() => setMode({ kind: 'list' })} />
            </div>
          )}
          {mode.kind === 'edit' && formReady && editingProfile && (
            <div>
              <h2 className="mb-3 text-base font-semibold">Edit profile {editingProfile.name}</h2>
              <ProfileForm key={`edit-${editingProfile.name}`} initial={profileFromServer(editingProfile)} creating={false} targets={targets.data!} affects={(editingProfile.dependents ?? []).length} secretSets={profiles.data?.secret_sets} tidy={tidyFor(editingProfile)} save={(body, dryRun) => guard(api.savePolicyProfile(body, { create: false, dryRun, etag }))} onSaved={(r) => void done(`Profile ${editingProfile.name} saved.`, r)} onCancel={() => setMode({ kind: 'list' })} />
            </div>
          )}
          {mode.kind === 'edit' && formReady && editingService && (
            <div>
              <h2 className="mb-3 text-base font-semibold">Edit service {editingService.name}</h2>
              <ServiceForm key={`edit-${editingService.name}`} initial={serviceFromServer(editingService)} creating={false} targets={targets.data!} save={(body, dryRun) => guard(api.savePolicyService(body, { create: false, dryRun, etag }))} onSaved={(r) => void done(`Service ${editingService.name} saved.`, r)} onCancel={() => setMode({ kind: 'list' })} />
            </div>
          )}
          {mode.kind === 'list' && tab === 'profiles' &&
            (list.isLoading ? <p className="text-sm text-muted">Loading profiles…</p> : (profiles.data?.profiles.length ?? 0) === 0 ? (
              <Empty icon={ScrollText} title="No profiles yet" hint="A profile says which nodes can act as an agent and what each may call. Create one with the form. Until a policy is applied every request is denied." />
            ) : (
              <ProfileList profiles={profiles.data!.profiles} network={targets.data?.network} onEdit={(p) => open({ kind: 'edit', name: p.name })} onDelete={(p) => setDel({ kind: 'profile', name: p.name, dependents: p.dependents ?? [], etag: sha })} onUpdate={(p) => { setSaved(null); setUpd({ kind: 'profile', item: p, etag: sha }) }} />
            ))}
          {mode.kind === 'list' && tab === 'services' &&
            (list.isLoading ? <p className="text-sm text-muted">Loading services…</p> : (services.data?.services.length ?? 0) === 0 ? (
              <Empty icon={ScrollText} title="No policy services yet" hint="A service is an upstream API the broker can call with a secret you choose. Profiles then grant access to it." />
            ) : (
              <ServiceList services={services.data!.services} onEdit={(s) => open({ kind: 'edit', name: s.name })} onDelete={(s) => setDel({ kind: 'service', name: s.name, dependents: s.dependents ?? [], etag: sha })} onUpdate={(s) => { setSaved(null); setUpd({ kind: 'service', item: s, etag: sha }) }} />
            ))}
        </div>
      )}
      {adding && <AddAgentDialog network={targets.data?.network} onClose={() => setAdding(false)} onCreated={(r) => setSaved({ what: `Profile ${r.profile?.name ?? ''} created.`, r })} />}
      {upd && <UpdatePolicyDialog key={`${upd.kind}:${upd.item.name}`} target={upd} etag={upd.etag} onStale={() => void refresh()} onClose={() => setUpd(null)} onSaved={(r) => { const n = upd.item.name; setUpd(null); void done(`${upd.kind === 'profile' ? 'Profile' : 'Service'} ${n} updated.`, r) }} />}
      <AccessChangeDialog spec={tidySpec} onClose={() => setTidySpec(null)} onApplied={() => { setMode({ kind: 'list' }); void refresh() }} />
      {del && <DeleteDialog target={del} etag={del.etag} onStale={() => void refresh()} onClose={() => setDel(null)} onDeleted={(r) => void done(`${del.kind === 'profile' ? 'Profile' : 'Service'} ${del.name} deleted.`, r)} />}
    </>
  )
}
