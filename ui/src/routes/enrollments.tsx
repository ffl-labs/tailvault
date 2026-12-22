import { useEffect, useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import {
  ApiError,
  api,
  describeError,
  type EnrollmentAccess,
  type EnrollmentOptions,
  type EnrollmentPlan,
  type EnrollmentView,
} from './api'
import { Badge, Mono, inputCls } from './kit'
import { POLL_MS, countdown, useNow } from './hooks'

export const TEMPLATES = ['builder-namespace-only', 'hermes-like', 'ci']

const WARNINGS: Record<string, string> = {
  host_mismatch: 'Declared host differs from the node name',
  look_alike: 'Another pending request declares the same name or host',
  many_from_login: 'This login filed more than one request',
}
const WIDENS: Record<string, string> = {
  new_profile: 'new profile',
  pin_bypass: 'profile pinned to other tags; this agent uses it from the enrollment tag',
  shared_profile: 'shared profile: other agents use it too',
  operator_override: 'operator changed the requested access',
}
const widenText = (f: string) => WIDENS[f] ?? f.replaceAll('_', ' ')

export interface EnrollmentTargets {
  profiles: string[]
  services: string[]
}

/** Text that came from the agent: plain text only, truncated behind a control. */
function Declared({ label, children }: { label: string; children: string }) {
  const [more, setMore] = useState(false)
  const long = children.length > 120
  return (
    <>
      <dt className="text-muted">{label}</dt>
      <dd>
        <span className="break-words">{long && !more ? `${children.slice(0, 120)}…` : children}</span>{' '}
        <span className="text-xs text-muted">(unverified, written by the agent)</span>
        {long && (
          <button className="ml-2 cursor-pointer text-xs underline" onClick={() => setMore(!more)}>
            {more ? 'show less' : 'show more'}
          </button>
        )}
      </dd>
    </>
  )
}

const accessText = (a: EnrollmentAccess) => `${a.kind === 'same_as' ? 'same as' : a.kind} ${a.name}`

function OverrideEditor({ value, targets, onChange }: { value?: EnrollmentAccess; targets: EnrollmentTargets; onChange: (a?: EnrollmentAccess) => void }) {
  const kind = value?.kind ?? 'profile'
  const names = kind === 'template' ? TEMPLATES : targets.profiles
  const name = value?.name ?? names[0] ?? ''
  const set = (patch: Partial<EnrollmentAccess>) => {
    const k = patch.kind ?? kind
    const next: EnrollmentAccess = { kind: k, name: patch.name ?? (patch.kind ? (k === 'template' ? TEMPLATES : targets.profiles)[0] ?? '' : name) }
    const params = k === 'template' ? (patch.params ?? (patch.kind ? undefined : value?.params)) : undefined
    if (params) next.params = params
    onChange(next)
  }
  const p = value?.params
  return (
    <fieldset className="space-y-2 rounded-md border border-border p-3">
      <legend className="px-1 text-xs text-muted">Change access (operator override)</legend>
      <div className="flex flex-wrap gap-2">
        <select aria-label="Access kind" className={`${inputCls} w-auto`} value={kind} onChange={(e) => set({ kind: e.target.value as EnrollmentAccess['kind'] })}>
          <option value="profile">Existing profile</option>
          <option value="same_as">Same access as</option>
          <option value="template">Template</option>
        </select>
        <select aria-label="Access name" className={`${inputCls} w-auto`} value={name} onChange={(e) => set({ name: e.target.value })}>
          {names.map((n) => <option key={n} value={n}>{n}</option>)}
        </select>
        <Button size="sm" variant="ghost" onClick={() => onChange(undefined)}>Use requested access</Button>
      </div>
      {kind === 'template' && (
        <div className="flex flex-wrap gap-3 text-sm">
          <label className="flex items-center gap-2">
            Namespace
            <input aria-label="Template namespace" className={`${inputCls} w-44`} value={p?.namespace ?? ''} onChange={(e) => set({ params: { ...p, namespace: e.target.value || undefined } })} />
          </label>
          <label className="flex items-center gap-2">
            Services
            <input
              aria-label="Template services"
              className={`${inputCls} w-44`}
              placeholder="comma separated"
              defaultValue={(p?.services ?? []).join(',')}
              onBlur={(e) => set({ params: { ...p, services: e.target.value.split(',').map((s) => s.trim()).filter(Boolean) } })}
            />
          </label>
          <label className="flex items-center gap-2">
            Leases
            <input
              aria-label="Template leases"
              className={`${inputCls} w-44`}
              placeholder="comma separated"
              defaultValue={(p?.leases ?? []).join(',')}
              onBlur={(e) => set({ params: { ...p, leases: e.target.value.split(',').map((s) => s.trim()).filter(Boolean) } })}
            />
          </label>
        </div>
      )}
    </fieldset>
  )
}

/**
 * One pending request. Shows the server's plan and nothing else: every option change re-fetches the
 * preview, and Approve sends exactly the plan on screen (the server refuses it with 409 if policy moved).
 */
export function EnrollmentCard({ e, now, targets, onDone }: { e: EnrollmentView; now: number; targets: EnrollmentTargets; onDone?: () => void }) {
  const [opts, setOpts] = useState<EnrollmentOptions>({})
  const [plan, setPlan] = useState<EnrollmentPlan | undefined>(e.plan)
  const [planError, setPlanError] = useState<string | undefined>(e.plan_error)
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState<'approve' | 'reject' | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [conflict, setConflict] = useState(false)
  const [rejecting, setRejecting] = useState(false)
  const [reason, setReason] = useState('')
  const [showChange, setShowChange] = useState(false)
  const [showRaw, setShowRaw] = useState(false)
  const seq = useRef(0)

  const left = new Date(e.expires_at).getTime() - now
  const expired = e.status === 'expired' || (e.status === 'pending' && left <= 0)
  const live = e.status === 'pending' && !expired
  const effective = plan?.effective_access ?? e.access
  const canMode = effective.kind === 'same_as'
  const canExclude = plan ? plan.action === 'create_profile' : false

  async function refresh(o: EnrollmentOptions) {
    const n = ++seq.current
    setLoading(true)
    try {
      const p = await api.previewEnrollment(e.id, o)
      if (n !== seq.current) return
      setPlan(p)
      setPlanError(undefined)
    } catch (err) {
      if (n !== seq.current) return
      setPlan(undefined)
      setPlanError(describeError(err))
    } finally {
      if (n === seq.current) setLoading(false)
    }
  }
  function change(next: EnrollmentOptions) {
    setOpts(next)
    setConflict(false)
    setError(null)
    void refresh(next)
  }

  // A pending request that arrives without a plan (list omitted it) is previewed once.
  useEffect(() => {
    if (!e.plan && !e.plan_error && e.status === 'pending') void refresh({})
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [e.id])

  async function approve() {
    if (!plan || loading) return
    setBusy('approve')
    setError(null)
    try {
      await api.approveEnrollment(e.id, plan)
      onDone?.()
    } catch (err) {
      if (err instanceof ApiError && (err.status === 409 || err.code === 'conflict')) {
        // Policy moved since the preview. Show the fresh plan; the operator decides again. No retry.
        setConflict(true)
        void refresh(opts)
      } else setError(describeError(err))
    } finally {
      setBusy(null)
    }
  }
  async function reject() {
    setBusy('reject')
    setError(null)
    try {
      await api.rejectEnrollment(e.id, reason.trim() || undefined)
      onDone?.()
    } catch (err) {
      setError(describeError(err))
    } finally {
      setBusy(null)
    }
  }

  const services = targets.services
  const excluded = opts.exclude ?? []

  return (
    <Card className="space-y-3 border-accent/50 p-4" data-testid="enrollment-card">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-medium">
          Request <Mono>{e.id}</Mono>
        </h3>
        <span className="text-xs text-muted" data-testid="enrollment-expiry">
          {e.status === 'pending' ? (expired ? 'expired' : `expires in ${countdown(e.expires_at, now)}`) : e.status}
        </span>
      </div>

      {e.warnings.length > 0 && (
        <ul className="flex flex-wrap gap-2" aria-label="Warnings">
          {e.warnings.map((w) => (
            <li key={w}><Badge tone="warn">{WARNINGS[w] ?? w}</Badge></li>
          ))}
        </ul>
      )}

      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
        <dt className="text-muted">Who</dt>
        <dd>
          {e.requester.login ?? 'unknown login'} on node <Mono>{e.requester.node_name ?? e.requester.node_id}</Mono>
          {e.requester.addr && <> (<Mono>{e.requester.addr}</Mono>)</>}
          {e.path === 'tagged' ? ', node already tagged' : ', user-owned, not tagged'}
        </dd>
        <Declared label="Declares name">{e.declared.name}</Declared>
        <Declared label="Declares host">{e.declared.host}</Declared>
        {e.declared.reason && <Declared label="Reason">{e.declared.reason}</Declared>}
        <dt className="text-muted">Key</dt>
        <dd><Mono>{e.fingerprint}</Mono> <span className="text-xs text-muted">(compare with the agent's terminal)</span></dd>
        <dt className="text-muted">Path</dt>
        <dd data-testid="enrollment-path">
          {e.path === 'tagged' ? 'tagged: the node already carries the enrollment tag' : 'private_node: will create a private agent node with a one-time join key'}
        </dd>
        <dt className="text-muted">Requested</dt>
        <dd><Mono>{accessText(e.access)}</Mono></dd>
      </dl>

      {live && (
        <div className="space-y-2">
          {(canMode || canExclude) && (
            <div className="flex flex-wrap items-center gap-4 text-sm">
              {canMode && (
                <fieldset className="flex items-center gap-3">
                  <legend className="sr-only">Mode</legend>
                  {(['attach', 'copy'] as const).map((m) => (
                    <label key={m} className="flex items-center gap-1 max-shell:min-h-11 max-shell:gap-2">
                      <input
                        type="radio"
                        name={`mode-${e.id}`}
                        checked={(opts.mode ?? 'attach') === m}
                        onChange={() => change({ ...opts, mode: m, exclude: m === 'attach' ? undefined : opts.exclude })}
                      />
                      {m === 'attach' ? 'Share the profile (attach)' : 'Own copy'}
                    </label>
                  ))}
                </fieldset>
              )}
              {canExclude && services.length > 0 && (
                <fieldset className="flex flex-wrap items-center gap-3">
                  <legend className="sr-only">Exclude services</legend>
                  <span className="text-muted">Exclude:</span>
                  {services.map((s) => (
                    <label key={s} className="flex items-center gap-1">
                      <input
                        type="checkbox"
                        checked={excluded.includes(s)}
                        onChange={(ev) => {
                          const ex = ev.target.checked ? [...excluded, s] : excluded.filter((x) => x !== s)
                          change({ ...opts, exclude: ex.length ? ex : undefined })
                        }}
                      />
                      {s}
                    </label>
                  ))}
                </fieldset>
              )}
            </div>
          )}
          <div>
            <Button size="sm" variant="ghost" aria-expanded={showChange} onClick={() => setShowChange(!showChange)}>
              {showChange ? 'Hide access change' : 'Change access'}
            </Button>
          </div>
          {showChange && (
            <OverrideEditor
              value={opts.override}
              targets={targets}
              onChange={(a) => change({ mode: undefined, exclude: undefined, override: a })}
            />
          )}
        </div>
      )}

      <section aria-label="Plan" aria-busy={loading} className="space-y-2 rounded-md border border-border p-3 text-sm">
        {planError && !plan ? (
          <p role="alert" className="text-bad" data-testid="plan-error">Plan cannot be computed: {planError}</p>
        ) : !plan ? (
          <p className="text-muted">Computing plan…</p>
        ) : (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-muted">Access</span>
              <Mono>{accessText(plan.effective_access)}</Mono>
              <span className="text-muted">→</span>
              <span>{plan.action === 'create_profile' ? 'new profile' : 'existing profile'} <Mono>{plan.profile}</Mono></span>
              {loading && <span className="text-xs text-muted">updating…</span>}
            </div>
            <ul className="list-disc space-y-0.5 pl-5" data-testid="plan-summary">
              {plan.summary.map((l, i) => <li key={i}>{l}</li>)}
            </ul>
            {plan.widens.length > 0 && (
              <div className="flex flex-wrap items-center gap-2" data-testid="plan-widens">
                <span className="text-muted">Widens</span>
                {plan.widens.map((f) => <Badge key={f} tone="warn" data-testid={`widen-${f}`}>{widenText(f)}</Badge>)}
              </div>
            )}
            {plan.shared_with && plan.shared_with.length > 0 && (
              <p className="text-xs text-muted">Also used by: {plan.shared_with.join(', ')}</p>
            )}
            {plan.diff.length === 0 ? (
              <p className="text-xs text-muted">No change to the profile; this agent gets all of it.</p>
            ) : (
              <ul className="space-y-1" aria-label="Policy diff" data-testid="plan-diff">
                {plan.diff.map((r, i) => (
                  <li key={i} className="flex flex-wrap items-center gap-2">
                    <Badge tone={r.direction === 'widened' ? 'warn' : r.direction === 'narrowed' ? 'ok' : 'mute'}>{r.direction}</Badge>
                    <span>{r.summary}</span>
                  </li>
                ))}
              </ul>
            )}
            {plan.profile_yaml && (
              <div className="space-y-1">
                <button type="button" className="text-xs text-accent-text underline" aria-expanded={showRaw} aria-controls={`raw-diff-${e.id}`}
                  data-testid="raw-diff-toggle" onClick={() => setShowRaw((v) => !v)}>
                  {showRaw ? 'hide raw policy diff' : 'show raw policy diff'}
                </button>
                {showRaw && (
                  <pre id={`raw-diff-${e.id}`} className="max-h-72 overflow-auto rounded border border-border bg-bg p-2 font-mono text-xs" data-testid="raw-diff" aria-label="Raw policy change (read-only)">{plan.profile_yaml}</pre>
                )}
              </div>
            )}
          </>
        )}
        {planError && plan && <p role="alert" className="text-bad">{planError}</p>}
      </section>

      {conflict && (
        <p role="alert" className="text-sm text-accent-text" data-testid="enrollment-conflict">
          The policy changed since this plan was shown. The plan above was re-fetched. Review it and approve again.
        </p>
      )}
      {error && <p role="alert" className="text-sm text-bad">{error}</p>}

      {rejecting && live && (
        <label className="block text-sm">
          Reason (optional, shown to the agent)
          <input className={`${inputCls} mt-1`} maxLength={280} value={reason} onChange={(ev) => setReason(ev.target.value)} />
        </label>
      )}

      <div className="flex flex-wrap justify-end gap-2">
        {!live ? (
          <span className="text-sm text-muted">{expired ? 'This request expired. The agent must file a new one.' : `This request was ${e.status}.`}</span>
        ) : rejecting ? (
          <>
            <Button variant="ghost" onClick={() => setRejecting(false)} disabled={busy !== null}>Cancel</Button>
            <Button variant="secondary" className="text-bad" onClick={reject} disabled={busy !== null} aria-label={`Confirm reject ${e.declared.name}`}>
              Confirm reject
            </Button>
          </>
        ) : (
          <>
            <Button variant="secondary" onClick={() => setRejecting(true)} disabled={busy !== null} aria-label={`Reject ${e.declared.name}`}>Reject</Button>
            {plan && (
              <Button onClick={approve} disabled={busy !== null || loading} aria-label={`Approve with passkey ${e.declared.name}`}>
                Approve with passkey
              </Button>
            )}
          </>
        )}
      </div>
    </Card>
  )
}

/** Pending enrollment requests, polled. Renders nothing when there are none. */
export function EnrollmentQueue() {
  const qc = useQueryClient()
  const now = useNow()
  const list = useQuery({ queryKey: ['enrollments', 'pending'], queryFn: () => api.enrollments('pending'), refetchInterval: POLL_MS })
  const links = useQuery({ queryKey: ['policy-link-targets'], queryFn: api.policyLinkTargets })
  const items = list.data ?? []
  const targets: EnrollmentTargets = { profiles: (links.data?.profiles ?? []).map((p) => p.name), services: (links.data?.services ?? []).map((s) => s.name) }
  if (items.length === 0) return null
  const done = () => {
    void qc.invalidateQueries({ queryKey: ['enrollments'] })
    void qc.invalidateQueries({ queryKey: ['agents'] })
  }
  return (
    <section aria-labelledby="enroll-h" className="mb-8">
      <h2 id="enroll-h" className="mb-2 text-sm font-medium text-accent-text">Enrollment requests ({items.length})</h2>
      <ul className="space-y-3">
        {items.map((e) => (
          <li key={e.id}><EnrollmentCard e={e} now={now} targets={targets} onDone={done} /></li>
        ))}
      </ul>
    </section>
  )
}
