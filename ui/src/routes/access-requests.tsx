import { useEffect, useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { ApiError, api, describeError, type AccessFlag, type AccessRequestFlag, type AccessRequestPlan, type AccessRequestWriteFlag, type AccessRequestWriteFolder, type AccessRequestTier, type AccessRequestView } from './api'
import { Badge, Mono } from './kit'
import { POLL_MS, countdown, useNow } from './hooks'
import { canConfirm, confirmation } from './access-change-model'
import { Reach } from './access-change'

/** Pending access requests, polled. Shared by the Approvals inbox and the Agents screen badge. */
export const usePendingAccessRequests = () =>
  useQuery({ queryKey: ['access-requests', 'pending'], queryFn: () => api.accessRequests('pending'), refetchInterval: POLL_MS })

const FLAGS: Record<AccessRequestFlag, string> = {
  missing_path: 'no such secret',
  ungrantable_kind: 'cannot be granted (ssh_ca / db_admin)',
  restricted: 'restricted: never granted',
  already_granted: 'already granted',
}

/** One plain line per flag on a write folder. The server's `detail` (when it has one) is appended for the flags it explains. */
export function writeFlagText(f: AccessRequestWriteFlag, w: AccessRequestWriteFolder): string {
  const detail = w.detail ? `: ${w.detail}` : ''
  switch (f) {
    case 'restricted':
      return 'restricted/ is never written by an agent'
    case 'operator_secrets':
      return w.operator_secrets === 1 ? '1 secret here was written by an operator or is protected; an agent could replace it' : `${w.operator_secrets} secrets here were written by an operator or are protected; an agent could replace them`
    case 'overlaps_profile':
      return `This folder overlaps what another profile can write${detail}`
    case 'activation_conflict':
      return `Activation conflict${detail}`
    case 'already_granted':
      return 'This profile can already write here'
  }
}

const TIERS: { value: AccessRequestTier; label: string; hint: string }[] = [
  { value: 'ask', label: 'Ask me each time', hint: 'Recommended. Every use waits for your approval.' },
  { value: 'immediate', label: 'Immediately', hint: 'The agent can use it whenever it asks, and each use is audited.' },
]

const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? '' : 's'}`

const askedText = (p: { path?: string; folder?: string }) => (p.folder !== undefined && p.folder !== '' ? `${p.folder}/` : p.path ?? '')

/**
 * One pending access request. The agent's name and reason are text the agent wrote: they go through React text
 * nodes only (never innerHTML, never markdown), inside a quote labelled as untrusted. The plan is the server's;
 * every tier change re-fetches it and Approve sends exactly the plan on screen (409 if policy moved).
 */
export function AccessRequestCard({ r, now, onDone }: { r: AccessRequestView; now: number; onDone?: (approved?: AccessRequestView) => void }) {
  const [tier, setTier] = useState<AccessRequestTier>('ask')
  const [activate, setActivate] = useState<'approve' | 'auto'>('approve')
  const [plan, setPlan] = useState<AccessRequestPlan | undefined>(r.plan)
  const [planError, setPlanError] = useState<string | undefined>(r.plan_error)
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState<'approve' | 'deny' | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [conflict, setConflict] = useState(false)
  const [ticked, setTicked] = useState<AccessFlag[]>([])
  const [typed, setTyped] = useState('')
  const seq = useRef(0)

  const left = new Date(r.expires_at).getTime() - now
  const expired = r.status === 'expired' || (r.status === 'pending' && left <= 0)
  const live = r.status === 'pending' && !expired

  async function refresh(t: AccessRequestTier, a: 'approve' | 'auto' = activate) {
    const n = ++seq.current
    setLoading(true)
    try {
      const p = r.write_folder ? await api.previewAccessRequest(r.id, t, a) : await api.previewAccessRequest(r.id, t)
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
  function pickTier(t: AccessRequestTier) {
    setTier(t)
    setTicked([])
    setTyped('')
    setConflict(false)
    setError(null)
    void refresh(t)
  }
  function pickActivate(a: 'approve' | 'auto') {
    setActivate(a)
    setTicked([])
    setTyped('')
    setConflict(false)
    setError(null)
    void refresh(tier, a)
  }
  // The list carries the plan for the default tier; a request that arrives without one is previewed once.
  useEffect(() => {
    if (!r.plan && !r.plan_error && r.status === 'pending') void refresh('ask')
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [r.id])

  const conf = plan?.change ? confirmation(plan.change) : null
  // A request for a write folder only has no secret paths, so there may be no grant plan: approvable is what counts.
  const ready = !!plan && plan.approvable && !loading && (!plan.change || canConfirm(plan.change, { ticked, typed })) && busy === null

  async function approve() {
    if (!plan || !ready) return
    setBusy('approve')
    setError(null)
    try {
      const done = await api.approveAccessRequest(r.id, {
        tier: plan.tier,
        ...(plan.write_folder ? { activate } : {}),
        plan_digest: plan.plan_digest,
        policy_version: plan.policy_version,
        policy_sha256: plan.policy_sha256,
        ...(conf && conf.ack.length ? { acknowledge: conf.ack.filter((f) => ticked.includes(f)) } : {}),
        ...(conf && conf.typedCount !== null ? { confirm_count: conf.typedCount } : {}),
      })
      onDone?.(done)
    } catch (err) {
      if (err instanceof ApiError && (err.status === 409 || err.code === 'conflict')) {
        // Policy moved since the preview: nothing was applied. Show the fresh plan; the operator decides again.
        setConflict(true)
        setTicked([])
        setTyped('')
        void refresh(tier)
      } else setError(describeError(err))
    } finally {
      setBusy(null)
    }
  }
  async function deny() {
    setBusy('deny')
    setError(null)
    try {
      await api.rejectAccessRequest(r.id)
      onDone?.()
    } catch (err) {
      setError(describeError(err))
    } finally {
      setBusy(null)
    }
  }

  const others = (plan?.change?.affects.agents ?? []).filter((a) => a.id !== r.agent.id)
  const grantN = plan?.grant_paths.length ?? 0
  const wf = plan?.write_folder
  const wfFolder = wf?.folder ?? r.write_folder
  // The activation choice only makes sense for a clean ask. A lone activation conflict keeps it so the operator can go back.
  const showActivate = live && !!r.write_folder && !!wf && wf.flags.every((f) => f === 'activation_conflict')
  const wfNames = (wf?.agents ?? []).map((a) => a.name || a.id)
  const agentLabel = r.agent.name || r.agent.id

  return (
    <Card className="space-y-3 border-accent/50 p-4" data-testid="access-request-card">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="flex items-center gap-2 text-sm font-medium">
          <Badge tone="warn">Access request</Badge>
          <Mono>{r.id}</Mono>
        </h3>
        <span className="text-xs text-muted" data-testid="access-request-expiry">
          {r.status === 'pending' ? (expired ? 'expired' : `expires in ${countdown(r.expires_at, now)}`) : r.status}
        </span>
      </div>

      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
        <dt className="text-muted">Agent</dt>
        <dd>
          <span className="break-words" data-testid="access-request-agent">{agentLabel}</span> <span className="text-xs text-muted">(name chosen by the agent)</span>
        </dd>
        <dt className="text-muted">Profile</dt>
        <dd>
          <Mono>{r.agent.profile}</Mono>
          {others.length > 0 && (
            <span className="ml-2 text-xs text-muted" data-testid="access-request-shared">
              also used by {others.map((a) => a.name).join(', ')}: they get this access too
            </span>
          )}
        </dd>
        {(plan?.items ?? r.paths).length > 0 && <dt className="text-muted">Asks for</dt>}
        {(plan?.items ?? r.paths).length > 0 && <dd>
          <ul className="space-y-1" data-testid="access-request-paths">
            {(plan?.items ?? r.paths.map((p) => ({ ...p, flags: [], resolved: [] }))).map((it, i) => (
              <li key={i}>
                <Mono className="break-all">{askedText(it)}</Mono>
                {it.folder !== undefined && it.folder !== '' && it.resolved.length > 0 && <span className="ml-2 text-xs text-muted">{plural(it.resolved.length, 'secret')} inside now</span>}
                {it.flags.map((f) => <Badge key={f} tone="bad" className="ml-2">{FLAGS[f]}</Badge>)}
                {it.resolved.map((x) => (
                  <span key={x.path} className="ml-2 inline-flex flex-wrap items-center gap-1">
                    {it.folder !== undefined && it.folder !== '' && <Mono className="break-all text-muted">{x.path}</Mono>}
                    {x.protected && <Badge tone="warn">protected</Badge>}
                    {x.flags.map((f) => <Badge key={f} tone="bad">{FLAGS[f]}</Badge>)}
                  </span>
                ))}
              </li>
            ))}
          </ul>
        </dd>}
        {wfFolder && <dt className="text-muted">Wants to write here</dt>}
        {wfFolder && (
          <dd data-testid="access-request-write" className="space-y-1">
            <Mono className="break-all">{wfFolder}/</Mono>
            {wf && wf.flags.map((f) => <p key={f} role="note" className="text-bad" data-testid={`write-flag-${f}`}>{writeFlagText(f, wf)}</p>)}
            {wf && wfNames.length > 0 && <p className="text-xs text-muted" data-testid="access-request-write-agents">Gets this access: {wfNames.join(', ')}. The rules belong to the profile, so everyone who shares it gets the folder.</p>}
            {wf && (wf.secret_users ?? []).length > 0 && <p role="note" className="text-xs text-muted" data-testid="access-request-secret-users">Sent from this folder: {(wf.secret_users ?? []).join('; ')}. An agent that writes the folder can create or replace the value they send.</p>}
            {r.write_granted && <p className="text-ok" data-testid="write-granted">Write access to {wfFolder}/ given.</p>}
          </dd>
        )}
        <dt className="text-muted">Reason</dt>
        <dd>
          <blockquote className="whitespace-pre-wrap break-words border-l-2 border-border pl-3" data-testid="access-request-reason">{r.reason}</blockquote>
          <span className="text-xs text-muted">(unverified, written by the agent; shown as plain text)</span>
        </dd>
      </dl>

      {live && (
        <fieldset className="flex flex-col gap-2" data-testid="access-request-tier">
          <legend className="mb-1 text-sm font-medium">How should {agentLabel} be able to use it?</legend>
          {TIERS.map((c) => (
            <label key={c.value} className={`flex cursor-pointer items-start gap-3 rounded-md border p-3 text-sm ${tier === c.value ? 'border-accent bg-accent/10' : 'border-border'}`}>
              <input type="radio" name={`tier-${r.id}`} value={c.value} checked={tier === c.value} className="mt-1" onChange={() => pickTier(c.value)} />
              <span><span className="block font-medium">{c.label}</span><span className="block text-muted">{c.hint}</span></span>
            </label>
          ))}
        </fieldset>
      )}

      {showActivate && (
        <fieldset className="flex flex-col gap-2" data-testid="access-request-activate">
          <legend className="mb-1 text-sm font-medium">When do new versions in {wfFolder}/ go live?</legend>
          {([['approve', 'New versions go live after I approve them', 'Recommended. Each new version waits in Approvals.'], ['auto', 'New versions go live at once', 'Caution: nobody reviews a new version before the agent can use it.']] as const).map(([v, label, hint]) => (
            <label key={v} className={`flex cursor-pointer items-start gap-3 rounded-md border p-3 text-sm ${activate === v ? 'border-accent bg-accent/10' : 'border-border'}`}>
              <input type="radio" name={`activate-${r.id}`} value={v} checked={activate === v} className="mt-1" onChange={() => pickActivate(v)} />
              <span><span className="block font-medium">{label}</span><span className={`block ${v === 'auto' ? 'text-accent-text' : 'text-muted'}`}>{hint}</span></span>
            </label>
          ))}
        </fieldset>
      )}

      <section aria-label="Plan" aria-busy={loading} className="space-y-2 rounded-md border border-border p-3 text-sm">
        {planError && !plan ? (
          <p role="alert" className="text-bad" data-testid="plan-error">Plan cannot be computed: {planError}</p>
        ) : !plan ? (
          <p className="text-muted">Computing plan…</p>
        ) : (
          <>
            {loading && <p className="text-xs text-muted" role="status">updating…</p>}
            {!plan.approvable && <p role="note" className="text-bad" data-testid="access-request-blocked">Nothing here can be approved{plan.blocked ? `: ${plan.blocked}.` : '.'} Deny it, or ask the agent to file a new request.</p>}
            {plan.change && (
              <>
                <pre data-testid="diff-text" className="overflow-x-auto whitespace-pre-wrap break-words rounded-md border border-border bg-bg p-3 font-mono text-xs">{plan.change.diff_text.trim() || '(no policy lines change)'}</pre>
                <Reach plan={plan.change} profile={r.agent.profile} />
              </>
            )}
            {plan.approvable && plan.change && conf && conf.ack.includes('protected_immediate') && (
              <label className="flex items-start gap-2">
                <input type="checkbox" className="mt-1" checked={ticked.includes('protected_immediate')} onChange={(e) => setTicked((t) => (e.target.checked ? [...t, 'protected_immediate'] : t.filter((x) => x !== 'protected_immediate')))} />
                <span>This is protected. Release it with no approval.</span>
              </label>
            )}
            {plan.approvable && plan.change && conf && conf.ack.includes('wide_reach') && (
              <label className="flex items-start gap-2">
                <input type="checkbox" className="mt-1" checked={ticked.includes('wide_reach')} onChange={(e) => setTicked((t) => (e.target.checked ? [...t, 'wide_reach'] : t.filter((x) => x !== 'wide_reach')))} />
                <span>I know this is a wide change: {plural(plan.change.reach.total_newly_usable, 'secret')} become usable.</span>
              </label>
            )}
            {plan.approvable && conf && conf.typedCount !== null && (
              <label className="block">
                Type {conf.typedCount} to confirm
                <input className="mt-1 block w-24 rounded-md border border-border bg-bg px-2 py-1" inputMode="numeric" autoComplete="off" aria-label={`Type ${conf.typedCount} to confirm`} value={typed} onChange={(e) => setTyped(e.target.value)} />
              </label>
            )}
            {plan.approvable && (
              <p className="font-medium" data-testid="confirm-line">
                Confirm:{' '}
                {grantN > 0 && <>{agentLabel} can use {plural(grantN, 'secret')}, {plan.tier === 'ask' ? 'asking you each time' : 'immediately, with no approval'}.</>}
                {grantN > 0 && wf && ' '}
                {wf && <>{wfNames.length > 0 ? wfNames.join(', ') : agentLabel} can create, rotate and use secrets under `{wf.folder}/**`. New versions go live {activate === 'auto' ? 'at once' : 'after you approve them'}.</>}
              </p>
            )}
          </>
        )}
        {planError && plan && <p role="alert" className="text-bad">{planError}</p>}
      </section>

      {conflict && (
        <p role="alert" className="text-sm text-accent-text" data-testid="access-request-conflict">
          The policy changed since this plan was shown, so nothing was applied. The plan above was re-fetched. Review it and approve again.
        </p>
      )}
      {error && <p role="alert" className="text-sm text-bad">{error}</p>}

      <div className="flex flex-wrap justify-end gap-2">
        {!live ? (
          <span className="text-sm text-muted">{expired ? 'This request expired. The agent must file a new one.' : `This request was ${r.status}.`}{r.write_granted && r.write_folder ? ` Write access to ${r.write_folder}/ given.` : ''}</span>
        ) : (
          <>
            <Button variant="secondary" onClick={deny} disabled={busy !== null} aria-label={`Deny ${agentLabel}`}>Deny</Button>
            <Button onClick={approve} disabled={!ready} aria-label={`Approve with passkey ${agentLabel}`}>
              {busy === 'approve' ? 'Waiting for your passkey…' : 'Approve with passkey'}
            </Button>
          </>
        )}
      </div>
    </Card>
  )
}

/** Pending access requests as inbox cards. Renders nothing when there are none. */
export function AccessRequestQueue() {
  const qc = useQueryClient()
  const now = useNow()
  const list = usePendingAccessRequests()
  const items = list.data ?? []
  // A request leaves the list the moment it is approved; keep one line about the folder it gave.
  const [given, setGiven] = useState<AccessRequestView[]>([])
  if (items.length === 0 && given.length === 0) return null
  const done = (approved?: AccessRequestView) => {
    if (approved?.write_granted && approved.write_folder) setGiven((g) => [...g.filter((x) => x.id !== approved.id), approved])
    void qc.invalidateQueries({ queryKey: ['access-requests'] })
    void qc.invalidateQueries({ queryKey: ['access'] })
    void qc.invalidateQueries({ queryKey: ['agents'] })
  }
  return (
    <section aria-labelledby="access-req-h" className="mb-8">
      <h2 id="access-req-h" className="mb-2 text-sm font-medium text-accent-text">Access requests ({items.length})</h2>
      {given.length > 0 && (
        <ul role="status" className="mb-3 space-y-1 text-sm text-ok" data-testid="access-request-given">
          {given.map((g) => <li key={g.id}>{g.agent.name || g.agent.id}: write access to {g.write_folder}/ given.</li>)}
        </ul>
      )}
      <ul className="space-y-3">
        {items.map((r) => (
          <li key={r.id}><AccessRequestCard r={r} now={now} onDone={done} /></li>
        ))}
      </ul>
    </section>
  )
}
