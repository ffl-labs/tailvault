// "Give access" from a secret or folder: tick one or more profiles, choose how, grant them all.
// Each profile is its own server-checked grant with its own passkey (see access-grant-many-model.ts).
import { useEffect, useRef, useState } from 'react'
import { useQueries, useQuery, useQueryClient } from '@tanstack/react-query'
import * as Dialog from '@radix-ui/react-dialog'
import { Button } from '@/components/ui/button'
import { api, type AccessChangePlan, type AccessTarget, type GrantTier } from './api'
import { Badge, ErrorNote, Mono, inputCls } from './kit'
import { TIER_CHOICES, confirmLine, effectiveTier } from './access-change-model'
import { NEEDS_OWN_CONFIRMATION, grantMany, matchesFilter, planNeedsConfirmation, profileChoices, selectable, summarize, type ProfileResult } from './access-grant-many-model'

const plural = (n: number, one: string, many = one + 's') => `${n} ${n === 1 ? one : many}`
const TIERS = TIER_CHOICES.filter((c) => c.value !== 'none')
const OUTCOME_LABEL = { granted: 'Granted', already: 'Already had it', needs_confirmation: 'Not applied', changed: 'Not applied', failed: 'Failed' } as const
const OUTCOME_TONE = { granted: 'ok', already: 'mute', needs_confirmation: 'warn', changed: 'warn', failed: 'bad' } as const

export function GrantManyDialog({ target, open, onClose, onReview }: { target: AccessTarget; open: boolean; onClose: () => void; /** Opens the single-profile dialog (full preview, acknowledgements, typed count) for one profile. */ onReview: (profile: string, tier?: GrantTier | null) => void }) {
  // While a batch runs the dialog cannot be dismissed (Escape, overlay, Cancel): closing would leave grants
  // running with passkey prompts behind a dialog the operator no longer sees.
  const [busy, setBusy] = useState(false)
  const keep = (e: Event) => { if (busy) e.preventDefault() }
  return (
    <Dialog.Root open={open} onOpenChange={(o) => !o && !busy && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-[60] bg-black/50" />
        <Dialog.Content
          data-testid="grant-many-dialog"
          aria-describedby="grant-many-desc"
          onEscapeKeyDown={keep}
          onPointerDownOutside={keep}
          onInteractOutside={keep}
          className="fixed inset-x-2 top-[max(0.5rem,env(safe-area-inset-top))] bottom-[max(0.5rem,env(safe-area-inset-bottom))] z-[70] flex flex-col gap-4 overflow-y-auto rounded-xl border border-border bg-surface p-4 shadow-2xl focus:outline-none sm:inset-x-auto sm:top-[6dvh] sm:bottom-auto sm:left-1/2 sm:max-h-[88dvh] sm:w-[min(640px,94vw)] sm:-translate-x-1/2 sm:p-5"
        >
          {open && <Body key={`${target.kind}:${target.path}`} target={target} onClose={onClose} onReview={onReview} onBusy={setBusy} />}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}

function Body({ target, onClose, onReview, onBusy }: { target: AccessTarget; onClose: () => void; onReview: (profile: string, tier?: GrantTier | null) => void; onBusy: (b: boolean) => void }) {
  const qc = useQueryClient()
  // Belt and braces with the parent's no-dismiss rule: if the body goes away anyway, the batch stops before the next profile.
  const abort = useRef<AbortController | null>(null)
  useEffect(() => () => { abort.current?.abort(); onBusy(false) }, [onBusy])
  const [picked, setPicked] = useState<GrantTier | null>(null)
  const [sel, setSel] = useState<string[]>([])
  const [filter, setFilter] = useState('')
  const [running, setRunning] = useState(false)
  const [results, setResults] = useState<ProfileResult[] | null>(null)
  const [fatal, setFatal] = useState<unknown>(null)

  const access = useQuery({ queryKey: ['access', 'secret', target.kind, target.path], queryFn: () => api.accessSecret(target.path, target.kind) })
  const profiles = useQuery({ queryKey: ['policy-profiles'], queryFn: api.policyProfiles })
  const agents = useQuery({ queryKey: ['agents'], queryFn: api.agents })
  const isProtected = access.data?.protected ?? false
  const tier = effectiveTier(picked, isProtected)

  const choices = profileChoices(access.data, agents.data ?? [], (profiles.data?.profiles ?? []).map((p) => p.name))
  const free = selectable(choices)
  const shown = choices.filter((c) => matchesFilter(c, filter))
  const chosen = sel.filter((p) => free.includes(p))
  const allOn = free.length > 0 && free.every((p) => chosen.includes(p))

  // Read-only previews: what each ticked profile would gain, and whether it needs its own confirmation.
  const previews = useQueries({
    queries: chosen.map((profile) => ({
      queryKey: ['access-change', 'preview', 'grant-many', profile, target.kind, target.path, tier],
      queryFn: () => api.previewAccessChange({ action: 'grant', profile, targets: [target], tier: tier! }),
      enabled: !!tier,
      retry: false,
      gcTime: 0,
      staleTime: 0,
    })),
  })
  const note = (i: number) => {
    const q = previews[i]
    if (!tier || !q || q.isFetching) return null
    if (q.isError) return { text: (q.error as { status?: number }).status === 409 ? 'Already has this access.' : `Cannot grant: ${(q.error as Error).message}`, bad: true, review: false, plan: null }
    if (q.data && planNeedsConfirmation(q.data)) return { text: NEEDS_OWN_CONFIRMATION, bad: true, review: true, plan: null }
    if (q.data) return { text: `Can use ${plural(q.data.reach.total_newly_usable, 'more secret')}${q.data.reach.tier_changed.length ? `, ${plural(q.data.reach.tier_changed.length, 'tier change')}` : ''}.`, bad: false, review: false, plan: q.data }
    return null
  }
  const okCount = previews.filter((q) => q.isSuccess && !planNeedsConfirmation(q.data)).length
  const previewing = previews.some((q) => q.isFetching)
  const ready = !!tier && chosen.length > 0 && !previewing && okCount > 0 && !running

  const toggle = (p: string, on: boolean) => setSel((s) => (on ? [...s.filter((x) => x !== p), p] : s.filter((x) => x !== p)))

  const run = async () => {
    if (!tier) return
    // The plan each profile showed is the plan the operator read; only a click-time plan that matches it is applied.
    const shown = new Map<string, AccessChangePlan>()
    chosen.forEach((p, i) => { const d = previews[i]?.data; if (d) shown.set(p, d) })
    const ctl = new AbortController()
    abort.current = ctl
    setRunning(true)
    onBusy(true)
    setFatal(null)
    const done: ProfileResult[] = []
    try {
      await grantMany(api, chosen, target, tier, { shown, signal: ctl.signal, onProgress: (r) => { done.push(r); setResults([...done]) } })
    } catch (e) {
      setFatal(e) // grantMany reports per-profile errors itself; this is a bug path, never silent
    } finally {
      setRunning(false)
      onBusy(false)
      // The policy moved: access views, and the previews the notes were read from, are reloaded.
      await Promise.all(['access', 'access-change', 'agents', 'secrets', 'policy-profiles'].map((k) => qc.invalidateQueries({ queryKey: [k] })))
    }
  }

  const total = chosen.length
  if (results && !running) {
    const s = summarize(results)
    const retry = results.filter((r) => r.outcome === 'failed' || r.outcome === 'needs_confirmation' || r.outcome === 'changed').map((r) => r.profile)
    return (
      <>
        <Dialog.Title className="text-lg font-semibold">{s.failed === 0 && s.skipped === 0 ? 'Access granted' : 'Give access: results'}</Dialog.Title>
        <Dialog.Description id="grant-many-desc" className="text-sm text-muted">
          {plural(s.granted, 'profile')} granted{s.failed ? `, ${s.failed} failed` : ''}{s.skipped ? `, ${s.skipped} not applied` : ''}.
        </Dialog.Description>
        <ul data-testid="grant-results" className="flex flex-col gap-2">
          {results.map((r) => (
            <li key={r.profile} data-testid={`result-${r.profile}`} data-outcome={r.outcome} className="flex flex-wrap items-center gap-2 rounded-md border border-border p-2 text-sm">
              <Badge tone={OUTCOME_TONE[r.outcome]}>{OUTCOME_LABEL[r.outcome]}</Badge>
              <Mono>{r.profile}</Mono>
              <span className="text-muted">{r.message}</span>
              {(r.outcome === 'needs_confirmation' || r.outcome === 'changed') && <Button size="sm" variant="ghost" className="ml-auto h-7 px-2" aria-label={`Review and grant ${r.profile}`} onClick={() => onReview(r.profile, tier)}>Review and grant</Button>}
            </li>
          ))}
        </ul>
        <div className="mt-auto flex flex-wrap justify-end gap-2">
          {retry.length > 0 && <Button variant="secondary" onClick={() => { setSel(retry); setResults(null) }}>Back to the list</Button>}
          <Button onClick={onClose}>Close</Button>
        </div>
      </>
    )
  }

  return (
    <>
      <div>
        <Dialog.Title className="break-words text-lg font-semibold">Give access: {target.path}{target.kind === 'folder' ? '/' : ''}</Dialog.Title>
        <Dialog.Description id="grant-many-desc" className="mt-1 text-sm text-muted">
          Tick every profile that should get it. Each one is checked by the server and confirmed with its own passkey. A profile applies to all of its agents.
        </Dialog.Description>
      </div>
      <ErrorNote error={access.error ?? profiles.error ?? agents.error ?? fatal} />
      {isProtected && <p className="text-sm" data-testid="protected-note"><Badge tone="warn">protected</Badge> <span className="text-muted">This path is protected, so it starts on “Ask me each time”.</span></p>}

      <fieldset className="flex flex-col gap-2" data-testid="tier-choice">
        <legend className="mb-1 text-sm font-medium">How may they use it?</legend>
        {TIERS.map((c) => (
          <label key={c.value} className={`flex cursor-pointer items-start gap-3 rounded-md border p-3 text-sm ${tier === c.value ? 'border-accent bg-accent/10' : 'border-border'}`}>
            <input type="radio" name="grant-many-tier" value={c.value} checked={tier === c.value} className="mt-1" disabled={running} onChange={() => setPicked(c.value)} />
            <span><span className="block font-medium">{c.label}</span><span className="block text-muted">{c.hint}</span></span>
          </label>
        ))}
        {!tier && <p className="text-xs text-muted">Choose one to continue. Nothing is chosen for you.</p>}
      </fieldset>

      <fieldset className="flex flex-col gap-1" data-testid="profile-choice">
        <legend className="mb-1 text-sm font-medium">Who gets it?</legend>
        {choices.length > 8 && <input className={inputCls} value={filter} placeholder="Filter profiles or agents" aria-label="Filter profiles" onChange={(e) => setFilter(e.target.value)} />}
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" aria-label="Select all" checked={allOn} disabled={free.length === 0 || running}
            onChange={(e) => setSel(e.target.checked ? free : [])} />
          <span className="font-medium">Select all</span>
          <span className="text-xs text-muted">({plural(free.length, 'profile')} without access)</span>
        </label>
        <ul className="max-h-64 space-y-1 overflow-y-auto">
          {shown.map((c) => {
            const i = chosen.indexOf(c.profile)
            const n = i >= 0 ? note(i) : null
            return (
              <li key={c.profile} data-testid={`choice-${c.profile}`} className="rounded-md border border-border px-3 py-2 text-sm">
                <label className="flex flex-wrap items-center gap-2">
                  <input type="checkbox" aria-label={c.profile} checked={c.has || chosen.includes(c.profile)} disabled={c.has || running}
                    onChange={(e) => toggle(c.profile, e.target.checked)} />
                  <span className="font-medium">{c.profile}</span>
                  <span className="text-muted">{c.agents.length ? `${plural(c.agents.length, 'agent')}: ${c.agents.join(', ')}` : 'no agents bound'}</span>
                  {c.has && <Badge tone="ok">Already has access</Badge>}
                  {c.partial && <Badge tone="warn">partial</Badge>}
                </label>
                {c.has && <Button size="sm" variant="ghost" className="ml-6 h-6 px-2" aria-label={`Change how ${c.profile} uses it`} disabled={running} onClick={() => onReview(c.profile)}>Change how it is used</Button>}
                {n && <p className={`mt-1 pl-6 text-xs ${n.bad ? 'text-bad' : 'text-muted'}`} data-testid={`note-${c.profile}`}>{n.text}{n.review && <Button size="sm" variant="ghost" className="ml-2 h-6 px-2" aria-label={`Review and grant ${c.profile}`} onClick={() => onReview(c.profile, tier)}>Review and grant</Button>}</p>}
                {n?.plan && tier && (
                  <details className="mt-1 pl-6 text-xs" data-testid={`change-${c.profile}`}>
                    <summary className="cursor-pointer text-muted">Show change</summary>
                    <pre data-testid={`diff-text-${c.profile}`} className="mt-1 whitespace-pre-wrap break-words rounded bg-surface-2 p-2 font-mono">{n.plan.diff_text.trimEnd()}</pre>
                    <p data-testid={`confirm-line-${c.profile}`} className="mt-1">{confirmLine({ action: 'grant', profile: c.profile, targets: [target], tier }, n.plan)}</p>
                  </details>
                )}
              </li>
            )
          })}
          {shown.length === 0 && <li className="text-sm text-muted">No profile matches.</li>}
        </ul>
      </fieldset>

      {running && <p role="status" className="text-sm text-muted" data-testid="grant-progress">Granting {(results?.length ?? 0) + 1} of {total}… confirm each passkey prompt.</p>}
      <div className="mt-auto flex flex-wrap justify-end gap-2">
        <Button variant="ghost" onClick={onClose} disabled={running}>Cancel</Button>
        <Button disabled={!ready} onClick={() => void run()}>
          {running ? 'Waiting for your passkey…' : okCount > 1 ? `Grant access to ${okCount} profiles` : 'Grant access'}
        </Button>
      </div>
    </>
  )
}
