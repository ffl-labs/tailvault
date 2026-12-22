// Pure logic for "Give access" to several profiles at once (secret / folder page).
// Policy is per profile, and the server's grant is one profile per change, one passkey each. So a batch is a
// sequence of ordinary grants: every one is previewed and applied on its own, and every server check
// (path rules, protected, wide reach, stale digest) runs for each. Nothing here lowers a guardrail:
// a profile whose plan asks for an acknowledgement or a typed number is NOT applied in the batch.
import { ApiError, describeError, type AccessChangeApplied, type AccessChangePlan, type AccessIntent, type AccessProfileRows, type AccessSecretView, type AccessTarget, type Agent, type GrantTier } from './api'
import { applyIntent, confirmation } from './access-change-model'

export interface ProfileChoice {
  profile: string
  agents: string[]
  /** Already granted: shown checked and disabled, never sent. */
  has: boolean
  /** A folder where only some secrets are covered; can still be granted. */
  partial: boolean
}

/** A profile holds an operator grant when it has an immediate/ask row for every secret the view covers. */
function holdsGrant(p: AccessProfileRows): { has: boolean; partial: boolean } {
  const granted = p.counts.immediate + p.counts.ask
  if (granted === 0) return { has: false, partial: false }
  return granted >= p.counts.of ? { has: true, partial: false } : { has: false, partial: true }
}

/** Every profile the operator can pick, sorted by name. Agent names come from the agent list, not the access view. */
export function profileChoices(view: AccessSecretView | undefined, agents: Pick<Agent, 'profile' | 'name'>[], allProfiles: string[]): ProfileChoice[] {
  const names = new Set<string>([...allProfiles, ...(view?.profiles ?? []).map((p) => p.profile), ...(view?.no_access_profiles ?? [])])
  const byProfile = new Map((view?.profiles ?? []).map((p) => [p.profile, p]))
  return [...names].sort().map((profile) => {
    const row = byProfile.get(profile)
    const { has, partial } = row ? holdsGrant(row) : { has: false, partial: false }
    const listed = agents.filter((a) => a.profile === profile).map((a) => a.name).sort()
    const fromView = row?.agents.map((a) => a.name).sort() ?? []
    return { profile, agents: listed.length ? listed : fromView, has, partial }
  })
}

export const selectable = (cs: ProfileChoice[]): string[] => cs.filter((c) => !c.has).map((c) => c.profile)

export const matchesFilter = (c: ProfileChoice, q: string): boolean => {
  const s = q.trim().toLowerCase()
  return !s || c.profile.toLowerCase().includes(s) || c.agents.some((a) => a.toLowerCase().includes(s))
}

export type Outcome = 'granted' | 'already' | 'needs_confirmation' | 'changed' | 'failed'
export interface ProfileResult { profile: string; outcome: Outcome; message: string }

/** What a preview says about one profile before anything is applied. */
export function planNeedsConfirmation(plan: AccessChangePlan): boolean {
  const c = confirmation(plan)
  return c.ack.length > 0 || c.typedCount !== null
}

export const NEEDS_OWN_CONFIRMATION = 'This one needs its own confirmation (protected or wide reach). Give it access on its own to read and tick it.'

export const CHANGED_SINCE_SHOWN = 'The policy changed since you looked; review it again. Nothing was applied.'

const isConflict = (e: unknown) => e instanceof ApiError && e.status === 409

/**
 * What the operator reads in the dialog, without the parts that move on every apply (digest, policy version,
 * policy sha). Two plans with the same signature say the same thing in words.
 */
export function planSignature(plan: AccessChangePlan): string {
  const byPath = <T extends { path: string }>(xs: T[]) => [...xs].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))
  const r = plan.reach
  return JSON.stringify({
    action: plan.action,
    profile: plan.profile,
    newly: byPath(r.newly_usable).map((x) => [x.path, x.tier]),
    gone: byPath(r.no_longer_usable).map((x) => [x.path, x.tier]),
    moved: byPath(r.tier_changed).map((x) => [x.path, x.from ?? null, x.to ?? null]),
    total: r.total_newly_usable,
    truncated: r.truncated,
    warn: r.warn,
    flags: [...plan.flags].sort(),
    confirm: plan.confirm_required,
    noChange: plan.no_access_change ?? false,
    diff: plan.diff.map((d) => [d.scope, d.kind, d.direction, d.profile ?? null, d.service ?? null, d.subject ?? null, d.summary]),
    text: plan.diff_text,
    affects: [[...plan.affects.profiles].sort(), plan.affects.agents.map((a) => JSON.stringify(a)).sort()],
    notes: plan.notes,
  })
}

/** True when `fresh` says what `shown` said, ignoring digest, version and sha. */
export const samePlan = (shown: AccessChangePlan, fresh: AccessChangePlan): boolean => planSignature(shown) === planSignature(fresh)

export interface GrantApi {
  previewAccessChange: (i: AccessIntent) => Promise<AccessChangePlan>
  applyAccessChange: (i: AccessIntent, digest: string) => Promise<AccessChangeApplied>
}

/**
 * One profile: preview now, refuse to auto-confirm, and apply only a plan that says what `shown` (the plan the
 * operator read in the dialog) said. The digest is necessarily newer than the shown one once an earlier profile
 * applied, so the comparison is on content, not digest. Anything else is `changed`: nothing is applied, and a
 * 409 on apply (the policy moved again) is the same outcome; there is no blind retry. Never throws.
 */
export async function grantOne(api: GrantApi, profile: string, target: AccessTarget, tier: GrantTier, shown: AccessChangePlan | undefined): Promise<ProfileResult> {
  const intent: AccessIntent = { action: 'grant', profile, targets: [target], tier }
  let plan: AccessChangePlan
  try {
    plan = await api.previewAccessChange(intent)
  } catch (e) {
    if (isConflict(e)) return { profile, outcome: 'already', message: 'Already has this access.' }
    return { profile, outcome: 'failed', message: describeError(e) }
  }
  if (planNeedsConfirmation(plan)) return { profile, outcome: 'needs_confirmation', message: NEEDS_OWN_CONFIRMATION }
  if (!shown || !samePlan(shown, plan)) return { profile, outcome: 'changed', message: CHANGED_SINCE_SHOWN }
  try {
    await api.applyAccessChange(applyIntent(intent, plan, { ticked: [], typed: '' }), plan.plan_digest)
    return { profile, outcome: 'granted', message: 'Access granted.' }
  } catch (e) {
    if (isConflict(e)) return { profile, outcome: 'changed', message: CHANGED_SINCE_SHOWN }
    return { profile, outcome: 'failed', message: describeError(e) }
  }
}

export interface GrantManyOpts {
  /** The plan each profile showed in the dialog; only a plan matching it is applied. */
  shown: ReadonlyMap<string, AccessChangePlan>
  /** Gets each result as it lands. */
  onProgress?: (r: ProfileResult) => void
  /** Checked before each profile: once aborted nothing further is previewed or applied. */
  signal?: AbortSignal
}

/**
 * Sequential on purpose: each apply rewrites the one policy document, so the next plan's digest is only
 * valid after the previous apply.
 */
export async function grantMany(api: GrantApi, profiles: string[], target: AccessTarget, tier: GrantTier, opts: GrantManyOpts): Promise<ProfileResult[]> {
  const out: ProfileResult[] = []
  for (const p of [...new Set(profiles)]) {
    if (opts.signal?.aborted) break
    const r = await grantOne(api, p, target, tier, opts.shown.get(p))
    out.push(r)
    opts.onProgress?.(r)
  }
  return out
}

export const summarize = (rs: ProfileResult[]): { granted: number; failed: number; skipped: number } => ({
  granted: rs.filter((r) => r.outcome === 'granted').length,
  failed: rs.filter((r) => r.outcome === 'failed').length,
  skipped: rs.filter((r) => r.outcome === 'already' || r.outcome === 'needs_confirmation' || r.outcome === 'changed').length,
})
