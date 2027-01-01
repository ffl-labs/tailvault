// Pure logic for the grant / revoke / own-folder dialogs (docs/design/policy-ux.md §3, §7). No React, no DOM.
// The server resolves and enforces everything; this only decides what the console asks for and when the
// confirm button may be pressed.
import { ApiError, FieldFailure, type AccessAgentRef, type AccessChangePlan, type AccessFlag, type AccessIntent, type AccessTarget, type GrantTier, type Secret } from './api'
import { folderChoices } from './secret-move-model'

export type ChangeSpec =
  | { action: 'grant'; profile?: string; target?: AccessTarget; agentId?: string; /** Starts the dialog on this tier (the multi-grant dialog hands over the one it already asked). */ tier?: GrantTier }
  | { action: 'revoke'; profile: string; target: AccessTarget; agentId?: string }
  | { action: 'own_folder'; agentId: string; agentName: string }
  /** "Let this agent write here": the picker. Starts on the agent's own folder; a chosen folder becomes a write_folder intent. */
  | { action: 'write_folder'; agentId: string; agentName: string }
  /** "Give this agent its own copy": the agent (bound to `profile`, shared with others) moves to a new profile that starts as a copy of it. */
  | { action: 'split_profile'; agentId: string; agentName: string; profile: string }
  /** "Same access as…": the agent (bound to `profile`) gets the access of another profile. */
  | { action: 'same_as'; agentId: string; agentName: string; profile: string }
  /** "Tidy up: share a list": `profile` and the partners picked in the dialog share one named secret list. */
  | { action: 'dedupe'; profile: string; with?: string[] }

/** The two actions that move secret lists into and out of named sets (docs/design/policy-ux.md §3.2, §6). */
export const isSetAction = (a: ChangeSpec['action']): boolean => a === 'same_as' || a === 'dedupe'

/** What the operator has picked in the same_as / dedupe dialogs. */
export interface SetPicks {
  source?: string
  mode?: 'share' | 'copy' | null
  include?: ('services' | 'leases' | 'writes')[]
  setName?: string
  withProfiles?: string[]
  /** split_profile: the name of the new profile. */
  newProfile?: string
}

const NAME_RE = /^[a-z0-9][a-z0-9_-]{0,62}$/
export const validSetName = (s: string): boolean => NAME_RE.test(s)

/** A starting name for the new profile: the old profile and the agent's name, squeezed into the profile-name alphabet. */
export function suggestProfileName(profile: string, agentName: string): string {
  const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '')
  const name = [slug(profile), slug(agentName)].filter(Boolean).join('-').slice(0, 63).replace(/-+$/, '')
  return validSetName(name) ? name : ''
}

export const TIER_CHOICES: { value: GrantTier; label: string; hint: string }[] = [
  { value: 'immediate', label: 'Immediately', hint: 'The agent can use it whenever it asks, and every use is audited.' },
  { value: 'ask', label: 'Ask me each time', hint: 'You approve every use.' },
  { value: 'none', label: 'No', hint: 'The agent cannot use it.' },
]

/**
 * The tier shown as chosen. An unprotected path starts with nothing chosen (the v22 mistake was a path landing
 * in operator_paths by accident); a protected one starts on "ask me each time". Once the operator touches the
 * radios, their pick (or lack of one) is theirs.
 */
export function effectiveTier(picked: GrantTier | null, isProtected: boolean): GrantTier | null {
  if (picked) return picked
  return isProtected ? 'ask' : null
}

/** The intent to preview, or null while it is incomplete (no profile, no target, or no tier). */
export function previewIntent(spec: ChangeSpec, o: { profile?: string; target?: AccessTarget | null; tier?: GrantTier | null; activate?: 'approve' | 'auto'; /** write_folder: the folder picked; undefined = the agent's own folder, null = nothing valid picked yet. */ writeFolder?: string | null } & SetPicks): AccessIntent | null {
  if (spec.action === 'own_folder') return { action: 'own_folder', agent_id: spec.agentId, activate: o.activate ?? 'approve' }
  if (spec.action === 'write_folder') {
    const folder = o.writeFolder === undefined ? ownFolderPath(spec.agentName) : o.writeFolder
    if (!folder) return null
    const activate = o.activate ?? 'approve'
    // The agent's own folder keeps its own intent (same plan and wording as before); any other folder is a write_folder.
    if (folder === ownFolderPath(spec.agentName)) return { action: 'own_folder', agent_id: spec.agentId, activate }
    return { action: 'write_folder', agent_id: spec.agentId, folder, activate }
  }
  if (spec.action === 'split_profile') return o.newProfile && validSetName(o.newProfile) ? { action: 'split_profile', agent_id: spec.agentId, new_profile: o.newProfile } : null
  if (spec.action === 'same_as') {
    if (!o.source || !o.mode) return null
    if (o.mode === 'share') return { action: 'same_as', agent_id: spec.agentId, source_profile: o.source, mode: 'share', ...(o.setName ? { set_name: o.setName } : {}) }
    return { action: 'same_as', agent_id: spec.agentId, source_profile: o.source, mode: 'copy', ...(o.include?.length ? { include: [...o.include].sort() } : {}) }
  }
  if (spec.action === 'dedupe') {
    const others = (o.withProfiles ?? []).filter((p) => p !== spec.profile)
    if (others.length === 0 || !o.setName || !validSetName(o.setName)) return null
    return { action: 'dedupe', profiles: [spec.profile, ...others], set_name: o.setName }
  }
  const profile = spec.profile ?? o.profile
  const target = spec.target ?? o.target
  if (!profile || !target) return null
  if (spec.action === 'revoke') return { action: 'revoke', profile, targets: [target] }
  if (!o.tier) return null
  return { action: 'grant', profile, targets: [target], tier: o.tier }
}

export interface Confirmation {
  /** Flags that need an explicit tick (the server refuses the apply without them). */
  ack: AccessFlag[]
  /** The number the operator must type, or null when no typed confirmation is needed. */
  typedCount: number | null
}

const isWidened = (c: { from?: string; to?: string }) => c.to === 'immediate' && c.from !== 'immediate'

/** Secrets that end up released with no approval because of this change: new ones at "immediately" plus asks widened to immediate. */
export function immediateCount(plan: AccessChangePlan): number {
  return plan.reach.newly_usable.filter((x) => x.tier === 'immediate').length + plan.reach.tier_changed.filter(isWidened).length
}

/**
 * What the plan demands before apply: protected_immediate and wide_reach acknowledgements, and a typed number.
 * The server checks the number only for wide_reach (the count of newly usable secrets). For a protected release
 * with no wide reach the number is the console's choice: how many secrets become immediate (a tier change adds
 * none to the newly usable count, so that alone would read "0").
 */
export function confirmation(plan: AccessChangePlan): Confirmation {
  const ack = (['protected_immediate', 'wide_reach'] as AccessFlag[]).filter((f) => plan.flags.includes(f))
  if (!plan.confirm_required && ack.length === 0) return { ack, typedCount: null }
  if (plan.flags.includes('wide_reach')) return { ack, typedCount: plan.reach.total_newly_usable }
  return { ack, typedCount: immediateCount(plan) || plan.reach.total_newly_usable }
}

export interface ConfirmInput { ticked: AccessFlag[]; typed: string }

/** True when every demanded acknowledgement is ticked and the typed number matches exactly. */
export function canConfirm(plan: AccessChangePlan | undefined, input: ConfirmInput): boolean {
  if (!plan) return false
  const c = confirmation(plan)
  if (!c.ack.every((f) => input.ticked.includes(f))) return false
  if (c.typedCount !== null && !(/^\d+$/.test(input.typed.trim()) && Number(input.typed.trim()) === c.typedCount)) return false
  return true
}

/** The intent sent to apply: the previewed one plus only the acknowledgements the plan raised (a flag it did not raise is refused). */
export function applyIntent(intent: AccessIntent, plan: AccessChangePlan, input: ConfirmInput): AccessIntent {
  const c = confirmation(plan)
  return {
    ...intent,
    ...(c.ack.length ? { acknowledge: c.ack.filter((f) => input.ticked.includes(f)) } : {}),
    ...(c.typedCount !== null ? { confirm_count: c.typedCount } : {}),
  }
}

/** A changed policy or a repeated request: the preview is stale and must be reloaded. */
export const isStale = (e: unknown): boolean => e instanceof ApiError && e.status === 409 && !(e instanceof FieldFailure)

const plural = (n: number, one: string, many = one + 's') => `${n} ${n === 1 ? one : many}`

/** The one sentence repeated next to the passkey button. */
export function confirmLine(intent: AccessIntent, plan: AccessChangePlan, agentName?: string): string {
  const who = intent.profile ?? plan.profile
  const n = plan.reach.total_newly_usable
  if (intent.action === 'dedupe') {
    const names = intent.profiles ?? plan.affects.profiles
    return plan.no_access_change
      ? `Confirm: ${names.join(', ')} share the list ${intent.set_name}. No agent's access changes.`
      : `Confirm: ${names.join(', ')} share the list ${intent.set_name}.`
  }
  if (intent.action === 'same_as') {
    const agent = agentName ?? plan.profile
    const how = intent.mode === 'share' ? `follows ${intent.source_profile}'s secret list` : `gets a copy of ${intent.source_profile}'s secret list`
    const gain = n > 0 ? `, and can use ${plural(n, 'more secret')}` : ''
    return `Confirm: ${agent} ${how}${gain}.`
  }
  if (intent.action === 'split_profile') {
    return `Confirm: ${agentName ?? 'this agent'} moves to its own profile ${intent.new_profile}, a copy of ${plan.profile}. No agent's access changes.`
  }
  if (intent.action === 'own_folder') {
    return `Confirm: ${agentName ?? who} can write under agents/${agentName ?? who}/, and new secrets go live ${intent.activate === 'auto' ? 'at once' : 'after you approve them'}.`
  }
  if (intent.action === 'write_folder') return `Confirm: ${writeSentence(intent.folder ?? '', intent.activate, plan, agentName)}`
  if (intent.action === 'revoke' || intent.tier === 'none') {
    const gone = plan.reach.no_longer_usable.length
    return `Confirm: ${who} can no longer use ${gone > 0 ? plural(gone, 'secret') : 'these paths'}. The secret stays; only this access is removed.`
  }
  const how = intent.tier === 'immediate' ? 'with no approval' : 'asking you each time'
  const moved = plan.reach.tier_changed
  const clauses: string[] = []
  if (n > 0) clauses.push(`${who} can use ${plural(n, 'secret')}, ${how}`)
  if (moved.length === 1) clauses.push(`${moved[0].path} moves from ${tierWords(moved[0].from)} to ${tierWords(moved[0].to)} for ${who}`)
  else if (moved.length > 1) clauses.push(`${plural(moved.length, 'secret')} change how ${who} uses them (see the list above)`)
  if (clauses.length === 0) return `Confirm: ${who} can use 0 secrets right now (the path matches none yet), ${how}.`
  return `Confirm: ${clauses.join(', and ')}.`
}

const tierWords = (t?: string) => (t === 'immediate' ? 'immediately' : t === 'ask' ? 'ask each time' : 'no access')

/** Agents the change touches besides the one the dialog started from. */
export function otherAgents(plan: AccessChangePlan, agentId?: string): AccessAgentRef[] {
  return plan.affects.agents.filter((a) => a.id !== agentId)
}

export interface TargetOption { path: string; kind: 'secret' | 'folder' }

/**
 * The server's path rules for a grant target (normalizeIntent): never restricted/, and at least two segments
 * (a whole project cannot be granted). Anything else is refused after the operator has picked a tier, so it is not offered.
 */
export function grantablePath(path: string): boolean {
  const parts = path.split('/')
  return parts.length >= 2 && parts[0] !== 'restricted'
}

/** ssh_ca and db_admin secrets (not agent-written) are never released to an agent under any policy. */
export const neverReleased = (s: Pick<Secret, 'kind' | 'origin'>): boolean => s.origin !== 'agent' && (s.kind === 'ssh_ca' || s.kind === 'db_admin')

/** True when "Give access" can be offered for this target at all. */
export const canGrantTarget = (t: AccessTarget, secret?: Pick<Secret, 'kind' | 'origin'>): boolean => grantablePath(t.path) && !(secret && neverReleased(secret))

/** Everything the operator can pick: secrets, and the folders that hold them. Nothing free-typed, no globs, nothing the server always refuses. */
export function targetOptions(secrets: Pick<Secret, 'path' | 'kind' | 'origin'>[]): TargetOption[] {
  const ok = secrets.filter((s) => grantablePath(s.path) && !neverReleased(s))
  const folders = new Set<string>()
  for (const s of ok) {
    const parts = s.path.split('/')
    for (let i = 1; i < parts.length; i++) folders.add(parts.slice(0, i).join('/'))
  }
  return [
    ...[...folders].filter(grantablePath).sort().map((path) => ({ path, kind: 'folder' as const })),
    ...ok.map((s) => ({ path: s.path, kind: 'secret' as const })).sort((a, b) => a.path.localeCompare(b.path)),
  ]
}

export type SplitNote = 'none' | 'split' | 'acl' | 'both'

/**
 * Which wording the "this also affects" block uses. Only a profile shared by two or more agents has anything to say.
 * ACL wording follows the agents' origin (any legacy agent is bound by a tailnet grant), not can_split.
 */
export function affectsKind(plan: AccessChangePlan): SplitNote {
  if (plan.affects.agents.length < 2) return 'none'
  const legacy = plan.affects.agents.some((a) => a.origin === 'legacy')
  const split = plan.affects.can_split
  return legacy && split ? 'both' : legacy ? 'acl' : 'split'
}

export const optionLabel = (o: TargetOption) => (o.kind === 'folder' ? `${o.path}/  (folder)` : o.path)

// ---- "Let this agent write here" ----

export const ownFolderPath = (agentName: string): string => `agents/${agentName}`

/** What the operator typed, as a folder path: outer slashes and spaces dropped, so "team/builds/" works. */
export const cleanFolder = (s: string): string => s.trim().replace(/^\/+|\/+$/g, '')

/** The server's folder rules, checked early so the preview is not asked for nonsense. The server still decides. Null when fine. */
export function folderProblem(folder: string): string | null {
  if (!folder) return 'Enter a folder.'
  if (/[*?[\]]/.test(folder)) return 'No wildcards: name the folder itself.'
  if (!/^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*$/.test(folder)) return 'Use letters, digits, . _ - and / between folder names.'
  if (folder.split('/')[0] === 'restricted') return 'restricted/ is never written by an agent.'
  if (folder.split('/').length < 2) return 'Name a folder inside a project, like team/builds.'
  return null
}

/** Folders offered in the picker: every folder that holds a secret (and its parents), inside a project, never restricted/. */
export function writeFolderChoices(paths: string[]): string[] {
  return folderChoices(paths).filter((f) => folderProblem(f) === null)
}

/**
 * The sentence under the picker and next to the passkey button. It names every agent that shares the profile
 * (the rules belong to the profile, so they all get the folder), not only the one the dialog started from.
 */
export function writeSentence(folder: string, activate: 'approve' | 'auto' | undefined, plan: AccessChangePlan, agentName?: string): string {
  const names = [...new Set(plan.affects.agents.map((a) => a.name))].sort()
  const who = names.length > 0 ? names.join(', ') : agentName ?? plan.profile
  return `${who} can create, rotate and use secrets under \`${folder}/**\`. New versions go live ${activate === 'auto' ? 'at once' : 'after you approve them'}.`
}

// ---- "Tidy up: share a list" candidates ----

/** The two lists a profile writes itself (not what it gets from a set), as the form's profile resource carries them. */
type ProfileLists = { name: string; secrets?: { use?: { operator_paths?: string[]; approve_operator_paths?: string[] } } }

const own = (p: ProfileLists) => ({ imm: p.secrets?.use?.operator_paths ?? [], ask: p.secrets?.use?.approve_operator_paths ?? [] })

export interface Overlap { name: string; common: number; total: number; ratio: number }

/** Entries two profiles both list literally, per list: what dedupe would move into the shared set (the server decides; this only finds candidates). */
export function commonEntries(a: ProfileLists, b: ProfileLists): number {
  const x = own(a)
  const y = own(b)
  return x.imm.filter((e) => y.imm.includes(e)).length + x.ask.filter((e) => y.ask.includes(e)).length
}

/** A profile overlaps another heavily when they share at least this many entries and most of the smaller list. */
export const OVERLAP_MIN_COMMON = 5
export const OVERLAP_MIN_RATIO = 0.6

/** The other profiles `profile` overlaps heavily with, most overlap first. */
export function overlaps(profile: ProfileLists, all: ProfileLists[]): Overlap[] {
  const mine = own(profile)
  const myTotal = mine.imm.length + mine.ask.length
  return all
    .filter((p) => p.name !== profile.name)
    .map((p) => {
      const o = own(p)
      const total = o.imm.length + o.ask.length
      const common = commonEntries(profile, p)
      return { name: p.name, common, total, ratio: Math.min(myTotal, total) === 0 ? 0 : common / Math.min(myTotal, total) }
    })
    .filter((o) => o.common >= OVERLAP_MIN_COMMON && o.ratio >= OVERLAP_MIN_RATIO)
    .sort((a, b) => b.common - a.common || a.name.localeCompare(b.name))
}

/** How many entries every profile in the list shares (an upper bound on what dedupe moves). */
export function commonAll(ps: ProfileLists[]): number {
  if (ps.length < 2) return 0
  const [first, ...rest] = ps.map(own)
  return first.imm.filter((e) => rest.every((o) => o.imm.includes(e))).length + first.ask.filter((e) => rest.every((o) => o.ask.includes(e))).length
}
