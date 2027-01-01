// Read-only "who can use this" (secret / folder) and "what can this agent reach" views.
// Both project the server-side resolver (GET /v1/access/*); nothing here evaluates policy.
import { useEffect, useId, useRef, useState, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api, type AccessAgentRef, type AccessAgentView, type AccessProfileRows, type AccessRow, type AccessSecretView } from './api'
import { Button } from '@/components/ui/button'
import { Badge, ErrorNote, Mono } from './kit'
import { AccessChangeDialog } from './access-change'
import { GrantManyDialog } from './access-grant-many'
import { GrantPanel, DEFAULT_NETWORK } from './policy-grant'
import { canGrantTarget, grantablePath, type ChangeSpec } from './access-change-model'

export type TierKey = 'immediate' | 'ask' | 'agent_written'
export const TIER_LABEL: Record<TierKey, string> = { immediate: 'Immediately', ask: 'Ask me each time', agent_written: 'Agent-written' }
const TIER_TONE = { immediate: 'ok', ask: 'warn', agent_written: 'mute' } as const
const TIER_HINT: Record<TierKey, string> = {
  immediate: 'The agent gets the value as soon as it asks.',
  ask: 'Each use waits for you to approve it.',
  agent_written: 'Written by an agent (this profile, or one it lists under from_profiles); released without asking.',
}

export const rowTier = (r: AccessRow): TierKey => (r.class === 'agent_written' ? 'agent_written' : (r.tier ?? 'ask'))
export const plural = (n: number, one: string, many = one + 's') => `${n} ${n === 1 ? one : many}`

export function TierChip({ tier }: { tier: TierKey }) {
  return <Badge tone={TIER_TONE[tier]} data-testid={`tier-${tier}`}>{TIER_LABEL[tier]}</Badge>
}

/** Which profile entry grants the access, in words. An entry a secret set grants (via_set) is attributed to the set, not to the profile. */
export function viaText(row: AccessRow, profile: string): string {
  const tier = rowTier(row)
  if (tier === 'agent_written') {
    return `Profile ${profile} may use secrets that agents wrote, through its secrets.use paths or from_profiles rules${row.via ? ` (entry ${row.via})` : ''}.`
  }
  const list = tier === 'ask' ? 'approve_operator_paths' : 'operator_paths'
  if (!row.via) return `Granted by profile ${profile} (${list}).`
  const effect = tier === 'ask' ? 'each use needs your approval' : 'it is released immediately'
  if (row.via_set) {
    const sets = row.via_set.split(',').map((s) => s.replace(/^set:/, '')).join(', ')
    return `Profile ${profile} gets ${row.via} through secret ${row.via_set.includes(',') ? 'sets' : 'set'} ${sets} (${list}), so ${effect}.`
  }
  return `Profile ${profile} lists ${row.via} under secrets.use.${list}, so ${effect}.`
}

/** A small click-to-open explanation. Esc and clicking elsewhere close it; it is not a modal. */
export function Popover({ label, panel }: { label: ReactNode; panel: ReactNode }) {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLSpanElement>(null)
  const id = useId()
  useEffect(() => {
    if (!open) return
    const onDown = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false) }
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false) }
    document.addEventListener('mousedown', onDown)
    document.addEventListener('keydown', onKey)
    return () => { document.removeEventListener('mousedown', onDown); document.removeEventListener('keydown', onKey) }
  }, [open])
  return (
    <span ref={ref} className="relative inline-block">
      <button type="button" aria-expanded={open} aria-controls={open ? id : undefined} onClick={() => setOpen((o) => !o)}
        className="cursor-pointer rounded text-xs text-muted underline decoration-dotted underline-offset-2 hover:text-fg focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent">
        {label}
      </button>
      {open && (
        <span id={id} role="note" className="fixed inset-x-3 bottom-[max(0.75rem,env(safe-area-inset-bottom))] z-30 block rounded-md sm:absolute sm:inset-x-auto sm:bottom-auto sm:left-0 sm:top-full sm:mt-1 sm:w-64 border border-border bg-surface p-3 text-left text-xs text-fg shadow-lg">
          {panel}
        </span>
      )}
    </span>
  )
}

export function ViaPopover({ row, profile }: { row: AccessRow; profile: string }) {
  return (
    <Popover
      label={<>via {row.via ? <Mono>{row.via}</Mono> : `profile ${profile}`}</>}
      panel={<span data-testid="via-panel">{viaText(row, profile)}</span>}
    />
  )
}

function Agents({ agents }: { agents: AccessAgentRef[] }) {
  if (agents.length === 0) return <span className="text-muted">no agents bound</span>
  return <span className="text-muted">{plural(agents.length, 'agent')}: {agents.map((a) => a.name).sort().join(', ')}</span>
}

function ProtectedBadge() {
  return <Badge tone="warn" data-testid="protected-badge">protected</Badge>
}

/** Folder: "hermes: 12 of 12 immediately, 2 ask". */
export function countSummary(c: AccessProfileRows['counts']): string {
  const parts: string[] = []
  if (c.immediate) parts.push(`${c.immediate} of ${c.of} immediately`)
  if (c.ask) parts.push(`${c.ask} of ${c.of} ask`)
  if (c.agent_written) parts.push(`${c.agent_written} of ${c.of} agent-written`)
  return parts.join(', ')
}

/** Start points for the change dialogs. Absent in read-only renderings (tests, previews). */
export interface SecretActions { grant: () => void; revoke: (profile: string) => void }
export interface AgentActions { grant: () => void; revoke: (row: AccessRow) => void; ownFolder: () => void; sameAs?: () => void; split?: () => void }

export function SecretAccess({ view, actions }: { view: AccessSecretView; actions?: SecretActions }) {
  const isFolder = view.scope === 'folder'
  const info = view.secrets[0]
  const withAccess = view.profiles.filter((p) => p.rows.length > 0)
  const noAccess = view.no_access_profiles
  const never = !isFolder && info?.never_released
  // The server applies the path rules to a revoke too, so a top-level or restricted/ target gets no Remove button.
  const canRevoke = grantablePath(view.path)
  return (
    <section aria-label="Who can use this" data-testid="who-can-use" className="flex flex-col gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-sm font-medium">Who can use this</h3>
        {view.protected && <ProtectedBadge />}
        {actions && view.policy_version !== 0 && !(view.scope === 'secret' && view.secrets[0]?.never_released) && canGrantTarget({ path: view.path, kind: view.scope }) && (
          <Button size="sm" variant="secondary" className="ml-auto" onClick={actions.grant}>Give access</Button>
        )}
      </div>
      {view.policy_version === 0 && <p className="text-sm text-muted">No policy is loaded, so no agent can use anything.</p>}
      {never && <p className="text-sm text-muted" data-testid="never-released">Not released to agents under any policy ({info.kind} secrets stay with the vault).</p>}
      {info && !isFolder && !info.usable && <p className="text-sm text-muted">This secret has no active version yet, so nothing is released.</p>}
      {isFolder && <p className="text-xs text-muted">{plural(view.secrets.length, 'secret')} directly in this folder (what <Mono>{view.path}/*</Mono> covers).{view.subfolders.length > 0 && <> Subfolders are not covered: {view.subfolders.join(', ')}.</>}</p>}
      {withAccess.length === 0 && !never && view.policy_version !== 0 && <p className="text-sm text-muted" data-testid="nobody">Nobody. No profile can use {isFolder ? 'anything in' : ''} this {isFolder ? 'folder' : 'secret'}.</p>}
      {!isFolder
        ? (['immediate', 'ask', 'agent_written'] as TierKey[]).map((tier) => {
            const rows = withAccess.flatMap((p) => p.rows.filter((r) => rowTier(r) === tier).map((r) => ({ p, r })))
            if (rows.length === 0) return null
            return (
              <ul key={tier} aria-label={TIER_LABEL[tier]} className="space-y-1.5">
                {rows.map(({ p, r }) => (
                  <li key={p.profile} className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm" data-testid={`who-${p.profile}`}>
                    <TierChip tier={tier} />
                    <span className="font-medium">{p.profile}</span>
                    <Agents agents={p.agents} />
                    <ViaPopover row={r} profile={p.profile} />
                    {actions && canRevoke && tier !== 'agent_written' && (
                      <Button size="sm" variant="ghost" className="h-7 px-2 text-bad" aria-label={`Remove access for ${p.profile}`} onClick={() => actions.revoke(p.profile)}>Remove access</Button>
                    )}
                  </li>
                ))}
              </ul>
            )
          })
        : withAccess.map((p) => <FolderProfile key={p.profile} p={p} onRemove={actions && canRevoke && p.counts.immediate + p.counts.ask > 0 ? () => actions.revoke(p.profile) : undefined} />)}
      {actions && !canRevoke && withAccess.length > 0 && <p className="text-xs text-muted" data-testid="edit-in-policy">Entries that cover this are edited in the Policy editor.</p>}
      {noAccess.length > 0 && (
        <p className="text-sm text-muted" data-testid="no-access">Nobody else. {plural(noAccess.length, 'other profile')} ({noAccess.join(', ')}) {noAccess.length === 1 ? 'has' : 'have'} no access.</p>
      )}
      {view.truncated && <p className="text-xs text-muted">The list is capped; counts are exact.</p>}
    </section>
  )
}

function FolderProfile({ p, onRemove }: { p: AccessProfileRows; onRemove?: () => void }) {
  return (
    <details className="rounded-md border border-border p-2 text-sm" data-testid={`who-${p.profile}`}>
      <summary className="flex cursor-pointer flex-wrap items-center gap-x-2 gap-y-1">
        <span className="font-medium">{p.profile}</span>
        <span>{countSummary(p.counts)}</span>
        <Agents agents={p.agents} />
      </summary>
      <ul className="mt-2 space-y-1.5">
        {p.rows.map((r) => (
          <li key={r.path} className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <TierChip tier={rowTier(r)} />
            <Mono className="break-all">{r.path}</Mono>
            {r.protected && <ProtectedBadge />}
            <ViaPopover row={r} profile={p.profile} />
          </li>
        ))}
      </ul>
      {onRemove && <Button size="sm" variant="ghost" className="mt-2 h-7 px-2 text-bad" aria-label={`Remove all access for ${p.profile} to this folder`} onClick={onRemove}>Remove all access to this folder</Button>}
    </details>
  )
}

/** Container: loads the view for a secret or folder. Keyed by path so a new selection starts clean. */
export function WhoCanUse({ path, scope }: { path: string; scope: 'secret' | 'folder' }) {
  const q = useQuery({ queryKey: ['access', 'secret', scope, path], queryFn: () => api.accessSecret(path, scope) })
  const [spec, setSpec] = useState<ChangeSpec | null>(null)
  const [grantOpen, setGrantOpen] = useState(false)
  const target = { path, kind: scope } as const
  return (
    <>
      <ErrorNote error={q.error} />
      {q.isLoading && <p className="text-sm text-muted" role="status">Loading who can use this…</p>}
      {q.data && <SecretAccess view={q.data} actions={{ grant: () => setGrantOpen(true), revoke: (profile) => setSpec({ action: 'revoke', profile, target }) }} />}
      <AccessChangeDialog spec={spec} onClose={() => setSpec(null)} />
      <GrantManyDialog target={target} open={grantOpen} onClose={() => setGrantOpen(false)} onReview={(profile, tier) => { setGrantOpen(false); setSpec({ action: 'grant', profile, target, ...(tier ? { tier } : {}) }) }} />
    </>
  )
}

// ---- Agent side ----

export const FOLDER_COLLAPSE_AFTER = 10
export const parentFolder = (path: string) => (path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '')

/** Rows grouped by parent folder, in path order. */
export function groupByFolder(rows: AccessRow[]): { folder: string; rows: AccessRow[] }[] {
  const m = new Map<string, AccessRow[]>()
  for (const r of [...rows].sort((a, b) => a.path.localeCompare(b.path))) {
    const f = parentFolder(r.path)
    m.set(f, [...(m.get(f) ?? []), r])
  }
  return [...m].map(([folder, rs]) => ({ folder, rows: rs }))
}

function AccessRowItem({ r, profile, onRemove }: { r: AccessRow; profile: string; onRemove?: (r: AccessRow) => void }) {
  return (
    <li className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-sm">
      <Mono className="break-all">{r.path}</Mono>
      {r.protected && <ProtectedBadge />}
      <ViaPopover row={r} profile={profile} />
      {onRemove && r.class === 'operator' && grantablePath(r.path) && <Button size="sm" variant="ghost" className="h-7 px-2 text-bad" aria-label={`Remove access to ${r.path}`} onClick={() => onRemove(r)}>Remove access</Button>}
    </li>
  )
}

export function TierGroup({ tier, rows, profile, onRemove }: { tier: TierKey; rows: AccessRow[]; profile: string; onRemove?: (r: AccessRow) => void }) {
  if (rows.length === 0) return null
  const collapse = rows.length > FOLDER_COLLAPSE_AFTER
  return (
    <section aria-label={`${TIER_LABEL[tier]} (${rows.length})`} data-testid={`tier-group-${tier}`} className="rounded-md border border-border p-3">
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <TierChip tier={tier} />
        <span className="text-sm font-medium">{rows.length}</span>
        <span className="text-xs text-muted">{TIER_HINT[tier]}</span>
      </div>
      {collapse ? (
        <div className="space-y-1">
          {groupByFolder(rows).map((g) => (
            <details key={g.folder} className="text-sm">
              <summary className="cursor-pointer"><Mono>{g.folder || '(top level)'}</Mono> <span className="text-muted">({g.rows.length})</span></summary>
              <ul className="mt-1 space-y-1 pl-4">{g.rows.map((r) => <AccessRowItem key={r.path} r={r} profile={profile} onRemove={onRemove} />)}</ul>
            </details>
          ))}
        </div>
      ) : (
        <ul className="space-y-1">{rows.map((r) => <AccessRowItem key={r.path} r={r} profile={profile} onRemove={onRemove} />)}</ul>
      )}
    </section>
  )
}

export function writeSummary(w: AccessAgentView['write']): string[] {
  const out: string[] = []
  const act = (a?: string) => (a === 'approve' ? 'new versions go live after you approve' : a === 'auto' ? 'new versions go live at once' : '')
  if (w.create_paths.length) out.push(`Can create ${w.create_paths.join(', ')}${act(w.create_activate) ? `: ${act(w.create_activate)}` : ''}`)
  if (w.rotate_paths.length) out.push(`Can rotate ${w.rotate_paths.join(', ')}${act(w.rotate_activate) ? `: ${act(w.rotate_activate)}` : ''}`)
  return out
}

export function AgentAccess({ view, actions, aclSnippet }: { view: AccessAgentView; actions?: AgentActions; aclSnippet?: ReactNode }) {
  const b = view.binding
  const profile = b.profile
  const total = view.counts.immediate + view.counts.ask + view.counts.agent_written
  const writes = writeSummary(view.write)
  const live = view.agent.status !== 'revoked' && view.profile_in_policy
  const hasOwn = view.write.create_paths.includes(`agents/${view.agent.name}/**`)
  const shared = view.shared_with.length > 0
  // Only a database-row binding (enrollment) can be re-pointed; an ACL-bound agent gets the grant snippet instead.
  const canSplit = live && shared && b.can_change_profile && b.origin === 'enrollment'
  const aclOnly = live && shared && b.origin === 'legacy'
  return (
    <section aria-label="Access" data-testid="agent-access" className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-sm font-medium">Access</h3>
        {actions && live && (
          <span className="ml-auto flex flex-wrap gap-2">
            <Button size="sm" variant="secondary" onClick={actions.grant}>Add access</Button>
            {actions.sameAs && <Button size="sm" variant="secondary" onClick={actions.sameAs}>Same access as…</Button>}
            {actions.split && canSplit && <Button size="sm" variant="secondary" onClick={actions.split}>Give this agent its own copy</Button>}
            {!hasOwn && <Button size="sm" variant="secondary" onClick={actions.ownFolder}>Let it write in its own folder</Button>}
          </span>
        )}
      </div>
      <p className="text-sm" data-testid="access-header">
        Profile <Mono>{profile}</Mono>
        {view.shared_with.length > 0 ? <> shared with {view.shared_with.map((a) => a.name).sort().join(', ')} (a change to the profile affects {plural(view.shared_with.length + 1, 'agent')})</> : <> used by this agent only</>}
        . Bound by {b.origin === 'enrollment' ? 'an enrollment' : 'a tailnet ACL grant (cap/agent), which Tailvault cannot edit'}.
      </p>
      {aclOnly && aclSnippet && (
        <div className="flex flex-col gap-2 text-sm" data-testid="acl-split-note">
          <p className="text-muted">This agent shares the profile but is bound by your tailnet policy, which Tailvault cannot edit. To give it its own access, add a separate profile and a matching grant:</p>
          {aclSnippet}
        </div>
      )}
      {view.agent.status === 'revoked' && <p className="text-sm text-bad">This agent is revoked and reaches nothing.</p>}
      {!view.profile_in_policy && view.agent.status !== 'revoked' && <p className="text-sm text-muted">Profile {profile} is not in the active policy, so this agent reaches nothing.</p>}
      {view.profile_in_policy && view.agent.status !== 'revoked' && total === 0 && <p className="text-sm text-muted" data-testid="reaches-nothing">This agent can not use any secret.</p>}
      <TierGroup tier="ask" rows={view.tiers.ask} profile={profile} onRemove={actions?.revoke} />
      <TierGroup tier="immediate" rows={view.tiers.immediate} profile={profile} onRemove={actions?.revoke} />
      <TierGroup tier="agent_written" rows={view.tiers.agent_written} profile={profile} />
      {(writes.length > 0 || view.services > 0 || view.leases > 0) && (
        <ul className="space-y-1 text-sm text-muted" data-testid="access-extras">
          {writes.map((w) => <li key={w}>{w}</li>)}
          {(view.services > 0 || view.leases > 0) && <li>{plural(view.services, 'service')} · {plural(view.leases, 'lease')}</li>}
        </ul>
      )}
      {view.truncated && <p className="text-xs text-muted">The list is capped; counts are exact.</p>}
    </section>
  )
}

/** The grant snippet an ACL-bound agent needs for its own profile: same panel and queries the Policy page and the change dialog use. */
function LegacyGrant({ profile }: { profile: string }) {
  const profiles = useQuery({ queryKey: ['policy-profiles'], queryFn: api.policyProfiles })
  const links = useQuery({ queryKey: ['policy-targets'], queryFn: api.policyLinkTargets })
  const tags = profiles.data?.profiles.find((p) => p.name === profile)?.tailnet.tags ?? []
  return <GrantPanel name={profile} tags={tags} network={links.data?.network ?? DEFAULT_NETWORK} />
}

export function AgentAccessPanel({ agentId }: { agentId: string }) {
  const q = useQuery({ queryKey: ['access', 'agent', agentId], queryFn: () => api.accessAgent(agentId) })
  const [spec, setSpec] = useState<ChangeSpec | null>(null)
  const v = q.data
  return (
    <>
      <ErrorNote error={q.error} />
      {q.isLoading && <p className="text-sm text-muted" role="status">Loading access…</p>}
      {v && (
        <AgentAccess
          view={v}
          actions={{
            grant: () => setSpec({ action: 'grant', profile: v.binding.profile, agentId: v.agent.id }),
            revoke: (r) => setSpec({ action: 'revoke', profile: v.binding.profile, target: { path: r.path, kind: 'secret' }, agentId: v.agent.id }),
            ownFolder: () => setSpec({ action: 'own_folder', agentId: v.agent.id, agentName: v.agent.name }),
            sameAs: () => setSpec({ action: 'same_as', agentId: v.agent.id, agentName: v.agent.name, profile: v.binding.profile }),
            split: () => setSpec({ action: 'split_profile', agentId: v.agent.id, agentName: v.agent.name, profile: v.binding.profile }),
          }}
          aclSnippet={<LegacyGrant profile={v.binding.profile} />}
        />
      )}
      <AccessChangeDialog spec={spec} onClose={() => setSpec(null)} />
    </>
  )
}
