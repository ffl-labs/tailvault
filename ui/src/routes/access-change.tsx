// Grant / revoke / own-folder dialogs (docs/design/policy-ux.md §3). One flow for all three:
// pick -> server preview (nothing stored, no passkey) -> read the plan -> one passkey -> apply.
// The server enforces every guardrail; the console only refuses to offer the button until they are met.
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import * as Dialog from '@radix-ui/react-dialog'
import { Button } from '@/components/ui/button'
import { GrantPanel, DEFAULT_NETWORK } from './policy-grant'
import { api, FieldFailure, type AccessChangePlan, type AccessFlag, type AccessTarget, type GrantTier } from './api'
import { Badge, ErrorNote, Field, inputCls, Mono } from './kit'
import {
  TIER_CHOICES, affectsKind, applyIntent, canConfirm, cleanFolder, commonAll, confirmLine, confirmation, effectiveTier, folderProblem, isSetAction, isStale, optionLabel, otherAgents, overlaps, ownFolderPath, previewIntent, suggestProfileName, targetOptions, validSetName, writeFolderChoices, writeSentence,
  type ChangeSpec, type SetPicks, type TargetOption,
} from './access-change-model'

const plural = (n: number, one: string, many = one + 's') => `${n} ${n === 1 ? one : many}`
const selectCls = inputCls + ' pr-8'

const TITLE: Record<ChangeSpec['action'], string> = { grant: 'Give access', revoke: 'Remove access', own_folder: 'Own folder', write_folder: 'Write here', split_profile: 'Own copy', same_as: 'Same access as…', dedupe: 'Tidy up: share a list' }

function title(spec: ChangeSpec): string {
  if (spec.action === 'own_folder') return `Let ${spec.agentName} write under its own folder`
  if (spec.action === 'write_folder') return `Let ${spec.agentName} write here`
  if (spec.action === 'split_profile') return `Give ${spec.agentName} its own copy of ${spec.profile}`
  if (spec.action === 'same_as') return `Same access as…: ${spec.agentName}`
  if (spec.action === 'dedupe') return `Tidy up: share a list with ${spec.profile}`
  const t = spec.target
  return t ? `${TITLE[spec.action]}: ${t.path}${t.kind === 'folder' ? '/' : ''}` : TITLE[spec.action]
}

export function AccessChangeDialog({ spec, onClose, onApplied }: { spec: ChangeSpec | null; onClose: () => void; onApplied?: () => void }) {
  return (
    <Dialog.Root open={!!spec} onOpenChange={(o) => !o && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-[60] bg-black/50" />
        <Dialog.Content
          data-testid="access-change-dialog"
          aria-describedby="access-change-desc"
          className="fixed inset-x-2 top-[max(0.5rem,env(safe-area-inset-top))] bottom-[max(0.5rem,env(safe-area-inset-bottom))] z-[70] flex flex-col gap-4 overflow-y-auto rounded-xl border border-border bg-surface p-4 shadow-2xl focus:outline-none sm:inset-x-auto sm:top-[6dvh] sm:bottom-auto sm:left-1/2 sm:max-h-[88dvh] sm:w-[min(640px,94vw)] sm:-translate-x-1/2 sm:p-5"
        >
          {/* keyed: a new spec starts from a clean form */}
          {spec && <ChangeBody key={JSON.stringify(spec)} spec={spec} onClose={onClose} onApplied={onApplied} />}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}

function ChangeBody({ spec, onClose, onApplied }: { spec: ChangeSpec; onClose: () => void; onApplied?: () => void }) {
  const qc = useQueryClient()
  const grant = spec.action === 'grant'
  const setAct = isSetAction(spec.action)
  const needsTarget = (spec.action === 'grant' || spec.action === 'revoke') && !spec.target
  const needsProfile = (spec.action === 'grant' || spec.action === 'revoke') && !spec.profile
  const writePick = spec.action === 'write_folder'

  const [profile, setProfile] = useState('')
  const [targetPath, setTargetPath] = useState('')
  const [picked, setPicked] = useState<GrantTier | null>(spec.action === 'grant' ? spec.tier ?? null : null)
  const [activate, setActivate] = useState<'approve' | 'auto'>('approve')
  const [writeMode, setWriteMode] = useState<'own' | 'tree' | 'typed'>('own')
  const [treeFolder, setTreeFolder] = useState('')
  const [typedFolder, setTypedFolder] = useState('')
  const [ticked, setTicked] = useState<AccessFlag[]>([])
  const [typed, setTyped] = useState('')
  const [stale, setStale] = useState(false)
  const [picks, setPicks] = useState<SetPicks>({ mode: null, include: [], setName: spec.action === 'dedupe' ? 'shared-secrets' : '', withProfiles: spec.action === 'dedupe' ? spec.with ?? [] : [], newProfile: spec.action === 'split_profile' ? suggestProfileName(spec.profile, spec.agentName) : '' })
  // A new pick is a new plan: acknowledgements and the typed number belong to the old one.
  const pick = (p: Partial<SetPicks>) => { setPicks((x) => ({ ...x, ...p })); setTicked([]); setTyped('') }

  const profiles = useQuery({ queryKey: ['policy-profiles'], queryFn: api.policyProfiles, enabled: needsProfile || setAct })
  const secrets = useQuery({ queryKey: ['secrets'], queryFn: api.secrets, enabled: needsTarget || writePick })
  const options: TargetOption[] = targetOptions(secrets.data ?? [])
  const writeChoices = writeFolderChoices((secrets.data ?? []).map((s) => s.path))
  const typedClean = cleanFolder(typedFolder)
  const typedProblem = writeMode === 'typed' && typedFolder.trim() !== '' ? folderProblem(typedClean) : null
  // undefined = the agent's own folder; null = nothing usable picked yet.
  const writeFolder: string | null | undefined = writeMode === 'own' ? undefined : writeMode === 'tree' ? treeFolder || null : typedClean && !folderProblem(typedClean) ? typedClean : null
  const chosen = options.find((o) => o.path === targetPath)
  const target: AccessTarget | null = spec.action === 'grant' || spec.action === 'revoke' ? spec.target ?? (chosen ? { path: chosen.path, kind: chosen.kind } : null) : null

  // Is the path protected? Same query the "Who can use this" section uses, so it is usually already cached.
  const access = useQuery({
    queryKey: ['access', 'secret', target?.kind ?? 'secret', target?.path ?? ''],
    queryFn: () => api.accessSecret(target!.path, target!.kind),
    enabled: grant && !!target,
  })
  const isProtected = access.data?.protected ?? false
  const accessSettled = !grant || !target || access.isSuccess || access.isError
  const tier = grant ? effectiveTier(picked, isProtected) : null

  const intent = previewIntent(spec, { profile, target, tier, activate, writeFolder, ...picks })
  const intentKey = JSON.stringify(intent)
  const preview = useQuery({
    queryKey: ['access-change', 'preview', intentKey],
    queryFn: () => api.previewAccessChange(intent!),
    enabled: !!intent && accessSettled,
    retry: false,
    gcTime: 0,
    staleTime: 0,
  })
  const plan: AccessChangePlan | undefined = preview.data

  const apply = useMutation({
    mutationFn: () => api.applyAccessChange(applyIntent(intent!, plan!, { ticked, typed }), plan!.plan_digest),
    onSuccess: async () => {
      await Promise.all([qc.invalidateQueries({ queryKey: ['access'] }), qc.invalidateQueries({ queryKey: ['agents'] }), qc.invalidateQueries({ queryKey: ['secrets'] }), qc.invalidateQueries({ queryKey: ['policy-profiles'] })])
      onApplied?.()
    },
    onError: (e) => {
      if (!isStale(e)) return
      // The policy moved (or the request changed) since the preview: nothing was applied. Load the new plan and ask again.
      setStale(true)
      setTicked([])
      setTyped('')
      apply.reset()
      void preview.refetch()
    },
  })

  const conf = plan ? confirmation(plan) : null
  const ready = !!plan && !preview.isFetching && canConfirm(plan, { ticked, typed }) && !apply.isPending
  const agentId = spec.action === 'grant' || spec.action === 'revoke' || spec.action === 'own_folder' || spec.action === 'write_folder' || spec.action === 'split_profile' || spec.action === 'same_as' ? spec.agentId : undefined
  const agentName = spec.action === 'own_folder' || spec.action === 'write_folder' || spec.action === 'split_profile' || spec.action === 'same_as' ? spec.agentName : undefined
  // A refusal that names the folder or the activation choice is shown next to that control, not as a general error.
  const refusal = (e: unknown, f: 'folder' | 'activate') => (e instanceof FieldFailure ? e.fields[f] : undefined)
  const folderMsg = refusal(preview.error, 'folder') ?? refusal(apply.error, 'folder')
  const activateMsg = refusal(preview.error, 'activate') ?? refusal(apply.error, 'activate')
  const generalError = (e: unknown) => (refusal(e, 'folder') || refusal(e, 'activate') ? null : e)
  const profileName = spec.action === 'grant' || spec.action === 'revoke' ? (spec.profile ?? profile) : plan?.profile

  if (apply.isSuccess) {
    return (
      <>
        <Dialog.Title className="text-lg font-semibold">Done</Dialog.Title>
        <Dialog.Description id="access-change-desc" className="text-sm text-muted">Policy version {apply.data.policy_version} is active.</Dialog.Description>
        <pre data-testid="applied-diff" className="overflow-x-auto whitespace-pre-wrap break-words rounded-md border border-border bg-bg p-3 font-mono text-xs">{apply.data.diff_text}</pre>
        <div className="mt-auto flex justify-end"><Button onClick={onClose}>Close</Button></div>
      </>
    )
  }

  const toggle = (f: AccessFlag, on: boolean) => setTicked((t) => (on ? [...t.filter((x) => x !== f), f] : t.filter((x) => x !== f)))

  return (
    <>
      <div>
        <Dialog.Title className="break-words text-lg font-semibold">{title(spec)}</Dialog.Title>
        <Dialog.Description id="access-change-desc" className="mt-1 text-sm text-muted">
          {spec.action === 'own_folder'
            ? 'Writes the same rules as a fresh enrollment: create, rotate and use under the agent’s folder.'
            : spec.action === 'write_folder'
              ? 'Pick the folder. The agent’s profile gets create, rotate and use there. Read the change below, then confirm with your passkey. Nothing is stored until you do.'
              : spec.action === 'split_profile'
              ? 'Creates a new profile that starts as an exact copy of this one and moves only this agent to it. No agent’s access changes. Read the change below, then confirm with your passkey. Nothing is stored until you do.'
              : spec.action === 'same_as'
              ? 'Give this agent the access of another profile. Read the change below, then confirm with your passkey. Nothing is stored until you do.'
              : spec.action === 'dedupe'
                ? 'Put what these profiles have in common into one named list that each of them uses. Nobody’s access changes. Nothing is stored until you confirm with your passkey.'
                : spec.action === 'revoke'
                  ? 'Takes this access away. The secret stays and other agents keep their access. Read the change below, then confirm with your passkey. Nothing is stored until you do.'
                  : 'Read the change below, then confirm with your passkey. Nothing is stored until you do.'}
        </Dialog.Description>
      </div>

      {spec.action === 'split_profile' && (
        <Field label="Name of the new profile">
          <input className={inputCls} value={picks.newProfile ?? ''} autoComplete="off" spellCheck={false} aria-label="Name of the new profile"
            onChange={(e) => pick({ newProfile: e.target.value.trim() })} />
        </Field>
      )}
      {spec.action === 'same_as' && <SameAsPick spec={spec} picks={picks} pick={pick} profiles={profiles.data?.profiles ?? []} />}
      {spec.action === 'dedupe' && <DedupePick spec={spec} picks={picks} pick={pick} profiles={profiles.data?.profiles ?? []} sets={Object.keys(profiles.data?.secret_sets ?? {})} />}

      {/* --- pick --- */}
      {needsProfile && (
        <Field label="Profile">
          <select className={selectCls} value={profile} onChange={(e) => { setProfile(e.target.value); setTicked([]); setTyped('') }} aria-label="Profile">
            <option value="">Choose a profile…</option>
            {(profiles.data?.profiles ?? []).map((p) => <option key={p.name} value={p.name}>{p.name}</option>)}
          </select>
        </Field>
      )}
      {!needsProfile && (spec.action === 'grant' || spec.action === 'revoke') && (
        <p className="text-sm">Profile <Mono>{spec.profile}</Mono>{plan ? <span className="text-muted"> ({plural(plan.affects.agents.length, 'agent')})</span> : null}</p>
      )}
      {needsTarget && (
        <Field label="Secret or folder">
          <select className={selectCls} value={targetPath} onChange={(e) => { setTargetPath(e.target.value); setPicked(null); setTicked([]); setTyped('') }} aria-label="Secret or folder">
            <option value="">Choose from your secrets…</option>
            {options.map((o) => <option key={`${o.kind}:${o.path}`} value={o.path}>{optionLabel(o)}</option>)}
          </select>
        </Field>
      )}
      {target && !needsTarget && spec.action !== 'own_folder' && (
        <p className="text-sm">Path <Mono className="break-all">{target.path}{target.kind === 'folder' ? '/*' : ''}</Mono>{target.kind === 'folder' ? <span className="text-muted"> (secrets directly in the folder; subfolders are not covered)</span> : null}</p>
      )}
      {grant && isProtected && <p className="text-sm" data-testid="protected-note"><Badge tone="warn">protected</Badge> <span className="text-muted">This path is protected, so it starts on “Ask me each time”.</span></p>}

      {grant && (
        <fieldset className="flex flex-col gap-2" data-testid="tier-choice" aria-describedby={tier ? undefined : 'tier-required'}>
          <legend className="mb-1 text-sm font-medium">How may {profileName || 'the profile'} use {target ? <Mono>{target.path}</Mono> : 'it'}?</legend>
          {TIER_CHOICES.map((c) => (
            <label key={c.value} className={`flex cursor-pointer items-start gap-3 rounded-md border p-3 text-sm ${tier === c.value ? 'border-accent bg-accent/10' : 'border-border'}`}>
              <input type="radio" name="tier" value={c.value} checked={tier === c.value} className="mt-1"
                onChange={() => { setPicked(c.value); setTicked([]); setTyped('') }} />
              <span><span className="block font-medium">{c.label}</span><span className="block text-muted">{c.hint}</span></span>
            </label>
          ))}
          {!tier && <p id="tier-required" className="text-xs text-muted">Choose one to continue. Nothing is chosen for you.</p>}
        </fieldset>
      )}

      {spec.action === 'write_folder' && (
        <fieldset className="flex flex-col gap-2" data-testid="write-folder-choice">
          <legend className="mb-1 text-sm font-medium">Where may {spec.agentName} write?</legend>
          {([
            ['own', <>Its own folder <Mono>{ownFolderPath(spec.agentName)}/</Mono></>],
            ['tree', 'A folder from my secrets'],
            ['typed', 'A folder path I type'],
          ] as const).map(([v, label]) => (
            <label key={v} className={`flex cursor-pointer items-start gap-3 rounded-md border p-3 text-sm ${writeMode === v ? 'border-accent bg-accent/10' : 'border-border'}`}>
              <input type="radio" name="write-where" value={v} checked={writeMode === v} className="mt-1" onChange={() => { setWriteMode(v); setTicked([]); setTyped('') }} />
              <span className="block font-medium">{label}</span>
            </label>
          ))}
          {writeMode === 'tree' && (
            <select className={selectCls} value={treeFolder} aria-label="Folder" onChange={(e) => { setTreeFolder(e.target.value); setTicked([]); setTyped('') }}>
              <option value="">Choose a folder…</option>
              {writeChoices.map((f) => <option key={f} value={f}>{f}/</option>)}
            </select>
          )}
          {writeMode === 'typed' && (
            <input className={inputCls + ' font-mono text-xs'} value={typedFolder} placeholder="for example team/builds" aria-label="Folder path" autoComplete="off" spellCheck={false}
              onChange={(e) => { setTypedFolder(e.target.value); setTicked([]); setTyped('') }} />
          )}
          {typedProblem && <p role="alert" className="text-xs text-bad" data-testid="folder-problem">{typedProblem}</p>}
          {folderMsg && <p role="alert" className="rounded-md border border-bad/40 bg-bad/10 px-3 py-2 text-sm text-bad" data-testid="folder-refusal">{folderMsg}</p>}
        </fieldset>
      )}

      {spec.action === 'write_folder' && (
        <fieldset className="flex flex-col gap-2" data-testid="activate-choice">
          <legend className="mb-1 text-sm font-medium">When do new versions go live?</legend>
          {([['approve', 'New versions go live after I approve them', 'Recommended. Each new version waits in Approvals.'], ['auto', 'New versions go live at once', 'Caution: nobody reviews a new version before the agent can use it.']] as const).map(([v, label, hint]) => (
            <label key={v} className={`flex cursor-pointer items-start gap-3 rounded-md border p-3 text-sm ${activate === v ? 'border-accent bg-accent/10' : 'border-border'}`}>
              <input type="radio" name="activate" value={v} checked={activate === v} className="mt-1" onChange={() => { setActivate(v); setTicked([]); setTyped('') }} />
              <span><span className="block font-medium">{label}</span><span className={`block ${v === 'auto' ? 'text-accent-text' : 'text-muted'}`}>{hint}</span></span>
            </label>
          ))}
          {activateMsg && <p role="alert" className="rounded-md border border-bad/40 bg-bad/10 px-3 py-2 text-sm text-bad" data-testid="activate-refusal">{activateMsg}</p>}
        </fieldset>
      )}

      {spec.action === 'own_folder' && (
        <fieldset className="flex flex-col gap-2" data-testid="activate-choice">
          <legend className="mb-1 text-sm font-medium">When does a new secret go live?</legend>
          {([['approve', 'After I approve it', 'Recommended. Each new secret waits in Approvals.'], ['auto', 'Automatically', 'A new secret is usable at once, with no approval.']] as const).map(([v, label, hint]) => (
            <label key={v} className={`flex cursor-pointer items-start gap-3 rounded-md border p-3 text-sm ${activate === v ? 'border-accent bg-accent/10' : 'border-border'}`}>
              <input type="radio" name="activate" value={v} checked={activate === v} className="mt-1" onChange={() => { setActivate(v); setTicked([]); setTyped('') }} />
              <span><span className="block font-medium">{label}</span><span className="block text-muted">{hint}</span></span>
            </label>
          ))}
        </fieldset>
      )}

      {/* --- preview --- */}
      <ErrorNote error={generalError(preview.error)} />
      {preview.isFetching && <p className="text-sm text-muted" role="status">Checking what this changes…</p>}
      {stale && !preview.isFetching && (
        <p role="alert" data-testid="stale-note" className="rounded-md border border-accent/50 bg-accent/10 px-3 py-2 text-sm">
          The policy changed since you looked, so nothing was applied. This is the new preview: read it and confirm again.
        </p>
      )}
      {plan && !preview.isFetching && (
        <section aria-label="What this changes" data-testid="plan" data-digest={plan.plan_digest} className="flex flex-col gap-3">
          <pre data-testid="diff-text" className="overflow-x-auto whitespace-pre-wrap break-words rounded-md border border-border bg-bg p-3 font-mono text-xs">{plan.diff_text.trim() || '(no policy lines change)'}</pre>
          {spec.action === 'write_folder' && intent && (intent.action === 'own_folder' || intent.action === 'write_folder') && (
            <p className="text-sm" data-testid="write-sentence">{writeSentence(intent.action === 'own_folder' ? ownFolderPath(spec.agentName) : intent.folder ?? '', intent.activate, plan, spec.agentName)}</p>
          )}
          <Reach plan={plan} profile={plan.profile} />
          {setAct || spec.action === 'split_profile' ? <SetAffects plan={plan} agentId={agentId} /> : <Affects plan={plan} agentId={agentId} />}
          {plan.flags.includes('grants_missing_path') && <p className="text-sm text-muted" data-testid="flag-missing">This path matches no secret yet. The access applies when one is created.</p>}
          {plan.flags.includes('auto_activate') && <p className="text-sm text-accent-text" data-testid="flag-auto">New secrets under this folder will be usable the moment they are written, with no approval.</p>}
          {plan.notes.length > 0 && <ul className="list-disc space-y-1 pl-5 text-xs text-muted" data-testid="plan-notes">{plan.notes.map((n) => <li key={n}>{n}</li>)}</ul>}

          {conf && conf.ack.includes('protected_immediate') && (
            <label className="flex items-start gap-2 text-sm">
              <input type="checkbox" className="mt-1" checked={ticked.includes('protected_immediate')} onChange={(e) => toggle('protected_immediate', e.target.checked)} />
              <span>This is protected. Release it with no approval.</span>
            </label>
          )}
          {conf && conf.ack.includes('wide_reach') && (
            <label className="flex items-start gap-2 text-sm">
              <input type="checkbox" className="mt-1" checked={ticked.includes('wide_reach')} onChange={(e) => toggle('wide_reach', e.target.checked)} />
              <span>I know this is a wide change: {plural(plan.reach.total_newly_usable, 'secret')} become usable.</span>
            </label>
          )}
          {conf && conf.typedCount !== null && (
            <Field label={`Type ${conf.typedCount} to confirm`}>
              <input className={inputCls} inputMode="numeric" autoComplete="off" value={typed} onChange={(e) => setTyped(e.target.value)} aria-label={`Type ${conf.typedCount} to confirm`} />
            </Field>
          )}
          {intent && <p className="text-sm font-medium" data-testid="confirm-line">{confirmLine(applyIntent(intent, plan, { ticked, typed }), plan, agentName)}</p>}
        </section>
      )}

      <ErrorNote error={generalError(apply.error)} />
      <div className="mt-auto flex flex-wrap justify-end gap-2">
        <Button variant="ghost" onClick={onClose} disabled={apply.isPending}>Cancel</Button>
        <Button disabled={!ready} onClick={() => apply.mutate()}>{apply.isPending ? 'Waiting for your passkey…' : 'Confirm with passkey'}</Button>
      </div>
    </>
  )
}

export function Reach({ plan, profile }: { plan: AccessChangePlan; profile: string }) {
  const r = plan.reach
  const rows = [
    r.newly_usable.length > 0 && { key: 'new', label: `Become usable (${r.total_newly_usable})`, items: r.newly_usable.map((x) => `${x.path}${x.tier ? ` (${x.tier === 'ask' ? 'ask each time' : 'immediately'})` : x.class === 'agent_written' ? ' (agent-written)' : ''}`) },
    r.tier_changed.length > 0 && { key: 'tier', label: `Change tier (${r.tier_changed.length})`, items: r.tier_changed.map((x) => `${x.path}: ${x.from ?? '–'} → ${x.to ?? '–'}`) },
    r.no_longer_usable.length > 0 && { key: 'gone', label: `No longer usable (${r.no_longer_usable.length})`, items: r.no_longer_usable.map((x) => x.path) },
  ].filter(Boolean) as { key: string; label: string; items: string[] }[]
  return (
    <div className="flex flex-col gap-2" data-testid="reach">
      {plan.no_access_change && <p role="note" data-testid="no-access-change" className="rounded-md border border-border bg-bg px-3 py-2 text-sm font-medium">No agent’s access changes.</p>}
      {r.warn && <p role="note" data-testid="reach-warn" className="rounded-md border border-accent/50 bg-accent/10 px-3 py-2 text-sm">This lets {profile} use {plural(r.total_newly_usable, 'secret')} it could not before.</p>}
      {rows.length === 0 && plan.action !== 'own_folder' && plan.action !== 'write_folder' && !plan.no_access_change && <p className="text-sm text-muted">No secret becomes usable or unusable right now.</p>}
      {rows.map((g) => (
        <details key={g.key} className="text-sm" data-testid={`reach-${g.key}`} open={g.items.length <= 5}>
          <summary className="cursor-pointer">{g.label}</summary>
          <ul className="mt-1 max-h-40 space-y-0.5 overflow-y-auto pl-4">{g.items.map((i) => <li key={i}><Mono className="break-all">{i}</Mono></li>)}</ul>
          {r.truncated && g.key === 'new' && <p className="pl-4 text-xs text-muted">The list is capped; the count is exact.</p>}
        </details>
      ))}
    </div>
  )
}

function Affects({ plan, agentId }: { plan: AccessChangePlan; agentId?: string }) {
  const kind = affectsKind(plan)
  const others = otherAgents(plan, agentId)
  const acl = kind === 'acl' || kind === 'both'
  // The grant snippet is the same one the Policy page shows: the profile's tags and the server's effective network names.
  const profiles = useQuery({ queryKey: ['policy-profiles'], queryFn: api.policyProfiles, enabled: acl })
  const links = useQuery({ queryKey: ['policy-targets'], queryFn: api.policyLinkTargets, enabled: acl })
  if (kind === 'none' || others.length === 0) return null
  const names = others.map((a) => a.name).sort().join(', ')
  const profile = plan.affects.profiles[0] ?? plan.profile
  const tags = profiles.data?.profiles.find((p) => p.name === profile)?.tailnet.tags ?? []
  return (
    <div className="flex flex-col gap-2 rounded-md border border-border p-3 text-sm" data-testid="affects">
      <p>{agentId ? 'This also affects' : 'This affects'}: <span className="font-medium">{names}</span>. Policy is per profile, so the change applies to every agent that uses {plan.affects.profiles.length === 1 ? 'profile' : 'profiles'} {plan.affects.profiles.join(', ')}.</p>
      {(kind === 'split' || kind === 'both') && <p className="text-xs text-muted" data-testid="split-note">Giving only one agent this access needs its own profile: use “Give this agent its own copy” on that agent’s Access section first.</p>}
      {acl && (
        <>
          <p className="text-xs text-muted" data-testid="acl-note">Some of these agents are bound to the profile by a grant in your tailnet policy, which Tailvault cannot edit. To give one agent its own access, add a separate profile and a matching grant. This is the grant for {profile}:</p>
          <GrantPanel name={profile} tags={tags} network={links.data?.network ?? DEFAULT_NETWORK} />
        </>
      )}
    </div>
  )
}

/** Who a same_as / dedupe plan reaches: the profiles that end up sharing a list. No split or ACL talk: nobody is being moved. */
function SetAffects({ plan, agentId }: { plan: AccessChangePlan; agentId?: string }) {
  const names = plan.affects.agents.filter((a) => a.id !== agentId).map((a) => a.name).sort()
  return (
    <div className="flex flex-col gap-1 rounded-md border border-border p-3 text-sm" data-testid="affects">
      <p>Profiles in this change: <span className="font-medium">{plan.affects.profiles.join(', ')}</span>.</p>
      {names.length > 0 && <p>{agentId ? 'Other agents on these profiles' : 'Agents on these profiles'}: <span className="font-medium">{names.join(', ')}</span>.</p>}
    </div>
  )
}

type PickProfile = { name: string; secrets?: { use?: { operator_paths?: string[]; approve_operator_paths?: string[]; sets?: string[] } }; services?: Record<string, unknown>; leases?: Record<string, unknown> }

/** "Same access as…": which profile, and share or copy. Nothing is preselected. */
function SameAsPick({ spec, picks, pick, profiles }: { spec: Extract<ChangeSpec, { action: 'same_as' }>; picks: SetPicks; pick: (p: Partial<SetPicks>) => void; profiles: PickProfile[] }) {
  const choices = profiles.filter((p) => p.name !== spec.profile)
  const src = choices.find((p) => p.name === picks.source)
  const nServices = Object.keys(src?.services ?? {}).length
  const nLeases = Object.keys(src?.leases ?? {}).length
  const toggle = (k: 'services' | 'leases' | 'writes', on: boolean) => pick({ include: on ? [...(picks.include ?? []).filter((x) => x !== k), k] : (picks.include ?? []).filter((x) => x !== k) })
  return (
    <div className="flex flex-col gap-3" data-testid="same-as-pick">
      <p className="text-sm">{spec.agentName} uses profile <Mono>{spec.profile}</Mono>. Give it the same access as:</p>
      <Field label="Profile">
        <select className={selectCls} value={picks.source ?? ''} aria-label="Same access as profile" onChange={(e) => pick({ source: e.target.value })}>
          <option value="">Choose a profile…</option>
          {choices.map((p) => <option key={p.name} value={p.name}>{p.name}</option>)}
        </select>
      </Field>
      <fieldset className="flex flex-col gap-2" data-testid="same-as-mode">
        <legend className="mb-1 text-sm font-medium">How?</legend>
        {([
          ['share', 'Keep following it', 'The secret list lives in one named set that both profiles use. Later edits to the set change both.'],
          ['copy', 'Start from it, then diverge', 'A one-time copy of its secret list. Where both have a path, the stricter tier wins. Later edits do not follow.'],
        ] as const).map(([v, label, hint]) => (
          <label key={v} className={`flex cursor-pointer items-start gap-3 rounded-md border p-3 text-sm ${picks.mode === v ? 'border-accent bg-accent/10' : 'border-border'}`}>
            <input type="radio" name="same-as-mode" value={v} checked={picks.mode === v} className="mt-1" onChange={() => pick({ mode: v })} />
            <span><span className="block font-medium">{label}</span><span className="block text-muted">{hint}</span></span>
          </label>
        ))}
        {!picks.mode && <p className="text-xs text-muted">Choose one to continue. Nothing is chosen for you.</p>}
      </fieldset>
      {picks.mode === 'copy' && src && (
        <fieldset className="flex flex-col gap-1 text-sm" data-testid="same-as-include">
          <legend className="mb-1 text-sm font-medium">Also copy (off by default)</legend>
          <label className="flex items-center gap-2"><input type="checkbox" checked={picks.include?.includes('services') ?? false} disabled={nServices === 0} onChange={(e) => toggle('services', e.target.checked)} /> {plural(nServices, 'service')} it can call</label>
          <label className="flex items-center gap-2"><input type="checkbox" checked={picks.include?.includes('leases') ?? false} disabled={nLeases === 0} onChange={(e) => toggle('leases', e.target.checked)} /> {plural(nLeases, 'lease')}</label>
          <label className="flex items-center gap-2"><input type="checkbox" checked={picks.include?.includes('writes') ?? false} onChange={(e) => toggle('writes', e.target.checked)} /> Write rules, re-derived as <Mono>agents/{spec.agentName}/**</Mono> (never its folder)</label>
        </fieldset>
      )}
      {picks.mode === 'share' && (
        <Field label="Name of the shared list (when one has to be created)">
          <input className={inputCls} value={picks.setName ?? ''} placeholder={`${picks.source || 'profile'}-secrets`} onChange={(e) => pick({ setName: e.target.value.trim() })} aria-label="Shared list name" autoComplete="off" />
        </Field>
      )}
      {picks.mode === 'share' && picks.setName && !validSetName(picks.setName) && <p role="alert" className="text-xs text-bad">Use lower-case letters, digits, - and _.</p>}
    </div>
  )
}

/** "Tidy up: share a list": the partners (heavy overlap first) and the name of the list. */
function DedupePick({ spec, picks, pick, profiles, sets }: { spec: Extract<ChangeSpec, { action: 'dedupe' }>; picks: SetPicks; pick: (p: Partial<SetPicks>) => void; profiles: PickProfile[]; sets: string[] }) {
  const me = profiles.find((p) => p.name === spec.profile)
  const heavy = me ? overlaps(me, profiles) : []
  const others = profiles.filter((p) => p.name !== spec.profile)
  const shown = [...heavy.map((o) => o.name), ...others.map((p) => p.name).filter((n) => !heavy.some((o) => o.name === n))]
  const chosen = profiles.filter((p) => p.name === spec.profile || picks.withProfiles?.includes(p.name))
  const taken = !!picks.setName && sets.includes(picks.setName)
  return (
    <div className="flex flex-col gap-3" data-testid="dedupe-pick">
      <fieldset className="flex flex-col gap-1 text-sm">
        <legend className="mb-1 text-sm font-medium">Share a list between <Mono>{spec.profile}</Mono> and:</legend>
        {shown.map((n) => {
          const o = heavy.find((h) => h.name === n)
          return (
            <label key={n} className="flex items-center gap-2">
              <input type="checkbox" checked={picks.withProfiles?.includes(n) ?? false}
                onChange={(e) => pick({ withProfiles: e.target.checked ? [...(picks.withProfiles ?? []).filter((x) => x !== n), n] : (picks.withProfiles ?? []).filter((x) => x !== n) })} />
              <Mono>{n}</Mono>{o && <span className="text-xs text-muted">{plural(o.common, 'entry', 'entries')} in common</span>}
            </label>
          )
        })}
        {chosen.length >= 2 && <p className="text-xs text-muted" data-testid="dedupe-common">All of these list {plural(commonAll(chosen), 'entry', 'entries')} in common (at most that many move).</p>}
      </fieldset>
      <Field label="Name of the shared list">
        <input className={inputCls} value={picks.setName ?? ''} onChange={(e) => pick({ setName: e.target.value.trim() })} aria-label="Shared list name" autoComplete="off" />
      </Field>
      {picks.setName && !validSetName(picks.setName) && <p role="alert" className="text-xs text-bad">Use lower-case letters, digits, - and _.</p>}
      {taken && <p role="alert" className="text-xs text-bad">A list named {picks.setName} already exists. Choose another name.</p>}
    </div>
  )
}
