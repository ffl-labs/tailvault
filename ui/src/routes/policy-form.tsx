// The create/edit forms for policy profiles and services. Each form owns its draft, validates it as the
// user types, sends the structured JSON body through `save`, and files server `fields` errors next to the
// matching inputs.
import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { Button } from '@/components/ui/button'
import { FieldFailure, type PolicyLinkTargets, type PolicyMutation, type PolicyProfileBody, type PolicySecretSets, type PolicyServiceBody } from './api'
import { Changes } from './policy-changes'
import {
  DEFAULT_KINDS,
  KINDS,
  LEASE_MODES,
  METHODS,
  TAG_RE,
  accessKey,
  emptyAccess,
  emptyLease,
  emptyRule,
  leaseKey,
  profileToBody,
  serviceToBody,
  validateProfile,
  validateService,
  type Errors,
  type LeaseDraft,
  type ProfileDraft,
  type RuleDraft,
  type ServiceAccessDraft,
  type ServiceDraft,
} from './policy-model'
import { ChipPicker, CheckGroup, DurationField, FormErrorsProvider, Group, Picker, RateField, SelectField, Section, StringList, TextField, ToggleField, useFormErrors, type Option } from './form-kit'
import { Badge, ErrorNote, Mono } from './kit'
import { PRESETS } from './presets'
import { GrantPanel } from './policy-grant'
import { TierChip, plural, type TierKey } from './access-view'

export type FormTier = TierKey | 'mixed'

/** Effective tier of an operator_paths entry, mirroring the server: approve entries are globs and win. Entries are literal or end in a final `*` (one segment). */
export function effectiveTier(path: string, askPaths: string[]): FormTier {
  const e = path.trim()
  const asks = askPaths.map((a) => a.trim()).filter((a) => a !== '')
  const parent = (x: string) => x.slice(0, x.lastIndexOf('/') + 1)
  const isGlob = (x: string) => x.endsWith('*')
  const covers = (a: string) => a === e || (isGlob(a) && !isGlob(e) && parent(e) === parent(a))
  if (asks.some(covers)) return 'ask'
  // a literal approve entry directly under a folder entry overrides part of it
  if (isGlob(e) && asks.some((a) => !isGlob(a) && parent(a) === parent(e))) return 'mixed'
  return 'immediate'
}

export function FormTierChip({ tier }: { tier: FormTier }) {
  if (tier !== 'mixed') return <TierChip tier={tier} />
  return (
    <span title="Some paths under this folder are also listed under Ask me each time, so they still ask.">
      <Badge tone="warn" data-testid="tier-mixed">Immediately, some ask</Badge>
    </span>
  )
}
export const affectsText = (n: number | undefined) =>
  n === undefined ? 'New profile: no agents use it yet.' : n === 0 ? 'Affects no agents: none are enrolled on this profile.' : `Affects ${plural(n, 'agent')}: ${n === 1 ? 'it is' : 'they are'} enrolled on this profile, and changes here apply as soon as you save.`

type Setter<T> = (f: (d: T) => T) => void

const replaceAt = <T,>(xs: T[], i: number, f: (x: T) => T) => xs.map((x, j) => (j === i ? f(x) : x))
const removeAt = <T,>(xs: T[], i: number) => xs.filter((_, j) => j !== i)

// ---- shared form shell ----

function useFormShell<D>(initial: D, validate: (d: D) => Errors, save: (d: D, dryRun: boolean) => Promise<PolicyMutation>, onSaved: (r: PolicyMutation) => void, revealOnOpen = false) {
  const [draft, setDraft] = useState<D>(initial)
  const [server, setServer] = useState<Errors>({})
  const [busy, setBusy] = useState<'save' | 'check' | null>(null)
  const [failure, setFailure] = useState<unknown>(null)
  const [checked, setChecked] = useState<PolicyMutation | null>(null)
  const client = useMemo(() => validate(draft), [draft, validate])
  const clearServer = useCallback((p: string) => {
    setChecked(null)
    setServer((s) => {
      const keys = Object.keys(s).filter((k) => k === p || k.startsWith(p + '.') || k.startsWith(p + '['))
      if (!keys.length) return s
      const n = { ...s }
      keys.forEach((k) => delete n[k])
      return n
    })
  }, [])
  const { ctx, touchAll } = useFormErrors(client, server, clearServer)
  // An existing policy opens with every problem visible: untouched fields must not hide why Save is off.
  useEffect(() => {
    if (revealOnOpen) touchAll()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])
  const reveal = (form: HTMLElement | null) => {
    touchAll()
    // Errors render on the next commit; then move focus to the first invalid input (or its message).
    setTimeout(() => {
      const t = form?.querySelector<HTMLElement>('[aria-invalid="true"]') ?? form?.querySelector<HTMLElement>('[role="alert"]')
      t?.focus?.()
      t?.scrollIntoView?.({ block: 'center' })
    }, 0)
  }
  const run = async (dry: boolean) => {
    touchAll()
    if (Object.keys(client).length) return
    setBusy(dry ? 'check' : 'save')
    setFailure(null)
    setServer({})
    setChecked(null)
    try {
      const r = await save(draft, dry)
      if (dry) setChecked(r)
      else onSaved(r)
    } catch (e) {
      if (e instanceof FieldFailure && Object.keys(e.fields).length) setServer(e.fields)
      else setFailure(e)
    } finally {
      setBusy(null)
    }
  }
  const invalid = Object.keys(client).length
  return { draft, ctx, server, busy, failure, checked, invalid, run, reveal, update: ((f: (d: D) => D) => setDraft(f)) as Setter<D> }
}

function ServerProblems({ server, children }: { server: Errors; children?: ReactNode }) {
  // Messages whose input is not on screen (document-level `_`, or a path with no matching field) still must be seen.
  const ref = useRef<HTMLDivElement>(null)
  const [orphans, setOrphans] = useState<string[]>([])
  useEffect(() => {
    const root = ref.current?.closest('form')
    const fields = Array.from(root?.querySelectorAll('[data-field]') ?? []).map((n) => n.getAttribute('data-field') ?? '')
    setOrphans(Object.keys(server).filter((k) => k === '_' || !fields.some((f) => k === f || k.startsWith(f + '.') || k.startsWith(f + '['))))
  }, [server])
  return (
    <div ref={ref}>
      {orphans.length > 0 && (
        <div role="alert" aria-label="Server problems" className="rounded-md border border-bad/40 bg-bad/10 px-3 py-2 text-sm text-bad">
          <ul className="space-y-0.5">
            {orphans.map((k) => (
              <li key={k}>{k === '_' ? server[k] : `${k}: ${server[k]}`}</li>
            ))}
          </ul>
        </div>
      )}
      {children}
    </div>
  )
}

function Actions({ invalid, busy, onCheck, onCancel, onReveal, saveLabel }: { invalid: number; onReveal: (form: HTMLElement | null) => void; busy: 'save' | 'check' | null; onCheck: () => void; onCancel: () => void; saveLabel: string }) {
  return (
    <div className="sticky bottom-0 z-10 flex flex-wrap items-center gap-2 border-t border-border bg-bg/95 py-3 pb-[max(0.75rem,env(safe-area-inset-bottom))] backdrop-blur">
      <Button type="submit" disabled={invalid > 0 || busy !== null}>{busy === 'save' ? 'Saving…' : saveLabel}</Button>
      <Button type="button" variant="secondary" disabled={invalid > 0 || busy !== null} onClick={onCheck}>{busy === 'check' ? 'Checking…' : 'Check with server'}</Button>
      <Button type="button" variant="ghost" onClick={onCancel}>Cancel</Button>
      {invalid > 0 && (
        <button type="button" aria-live="polite" onClick={(e) => onReveal(e.currentTarget.closest('form'))} className="cursor-pointer text-xs text-bad underline underline-offset-2">
          Fix {invalid} problem{invalid === 1 ? '' : 's'} to save. Show {invalid === 1 ? 'it' : 'them'}
        </button>
      )}
    </div>
  )
}

// ---- profile form ----

const opt = (xs: string[]): { value: string; label: string }[] => xs.map((x) => ({ value: x, label: x }))

function RulesEditor({ path, title, hint, rules, onChange, methods, addLabel }: { path: string; title: string; hint: string; rules: RuleDraft[]; onChange: (r: RuleDraft[]) => void; methods: string[]; addLabel: string }) {
  return (
    <div className="space-y-2" role="group" aria-label={title} data-field={path}>
      <div>
        <h5 className="text-sm font-medium">{title}</h5>
        <p className="text-xs text-muted">{hint}</p>
      </div>
      {rules.map((r, i) => (
        <Group key={i} title={`${title} rule ${i + 1}`} removeLabel={`Remove ${title} rule ${i + 1}`} onRemove={() => onChange(removeAt(rules, i))}>
          <CheckGroup label="Methods" path={`${path}[${i}].methods`} options={methods} value={r.methods} onChange={(m) => onChange(replaceAt(rules, i, (x) => ({ ...x, methods: m })))} help="HTTP methods this rule covers." required />
          <StringList
            label="Paths"
            path={`${path}[${i}].paths`}
            value={r.paths}
            placeholder="/repos/acme/**"
            addLabel="Add path"
            help="Start with /. * matches one path segment, ** matches any number."
            onChange={(p) => onChange(replaceAt(rules, i, (x) => ({ ...x, paths: p })))}
            required
          />
        </Group>
      ))}
      <Button type="button" size="sm" variant="secondary" onClick={() => onChange([...rules, emptyRule()])}>{addLabel}</Button>
    </div>
  )
}

function AccessGroup({ a, i, targets, taken, onChange, onRemove }: { a: ServiceAccessDraft; i: number; targets: PolicyLinkTargets; taken: string[]; onChange: (f: (x: ServiceAccessDraft) => ServiceAccessDraft) => void; onRemove: () => void }) {
  const p = `services.${accessKey(a, i)}`
  const methods = targets.enums.methods ?? METHODS
  const options: Option[] = targets.services.filter((s) => s.id === a.service || !taken.includes(s.id)).map((s) => ({ value: s.id, label: s.name, detail: s.upstream }))
  return (
    <Group title={a.service ? `Access to ${a.service}` : `Service access ${i + 1}`} removeLabel={`Remove service access ${i + 1}`} onRemove={onRemove}>
      <Picker label="Service" path={p} value={a.service} options={options} onChange={(v) => onChange((x) => ({ ...x, service: v }))} placeholder="Choose a service…" emptyHint="No services are defined yet. Create one on the Services tab first." help="The upstream API this profile may call through the broker." required />
      <RulesEditor path={`${p}.allow`} title="Allowed requests" hint="Requests matching a rule go straight through." rules={a.allow} onChange={(r) => onChange((x) => ({ ...x, allow: r }))} methods={methods} addLabel="Add allow rule" />
      <RulesEditor path={`${p}.approve`} title="Requests needing approval" hint="Matching requests wait for an operator. Approval beats allow when both match." rules={a.approve} onChange={(r) => onChange((x) => ({ ...x, approve: r }))} methods={methods} addLabel="Add approval rule" />
      <RateField label="Rate limit" path={`${p}.rate`} value={a.rate} onChange={(r) => onChange((x) => ({ ...x, rate: r }))} help="Optional. Leave empty for no limit." />
    </Group>
  )
}

function LeaseGroup({ l, i, targets, secretOptions, onChange, onRemove }: { l: LeaseDraft; i: number; targets: PolicyLinkTargets; secretOptions: Option[]; onChange: (f: (x: LeaseDraft) => LeaseDraft) => void; onRemove: () => void }) {
  const p = `leases.${leaseKey(l, i)}`
  const modes = targets.enums.lease_modes ?? LEASE_MODES
  const secretHelp = l.mode === 'dynamic' ? 'The Postgres admin connection secret used to create roles.' : l.mode === 'ssh_cert' ? 'The SSH certificate authority secret.' : 'The secret handed out as-is.'
  return (
    <Group title={l.name.trim() ? `Lease ${l.name.trim()}` : `Lease ${i + 1}`} removeLabel={`Remove lease ${i + 1}`} onRemove={onRemove}>
      <div className="grid gap-3 sm:grid-cols-2">
        <TextField label="Lease name" path={p} value={l.name} onChange={(v) => onChange((x) => ({ ...x, name: v }))} placeholder="prod-db" help="What agents ask for." required />
        <SelectField label="Mode" path={`${p}.mode`} value={l.mode} options={opt(modes)} onChange={(v) => onChange((x) => ({ ...x, mode: v, approve: v === 'static' ? true : x.approve }))} help="dynamic: temporary Postgres role. ssh_cert: short-lived SSH certificate. static: a stored secret." />
      </div>
      <Picker label="Secret" path={`${p}.secret`} value={l.secret} options={secretOptions} onChange={(v) => onChange((x) => ({ ...x, secret: v }))} placeholder="Choose a secret…" emptyHint="No secrets yet. Add one on the Secrets screen." help={secretHelp} required />
      {l.mode === 'dynamic' && <TextField label="Database role" path={`${p}.role`} value={l.role} onChange={(v) => onChange((x) => ({ ...x, role: v }))} placeholder="app_readonly" mono help="Issued roles are members of this existing Postgres role." required />}
      {l.mode === 'ssh_cert' && <StringList label="Principals" path={`${p}.principals`} value={l.principals} onChange={(v) => onChange((x) => ({ ...x, principals: v }))} placeholder="deploy" addLabel="Add principal" help="Login names the certificate is valid for." required />}
      <div className="grid gap-3 sm:grid-cols-2">
        <DurationField label="Lifetime" path={`${p}.ttl`} value={l.ttl} onChange={(v) => onChange((x) => ({ ...x, ttl: v }))} help={l.mode === 'ssh_cert' ? 'At most 10 minutes for SSH certificates.' : 'How long an issued credential lasts.'} required />
        <DurationField label="Maximum lifetime" path={`${p}.max_ttl`} value={l.maxTtl} onChange={(v) => onChange((x) => ({ ...x, maxTtl: v }))} help="Optional ceiling if an agent asks for longer. Defaults to the lifetime." />
      </div>
      <ToggleField label="Require approval" path={`${p}.approve`} checked={l.approve || l.mode === 'static'} disabled={l.mode === 'static'} onChange={(v) => onChange((x) => ({ ...x, approve: v }))} help={l.mode === 'static' ? 'Static leases always need approval.' : 'An operator must approve each issue.'} />
    </Group>
  )
}

export interface ProfileTemplate {
  id: string
  label: string
  hint: string
  apply: (d: ProfileDraft) => ProfileDraft
}
export const PROFILE_TEMPLATES: ProfileTemplate[] = [
  { id: 'blank', label: 'Blank', hint: 'Start empty', apply: (d) => ({ ...d, enrollment: 'approve', services: [], leases: [] }) },
  {
    id: 'readonly',
    label: 'Read-only API agent',
    hint: 'May GET and HEAD anything on one service; enrolment needs approval',
    apply: (d) => ({ ...d, enrollment: 'approve', services: [{ ...emptyAccess(), allow: [{ methods: ['GET', 'HEAD'], paths: ['/**'] }] }] }),
  },
  {
    id: 'ci',
    label: 'CI runner',
    hint: 'Auto-enrols from its tag with a 24h key; GET and POST on one service',
    apply: (d) => ({ ...d, enrollment: 'auto', keyTtl: { n: '24', unit: 'h' }, services: [{ ...emptyAccess(), allow: [{ methods: ['GET', 'POST'], paths: ['/**'] }] }] }),
  },
  {
    id: 'secret-writer',
    label: 'Agent that stores its own secrets',
    hint: 'May create secrets under agents/ (activation needs approval) and inject them',
    apply: (d) => ({ ...d, secrets: { ...d.secrets, create: { paths: ['agents/**'], activate: 'approve' }, usePaths: ['agents/**'] } }),
  },
]

/** The entries a profile gets from its sets, read-only and tagged with the set they come from. */
function SecretSetRows({ names, sets, ownAsk }: { names: string[]; sets?: PolicySecretSets; ownAsk: string[] }) {
  // Approval wins across the whole union (own approve list and every referenced set), with the server's glob cover.
  const setAsk = names.flatMap((n) => sets?.[n]?.approve_operator_paths ?? [])
  const allAsk = [...ownAsk, ...setAsk]
  const rows = names.flatMap((n) => [
    ...(sets?.[n]?.operator_paths ?? []).map((e) => ({ set: n, entry: e, ask: false })),
    ...(sets?.[n]?.approve_operator_paths ?? []).map((e) => ({ set: n, entry: e, ask: true })),
  ])
  const unknown = names.filter((n) => sets !== undefined && !(n in sets))
  if (rows.length === 0 && unknown.length === 0) return null
  return (
    <div data-testid="secret-set-rows" className="text-sm">
      <ul>
        {rows.map((r) => (
          <li key={`${r.set}:${r.ask}:${r.entry}`}>
            <code>{r.entry}</code>{' '}
            {r.ask ? <span>asks each time</span> : <FormTierChip tier={effectiveTier(r.entry, allAsk)} />}
            <span> · via set {r.set} (read-only)</span>
          </li>
        ))}
        {unknown.map((n) => (
          <li key={`unknown:${n}`}>Set {n} is not defined in the policy document.</li>
        ))}
      </ul>
    </div>
  )
}

export function ProfileForm({ initial, creating, targets, affects, secretSets, tidy, save, onSaved, onCancel }: {
  initial: ProfileDraft
  creating: boolean
  targets: PolicyLinkTargets
  /** Number of enrolled agents on this profile (the profile's dependents); undefined while creating. */
  affects?: number
  /** The document's named secret sets, read-only here (edit them in the policy document). */
  secretSets?: PolicySecretSets
  /** Another profile this one overlaps heavily with: offers "Tidy up: share a list" (the dialog does the work). */
  tidy?: { partner: string; common: number; onOpen: () => void }
  save: (body: PolicyProfileBody, dryRun: boolean) => Promise<PolicyMutation>
  onSaved: (r: PolicyMutation) => void
  onCancel: () => void
}) {
  const definedServices = useMemo(() => targets.services.map((s) => s.id), [targets])
  const validate = useCallback((d: ProfileDraft) => validateProfile(d, { creating, services: definedServices }), [creating, definedServices])
  const f = useFormShell(initial, validate, (d, dry) => save(profileToBody(d), dry), onSaved, !creating)
  const { draft: d, update } = f
  const [template, setTemplate] = useState('')
  const secretOptions: Option[] = targets.secrets.map((s) => ({ value: s.path, label: s.path, detail: `${s.kind}${s.active ? '' : ' · no active value'}` }))
  const tagOptions: Option[] = targets.tags.map((t) => ({ value: t.tag, label: t.tag, detail: t.source === 'agent' ? 'seen on an agent' : 'used in policy' }))
  const secretGlobs = targets.secrets.map((s) => s.path)
  const hasSecrets = Object.keys(profileToBody(d).secrets ?? {}).length > 0
  // Approve entries the profile gets from its sets also make a listed path ask each time (approval wins across the union).
  const setAsk = d.secrets.useSets.flatMap((n) => secretSets?.[n]?.approve_operator_paths ?? [])
  const takenServices = d.services.map((a) => a.service).filter(Boolean)
  const kinds = targets.enums.secret_kinds ?? KINDS
  const activate = targets.enums.activate ?? ['auto', 'approve']
  const submit = (e: FormEvent) => {
    e.preventDefault()
    void f.run(false)
  }
  return (
    <FormErrorsProvider value={f.ctx}>
      <form onSubmit={submit} noValidate aria-label={creating ? 'New policy profile' : `Edit profile ${initial.name}`} className="space-y-4">
        <ServerProblems server={f.server} />
        <ErrorNote error={f.failure} />
        <div data-testid="profile-header" className="space-y-1 rounded-md border border-border bg-surface-2 px-3 py-2 text-sm">
          <p data-testid="affects-agents" className="font-medium">{affectsText(creating ? undefined : affects)}</p>
          <p data-testid="prefer-dialogs" className="text-xs text-muted">To change who can use a secret, the easier way is the Give access, Add access and Remove buttons on a secret or agent page: they show who is affected first and ask for a passkey. This form is the advanced editor.</p>
          {!creating && tidy && (
            <div data-testid="tidy-up" className="flex flex-wrap items-center gap-2 border-t border-border pt-2">
              <p className="text-xs text-muted">This profile and <Mono>{tidy.partner}</Mono> list {tidy.common} of the same secrets. Keep them in one shared list instead of two copies.</p>
              <Button type="button" size="sm" variant="secondary" onClick={tidy.onOpen}>Tidy up: share a list</Button>
            </div>
          )}
        </div>
        <Section title="Who and how" hint="Which nodes this profile applies to and how new agents are admitted.">
          {creating && (
            <div role="group" aria-label="Templates" className="flex flex-wrap items-center gap-2">
              <span className="text-xs text-muted">Start from</span>
              {PROFILE_TEMPLATES.map((t) => (
                <Button
                  key={t.id}
                  type="button"
                  size="sm"
                  title={t.hint}
                  variant={template === t.id ? 'primary' : 'secondary'}
                  aria-pressed={template === t.id}
                  onClick={() => {
                    setTemplate(t.id)
                    update((x) => t.apply(x))
                  }}
                >
                  {t.label}
                </Button>
              ))}
            </div>
          )}
          <TextField label="Profile name" path="name" value={d.name} onChange={(v) => update((x) => ({ ...x, name: v }))} readOnly={!creating} placeholder="claude-code-builder" help={creating ? 'Lower-case letters, digits, - and _. Agents and the Tailscale ACL refer to the profile by this name; it cannot be changed later.' : 'The name is fixed. To rename a profile, create a new one and delete this one.'} required mono />
          <ChipPicker
            label="Tailscale tags"
            path="tailnet.tags"
            value={d.tags}
            options={tagOptions}
            onChange={(v) => update((x) => ({ ...x, tags: v }))}
            addLabel="Add tag"
            help="A node must carry one of these tags (from your Tailscale ACL) to use this profile."
            emptyHint="No tags seen yet. Type one, for example tag:agent."
            custom={(q) => {
              const t = q.startsWith('tag:') ? q : `tag:${q}`
              return TAG_RE.test(t) ? { value: t, label: `Use ${t}`, detail: 'new tag' } : null
            }}
            required
          />
          <GrantPanel name={d.name} tags={d.tags} open={!creating} network={targets.network} />
          <div className="grid gap-3 sm:grid-cols-2">
            <SelectField label="Enrolment" path="enrollment" value={d.enrollment} options={opt(targets.enums.enrollment ?? ['approve', 'auto'])} onChange={(v) => update((x) => ({ ...x, enrollment: v === 'auto' ? 'auto' : 'approve' }))} help="approve: an operator approves each new agent (recommended). auto: nodes with a matching tag are admitted automatically." />
            {d.enrollment === 'auto' && <DurationField label="Agent key lifetime" path="key_ttl" value={d.keyTtl} onChange={(v) => update((x) => ({ ...x, keyTtl: v }))} help="How long an auto-enrolled agent's key stays valid." required />}
          </div>
          <ToggleField label="Allow revealing secret values" path="allow_reveal" checked={d.allowReveal} onChange={(v) => update((x) => ({ ...x, allowReveal: v }))} help="Lets leases of this profile print the credential (--reveal). Off by default." />
        </Section>

        <Section
          title="Service access"
          hint="What this profile may call through the broker, per service."
          testId="section-services"
          action={<Button type="button" size="sm" variant="secondary" onClick={() => update((x) => ({ ...x, services: [...x.services, emptyAccess()] }))}>Add service access</Button>}
        >
          {d.services.length === 0 && <p className="text-sm text-muted">No service access. Agents on this profile cannot call any service.</p>}
          {d.services.map((a, i) => (
            <AccessGroup key={i} a={a} i={i} targets={targets} taken={takenServices} onChange={(fn) => update((x) => ({ ...x, services: replaceAt(x.services, i, fn) }))} onRemove={() => update((x) => ({ ...x, services: removeAt(x.services, i) }))} />
          ))}
        </Section>

        <Section
          title="Leases"
          hint="Short-lived credentials agents can request: database roles, SSH certificates, or approved static secrets."
          testId="section-leases"
          action={<Button type="button" size="sm" variant="secondary" onClick={() => update((x) => ({ ...x, leases: [...x.leases, emptyLease()] }))}>Add lease</Button>}
        >
          {d.leases.length === 0 && <p className="text-sm text-muted">No leases.</p>}
          {d.leases.map((l, i) => (
            <LeaseGroup key={i} l={l} i={i} targets={targets} secretOptions={secretOptions} onChange={(fn) => update((x) => ({ ...x, leases: replaceAt(x.leases, i, fn) }))} onRemove={() => update((x) => ({ ...x, leases: removeAt(x.leases, i) }))} />
          ))}
        </Section>

        <details open={hasSecrets} className="group">
          <summary className="mb-2 cursor-pointer text-sm font-semibold">Agent secret writes <span className="font-normal text-muted">(optional){hasSecrets && ' · configured'}</span></summary>
          <Section title="Secret writes" hint="What agents on this profile may do with secrets. Everything is denied unless listed here." testId="section-secrets">
            <StringList label="May create secrets under" path="secrets.create.paths" value={d.secrets.create.paths} onChange={(v) => update((x) => ({ ...x, secrets: { ...x.secrets, create: { ...x.secrets.create, paths: v } } }))} suggestions={secretGlobs} placeholder="agents/hermes/**" addLabel="Add path" help="Secret path patterns. * is one segment, ** any number. Creating on an existing path is refused." />
            {d.secrets.create.paths.length > 0 && <SelectField label="New secrets are activated" path="secrets.create.activate" value={d.secrets.create.activate || 'approve'} options={opt(activate)} onChange={(v) => update((x) => ({ ...x, secrets: { ...x.secrets, create: { ...x.secrets.create, activate: v } } }))} help="approve: an operator must approve each new secret before it takes effect." />}
            <StringList label="May rotate secrets under" path="secrets.rotate.paths" value={d.secrets.rotate.paths} onChange={(v) => update((x) => ({ ...x, secrets: { ...x.secrets, rotate: { ...x.secrets.rotate, paths: v } } }))} suggestions={secretGlobs} placeholder="agents/hermes/**" addLabel="Add path" help="New versions of existing secrets, including operator-owned ones." />
            {d.secrets.rotate.paths.length > 0 && <SelectField label="Rotated versions are activated" path="secrets.rotate.activate" value={d.secrets.rotate.activate || 'approve'} options={opt(activate)} onChange={(v) => update((x) => ({ ...x, secrets: { ...x.secrets, rotate: { ...x.secrets.rotate, activate: v } } }))} />}
            <StringList label="Agent-written secrets it may inject (run --secret)" path="secrets.use.paths" value={d.secrets.usePaths} onChange={(v) => update((x) => ({ ...x, secrets: { ...x.secrets, usePaths: v } }))} suggestions={secretGlobs} placeholder="agents/hermes/**" addLabel="Add path" />
            <StringList label="Released immediately" note="operator_paths" chip={(v) => <FormTierChip tier={effectiveTier(v, [...d.secrets.useApproveOperatorPaths, ...setAsk])} />} path="secrets.use.operator_paths" value={d.secrets.useOperatorPaths} onChange={(v) => update((x) => ({ ...x, secrets: { ...x.secrets, useOperatorPaths: v } }))} suggestions={secretGlobs} placeholder="shared/prod/dns/*" addLabel="Add path" help="Each entry names its folders; only a final * may be a wildcard. Every release is audited." />
            <StringList label="Ask me each time" note="approve_operator_paths" chip={() => <TierChip tier="ask" />} path="secrets.use.approve_operator_paths" value={d.secrets.useApproveOperatorPaths} onChange={(v) => update((x) => ({ ...x, secrets: { ...x.secrets, useApproveOperatorPaths: v } }))} suggestions={secretGlobs} placeholder="shared/prod/cloudflare/global-api-key" addLabel="Add path" help="Each release waits for an operator to approve it in the inbox. This wins over the list above when a path is in both. Same path rules." />
            <StringList label="Secret sets it uses" path="secrets.use.sets" value={d.secrets.useSets} onChange={(v) => update((x) => ({ ...x, secrets: { ...x.secrets, useSets: v } }))} suggestions={Object.keys(secretSets ?? {})} placeholder="dns-ops" addLabel="Add set" help="Named sets of operator secrets shared with other profiles; their entries are added to the two lists above. A set is edited in the policy document, and an edit changes every profile that uses it." />
            <SecretSetRows names={d.secrets.useSets} sets={secretSets} ownAsk={d.secrets.useApproveOperatorPaths} />
            <StringList label="Also inject secrets written by profiles" path="secrets.use.from_profiles" value={d.secrets.useFromProfiles} onChange={(v) => update((x) => ({ ...x, secrets: { ...x.secrets, useFromProfiles: v } }))} placeholder="other-profile" addLabel="Add profile" help="By default this profile can inject only agent-written secrets that agents of this same profile wrote. List another profile here to also receive the values it wrote (under the paths above). Leave empty unless you mean to share." />
            <CheckGroup label="Kinds agents may write" path="secrets.kinds" options={kinds} value={d.secrets.kinds} onChange={(v) => update((x) => ({ ...x, secrets: { ...x.secrets, kinds: v } }))} help={`Leave all off for the default (${DEFAULT_KINDS.join(', ')}). db_admin and ssh_ca must be ticked explicitly.`} />
            <div className="grid gap-3 sm:grid-cols-2">
              <RateField label="Write rate limit" path="secrets.rate" value={d.secrets.rate} onChange={(v) => update((x) => ({ ...x, secrets: { ...x.secrets, rate: v } }))} help="Creates plus rotations. Empty: 60 per hour." />
              <TextField label="Maximum secrets" path="secrets.max_secrets" type="number" value={d.secrets.maxSecrets} onChange={(v) => update((x) => ({ ...x, secrets: { ...x.secrets, maxSecrets: v } }))} placeholder="100" help="Cap on secrets under the create paths (1–10000). Empty: 100." />
            </div>
          </Section>
        </details>

        {f.checked && <Changes result={f.checked.apply} label="Server check" />}
        <Actions onReveal={f.reveal} invalid={f.invalid} busy={f.busy} onCancel={onCancel} onCheck={() => void f.run(true)} saveLabel={creating ? 'Create profile' : 'Save changes'} />
      </form>
    </FormErrorsProvider>
  )
}

// ---- service form ----

export function ServiceForm({ initial, creating, targets, save, onSaved, onCancel }: {
  initial: ServiceDraft
  creating: boolean
  targets: PolicyLinkTargets
  save: (body: PolicyServiceBody, dryRun: boolean) => Promise<PolicyMutation>
  onSaved: (r: PolicyMutation) => void
  onCancel: () => void
}) {
  const validate = useCallback((d: ServiceDraft) => validateService(d, { creating }), [creating])
  const f = useFormShell(initial, validate, (d, dry) => save(serviceToBody(d), dry), onSaved, !creating)
  const { draft: d, update } = f
  const [preset, setPreset] = useState('')
  const secretOptions: Option[] = targets.secrets.map((s) => ({ value: s.path, label: s.path, detail: `${s.kind}${s.active ? '' : ' · no active value'}` }))
  const pick = (id: string) => {
    const p = PRESETS.find((x) => x.id === id)
    if (!p) return
    setPreset(id)
    update((x) => ({
      ...x,
      name: x.name || p.name,
      upstream: p.service.upstream,
      hosts: [...(p.service.hosts ?? [])],
      injectIn: 'header',
      injectName: p.service.inject.header ?? '',
      format: p.service.inject.format,
      secret: targets.secrets.find((s) => s.path === p.secretHint)?.path ?? x.secret,
    }))
  }
  return (
    <FormErrorsProvider value={f.ctx}>
      <form
        onSubmit={(e) => {
          e.preventDefault()
          void f.run(false)
        }}
        noValidate
        aria-label={creating ? 'New policy service' : `Edit service ${initial.name}`}
        className="space-y-4"
      >
        <ServerProblems server={f.server} />
        <ErrorNote error={f.failure} />
        <Section title="Upstream API" hint="An API the broker can call on behalf of agents.">
          {creating && (
            <div role="group" aria-label="Presets" className="flex flex-wrap items-center gap-2">
              <span className="text-xs text-muted">Start from</span>
              {PRESETS.map((p) => (
                <Button key={p.id} type="button" size="sm" variant={preset === p.id ? 'primary' : 'secondary'} aria-pressed={preset === p.id} onClick={() => pick(p.id)}>
                  {p.label}
                </Button>
              ))}
            </div>
          )}
          <TextField label="Service name" path="name" value={d.name} onChange={(v) => update((x) => ({ ...x, name: v }))} readOnly={!creating} placeholder="github" help={creating ? 'Lower-case letters, digits, - and _. Agents call /b/<name>/…; it cannot be changed later.' : 'The name is fixed. To rename a service, create a new one and delete this one.'} mono required />
          <TextField label="Upstream URL" path="upstream" value={d.upstream} onChange={(v) => update((x) => ({ ...x, upstream: v }))} placeholder="https://api.github.com" inputMode="url" mono help="Where requests are forwarded. https only, unless Internal service is on." required />
          <StringList label="Allowed hosts" path="hosts" value={d.hosts} onChange={(v) => update((x) => ({ ...x, hosts: v }))} placeholder="api.github.com" addLabel="Add host" help="Optional. Hosts the upstream may redirect to. When set, the list must include the upstream host. Empty means just the upstream host." />
        </Section>
        <Section title="Credential" hint="How the secret is attached to each upstream request.">
          <Picker label="Secret" path="secret" value={d.secret} options={secretOptions} onChange={(v) => update((x) => ({ ...x, secret: v }))} placeholder="Choose a secret…" emptyHint="No secrets yet. Add one on the Secrets screen first." help="The stored secret injected into requests. Agents never see it." required />
          <div className="grid gap-3 sm:grid-cols-2">
            <SelectField label="Inject into" path="injectIn" value={d.injectIn} options={[{ value: 'header', label: 'a request header' }, { value: 'query', label: 'a query parameter' }]} onChange={(v) => update((x) => ({ ...x, injectIn: v === 'query' ? 'query' : 'header' }))} help="Headers are the norm; use a query parameter only for APIs that need it." />
            <TextField label={d.injectIn === 'header' ? 'Header name' : 'Parameter name'} path={d.injectIn === 'header' ? 'inject.header' : 'inject.query'} value={d.injectName} onChange={(v) => update((x) => ({ ...x, injectName: v }))} placeholder={d.injectIn === 'header' ? 'Authorization' : 'api_key'} mono required />
          </div>
          <TextField label="Value format" path="inject.format" value={d.format} onChange={(v) => update((x) => ({ ...x, format: v }))} placeholder="Bearer {{secret}}" mono help="Must contain {{secret}} exactly once, for example Bearer {{secret}}." required />
        </Section>
        <Section title="Safety options">
          <ToggleField label="Internal service" path="internal" checked={d.internal} onChange={(v) => update((x) => ({ ...x, internal: v }))} help="Allows private and 100.x addresses and plain http. Only for services inside your network." />
          <ToggleField label="Log request and response bodies" path="log_bodies" checked={d.logBodies} onChange={(v) => update((x) => ({ ...x, logBodies: v }))} help="Adds redacted bodies to the audit log. Off by default." />
          <StringList label="Refused query parameters" path="deny_query" value={d.denyQuery} onChange={(v) => update((x) => ({ ...x, denyQuery: v }))} placeholder="_method" addLabel="Add parameter" help="Requests carrying these query parameters are rejected. Empty means the default (_method); a list here replaces the default." />
        </Section>
        {f.checked && <Changes result={f.checked.apply} label="Server check" />}
        <Actions onReveal={f.reveal} invalid={f.invalid} busy={f.busy} onCancel={onCancel} onCheck={() => void f.run(true)} saveLabel={creating ? 'Create service' : 'Save changes'} />
      </form>
    </FormErrorsProvider>
  )
}
