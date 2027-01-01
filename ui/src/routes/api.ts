// Admin API client for the operator screens. Shapes mirror api/openapi.yaml.
import { ApiError, describeError, unwrapOptions } from '@/lib/api'
import { getPasskey, type RequestOptionsJSON } from '@/lib/webauthn'

export { ApiError, describeError }

export type AgentStatus = 'pending' | 'active' | 'revoked'
export interface Agent {
  id: string
  profile: string
  name: string
  node_id: string
  node_name?: string
  tags?: string[]
  fingerprint: string
  status: AgentStatus
  enrolled_by?: string
  created_at: string
  last_seen_at?: string
}
export interface Approval {
  id: string
  agent_id: string
  kind: 'http' | 'lease' | 'enrollment' | 'secret'
  action: { kind: 'http' | 'lease' | 'reveal' | 'secret'; secret_op?: 'create' | 'rotate' | 'use'; secret_path?: string; secret_version?: number; fingerprint?: string; service?: string; method?: string; path?: string; query?: string; lease?: string; body_preview?: string; body_sha256?: string; body_len?: number; headers_sha256?: string; headers_preview?: string }
  rule_id?: string
  reason?: string
  status: 'pending' | 'approved' | 'denied' | 'expired' | 'consumed'
  scope: { mode: '' | 'once' | 'window'; duration?: string }
  created_at: string
  expires_at: string
}
export interface ServiceCap {
  name: string
  base_url: string
  allowed: string[]
  needs_approval: string[]
  rate?: string
  secret?: string
  agents?: string[]
  /** Absent when usable; 'secret_missing' when the bound secret path has no secret. */
  status?: 'secret_missing'
}
export interface ServiceInput {
  upstream: string
  hosts?: string[]
  inject: { header?: string; query?: string; format: string }
  secret: string
}
export type SecretKind = 'api_key' | 'password' | 'db_admin' | 'ssh_ca' | 'generic'
export interface Secret {
  id: string
  path: string
  kind: SecretKind
  current_version: number // 0 while an agent-created secret awaits activation
  rotated_at?: string
  created_at: string
  origin?: 'operator' | 'agent' | 'import'
  created_by?: string
  metadata?: Record<string, unknown>
  status?: 'active' | 'pending_activation'
  pending_version?: number
  pending_approval_id?: string
  current_fingerprint?: string
  current_created_by?: string
  writers?: string[]
  agent_written?: boolean
}
/** POST /v1/secrets: the secret, plus notes when it was created but something deserves a look (for example an agent can write new versions in its folder). */
export type SecretCreated = Secret & { warnings?: string[] }
export interface SecretMoveItem { secret_id: string; from: string; to: string; kind: SecretKind; versions: number; resealed: number }
/** One entry of one path list of a profile (or a secret set), as a delete plans it. */
export interface PolicyEntryRef { list: string; entry: string; profile?: string; set?: string }
export interface PolicyEntry extends PolicyEntryRef {
  /** immediate or approve for the use lists; the activate setting for create and rotate. */
  tier: string
  /** For a set entry: every profile that uses the set. */
  profiles?: string[]
  /** The deleted secrets the entry named or covered. */
  paths: string[]
  selected?: boolean
}
export interface SecretBulkDeleteResult {
  dry_run: boolean
  ok: boolean
  /** last_used_*, profiles and warnings are set on a preview only; warnings do not block the delete. */
  secrets: { id: string; path: string; last_used_at?: string; last_used_by?: string; last_used_via?: SecretUseVia; profiles?: string[]; warnings?: string[] }[]
  problems: { id?: string; path?: string; code: string; detail: string }[]
  /** The policy side of the delete. Absent when no policy exists. */
  policy_sha256?: string
  /** The version the delete writes; absent when the policy does not change. */
  policy_version?: number
  plan_digest?: string
  /** Literal entries removed with the secrets. */
  policy_edits?: PolicyEntry[]
  /** Wildcard entries left covering no secret: removed only when ticked. */
  empty_entries?: PolicyEntry[]
  /** Literal entries that stay because they still hold back a wildcard grant. */
  kept_entries?: PolicyEntry[]
  activate_cleared?: string[]
  drops_comments?: boolean
  notes?: string[]
  /** true: the secrets move to the Trash; false: they are destroyed (asked for, or the server keeps no Trash). */
  trash?: boolean
  /** How long the Trash keeps a deleted secret. */
  retention_hours?: number
}
/** What the operator chose on top of a preview; sent with the real run. destroy skips the Trash (a different plan digest). */
export interface DeleteChoices { keepCreate?: boolean; clearEmpty?: PolicyEntryRef[]; destroy?: boolean }

// ---- Trash (/v1/secrets/trash*) ----
export interface TrashRemovedEntry { list: string; entry: string; tier?: string; profile?: string; set?: string; policy_version?: number; selected?: boolean; unavailable?: string }
export interface TrashItem {
  id: string
  path: string
  kind: SecretKind
  origin: string
  created_at: string
  deleted_at: string
  deleted_by?: string
  expires_at: string
  versions: number
  current_version: number
  removed_entries: TrashRemovedEntry[]
}
export interface TrashList { enabled: boolean; retention_hours: number; items: TrashItem[] }
export interface TrashSelect { ids?: string[]; paths?: string[]; prefixes?: string[] }
export interface TrashProblem { id?: string; path?: string; code: string; detail: string }
/** The policy side of a restore that puts removed entries back (present when at least one is ticked). */
export interface TrashRestoreRegrant {
  selected: number
  /** The policy version the apply writes. */
  policy_version: number
  new_policy_sha256?: string
  diff_text?: string
  drops_comments: boolean
  reach: { newly_usable: { path: string; class?: string; tier?: string }[]; total_newly_usable: number; truncated: boolean; warn: boolean }
  flags: string[]
  confirm_required: boolean
  profiles: string[]
}
/** What the operator chose on a restore preview: the entries to put back and the answers to the flags it raised. */
export interface RestoreChoices { regrant?: PolicyEntryRef[]; acknowledge?: string[]; confirmCount?: number }
export interface TrashRestoreResult {
  dry_run: boolean
  ok: boolean
  secrets: { id: string; path: string; kind: SecretKind; origin: string; deleted_at: string; versions: number; profiles: string[]; warnings: string[]; removed_entries: TrashRemovedEntry[] }[]
  problems: TrashProblem[]
  plan_digest?: string
  /** The ETag of the policy the plan was made against: the If-Match of a restore that puts entries back. */
  policy_sha256?: string
  regrant?: TrashRestoreRegrant
  notes: string[]
  /** Apply only: the paths that are live again (a secret can be settled away on restore). */
  restored?: string[]
}
export interface TrashDestroyResult { dry_run: boolean; ok: boolean; plan_digest?: string; secrets: TrashItem[]; problems: TrashProblem[] }
export type SecretUseVia = 'run' | 'reveal'
export interface SecretUse {
  id: string
  path: string
  last_used_at?: string
  last_used_by?: string
  last_used_via?: SecretUseVia
  uses_90d: number
  /** Services and leases that name the secret; their use is not attributed to it, so it is never idle. */
  referenced_by: string[]
  /** Services and leases that named it earlier in the window but no longer do; they also keep it out of the idle list. */
  earlier_references: string[]
  idle: boolean
}
export interface SecretUseReport { audit_since?: string; idle_days: number; covers_idle_window: boolean; secrets: SecretUse[] }
export interface SecretMoveProblem { from?: string; to?: string; code: string; detail: string }
export interface SecretMovePolicyEdit { where: string; old: string; new: string[] }
/** POST /v1/secrets/move: the preview (dry_run) and the applied result share this shape. */
export interface SecretMoveResult {
  dry_run: boolean
  ok: boolean
  moves: SecretMoveItem[]
  problems: SecretMoveProblem[]
  collisions: SecretMoveProblem[]
  policy_sha256: string
  policy_version: number
  new_policy_sha256?: string
  plan_digest?: string
  grace_days: number
  alias_expires_at?: string
  changes: PolicyChange[]
  diff_text: string
  policy_edits: SecretMovePolicyEdit[]
  warnings: PolicyWarning[]
  access_unchanged: boolean
  profiles_checked: string[]
}
export interface SecretAlias { old_path: string; new_path: string; secret_id: string; moved_by?: string; created_at: string; expires_at: string; live: boolean }
export interface SecretVersion {
  version: number
  status: 'active' | 'pending_activation' | 'rejected'
  current: boolean
  created_by: string
  created_at: string
  fingerprint?: string
  approval_id?: string
  can_rollback: boolean
  rollback_until?: string
}
// --- Access views (GET /v1/access/*, read-only) ---
export type AccessTier = 'immediate' | 'ask'
export interface AccessAgentRef { id: string; name: string; origin: 'legacy' | 'enrollment'; status: AgentStatus }
export interface AccessRow { path: string; kind: string; origin: 'operator' | 'agent' | 'import'; class: 'operator' | 'agent_written'; tier?: AccessTier; via?: string; via_set?: string; protected: boolean }
export interface AccessCounts { immediate: number; ask: number; agent_written: number; of: number }
export interface AccessSecretInfo { path: string; kind: string; origin: 'operator' | 'agent' | 'import'; usable: boolean; protected: boolean; never_released: boolean }
export interface AccessProfileRows { profile: string; agents: AccessAgentRef[]; counts: AccessCounts; rows: AccessRow[] }
export interface AccessSecretView {
  scope: 'secret' | 'folder'
  path: string
  policy_version: number
  policy_sha256?: string
  protected: boolean
  secrets: AccessSecretInfo[]
  subfolders: string[]
  profiles: AccessProfileRows[]
  no_access_profiles: string[]
  truncated: boolean
}
export interface AccessAgentView {
  agent: AccessAgentRef
  binding: { origin: 'legacy' | 'enrollment'; profile: string; node_id?: string; node_name?: string; via_acl: boolean; can_change_profile: boolean }
  policy_version: number
  policy_sha256?: string
  profile_in_policy: boolean
  shared_with: AccessAgentRef[]
  tiers: { ask: AccessRow[]; immediate: AccessRow[]; agent_written: AccessRow[] }
  counts: AccessCounts
  write: { create_paths: string[]; create_activate?: string; rotate_paths: string[]; rotate_activate?: string; use_paths: string[]; from_profiles: string[] }
  services: number
  leases: number
  truncated: boolean
}
export interface PolicyChange {
  scope: 'profile' | 'service'
  kind: string
  direction: 'widened' | 'narrowed' | 'changed'
  profile?: string
  service?: string
  subject?: string
  summary: string
}
// --- Access changes (POST /v1/access/changes/preview|apply): one intent, one preview, one passkey ---
export type AccessFlag = 'protected_immediate' | 'wide_reach' | 'shared_profile' | 'grants_missing_path' | 'auto_activate'
export type GrantTier = 'immediate' | 'ask' | 'none'
export interface AccessTarget { path: string; kind: 'secret' | 'folder'; include_subfolders?: boolean }
export interface AccessIntent {
  action: 'grant' | 'revoke' | 'own_folder' | 'write_folder' | 'split_profile' | 'same_as' | 'dedupe'
  profile?: string
  agent_id?: string
  new_profile?: string
  /** write_folder: the folder (no wildcard, inside a project) where the agent's profile may create, rotate and use secrets. Sent without a tier or targets. */
  folder?: string
  /** same_as: the profile whose access the agent gets. */
  source_profile?: string
  /** same_as: share follows the source's secret list; copy takes a snapshot of it. */
  mode?: 'share' | 'copy'
  /** same_as copy: extra rule kinds to copy besides the secret lists. */
  include?: ('services' | 'leases' | 'writes')[]
  /** same_as share / dedupe: the name of the shared secret list that is created. */
  set_name?: string
  /** dedupe: the profiles whose common entries move into the set. */
  profiles?: string[]
  targets?: AccessTarget[]
  tier?: GrantTier
  activate?: 'approve' | 'auto'
  acknowledge?: AccessFlag[]
  confirm_count?: number
}
export interface AccessReachItem { path: string; class?: string; tier?: string }
export interface AccessChangePlan {
  plan_digest: string
  policy_version: number
  policy_sha256: string
  action: AccessIntent['action']
  profile: string
  diff: PolicyChange[]
  diff_text: string
  reach: { newly_usable: AccessReachItem[]; no_longer_usable: AccessReachItem[]; tier_changed: { path: string; from?: string; to?: string }[]; total_newly_usable: number; truncated: boolean; warn: boolean }
  affects: { profiles: string[]; agents: AccessAgentRef[]; can_split: boolean }
  flags: AccessFlag[]
  confirm_required: boolean
  notes: string[]
  /** same_as and dedupe: ReachDiff is empty for every profile the plan touches. */
  no_access_change?: boolean
}
export interface AccessChangeApplied { policy_version: number; policy_sha256: string; plan_digest: string; diff: PolicyChange[]; diff_text: string }
export interface PolicyWarning {
  kind: 'secret_missing' | 'use_overlap' | 'agent_writable'
  scope: 'service' | 'lease' | 'profile' | 'secret'
  service?: string
  profile?: string
  lease?: string
  secret: string
  summary: string
}
export interface PolicyResult {
  version: number
  sha256: string
  dry_run?: boolean
  changes: PolicyChange[]
  warnings?: PolicyWarning[]
}
/* ---- structured policy API (/v1/policy/profiles, /services, /link-targets) ---- */
export interface PolicyDependent {
  kind: 'profile' | 'agent' | 'service' | 'lease'
  id: string
  name: string
}
export interface PolicyLink {
  field: string
  kind: 'service' | 'secret' | 'tag'
  id?: string
  name: string
  exists: boolean
  label?: string
}
export interface PolicyRule {
  methods: string[]
  paths: string[]
}
export interface PolicyServiceRules {
  allow?: PolicyRule[] | null
  approve?: PolicyRule[] | null
  rate?: string
}
export interface PolicyLease {
  name?: string
  mode: string
  secret?: string
  role?: string
  principals?: string[]
  ttl: string
  max_ttl?: string
  approve?: boolean
}
/** Top-level named secret sets (read-only in the profile editor; edited in the policy document). */
export type PolicySecretSets = Record<string, { operator_paths?: string[]; approve_operator_paths?: string[] }>
export interface PolicySecretRules {
  create?: { paths?: string[]; activate?: string }
  rotate?: { paths?: string[]; activate?: string }
  use?: { paths?: string[]; operator_paths?: string[]; approve_operator_paths?: string[]; from_profiles?: string[]; sets?: string[] }
  kinds?: string[]
  rate?: string
  max_secrets?: number
}
/** The writable part of a profile: the YAML schema field for field. */
export interface PolicyProfileBody {
  name: string
  tailnet: { tags: string[] }
  enrollment?: string
  key_ttl?: string
  allow_reveal?: boolean
  services?: Record<string, PolicyServiceRules>
  leases?: Record<string, PolicyLease>
  secrets?: PolicySecretRules
}
export interface PolicyProfile extends PolicyProfileBody {
  id?: string
  links: PolicyLink[]
  dependents: PolicyDependent[]
}
export interface PolicyServiceBody {
  name: string
  upstream: string
  hosts?: string[]
  inject: { header?: string; query?: string; format: string }
  secret: string
  internal?: boolean
  log_bodies?: boolean
  deny_query?: string[]
}
export interface PolicyService extends PolicyServiceBody {
  links: PolicyLink[]
  dependents: PolicyDependent[]
}
export interface PolicyLinkTargets {
  profiles: { id?: string; name: string }[]
  services: { id: string; name: string; upstream: string; label: string }[]
  secrets: { id: string; path: string; kind: string; active: boolean; label: string }[]
  tags: { tag: string; source: 'policy' | 'agent' }[]
  enums: { methods?: string[]; enrollment?: string[]; lease_modes?: string[]; activate?: string[]; secret_kinds?: string[] }
  /** Effective vault tag, agent capability and ports (flags/env); absent on an older server. */
  network?: { vault_tag: string; cap_agent: string; port: number; broker_port: number }
}
export interface PolicyMutation {
  profile?: PolicyProfile
  service?: PolicyService
  deleted?: string
  apply: PolicyResult
}
export interface AuditEvent {
  seq: number
  ts: string
  actor_type: 'agent' | 'operator' | 'system' | 'node'
  actor_id?: string
  action: string
  target?: string
  decision?: string
  rule_id?: string
  status?: number
  latency_ms?: number
}
export interface Lease {
  id: string
  agent_id: string
  name: string
  kind: string
  status: 'active' | 'expired' | 'revoked'
  expires_at: string
}
export interface Status {
  sealed: boolean
  seal_reason?: string
  version: string
  commit?: string
  keyd_version?: string
  keyd_healthy: boolean
  keyd_seal?: 'tpm2' | 'software'
  keyd_mode?: 'production' | 'evaluation'
  audit_witness?: { healthy: boolean; last_ok?: string; last_error?: string }
  degraded?: boolean
  warnings?: string[]
}
export interface Who {
  kind: string
  operator?: string
  node: string
  tags: string[]
}

export interface ProblemError {
  path: string
  line?: number
  message: string
}
export class ValidationFailure extends ApiError {
  constructor(
    status: number,
    code: string,
    message: string,
    public errors: ProblemError[],
  ) {
    super(status, code, message)
  }
}

/** A structured-policy rejection: `fields` maps a dotted input path (relative to the submitted object, `_` = no single input) to a message. */
export class FieldFailure extends ApiError {
  constructor(
    status: number,
    code: string,
    message: string,
    public fields: Record<string, string>,
    public dependents: PolicyDependent[],
  ) {
    super(status, code, message)
  }
}

async function req<T>(method: string, path: string, body?: unknown, contentType = 'application/json', extra?: Record<string, string>, onHeaders?: (h: Headers) => void): Promise<T> {
  const res = await fetch(path, {
    method,
    credentials: 'same-origin',
    headers: body === undefined && !extra ? undefined : { ...(body === undefined ? {} : { 'Content-Type': contentType }), ...extra },
    body: body === undefined ? undefined : contentType === 'application/json' ? JSON.stringify(body) : (body as string),
  })
  if (!res.ok) {
    let p: { code?: string; detail?: string; title?: string; errors?: ProblemError[]; fields?: Record<string, string>; dependents?: PolicyDependent[] } = {}
    try {
      p = await res.json()
    } catch {
      /* non-JSON */
    }
    const msg = p.detail ?? p.title ?? `Request failed (${res.status})`
    if ((p.fields && Object.keys(p.fields).length) || p.dependents?.length) throw new FieldFailure(res.status, p.code ?? 'error', msg, p.fields ?? {}, p.dependents ?? [])
    if (p.errors?.length) throw new ValidationFailure(res.status, p.code ?? 'error', msg, p.errors)
    throw new ApiError(res.status, p.code ?? 'error', msg)
  }
  onHeaders?.(res.headers)
  if (res.status === 204) return undefined as T
  const ct = res.headers.get('content-type') ?? ''
  if (ct.includes('json') && !ct.includes('ndjson')) return (await res.json()) as T
  return (await res.text()) as unknown as T
}

/** Fresh passkey assertion for the session operator (valid ~5 min server side).
 *  `excludePasskeyId` leaves one passkey out of the prompt (removing a passkey needs a different one). */
export async function stepUp(excludePasskeyId?: string): Promise<void> {
  const b = await req<{ challenge_id: string; options: RequestOptionsJSON | { publicKey: RequestOptionsJSON } }>(
    'POST',
    '/v1/auth/passkey/stepup/begin',
    excludePasskeyId ? { exclude_passkey_id: excludePasskeyId } : {},
  )
  const credential = await getPasskey(unwrapOptions(b.options))
  await req<void>('POST', '/v1/auth/passkey/stepup/finish', { challenge_id: b.challenge_id, credential })
}

/** Run a sensitive call; if the server asks for step-up, do the passkey ceremony once and retry. */
export async function withStepUp<T>(fn: () => Promise<T>, excludePasskeyId?: string): Promise<T> {
  try {
    return await fn()
  } catch (e) {
    if (e instanceof ApiError && e.code === 'step_up_required') {
      await stepUp(excludePasskeyId)
      return fn()
    }
    throw e
  }
}

export interface PasskeyInfo {
  id: string
  name: string
  aaguid?: string
  model?: string
  fingerprint: string
  created_at: string
  last_used_at?: string
  /** The passkey behind the current session ("this device"). */
  current: boolean
}
export interface PasskeyList {
  passkeys: PasskeyInfo[]
  recommended: number
  warning?: string
}
export interface PasskeyRemoved {
  removed: string
  remaining: number
  sessions_revoked: number
  current_session_revoked: boolean
  warning?: string
}
export interface OperatorRecovery {
  passkeys_revoked: number
  sessions_revoked: number
  registration_expires_at: string
  required: number
  recommended: number
}

/** Break-glass: unauthenticated, the recovery kit is the credential (SEC-7). */
export const recoverOperator = (recovery_kit: string) => req<OperatorRecovery>('POST', '/v1/system/operator-recovery', { recovery_kit })

export interface SecurityAlert {
  seq: number
  ts: string
  action: string
  decision?: string
  node_id?: string
  target?: string
  summary: string
  /** A successful recovery: stays until acknowledged. */
  persistent: boolean
}

const enc = encodeURIComponent
type WriteOpts = { dryRun?: boolean; etag?: string }
/** Precondition for PUT /v1/policy: the ETag of the document the edit started from, or create-only when none existed. */
export type PolicyPrecondition = { ifMatch: string; ifNoneMatch?: never } | { ifNoneMatch: true; ifMatch?: never }
function policyWrite<T>(method: string, path: string, body: unknown, o: WriteOpts): Promise<T> {
  const url = o.dryRun ? `${path}${path.includes('?') ? '&' : '?'}dry_run=true` : path
  // The server requires a precondition on every real write (428 precondition_required otherwise): the ETag of the
  // document the lists were read from, or, when none was served (no policy stored yet), create-only. Create-only on a
  // policy that does exist is a 409, never an overwrite. A dry run stores nothing and needs none.
  const headers: Record<string, string> | undefined = o.etag ? { 'If-Match': `"${o.etag}"` } : o.dryRun ? undefined : { 'If-None-Match': '*' }
  const go = () => req<T>(method, url, body, 'application/json', headers)
  return o.dryRun ? go() : withStepUp(go)
}
export const api = {
  alerts: () => req<{ alerts: SecurityAlert[]; ack_through: number }>('GET', '/v1/operator/alerts'),
  ackAlerts: (seq: number) => req<{ ok: boolean }>('POST', '/v1/operator/alerts/ack', { seq }),
  passkeys: () => req<PasskeyList>('GET', '/v1/operator/passkeys'),
  renamePasskey: (id: string, name: string) => withStepUp(() => req<PasskeyInfo>('PATCH', `/v1/operator/passkeys/${enc(id)}`, { name })),
  /** Needs a step-up made with a passkey other than the one removed. */
  removePasskey: (id: string) => withStepUp(() => req<PasskeyRemoved>('DELETE', `/v1/operator/passkeys/${enc(id)}`), id),
  signOutEverywhere: () => withStepUp(() => req<{ revoked: number }>('POST', '/v1/operator/sessions/revoke-others', {})),
  status: () => req<Status>('GET', '/v1/system/status'),
  whoami: () => req<Who>('GET', '/v1/whoami'),
  approvals: (status?: string) => req<Approval[]>('GET', `/v1/approvals${status ? `?status=${status}` : ''}`),
  decide: (id: string, verdict: 'approve' | 'deny', scope: { mode: 'once' | 'window'; duration?: string }) =>
    withStepUp(() => req<void>('POST', `/v1/approvals/${enc(id)}/decide`, { verdict, scope })),
  agents: () => req<Agent[]>('GET', '/v1/agents'),
  approveAgent: (id: string) => withStepUp(() => req<void>('POST', `/v1/agents/${enc(id)}/approve`)),
  revokeAgent: (id: string) => withStepUp(() => req<void>('POST', `/v1/agents/${enc(id)}/revoke`)),
  enrollments: (status = 'pending') => req<EnrollmentView[]>('GET', `/v1/enrollments?status=${enc(status)}`),
  previewEnrollment: (id: string, o: EnrollmentOptions) => req<EnrollmentPlan>('GET', `/v1/enrollments/${enc(id)}/plan${enrollmentPlanQuery(o)}`),
  /** Needs a fresh passkey assertion; the body is the previewed plan, so a policy edit since the preview is a 409. */
  approveEnrollment: (id: string, p: EnrollmentPlan) => withStepUp(() => req<EnrollmentView>('POST', `/v1/enrollments/${enc(id)}/approve`, approvalOf(p))),
  /** Rejecting only narrows, so it needs no step-up. */
  rejectEnrollment: (id: string, reason?: string) => req<EnrollmentView>('POST', `/v1/enrollments/${enc(id)}/reject`, reason ? { reason } : {}),
  accessRequests: (status = 'pending') => req<AccessRequestView[]>('GET', `/v1/access/requests?status=${enc(status)}`),
  previewAccessRequest: (id: string, tier: AccessRequestTier, activate?: 'approve' | 'auto') => req<AccessRequestPlan>('GET', `/v1/access/requests/${enc(id)}/plan?tier=${tier}${activate ? `&activate=${activate}` : ''}`),
  /** Needs a fresh passkey assertion; the body is exactly the plan on screen, so a policy edit since the preview is a 409. */
  approveAccessRequest: (id: string, body: AccessRequestApproval) => withStepUp(() => req<AccessRequestView>('POST', `/v1/access/requests/${enc(id)}/approve`, body)),
  /** Rejecting only narrows, so it needs no step-up. */
  rejectAccessRequest: (id: string, reason?: string) => req<AccessRequestView>('POST', `/v1/access/requests/${enc(id)}/reject`, reason ? { reason } : {}),
  /** Only whether the Tailscale join credential is configured; the value is never returned. */
  joinCredential: () => req<JoinCredentialStatus>('GET', '/v1/enrollment-join-credential'),
  /** Sets or rotates it (fresh passkey step-up). The vault checks the client's scopes with Tailscale first. */
  setJoinCredential: (clientId: string, clientSecret: string) =>
    withStepUp(() => req<JoinCredentialStatus>('PUT', '/v1/enrollment-join-credential', { client_id: clientId, client_secret: clientSecret })),
  removeJoinCredential: () => withStepUp(() => req<void>('DELETE', '/v1/enrollment-join-credential')),
  updateCheck: () => req<UpdateStatus>('GET', '/v1/system/updates'),
  setUpdateInterval: (interval: UpdateInterval) => req<UpdateStatus>('PUT', '/v1/system/updates', { interval }),
  checkUpdatesNow: () => req<UpdateStatus>('POST', '/v1/system/updates/check'),
  services: () => req<ServiceCap[]>('GET', '/v1/services'),
  putService: (name: string, s: ServiceInput) => withStepUp(() => req<unknown>('PUT', `/v1/services/${enc(name)}`, s)),
  deleteService: (name: string) => withStepUp(() => req<void>('DELETE', `/v1/services/${enc(name)}`)),
  secrets: () => req<Secret[]>('GET', '/v1/secrets'),
  /** Last use of every secret, read from the audit log (operator session). */
  secretUse: () => req<SecretUseReport>('GET', '/v1/secrets/use'),
  // Step-up is required for db_admin / ssh_ca kinds and service- or lease-bound paths (AUTH-7);
  // withStepUp only prompts when the server answers step_up_required.
  createSecret: (path: string, kind: SecretKind, value: string) => withStepUp(() => req<SecretCreated>('POST', '/v1/secrets', { path, kind, value })),
  rotateSecret: (id: string, value: string) => withStepUp(() => req<Secret>('POST', `/v1/secrets/${enc(id)}/versions`, { value })),
  revealSecret: (id: string) => withStepUp(() => req<{ id: string; version: number; value: string }>('POST', `/v1/secrets/${enc(id)}/reveal`)),
  deleteSecret: (id: string) => withStepUp(() => req<void>('DELETE', `/v1/secrets/${enc(id)}`)),
  /** Dry run: every old -> new path, collisions, the policy diff and the plan digest. No passkey, nothing stored. */
  previewMoveSecrets: (moves: { from: string; to: string }[], graceDays?: number) =>
    req<SecretMoveResult>('POST', '/v1/secrets/move?dry_run=true', { moves, ...(graceDays === undefined ? {} : { grace_days: graceDays }) }),
  /** The real run: ONE passkey ceremony for the whole batch, bound to the policy ETag and the plan the operator just read. */
  applyMoveSecrets: (moves: { from: string; to: string }[], graceDays: number | undefined, plan: SecretMoveResult) =>
    withStepUp(() =>
      req<SecretMoveResult>('POST', '/v1/secrets/move', { moves, ...(graceDays === undefined ? {} : { grace_days: graceDays }), plan_digest: plan.plan_digest }, 'application/json', { 'If-Match': `"${plan.policy_sha256}"` }),
    ),
  /** Bulk delete dry run: what would go and what blocks it. No passkey, nothing deleted. */
  previewDeleteSecrets: (sel: { paths: string[]; prefixes: string[] }, c: DeleteChoices = {}) =>
    req<SecretBulkDeleteResult>('POST', '/v1/secrets/delete?dry_run=true', { ...sel, ...(c.destroy ? { destroy: true } : {}), ...(c.keepCreate ? { keep_create: true } : {}), ...(c.clearEmpty?.length ? { clear_empty: c.clearEmpty } : {}) }),
  /**
   * The real run: ONE passkey ceremony for the whole batch; all or nothing. Takes the previewed ids, never folders, so a
   * secret added since the preview is not deleted. The policy entries the preview listed go in the same transaction: the
   * run carries the preview's digest and the policy ETag it was made against.
   */
  applyDeleteSecrets: (ids: string[], plan?: Pick<SecretBulkDeleteResult, 'plan_digest' | 'policy_sha256'>, c: DeleteChoices = {}) =>
    withStepUp(() =>
      req<SecretBulkDeleteResult>(
        'POST',
        '/v1/secrets/delete',
        { ids, ...(plan?.plan_digest ? { plan_digest: plan.plan_digest } : {}), ...(c.destroy ? { destroy: true } : {}), ...(c.keepCreate ? { keep_create: true } : {}), ...(c.clearEmpty?.length ? { clear_empty: c.clearEmpty } : {}) },
        'application/json',
        plan?.policy_sha256 ? { 'If-Match': `"${plan.policy_sha256}"` } : undefined,
      ),
    ),
  /** The Trash: names and metadata only. */
  trash: () => req<TrashList>('GET', '/v1/secrets/trash'),
  /** Restore dry run: warnings, who can use it, removed policy entries (each offered for a tick), conflicts. No passkey. */
  previewRestoreTrash: (sel: TrashSelect, regrant: PolicyEntryRef[] = []) =>
    req<TrashRestoreResult>('POST', '/v1/secrets/trash/restore?dry_run=true', { ...sel, ...(regrant.length ? { regrant } : {}) }),
  /**
   * The real restore: one passkey; takes the previewed ids and digest, so a change since the preview is a 409. Ticked
   * entries are put back in the same policy version: the run carries the ticks, the acknowledgements and the policy ETag.
   */
  applyRestoreTrash: (ids: string[], plan: Pick<TrashRestoreResult, 'plan_digest' | 'policy_sha256' | 'regrant'>, c: RestoreChoices = {}) =>
    withStepUp(() =>
      req<TrashRestoreResult>(
        'POST',
        '/v1/secrets/trash/restore',
        {
          ids,
          plan_digest: plan.plan_digest,
          ...(c.regrant?.length ? { regrant: c.regrant } : {}),
          ...(c.acknowledge?.length ? { acknowledge: c.acknowledge } : {}),
          ...(c.confirmCount !== undefined ? { confirm_count: c.confirmCount } : {}),
        },
        'application/json',
        plan.regrant && plan.policy_sha256 ? { 'If-Match': `"${plan.policy_sha256}"` } : undefined,
      ),
    ),
  previewDestroyTrash: (sel: TrashSelect) => req<TrashDestroyResult>('POST', '/v1/secrets/trash/destroy?dry_run=true', sel),
  /** Removes the values for good; one passkey. Takes the previewed ids and digest. */
  applyDestroyTrash: (ids: string[], plan: Pick<TrashDestroyResult, 'plan_digest'>) =>
    withStepUp(() => req<TrashDestroyResult>('POST', '/v1/secrets/trash/destroy', { ids, plan_digest: plan.plan_digest })),
  secretAliases: () => req<SecretAlias[]>('GET', '/v1/secrets/aliases'),
  accessSecret: (path: string, scope: 'secret' | 'folder') => req<AccessSecretView>('GET', `/v1/access/secret?path=${encodeURIComponent(path)}&scope=${scope}`),
  accessAgent: (id: string) => req<AccessAgentView>('GET', `/v1/access/agent/${enc(id)}`),
  previewAccessChange: (intent: AccessIntent) => req<AccessChangePlan>('POST', '/v1/access/changes/preview', intent),
  /** Every apply is its own passkey ceremony, narrowing included: the step-up is explicit, never a leftover from an earlier action. */
  applyAccessChange: async (intent: AccessIntent, planDigest: string) => {
    await stepUp()
    return req<AccessChangeApplied>('POST', '/v1/access/changes/apply', { intent, plan_digest: planDigest })
  },
  secretVersions: (id: string) => req<SecretVersion[]>('GET', `/v1/secrets/${enc(id)}/versions`),
  rollbackSecret: (id: string, version: number) => withStepUp(() => req<Secret>('POST', `/v1/secrets/${enc(id)}/rollback`, { version })),
  leases: () => req<Lease[]>('GET', '/v1/leases'),
  policyProfiles: () => req<{ version: number; sha256?: string; profiles: PolicyProfile[]; secret_sets?: PolicySecretSets }>('GET', '/v1/policy/profiles'),
  policyServices: () => req<{ version: number; sha256?: string; services: PolicyService[] }>('GET', '/v1/policy/services'),
  policyLinkTargets: () => req<PolicyLinkTargets>('GET', '/v1/policy/link-targets'),
  /** Create (POST) or replace (PUT) one profile. `dryRun` validates on the server without step-up and stores nothing. */
  savePolicyProfile: (body: PolicyProfileBody, o: WriteOpts & { create: boolean }) =>
    policyWrite<PolicyMutation>(o.create ? 'POST' : 'PUT', o.create ? '/v1/policy/profiles' : `/v1/policy/profiles/${enc(body.name)}`, body, o),
  savePolicyService: (body: PolicyServiceBody, o: WriteOpts & { create: boolean }) =>
    policyWrite<PolicyMutation>(o.create ? 'POST' : 'PUT', o.create ? '/v1/policy/services' : `/v1/policy/services/${enc(body.name)}`, body, o),
  deletePolicyProfile: (name: string, o: { force?: boolean; etag?: string } = {}) =>
    policyWrite<PolicyMutation>('DELETE', `/v1/policy/profiles/${enc(name)}${o.force ? '?force=true' : ''}`, undefined, o),
  deletePolicyService: (name: string, o: { etag?: string } = {}) => policyWrite<PolicyMutation>('DELETE', `/v1/policy/services/${enc(name)}`, undefined, o),
  /** The stored document and its server ETag (verbatim header, quotes included): use it, not a client-side hash, as the If-Match. */
  policy: async (): Promise<{ text: string; etag: string | null }> => {
    let etag: string | null = null
    const text = await req<string>('GET', '/v1/policy', undefined, 'application/json', undefined, (h) => { etag = h.get('ETag') })
    return { text, etag }
  },
  diffPolicy: (yaml: string) => req<PolicyResult>('POST', '/v1/policy/diff', yaml, 'application/yaml'),
  dryRunPolicy: (yaml: string) => req<PolicyResult>('PUT', '/v1/policy?dry_run=true', yaml, 'application/yaml'),
  /**
   * pre.ifMatch: the ETag header of the document the YAML was built from; pre.ifNoneMatch: no policy existed (create-only).
   * A changed policy is a 409 conflict. The precondition is required: the server answers 428 precondition_required
   * without one.
   */
  applyPolicy: (yaml: string, pre: PolicyPrecondition) => {
    if (pre.ifMatch ? pre.ifNoneMatch : !pre.ifNoneMatch) return Promise.reject(new ApiError(0, 'invalid_request', 'A policy apply needs exactly one precondition (the version tag it was loaded from).'))
    return withStepUp(() =>
      req<PolicyResult>('PUT', '/v1/policy', yaml, 'application/yaml', pre.ifMatch ? { 'If-Match': pre.ifMatch } : { 'If-None-Match': '*' }),
    )
  },
  audit: (from = 0, limit = 200) => req<AuditEvent[]>('GET', `/v1/audit?from=${from}&limit=${limit}`),
  /**
   * Whole chain as JSONL. The server requires a fresh passkey assertion for this format
   * and caps a page at 1000 events, so page by seq until a short page comes back.
   * (Each page is itself audited, so the tail grows by one event per request; a short page ends it.)
   */
  auditJSONL: () =>
    withStepUp(async () => {
      const PAGE = 1000
      let out = ''
      let from = 0
      for (;;) {
        const body = await req<string>('GET', `/v1/audit?format=jsonl&from=${from}&limit=${PAGE}`)
        const lines = body.split('\n').filter(Boolean)
        out += lines.map((l) => l + '\n').join('')
        if (lines.length < PAGE) return out
        from = (JSON.parse(lines[lines.length - 1]) as { seq: number }).seq + 1
      }
    }),
  verifyAudit: () => req<{ ok: boolean; head_seq: number; broken_at?: number; reason?: string }>('POST', '/v1/audit/verify'),
}

export function timeAgo(iso?: string): string {
  if (!iso) return 'never'
  const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000))
  if (s < 60) return `${s}s ago`
  if (s < 3600) return `${Math.floor(s / 60)}m ago`
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`
  return `${Math.floor(s / 86400)}d ago`
}

// ---- Agent access requests (/v1/access/requests*; docs/design/policy-ux.md §8) ----
// Every string the agent wrote (name, reason) is untrusted: render it as text, never as markup.
export type AccessRequestTier = 'ask' | 'immediate'
export type AccessRequestFlag = 'missing_path' | 'ungrantable_kind' | 'restricted' | 'already_granted'
export type AccessRequestWriteFlag = 'restricted' | 'operator_secrets' | 'overlaps_profile' | 'activation_conflict' | 'already_granted'
/** What approving would give the agent's profile: create, rotate and use under `folder`. `agents` is everyone who shares the profile. */
export interface AccessRequestWriteFolder {
  folder: string
  activate: 'approve' | 'auto'
  flags: AccessRequestWriteFlag[]
  operator_secrets: number
  detail?: string
  agents: AccessAgentRef[]
  /** Services and leases whose secret path is under the folder (the secret may not exist yet): an agent that writes the folder could supply the value they send. A note, not a block. */
  secret_users?: string[]
}
export interface AccessRequestPath { path?: string; folder?: string }
export interface AccessRequestResolved { path: string; flags: AccessRequestFlag[]; protected: boolean }
export interface AccessRequestItem { path?: string; folder?: string; flags: ('missing_path' | 'restricted')[]; resolved: AccessRequestResolved[] }
export interface AccessRequestPlan {
  plan_digest: string
  request_id: string
  tier: AccessRequestTier
  policy_version: number
  policy_sha256: string
  items: AccessRequestItem[]
  write_folder?: AccessRequestWriteFolder
  grant_paths: string[]
  approvable: boolean
  blocked?: string
  change?: AccessChangePlan
}
export interface AccessRequestView {
  id: string
  status: EnrollmentStatus
  agent: { id: string; name: string; profile: string; origin?: 'enrollment' | 'legacy' }
  paths: AccessRequestPath[]
  /** The folder the agent asked to write to. Untrusted text: render it as text. */
  write_folder?: string
  write_granted?: boolean
  reason: string
  created_at: string
  expires_at: string
  decided_by?: string
  decided_at?: string
  tier?: AccessRequestTier
  granted?: string[]
  reject_reason?: string
  applied_policy_version?: number
  plan?: AccessRequestPlan
  plan_error?: string
}
export interface AccessRequestApproval {
  tier: AccessRequestTier
  activate?: 'approve' | 'auto'
  plan_digest: string
  policy_version: number
  policy_sha256: string
  acknowledge?: AccessFlag[]
  confirm_count?: number
}

// ---- One-request agent enrollment (/v1/enrollments*; ADR docs/design/agent-enrollment-one-request.md) ----
// The console renders the server-computed plan and never computes access itself.
export type EnrollmentStatus = 'pending' | 'approved' | 'rejected' | 'expired'
export interface EnrollmentAccess {
  kind: 'profile' | 'same_as' | 'template'
  name: string
  params?: { namespace?: string; services?: string[]; leases?: string[] }
}
export interface EnrollmentDiffRow {
  scope: string
  kind: string
  direction: 'widened' | 'narrowed' | 'changed'
  profile?: string
  service?: string
  subject?: string
  summary: string
}
export interface EnrollmentPlan {
  plan_digest: string
  policy_version: number
  policy_sha256: string
  mode?: 'attach' | 'copy'
  exclude_services?: string[]
  access_override?: EnrollmentAccess
  effective_access: EnrollmentAccess
  profile: string
  action: 'create_profile' | 'attach_profile'
  template_version?: string
  summary: string[]
  widens: string[]
  diff: EnrollmentDiffRow[]
  shared_with?: string[]
  /** Raw change of a create_profile plan (what approval writes). Absent for attach plans. */
  profile_yaml?: string
}
export type UpdateInterval = 'off' | '6h' | 'daily' | 'weekly'
export type UpdateVerdict = 'up_to_date' | 'update_available' | 'cannot_compare' | 'unknown'
/** GET /v1/system/updates: what the server's periodic release check found. Check only. */
export interface UpdateStatus {
  interval: UpdateInterval
  intervals: UpdateInterval[]
  running_version: string
  latest_version?: string
  status: UpdateVerdict
  release_url?: string
  upgrading_url?: string
  checked_at?: string
  error?: string
  error_at?: string
  next_check_at?: string
  keyd_version?: string
  keyd_status?: UpdateVerdict
}
export interface JoinCredentialStatus {
  configured: boolean
  configured_at?: string
}
export interface EnrollmentView {
  id: string
  status: EnrollmentStatus
  expires_at: string
  fingerprint: string
  agent_id?: string
  join_required: boolean
  join_available: boolean
  reason?: string
  requester: { node_id: string; node_name?: string; login?: string; tags?: string[]; addr?: string }
  declared: { name: string; host: string; reason: string }
  access: EnrollmentAccess
  /** tagged: the node already carries the enrollment tag; private_node: the host creates its own agent node. */
  path: 'tagged' | 'private_node'
  warnings: string[]
  created_at: string
  decided_by?: string
  decided_at?: string
  plan?: EnrollmentPlan
  plan_error?: string
}
/** What the operator may change before approving. Every field is bound into the plan digest. */
export interface EnrollmentOptions {
  mode?: 'attach' | 'copy'
  exclude?: string[]
  override?: EnrollmentAccess
}
export function enrollmentPlanQuery(o: EnrollmentOptions): string {
  const q = new URLSearchParams()
  if (o.mode) q.set('mode', o.mode)
  for (const s of o.exclude ?? []) q.append('exclude', s)
  if (o.override) {
    q.set('access_kind', o.override.kind)
    q.set('access_name', o.override.name)
    const p = o.override.params
    if (p?.namespace) q.append('param', `namespace:${p.namespace}`)
    for (const s of p?.services ?? []) q.append('param', `services:${s}`)
    for (const s of p?.leases ?? []) q.append('param', `leases:${s}`)
  }
  const s = q.toString()
  return s ? `?${s}` : ''
}
/** The approval body is exactly the plan the operator was shown (digest, policy version and hash, options). */
export const approvalOf = (p: EnrollmentPlan) => ({
  plan_digest: p.plan_digest,
  policy_version: p.policy_version,
  policy_sha256: p.policy_sha256,
  ...(p.mode ? { mode: p.mode } : {}),
  ...(p.exclude_services?.length ? { exclude_services: p.exclude_services } : {}),
  ...(p.access_override ? { access_override: p.access_override } : {}),
})
