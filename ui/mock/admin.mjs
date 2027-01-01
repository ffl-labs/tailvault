// Operator/admin endpoints of the mock API (S18). Shapes follow api/openapi.yaml.
// Like server.mjs this is a test double, not a security implementation: it
// enforces "operator session" and "step-up within 5 min" so the UI flows are real,
// but state is in memory and policy semantics are a rough approximation.
import crypto from 'node:crypto'
import fs from 'node:fs'
import { fileURLToPath } from 'node:url'
import { parse, stringify } from 'yaml'
import { Validator } from '@cfworker/json-schema'

// The mock rejects exactly what the real server's structural schema rejects: it loads the same file.
const SCHEMA = JSON.parse(fs.readFileSync(fileURLToPath(new URL('../../api/policy.schema.json', import.meta.url)), 'utf8'))
const validator = new Validator(SCHEMA, '2020-12', false)

const STEPUP_MS = 5 * 60 * 1000
const iso = (ms = 0) => new Date(Date.now() + ms).toISOString()
const fp = (v) => `fp:${crypto.createHash('sha256').update(v).digest('hex').slice(0, 12)}`
// Mirrors internal/api/admin.go validSecretPath.
const validSecretPath = (p) =>
  typeof p === 'string' && p.length > 0 && p.length <= 200 && p.split('/').every((seg) => seg !== '.' && seg !== '..' && /^[A-Za-z0-9._-]+$/.test(seg))
const addVersion = (s, v) => s.versions.unshift(v) && s.versions.sort((a, b) => b.version - a.version)
const WINDOW_MS = 30 * 86_400_000
const versionInfo = (s) => s.versions.map((v) => ({
  version: v.version, status: v.status, current: v.version === s.current_version, created_by: v.created_by, created_at: v.created_at,
  ...(v.fingerprint ? { fingerprint: v.fingerprint } : {}), ...(v.approval_id ? { approval_id: v.approval_id } : {}),
  can_rollback: v.status === 'active' && v.version !== s.current_version && Date.now() - new Date(s.rotated_at ?? s.created_at).getTime() < WINDOW_MS,
  ...(v.status === 'active' && v.version !== s.current_version ? { rollback_until: new Date(new Date(s.rotated_at ?? s.created_at).getTime() + WINDOW_MS).toISOString() } : {}),
}))
const summary = (s) => {
  const { versions, ...rest } = s
  const pend = versions.find((v) => v.status === 'pending_activation')
  const cur = versions.find((v) => v.version === s.current_version)
  return {
    ...rest, status: s.current_version === 0 ? 'pending_activation' : 'active',
    ...(pend ? { pending_version: pend.version, pending_approval_id: pend.approval_id } : {}),
    ...(cur?.fingerprint ? { current_fingerprint: cur.fingerprint } : {}), ...(cur ? { current_created_by: cur.created_by } : {}),
    writers: [...new Set(versions.map((v) => v.created_by))], agent_written: versions.some((v) => v.created_by.startsWith('ag')),
  }
}

export function createAdmin(h) {
  const { send, problem, readJSON, tokenOf, sessionKind, sessions, creds, challenges, b64u, checkClientData } = h
  const stepups = new Map() // session token -> ms of last step-up
  let st

  // Update check (Settings → Updates). `upstream` is what the pretend release server answers; `/__updates` sets any field.
  function freshUpdates() {
    return { interval: 'daily', running_version: '0.2.0', keyd_version: '', latest_version: '', checked_at: null, error: '', error_at: null, upstream: 'v0.2.1', fail: '', lastCheck: 0 }
  }
  const semver = (v) => (/^v?(\d+)\.(\d+)\.(\d+)$/.exec(v ?? '') ?? []).slice(1).map(Number)
  const verdict = (running, latest) => {
    if (!latest) return 'unknown'
    const r = semver(running), l = semver(latest)
    if (r.length !== 3) return 'cannot_compare'
    for (let i = 0; i < 3; i++) if (r[i] !== l[i]) return r[i] < l[i] ? 'update_available' : 'up_to_date'
    return 'up_to_date'
  }
  const updateView = () => {
    const u = st.updates
    const rel = u.latest_version ? `https://github.com/ffl-labs/tailvault/releases/tag/${u.latest_version}` : undefined
    const up = u.latest_version ? `https://github.com/ffl-labs/tailvault/blob/${u.latest_version}/docs/upgrading.md` : undefined
    return {
      interval: u.interval, intervals: ['off', '6h', 'daily', 'weekly'], running_version: u.running_version,
      ...(u.latest_version ? { latest_version: u.latest_version } : {}), status: verdict(u.running_version, u.latest_version),
      ...(rel ? { release_url: rel, upgrading_url: up } : {}),
      ...(u.checked_at ? { checked_at: u.checked_at } : {}), ...(u.error ? { error: u.error, error_at: u.error_at } : {}),
      ...(u.interval !== 'off' ? { next_check_at: new Date(Date.now() + 86400000).toISOString() } : {}),
      ...(u.keyd_version ? { keyd_version: u.keyd_version, keyd_status: verdict(u.keyd_version, u.latest_version) } : {}),
    }
  }

  function fresh() {
    st = { agents: [], approvals: [], enrollments: [], accessRequests: [], services: [], secrets: [], trash: [], trashRetentionHours: 168, values: new Map(), policy: null, policyVersion: 0, audit: [], reveals: 0, joinCredential: null, updates: freshUpdates() }
  }
  fresh()

  function audit(e) {
    st.audit.push({ seq: st.audit.length + 1, ts: iso(), actor_type: 'operator', ...e })
  }

  // Policy UX C8 fixture (POST /__seed/c8, on top of the default seed): hermes and claude-code-builder carry near-identical
  // secret lists (the live shape), so the profile form offers "Tidy up: share a list"; ci-1 is an agent of ci-runner, which
  // gains and narrows something when it takes claude-code-builder's access ("Same access as…").
  function seedC8() {
    const d = parse(st.policy)
    const imm = ['github/*', 'prod/web/*', 'prod/db/*', 'tooling/ci/*', 'tooling/lint/*']
    const ask = ['github/pat-acme', 'prod/cache/*']
    d.profiles['claude-code-builder'].secrets = { use: { operator_paths: imm, approve_operator_paths: ask } }
    d.profiles.hermes = { tailnet: { tags: ['tag:agent-hermes'] }, enrollment: 'approve', secrets: { use: { operator_paths: [...imm, 'tooling/ops/*'], approve_operator_paths: ask } } }
    st.policy = stringify(d)
    st.agents.push({ id: 'ag_ci', profile: 'ci-runner', name: 'ci-1', node_id: 'n4', node_name: 'ci-box', tags: ['tag:agent-ci'], fingerprint: 'SHA256:cifp', status: 'active', enrolled_by: 'operator@example', created_at: iso(-80_000_000), last_seen_at: iso(-90_000) })
  }
  function seed() {
    fresh()
    st.agents.push(
      { id: 'ag_pending', profile: 'claude-code-builder', name: 'builder-2', node_id: 'n2', node_name: 'devbox-2', tags: ['tag:agent-claude'], fingerprint: 'SHA256:pendingfp', status: 'pending', created_at: iso(-60_000) },
      { id: 'ag_active', profile: 'claude-code-builder', name: 'builder-1', node_id: 'n1', node_name: 'devbox-1', tags: ['tag:agent-claude'], fingerprint: 'SHA256:activefp', status: 'active', enrolled_by: 'operator@example', created_at: iso(-86_400_000), last_seen_at: iso(-30_000) },
    )
    st.approvals.push({
      id: 'ap_delete', agent_id: 'ag_active', node_id: 'n1', kind: 'http',
      action: { kind: 'http', service: 'github', method: 'DELETE', path: '/repos/acme/app/git/refs/heads/old-branch' },
      rule_id: 'claude-code-builder/github/approve[0]', reason: 'Cleaning up the merged branch', status: 'pending', scope: { mode: '' },
      created_at: iso(-20_000), expires_at: iso(600_000),
    })
    st.secrets.push({ id: 'sec_gh', path: 'github/pat-acme', kind: 'api_key', origin: 'operator', created_by: 'operator@example', current_version: 2, created_at: iso(-864_000_000), rotated_at: iso(-86_400_000), metadata: {}, versions: [] })
    st.values.set('sec_gh', 'ghp_mock_value_v2')
    st.secrets.push({ id: 'sec_gh_staging', path: 'github/pat-staging', kind: 'api_key', origin: 'operator', created_by: 'operator@example', current_version: 1, created_at: iso(-700_000_000), metadata: {}, versions: [] })
    st.values.set('sec_gh_staging', 'ghp_mock_staging_v1')
    addVersion(st.secrets[1], { version: 1, status: 'active', created_by: 'operator@example', created_at: iso(-700_000_000), fingerprint: fp('ghp_mock_staging_v1') })
    addVersion(st.secrets[0], { version: 1, status: 'active', created_by: 'operator@example', created_at: iso(-864_000_000), fingerprint: fp('ghp_mock_value_v1') })
    addVersion(st.secrets[0], { version: 2, status: 'active', created_by: 'operator@example', created_at: iso(-86_400_000), fingerprint: fp('ghp_mock_value_v2') })
    // An agent-written secret that an operator already approved (version 1 active, version 2 rotation; v1 can be rolled back to).
    const ag = { id: 'sec_agent_db', path: 'agent/db-password', kind: 'password', origin: 'agent', created_by: 'ag_active', current_version: 2, created_at: iso(-7_200_000), rotated_at: iso(-3_600_000), metadata: {}, versions: [] }
    st.secrets.push(ag)
    st.values.set(ag.id, 'agent-generated-v2')
    addVersion(ag, { version: 1, status: 'active', created_by: 'ag_active', created_at: iso(-7_200_000), fingerprint: fp('agent-generated-v1'), approval_id: 'ap_sec_old1' })
    addVersion(ag, { version: 2, status: 'active', created_by: 'ag_active', created_at: iso(-3_600_000), fingerprint: fp('agent-generated-v2'), approval_id: 'ap_sec_old2' })
    st.policy = 'version: 1\nprofiles:\n  claude-code-builder:\n    tailnet: { tags: ["tag:agent-claude"] }\n    enrollment: approve\n    services:\n      github:\n        allow:\n          - { methods: [GET], paths: ["/repos/acme/**"] }\n        approve:\n          - { methods: [DELETE], paths: ["/**"] }\nservices:\n  github:\n    upstream: https://api.github.com\n    inject: { header: Authorization, format: "Bearer {{secret}}" }\n    secret: github/pat-acme\n'
    st.policyVersion = 3
    // Two more profiles, so the grant dialog has somewhere to give access to (they hold no secrets entries in the mock rule table beyond ACCESS_BASE).
    st.policy = st.policy.replace('\nservices:\n  github:', '\n  ci-runner:\n    tailnet: { tags: ["tag:agent-ci"] }\n    enrollment: approve\n  reporting:\n    tailnet: { tags: ["tag:agent-report"] }\n    enrollment: approve\nservices:\n  github:')
    st.enrollments.push({
      id: 'enr_devbox3', status: 'pending', expires_at: iso(15 * 60_000), fingerprint: 'SHA256:enrollfp3', join_required: false, join_available: false,
      requester: { node_id: 'n3', node_name: 'devbox-3', login: 'alice@example.com', addr: '100.64.0.13' },
      declared: { name: 'claude-devbox', host: 'devbox-3', reason: 'Build and review PRs for the example org' },
      access: { kind: 'same_as', name: 'claude-code-builder' }, path: 'tagged', warnings: [], created_at: iso(-30_000),
    })
    st.audit.push(
      { seq: 1, ts: iso(-120_000), actor_type: 'agent', actor_id: 'ag_active', action: 'broker.request', target: 'github GET /repos/acme/app', decision: 'allow', rule_id: 'claude-code-builder/github/allow[0]', status: 200, latency_ms: 84 },
      { seq: 2, ts: iso(-60_000), actor_type: 'agent', actor_id: 'ag_active', action: 'broker.request', target: 'github DELETE /repos/acme/app/git/refs/heads/old-branch', decision: 'needs_approval', rule_id: 'claude-code-builder/github/approve[0]', status: 202, latency_ms: 3 },
    )
  }

  const needOperator = (req, res) => {
    if (sessionKind(req) !== 'operator' || !tokenOf(req) || !sessions.has(tokenOf(req))) {
      problem(res, 401, 'session_expired', 'Sign in with a passkey.')
      return false
    }
    return true
  }
  const needStepUp = (req, res) => {
    const at = stepups.get(tokenOf(req))
    if (!at || Date.now() - at > STEPUP_MS) {
      problem(res, 401, 'step_up_required', 'Confirm with your passkey.')
      return false
    }
    return true
  }
  // Mirrors Server.createNeedsStepUp in internal/api/admin.go (AUTH-7): minting
  // kinds, and any path a service injects or a lease provisions from.
  const createNeedsStepUp = (path, kind) => {
    if (kind === 'db_admin' || kind === 'ssh_ca') return true
    let doc = {}
    try { doc = parse(st.policy ?? '') ?? {} } catch { /* unparsable policy binds nothing */ }
    if (Object.values(doc.services ?? {}).some((s) => s?.secret === path)) return true
    return Object.values(doc.profiles ?? {}).some((p) => Object.values(p?.leases ?? {}).some((l) => l?.secret === path))
  }
  const notFound = (res) => problem(res, 404, 'not_found', 'No such object.')
  // A delete moves the secret (every version, the sealed values stay in st.values) into the Trash, like the server.
  const trashSecret = (s, removed) => st.trash.push({ secret: s, deleted_at: iso(), deleted_by: 'operator@example', removed_entries: removed.filter((e) => e.paths?.includes(s.path)).map((e) => ({ list: e.list, entry: e.entry, tier: e.tier, ...(e.profile ? { profile: e.profile } : {}), ...(e.set ? { set: e.set } : {}), policy_version: st.policyVersion + 1 })) })

  function profileMethods(text) {
    const out = new Map()
    const doc = parse(text) ?? {}
    for (const [p, prof] of Object.entries(doc.profiles ?? {}))
      for (const [svc, sv] of Object.entries(prof?.services ?? {}))
        for (const list of ['allow', 'approve'])
          for (const r of sv?.[list] ?? []) for (const m of r.methods ?? []) out.set(`${p}|${svc}|${m}`, true)
    return out
  }
  function diff(text) {
    const cur = profileMethods(st.policy ?? 'version: 1\n')
    const next = profileMethods(text)
    const changes = []
    for (const k of next.keys()) if (!cur.has(k)) { const [p, s, m] = k.split('|'); changes.push({ scope: 'profile', kind: 'grant_added', direction: 'widened', profile: p, service: s, subject: m, summary: `${p} gains ${m} on ${s}` }) }
    for (const k of cur.keys()) if (!next.has(k)) { const [p, s, m] = k.split('|'); changes.push({ scope: 'profile', kind: 'grant_removed', direction: 'narrowed', profile: p, service: s, subject: m, summary: `${p} loses ${m} on ${s}` }) }
    return { version: 0, sha256: crypto.createHash('sha256').update(text).digest('hex'), changes }
  }

  // ---- read-only access views (GET /v1/access/secret, /v1/access/agent/{id}) ----
  // A small fixed rule table that mirrors the shape of internal/api/access.go: tiers, `via`, protected,
  // shared profiles. "approval wins": an ask entry beats an immediate one. `folder/*` covers direct children only.
  const ACCESS_BASE = JSON.stringify({
    'claude-code-builder': { immediate: ['github/*', 'prod/web/*', 'prod/db/*'], ask: ['github/pat-acme', 'prod/cache/*'], agentWritten: ['agent/*'], own: [] },
    'ci-runner': { immediate: ['github/pat-acme'], ask: [], agentWritten: [], own: [] },
    reporting: { immediate: [], ask: [], agentWritten: [], own: [] },
  })
  const ACCESS_PROFILES = JSON.parse(ACCESS_BASE)
  let accessRev = 0 // bumped by every applied change and by POST /__access/bump (a concurrent edit): part of the plan digest
  function resetAccess() {
    for (const k of Object.keys(ACCESS_PROFILES)) delete ACCESS_PROFILES[k]
    Object.assign(ACCESS_PROFILES, JSON.parse(ACCESS_BASE))
    accessRev = 0
  }
  const covers = (entry, path) => (entry.endsWith('/*') ? path.startsWith(entry.slice(0, -1)) && !path.slice(entry.length - 1).includes('/') : entry === path)
  const parentOf = (p) => (p.includes('/') ? p.slice(0, p.lastIndexOf('/')) : '')
  const agentRef = (a) => ({ id: a.id, name: a.name, origin: a.origin ?? 'enrollment', status: a.status })
  const agentsOf = (profile) => st.agents.filter((a) => a.profile === profile && a.status !== 'revoked').map(agentRef)
  const neverReleased = (s) => s.origin !== 'agent' && (s.kind === 'ssh_ca' || s.kind === 'db_admin')
  const isProtected = (path) => Object.values(ACCESS_PROFILES).some((p) => p.ask.some((e) => covers(e, path)))
  const accessRow = (profile, s, override) => {
    const def = override ?? ACCESS_PROFILES[profile]
    if (!def || neverReleased(s)) return null
    const base = { path: s.path, kind: s.kind, origin: s.origin ?? 'operator', protected: isProtected(s.path) }
    const ask = def.ask.find((e) => covers(e, s.path))
    if (ask) return { ...base, class: 'operator', tier: 'ask', via: ask }
    const imm = def.immediate.find((e) => covers(e, s.path))
    if (imm) return { ...base, class: 'operator', tier: 'immediate', via: imm }
    const aw = (s.origin ?? 'operator') === 'agent' && def.agentWritten.find((e) => covers(e, s.path))
    if (aw) return { ...base, class: 'agent_written', via: aw }
    return null
  }
  const countRows = (rows, of) => ({ immediate: rows.filter((r) => r.tier === 'immediate').length, ask: rows.filter((r) => r.tier === 'ask').length, agent_written: rows.filter((r) => r.class === 'agent_written').length, of })
  const accessSecret = (path, scope) => {
    const inScope = scope === 'folder' ? st.secrets.filter((s) => parentOf(s.path) === path) : st.secrets.filter((s) => s.path === path)
    const subfolders = scope === 'folder' ? [...new Set(st.secrets.filter((s) => s.path.startsWith(path + '/') && parentOf(s.path) !== path).map((s) => s.path.slice(path.length + 1).split('/')[0]))].sort() : []
    const profiles = []
    const none = []
    for (const [name] of Object.entries(ACCESS_PROFILES)) {
      const rows = inScope.map((s) => accessRow(name, s)).filter(Boolean)
      if (rows.length === 0) none.push(name)
      else profiles.push({ profile: name, agents: agentsOf(name), counts: countRows(rows, inScope.length), rows })
    }
    return {
      scope, path, policy_version: st.policyVersion, policy_sha256: docSha(),
      protected: scope === 'secret' ? isProtected(path) : inScope.some((s) => isProtected(s.path)),
      secrets: inScope.map((s) => ({ path: s.path, kind: s.kind, origin: s.origin ?? 'operator', usable: s.current_version > 0, protected: isProtected(s.path), never_released: neverReleased(s) })),
      subfolders, profiles, no_access_profiles: none, truncated: false,
    }
  }
  const accessAgent = (a) => {
    const profile = a.profile
    const live = a.status !== 'revoked' && !!ACCESS_PROFILES[profile]
    const rows = live ? st.secrets.map((s) => accessRow(profile, s)).filter(Boolean) : []
    return {
      agent: agentRef(a),
      binding: { origin: a.origin ?? 'enrollment', profile, node_id: a.node_id, node_name: a.node_name, via_acl: (a.origin ?? 'enrollment') !== 'enrollment', can_change_profile: (a.origin ?? 'enrollment') === 'enrollment' },
      policy_version: st.policyVersion, policy_sha256: docSha(), profile_in_policy: !!ACCESS_PROFILES[profile],
      shared_with: agentsOf(profile).filter((x) => x.id !== a.id),
      tiers: { ask: rows.filter((r) => r.tier === 'ask'), immediate: rows.filter((r) => r.tier === 'immediate'), agent_written: rows.filter((r) => r.class === 'agent_written') },
      counts: countRows(rows, st.secrets.length),
      write: live && ACCESS_PROFILES[profile] ? { create_paths: [...(profile === 'claude-code-builder' ? ['agents/builder/**'] : []), ...ACCESS_PROFILES[profile].own.map((n) => `agents/${n.name}/**`), ...(ACCESS_PROFILES[profile].writes ?? []).map((w) => `${w.folder}/**`)], create_activate: 'approve', rotate_paths: [], use_paths: profile === 'claude-code-builder' ? ['agent/*'] : [], from_profiles: [] } : { create_paths: [], rotate_paths: [], use_paths: [], from_profiles: [] },
      services: live && profile === 'claude-code-builder' ? 1 : 0, leases: 0, truncated: false,
    }
  }

  // ---- access change intents (POST /v1/access/changes/preview|apply): mirrors internal/api/access_changes.go ----
  // Same contract: preview is pure; apply re-resolves, refuses a stale digest (409), enforces the acknowledgements.
  const ReachWarn = 10
  const ReachConfirm = 50
  const entryOf = (t) => (t.kind === 'folder' ? `${t.path}/*` : t.path)
  const operatorReach = (profile, def) => new Map(st.secrets.map((s) => accessRow(profile, s, def)).filter((r) => r && r.class === 'operator').map((r) => [r.path, r.tier]))
  const digestOf = (intent) => {
    const { acknowledge: _a, confirm_count: _c, ...rest } = intent
    return crypto.createHash('sha256').update(JSON.stringify([rest, st.policyVersion, accessRev])).digest('hex')
  }
  const badAccess = (status, code, detail) => Object.assign(new Error(detail), { status, code })
  // A refusal that names one input (the real server answers `fields`). `flag` is what the request screen shows for it.
  const badField = (status, field, detail, flag, extra = {}) => Object.assign(new Error(detail), { status, code: status === 409 ? 'conflict' : 'invalid_request', fields: { [field]: detail }, flag, ...extra })
  const sendErr = (res, err) => problem(res, err.status ?? 400, err.code ?? 'invalid_request', err.message, err.fields)
  // Where a profile's agents may write: their own agents/<name>/ rules plus the folders given by write_folder.
  const writeFolders = (p) => [...(p?.own ?? []).map((n) => n.name && `agents/${n.name}`), ...(p?.writes ?? []).map((w) => w.folder)].filter(Boolean)
  function resolveAccess(intent) {
    if (intent.action === 'dedupe') return resolveDedupe(intent)
    if (intent.action === 'same_as') return resolveSameAs(intent)
    let profile = intent.profile
    let own
    let wf
    if (intent.action === 'write_folder') {
      const a = st.agents.find((x) => x.id === intent.agent_id)
      if (!a) throw badAccess(404, 'not_found', 'No such agent.')
      profile = a.profile
      if (intent.tier !== undefined || intent.targets !== undefined) throw badAccess(400, 'invalid_request', 'tier: a write folder takes no tier and no targets')
      const f = intent.folder ?? ''
      if (!/^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*$/.test(f)) throw badField(400, 'folder', 'folder: must be a plain folder path (no wildcard, no leading or trailing slash)')
      if (f.split('/')[0] === 'restricted') throw badField(400, 'folder', 'folder: restricted/ is never written by an agent', 'restricted')
      if (f.split('/').length < 2) throw badField(400, 'folder', 'folder: name a folder inside a project; a whole project cannot be given')
      if (intent.activate !== undefined && !['approve', 'auto'].includes(intent.activate)) throw badField(400, 'activate', 'activate: approve or auto')
      wf = { folder: f, activate: intent.activate === 'auto' ? 'auto' : 'approve' }
      const prof = ACCESS_PROFILES[profile]
      if (!prof) throw badAccess(404, 'not_found', 'profile not found in the active policy')
      const held = st.secrets.filter((s) => s.path.startsWith(`${f}/`) && s.origin !== 'agent')
      if (held.length) throw badField(409, 'folder', `${held.length} secret(s) under ${f}/ were written by an operator or are protected; an agent could replace them. Move them out first`, 'operator_secrets', { count: held.length })
      for (const [name, other] of Object.entries(ACCESS_PROFILES)) {
        if (name !== profile && writeFolders(other).some((o) => o === f || o.startsWith(`${f}/`) || f.startsWith(`${o}/`))) throw badField(409, 'folder', `${f}/ overlaps a folder that profile ${name} writes under`, 'overlaps_profile')
      }
      const mine = prof.writes ?? []
      if (mine.some((w) => w.folder === f && w.activate === wf.activate)) throw badField(409, 'folder', 'no change: the profile already writes here', 'already_granted')
      if (mine.some((w) => w.activate !== wf.activate)) throw badField(409, 'activate', `the profile already writes under other paths with activate=${mine[0].activate}; edit it in the policy editor`, 'activation_conflict')
    } else if (intent.action === 'own_folder') {
      const a = st.agents.find((x) => x.id === intent.agent_id)
      if (!a) throw badAccess(404, 'not_found', 'No such agent.')
      profile = a.profile
      own = { name: a.name, activate: intent.activate === 'auto' ? 'auto' : 'approve' }
    } else if (intent.action !== 'grant' && intent.action !== 'revoke') {
      throw badAccess(400, 'invalid_request', 'This mock handles grant, revoke and own_folder.')
    }
    const cur = ACCESS_PROFILES[profile]
    if (!cur) throw badAccess(404, 'not_found', 'profile not found in the active policy')
    const next = JSON.parse(JSON.stringify(cur))
    const notes = []
    const targets = intent.targets ?? []
    if (wf) next.writes = [...(cur.writes ?? []), wf]
    if (intent.action === 'grant' && !['immediate', 'ask', 'none'].includes(intent.tier)) throw badAccess(400, 'invalid_request', 'tier: choose immediately, ask me each time or no')
    if (wf) {
      // nothing else to resolve: the rules are added above
    } else if (own) {
      if (cur.own.some((n) => n.name === own.name && n.activate === own.activate)) throw badAccess(409, 'conflict', 'no change: the policy already says this')
      next.own = [...cur.own.filter((n) => n.name !== own.name), own]
    } else {
      if (targets.length === 0) throw badAccess(400, 'invalid_request', 'targets: at least one')
      // normalizeIntent's path rules, and resolveAccessChange's refusal of never-released kinds.
      targets.forEach((t, i) => {
        const f = `targets[${i}].path`
        if (!/^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*$/.test(t.path ?? '')) throw badAccess(400, 'invalid_request', `${f}: path must be a secret path or folder (no wildcards, no leading or trailing slash)`)
        if (t.path.split('/')[0] === 'restricted') throw badAccess(400, 'invalid_request', `${f}: restricted/ is never released to an agent and cannot be granted`)
        if (t.path.split('/').length < 2) throw badAccess(400, 'invalid_request', `${f}: name a folder and a secret, or a folder inside a project; a whole project cannot be granted`)
        const m = t.kind === 'secret' ? st.secrets.find((x) => x.path === t.path) : null
        if (m && intent.tier !== 'none' && intent.action === 'grant' && neverReleased(m)) throw badAccess(400, 'invalid_request', `${f}: ${t.path} is an ${m.kind} secret; no policy releases it to an agent`)
      })
      // removeCover: a literal covered by a folder entry replaces that entry with the other children as literals.
      const carvable = st.secrets.filter((x) => x.origin !== 'agent' && !(x.kind === 'ssh_ca' || x.kind === 'db_admin'))
      const removeCover = (list, t, which) => {
        const out = []
        for (const e of list) {
          const exact = t.kind === 'folder' ? e === entryOf(t) || (!e.endsWith('/*') && parentOf(e) === t.path) : e === t.path
          if (exact) continue
          if (t.kind === 'secret' && e.endsWith('/*') && covers(e, t.path)) {
            const folder = e.slice(0, -2)
            const sib = carvable.filter((x) => parentOf(x.path) === folder && x.path !== t.path).map((x) => x.path).sort()
            if (sib.length > 25) throw badAccess(400, 'invalid_request', `targets: removing ${t.path} from ${e} would need ${sib.length} literal entries (the limit is 25); narrow ${e} by hand in the policy editor`)
            for (const q of sib) if (!list.includes(q) && !out.includes(q)) out.push(q)
            notes.push(`Replaced ${e} (${which}) with ${sib.length} literal entries: secrets added to ${folder} later will not be covered.`)
            continue
          }
          out.push(e)
        }
        return out
      }
      const coveredBy = (list, t) => list.some((e) => (t.kind === 'folder' ? e === entryOf(t) : covers(e, t.path)))
      for (const t of targets) {
        const e = entryOf(t)
        if (intent.action === 'revoke' || intent.tier === 'none') {
          next.immediate = removeCover(next.immediate, t, 'immediately')
          next.ask = removeCover(next.ask, t, 'ask each time')
        } else if (intent.tier === 'immediate') {
          next.ask = removeCover(next.ask, t, 'ask each time')
          if (!coveredBy(next.immediate, t)) next.immediate.push(e)
        } else {
          next.immediate = next.immediate.filter((x) => x !== e)
          if (!coveredBy(next.ask, t)) next.ask.push(e)
        }
      }
      if (JSON.stringify(next) === JSON.stringify(cur)) throw badAccess(409, 'conflict', 'no change: the policy already says this')
    }
    const before = operatorReach(profile, cur)
    const after = operatorReach(profile, next)
    const removing = intent.action === 'revoke' || intent.tier === 'none'
    if (removing) {
      const still = targets.flatMap((t) => st.secrets.filter((s) => (t.kind === 'folder' ? parentOf(s.path) === t.path : s.path === t.path) && after.has(s.path)).map((s) => s.path))
      if (still.length) throw badAccess(409, 'conflict', `the planned policy would still let ${profile} obtain ${still.length} of the secrets to remove (${still.slice(0, 3).join(', ')}); that rule is not one this change edits, so narrow it in the policy editor; nothing was changed`)
    }
    const newly = [...after].filter(([p]) => !before.has(p)).map(([path, tier]) => ({ path, class: 'operator', tier }))
    const gone = [...before].filter(([p]) => !after.has(p)).map(([path, tier]) => ({ path, class: 'operator', tier }))
    const changed = [...after].filter(([p, t]) => before.has(p) && before.get(p) !== t).map(([path, to]) => ({ path, from: before.get(path), to }))
    const widened = (c) => c.from === 'ask' && c.to === 'immediate'
    const protImm = newly.some((r) => r.tier === 'immediate' && isProtected(r.path)) || changed.some((c) => widened(c) && isProtected(c.path))
    const agents = agentsOf(profile)
    const flags = []
    if (protImm) flags.push('protected_immediate')
    if (newly.length >= ReachConfirm) flags.push('wide_reach')
    if (agents.length > 1) flags.push('shared_profile')
    if (!own && !wf && !removing && targets.some((t) => !st.secrets.some((s) => (t.kind === 'folder' ? parentOf(s.path) === t.path : s.path === t.path)))) flags.push('grants_missing_path')
    if ((own ?? wf)?.activate === 'auto') flags.push('auto_activate')
    const at = targets.map(entryOf).join(', ')
    if (wf) notes.push(`${agents.map((a) => a.name).sort().join(', ')} can create, rotate and use secrets under ${wf.folder}/**. The rules belong to profile ${profile}, so every agent that uses it gets this folder.`)
    const diff_text = wf
      ? `+ ${profile} may now create, rotate and use secrets under: ${wf.folder}/**\n  new secrets go live ${wf.activate === 'auto' ? 'at once' : 'after you approve them'}\n`
      : own
      ? `+ ${profile} may now create, rotate and use secrets under: agents/${own.name}/**\n  new secrets go live ${own.activate === 'auto' ? 'at once' : 'after you approve them'}\n`
      : removing
        ? `- ${profile} may no longer use operator-imported secrets at: ${at}\n`
        : intent.tier === 'ask' ? `+ ${profile} may now request approved injection of operator-imported secrets at: ${at}\n` : `+ ${profile} may now inject operator-imported secrets at: ${at}\n`
    const direction = removing ? 'narrowed' : 'widened'
    const plan = {
      plan_digest: digestOf(intent), policy_version: st.policyVersion, policy_sha256: docSha(), action: intent.action, profile,
      diff: [{ scope: 'profile', kind: own || wf ? 'secret_write_added' : 'secret_use_changed', direction, profile, subject: wf ? `${wf.folder}/**` : own ? `agents/${own.name}/**` : at, summary: diff_text.trim() }],
      diff_text,
      reach: { newly_usable: newly, no_longer_usable: gone, tier_changed: changed, total_newly_usable: newly.length, truncated: false, warn: newly.length >= ReachWarn },
      affects: { profiles: [profile], agents, can_split: agents.length > 1 && agents.some((a) => a.origin === 'enrollment') },
      flags, confirm_required: protImm || newly.length >= ReachConfirm, notes,
    }
    return { plan, next }
  }
  function enforceAccessAck(intent, plan) {
    for (const f of intent.acknowledge ?? []) if (!plan.flags.includes(f)) throw badAccess(400, 'invalid_request', `acknowledge: flag ${f} is not raised by this plan`)
    for (const f of ['protected_immediate', 'wide_reach']) if (plan.flags.includes(f) && !(intent.acknowledge ?? []).includes(f)) throw badAccess(400, 'invalid_request', `acknowledge: this change needs your acknowledgement of ${f}`)
    if (plan.flags.includes('wide_reach') && intent.confirm_count !== plan.reach.total_newly_usable) throw badAccess(400, 'invalid_request', `confirm_count: type the number of secrets that become usable (${plan.reach.total_newly_usable}) to confirm`)
  }


  // ---- same_as and dedupe (policy UX C8): mirrors internal/api/access_sameas.go ----
  // dedupe works on the stored document (secret_sets, use.sets) and asserts that no agent's access changes;
  // same_as works on the mock's access rule table, with share and copy both adding Z's entries (copy: narrower tier wins).
  const setNameOk = (s) => typeof s === 'string' && NAME_RE.test(s)
  const useOf = (p) => ({ imm: p?.secrets?.use?.operator_paths ?? [], ask: p?.secrets?.use?.approve_operator_paths ?? [] })
  function resolveDedupe(intent) {
    const names = intent.profiles ?? []
    if (names.length < 2 || names.length > 10 || new Set(names).size !== names.length) throw badAccess(400, 'invalid_request', 'profiles: name between 2 and 10 different profiles')
    if (!setNameOk(intent.set_name)) throw badAccess(400, 'invalid_request', 'set_name: set_name must be a name (lowercase letters, digits, - and _)')
    const doc = loadDoc()
    if (doc.secret_sets?.[intent.set_name]) throw badAccess(400, 'invalid_request', `set_name: a secret set named ${intent.set_name} already exists; choose another name`)
    for (const n of names) if (!doc.profiles[n]) throw badAccess(400, 'invalid_request', `profiles: profile ${n} is not in the active policy`)
    const uses = names.map((n) => useOf(doc.profiles[n]))
    const commonImm = uses[0].imm.filter((e) => uses.every((u) => u.imm.includes(e)))
    const commonAsk = uses[0].ask.filter((e) => uses.every((u) => u.ask.includes(e)))
    if (commonImm.length + commonAsk.length === 0) throw badAccess(400, 'invalid_request', 'profiles: these profiles share no secret entries, so there is nothing to put in a shared list')
    const next = JSON.parse(JSON.stringify(doc))
    next.secret_sets = { ...(doc.secret_sets ?? {}), [intent.set_name]: { ...(commonImm.length ? { operator_paths: commonImm } : {}), ...(commonAsk.length ? { approve_operator_paths: commonAsk } : {}) } }
    for (const n of names) {
      const use = (next.profiles[n].secrets ??= {}).use ??= {}
      for (const [k, gone] of [['operator_paths', commonImm], ['approve_operator_paths', commonAsk]]) {
        const rest = (use[k] ?? []).filter((e) => !gone.includes(e))
        if (rest.length) use[k] = rest
        else delete use[k]
      }
      use.sets = [...(use.sets ?? []), intent.set_name]
    }
    const agents = names.flatMap((n) => agentsOf(n))
    const list = (l) => (l.length === 0 ? 'none' : l.length > 8 ? `${l.slice(0, 8).join(', ')}, and ${l.length - 8} more` : l.join(', '))
    const notes = [
      `${commonImm.length + commonAsk.length} entries move into the shared list ${intent.set_name} (${commonImm.length} immediate, ${commonAsk.length} ask first); each profile keeps its own other entries.`,
      `Immediately: ${list(commonImm)}. Ask first: ${list(commonAsk)}.`,
      `Later edits to ${intent.set_name} change every profile that uses it (${names.join(', ')}).`,
    ]
    const plan = {
      plan_digest: digestOf(intent), policy_version: st.policyVersion, policy_sha256: docSha(), action: 'dedupe', profile: names[0],
      diff: [], diff_text: '',
      reach: { newly_usable: [], no_longer_usable: [], tier_changed: [], total_newly_usable: 0, truncated: false, warn: false },
      affects: { profiles: names, agents, can_split: false }, flags: [], confirm_required: false, notes, no_access_change: true,
    }
    return { plan, commit: () => { st.policy = docText(next) } }
  }
  function resolveSameAs(intent) {
    const a = st.agents.find((x) => x.id === intent.agent_id)
    if (!a) throw badAccess(404, 'not_found', 'No such agent.')
    const x = a.profile
    const z = intent.source_profile
    if (!['share', 'copy'].includes(intent.mode)) throw badAccess(400, 'invalid_request', 'mode: mode must be share or copy')
    if (!ACCESS_PROFILES[z]) throw badAccess(400, 'invalid_request', `source_profile: profile ${z} is not in the active policy`)
    if (x === z) throw badAccess(400, 'invalid_request', `source_profile: the agent already uses profile ${z}`)
    const cur = ACCESS_PROFILES[x]
    const src = ACCESS_PROFILES[z]
    if (src.immediate.length + src.ask.length === 0) throw badAccess(400, 'invalid_request', `source_profile: profile ${z} has no secret list to share`)
    const next = JSON.parse(JSON.stringify(cur))
    const notes = []
    for (const e of src.ask) {
      if (cur.ask.includes(e)) continue
      if (cur.immediate.includes(e)) notes.push(`${e}: both profiles list it; the narrower tier (ask first) wins.`)
      next.immediate = next.immediate.filter((v) => v !== e)
      next.ask.push(e)
    }
    for (const e of src.immediate) {
      if (src.ask.includes(e) || cur.immediate.includes(e) || next.immediate.includes(e)) continue
      if (cur.ask.includes(e)) { notes.push(`${e}: both profiles list it; the narrower tier (ask first) wins.`); continue }
      next.immediate.push(e)
    }
    if (JSON.stringify(next) === JSON.stringify(cur)) throw badAccess(409, 'conflict', `no change: profile ${x} already has everything ${z} has`)
    if (intent.mode === 'share') notes.push(`Profile ${z} keeps its list in the secret set ${intent.set_name || `${z}-secrets`}; no agent of ${z} gains or loses anything.`, `Profile ${x} follows ${intent.set_name || `${z}-secrets`}: later edits to the list change every profile that uses it (${[x, z].sort().join(', ')}).`)
    else for (const [k, label] of [['services', 'service'], ['leases', 'lease']]) if ((intent.include ?? []).includes(k)) notes.push(`${label}s copied.`)
    const before = operatorReach(x, cur)
    const after = operatorReach(x, next)
    const newly = [...after].filter(([p]) => !before.has(p)).map(([path, tier]) => ({ path, class: 'operator', tier }))
    const changed = [...after].filter(([p, t]) => before.has(p) && before.get(p) !== t).map(([path, to]) => ({ path, from: before.get(path), to }))
    const agents = agentsOf(x)
    const protImm = newly.some((r) => r.tier === 'immediate' && isProtected(r.path))
    const flags = []
    if (protImm) flags.push('protected_immediate')
    if (newly.length >= ReachConfirm) flags.push('wide_reach')
    if (agents.length > 1) flags.push('shared_profile')
    const diff_text = intent.mode === 'share' ? `+ ${x} now uses the secret list of ${z}\n` : `+ ${x} may now use the secrets that ${z} can use\n`
    const plan = {
      plan_digest: digestOf(intent), policy_version: st.policyVersion, policy_sha256: docSha(), action: 'same_as', profile: x,
      diff: [{ scope: 'profile', kind: 'secret_use_changed', direction: 'widened', profile: x, subject: 'use', summary: diff_text.trim() }], diff_text,
      reach: { newly_usable: newly, no_longer_usable: [], tier_changed: changed, total_newly_usable: newly.length, truncated: false, warn: newly.length >= ReachWarn },
      affects: { profiles: intent.mode === 'share' ? [x, z] : [x], agents, can_split: false },
      flags, confirm_required: protImm || newly.length >= ReachConfirm, notes,
      // Only a pure refactor (share that extracts or reuses a list) may claim "no change". A copy always edits the
      // profile (literals, leases, write rules, entries that match no secret yet), so its diff is never empty.
      no_access_change: intent.mode === 'share' && newly.length === 0 && changed.length === 0,
    }
    return { plan, commit: () => { ACCESS_PROFILES[x] = next } }
  }
  // ---- structured policy API (/v1/policy/profiles, /services, /link-targets) ----
  // Same contract as internal/api/policy_crud.go: edit one named entry of the stored document, validate the
  // whole document, answer field errors keyed by dotted path relative to the submitted object.
  const NAME_RE = /^[a-z0-9][a-z0-9_-]{0,62}$/
  const docSha = () => (st.policy ? crypto.createHash('sha256').update(st.policy).digest('hex') : '')
  // The policy side of a delete, as the server plans it: literal entries that name a deleted path go with it; a
  // wildcard entry that now covers no secret is offered and removed only when ticked.
  const DELETE_LISTS = [['use', 'operator_paths', 'use.operator_paths', 'immediate'], ['use', 'approve_operator_paths', 'use.approve_operator_paths', 'approve'], ['use', 'paths', 'use.paths', 'immediate'], ['rotate', 'paths', 'rotate.paths', 'approve'], ['create', 'paths', 'create.paths', 'approve']]
  const globRe = (g) => new RegExp('^' + g.split('*').map((p) => p.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('[^/]*') + '$')
  function planDeletePolicy(paths, keepCreate, clearEmpty) {
    if (!st.policy) return null
    const doc = parse(st.policy)
    const removed = []
    const empty = []
    const cleared = []
    const rest = st.secrets.map((s) => s.path).filter((p) => !paths.includes(p))
    for (const [pn, spec] of Object.entries(doc.profiles ?? {})) {
      for (const [blk, key, list, tier] of DELETE_LISTS) {
        if (list === 'create.paths' && keepCreate) continue
        const arr = spec.secrets?.[blk]?.[key]
        if (!Array.isArray(arr)) continue
        const left = arr.filter((e) => {
          if (!e.includes('*')) {
            if (!paths.includes(e)) return true
            removed.push({ list, entry: e, tier: blk === 'use' ? tier : (spec.secrets[blk].activate ?? 'approve'), profile: pn, paths: [e] })
            return false
          }
          const re = globRe(e)
          const was = paths.filter((p) => re.test(p))
          if (!was.length || rest.some((p) => re.test(p))) return true
          const selected = clearEmpty.some((r) => r.list === list && r.entry === e && r.profile === pn)
          empty.push({ list, entry: e, tier, profile: pn, paths: was, ...(selected ? { selected: true } : {}) })
          return !selected
        })
        spec.secrets[blk][key] = left
        if (!left.length && (blk === 'create' || blk === 'rotate') && arr.length && spec.secrets[blk].activate) {
          delete spec.secrets[blk].activate
          cleared.push(`profile ${pn} ${blk}`)
        }
      }
    }
    return { doc, removed, empty, cleared }
  }
  const loadDoc = () => {
    const d = st.policy ? parse(st.policy) : {}
    return { version: d.version ?? 1, profiles: d.profiles ?? {}, services: d.services ?? {}, ...(d.secret_sets ? { secret_sets: d.secret_sets } : {}) }
  }
  const docText = (d) => stringify({ version: d.version, profiles: d.profiles, services: d.services, ...(d.secret_sets ? { secret_sets: d.secret_sets } : {}) })
  const secretExists = (path) => st.secrets.some((s) => s.path === path)
  const profileDeps = (name) => st.agents.filter((a) => a.profile === name && a.status !== 'revoked').map((a) => ({ kind: 'agent', id: a.id, name: a.name }))
  const profileRes = (doc, name) => {
    const p = doc.profiles[name]
    const links = [
      ...(p.tailnet?.tags ?? []).map((t) => ({ field: 'tailnet.tags', kind: 'tag', name: t, exists: true })),
      ...Object.keys(p.services ?? {}).map((s) => ({ field: `services.${s}`, kind: 'service', id: s, name: s, exists: !!doc.services[s] })),
      ...Object.entries(p.leases ?? {}).filter(([, l]) => l.secret).map(([n, l]) => ({ field: `leases.${n}.secret`, kind: 'secret', name: l.secret, exists: secretExists(l.secret) })),
    ]
    const leases = p.leases ? { leases: Object.fromEntries(Object.entries(p.leases).map(([n, l]) => [n, { name: n, ...l }])) } : {}
    return { id: `prf_${name}`, name, ...p, ...leases, enrollment: p.enrollment ?? 'approve', services: p.services ?? {}, links, dependents: profileDeps(name) }
  }
  const serviceRes = (doc, name) => {
    const s = doc.services[name]
    const dependents = Object.entries(doc.profiles).filter(([, p]) => p.services?.[name]).map(([pn]) => ({ kind: 'profile', id: pn, name: pn }))
    return { name, ...s, links: [{ field: 'secret', kind: 'secret', name: s.secret, exists: secretExists(s.secret) }], dependents }
  }
  const rel = (loc, prefix) => {
    const parts = loc.replace(/^#\/?/, '').split('/').filter(Boolean).map(decodeURIComponent)
    const mine = prefix ? parts.slice(prefix.length) : parts
    return mine.reduce((acc, p) => (/^\d+$/.test(p) ? `${acc}[${p}]` : acc ? `${acc}.${p}` : p), '') || '_'
  }
  function checkDoc(doc, prefix) {
    const fields = {}
    const name = prefix?.[1]
    if (name !== undefined && !NAME_RE.test(name)) fields.name = 'invalid name: lower-case letters, digits, - and _'
    const r = validator.validate({ version: doc.version, profiles: doc.profiles, services: doc.services, ...(doc.secret_sets ? { secret_sets: doc.secret_sets } : {}) })
    if (!r.valid)
      for (const e of r.errors.filter((x) => !/^(\$ref|anyOf|allOf|oneOf|if|then|else)$/.test(x.keyword))) {
        const parts = e.instanceLocation.replace(/^#\/?/, '').split('/').filter(Boolean)
        if (prefix && !prefix.every((p, i) => parts[i] === p)) continue
        const k = rel(e.instanceLocation, prefix)
        if (!(k in fields)) fields[k] = e.error
      }
    if (prefix?.[0] === 'profiles' && doc.profiles[name]) {
      const p = doc.profiles[name]
      for (const svc of Object.keys(p.services ?? {})) if (!doc.services[svc]) fields[`services.${svc}`] = `service "${svc}" is not defined under services`
      if (p.enrollment === 'auto' && !p.key_ttl) fields.key_ttl = 'enrollment: auto requires a positive key_ttl'
    }
    return fields
  }
  const invalid = (res, fields) =>
    send(res, 400, { type: 'https://tailvault/errors/invalid_request', title: 'invalid_request', status: 400, code: 'invalid_request', retryable: false, detail: 'The submitted object is invalid.', fields })
  async function structured(req, res, url, seg) {
    const kind = seg[3] // profiles | services | link-targets
    const name = seg[4] ? decodeURIComponent(seg[4]) : undefined
    const doc = loadDoc()
    if (kind === 'link-targets') {
      if (req.method !== 'GET') return notFound(res)
      const tags = new Map()
      for (const p of Object.values(doc.profiles)) for (const t of p.tailnet?.tags ?? []) tags.set(t, 'policy')
      for (const a of st.agents) for (const t of a.tags ?? []) if (!tags.has(t)) tags.set(t, 'agent')
      return send(res, 200, {
        profiles: Object.keys(doc.profiles).map((n) => ({ id: `prf_${n}`, name: n })),
        services: Object.entries(doc.services).map(([n, s]) => ({ id: n, name: n, upstream: s.upstream, label: `${n} (${s.upstream})` })),
        secrets: st.secrets.map((s) => ({ id: s.id, path: s.path, kind: s.kind, active: s.current_version > 0, label: s.path })),
        tags: [...tags].map(([tag, source]) => ({ tag, source })),
        enums: { methods: ['DELETE', 'GET', 'HEAD', 'OPTIONS', 'PATCH', 'POST', 'PUT'], enrollment: ['approve', 'auto'], lease_modes: ['dynamic', 'ssh_cert', 'static'], activate: ['auto', 'approve'], secret_kinds: ['api_key', 'password', 'db_admin', 'ssh_ca', 'generic'] },
        network: { vault_tag: process.env.TAILVAULT_TAG_SERVER || 'tag:tailvault', cap_agent: (process.env.TAILVAULT_CAP_PREFIX || 'tailvault.local/cap') + '/agent', port: 8443, broker_port: 8080 },
      })
    }
    if (kind !== 'profiles' && kind !== 'services') return notFound(res)
    const map = doc[kind]
    const resource = kind === 'profiles' ? profileRes : serviceRes
    if (req.method === 'GET') {
      res.setHeader?.('ETag', `"${docSha()}"`)
      if (!name) return send(res, 200, { version: st.policyVersion, sha256: docSha(), [kind]: Object.keys(map).sort().map((n) => resource(doc, n)), ...(kind === 'profiles' && doc.secret_sets ? { secret_sets: doc.secret_sets } : {}) })
      return map[name] ? send(res, 200, resource(doc, name)) : problem(res, 404, 'not_found', `${kind === 'profiles' ? 'profile' : 'service'} not found`)
    }
    const dry = url.searchParams.get('dry_run') === 'true'
    if (!dry && !needStepUp(req, res)) return
    const im = req.headers['if-match']
    const inm = req.headers['if-none-match']
    if (!dry && !im && inm !== '*') return problem(res, 428, 'precondition_required', 'policy writes need a precondition: send the ETag of GET /v1/policy as If-Match')
    if (im && im.replace(/^W\//, '').replaceAll('"', '') !== docSha()) return problem(res, 409, 'conflict', 'policy changed since it was read; reload and retry')
    if (inm === '*' && st.policy) return problem(res, 409, 'conflict', 'a policy already exists; reload and retry')
    const body = req.method === 'DELETE' ? {} : await readJSON(req)
    const target = req.method === 'POST' ? String(body.name ?? '') : name
    const noun = kind === 'profiles' ? 'profile' : 'service'
    const next = structuredClone(doc)
    if (req.method === 'POST' && next[kind][target]) return problem(res, 409, 'conflict', `${noun} ${target} already exists`)
    if ((req.method === 'PUT' || req.method === 'DELETE') && !next[kind][target]) return problem(res, 404, 'not_found', `${noun} not found`)
    if (req.method === 'PUT' && body.name && body.name !== target) return invalid(res, { name: 'name must match the path; renaming is delete + create' })
    if (req.method === 'DELETE') {
      if (kind === 'profiles') {
        const deps = profileDeps(target)
        if (deps.length && url.searchParams.get('force') !== 'true')
          return send(res, 409, { type: 'https://tailvault/errors/conflict', title: 'conflict', status: 409, code: 'conflict', retryable: false, detail: `profile "${target}" still has ${deps.length} enrolled agent(s); revoke them or retry with force=true`, dependents: deps, fields: { _: 'enrolled agents depend on this profile' } })
      } else {
        const deps = serviceRes(doc, target).dependents
        if (deps.length) return send(res, 409, { type: 'https://tailvault/errors/conflict', title: 'conflict', status: 409, code: 'conflict', retryable: false, detail: `service "${target}" is still granted by ${deps.length} profile(s)`, dependents: deps, fields: { _: 'profiles still grant this service' } })
      }
      delete next[kind][target]
      if (!Object.keys(next.profiles).length && !Object.keys(next.services).length)
        return send(res, 400, { type: 'https://tailvault/errors/invalid_request', title: 'invalid_request', status: 400, code: 'invalid_request', retryable: false, detail: 'validation failed', fields: { _: 'policy defines no profiles and no services' } })
      // Deleting a service leaves profiles that still grant it dangling; the real validator rejects that too.
      const dangling = Object.entries(next.profiles).filter(([, p]) => Object.keys(p.services ?? {}).some((s) => !next.services[s]))
      if (dangling.length) return send(res, 400, { type: 'https://tailvault/errors/invalid_request', title: 'invalid_request', status: 400, code: 'invalid_request', retryable: false, detail: 'validation failed', fields: { _: `profile "${dangling[0][0]}" grants undefined service` } })
    } else {
      const { name: _n, id: _i, links: _l, dependents: _d, ...spec } = body
      next[kind][target] = spec
      const fields = target ? checkDoc(next, [kind, target]) : { name: 'name is required' }
      if (Object.keys(fields).length) return invalid(res, fields)
    }
    const text = docText(next)
    const d = diff(text)
    if (dry) return send(res, 200, { apply: { ...d, dry_run: true } })
    st.policy = text
    st.policyVersion++
    audit({ action: `policy.${noun}.${req.method === 'DELETE' ? 'delete' : 'apply'}`, target: `${noun} ${target}` })
    const apply = { ...d, version: st.policyVersion }
    if (req.method === 'DELETE') return send(res, 200, { deleted: target, apply })
    const after = loadDoc()
    return send(res, 200, { [noun]: resource(after, target), apply })
  }

  // ---- one-request agent enrollment (/v1/enrollments*) ----
  // A rough model of internal/enrollment: the plan is computed from the current policy, its digest covers the
  // options and the policy version, and approval recomputes it and answers 409 when anything moved.
  const ENROLL_TAG = 'tag:tailvault-agent'
  const ENROLL_TEMPLATES = ['builder-namespace-only', 'hermes-like', 'ci']
  const planFail = (code, status, detail) => Object.assign(new Error(detail), { code, status })
  const specOf = (template, services) => {
    const rules = { allow: [{ methods: template === 'ci' ? ['GET', 'POST'] : ['GET', 'POST', 'PUT', 'PATCH'], paths: ['/**'] }] }
    if (template === 'hermes-like') rules.approve = [{ methods: ['DELETE'], paths: ['/**'] }]
    return { enrollment: 'approve', tailnet: { tags: [ENROLL_TAG] }, ...(template === 'builder-namespace-only' || !services.length ? {} : { services: Object.fromEntries(services.map((s) => [s, rules])) }) }
  }
  const lines = (spec, ns) => [
    ...(ns ? [`Create, rotate and use secrets under ${ns}/**`] : []),
    ...Object.entries(spec.services ?? {}).map(([s, r]) => {
      const ms = [...new Set((r.allow ?? []).flatMap((x) => x.methods ?? []))]
      const ap = [...new Set((r.approve ?? []).flatMap((x) => x.methods ?? []))]
      return `${s}: ${ms.join('/')} allowed${ap.length ? `; ${ap.join('/')} needs approval` : ''}`
    }),
    'No leases, no reveal, no auto-enrollment',
  ]
  function enrollPlan(e, o) {
    const doc = loadDoc()
    const acc = o.override ?? e.access
    const name = e.declared.name
    const widens = o.override ? ['operator_override'] : []
    const exclude = [...(o.exclude ?? [])].sort()
    let mode, profile, action, spec, ns
    if (acc.kind === 'template') {
      if (!ENROLL_TEMPLATES.includes(acc.name)) throw planFail('profile_unknown', 400, `unknown template ${acc.name}`)
      const all = Object.keys(doc.services)
      const svcs = (acc.params?.services?.length ? acc.params.services : acc.name === 'ci' ? [] : all).filter((s) => !exclude.includes(s))
      for (const s of acc.params?.services ?? []) if (!doc.services[s]) throw planFail('profile_unknown', 400, `service ${s} is not defined`)
      if (acc.name === 'ci' && !(acc.params?.services?.length)) throw planFail('invalid_request', 400, 'template ci needs params.services')
      ns = acc.params?.namespace ?? `agents/${name}`
      profile = `${acc.name}-${name}`
      if (doc.profiles[profile]) throw planFail('conflict', 409, `profile ${profile} already exists; pick another name`)
      action = 'create_profile'
      spec = specOf(acc.name, svcs)
      widens.push('new_profile', ...(svcs.length ? ['new_service_reachable'] : []), 'secret_writes', ...(acc.name === 'ci' ? [] : svcs.length ? ['write_methods'] : []))
    } else {
      const src = doc.profiles[acc.name]
      if (!src) throw planFail('profile_unknown', 400, `profile ${acc.name} does not exist`)
      mode = acc.kind === 'same_as' ? (o.mode ?? 'attach') : undefined
      if (o.mode && acc.kind !== 'same_as') throw planFail('invalid_request', 400, 'mode applies only to same_as')
      if (mode === 'copy') {
        profile = `${acc.name}--${name}`
        if (doc.profiles[profile]) throw planFail('conflict', 409, `profile ${profile} already exists; pick another name`)
        action = 'create_profile'
        spec = structuredClone(src)
        spec.enrollment = 'approve'
        spec.tailnet = { tags: [ENROLL_TAG] }
        for (const s of exclude) delete spec.services?.[s]
        widens.push('new_profile')
      } else {
        if (exclude.length) throw planFail('invalid_request', 400, 'exclude_services only applies when approval creates a profile')
        profile = acc.name
        action = 'attach_profile'
        spec = src
        const others = st.agents.filter((a) => a.profile === profile && a.status !== 'revoked').map((a) => a.name)
        if (others.length) widens.push('shared_profile')
        if (src.tailnet?.tags?.length && !src.tailnet.tags.includes(ENROLL_TAG)) widens.push('pin_bypass')
      }
    }
    const shared = action === 'attach_profile' ? st.agents.filter((a) => a.profile === profile && a.status !== 'revoked').map((a) => a.name) : []
    const diffRows = []
    if (action === 'create_profile') {
      const base = acc.kind === 'same_as' ? doc.profiles[acc.name] : undefined
      for (const [s, r] of Object.entries(spec.services ?? {}))
        if (!base?.services?.[s]) diffRows.push({ scope: 'profile', kind: 'grant_added', direction: 'widened', profile, service: s, summary: `${profile} gains ${[...new Set((r.allow ?? []).flatMap((x) => x.methods ?? []))].join('/')} on ${s}` })
      for (const s of exclude) if (base?.services?.[s]) diffRows.push({ scope: 'profile', kind: 'grant_removed', direction: 'narrowed', profile, service: s, summary: `${s} is left out of the copy` })
      if (base) diffRows.push({ scope: 'profile', kind: 'field_changed', direction: 'changed', profile, summary: `enrollment: approve and tailnet.tags: [${ENROLL_TAG}] are set on the copy` })
    }
    const sha = docSha()
    const out = {
      policy_version: st.policyVersion, policy_sha256: sha,
      ...(mode ? { mode } : {}), ...(exclude.length ? { exclude_services: exclude } : {}), ...(o.override ? { access_override: o.override } : {}),
      effective_access: acc, profile, action, ...(acc.kind === 'template' ? { template_version: `${acc.name}@1` } : {}),
      summary: lines(spec, ns), widens, diff: diffRows, ...(shared.length ? { shared_with: shared } : {}),
    }
    out.plan_digest = crypto.createHash('sha256').update(JSON.stringify({ id: e.id, ...out, spec })).digest('hex')
    return { plan: out, spec }
  }
  const optsOf = (q) => {
    const o = {}
    if (q.get('mode')) o.mode = q.get('mode')
    if (q.getAll('exclude').length) o.exclude = q.getAll('exclude')
    if (q.get('access_kind')) {
      o.override = { kind: q.get('access_kind'), name: q.get('access_name') ?? '' }
      for (const kv of q.getAll('param')) {
        const i = kv.indexOf(':')
        const [k, v] = [kv.slice(0, i), kv.slice(i + 1)]
        o.override.params ??= {}
        if (k === 'namespace') o.override.params.namespace = v
        else (o.override.params[k] ??= []).push(v)
      }
    }
    return o
  }
  const enrollView = (e) => {
    const { _opts, ...v } = e
    if (e.status === 'pending' && Date.now() > new Date(e.expires_at).getTime()) v.status = 'expired'
    if (v.status !== 'pending') return v
    try { v.plan = enrollPlan(e, {}).plan } catch (err) { v.plan_error = err.message }
    return v
  }

  return async function admin(req, res, url) {
    const key = `${req.method} ${url.pathname}`
    const seg = url.pathname.split('/')
    if (key === 'POST /__seed') { resetAccess(); seed(); return send(res, 204) }
    if (key === 'POST /__seed/trash') {
      // github/pat-staging is already in the Trash (deleted at once), so a test can start from there.
      const s = st.secrets.find((x) => x.path === 'github/pat-staging')
      if (s) { st.secrets = st.secrets.filter((x) => x !== s); trashSecret(s, []) }
      return send(res, 204)
    }
    if (key === 'POST /__seed/trash-entry') {
      // github/pat-staging is in the Trash with a use entry that went with it (profile claude-code-builder) and one whose profile is gone.
      const s = st.secrets.find((x) => x.path === 'github/pat-staging')
      if (s) { st.secrets = st.secrets.filter((x) => x !== s); trashSecret(s, []) }
      const t = st.trash.find((x) => x.secret.path === 'github/pat-staging')
      if (t) t.removed_entries = [
        { list: 'use.operator_paths', entry: 'github/pat-staging', tier: 'immediate', profile: 'claude-code-builder', policy_version: st.policyVersion + 1 },
        { list: 'use.operator_paths', entry: 'github/pat-staging', tier: 'immediate', profile: 'retired-profile', policy_version: st.policyVersion + 1 },
      ]
      return send(res, 204)
    }
    if (key === 'POST /__seed/c8') { seedC8(); return send(res, 204) }
    if (key === 'POST /__seed/delete-policy') {
      // Literal entries for github/pat-staging in use and rotate: deleting it takes them along.
      const d = parse(st.policy)
      const spec = d.profiles['claude-code-builder']
      spec.secrets = { use: { operator_paths: ['github/pat-staging', 'github/pat-acme'] }, rotate: { paths: ['github/pat-staging'], activate: 'auto' } }
      st.policy = stringify(d)
      return send(res, 204)
    }
    if (key === 'POST /__access/bump') { st.policyVersion++; accessRev++; return send(res, 204) } // a concurrent policy edit, for the stale-preview test
    if (key === 'POST /__request') {
      // test hook: an agent files an access request right now ({id, agent_id, paths:[{path}|{folder}], reason})
      const b = await readJSON(req)
      st.accessRequests.push({ id: b.id, status: 'pending', agent_id: b.agent_id ?? 'ag_active', paths: b.paths ?? [], ...(b.write_folder ? { write_folder: b.write_folder } : {}), reason: b.reason, created_at: iso(), expires_at: iso(15 * 60_000) })
      return send(res, 204)
    }
    if (key === 'POST /__seed/large-secrets') {
      // opt-in fixture for the grouped secrets list: 3 levels, one folder that is also a secret, 6 ungrouped. Deterministic.
      const add = (path, i) => {
        const s = { id: `sec_lg_${st.secrets.length}`, path, kind: 'api_key', origin: 'operator', created_by: 'operator@example', current_version: 1, created_at: iso(-(1000 + i) * 3_600_000), metadata: {}, versions: [] }
        st.secrets.push(s)
        st.values.set(s.id, `large-${i}`)
        addVersion(s, { version: 1, status: 'active', created_by: 'operator@example', created_at: s.created_at, fingerprint: fp(`large-${i}`) })
      }
      let i = 0
      for (const env of ['prod', 'staging', 'dev']) for (const svc of ['web', 'db', 'cache', 'queue']) for (let k = 0; k < 24; k++) add(`${env}/${svc}/key-${k}`, i++)
      for (let k = 0; k < 6; k++) add(`aws/key-${k}`, i++)
      add('aws', i++)
      for (let k = 0; k < 6; k++) add(`loose-${k}`, i++)
      return send(res, 204)
    }
    if (key === 'POST /__approval') {
      // test hook: an agent files a new approval request right now
      const b = await readJSON(req)
      st.approvals.push({ id: b.id, agent_id: 'ag_active', node_id: 'n1', kind: 'http', action: { kind: 'http', service: 'github', method: b.method ?? 'DELETE', path: b.path }, rule_id: 'claude-code-builder/github/approve[0]', reason: b.reason ?? '', status: 'pending', scope: { mode: '' }, created_at: iso(), expires_at: iso(600_000) })
      return send(res, 204)
    }
    if (key === 'POST /__stored_service') {
      // test hook: a legacy stored service (as PUT /v1/services wrote before the console stopped creating them)
      const b = await readJSON(req)
      st.services.push({ name: b.name, base_url: `http://localhost/b/${b.name}`, allowed: [], needs_approval: [], secret: b.secret ?? 'github/pat-acme' })
      return send(res, 204)
    }
    if (key === 'POST /__agent_secret') {
      // test hook: an agent wrote a new secret (pending activation) and its activation approval is waiting
      const s = { id: 'sec_agent_pending', path: 'agent/stripe-key', kind: 'api_key', origin: 'agent', created_by: 'ag_active', current_version: 0, created_at: iso(-60_000), metadata: {}, versions: [] }
      st.secrets.push(s)
      st.values.set(s.id, 'agent-pending-secret-value')
      addVersion(s, { version: 1, status: 'pending_activation', created_by: 'ag_active', created_at: iso(-60_000), fingerprint: fp('agent-pending-secret-value'), approval_id: 'ap_sec_pending' })
      st.approvals.push({
        id: 'ap_sec_pending', agent_id: 'ag_active', node_id: 'n1', kind: 'secret',
        action: { kind: 'secret', secret_op: 'create', secret_path: s.path, secret_version: 1, fingerprint: s.versions[0].fingerprint, body_preview: `value masked · fingerprint ${s.versions[0].fingerprint}` },
        reason: 'Need a Stripe key for the billing integration', status: 'pending', scope: { mode: '' }, created_at: iso(-30_000), expires_at: iso(600_000),
      })
      return send(res, 204)
    }
    if (key === 'POST /__audit_fill') {
      const { n } = await readJSON(req)
      for (let i = 0; i < n; i++) audit({ actor_type: 'agent', actor_id: 'ag_active', action: 'broker.request', target: `github GET /fill/${i}`, decision: 'allow', status: 200 })
      return send(res, 204)
    }
    if (key === 'POST /__policy_bump') {
      // test hook: another operator applies a policy edit, so any plan previewed before now is stale
      st.policyVersion++
      st.policy += `# edit ${st.policyVersion}\n`
      return send(res, 204)
    }
    if (key === 'POST /__reset') { fresh(); stepups.clear(); resetAccess(); return false } // server.mjs finishes the reset
    if (key === 'POST /__updates') { Object.assign(st.updates, await readJSON(req)); return send(res, 204) }
    if (url.pathname === '/v1/system/updates' || url.pathname === '/v1/system/updates/check') {
      if (!needOperator(req, res)) return
      if (key === 'GET /v1/system/updates') return send(res, 200, updateView())
      if (key === 'PUT /v1/system/updates') {
        const b = await readJSON(req)
        if (!['off', '6h', 'daily', 'weekly'].includes(b.interval)) return problem(res, 400, 'invalid_request', 'choose off, 6h, daily or weekly')
        audit({ action: 'system.update_check.interval', target: 'update-check', decision: 'allow', meta: { from: st.updates.interval, to: b.interval } })
        st.updates.interval = b.interval
        return send(res, 200, updateView())
      }
      if (key === 'POST /v1/system/updates/check') {
        const u = st.updates
        if (Date.now() - u.lastCheck < 60000) return send(res, 429, { type: 'https://tailvault/errors/rate_limited', title: 'rate_limited', status: 429, code: 'rate_limited', detail: 'an update check was run a moment ago', retry_after_s: 30 }, { 'Retry-After': '30' })
        u.lastCheck = Date.now()
        if (u.fail) { u.error = u.fail; u.error_at = iso() } else { u.latest_version = u.upstream; u.checked_at = iso(); u.error = ''; u.error_at = null }
        return send(res, 200, updateView())
      }
    }
    if (key === 'GET /v1/system/status') return send(res, 200, { sealed: false, version: 'mock', keyd_healthy: true })

    if (key === 'POST /v1/auth/passkey/stepup/begin') {
      if (!needOperator(req, res)) return
      const id = crypto.randomUUID()
      const challenge = b64u(crypto.randomBytes(32))
      challenges.set(id, { challenge })
      return send(res, 200, { challenge_id: id, options: { publicKey: { challenge, rpId: 'localhost', userVerification: 'required' } } })
    }
    if (key === 'POST /v1/auth/passkey/stepup/finish') {
      if (!needOperator(req, res)) return
      const { challenge_id, credential } = await readJSON(req)
      const err = checkClientData(credential?.response?.clientDataJSON ?? '', challenge_id, 'webauthn.get')
      if (err) return problem(res, 400, 'invalid_request', err)
      if (!creds.has(credential.rawId)) return problem(res, 401, 'session_expired', 'That passkey is not registered.')
      stepups.set(tokenOf(req), Date.now())
      return send(res, 204)
    }

    if (url.pathname.startsWith('/b/')) {
      // Mirrors internal/broker: the broker authenticates agents only. An operator session is
      // refused with not_granted (and the refusal is audited as a deny), never served.
      audit({ action: 'broker.request', target: `${seg[2]} ${req.method} /`, decision: 'deny', status: 403 })
      return problem(res, 403, 'not_granted', 'broker access requires an enrolled agent')
    }
    if (url.pathname === '/v1/enrollment-join-credential') {
      if (!needOperator(req, res)) return
      if (req.method === 'GET') return send(res, 200, st.joinCredential ? { configured: true, configured_at: st.joinCredential } : { configured: false })
      if (!needStepUp(req, res)) return
      if (req.method === 'DELETE') { st.joinCredential = null; audit({ action: 'join.remove', decision: 'allow' }); return send(res, 204) }
      if (req.method === 'PUT') {
        const b = await readJSON(req)
        // The real vault asks Tailscale; the mock treats a secret containing "wide-scope" as a client with too many scopes.
        if (!b.client_id || !b.client_secret || String(b.client_secret).includes('wide-scope')) {
          audit({ action: 'join.configure', decision: 'deny' })
          return problem(res, 400, 'invalid_request', 'the OAuth client has scopes beyond auth_keys; create a client with only the auth_keys scope')
        }
        st.joinCredential = iso()
        audit({ action: 'join.configure', decision: 'allow' })
        return send(res, 200, { configured: true, configured_at: st.joinCredential })
      }
    }
    if (!/^\/v1\/(approvals|agents|enrollments|services|secrets|leases|policy|audit|access)/.test(url.pathname)) return false
    if (!needOperator(req, res)) return

    if (key === 'POST /v1/access/changes/preview' || key === 'POST /v1/access/changes/apply') {
      const isApply = key.endsWith('/apply')
      if (isApply && !needStepUp(req, res)) return
      const b = await readJSON(req)
      const intent = isApply ? b.intent ?? {} : b
      try {
        const { plan, next, commit } = resolveAccess(intent)
        if (!isApply) return send(res, 200, plan)
        if (b.plan_digest !== plan.plan_digest) return problem(res, 409, 'conflict', 'the plan is stale: the policy or the request changed since the preview; preview again')
        enforceAccessAck(intent, plan)
        audit({ action: 'access.change', target: plan.profile, decision: 'allow' })
        if (commit) commit()
        else ACCESS_PROFILES[plan.profile] = next
        st.policyVersion++
        accessRev++
        return send(res, 200, { policy_version: st.policyVersion, policy_sha256: docSha(), plan_digest: plan.plan_digest, diff: plan.diff, diff_text: plan.diff_text })
      } catch (err) { return sendErr(res, err) }
    }
    if (key === 'GET /v1/access/secret') {
      const path = url.searchParams.get('path') ?? ''
      const scope = url.searchParams.get('scope') === 'folder' ? 'folder' : 'secret'
      if (!path || path.includes('..') || path.startsWith('/') || path.endsWith('/')) return problem(res, 400, 'invalid_request', 'path: must be a secret or folder path without wildcards')
      if (scope === 'secret' && !st.secrets.some((s) => s.path === path)) return notFound(res)
      return send(res, 200, accessSecret(path, scope))
    }
    if (req.method === 'GET' && seg[2] === 'access' && seg[3] === 'agent' && seg[4]) {
      const a = st.agents.find((x) => x.id === seg[4])
      return a ? send(res, 200, accessAgent(a)) : notFound(res)
    }
    if (key === 'GET /v1/enrollments') {
      const s = url.searchParams.get('status')
      return send(res, 200, st.enrollments.map(enrollView).filter((e) => !s || e.status === s))
    }
    if (seg[2] === 'enrollments' && seg[3]) {
      const e = st.enrollments.find((x) => x.id === seg[3])
      if (!e) return notFound(res)
      if (req.method === 'GET' && seg[4] === 'plan') {
        try { return send(res, 200, enrollPlan(e, optsOf(url.searchParams)).plan) } catch (err) { return problem(res, err.status ?? 400, err.code ?? 'invalid_request', err.message) }
      }
      if (req.method === 'POST' && seg[4] === 'approve') {
        if (!needStepUp(req, res)) return
        const b = await readJSON(req)
        if (enrollView(e).status !== 'pending') return problem(res, 409, 'conflict', 'This request is no longer pending.')
        let fresh
        try {
          fresh = enrollPlan(e, { mode: b.mode, exclude: b.exclude_services, override: b.access_override })
        } catch (err) { return problem(res, err.status ?? 400, err.code ?? 'invalid_request', err.message) }
        if (b.plan_digest !== fresh.plan.plan_digest || b.policy_version !== st.policyVersion || b.policy_sha256 !== docSha())
          return problem(res, 409, 'conflict', 'The policy changed since this plan was previewed; review the new plan.')
        audit({ action: 'enrollment.approve', target: e.id, decision: 'allow' })
        if (fresh.plan.action === 'create_profile') {
          const doc = loadDoc()
          doc.profiles[fresh.plan.profile] = fresh.spec
          st.policy = docText(doc)
          st.policyVersion++
        }
        const agent = { id: `ag_${e.id}`, profile: fresh.plan.profile, name: e.declared.name, node_id: e.requester.node_id, node_name: e.requester.node_name, tags: [ENROLL_TAG], fingerprint: e.fingerprint, status: 'active', enrolled_by: 'operator@example', created_at: iso(), last_seen_at: iso() }
        st.agents.push(agent)
        Object.assign(e, { status: 'approved', agent_id: agent.id, decided_by: 'operator@example', decided_at: iso() })
        return send(res, 200, enrollView(e))
      }
      if (req.method === 'POST' && seg[4] === 'reject') {
        const b = await readJSON(req)
        if (enrollView(e).status !== 'pending') return problem(res, 409, 'conflict', 'This request is no longer pending.')
        Object.assign(e, { status: 'rejected', decided_by: 'operator@example', decided_at: iso(), ...(b?.reason ? { reason: String(b.reason).slice(0, 280) } : {}) })
        audit({ action: 'enrollment.reject', target: e.id, decision: 'deny' })
        return send(res, 200, enrollView(e))
      }
      return notFound(res)
    }

    // ---- agent access requests (/v1/access/requests*; policy-ux §8). The plan is the C4 grant plan for the literal paths. ----
    const reqExpired = (r) => r.status === 'pending' && Date.parse(r.expires_at) <= Date.now()
    const reqStatus = (r) => (reqExpired(r) ? 'expired' : r.status)
    function requestPlan(r, tier, activate = 'approve') {
      const agent = st.agents.find((a) => a.id === r.agent_id)
      const items = r.paths.map((p) => {
        if (p.folder) {
          const kids = st.secrets.filter((s) => parentOf(s.path) === p.folder).sort((x, y) => (x.path < y.path ? -1 : 1))
          const restricted = p.folder.split('/')[0] === 'restricted'
          return { folder: p.folder, flags: restricted ? ['restricted'] : kids.length ? [] : ['missing_path'], resolved: restricted ? [] : kids.map((s) => resolvedOf(agent, s)) }
        }
        if (p.path.split('/')[0] === 'restricted') return { path: p.path, flags: ['restricted'], resolved: [] }
        const s = st.secrets.find((x) => x.path === p.path)
        return { path: p.path, flags: [], resolved: [s ? resolvedOf(agent, s) : { path: p.path, flags: ['missing_path'], protected: false }] }
      })
      const grant = items.flatMap((i) => i.resolved.filter((x) => x.flags.length === 0).map((x) => x.path))
      const plan = { plan_digest: '', request_id: r.id, tier, policy_version: st.policyVersion, policy_sha256: docSha(), items, grant_paths: grant, approvable: grant.length > 0 }
      let wfOK = false
      if (r.write_folder) {
        const w = { folder: r.write_folder, activate, flags: [], operator_secrets: 0, agents: agentsOf(agent.profile) }
        try { plan.write_folder_plan = resolveAccess({ action: 'write_folder', agent_id: agent.id, folder: r.write_folder, activate }).plan; wfOK = true } catch (err) {
          if (!err.flag) { w.flags.push('restricted'); w.detail = err.message } else {
            w.flags.push(err.flag)
            if (err.count) w.operator_secrets = err.count
            if (err.flag !== 'operator_secrets' && err.flag !== 'restricted') w.detail = err.message
          }
        }
        plan.write_folder = w
        plan.approvable = (grant.length > 0 || wfOK) && (wfOK || w.flags.length === 0)
      }
      if (!plan.approvable) plan.blocked = r.write_folder && plan.write_folder.flags.length ? 'the write folder is flagged' : 'every requested path is flagged'
      else if (grant.length) {
        try { plan.change = resolveAccess({ action: 'grant', profile: agent.profile, targets: grant.map((p) => ({ path: p, kind: 'secret' })), tier }).plan } catch (err) { plan.approvable = false; plan.blocked = err.message }
      } else plan.change = plan.write_folder_plan
      delete plan.write_folder_plan
      plan.plan_digest = crypto.createHash('sha256').update(JSON.stringify([r.id, tier, grant, r.write_folder ?? '', activate, st.policyVersion, accessRev])).digest('hex')
      return plan
    }
    function resolvedOf(agent, s) {
      const flags = []
      if (neverReleased(s)) flags.push('ungrantable_kind')
      else if (accessRow(agent.profile, s)) flags.push('already_granted')
      return { path: s.path, flags, protected: isProtected(s.path) }
    }
    function requestView(r) {
      const agent = st.agents.find((a) => a.id === r.agent_id)
      const v = { id: r.id, status: reqStatus(r), agent: { id: agent.id, name: agent.name, profile: agent.profile, origin: agent.origin ?? 'enrollment' }, paths: r.paths, ...(r.write_folder ? { write_folder: r.write_folder } : {}), ...(r.write_granted ? { write_granted: true } : {}), reason: r.reason, created_at: r.created_at, expires_at: r.expires_at }
      for (const k of ['decided_by', 'decided_at', 'tier', 'granted', 'reject_reason', 'applied_policy_version']) if (r[k] !== undefined) v[k] = r[k]
      if (v.status === 'pending') v.plan = requestPlan(r, 'ask')
      return v
    }
    if (key === 'GET /v1/access/requests') {
      const s = url.searchParams.get('status')
      return send(res, 200, st.accessRequests.map(requestView).filter((v) => !s || v.status === s).reverse())
    }
    if (seg[2] === 'access' && seg[3] === 'requests' && seg[4]) {
      const r = st.accessRequests.find((x) => x.id === seg[4])
      if (!r) return notFound(res)
      if (req.method === 'GET' && !seg[5]) return send(res, 200, requestView(r))
      if (req.method === 'GET' && seg[5] === 'plan') {
        if (reqStatus(r) !== 'pending') return problem(res, 409, 'conflict', `request is ${reqStatus(r)}, not pending; reload`)
        const tier = url.searchParams.get('tier') ?? 'ask'
        if (tier !== 'ask' && tier !== 'immediate') return problem(res, 400, 'invalid_request', 'tier: ask or immediate')
        const activate = url.searchParams.get('activate') ?? 'approve'
        if (activate !== 'approve' && activate !== 'auto') return problem(res, 400, 'invalid_request', 'activate: approve or auto', { activate: 'approve or auto' })
        return send(res, 200, requestPlan(r, tier, activate))
      }
      if (req.method === 'POST' && seg[5] === 'approve') {
        if (!needStepUp(req, res)) return
        const b = await readJSON(req)
        if (reqStatus(r) !== 'pending') return problem(res, 409, 'conflict', `request is ${reqStatus(r)}, not pending; reload`)
        if (b.tier !== 'ask' && b.tier !== 'immediate') return problem(res, 400, 'invalid_request', 'tier: ask or immediate')
        const plan = requestPlan(r, b.tier, b.activate ?? 'approve')
        if (b.plan_digest !== plan.plan_digest) return problem(res, 409, 'conflict', 'the policy changed since you looked; reload the plan and approve again')
        if (!plan.approvable) return problem(res, 409, 'conflict', 'nothing in this request can be approved')
        try {
          if (plan.change) enforceAccessAck({ acknowledge: b.acknowledge, confirm_count: b.confirm_count }, plan.change)
          const agent = st.agents.find((a) => a.id === r.agent_id)
          audit({ action: 'access.request.approve', target: r.id, decision: 'allow' })
          if (plan.grant_paths.length) {
            const { next, commit } = resolveAccess({ action: 'grant', profile: agent.profile, targets: plan.grant_paths.map((p) => ({ path: p, kind: 'secret' })), tier: b.tier })
            if (commit) commit()
            else ACCESS_PROFILES[agent.profile] = next
          }
          if (r.write_folder) ACCESS_PROFILES[agent.profile] = resolveAccess({ action: 'write_folder', agent_id: agent.id, folder: r.write_folder, activate: b.activate ?? 'approve' }).next
          st.policyVersion++
          accessRev++
          Object.assign(r, { status: 'approved', decided_by: 'operator@example', decided_at: iso(), tier: b.tier, granted: plan.grant_paths, applied_policy_version: st.policyVersion, ...(r.write_folder ? { write_granted: true } : {}) })
          return send(res, 200, requestView(r))
        } catch (err) { return sendErr(res, err) }
      }
      if (req.method === 'POST' && seg[5] === 'reject') {
        const b = await readJSON(req)
        if (reqStatus(r) !== 'pending') return problem(res, 409, 'conflict', `request is ${reqStatus(r)}, not pending; reload`)
        Object.assign(r, { status: 'rejected', decided_by: 'operator@example', decided_at: iso(), ...(b?.reason ? { reject_reason: String(b.reason).slice(0, 280) } : {}) })
        audit({ action: 'access.request.reject', target: r.id, decision: 'deny' })
        return send(res, 200, requestView(r))
      }
      return notFound(res)
    }

    if (key === 'GET /v1/approvals') {
      const s = url.searchParams.get('status')
      // newest first, like the store's ORDER BY created_at DESC
      return send(res, 200, st.approvals.filter((a) => !s || a.status === s).sort((x, y) => (x.created_at < y.created_at ? 1 : x.created_at > y.created_at ? -1 : 0)))
    }
    if (req.method === 'POST' && seg[2] === 'approvals' && seg[4] === 'decide') {
      if (!needStepUp(req, res)) return
      const a = st.approvals.find((x) => x.id === seg[3])
      if (!a) return notFound(res)
      const b = await readJSON(req)
      if (a.status !== 'pending') return problem(res, 400, 'invalid_request', 'Already decided.')
      a.status = b.verdict === 'approve' ? 'approved' : 'denied'
      a.scope = b.scope
      if (a.kind === 'secret') {
        const s = st.secrets.find((x) => x.path === a.action.secret_path)
        const v = s?.versions.find((x) => x.version === a.action.secret_version)
        if (v) {
          if (b.verdict === 'approve') {
            v.status = 'active'
            s.current_version = v.version
            if (v.version > 1) s.rotated_at = iso()
          } else v.status = 'rejected'
        }
      }
      audit({ action: 'approval.decide', target: a.id, decision: b.verdict === 'approve' ? 'allow' : 'deny' })
      return send(res, 204)
    }
    if (key === 'GET /v1/agents') return send(res, 200, st.agents)
    if (req.method === 'POST' && seg[2] === 'agents' && (seg[4] === 'approve' || seg[4] === 'revoke')) {
      if (!needStepUp(req, res)) return
      const a = st.agents.find((x) => x.id === seg[3])
      if (!a) return notFound(res)
      a.status = seg[4] === 'approve' ? 'active' : 'revoked'
      audit({ action: `agent.${seg[4]}`, target: a.id })
      return send(res, 204)
    }
    // Like agent.go serviceCaps: the list is the policy document's services merged with stored rows.
    if (key === 'GET /v1/services') {
      const doc = loadDoc()
      const rules = (n, k) => Object.values(doc.profiles).flatMap((p) => p.services?.[n]?.[k] ?? []).flatMap((r) => (r.methods ?? []).flatMap((m) => (r.paths ?? []).map((pa) => `${m} ${pa}`)))
      const fromPolicy = Object.entries(doc.services).map(([n, sv]) => ({ name: n, base_url: `http://localhost/b/${n}`, allowed: rules(n, 'allow'), needs_approval: rules(n, 'approve'), ...(n === 'github' ? { rate: '600/h' } : {}), secret: sv.secret, agents: ['builder-1'] }))
      return send(res, 200, [...fromPolicy, ...st.services.filter((x) => !doc.services[x.name])])
    }
    if (seg[2] === 'services' && seg[3]) {
      if (req.method === 'PUT') {
        if (!needStepUp(req, res)) return
        const b = await readJSON(req)
        if (!st.secrets.some((s) => s.path === b.secret)) return problem(res, 400, 'invalid_request', `Secret ${b.secret} does not exist.`)
        st.services = st.services.filter((s) => s.name !== seg[3])
        st.services.push({ name: seg[3], base_url: `http://localhost/b/${seg[3]}`, allowed: [], needs_approval: [], secret: b.secret })
        return send(res, 200, { name: seg[3], ...b })
      }
      if (req.method === 'DELETE') {
        if (!needStepUp(req, res)) return
        // Like admin.go deleteService: only stored rows are removable; a policy-only service is 404.
        if (!st.services.some((s) => s.name === seg[3])) return problem(res, 404, 'not_found', 'service not found')
        st.services = st.services.filter((s) => s.name !== seg[3])
        return send(res, 204)
      }
    }
    if (key === 'GET /v1/secrets') return send(res, 200, st.secrets.map(summary))
    if (key === 'POST /v1/secrets') {
      const b = await readJSON(req)
      if (!validSecretPath(b.path)) return problem(res, 400, 'invalid_request', 'path: must be slash-separated segments of [A-Za-z0-9._-], no empty or dot segments')
      if (createNeedsStepUp(b.path, b.kind) && !needStepUp(req, res)) return
      if (st.secrets.some((s) => s.path === b.path)) return problem(res, 400, 'invalid_request', 'That path already exists.')
      const s = { id: `sec_${st.secrets.length + 1}_${b64u(crypto.randomBytes(3))}`, path: b.path, kind: b.kind, origin: 'operator', created_by: 'operator@example', current_version: 1, created_at: iso(), metadata: {}, versions: [] }
      addVersion(s, { version: 1, status: 'active', created_by: 'operator@example', created_at: iso(), fingerprint: fp(b.value) })
      st.secrets.push(s)
      st.values.set(s.id, b.value)
      const under = Object.values(ACCESS_PROFILES).flatMap(writeFolders).find((f) => b.path.startsWith(`${f}/`))
      const warnings = under ? [`An agent can write new versions under ${under}/, so it could replace this secret. It was created.`] : []
      return send(res, 201, { ...summary(s), ...(warnings.length ? { warnings } : {}) })
    }
    if (seg[2] === 'secrets' && seg[3] && seg[3] !== 'move' && seg[3] !== 'delete' && seg[3] !== 'trash' && seg[3] !== 'aliases' && seg[3] !== 'use') {
      const s = st.secrets.find((x) => x.id === seg[3])
      if (!s) return notFound(res)
      if (req.method === 'GET' && seg[4] === 'versions') return send(res, 200, versionInfo(s))
      if (req.method === 'POST' && seg[4] === 'rollback') {
        if (!needStepUp(req, res)) return
        const { version } = await readJSON(req)
        const info = versionInfo(s).find((v) => v.version === version)
        if (!info || !info.can_rollback) return problem(res, 400, 'invalid_request', 'That version cannot be rolled back to.')
        s.current_version = version
        st.values.set(s.id, `rolled-back-v${version}`)
        audit({ action: 'secret.rollback', target: `${s.path} v${version}` })
        return send(res, 200, summary(s))
      }
      if (req.method === 'POST' && seg[4] === 'versions') {
        if (!needStepUp(req, res)) return
        const b = await readJSON(req)
        s.current_version = Math.max(...s.versions.map((v) => v.version)) + 1
        addVersion(s, { version: s.current_version, status: 'active', created_by: 'operator@example', created_at: iso(), fingerprint: fp(b.value) })
        s.rotated_at = iso()
        st.values.set(s.id, b.value)
        return send(res, 200, summary(s))
      }
      if (req.method === 'POST' && seg[4] === 'reveal') {
        if (!needStepUp(req, res)) return
        audit({ action: 'secret.reveal', target: s.path })
        st.reveals++
        return send(res, 200, { id: s.id, version: s.current_version, value: st.values.get(s.id) })
      }
      if (req.method === 'DELETE') {
        if (!needStepUp(req, res)) return
        st.secrets = st.secrets.filter((x) => x !== s)
        if (url.searchParams.get('destroy') !== 'true' && st.trashRetentionHours > 0) trashSecret(s, [])
        return send(res, 204)
      }
    }
    if (key === 'GET /v1/secrets/trash') {
      const day = st.trashRetentionHours * 3_600_000
      return send(res, 200, { enabled: st.trashRetentionHours > 0, retention_hours: st.trashRetentionHours, items: st.trash.map((t) => ({ id: t.secret.id, path: t.secret.path, kind: t.secret.kind, origin: t.secret.origin ?? 'operator', created_at: t.secret.created_at, deleted_at: t.deleted_at, deleted_by: t.deleted_by, expires_at: new Date(Date.parse(t.deleted_at) + day).toISOString(), versions: t.secret.versions.length, current_version: t.secret.current_version, removed_entries: t.removed_entries })).reverse() })
    }
    if (key === 'POST /v1/secrets/trash/restore' || key === 'POST /v1/secrets/trash/destroy') {
      const restore = seg[4] === 'restore'
      const dry = url.searchParams.get('dry_run') === 'true' || url.searchParams.get('dry_run') === '1'
      if (!dry && !needStepUp(req, res)) return
      const b = await readJSON(req)
      const problems = []
      const picked = new Map()
      for (const id of b.ids ?? []) {
        const t = st.trash.find((x) => x.secret.id === id)
        if (t) picked.set(id, t)
        else problems.push({ id, code: 'not_found', detail: 'no such secret in the Trash' })
      }
      for (const p of b.paths ?? []) {
        const t = st.trash.find((x) => x.secret.path === p)
        if (t) picked.set(t.secret.id, t)
        else problems.push({ path: p, code: 'not_found', detail: 'no such secret in the Trash' })
      }
      const view = (t) => ({ id: t.secret.id, path: t.secret.path, kind: t.secret.kind, origin: t.secret.origin ?? 'operator', created_at: t.secret.created_at, deleted_at: t.deleted_at, deleted_by: t.deleted_by, expires_at: new Date(Date.parse(t.deleted_at) + st.trashRetentionHours * 3_600_000).toISOString(), versions: t.secret.versions.length, current_version: t.secret.current_version, removed_entries: t.removed_entries })
      const chosen = [...picked.values()]
      if (!restore) {
        const ok = problems.length === 0 && chosen.length > 0
        const dDigest = `mock-destroy-${crypto.createHash('sha256').update(JSON.stringify(chosen.map((t) => t.secret.id).sort())).digest('hex')}`
        if (!dry) {
          if (!ok) return problem(res, 409, 'conflict', 'destroy refused; nothing was destroyed')
          if (!b.plan_digest) return problem(res, 400, 'invalid_request', 'plan_digest is required: preview the destroy first')
          if (b.plan_digest !== dDigest) return problem(res, 409, 'conflict', 'the plan is stale: the trash changed since the preview; preview again')
          st.trash = st.trash.filter((t) => !picked.has(t.secret.id))
          for (const t of chosen) st.values.delete(t.secret.id)
          audit({ action: 'secret.destroy', target: `secrets x${chosen.length}` })
        }
        return send(res, 200, { dry_run: dry, ok, secrets: chosen.map(view), problems, ...(ok ? { plan_digest: dDigest } : {}) })
      }
      for (const t of chosen) if (st.secrets.some((x) => x.path === t.secret.path)) problems.push({ id: t.secret.id, path: t.secret.path, code: 'conflict', detail: 'a live secret already holds this path; restore never overwrites' })
      // An entry is ticked when the request names it; one whose profile is gone cannot be put back.
      const refKey = (e) => [e.list, e.entry, e.profile ?? '', e.set ?? ''].join('|')
      const ticks = new Set((b.regrant ?? []).map(refKey))
      const docNow = st.policy ? parse(st.policy) : { profiles: {} }
      const entryView = (e) => {
        const gone = e.profile && !docNow.profiles?.[e.profile]
        return { ...e, ...(gone ? { unavailable: `profile ${e.profile} no longer exists` } : ticks.has(refKey(e)) ? { selected: true } : {}) }
      }
      const offered = new Set(chosen.flatMap((t) => t.removed_entries.filter((e) => !(e.profile && !docNow.profiles?.[e.profile])).map(refKey)))
      for (const k of ticks) if (!offered.has(k)) problems.push({ code: 'unknown_entry', detail: 'the entry is not offered for this restore, or cannot be put back; preview again' })
      const picks = chosen.flatMap((t) => t.removed_entries).filter((e) => ticks.has(refKey(e)))
      const regrant = picks.length && problems.length === 0
        ? { selected: new Set(picks.map(refKey)).size, policy_version: st.policyVersion + 1, diff_text: picks.map((e) => `+ profile ${e.profile} ${e.list}: ${e.entry}`).join('\n'), drops_comments: false, reach: { newly_usable: [], no_longer_usable: [], tier_changed: [], total_newly_usable: picks.length, truncated: false, warn: false }, flags: [], confirm_required: false, profiles: [...new Set(picks.map((e) => e.profile))] }
        : undefined
      const digest = `mock-${crypto.createHash('sha256').update(JSON.stringify([chosen.map((t) => t.secret.id), st.secrets.map((x) => x.path), [...ticks].sort(), docSha()])).digest('hex')}`
      const secrets = chosen.map((t) => ({ id: t.secret.id, path: t.secret.path, kind: t.secret.kind, origin: t.secret.origin ?? 'operator', deleted_at: t.deleted_at, versions: t.secret.versions.length, profiles: t.removed_entries.length ? [] : ['claude-code-builder'], warnings: [], removed_entries: t.removed_entries.map(entryView) }))
      const ok = problems.length === 0 && chosen.length > 0
      if (dry) return send(res, 200, { dry_run: true, ok, secrets, problems, ...(ok ? { plan_digest: digest } : {}), policy_sha256: docSha(), ...(regrant ? { regrant } : {}), notes: [] })
      if (!ok) return problem(res, 409, 'conflict', `restore refused: ${problems[0]?.detail ?? 'nothing to restore'}; nothing was restored`)
      if (b.plan_digest !== digest) return problem(res, 409, 'conflict', 'the plan is stale: preview again')
      if (regrant) {
        if (!req.headers['if-match']) return problem(res, 428, 'precondition_required', 'this restore edits the policy: send If-Match')
        for (const e of picks) {
          const spec = docNow.profiles[e.profile]
          spec.secrets = spec.secrets ?? {}
          spec.secrets.use = spec.secrets.use ?? {}
          spec.secrets.use.operator_paths = [...new Set([...(spec.secrets.use.operator_paths ?? []), e.entry])].sort()
        }
        st.policy = stringify(docNow)
        st.policyVersion += 1
        audit({ action: 'policy.apply', target: `policy v${st.policyVersion}` })
      }
      st.trash = st.trash.filter((t) => !picked.has(t.secret.id))
      for (const t of chosen) st.secrets.push(t.secret)
      audit({ action: 'secret.restore', target: `secrets x${chosen.length}` })
      return send(res, 200, { dry_run: false, ok: true, secrets, problems: [], plan_digest: digest, notes: [], restored: chosen.map((t) => t.secret.path), ...(regrant ? { regrant: { ...regrant, policy_version: st.policyVersion } } : {}) })
    }
    if (key === 'POST /v1/secrets/move') {
      const dry = url.searchParams.get('dry_run') === 'true' || url.searchParams.get('dry_run') === '1'
      if (!dry && !needStepUp(req, res)) return
      const b = await readJSON(req)
      if (!Array.isArray(b.moves) || !b.moves.length) return problem(res, 400, 'invalid_request', 'moves: give at least one {from, to} pair')
      const grace = b.grace_days ?? 7
      const problems = []
      const seen = new Set()
      const items = []
      for (const m of b.moves) {
        const s = st.secrets.find((x) => x.path === m.from)
        const bad = (code, detail) => problems.push({ from: m.from, to: m.to, code, detail })
        if (!s) bad('not_found', 'no secret at the old path')
        else if (st.secrets.some((x) => x.path === m.to) || seen.has(m.to)) bad('exists', 'a secret already exists at the new path')
        else if (m.from.startsWith('restricted/') !== m.to.startsWith('restricted/')) bad('restricted', 'a move never leaves or enters restricted/')
        else if (s.origin === 'agent') bad('agent_origin', 'agent-written secrets are not moved')
        else {
          seen.add(m.to)
          items.push({ secret_id: s.id, from: m.from, to: m.to, kind: s.kind, versions: s.versions.length, resealed: s.versions.length })
        }
      }
      const sha = st.policy ? docSha() : 'f'.repeat(64)
      const digest = problems.length ? undefined : `mock-${crypto.createHash('sha256').update(JSON.stringify([items.map((i) => [i.from, i.to]), grace, sha])).digest('hex')}`
      const result = (dry_run) => ({
        dry_run, ok: problems.length === 0, moves: items, problems, collisions: problems.filter((p) => p.code === 'exists'),
        policy_sha256: sha, policy_version: st.policyVersion + 1, ...(digest ? { plan_digest: digest } : {}), grace_days: grace,
        ...(grace > 0 ? { alias_expires_at: new Date(Date.now() + grace * 86_400_000).toISOString() } : {}),
        changes: [], diff_text: '', policy_edits: [], warnings: [], access_unchanged: problems.length === 0, profiles_checked: ['builder'],
      })
      if (dry) return send(res, 200, result(true), { ETag: `"${sha}"` })
      if (problems.length) return problem(res, 409, 'conflict', `the move cannot be applied (${problems.length} problem(s)); nothing was changed`)
      if (req.headers['if-match'] !== `"${sha}"`) return problem(res, 409, 'conflict', 'policy changed since it was read; reload and retry')
      if (b.plan_digest !== digest) return problem(res, 409, 'conflict', 'the plan is stale: preview again')
      for (const it of items) st.secrets.find((x) => x.id === it.secret_id).path = it.to
      st.policyVersion += 1
      audit({ action: 'secret.move', target: `secrets x${items.length}` })
      return send(res, 200, result(false))
    }
    if (key === 'GET /v1/secrets/use') {
      // github/pat-acme was used 3 days ago; every other secret has no recorded use.
      const secrets = st.secrets.map((s) => {
        const u = s.id === 'sec_gh' ? { last_used_at: iso(-259_200_000), last_used_by: 'agent-a', last_used_via: 'run', uses_90d: 12 } : { uses_90d: 0 }
        return { id: s.id, path: s.path, ...u, referenced_by: [], earlier_references: [], idle: !u.last_used_at }
      })
      return send(res, 200, { audit_since: iso(-200 * 86_400_000), idle_days: 90, covers_idle_window: true, secrets })
    }
    if (key === 'POST /v1/secrets/delete') {
      const dry = url.searchParams.get('dry_run') === 'true' || url.searchParams.get('dry_run') === '1'
      if (!dry && !needStepUp(req, res)) return
      const b = await readJSON(req)
      const problems = []
      const picked = new Map()
      for (const id of b.ids ?? []) {
        const s = st.secrets.find((x) => x.id === id)
        if (s) picked.set(s.id, s)
        else problems.push({ id, code: 'not_found', detail: 'no such secret' })
      }
      for (const p of b.paths ?? []) {
        const s = st.secrets.find((x) => x.path === p)
        if (s) picked.set(s.id, s)
        else problems.push({ path: p, code: 'not_found', detail: 'no such secret' })
      }
      for (const f of b.prefixes ?? []) {
        const hit = st.secrets.filter((x) => x.path.startsWith(f))
        if (!hit.length) problems.push({ path: f, code: 'not_found', detail: 'no secrets under this folder' })
        for (const s of hit) picked.set(s.id, s)
      }
      const used = (s) => (s.id === 'sec_gh' ? { last_used_at: iso(-259_200_000), last_used_by: 'agent-a', last_used_via: 'run' } : null)
      const items = [...picked.values()].sort((a, b2) => a.path.localeCompare(b2.path)).map((s) => ({ id: s.id, path: s.path, ...(dry ? { ...used(s), profiles: used(s) ? ['claude-code-builder'] : [], warnings: used(s) ? ['profile claude-code-builder can use it', 'used in the last 30 days (by agent-a, run)'] : [] } : {}) }))
      const sha = st.policy ? docSha() : ''
      const paths = items.map((i) => i.path)
      const toTrash = !b.destroy && st.trashRetentionHours > 0
      const pp = problems.length ? null : planDeletePolicy(paths, !!b.keep_create, b.clear_empty ?? [])
      const digest = pp ? `mock-${crypto.createHash('sha256').update(JSON.stringify([items.map((i) => i.id), sha, pp.removed, pp.empty.map((e) => [e.list, e.entry, e.profile]), toTrash])).digest('hex')}` : undefined
      const edited = pp && (pp.removed.length > 0 || pp.empty.some((e) => e.selected))
      const result = (dry_run) => ({
        dry_run, ok: problems.length === 0, secrets: items, problems, trash: toTrash, retention_hours: st.trashRetentionHours,
        ...(pp ? {
          policy_sha256: sha, ...(edited ? { policy_version: st.policyVersion + 1 } : {}), plan_digest: digest,
          policy_edits: pp.removed, empty_entries: pp.empty, kept_entries: [], activate_cleared: pp.cleared, changes: [], drops_comments: false,
          notes: edited ? ['The protected-paths list is not edited: a leftover protected entry only adds protection.'] : [],
        } : {}),
      })
      if (dry) return send(res, 200, result(true), sha ? { ETag: `"${sha}"` } : undefined)
      if (problems.length) return problem(res, 409, 'conflict', 'bulk delete refused; nothing was deleted')
      if (edited) {
        if (!req.headers['if-match']) return problem(res, 428, 'precondition_required', 'policy writes need a precondition: send the ETag of GET /v1/policy as If-Match')
        if (req.headers['if-match'] !== `"${sha}"`) return problem(res, 409, 'conflict', 'policy changed since it was read; reload and retry')
        if (!b.plan_digest) return problem(res, 400, 'invalid_request', 'plan_digest is required: preview the delete first')
      }
      if (b.plan_digest && b.plan_digest !== digest) return problem(res, 409, 'conflict', 'the plan is stale: preview again')
      st.secrets = st.secrets.filter((x) => !picked.has(x.id))
      for (const s of picked.values()) if (toTrash) trashSecret(s, pp?.removed ?? [])
      if (edited) {
        st.policy = stringify(pp.doc)
        st.policyVersion += 1
      }
      audit({ action: 'secret.delete', target: `secrets x${items.length}` })
      return send(res, 200, result(false))
    }
    if (key === 'GET /v1/leases') return send(res, 200, [])
    if (seg[2] === 'policy' && (seg[3] === 'profiles' || seg[3] === 'services' || seg[3] === 'link-targets')) return structured(req, res, url, seg)
    if (key === 'GET /v1/policy') return st.policy ? send(res, 200, st.policy, { 'Content-Type': 'application/yaml', ETag: `"${docSha()}"` }) : problem(res, 404, 'not_found', 'No policy applied.')
    if (key === 'POST /v1/policy/diff' || key === 'PUT /v1/policy') {
      let text = ''
      for await (const c of req) text += c
      let errors = []
      try {
        const doc = parse(text)
        if (!doc || typeof doc !== 'object' || Array.isArray(doc)) errors = [{ path: '', line: 1, message: 'policy must be a mapping' }]
        else {
          const r = validator.validate(doc)
          if (!r.valid) errors = r.errors.filter((e) => !/^(\$ref|anyOf|allOf|oneOf|if)$/.test(e.keyword)).map((e) => ({ path: e.instanceLocation.replace(/^#\/?/, '').replaceAll('/', '.'), line: 1, message: e.error }))
        }
      } catch (e) {
        errors = [{ path: '', line: 1, message: String(e.message).split('\n')[0] }]
      }
      if (errors.length) return send(res, 400, { type: 'https://tailvault/errors/invalid_request', title: 'invalid_request', status: 400, code: 'invalid_request', retryable: false, detail: 'Policy is invalid.', errors })
      const d = diff(text)
      if (key === 'POST /v1/policy/diff') return send(res, 200, d)
      if (url.searchParams.get('dry_run') === 'true') return send(res, 200, { ...d, dry_run: true })
      if (!needStepUp(req, res)) return
      const im = req.headers['if-match']
      if (!im && req.headers['if-none-match'] !== '*') return problem(res, 428, 'precondition_required', 'policy writes need a precondition: send the ETag of GET /v1/policy as If-Match')
      if (im === '*' ? !st.policy : im && (!st.policy || im.replace(/^W\//, '').replaceAll('"', '') !== docSha())) return problem(res, 409, 'conflict', 'policy changed since it was read; reload and retry')
      if (req.headers['if-none-match'] === '*' && st.policy) return problem(res, 409, 'conflict', 'a policy already exists; reload and retry')
      st.policy = text
      st.policyVersion++
      audit({ action: 'policy.apply', target: `v${st.policyVersion}` })
      return send(res, 200, { ...d, version: st.policyVersion })
    }
    if (key === 'GET /v1/audit') {
      const from = Number(url.searchParams.get('from') ?? 0)
      const limit = Number(url.searchParams.get('limit') ?? 100)
      if (limit < 1 || limit > 1000) return problem(res, 400, 'invalid_request', 'limit must be 1..1000')
      const rows = st.audit.filter((e) => e.seq >= from).slice(0, limit)
      if (url.searchParams.get('format') === 'jsonl') {
        if (!needStepUp(req, res)) return // the real server demands a fresh assertion for export (SPEC §4)
        audit({ action: 'audit.export', target: 'audit', decision: 'allow' })
        return send(res, 200, rows.map((r) => JSON.stringify(r)).join('\n') + '\n', { 'Content-Type': 'application/x-ndjson' })
      }
      return send(res, 200, rows)
    }
    if (key === 'POST /v1/audit/verify') return send(res, 200, { ok: true, head_seq: st.audit.length })
    return false
  }
}
