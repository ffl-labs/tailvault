// Form model for the structured policy editor: draft shapes (strings, so half-typed input is representable),
// conversion to/from the JSON the structured API speaks, summaries, and client validation.
//
// Error keys are dotted paths relative to the submitted object ("tailnet.tags[0]", "leases.pg.ttl",
// "services.github.allow[0].methods"): exactly what the server reports in `fields`, so client and server
// messages land on the same input. `_` holds problems that belong to no single input.
import type { PolicyLease, PolicyProfile, PolicyProfileBody, PolicyRule, PolicySecretRules, PolicyService, PolicyServiceBody } from './api'

export type Errors = Record<string, string>

export const NAME_RE = /^[a-z0-9][a-z0-9_-]{0,62}$/
export const TAG_RE = /^tag:[A-Za-z][A-Za-z0-9-]{0,62}$/
export const SECRET_PATH_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*(\/[A-Za-z0-9._-]+)*$/
const SECRET_GLOB_RE = /^[A-Za-z0-9._*/-]+$/
const ROLE_RE = /^[A-Za-z_][A-Za-z0-9_]{0,62}$/
const PRINCIPAL_RE = /^[a-z_][a-z0-9_-]{0,31}$/
const HOST_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/
const HEADER_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/
const MANAGED_HEADERS = ['host', 'content-length', 'transfer-encoding', 'connection', 'upgrade', 'te', 'trailer']

export const METHODS = ['DELETE', 'GET', 'HEAD', 'OPTIONS', 'PATCH', 'POST', 'PUT']
export const KINDS = ['api_key', 'password', 'db_admin', 'ssh_ca', 'generic']
export const DEFAULT_KINDS = ['api_key', 'password', 'generic']
export const LEASE_MODES = ['dynamic', 'ssh_cert', 'static']

// ---- duration / rate ----

export type DurUnit = 's' | 'm' | 'h'
export interface DurDraft {
  n: string
  unit: DurUnit
}
export type RateUnit = 's' | 'm' | 'h' | 'd'
export interface RateDraft {
  n: string
  per: RateUnit
}
export const emptyDur = (unit: DurUnit = 'm'): DurDraft => ({ n: '', unit })
export const emptyRate = (): RateDraft => ({ n: '', per: 'h' })

const UNIT_S: Record<string, number> = { ns: 1e-9, us: 1e-6, µs: 1e-6, ms: 1e-3, s: 1, m: 60, h: 3600 }

/** Seconds in a Go duration string ("30m", "1h30m0s"); NaN when it is not one. */
export function parseGoDuration(s: string): number {
  const t = s.trim()
  if (!/^([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$/.test(t)) return NaN
  let total = 0
  for (const m of t.matchAll(/([0-9]+(?:\.[0-9]+)?)(ns|us|µs|ms|s|m|h)/g)) total += parseFloat(m[1]) * UNIT_S[m[2]]
  return total
}

export function durFromString(s: string | undefined): DurDraft {
  if (!s) return emptyDur()
  const sec = parseGoDuration(s)
  if (Number.isNaN(sec)) return { n: s, unit: 's' }
  if (sec > 0 && sec % 3600 === 0) return { n: String(sec / 3600), unit: 'h' }
  if (sec > 0 && sec % 60 === 0) return { n: String(sec / 60), unit: 'm' }
  return { n: String(+sec.toFixed(3)), unit: 's' }
}
export const durToString = (d: DurDraft): string | undefined => (d.n.trim() === '' ? undefined : `${d.n.trim()}${d.unit}`)
export const durSeconds = (d: DurDraft): number => (d.n.trim() === '' ? NaN : parseFloat(d.n) * UNIT_S[d.unit])

export function rateFromString(s: string | undefined): RateDraft {
  const m = /^(\d+)\/(s|m|h|d)$/.exec((s ?? '').trim())
  return m ? { n: m[1], per: m[2] as RateUnit } : emptyRate()
}
export const rateToString = (r: RateDraft): string | undefined => (r.n.trim() === '' ? undefined : `${r.n.trim()}/${r.per}`)
const rateError = (r: RateDraft): string | undefined => (r.n.trim() === '' || /^[1-9][0-9]*$/.test(r.n.trim()) ? undefined : 'Enter a whole number greater than 0')

// ---- drafts ----

export interface RuleDraft {
  methods: string[]
  paths: string[]
}
export interface ServiceAccessDraft {
  service: string
  allow: RuleDraft[]
  approve: RuleDraft[]
  rate: RateDraft
}
export interface LeaseDraft {
  name: string
  mode: string
  secret: string
  role: string
  principals: string[]
  ttl: DurDraft
  maxTtl: DurDraft
  approve: boolean
}
export interface WriteRuleDraft {
  paths: string[]
  activate: string // '' = server default (approve)
}
export interface SecretsDraft {
  create: WriteRuleDraft
  rotate: WriteRuleDraft
  usePaths: string[]
  useOperatorPaths: string[]
  useApproveOperatorPaths: string[] // released only after an operator approves; wins over useOperatorPaths
  useFromProfiles: string[] // other profiles whose agent-written secrets this profile may also inject (AUTH-6); default: own writes only
  useSets: string[] // named secret sets (top-level secret_sets) whose operator entries this profile adds to its own; kept as references
  kinds: string[] // empty = server default
  rate: RateDraft
  maxSecrets: string
}
export interface ProfileDraft {
  name: string
  tags: string[]
  enrollment: 'approve' | 'auto'
  keyTtl: DurDraft
  allowReveal: boolean
  services: ServiceAccessDraft[]
  leases: LeaseDraft[]
  secrets: SecretsDraft
}
export interface ServiceDraft {
  name: string
  upstream: string
  hosts: string[]
  injectIn: 'header' | 'query'
  injectName: string
  format: string
  secret: string
  internal: boolean
  logBodies: boolean
  denyQuery: string[]
}

export const emptyRule = (): RuleDraft => ({ methods: ['GET'], paths: ['/**'] })
export const emptyAccess = (service = ''): ServiceAccessDraft => ({ service, allow: [emptyRule()], approve: [], rate: emptyRate() })
export const emptyLease = (): LeaseDraft => ({ name: '', mode: 'dynamic', secret: '', role: '', principals: [], ttl: emptyDur('m'), maxTtl: emptyDur('m'), approve: false })
export const emptySecrets = (): SecretsDraft => ({
  create: { paths: [], activate: '' },
  rotate: { paths: [], activate: '' },
  usePaths: [],
  useOperatorPaths: [],
  useApproveOperatorPaths: [],
  useFromProfiles: [],
  useSets: [],
  kinds: [],
  rate: emptyRate(),
  maxSecrets: '',
})
export const emptyProfile = (): ProfileDraft => ({ name: '', tags: [], enrollment: 'approve', keyTtl: emptyDur('h'), allowReveal: false, services: [], leases: [], secrets: emptySecrets() })
export const emptyService = (): ServiceDraft => ({ name: '', upstream: 'https://', hosts: [], injectIn: 'header', injectName: 'Authorization', format: 'Bearer {{secret}}', secret: '', internal: false, logBodies: false, denyQuery: [] })

const rulesFrom = (rs: PolicyRule[] | null | undefined): RuleDraft[] => (rs ?? []).map((r) => ({ methods: [...(r.methods ?? [])], paths: [...(r.paths ?? [])] }))

export function profileFromServer(p: PolicyProfile | PolicyProfileBody): ProfileDraft {
  const s: PolicySecretRules = p.secrets ?? {}
  return {
    name: p.name,
    tags: [...(p.tailnet?.tags ?? [])],
    enrollment: p.enrollment === 'auto' ? 'auto' : 'approve',
    keyTtl: durFromString(p.key_ttl),
    allowReveal: !!p.allow_reveal,
    services: Object.entries(p.services ?? {}).map(([service, r]) => ({ service, allow: rulesFrom(r.allow), approve: rulesFrom(r.approve), rate: rateFromString(r.rate) })),
    leases: Object.entries(p.leases ?? {}).map(([name, l]) => ({
      name,
      mode: l.mode,
      secret: l.secret ?? '',
      role: l.role ?? '',
      principals: [...(l.principals ?? [])],
      ttl: durFromString(l.ttl),
      maxTtl: durFromString(l.max_ttl),
      approve: !!l.approve,
    })),
    secrets: {
      create: { paths: [...(s.create?.paths ?? [])], activate: s.create?.activate ?? '' },
      rotate: { paths: [...(s.rotate?.paths ?? [])], activate: s.rotate?.activate ?? '' },
      usePaths: [...(s.use?.paths ?? [])],
      useOperatorPaths: [...(s.use?.operator_paths ?? [])],
      useApproveOperatorPaths: [...(s.use?.approve_operator_paths ?? [])],
      useFromProfiles: [...(s.use?.from_profiles ?? [])],
      useSets: [...(s.use?.sets ?? [])],
      kinds: [...(s.kinds ?? [])],
      rate: rateFromString(s.rate),
      maxSecrets: s.max_secrets ? String(s.max_secrets) : '',
    },
  }
}

const rulesTo = (rs: RuleDraft[]): PolicyRule[] => rs.map((r) => ({ methods: r.methods, paths: r.paths.map((x) => x.trim()) }))

export function profileToBody(d: ProfileDraft): PolicyProfileBody {
  const body: PolicyProfileBody = { name: d.name.trim(), tailnet: { tags: d.tags }, enrollment: d.enrollment }
  if (d.enrollment === 'auto') body.key_ttl = durToString(d.keyTtl)
  if (d.allowReveal) body.allow_reveal = true
  body.services = {}
  for (const a of d.services) {
    body.services[a.service] = { allow: rulesTo(a.allow) }
    if (a.approve.length) body.services[a.service].approve = rulesTo(a.approve)
    const rate = rateToString(a.rate)
    if (rate) body.services[a.service].rate = rate
  }
  if (d.leases.length) {
    body.leases = {}
    for (const l of d.leases) {
      const out: PolicyLease = { mode: l.mode, ttl: durToString(l.ttl) ?? '' }
      if (l.secret) out.secret = l.secret
      if (l.mode === 'dynamic' && l.role.trim()) out.role = l.role.trim()
      if (l.mode === 'ssh_cert') out.principals = l.principals.map((x) => x.trim())
      const max = durToString(l.maxTtl)
      if (max) out.max_ttl = max
      if (l.approve || l.mode === 'static') out.approve = true
      body.leases[l.name.trim()] = out
    }
  }
  const s = d.secrets
  const sec: PolicySecretRules = {}
  if (s.create.paths.length) sec.create = { paths: s.create.paths.map((x) => x.trim()), ...(s.create.activate ? { activate: s.create.activate } : {}) }
  if (s.rotate.paths.length) sec.rotate = { paths: s.rotate.paths.map((x) => x.trim()), ...(s.rotate.activate ? { activate: s.rotate.activate } : {}) }
  if (s.usePaths.length || s.useOperatorPaths.length || s.useApproveOperatorPaths.length || s.useFromProfiles.length || s.useSets.length)
    sec.use = {
      ...(s.usePaths.length ? { paths: s.usePaths.map((x) => x.trim()) } : {}),
      ...(s.useOperatorPaths.length ? { operator_paths: s.useOperatorPaths.map((x) => x.trim()) } : {}),
      ...(s.useApproveOperatorPaths.length ? { approve_operator_paths: s.useApproveOperatorPaths.map((x) => x.trim()) } : {}),
      ...(s.useFromProfiles.length ? { from_profiles: s.useFromProfiles.map((x) => x.trim()) } : {}),
      ...(s.useSets.length ? { sets: s.useSets.map((x) => x.trim()) } : {}),
    }
  if (s.kinds.length) sec.kinds = s.kinds
  const rate = rateToString(s.rate)
  if (rate) sec.rate = rate
  if (s.maxSecrets.trim()) sec.max_secrets = Number(s.maxSecrets)
  if (Object.keys(sec).length) body.secrets = sec
  return body
}

export function serviceFromServer(s: PolicyService | PolicyServiceBody): ServiceDraft {
  return {
    name: s.name,
    upstream: s.upstream,
    hosts: [...(s.hosts ?? [])],
    injectIn: s.inject?.query ? 'query' : 'header',
    injectName: s.inject?.query || s.inject?.header || '',
    format: s.inject?.format ?? '',
    secret: s.secret,
    internal: !!s.internal,
    logBodies: !!s.log_bodies,
    denyQuery: [...(s.deny_query ?? [])],
  }
}

export function serviceToBody(d: ServiceDraft): PolicyServiceBody {
  const b: PolicyServiceBody = {
    name: d.name.trim(),
    upstream: d.upstream.trim(),
    inject: { [d.injectIn]: d.injectName.trim(), format: d.format },
    secret: d.secret,
  }
  if (d.hosts.length) b.hosts = d.hosts.map((h) => h.trim())
  if (d.internal) b.internal = true
  if (d.logBodies) b.log_bodies = true
  if (d.denyQuery.length) b.deny_query = d.denyQuery.map((q) => q.trim())
  return b
}

// ---- summaries ----

const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? '' : 's'}`

export function profileSummary(p: PolicyProfile | PolicyProfileBody): string {
  const svc = Object.keys(p.services ?? {}).length
  const lease = Object.keys(p.leases ?? {}).length
  const parts = [`${p.enrollment === 'auto' ? 'auto-enrols' : 'approve to enrol'}`, svc ? plural(svc, 'service') : 'no services']
  if (lease) parts.push(plural(lease, 'lease'))
  if (p.secrets && Object.keys(p.secrets).length) parts.push('writes secrets')
  if (p.allow_reveal) parts.push('can reveal')
  return parts.join(' · ')
}

export function serviceSummary(s: PolicyService | PolicyServiceBody): string {
  const where = s.inject?.query ? `?${s.inject.query}` : s.inject?.header
  return `${s.upstream} · injects ${where ?? 'nothing'}`
}

// ---- validation ----

export const accessKey = (a: ServiceAccessDraft, i: number) => a.service || `#${i}`
export const leaseKey = (l: LeaseDraft, i: number) => l.name.trim() || `#${i}`

function checkGlobPath(p: string): string | undefined {
  const t = p.trim()
  if (!t) return 'Enter a path'
  if (!t.startsWith('/')) return 'Must start with /'
  if (t.length > 1024) return 'At most 1024 characters'
  if (/[?[\]\\{}\s]/.test(t)) return 'No spaces or ? [ ] \\ { }'
  return undefined
}

function checkSecretGlob(p: string): string | undefined {
  const t = p.trim()
  if (!t) return 'Enter a secret path'
  if (t.startsWith('/')) return 'No leading /'
  if (t.length > 200) return 'At most 200 characters'
  if (!SECRET_GLOB_RE.test(t)) return 'Letters, digits, . _ - * and / only'
  return undefined
}

function checkOperatorPath(p: string): string | undefined {
  const base = checkSecretGlob(p)
  if (base) return base
  const seg = p.trim().split('/')
  if (seg[0] === 'restricted') return 'Nothing under restricted/ can be released on demand'
  if (p.includes('**')) return '** is not allowed here; use * for one final segment'
  if (seg.slice(0, -1).some((s) => s.includes('*'))) return 'Only the last segment may be *'
  const literal = seg.filter((s) => !s.includes('*')).length
  if (literal < 2) return 'Name at least two folders, e.g. shared/prod/*'
  if (seg[seg.length - 1] !== '*' && seg[seg.length - 1].includes('*')) return 'The last segment is either * or a plain name'
  return undefined
}

function eachItem(errs: Errors, path: string, items: string[], check: (s: string) => string | undefined) {
  items.forEach((x, i) => {
    const m = check(x)
    if (m) errs[`${path}[${i}]`] = m
  })
}

function checkRules(errs: Errors, path: string, rules: RuleDraft[]) {
  rules.forEach((r, i) => {
    const p = `${path}[${i}]`
    if (!r.methods.length) errs[`${p}.methods`] = 'Pick at least one method'
    if (!r.paths.length) errs[`${p}.paths`] = 'Add at least one path'
    eachItem(errs, `${p}.paths`, r.paths, checkGlobPath)
  })
}

export function validateProfile(d: ProfileDraft, o: { creating: boolean; services?: string[] }): Errors {
  const e: Errors = {}
  if (o.creating || d.name) {
    if (!d.name.trim()) e.name = 'Name is required'
    else if (!NAME_RE.test(d.name.trim())) e.name = 'Lower-case letters, digits, - and _; start with a letter or digit; at most 63 characters'
  }
  if (d.tags.length === 0) e['tailnet.tags'] = 'Pick at least one Tailscale tag'
  eachItem(e, 'tailnet.tags', d.tags, (t) => (TAG_RE.test(t) ? undefined : 'Tags look like tag:name'))
  if (d.enrollment === 'auto') {
    const s = durSeconds(d.keyTtl)
    if (d.keyTtl.n.trim() === '') e.key_ttl = 'Auto-enrolment needs a key lifetime'
    else if (!(s > 0)) e.key_ttl = 'Must be greater than 0'
  }
  const seen = new Set<string>()
  d.services.forEach((a, i) => {
    const k = accessKey(a, i)
    const p = `services.${k}`
    if (!a.service) e[p] = 'Choose a service'
    else if (seen.has(a.service)) e[p] = 'This service is already listed'
    else if (o.services && !o.services.includes(a.service)) e[p] = `Service "${a.service}" is not defined`
    seen.add(a.service)
    checkRules(e, `${p}.allow`, a.allow)
    checkRules(e, `${p}.approve`, a.approve)
    const r = rateError(a.rate)
    if (r) e[`${p}.rate`] = r
  })
  const lnames = new Set<string>()
  d.leases.forEach((l, i) => {
    const p = `leases.${leaseKey(l, i)}`
    const name = l.name.trim()
    if (!name) e[p] = 'Name is required'
    else if (!NAME_RE.test(name)) e[p] = 'Lower-case letters, digits, - and _'
    else if (lnames.has(name)) e[p] = 'A lease with this name already exists'
    lnames.add(name)
    if (!l.secret) e[`${p}.secret`] = 'Choose the secret this lease is built from'
    if (l.mode === 'dynamic') {
      if (!l.role.trim()) e[`${p}.role`] = 'A database role is required'
      else if (!ROLE_RE.test(l.role.trim())) e[`${p}.role`] = 'Letters, digits and _; must not start with a digit'
    }
    if (l.mode === 'ssh_cert') {
      if (l.principals.length === 0) e[`${p}.principals`] = 'Add at least one principal'
      eachItem(e, `${p}.principals`, l.principals, (x) => (PRINCIPAL_RE.test(x.trim()) ? undefined : 'Lower-case login name'))
    }
    const ttl = durSeconds(l.ttl)
    if (l.ttl.n.trim() === '') e[`${p}.ttl`] = 'Lifetime is required'
    else if (!(ttl > 0)) e[`${p}.ttl`] = 'Must be greater than 0'
    else if (l.mode === 'ssh_cert' && ttl > 600) e[`${p}.ttl`] = 'SSH certificates live at most 10 minutes'
    if (l.maxTtl.n.trim() !== '') {
      const max = durSeconds(l.maxTtl)
      if (!(max > 0)) e[`${p}.max_ttl`] = 'Must be greater than 0'
      else if (ttl > 0 && max < ttl) e[`${p}.max_ttl`] = 'Must be at least the lifetime'
      else if (l.mode === 'ssh_cert' && max > 600) e[`${p}.max_ttl`] = 'SSH certificates live at most 10 minutes'
    }
  })
  const s = d.secrets
  eachItem(e, 'secrets.create.paths', s.create.paths, checkSecretGlob)
  eachItem(e, 'secrets.rotate.paths', s.rotate.paths, checkSecretGlob)
  eachItem(e, 'secrets.use.paths', s.usePaths, checkSecretGlob)
  eachItem(e, 'secrets.use.operator_paths', s.useOperatorPaths, checkOperatorPath)
  eachItem(e, 'secrets.use.approve_operator_paths', s.useApproveOperatorPaths, checkOperatorPath)
  eachItem(e, 'secrets.use.sets', s.useSets, (x) => (!NAME_RE.test(x.trim()) ? 'Lower-case letters, digits, - and _' : s.useSets.filter((y) => y.trim() === x.trim()).length > 1 ? 'Listed more than once' : undefined))
  eachItem(e, 'secrets.use.from_profiles', s.useFromProfiles, (x) => (!NAME_RE.test(x.trim()) ? 'Lower-case letters, digits, - and _' : x.trim() === d.name.trim() ? 'A profile always receives its own values; list other profiles only' : undefined))
  const r = rateError(s.rate)
  if (r) e['secrets.rate'] = r
  if (s.maxSecrets.trim() !== '' && !(/^[0-9]+$/.test(s.maxSecrets.trim()) && +s.maxSecrets >= 1 && +s.maxSecrets <= 10000)) e['secrets.max_secrets'] = 'A whole number from 1 to 10000'
  return e
}

export function validateService(d: ServiceDraft, o: { creating: boolean }): Errors {
  const e: Errors = {}
  if (o.creating || d.name) {
    if (!d.name.trim()) e.name = 'Name is required'
    else if (!NAME_RE.test(d.name.trim())) e.name = 'Lower-case letters, digits, - and _; start with a letter or digit; at most 63 characters'
  }
  let host = ''
  try {
    const u = new URL(d.upstream.trim())
    host = u.hostname
    if (u.protocol !== 'https:' && u.protocol !== 'http:') e.upstream = 'Use an https:// URL'
    else if (u.username || u.password) e.upstream = 'No user name or password in the URL'
    else if (u.search || u.hash) e.upstream = 'No query string or fragment'
    else if (u.protocol === 'http:' && !d.internal) e.upstream = 'Plain http needs "Internal service" switched on'
  } catch {
    e.upstream = 'Enter a full URL such as https://api.example.com'
  }
  eachItem(e, 'hosts', d.hosts, (h) => (HOST_RE.test(h.trim()) ? undefined : 'Lower-case host name'))
  if (d.hosts.length && host && !d.hosts.map((h) => h.trim()).includes(host.toLowerCase())) e.hosts = `The list must include the upstream host (${host})`
  const key = d.injectIn === 'header' ? 'inject.header' : 'inject.query'
  const n = d.injectName.trim()
  if (!n) e[key] = d.injectIn === 'header' ? 'Header name is required' : 'Parameter name is required'
  else if (d.injectIn === 'header') {
    if (!HEADER_RE.test(n)) e[key] = 'Not a valid header name'
    else if (MANAGED_HEADERS.includes(n.toLowerCase())) e[key] = `${n} is managed by the broker`
  } else if (/[&=#?\s]/.test(n) || n.length > 128) e[key] = 'No & = # ? or spaces; at most 128 characters'
  const occurrences = d.format.split('{{secret}}').length - 1
  if (occurrences !== 1) e['inject.format'] = 'Must contain {{secret}} exactly once'
  else if (/[\u0000-\u001f\u007f]/.test(d.format)) e['inject.format'] = 'No control characters'
  if (!d.secret) e.secret = 'Choose the secret to inject'
  eachItem(e, 'deny_query', d.denyQuery, (q) => (q.trim() ? undefined : 'Enter a parameter name'))
  return e
}

/** Keep only the entries of `errs` at or below `path` (the path itself, `path.x`, `path[0]`). */
export const errorsUnder = (errs: Errors, path: string): [string, string][] => Object.entries(errs).filter(([k]) => k === path || k.startsWith(path + '.') || k.startsWith(path + '['))
