import { describe, expect, it } from 'vitest'
import type { PolicyService } from './api'
import { FULL_BODY, FULL_PROFILE } from './policy-fixtures'
import schema from '../../../api/policy.schema.json'
import {
  durFromString,
  emptyAccess,
  emptyLease,
  emptyProfile,
  emptyService,
  errorsUnder,
  parseGoDuration,
  profileFromServer,
  profileSummary,
  profileToBody,
  rateFromString,
  serviceFromServer,
  serviceToBody,
  validateProfile,
  validateService,
} from './policy-model'

describe('durations and rates', () => {
  it('parses Go duration text, including what the server prints (1h30m0s)', () => {
    expect(parseGoDuration('30m')).toBe(1800)
    expect(parseGoDuration('1h30m0s')).toBe(5400)
    expect(parseGoDuration('90s')).toBe(90)
    expect(parseGoDuration('500ms')).toBeCloseTo(0.5)
    expect(Number.isNaN(parseGoDuration('1d'))).toBe(true)
    expect(Number.isNaN(parseGoDuration('forever'))).toBe(true)
  })
  it('picks the largest unit that divides evenly', () => {
    expect(durFromString('24h0m0s')).toEqual({ n: '24', unit: 'h' })
    expect(durFromString('90m')).toEqual({ n: '90', unit: 'm' })
    expect(durFromString('45s')).toEqual({ n: '45', unit: 's' })
    expect(durFromString(undefined).n).toBe('')
  })
  it('reads N/unit rates', () => {
    expect(rateFromString('600/h')).toEqual({ n: '600', per: 'h' })
    expect(rateFromString('').n).toBe('')
  })
})

describe('profile conversion', () => {
  it('opens every schema field of an existing profile and writes it back unchanged', () => {
    const body = profileToBody(profileFromServer(FULL_PROFILE))
    expect(body).toEqual(FULL_BODY)
  })
  it('omits optional blocks that are empty (so nothing is invented)', () => {
    const b = profileToBody({ ...emptyProfile(), name: 'x', tags: ['tag:a'] })
    expect(b).toEqual({ name: 'x', tailnet: { tags: ['tag:a'] }, enrollment: 'approve', services: {} })
  })
  it('summarises a profile in a sentence', () => {
    expect(profileSummary(FULL_PROFILE)).toBe('auto-enrols · 1 service · 3 leases · writes secrets · can reveal')
  })
})

describe('profile validation', () => {
  const ok = () => profileFromServer(FULL_PROFILE)
  it('accepts an existing profile', () => {
    expect(validateProfile(ok(), { creating: false, services: ['github'] })).toEqual({})
  })
  it('requires a name that matches the name rule, a tag, and a shaped tag', () => {
    const e = validateProfile({ ...emptyProfile(), name: 'Bad Name', tags: ['nope'] }, { creating: true })
    expect(e.name).toBeTruthy()
    expect(e['tailnet.tags[0]']).toMatch(/tag:/)
    expect(validateProfile(emptyProfile(), { creating: true })['tailnet.tags']).toBeTruthy()
  })
  it('auto-enrolment needs a positive key lifetime', () => {
    const d = { ...ok(), keyTtl: { n: '', unit: 'h' as const } }
    expect(validateProfile(d, { creating: false }).key_ttl).toBeTruthy()
    expect(validateProfile({ ...d, keyTtl: { n: '0', unit: 'h' } }, { creating: false }).key_ttl).toBeTruthy()
  })
  it('flags undefined, repeated and unchosen services, rules without methods or paths, and bad paths', () => {
    const d = ok()
    d.services = [emptyAccess('ghost'), emptyAccess('github'), emptyAccess('github'), emptyAccess('')]
    d.services[1].allow = [{ methods: [], paths: ['no-slash'] }]
    const e = validateProfile(d, { creating: false, services: ['github'] })
    expect(e['services.ghost']).toMatch(/not defined/)
    expect(e['services.github']).toMatch(/already listed/)
    expect(e['services.#3']).toBeTruthy()
    expect(e['services.github.allow[0].methods']).toBeTruthy()
    expect(e['services.github.allow[0].paths[0]']).toMatch(/\//)
  })
  it('replicates the lease rules: mode-specific fields, ttl ordering, ssh ceiling', () => {
    const d = ok()
    d.leases = [
      { ...emptyLease(), name: 'a', mode: 'dynamic', secret: 's', role: '', ttl: { n: '5', unit: 'm' } },
      { ...emptyLease(), name: 'b', mode: 'ssh_cert', secret: 's', principals: [], ttl: { n: '20', unit: 'm' } },
      { ...emptyLease(), name: 'c', mode: 'static', secret: 's', ttl: { n: '10', unit: 'm' }, maxTtl: { n: '5', unit: 'm' } },
      { ...emptyLease(), name: 'a', mode: 'static', secret: '', ttl: { n: '', unit: 'm' } },
    ]
    const e = validateProfile(d, { creating: false })
    expect(e['leases.a.role']).toBeTruthy()
    expect(e['leases.b.principals']).toBeTruthy()
    expect(e['leases.b.ttl']).toMatch(/10 minutes/)
    expect(e['leases.c.max_ttl']).toMatch(/at least/)
    expect(e['leases.a']).toMatch(/already exists/)
    expect(e['leases.a.secret']).toBeTruthy()
    expect(e['leases.a.ttl']).toBeTruthy()
  })
  it('replicates the secret-write rules, including operator_paths', () => {
    const d = ok()
    d.secrets.create.paths = ['/abs', 'has space']
    d.secrets.useOperatorPaths = ['shared/**', 'one/*', 'a/*/b', 'shared/prod/dns/*']
    d.secrets.maxSecrets = '0'
    d.secrets.rate = { n: '-1', per: 'h' }
    const e = validateProfile(d, { creating: false })
    expect(e['secrets.create.paths[0]']).toBeTruthy()
    expect(e['secrets.create.paths[1]']).toBeTruthy()
    expect(e['secrets.use.operator_paths[0]']).toBeTruthy()
    expect(e['secrets.use.operator_paths[1]']).toMatch(/two folders/)
    expect(e['secrets.use.operator_paths[2]']).toBeTruthy()
    expect(e['secrets.use.operator_paths[3]']).toBeUndefined()
    d.secrets.useOperatorPaths = ['restricted/prod/*', 'restricted/x', 'restricted', 'restrictedx/a/b']
    const eR = validateProfile(d, { creating: false })
    expect(eR['secrets.use.operator_paths[0]']).toMatch(/restricted/)
    expect(eR['secrets.use.operator_paths[1]']).toMatch(/restricted/)
    expect(eR['secrets.use.operator_paths[2]']).toMatch(/restricted/)
    expect(eR['secrets.use.operator_paths[3]']).toBeUndefined()
    d.secrets.useApproveOperatorPaths = ['restricted/prod/K']
    expect(validateProfile(d, { creating: false })['secrets.use.approve_operator_paths[0]']).toMatch(/restricted/)
    d.secrets.useApproveOperatorPaths = ['shared/**', 'shared/prod/root-key']
    const e2 = validateProfile(d, { creating: false })
    expect(e2['secrets.use.approve_operator_paths[0]']).toMatch(/\*\* is not allowed/)
    expect(e2['secrets.use.approve_operator_paths[1]']).toBeUndefined()
    d.name = 'builder'
    d.secrets.useFromProfiles = ['reviewer', 'builder', 'Bad Name']
    const e3 = validateProfile(d, { creating: false })
    expect(e3['secrets.use.from_profiles[0]']).toBeUndefined()
    expect(e3['secrets.use.from_profiles[1]']).toMatch(/own values/)
    expect(e3['secrets.use.from_profiles[2]']).toBeTruthy()
    expect(e['secrets.max_secrets']).toBeTruthy()
    expect(e['secrets.rate']).toBeTruthy()
  })
  it('errorsUnder selects a subtree', () => {
    expect(errorsUnder({ 'a.b': '1', 'a[0]': '2', ab: '3' }, 'a').map(([k]) => k)).toEqual(['a.b', 'a[0]'])
  })
})

const SVC: PolicyService = {
  name: 'github',
  upstream: 'https://api.github.com',
  hosts: ['api.github.com'],
  inject: { header: 'Authorization', format: 'Bearer {{secret}}' },
  secret: 'github/pat',
  internal: false,
  log_bodies: true,
  deny_query: ['_method', 'x'],
  links: [],
  dependents: [],
}

describe('service conversion and validation', () => {
  it('round-trips every service field, header and query injection', () => {
    const { links: _l, dependents: _d, internal: _i, ...want } = SVC
    expect(serviceToBody(serviceFromServer(SVC))).toEqual(want)
    const q = serviceFromServer({ ...SVC, inject: { query: 'key', format: '{{secret}}' } })
    expect(q.injectIn).toBe('query')
    expect(serviceToBody(q).inject).toEqual({ query: 'key', format: '{{secret}}' })
  })
  it('accepts an existing service', () => {
    expect(validateService(serviceFromServer(SVC), { creating: false })).toEqual({})
  })
  it('replicates the upstream, host, header and format rules', () => {
    const d = { ...emptyService(), name: 'BAD', upstream: 'http://example.com', hosts: ['other.example'], injectName: 'Host', format: '{{secret}}{{secret}}' }
    const e = validateService(d, { creating: true })
    expect(e.name).toBeTruthy()
    expect(e.upstream).toMatch(/internal/i)
    expect(e.hosts).toMatch(/example\.com/)
    expect(e['inject.header']).toMatch(/managed/)
    expect(e['inject.format']).toMatch(/exactly once/)
    expect(e.secret).toBeTruthy()
    expect(validateService({ ...d, internal: true, name: 'ok', hosts: [], injectName: 'X-Key', format: '{{secret}}', secret: 's' }, { creating: true })).toEqual({})
    expect(validateService({ ...emptyService(), name: 'x', upstream: 'https://u:p@h.example', secret: 's' }, { creating: true }).upstream).toBeTruthy()
    expect(validateService({ ...emptyService(), name: 'x', upstream: 'not a url', secret: 's' }, { creating: true }).upstream).toBeTruthy()
  })
})

// The forms must carry every field the policy schema defines, or saving an existing entry silently drops
// it (approve_operator_paths once did: a T0 secret also under operator_paths was then released without
// approval). Every leaf of the schema's profile and service definitions must survive the form round trip.
type Schema = { $ref?: string; properties?: Record<string, Schema>; additionalProperties?: boolean | Schema; items?: Schema }
const defs = (schema as unknown as { $defs: Record<string, Schema> }).$defs
const deref = (s: Schema): Schema => (s.$ref ? deref(defs[s.$ref.replace('#/$defs/', '')]) : s)
function schemaLeaves(s: Schema, prefix: string, out: string[] = []): string[] {
  const n = deref(s)
  if (n.properties) for (const [k, v] of Object.entries(n.properties)) schemaLeaves(v, prefix ? `${prefix}.${k}` : k, out)
  else if (n.additionalProperties && typeof n.additionalProperties === 'object') schemaLeaves(n.additionalProperties, `${prefix}.*`, out)
  else if (n.items && deref(n.items).properties) schemaLeaves(n.items, `${prefix}[]`, out)
  else out.push(prefix)
  return out
}
function present(v: unknown, segs: string[]): boolean {
  if (segs.length === 0) return v !== undefined
  if (v === null || typeof v !== 'object') return false
  const [head, ...rest] = segs
  const o = v as Record<string, unknown>
  if (head === '*' || head === '[]') return Object.values(o).some((x) => present(x, rest))
  return present(o[head], rest)
}
const segsOf = (p: string) => p.replace(/\[\]/g, '.[]').split('.')

describe('schema coverage', () => {
  it('the profile form round trip keeps every schema field', () => {
    const body = profileToBody(profileFromServer(FULL_PROFILE))
    const leaves = schemaLeaves(defs.profile, '')
    expect(leaves).toContain('secrets.use.approve_operator_paths')
    expect(leaves.filter((p) => !present(body, segsOf(p)))).toEqual([])
    expect(body).toEqual(FULL_BODY)
  })
  it('the service form round trip keeps every schema field', () => {
    const full = { ...SVC, internal: true }
    const header = serviceToBody(serviceFromServer(full))
    const query = serviceToBody(serviceFromServer({ ...full, inject: { query: 'key', format: '{{secret}}' } }))
    const missing = schemaLeaves(defs.service, '').filter((p) => !present(header, segsOf(p)) && !present(query, segsOf(p)))
    expect(missing).toEqual([])
  })
})
