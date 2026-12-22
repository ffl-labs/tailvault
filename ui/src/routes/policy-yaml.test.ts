import { describe, expect, it } from 'vitest'
import { parseDocument } from 'yaml'
import { checkMerged, exportAllYaml, exportItemYaml, mergeIntoPolicy, overwrites, parseImport, sha256Hex } from './policy-yaml'
import { listItems } from './policy-advanced'

const active = `# keep me
version: 1
profiles:
  b:
    tailnet: { tags: ["tag:agent-claude"] }
    enrollment: approve
    services:
      github:
        allow: [{ methods: [GET], paths: ["/repos/**"] }]
    leases:
      pg: { mode: dynamic, role: app_rw, ttl: 30m }
services:
  github:
    upstream: https://api.github.com
    inject: { header: Authorization, format: "Bearer {{secret}}" }
    secret: github/pat
`
const js = (t: string) => parseDocument(t).toJS()

describe('policy YAML export/import', () => {
  const { profiles, services } = listItems(active)

  it('exports a profile as a valid fragment without read-only fields', () => {
    const y = exportItemYaml('profile', { ...profiles[0], id: 'x', links: [1], dependents: [2] })
    const v = js(y) as { profiles: Record<string, Record<string, unknown>> }
    expect(Object.keys(v.profiles)).toEqual(['b'])
    expect(v.profiles.b).not.toHaveProperty('id')
    expect(v.profiles.b).not.toHaveProperty('links')
    expect(v.profiles.b).not.toHaveProperty('name')
  })

  it('round trips: export then import yields an identical policy item', () => {
    for (const [kind, it] of [['profile', profiles[0]], ['service', services[0]]] as const) {
      const r = parseImport(exportItemYaml(kind, it))
      expect(r.ok).toBe(true)
      if (!r.ok) continue
      const sec = kind === 'profile' ? 'profiles' : 'services'
      const { name, ...def } = it
      expect(r.value[sec][name as string]).toEqual(def)
    }
  })

  it('round trips the whole policy through export-all and a merge into an empty policy', () => {
    const r = parseImport(exportAllYaml(profiles, services))
    expect(r.ok).toBe(true)
    if (!r.ok) return
    const merged = mergeIntoPolicy(null, r.value)
    const a = js(active) as Record<string, unknown>
    const b = js(merged) as Record<string, unknown>
    expect(b.profiles).toEqual(a.profiles)
    expect(b.services).toEqual(a.services)
    expect(checkMerged(merged)).toEqual([])
  })

  it('merge replaces same-named entries, keeps the rest and comments, and reports overwrites', () => {
    const r = parseImport('version: 1\nservices:\n  github:\n    upstream: https://ghe.example.com\n    inject: { header: Authorization, format: "Bearer {{secret}}" }\n    secret: github/pat\n  other:\n    upstream: https://o.example.com\n    inject: { header: X, format: "{{secret}}" }\n    secret: o/k\n')
    expect(r.ok).toBe(true)
    if (!r.ok) return
    expect(overwrites(active, r.value)).toEqual({ profiles: [], services: ['github'] })
    const merged = mergeIntoPolicy(active, r.value)
    expect(merged).toContain('# keep me')
    const v = js(merged) as { profiles: Record<string, unknown>; services: Record<string, { upstream: string }> }
    expect(v.profiles.b).toEqual((js(active) as { profiles: { b: unknown } }).profiles.b)
    expect(v.services.github.upstream).toBe('https://ghe.example.com')
    expect(Object.keys(v.services).sort()).toEqual(['github', 'other'])
    expect(checkMerged(merged)).toEqual([])
  })

  it('reports syntax errors with line numbers', () => {
    const r = parseImport('profiles:\n  a: [\n')
    expect(r.ok).toBe(false)
    if (!r.ok) {
      expect(r.problems[0].line).toBeGreaterThan(0)
      expect(r.problems[0].message).toMatch(/YAML syntax/)
    }
  })

  it.each([
    ['', /empty/],
    ['- a\n- b\n', /mapping/],
    ['version: 1\nbogus: 1\n', /Unknown top-level key "bogus"/],
    ['version: 0\nprofiles: {a: {}}\n', /Unsupported version/],
    ['version: "2"\nprofiles: {a: {}}\n', /Unsupported version/],
    ['version: 1\nprofiles: [a]\n', /"profiles" must be a mapping/],
    ['version: 1\nprofiles: {a: 3}\n', /profiles\.a must be a mapping/],
    ['version: 1\nprofiles: {}\n', /no profiles or services/],
    ['version: 1\nservices:\n  a: {}\n  a: {}\n', /YAML syntax/],
  ])('rejects %j', (text, re) => {
    const r = parseImport(text)
    expect(r.ok).toBe(false)
    if (!r.ok) expect(r.problems.map((p) => p.message).join('\n')).toMatch(re)
  })

  it('schema problems in the merged result are caught before anything is saved', () => {
    const r = parseImport('version: 1\nprofiles:\n  Bad_Name:\n    enrollment: approve\n')
    expect(r.ok).toBe(true)
    if (r.ok) expect(checkMerged(mergeIntoPolicy(active, r.value)).length).toBeGreaterThan(0)
  })

  it('round trips a profile using secrets.use.operator_paths and the merged doc passes the schema', () => {
    const withOp = `version: 1
profiles:
  b:
    tailnet: { tags: ["tag:agent-claude"] }
    enrollment: approve
    secrets:
      use: { paths: ["app/**"], operator_paths: ["proj/prod/db/*"] }
`
    const { profiles: ps } = listItems(withOp)
    const r = parseImport(exportItemYaml('profile', ps[0]))
    expect(r.ok).toBe(true)
    if (!r.ok) return
    const { name, ...def } = ps[0]
    expect(r.value.profiles[name as string]).toEqual(def)
    const merged = mergeIntoPolicy(withOp, r.value)
    expect(checkMerged(merged)).toEqual([])
    expect((js(merged) as { profiles: unknown }).profiles).toEqual((js(withOp) as { profiles: unknown }).profiles)
  })

  it('accepts version 1 and rejects any other version (as the server does)', () => {
    expect(parseImport('version: 1\nprofiles: {a: {}}\n').ok).toBe(true)
    const r = parseImport('version: 2\nprofiles: {a: {}}\n')
    expect(r.ok).toBe(false)
    if (!r.ok) expect(r.problems[0].message).toContain('version must be 1')
  })

  it('reports an alias bomb as a problem instead of throwing', () => {
    let y = 'a0: &a0 [' + Array(10).fill('x').join(',') + ']\n'
    for (let i = 1; i < 9; i++) y += `a${i}: &a${i} [${Array(10).fill(`*a${i - 1}`).join(',')}]\n`
    const r = parseImport('version: 1\n' + y + 'profiles: {p: {}}\n')
    expect(r.ok).toBe(false)
    if (!r.ok) expect(r.problems.length).toBeGreaterThan(0)
  })

  it('reports an unresolved alias as a problem instead of throwing', () => {
    const r = parseImport('version: 1\nservices:\n  a: *nope\n')
    expect(r.ok).toBe(false)
    if (!r.ok) expect(r.problems[0].message).toMatch(/alias/i)
  })

  it('replacing an anchored entry that is aliased elsewhere does not throw; aliases are expanded', () => {
    const aliased = `version: 1
services:
  github: &gh
    upstream: https://api.github.com
    inject: { header: Authorization, format: "Bearer {{secret}}" }
    secret: github/pat
  gh2: *gh
`
    const r = parseImport('version: 1\nservices:\n  github:\n    upstream: https://ghe.example.com\n    inject: { header: Authorization, format: "Bearer {{secret}}" }\n    secret: github/pat\n')
    expect(r.ok).toBe(true)
    if (!r.ok) return
    const merged = mergeIntoPolicy(aliased, r.value)
    const v = js(merged) as { services: Record<string, { upstream: string }> }
    expect(v.services.github.upstream).toBe('https://ghe.example.com')
    expect(v.services.gh2.upstream).toBe('https://api.github.com')
  })

  it('sha256Hex matches the known digest', async () => {
    expect(await sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
  })
})
