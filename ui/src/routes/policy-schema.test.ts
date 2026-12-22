import { describe, expect, it } from 'vitest'
import { validatePolicy } from './policy-schema'

const good = `version: 1
profiles:
  b:
    tailnet: { tags: ["tag:agent-claude"] }
    enrollment: approve
    services:
      github:
        allow: [{ methods: [GET], paths: ["/repos/**"] }]
        approve: [{ methods: [DELETE], paths: ["/**"] }]
    leases:
      pg: { mode: dynamic, role: app_rw, ttl: 30m }
services:
  github:
    upstream: https://api.github.com
    inject: { header: Authorization, format: "Bearer {{secret}}" }
    secret: github/pat
`
const msgs = (t: string) => validatePolicy(t).map((i) => i.message)

describe('validatePolicy (api/policy.schema.json)', () => {
  it('accepts a document the schema accepts', () => expect(validatePolicy(good)).toEqual([]))
  it('reports YAML syntax errors with a line', () => {
    const i = validatePolicy('version: 1\nprofiles: [\n')
    expect(i.length).toBeGreaterThan(0)
    expect(i[0].line).toBeGreaterThan(0)
  })
  it('requires profiles.<p>.tailnet (the schema does)', () => {
    const m = msgs(good.replace('    tailnet: { tags: ["tag:agent-claude"] }\n', ''))
    expect(m.some((x) => x.includes('tailnet'))).toBe(true)
  })
  it('rejects a typo such as `alow:` (additionalProperties: false) on the right line', () => {
    const t = good.replace('allow:', 'alow:')
    const issues = validatePolicy(t)
    expect(issues.length).toBeGreaterThan(0)
    expect(issues.some((i) => i.line === t.split('\n').findIndex((l) => l.includes('alow:')) + 1)).toBe(true)
  })
  it('flags bad method, missing secret placeholder and unknown service', () => {
    const m = msgs(good.replace('[GET]', '[FETCH]').replace('{{secret}}', 'x').replace('      github:\n        allow', '      ghost:\n        allow'))
    expect(m.length).toBeGreaterThanOrEqual(3)
    expect(m.some((x) => x.includes('unknown service ghost'))).toBe(true)
  })
  it('enforces patterns: bad profile name, bad secret path, bad tag', () => {
    expect(msgs(good.replace('  b:\n', '  Bad_Name:\n')).length).toBeGreaterThan(0)
    expect(msgs(good.replace('github/pat', '/abs/path')).length).toBeGreaterThan(0)
    expect(msgs(good.replace('tag:agent-claude', 'agent-claude')).length).toBeGreaterThan(0)
  })
  it('requires an integer version and at least profiles or services', () => {
    expect(msgs('version: x\nservices: {}\n').some((x) => /version|integer/i.test(x))).toBe(true)
    expect(validatePolicy('version: 1\n').length).toBeGreaterThan(0)
  })
})

describe('secret_sets (api/policy.schema.json)', () => {
  const withSets = (set: string, ref = 'dns-ops') =>
    good.replace('version: 1\n', `version: 1\nsecret_sets:\n  dns-ops: ${set}\n`).replace('    enrollment: approve\n', `    enrollment: approve\n    secrets: { use: { sets: [${ref}] } }\n`)
  it('accepts a set and a profile that uses it', () => expect(validatePolicy(withSets('{ operator_paths: [\"shared/prod/dns/*\"], approve_operator_paths: [\"shared/prod/cf/TOKEN\"] }'))).toEqual([]))
  it('rejects restricted/ in either list of a set', () => {
    expect(validatePolicy(withSets('{ operator_paths: [\"restricted/prod/x\"] }')).length).toBeGreaterThan(0)
    expect(validatePolicy(withSets('{ approve_operator_paths: [\"restricted/x\"] }')).length).toBeGreaterThan(0)
  })
  it('rejects anything but the two lists in a set (no nesting, no write rules)', () => {
    expect(validatePolicy(withSets('{ paths: [\"a/b\"] }')).length).toBeGreaterThan(0)
    expect(validatePolicy(withSets('{ sets: [other] }')).length).toBeGreaterThan(0)
  })
  it('requires set names and references to match the name rule and be unique', () => {
    expect(validatePolicy(withSets('{ operator_paths: [\"shared/prod/x\"] }', 'Bad_Name')).length).toBeGreaterThan(0)
    expect(validatePolicy(withSets('{ operator_paths: [\"shared/prod/x\"] }', 'dns-ops, dns-ops')).length).toBeGreaterThan(0)
  })
})

describe('restricted/ in operator paths (api/policy.schema.json)', () => {
  const withPaths = (key: string, entry: string) =>
    good.replace('    enrollment: approve\n', `    enrollment: approve\n    secrets: { use: { ${key}: ["${entry}"] } }\n`)
  for (const key of ['operator_paths', 'approve_operator_paths']) {
    it(`rejects restricted/ in ${key}, accepts an ordinary path`, () => {
      expect(validatePolicy(withPaths(key, 'restricted/prod/*')).length).toBeGreaterThan(0)
      expect(validatePolicy(withPaths(key, 'restricted/x')).length).toBeGreaterThan(0)
      expect(validatePolicy(withPaths(key, 'shared/prod/x'))).toEqual([])
    })
  }
})
