import { describe, expect, it } from 'vitest'
import type { SecretUse, SecretUseReport } from './api'
import { idlePaths, lastUsedText, noUseText } from './secret-use-model'

const report = (over: Partial<SecretUseReport> = {}): SecretUseReport => ({ audit_since: '2026-01-05T10:00:00Z', idle_days: 90, covers_idle_window: true, secrets: [], ...over })
const use = (over: Partial<SecretUse> = {}): SecretUse => ({ id: 'sec_1', path: 'a/b', uses_90d: 0, referenced_by: [], earlier_references: [], idle: false, ...over })
const ago = (ms: number) => new Date(Date.now() - ms).toISOString()

describe('lastUsedText', () => {
  it('names the agent and the way for a run', () => {
    expect(lastUsedText(use({ last_used_at: ago(3 * 86_400_000), last_used_by: 'agent-a', last_used_via: 'run' }), report())).toBe('Last used 3d ago by agent-a (run)')
  })
  it('labels an operator reveal as such', () => {
    expect(lastUsedText(use({ last_used_at: ago(2 * 3_600_000), last_used_by: 'operator', last_used_via: 'reveal' }), report())).toBe('Last revealed 2h ago by an operator')
  })
  it('says what the log can know when nothing was recorded', () => {
    expect(lastUsedText(use(), report())).toBe('No use recorded in the last 90 days.')
    expect(lastUsedText(use(), report({ covers_idle_window: false }))).toBe('No use recorded since 2026-01-05.')
    expect(noUseText(report({ covers_idle_window: false, audit_since: undefined }))).toBe('No use recorded.')
  })
})

describe('idlePaths', () => {
  it('never keeps a secret that a service or lease references', () => {
    const r = report({ secrets: [use({ path: 'idle/a', idle: true }), use({ id: 'sec_2', path: 'svc/b', idle: true, referenced_by: ['service x'] }), use({ id: 'sec_3', path: 'busy/c' })] })
    expect([...idlePaths(r)]).toEqual(['idle/a'])
  })
  it('never keeps a secret that a service or lease referenced earlier in the period', () => {
    const r = report({ secrets: [use({ path: 'idle/a', idle: true }), use({ id: 'sec_2', path: 'old/b', idle: true, earlier_references: ['service x'] })] })
    expect([...idlePaths(r)]).toEqual(['idle/a'])
  })
})
