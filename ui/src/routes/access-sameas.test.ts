// "Same access as…" and "Tidy up: share a list" (policy UX C8): the intents the console builds, the confirm
// sentences, and the overlap heuristic that decides when the tidy-up is offered. The server resolves and enforces;
// nothing here evaluates policy.
import { describe, expect, it } from 'vitest'
import type { AccessChangePlan } from './api'
import { applyIntent, commonAll, commonEntries, confirmLine, overlaps, previewIntent, validSetName, type ChangeSpec } from './access-change-model'

const plan = (o: Partial<AccessChangePlan> = {}): AccessChangePlan => ({
  plan_digest: 'd'.repeat(64), policy_version: 3, policy_sha256: 's', action: 'dedupe', profile: 'hermes', diff: [], diff_text: '',
  reach: { newly_usable: [], no_longer_usable: [], tier_changed: [], total_newly_usable: 0, truncated: false, warn: false },
  affects: { profiles: ['hermes', 'claude-code-builder'], agents: [], can_split: false }, flags: [], confirm_required: false, notes: [], no_access_change: true, ...o,
})

const sameAs: ChangeSpec = { action: 'same_as', agentId: 'agt_1', agentName: 'builder-1', profile: 'claude-code-builder' }
const dedupe: ChangeSpec = { action: 'dedupe', profile: 'hermes' }

describe('previewIntent: same_as', () => {
  it('waits for a source profile and a mode: nothing is preselected', () => {
    expect(previewIntent(sameAs, {})).toBeNull()
    expect(previewIntent(sameAs, { source: 'hermes' })).toBeNull()
    expect(previewIntent(sameAs, { source: 'hermes', mode: null })).toBeNull()
    expect(previewIntent(sameAs, { mode: 'copy' })).toBeNull()
  })
  it('share carries the optional set name and never the copy-only include list', () => {
    expect(previewIntent(sameAs, { source: 'hermes', mode: 'share', include: ['writes'] })).toEqual({ action: 'same_as', agent_id: 'agt_1', source_profile: 'hermes', mode: 'share' })
    expect(previewIntent(sameAs, { source: 'hermes', mode: 'share', setName: 'hermes-list' })).toEqual({ action: 'same_as', agent_id: 'agt_1', source_profile: 'hermes', mode: 'share', set_name: 'hermes-list' })
  })
  it('copy carries the sorted include list and never a set name', () => {
    expect(previewIntent(sameAs, { source: 'hermes', mode: 'copy', setName: 'x', include: ['writes', 'leases'] })).toEqual({ action: 'same_as', agent_id: 'agt_1', source_profile: 'hermes', mode: 'copy', include: ['leases', 'writes'] })
    expect(previewIntent(sameAs, { source: 'hermes', mode: 'copy' })).toEqual({ action: 'same_as', agent_id: 'agt_1', source_profile: 'hermes', mode: 'copy' })
  })
})

describe('previewIntent: dedupe', () => {
  it('needs a partner and a valid set name', () => {
    expect(previewIntent(dedupe, { withProfiles: [], setName: 'shared-secrets' })).toBeNull()
    expect(previewIntent(dedupe, { withProfiles: ['claude-code-builder'], setName: '' })).toBeNull()
    expect(previewIntent(dedupe, { withProfiles: ['claude-code-builder'], setName: 'Not A Name' })).toBeNull()
    expect(previewIntent(dedupe, { withProfiles: ['hermes'], setName: 'shared-secrets' })).toBeNull() // itself is not a partner
  })
  it('names the profile first, then its partners', () => {
    expect(previewIntent(dedupe, { withProfiles: ['claude-code-builder', 'ci'], setName: 'shared-secrets' })).toEqual({ action: 'dedupe', profiles: ['hermes', 'claude-code-builder', 'ci'], set_name: 'shared-secrets' })
  })
})

describe('validSetName', () => {
  it('matches the server rule', () => {
    expect(validSetName('shared-secrets')).toBe(true)
    expect(validSetName('a')).toBe(true)
    for (const bad of ['', '-x', 'Shared', 'a b', 'a'.repeat(64)]) expect(validSetName(bad)).toBe(false)
  })
})

describe('confirmLine for the set actions', () => {
  it('dedupe says no agent’s access changes when the plan says so', () => {
    const i = previewIntent(dedupe, { withProfiles: ['claude-code-builder'], setName: 'shared-secrets' })!
    expect(confirmLine(i, plan())).toBe('Confirm: hermes, claude-code-builder share the list shared-secrets. No agent\'s access changes.')
    expect(confirmLine(i, plan({ no_access_change: false }))).toBe('Confirm: hermes, claude-code-builder share the list shared-secrets.')
  })
  it('same_as names the agent, the mode and the secrets gained', () => {
    const share = previewIntent(sameAs, { source: 'hermes', mode: 'share' })!
    const p = plan({ action: 'same_as', profile: 'claude-code-builder', no_access_change: false, reach: { newly_usable: [], no_longer_usable: [], tier_changed: [], total_newly_usable: 4, truncated: false, warn: false } })
    expect(confirmLine(share, p, 'builder-1')).toBe('Confirm: builder-1 follows hermes\'s secret list, and can use 4 more secrets.')
    const copy = previewIntent(sameAs, { source: 'hermes', mode: 'copy' })!
    expect(confirmLine(copy, plan({ action: 'same_as', no_access_change: true }), 'builder-1')).toBe('Confirm: builder-1 gets a copy of hermes\'s secret list.')
  })
})

describe('applyIntent carries only what the plan raised', () => {
  it('adds the acknowledgements a same_as plan demands, and nothing else', () => {
    const i = previewIntent(sameAs, { source: 'hermes', mode: 'copy' })!
    const p = plan({ action: 'same_as', flags: ['protected_immediate'], confirm_required: true, reach: { newly_usable: [{ path: 'a/b', tier: 'immediate' }], no_longer_usable: [], tier_changed: [], total_newly_usable: 1, truncated: false, warn: false } })
    expect(applyIntent(i, p, { ticked: ['protected_immediate'], typed: '1' })).toEqual({ ...i, acknowledge: ['protected_immediate'], confirm_count: 1 })
    expect(applyIntent(i, plan({ action: 'same_as' }), { ticked: ['wide_reach'], typed: '' })).toEqual(i)
  })
})

const prof = (name: string, imm: string[], ask: string[] = []) => ({ name, secrets: { use: { operator_paths: imm, approve_operator_paths: ask } } })
const many = (n: number, p = 'shared/prod/svc') => Array.from({ length: n }, (_, i) => `${p}${i}/*`)

describe('overlap detection (when the tidy-up is offered)', () => {
  const hermes = prof('hermes', [...many(20), 'tooling/ops/*'], ['github/pat'])
  const builder = prof('claude-code-builder', many(20), ['github/pat'])
  it('counts the entries two profiles list in the same list', () => {
    expect(commonEntries(hermes, builder)).toBe(21)
    // the same path in the other list is not common: it is a different tier
    expect(commonEntries(prof('a', ['x/y']), prof('b', [], ['x/y']))).toBe(0)
  })
  it('flags near-identical lists, most overlap first', () => {
    const odd = prof('odd', [...many(6), ...many(20, 'other/p')])
    const got = overlaps(hermes, [hermes, builder, odd, prof('empty', [])])
    expect(got.map((o) => o.name)).toEqual(['claude-code-builder'])
    expect(got[0]).toMatchObject({ name: 'claude-code-builder', common: 21 })
    expect(got.every((o) => o.name !== 'hermes' && o.name !== 'empty')).toBe(true)
  })
  it('stays quiet for a few shared entries or a small share of the smaller list', () => {
    expect(overlaps(prof('a', many(30)), [prof('b', many(3))])).toEqual([]) // under 5 in common
    expect(overlaps(prof('a', many(5)), [prof('b', [...many(5), ...many(40, 'x/q')])]).length).toBe(1) // 5 of the smaller list's 5
    expect(overlaps(prof('a', many(20)), [prof('b', [...many(5), ...many(30, 'x/q')])])).toEqual([]) // 5 of 20 is 25 %
  })
  it('counts what all the chosen profiles share', () => {
    expect(commonAll([hermes, builder])).toBe(21)
    expect(commonAll([hermes, builder, prof('c', many(7))])).toBe(7)
    expect(commonAll([hermes])).toBe(0)
  })
  it('profiles with no secret lists at all are fine', () => {
    expect(overlaps({ name: 'x' }, [{ name: 'y' }])).toEqual([])
  })
})
