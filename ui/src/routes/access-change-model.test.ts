import { describe, expect, it } from 'vitest'
import { ApiError, FieldFailure, type AccessChangePlan } from './api'
import {
  affectsKind, applyIntent, canConfirm, canGrantTarget, confirmLine, confirmation, effectiveTier, grantablePath, isStale, optionLabel, otherAgents, previewIntent, targetOptions, TIER_CHOICES,
  cleanFolder, folderProblem, ownFolderPath, writeFolderChoices, writeSentence,
} from './access-change-model'

const plan = (o: Partial<AccessChangePlan> = {}, reach: Partial<AccessChangePlan['reach']> = {}): AccessChangePlan => ({
  plan_digest: 'd'.repeat(64), policy_version: 3, policy_sha256: 's', action: 'grant', profile: 'hermes', diff: [], diff_text: '+ x\n',
  reach: { newly_usable: [], no_longer_usable: [], tier_changed: [], total_newly_usable: 12, truncated: false, warn: true, ...reach },
  affects: { profiles: ['hermes'], agents: [], can_split: false }, flags: [], confirm_required: false, notes: [], ...o,
})
const agent = (id: string, name: string) => ({ id, name, origin: 'enrollment' as const, status: 'active' as const })

describe('tier choices and preselection (v22)', () => {
  it('offers the three tiers in the operator wording', () => {
    expect(TIER_CHOICES.map((c) => c.label)).toEqual(['Immediately', 'Ask me each time', 'No'])
  })
  it('preselects nothing for an unprotected path', () => {
    expect(effectiveTier(null, false)).toBeNull()
  })
  it('preselects ask for a protected path', () => {
    expect(effectiveTier(null, true)).toBe('ask')
  })
  it('keeps an explicit pick, even on a protected path', () => {
    expect(effectiveTier('immediate', true)).toBe('immediate')
    expect(effectiveTier('none', false)).toBe('none')
  })
})

describe('previewIntent', () => {
  const t = { path: 'shared/prod/dns', kind: 'folder' as const }
  it('is null for a grant until a tier, a profile and a target exist', () => {
    expect(previewIntent({ action: 'grant', target: t }, { profile: 'hermes', tier: null })).toBeNull()
    expect(previewIntent({ action: 'grant', target: t }, { tier: 'ask' })).toBeNull()
    expect(previewIntent({ action: 'grant', profile: 'hermes' }, { tier: 'ask', target: null })).toBeNull()
  })
  it('builds a grant with exactly one target and the chosen tier', () => {
    expect(previewIntent({ action: 'grant', target: t }, { profile: 'hermes', tier: 'ask' })).toEqual({ action: 'grant', profile: 'hermes', targets: [t], tier: 'ask' })
  })
  it('a revoke needs no tier and carries none', () => {
    expect(previewIntent({ action: 'revoke', profile: 'hermes', target: t }, { tier: 'immediate' })).toEqual({ action: 'revoke', profile: 'hermes', targets: [t] })
  })
  it('own_folder names the agent and defaults to approve', () => {
    expect(previewIntent({ action: 'own_folder', agentId: 'a1', agentName: 'hermes' }, {})).toEqual({ action: 'own_folder', agent_id: 'a1', activate: 'approve' })
    expect(previewIntent({ action: 'own_folder', agentId: 'a1', agentName: 'hermes' }, { activate: 'auto' })).toEqual({ action: 'own_folder', agent_id: 'a1', activate: 'auto' })
  })
})

describe('typed confirmation', () => {
  it('needs nothing for a plain plan', () => {
    const p = plan({ flags: [] })
    expect(confirmation(p)).toEqual({ ack: [], typedCount: null })
    expect(canConfirm(p, { ticked: [], typed: '' })).toBe(true)
  })
  it('a plan that is not loaded can never be confirmed', () => {
    expect(canConfirm(undefined, { ticked: [], typed: '' })).toBe(false)
  })
  it('wide reach needs the tick and the exact number', () => {
    const p = plan({ flags: ['wide_reach'], confirm_required: true }, { total_newly_usable: 50 })
    expect(confirmation(p)).toEqual({ ack: ['wide_reach'], typedCount: 50 })
    expect(canConfirm(p, { ticked: [], typed: '50' })).toBe(false)
    expect(canConfirm(p, { ticked: ['wide_reach'], typed: '' })).toBe(false)
    expect(canConfirm(p, { ticked: ['wide_reach'], typed: '49' })).toBe(false)
    expect(canConfirm(p, { ticked: ['wide_reach'], typed: '50x' })).toBe(false)
    expect(canConfirm(p, { ticked: ['wide_reach'], typed: ' 50 ' })).toBe(true)
  })
  it('a protected path made immediate needs the tick and the typed count too', () => {
    const p = plan({ flags: ['protected_immediate'], confirm_required: true }, { total_newly_usable: 1 })
    expect(canConfirm(p, { ticked: ['protected_immediate'], typed: '' })).toBe(false)
    expect(canConfirm(p, { ticked: [], typed: '1' })).toBe(false)
    expect(canConfirm(p, { ticked: ['protected_immediate'], typed: '1' })).toBe(true)
  })
  it('flags that only inform (shared, missing path, auto activate) never block', () => {
    const p = plan({ flags: ['shared_profile', 'grants_missing_path', 'auto_activate'] })
    expect(canConfirm(p, { ticked: [], typed: '' })).toBe(true)
  })
  it('warns at 10 but only demands typing at the plan\'s own wide_reach flag', () => {
    const p = plan({ flags: [] }, { total_newly_usable: 37, warn: true })
    expect(canConfirm(p, { ticked: [], typed: '' })).toBe(true)
  })
})

describe('applyIntent', () => {
  const base = { action: 'grant' as const, profile: 'hermes', targets: [{ path: 'a/b', kind: 'secret' as const }], tier: 'immediate' as const }
  it('sends only the acknowledgements the plan raised and the typed count', () => {
    const p = plan({ flags: ['wide_reach', 'shared_profile'], confirm_required: true }, { total_newly_usable: 60 })
    expect(applyIntent(base, p, { ticked: ['wide_reach', 'protected_immediate'], typed: '60' })).toEqual({ ...base, acknowledge: ['wide_reach'], confirm_count: 60 })
  })
  it('sends neither for a plain plan', () => {
    expect(applyIntent(base, plan(), { ticked: ['wide_reach'], typed: '9' })).toEqual(base)
  })
})

describe('stale preview', () => {
  it('a 409 is stale; other errors are not', () => {
    expect(isStale(new ApiError(409, 'conflict', 'stale'))).toBe(true)
    expect(isStale(new ApiError(400, 'invalid_request', 'x'))).toBe(false)
    expect(isStale(new Error('boom'))).toBe(false)
  })
})

describe('confirmLine', () => {
  it('repeats the tier in words', () => {
    const ask = { action: 'grant' as const, profile: 'hermes', tier: 'ask' as const }
    expect(confirmLine(ask, plan())).toBe('Confirm: hermes can use 12 secrets, asking you each time.')
    expect(confirmLine({ ...ask, tier: 'immediate' }, plan({}, { total_newly_usable: 1 }))).toBe('Confirm: hermes can use 1 secret, with no approval.')
    expect(confirmLine(ask, plan({}, { total_newly_usable: 0 }))).toContain('0 secrets right now')
  })
  it('says what a removal removes', () => {
    const p = plan({}, { no_longer_usable: [{ path: 'a' }, { path: 'b' }] })
    expect(confirmLine({ action: 'revoke', profile: 'hermes' }, p)).toBe('Confirm: hermes can no longer use 2 secrets. The secret stays; only this access is removed.')
    expect(confirmLine({ action: 'grant', profile: 'hermes', tier: 'none' }, p)).toBe('Confirm: hermes can no longer use 2 secrets. The secret stays; only this access is removed.')
  })
  it('names the folder and the activation for own_folder', () => {
    expect(confirmLine({ action: 'own_folder', activate: 'approve' }, plan(), 'hermes')).toContain('agents/hermes/')
    expect(confirmLine({ action: 'own_folder', activate: 'approve' }, plan(), 'hermes')).toContain('after you approve them')
    expect(confirmLine({ action: 'own_folder', activate: 'auto' }, plan(), 'hermes')).toContain('at once')
  })
})

describe('otherAgents', () => {
  it('excludes the agent the dialog started from', () => {
    const p = plan({ affects: { profiles: ['hermes'], agents: [agent('a1', 'hermes-1'), agent('a2', 'hermes-2')], can_split: true } })
    expect(otherAgents(p, 'a1').map((a) => a.name)).toEqual(['hermes-2'])
    expect(otherAgents(p).map((a) => a.name)).toEqual(['hermes-1', 'hermes-2'])
  })
})

const sec = (path: string, kind = 'api_key', origin: 'operator' | 'agent' = 'operator') => ({ path, kind: kind as never, origin })

describe('targetOptions', () => {
  it('lists the folders that hold secrets, then the secrets; no globs, no single-segment folders', () => {
    const o = targetOptions([sec('shared/prod/dns/TOKEN'), sec('github/pat'), sec('top')])
    expect(o.map((x) => `${x.kind}:${x.path}`)).toEqual(['folder:shared/prod', 'folder:shared/prod/dns', 'secret:github/pat', 'secret:shared/prod/dns/TOKEN'])
    expect(o.some((x) => x.path.includes('*'))).toBe(false)
    expect(optionLabel({ path: 'github/x', kind: 'folder' })).toBe('github/x/  (folder)')
    expect(optionLabel({ path: 'top/a', kind: 'secret' })).toBe('top/a')
  })
  it('leaves out what the server always refuses: restricted/, single segments, ssh_ca and db_admin', () => {
    const o = targetOptions([sec('restricted/a/b'), sec('restricted/x'), sec('a/ca', 'ssh_ca'), sec('a/db', 'db_admin'), sec('a/ok'), sec('a/agent-ca', 'ssh_ca', 'agent'), sec('lone')])
    expect(o.map((x) => `${x.kind}:${x.path}`)).toEqual(['secret:a/agent-ca', 'secret:a/ok'])
  })
})

describe('grantable targets', () => {
  it('mirrors normalizeIntent: two segments or more, never restricted/', () => {
    expect(grantablePath('github')).toBe(false)
    expect(grantablePath('github/pat')).toBe(true)
    expect(grantablePath('restricted/a')).toBe(false)
    expect(grantablePath('restricted')).toBe(false)
    expect(grantablePath('shared/prod/dns')).toBe(true)
  })
  it('refuses never-released kinds', () => {
    expect(canGrantTarget({ path: 'a/ca', kind: 'secret' }, { kind: 'ssh_ca', origin: 'operator' })).toBe(false)
    expect(canGrantTarget({ path: 'a/ca', kind: 'secret' }, { kind: 'ssh_ca', origin: 'agent' })).toBe(true)
    expect(canGrantTarget({ path: 'github', kind: 'folder' })).toBe(false)
    expect(canGrantTarget({ path: 'github/x', kind: 'folder' })).toBe(true)
  })
})

describe('tier moves with no new secret (protected ask <-> immediate)', () => {
  const up = plan({ flags: ['protected_immediate'], confirm_required: true }, { total_newly_usable: 0, tier_changed: [{ path: 'github/pat', from: 'ask', to: 'immediate' }] })
  it('asks for the number of secrets that become immediate, not 0', () => {
    expect(confirmation(up)).toEqual({ ack: ['protected_immediate'], typedCount: 1 })
    expect(canConfirm(up, { ticked: ['protected_immediate'], typed: '0' })).toBe(false)
    expect(canConfirm(up, { ticked: ['protected_immediate'], typed: '1' })).toBe(true)
  })
  it('counts new immediate secrets and widened tiers together', () => {
    const p = plan({ flags: ['protected_immediate'], confirm_required: true }, { total_newly_usable: 2, newly_usable: [{ path: 'a/x', tier: 'immediate' }, { path: 'a/y', tier: 'ask' }], tier_changed: [{ path: 'a/z', from: 'ask', to: 'immediate' }, { path: 'a/w', from: 'immediate', to: 'ask' }] })
    expect(confirmation(p).typedCount).toBe(2)
  })
  it('wide reach keeps the server\'s number', () => {
    expect(confirmation(plan({ flags: ['wide_reach'], confirm_required: true }, { total_newly_usable: 60, tier_changed: [{ path: 'a/z', from: 'ask', to: 'immediate' }] })).typedCount).toBe(60)
  })
  it('the confirm line names the move instead of claiming nothing matches', () => {
    const line = confirmLine({ action: 'grant', profile: 'hermes', tier: 'immediate' }, up)
    expect(line).toBe('Confirm: github/pat moves from ask each time to immediately for hermes.')
    expect(line).not.toContain('matches none')
  })
  it('narrowing immediate to ask says so, and needs no typed number', () => {
    const down = plan({}, { total_newly_usable: 0, tier_changed: [{ path: 'github/pat', from: 'immediate', to: 'ask' }] })
    expect(confirmLine({ action: 'grant', profile: 'hermes', tier: 'ask' }, down)).toBe('Confirm: github/pat moves from immediately to ask each time for hermes.')
    expect(confirmation(down).typedCount).toBeNull()
  })
  it('several moves are counted; new secrets and moves are both said', () => {
    const p = plan({}, { total_newly_usable: 1, tier_changed: [{ path: 'a', from: 'ask', to: 'immediate' }, { path: 'b', from: 'ask', to: 'immediate' }] })
    expect(confirmLine({ action: 'grant', profile: 'hermes', tier: 'immediate' }, p)).toBe('Confirm: hermes can use 1 secret, with no approval, and 2 secrets change how hermes uses them (see the list above).')
  })
})

describe('affectsKind', () => {
  const ag = (id: string, origin: 'legacy' | 'enrollment') => ({ id, name: id, origin, status: 'active' as const })
  const of = (agents: ReturnType<typeof ag>[], can_split: boolean) => plan({ affects: { profiles: ['hermes'], agents, can_split } })
  it('says nothing for a profile used by one agent, whatever can_split is', () => {
    expect(affectsKind(of([ag('a', 'enrollment')], false))).toBe('none')
    expect(affectsKind(of([ag('a', 'legacy')], false))).toBe('none')
  })
  it('enrollment agents get the split wording, legacy ones the ACL wording, mixed both', () => {
    expect(affectsKind(of([ag('a', 'enrollment'), ag('b', 'enrollment')], true))).toBe('split')
    expect(affectsKind(of([ag('a', 'legacy'), ag('b', 'legacy')], false))).toBe('acl')
    expect(affectsKind(of([ag('a', 'legacy'), ag('b', 'enrollment')], true))).toBe('both')
  })
})

describe('write folder', () => {
  const writeHere = { action: 'write_folder' as const, agentId: 'a1', agentName: 'agent-a' }
  it('the default pick is the agent\u2019s own folder and maps to the own_folder intent', () => {
    expect(previewIntent(writeHere, {})).toEqual({ action: 'own_folder', agent_id: 'a1', activate: 'approve' })
    expect(previewIntent(writeHere, { activate: 'auto' })).toEqual({ action: 'own_folder', agent_id: 'a1', activate: 'auto' })
    expect(previewIntent(writeHere, { writeFolder: ownFolderPath('agent-a') })).toEqual({ action: 'own_folder', agent_id: 'a1', activate: 'approve' })
  })
  it('a chosen folder maps to write_folder with no tier, no targets and no profile', () => {
    const i = previewIntent(writeHere, { writeFolder: 'team/builds', tier: 'immediate', profile: 'p', target: { path: 'x/y', kind: 'folder' } })
    expect(i).toEqual({ action: 'write_folder', agent_id: 'a1', folder: 'team/builds', activate: 'approve' })
    expect(i).not.toHaveProperty('tier')
    expect(i).not.toHaveProperty('targets')
    expect(i).not.toHaveProperty('profile')
    expect(previewIntent(writeHere, { writeFolder: 'team/builds', activate: 'auto' })).toMatchObject({ activate: 'auto' })
  })
  it('waits while no usable folder is picked', () => {
    expect(previewIntent(writeHere, { writeFolder: null })).toBeNull()
  })
  it('checks the folder the way the server does', () => {
    expect(folderProblem('team/builds')).toBeNull()
    expect(folderProblem('')).toMatch(/Enter/)
    expect(folderProblem('team')).toMatch(/inside a project/)
    expect(folderProblem('team/*')).toMatch(/wildcard/)
    expect(folderProblem('restricted/x')).toMatch(/restricted/)
    expect(cleanFolder(' /team/builds/ ')).toBe('team/builds')
  })
  it('offers folders that hold secrets, inside a project, never restricted/', () => {
    expect(writeFolderChoices(['github/a', 'team/builds/x', 'team/builds/deep/y', 'restricted/z/k'])).toEqual(['team/builds', 'team/builds/deep'])
  })
  it('the sentence names every agent on the profile and the activation', () => {
    const p = plan({ affects: { profiles: ['hermes'], agents: [agent('a2', 'agent-b'), agent('a1', 'agent-a')], can_split: true } })
    expect(writeSentence('team/builds', 'approve', p)).toBe('agent-a, agent-b can create, rotate and use secrets under `team/builds/**`. New versions go live after you approve them.')
    expect(writeSentence('team/builds', 'auto', p)).toContain('New versions go live at once.')
    expect(confirmLine({ action: 'write_folder', folder: 'team/builds', activate: 'auto' }, p, 'agent-a')).toBe('Confirm: agent-a, agent-b can create, rotate and use secrets under `team/builds/**`. New versions go live at once.')
  })
  it('a field refusal on a 409 is a refusal, not a stale preview', () => {
    expect(isStale(new FieldFailure(409, 'conflict', 'no', { folder: 'no' }, []))).toBe(false)
    expect(isStale(new ApiError(409, 'conflict', 'policy moved'))).toBe(true)
  })
})
