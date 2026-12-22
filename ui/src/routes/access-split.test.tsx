import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'

vi.mock('./api', async (orig) => ({ ...(await orig<typeof import('./api')>()), api: {} }))
import type { AccessAgentView } from './api'
import { AgentAccess } from './access-view'
import { confirmLine, previewIntent, suggestProfileName } from './access-change-model'

afterEach(cleanup)

const ref = (id: string, name: string, origin: 'legacy' | 'enrollment' = 'enrollment') => ({ id, name, origin, status: 'active' as const })
const none = { ask: [], immediate: [], agent_written: [] }
const view = (o: Partial<AccessAgentView> = {}): AccessAgentView => ({
  agent: ref('a1', 'hermes-1'),
  binding: { origin: 'enrollment', profile: 'hermes', via_acl: false, can_change_profile: true },
  policy_version: 3, profile_in_policy: true, shared_with: [ref('a3', 'ccb-1')], truncated: false,
  tiers: none, counts: { immediate: 0, ask: 0, agent_written: 0, of: 5 },
  write: { create_paths: [], rotate_paths: [], use_paths: [], from_profiles: [] },
  services: 0, leases: 0,
  ...o,
})
const acts = (split = vi.fn()) => ({ grant: vi.fn(), revoke: vi.fn(), ownFolder: vi.fn(), split })

describe('"Give this agent its own copy" on the Access section', () => {
  it('is offered for a live enrollment agent whose profile is shared, and opens the split', () => {
    const split = vi.fn()
    render(<AgentAccess view={view()} actions={acts(split)} />)
    fireEvent.click(screen.getByRole('button', { name: 'Give this agent its own copy' }))
    expect(split).toHaveBeenCalledTimes(1)
  })
  it('is not offered when the profile serves only this agent, the agent is revoked, or the screen has no dialog', () => {
    render(<AgentAccess view={view({ shared_with: [] })} actions={acts()} />)
    expect(screen.queryByRole('button', { name: 'Give this agent its own copy' })).toBeNull()
    cleanup()
    render(<AgentAccess view={view({ agent: { ...ref('a1', 'hermes-1'), status: 'revoked' } })} actions={acts()} />)
    expect(screen.queryByRole('button', { name: 'Give this agent its own copy' })).toBeNull()
    cleanup()
    render(<AgentAccess view={view()} actions={{ grant: vi.fn(), revoke: vi.fn(), ownFolder: vi.fn() }} />)
    expect(screen.queryByRole('button', { name: 'Give this agent its own copy' })).toBeNull()
  })
  it('is replaced by the ACL grant snippet and a one-line explanation for a legacy agent', () => {
    const legacy = view({ agent: ref('a1', 'hermes-1', 'legacy'), binding: { origin: 'legacy', profile: 'hermes', via_acl: true, can_change_profile: false } })
    render(<AgentAccess view={legacy} actions={acts()} aclSnippet={<pre data-testid="snippet">grant</pre>} />)
    expect(screen.queryByRole('button', { name: 'Give this agent its own copy' })).toBeNull()
    expect(screen.getByTestId('acl-split-note').textContent).toContain('bound by your tailnet policy')
    expect(screen.getByTestId('snippet')).toBeTruthy()
  })
})

describe('split_profile intent', () => {
  const spec = { action: 'split_profile', agentId: 'a1', agentName: 'Hermes 1', profile: 'hermes' } as const
  it('waits for a valid profile name', () => {
    expect(previewIntent(spec, {})).toBeNull()
    expect(previewIntent(spec, { newProfile: 'Bad Name' })).toBeNull()
    expect(previewIntent(spec, { newProfile: 'hermes-solo' })).toEqual({ action: 'split_profile', agent_id: 'a1', new_profile: 'hermes-solo' })
  })
  it('suggests a name in the profile alphabet', () => {
    expect(suggestProfileName('hermes', 'Hermes 1')).toBe('hermes-hermes-1')
    expect(suggestProfileName('hermes', '!!!')).toBe('hermes')
    expect(suggestProfileName('', '')).toBe('')
  })
  it('confirms in words, with no change of access', () => {
    const plan = { profile: 'hermes', reach: { total_newly_usable: 0 }, affects: { profiles: ['hermes'] } } as never
    expect(confirmLine({ action: 'split_profile', agent_id: 'a1', new_profile: 'hermes-solo' }, plan, 'hermes-1')).toBe(
      "Confirm: hermes-1 moves to its own profile hermes-solo, a copy of hermes. No agent's access changes.",
    )
  })
})
