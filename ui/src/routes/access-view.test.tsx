import { cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'

vi.mock('./api', async (orig) => ({ ...(await orig<typeof import('./api')>()), api: {} }))
import type { AccessAgentView, AccessRow, AccessSecretView } from './api'
import { AgentAccess, FOLDER_COLLAPSE_AFTER, SecretAccess, TierChip, ViaPopover, countSummary, groupByFolder, rowTier, viaText, writeSummary } from './access-view'

afterEach(cleanup)

const row = (o: Partial<AccessRow> = {}): AccessRow => ({ path: 'shared/prod/dns/TOKEN', kind: 'api_key', origin: 'operator', class: 'operator', tier: 'immediate', via: 'shared/prod/dns/*', protected: false, ...o })
const ref = (id: string, name: string) => ({ id, name, origin: 'enrollment' as const, status: 'active' as const })
const counts = (o: Partial<AccessSecretView['profiles'][0]['counts']> = {}) => ({ immediate: 0, ask: 0, agent_written: 0, of: 1, ...o })

const secretView = (o: Partial<AccessSecretView> = {}): AccessSecretView => ({
  scope: 'secret', path: 'shared/prod/dns/TOKEN', policy_version: 3, protected: false, subfolders: [], truncated: false,
  secrets: [{ path: 'shared/prod/dns/TOKEN', kind: 'api_key', origin: 'operator', usable: true, protected: false, never_released: false }],
  profiles: [
    { profile: 'hermes', agents: [ref('a1', 'hermes-1'), ref('a2', 'hermes-2')], counts: counts({ immediate: 1 }), rows: [row()] },
    { profile: 'claude-code-builder', agents: [ref('a3', 'ccb-1')], counts: counts({ ask: 1 }), rows: [row({ tier: 'ask', via: 'shared/prod/dns/TOKEN' })] },
  ],
  no_access_profiles: ['ci', 'reporting', 'ops'],
  ...o,
})

describe('rowTier / viaText', () => {
  it('maps class and tier to one key', () => {
    expect(rowTier(row())).toBe('immediate')
    expect(rowTier(row({ tier: 'ask' }))).toBe('ask')
    expect(rowTier(row({ class: 'agent_written', tier: undefined }))).toBe('agent_written')
  })
  it('names the profile, the list and the deciding entry', () => {
    expect(viaText(row(), 'hermes')).toBe('Profile hermes lists shared/prod/dns/* under secrets.use.operator_paths, so it is released immediately.')
    expect(viaText(row({ tier: 'ask', via: 'x/y' }), 'hermes')).toContain('secrets.use.approve_operator_paths, so each use needs your approval')
    expect(viaText(row({ via: undefined }), 'hermes')).toBe('Granted by profile hermes (operator_paths).')
    expect(viaText(row({ class: 'agent_written', tier: undefined, via: 'agent/*' }), 'hermes')).toContain('agents wrote')
  })
  it('attributes a set-granted entry to the set, not to the profile', () => {
    const imm = viaText(row({ via_set: 'set:dns-ops' }), 'hermes')
    expect(imm).toBe('Profile hermes gets shared/prod/dns/* through secret set dns-ops (operator_paths), so it is released immediately.')
    expect(imm).not.toContain('lists')
    const ask = viaText(row({ tier: 'ask', via: 'x/y', via_set: 'set:a,set:b' }), 'hermes')
    expect(ask).toBe('Profile hermes gets x/y through secret sets a, b (approve_operator_paths), so each use needs your approval.')
  })
})

describe('TierChip', () => {
  it('uses the operator wording, not config keys', () => {
    render(<><TierChip tier="immediate" /><TierChip tier="ask" /></>)
    expect(screen.getByText('Immediately')).toBeTruthy()
    expect(screen.getByText('Ask me each time')).toBeTruthy()
  })
})

describe('ViaPopover', () => {
  it('opens on click, closes on Escape and outside click', () => {
    render(<div><ViaPopover row={row()} profile="hermes" /><p>outside</p></div>)
    const btn = screen.getByRole('button', { name: /via shared\/prod\/dns\/\*/ })
    expect(btn.getAttribute('aria-expanded')).toBe('false')
    expect(screen.queryByTestId('via-panel')).toBeNull()
    fireEvent.click(btn)
    expect(btn.getAttribute('aria-expanded')).toBe('true')
    expect(screen.getByTestId('via-panel').textContent).toContain('Profile hermes')
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(screen.queryByTestId('via-panel')).toBeNull()
    fireEvent.click(btn)
    fireEvent.mouseDown(screen.getByText('outside'))
    expect(screen.queryByTestId('via-panel')).toBeNull()
  })
})

describe('SecretAccess (secret)', () => {
  it('lists profiles by tier with agent counts, via, and the no-access summary', () => {
    render(<SecretAccess view={secretView()} />)
    const h = screen.getByTestId('who-hermes')
    expect(within(h).getByText('Immediately')).toBeTruthy()
    expect(h.textContent).toContain('2 agents: hermes-1, hermes-2')
    expect(screen.getByTestId('who-claude-code-builder').textContent).toContain('1 agent: ccb-1')
    expect(within(screen.getByTestId('who-claude-code-builder')).getByText('Ask me each time')).toBeTruthy()
    expect(screen.getByTestId('no-access').textContent).toBe('Nobody else. 3 other profiles (ci, reporting, ops) have no access.')
    expect(screen.queryByTestId('protected-badge')).toBeNull()
  })
  it('immediate is listed before ask', () => {
    render(<SecretAccess view={secretView()} />)
    const lists = screen.getAllByRole('list')
    expect(lists[0].getAttribute('aria-label')).toBe('Immediately')
    expect(lists[1].getAttribute('aria-label')).toBe('Ask me each time')
  })
  it('says so when nothing is released, and for never-released kinds', () => {
    const { rerender } = render(<SecretAccess view={secretView({ profiles: [], no_access_profiles: ['a'] })} />)
    expect(screen.getByTestId('nobody')).toBeTruthy()
    rerender(<SecretAccess view={secretView({ profiles: [], secrets: [{ path: 'p', kind: 'ssh_ca', origin: 'operator', usable: true, protected: false, never_released: true }] })} />)
    expect(screen.getByTestId('never-released').textContent).toContain('Not released to agents under any policy')
    expect(screen.queryByTestId('nobody')).toBeNull()
  })
  it('shows the protected flag and the no-policy message', () => {
    render(<SecretAccess view={secretView({ protected: true, policy_version: 0, profiles: [], no_access_profiles: [] })} />)
    expect(screen.getByTestId('protected-badge')).toBeTruthy()
    expect(screen.getByText(/No policy is loaded/)).toBeTruthy()
  })
})

describe('SecretAccess (remove controls)', () => {
  const actions = { grant: vi.fn(), revoke: vi.fn() }
  const check = () => {
    const removes = screen.getAllByRole('button').filter((b) => /remove/i.test(b.textContent ?? ''))
    expect(removes.length).toBeGreaterThan(0)
    for (const b of removes) expect(b.textContent).toMatch(/^Remove (all )?access/)
    for (const b of screen.getAllByRole('button', { hidden: true })) expect(b.textContent).not.toMatch(/delete/i)
  }
  it('secret rows read Remove access and nothing says Delete', () => {
    render(<SecretAccess view={secretView()} actions={actions} />)
    expect(screen.getAllByRole('button', { name: /^Remove access for / }).map((b) => b.textContent)).toEqual(['Remove access', 'Remove access'])
    check()
  })
  it('the folder control reads Remove all access and nothing says Delete', () => {
    render(<SecretAccess view={secretView({ scope: 'folder', path: 'a/b', profiles: [{ profile: 'hermes', agents: [ref('a1', 'hermes-1')], counts: counts({ immediate: 1 }), rows: [row({ path: 'a/b/x' })] }] })} actions={actions} />)
    fireEvent.click(screen.getByText('hermes'))
    check()
  })
})

describe('SecretAccess (folder)', () => {
  const rows = [row({ path: 'a/x' }), row({ path: 'a/y', tier: 'ask', protected: true })]
  const folder = secretView({
    scope: 'folder', path: 'a', subfolders: ['sub'],
    secrets: [{ path: 'a/x', kind: 'api_key', origin: 'operator', usable: true, protected: false, never_released: false }, { path: 'a/y', kind: 'api_key', origin: 'operator', usable: true, protected: true, never_released: false }],
    profiles: [{ profile: 'hermes', agents: [ref('a1', 'hermes-1')], counts: counts({ immediate: 1, ask: 1, of: 2 }), rows }],
    no_access_profiles: [],
  })
  it('summarises counts per profile and expands to per-secret rows', () => {
    expect(countSummary(counts({ immediate: 12, ask: 2, of: 12 }))).toBe('12 of 12 immediately, 2 of 12 ask')
    render(<SecretAccess view={folder} />)
    const d = screen.getByTestId('who-hermes')
    expect(d.textContent).toContain('1 of 2 immediately, 1 of 2 ask')
    expect(d.textContent).toContain('a/x')
    expect(within(d).getAllByTestId('protected-badge')).toHaveLength(1)
    expect(screen.getByText(/Subfolders are not covered: sub/)).toBeTruthy()
  })
})

const agentView = (o: Partial<AccessAgentView> = {}): AccessAgentView => ({
  agent: ref('a1', 'hermes-1'),
  binding: { origin: 'enrollment', profile: 'hermes', via_acl: false, can_change_profile: true },
  policy_version: 3, profile_in_policy: true, shared_with: [ref('a3', 'ccb-1')], truncated: false,
  tiers: { ask: [row({ tier: 'ask', protected: true, via: 'shared/prod/cf/TOKEN', path: 'shared/prod/cf/TOKEN' })], immediate: [row()], agent_written: [] },
  counts: { immediate: 1, ask: 1, agent_written: 0, of: 5 },
  write: { create_paths: ['agents/hermes/**'], create_activate: 'approve', rotate_paths: [], use_paths: [], from_profiles: [] },
  services: 3, leases: 1,
  ...o,
})

describe('AgentAccess', () => {
  it('agent-written hint covers from_profiles reach and says no approval is asked', () => {
    const aw = row({ class: 'agent_written', tier: undefined, via: 'agent/*', path: 'agent/x' })
    render(<AgentAccess view={agentView({ tiers: { ask: [], immediate: [], agent_written: [aw] }, counts: { immediate: 0, ask: 0, agent_written: 1, of: 5 } })} />)
    const hint = within(screen.getByTestId('tier-group-agent_written')).getByText(/Written by an agent/).textContent
    expect(hint).toBe('Written by an agent (this profile, or one it lists under from_profiles); released without asking.')
  })
  it('groups by tier with ask first, shows header, writes, services and leases', () => {
    render(<AgentAccess view={agentView()} />)
    const groups = screen.getAllByTestId(/^tier-group-/)
    expect(groups.map((g) => g.getAttribute('data-testid'))).toEqual(['tier-group-ask', 'tier-group-immediate'])
    expect(within(groups[0]).getByTestId('protected-badge')).toBeTruthy()
    expect(screen.getByTestId('access-header').textContent).toContain('shared with ccb-1 (a change to the profile affects 2 agents)')
    expect(screen.getByTestId('access-header').textContent).toContain('an enrollment')
    expect(screen.getByTestId('access-extras').textContent).toContain('Can create agents/hermes/**: new versions go live after you approve')
    expect(screen.getByTestId('access-extras').textContent).toContain('3 services · 1 lease')
  })
  it('offers "Same access as…" next to Add access, for a live agent only', () => {
    const sameAs = vi.fn()
    const actions = { grant: vi.fn(), revoke: vi.fn(), ownFolder: vi.fn(), sameAs }
    render(<AgentAccess view={agentView()} actions={actions} />)
    fireEvent.click(screen.getByRole('button', { name: 'Same access as…' }))
    expect(sameAs).toHaveBeenCalledTimes(1)
    cleanup()
    render(<AgentAccess view={agentView({ agent: { ...agentView().agent, status: 'revoked' } })} actions={actions} />)
    expect(screen.queryByRole('button', { name: 'Same access as…' })).toBeNull()
    cleanup()
    render(<AgentAccess view={agentView()} actions={{ grant: vi.fn(), revoke: vi.fn(), ownFolder: vi.fn() }} />)
    expect(screen.queryByRole('button', { name: 'Same access as…' })).toBeNull() // a screen without the dialog does not show it
  })
  it('offers one \"Let this agent write here\" entry, also when the agent already has its own folder', () => {
    const ownFolder = vi.fn()
    render(<AgentAccess view={agentView()} actions={{ grant: vi.fn(), revoke: vi.fn(), ownFolder }} />)
    expect(screen.queryByRole('button', { name: /own folder/i })).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Let this agent write here' }))
    expect(ownFolder).toHaveBeenCalledTimes(1)
    cleanup()
    render(<AgentAccess view={agentView({ agent: { ...agentView().agent, status: 'revoked' } })} actions={{ grant: vi.fn(), revoke: vi.fn(), ownFolder }} />)
    expect(screen.queryByRole('button', { name: 'Let this agent write here' })).toBeNull()
  })
  it('every access-removal control reads Remove access and none says Delete', () => {
    render(<AgentAccess view={agentView()} actions={{ grant: vi.fn(), revoke: vi.fn(), ownFolder: vi.fn() }} />)
    const btns = screen.getAllByRole('button').filter((b) => /remove/i.test(b.textContent ?? ''))
    expect(btns.length).toBeGreaterThan(0)
    for (const b of btns) {
      expect(b.textContent).toMatch(/^Remove (all )?access/)
      expect(b.textContent).not.toMatch(/delete/i)
    }
    for (const b of screen.getAllByRole('button', { hidden: true })) expect(b.textContent).not.toMatch(/delete/i)
  })
  it('says an ACL-bound agent is bound by the tailnet ACL', () => {
    render(<AgentAccess view={agentView({ shared_with: [], binding: { origin: 'legacy', profile: 'hermes', via_acl: true, can_change_profile: false } })} />)
    expect(screen.getByTestId('access-header').textContent).toContain('used by this agent only')
    expect(screen.getByTestId('access-header').textContent).toContain('tailnet ACL grant')
  })
  it('reaches nothing / revoked / profile missing', () => {
    const none = { ask: [], immediate: [], agent_written: [] }
    const zero = { immediate: 0, ask: 0, agent_written: 0, of: 5 }
    const { rerender } = render(<AgentAccess view={agentView({ tiers: none, counts: zero })} />)
    expect(screen.getByTestId('reaches-nothing')).toBeTruthy()
    rerender(<AgentAccess view={agentView({ tiers: none, counts: zero, agent: { ...ref('a1', 'h'), status: 'revoked' } })} />)
    expect(screen.getByText(/revoked and reaches nothing/)).toBeTruthy()
    rerender(<AgentAccess view={agentView({ tiers: none, counts: zero, profile_in_policy: false })} />)
    expect(screen.getByText(/not in the active policy/)).toBeTruthy()
  })
  it('collapses a tier past 10 rows into folders', () => {
    const many = Array.from({ length: FOLDER_COLLAPSE_AFTER + 1 }, (_, i) => row({ path: `f${i % 2}/k${i}` }))
    render(<AgentAccess view={agentView({ tiers: { ask: [], immediate: many, agent_written: [] } })} />)
    const g = screen.getByTestId('tier-group-immediate')
    expect(g.querySelectorAll('details')).toHaveLength(2)
    expect(g.textContent).toContain('f0')
    expect(g.textContent).toContain('(6)')
  })
  it('does not collapse at exactly 10', () => {
    const ten = Array.from({ length: FOLDER_COLLAPSE_AFTER }, (_, i) => row({ path: `f/k${i}` }))
    render(<AgentAccess view={agentView({ tiers: { ask: [], immediate: ten, agent_written: [] } })} />)
    expect(screen.getByTestId('tier-group-immediate').querySelectorAll('details')).toHaveLength(0)
  })
})

describe('helpers', () => {
  it('groupByFolder sorts and groups by parent', () => {
    const g = groupByFolder([row({ path: 'b/x' }), row({ path: 'a/z' }), row({ path: 'a/y' }), row({ path: 'top' })])
    expect(g.map((x) => [x.folder, x.rows.map((r) => r.path)])).toEqual([['a', ['a/y', 'a/z']], ['b', ['b/x']], ['', ['top']]])
  })
  it('writeSummary reads the activation mode', () => {
    expect(writeSummary({ create_paths: ['a/**'], create_activate: 'auto', rotate_paths: ['b/*'], rotate_activate: 'approve', use_paths: [], from_profiles: [] }))
      .toEqual(['Can create a/**: new versions go live at once', 'Can rotate b/*: new versions go live after you approve'])
    expect(writeSummary({ create_paths: [], rotate_paths: [], use_paths: [], from_profiles: [] })).toEqual([])
  })
})
