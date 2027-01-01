// The dialog against a fake api: the v22 case, protected preselection, typed confirmation, one passkey per apply
// (the api's own step-up is exercised in policy tests; here applyAccessChange is the single call that carries it)
// and the 409 reload.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({
  previewAccessChange: vi.fn(),
  applyAccessChange: vi.fn(),
  accessSecret: vi.fn(),
  policyProfiles: vi.fn(),
  secrets: vi.fn(),
  policyLinkTargets: vi.fn(),
}))
vi.mock('./api', async (orig) => ({ ...(await orig<typeof import('./api')>()), api: h }))
import { ApiError, type AccessChangePlan } from './api'
import { AccessChangeDialog } from './access-change'
import type { ChangeSpec } from './access-change-model'

const plan = (o: Partial<AccessChangePlan> = {}, reach: Partial<AccessChangePlan['reach']> = {}): AccessChangePlan => ({
  plan_digest: 'a'.repeat(64), policy_version: 3, policy_sha256: 's', action: 'grant', profile: 'hermes',
  diff: [], diff_text: '+ hermes may now request approved injection of operator-imported secrets at: shared/prod/dns/*\n',
  reach: { newly_usable: [{ path: 'shared/prod/dns/TOKEN', tier: 'ask' }], no_longer_usable: [], tier_changed: [], total_newly_usable: 1, truncated: false, warn: false, ...reach },
  affects: { profiles: ['hermes'], agents: [{ id: 'a1', name: 'hermes-1', origin: 'enrollment', status: 'active' }], can_split: false },
  flags: [], confirm_required: false, notes: [], ...o,
})
const secretView = (isProtected: boolean) => ({ scope: 'folder', path: 'shared/prod/dns', policy_version: 3, protected: isProtected, secrets: [], subfolders: [], profiles: [], no_access_profiles: [], truncated: false })
const target = { path: 'shared/prod/dns', kind: 'folder' as const }
const grant: ChangeSpec = { action: 'grant', profile: 'hermes', target }

function open(spec: ChangeSpec) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(<QueryClientProvider client={qc}><AccessChangeDialog spec={spec} onClose={() => {}} /></QueryClientProvider>)
}
const confirmBtn = () => screen.getByRole('button', { name: 'Confirm with passkey' }) as HTMLButtonElement

beforeEach(() => {
  Object.values(h).forEach((f) => f.mockReset())
  h.accessSecret.mockResolvedValue(secretView(false))
  h.policyProfiles.mockResolvedValue({ version: 3, profiles: [{ name: 'hermes', tailnet: { tags: ['tag:agent-hermes'] }, links: [], dependents: [] }] })
  h.policyLinkTargets.mockResolvedValue({ profiles: [], services: [], secrets: [], tags: [], enums: {}, network: { vault_tag: 'tag:vault-x', cap_agent: 'example.com/cap/agent', port: 9443, broker_port: 0 } })
  h.previewAccessChange.mockResolvedValue(plan())
  h.applyAccessChange.mockResolvedValue({ policy_version: 4, policy_sha256: 's2', plan_digest: 'a'.repeat(64), diff: [], diff_text: '+ done\n' })
})
afterEach(cleanup)

describe('AccessChangeDialog', () => {
  it('v22: an unprotected path starts with no tier, no preview call, and a disabled confirm button', async () => {
    open(grant)
    await waitFor(() => expect(h.accessSecret).toHaveBeenCalled())
    for (const r of screen.getAllByRole('radio')) expect((r as HTMLInputElement).checked).toBe(false)
    expect(confirmBtn().disabled).toBe(true)
    fireEvent.click(confirmBtn())
    expect(h.previewAccessChange).not.toHaveBeenCalled()
    expect(h.applyAccessChange).not.toHaveBeenCalled()
  })

  it('choosing a tier previews with exactly that tier and enables confirm; the diff text is shown verbatim', async () => {
    open(grant)
    await waitFor(() => expect(h.accessSecret).toHaveBeenCalled())
    fireEvent.click(screen.getByRole('radio', { name: /Immediately/ }))
    await screen.findByTestId('diff-text')
    expect(h.previewAccessChange).toHaveBeenCalledWith({ action: 'grant', profile: 'hermes', targets: [target], tier: 'immediate' })
    expect(screen.getByTestId('diff-text').textContent).toContain('+ hermes may now request approved injection of operator-imported secrets at: shared/prod/dns/*')
    await waitFor(() => expect(confirmBtn().disabled).toBe(false))
  })

  it('a protected path preselects "ask me each time" and previews it at once', async () => {
    h.accessSecret.mockResolvedValue(secretView(true))
    open(grant)
    await screen.findByTestId('diff-text')
    expect((screen.getByRole('radio', { name: /Ask me each time/ }) as HTMLInputElement).checked).toBe(true)
    expect(h.previewAccessChange).toHaveBeenCalledWith(expect.objectContaining({ tier: 'ask' }))
    expect(screen.getByTestId('protected-note')).toBeTruthy()
  })

  it('wide reach demands the tick and the typed number, then applies once with them', async () => {
    h.previewAccessChange.mockResolvedValue(plan({ flags: ['wide_reach'], confirm_required: true }, { total_newly_usable: 50, warn: true }))
    open(grant)
    await waitFor(() => expect(h.accessSecret).toHaveBeenCalled())
    fireEvent.click(screen.getByRole('radio', { name: /Ask me each time/ }))
    await screen.findByTestId('reach-warn')
    expect(confirmBtn().disabled).toBe(true)
    fireEvent.click(screen.getByRole('checkbox'))
    expect(confirmBtn().disabled).toBe(true)
    fireEvent.change(screen.getByLabelText('Type 50 to confirm'), { target: { value: '50' } })
    await waitFor(() => expect(confirmBtn().disabled).toBe(false))
    fireEvent.click(confirmBtn())
    await screen.findByTestId('applied-diff')
    expect(h.applyAccessChange).toHaveBeenCalledTimes(1)
    expect(h.applyAccessChange).toHaveBeenCalledWith(
      { action: 'grant', profile: 'hermes', targets: [target], tier: 'ask', acknowledge: ['wide_reach'], confirm_count: 50 },
      'a'.repeat(64),
    )
  })

  it('a profile with one enrollment agent says nothing about ACLs or splits', async () => {
    h.previewAccessChange.mockResolvedValue(plan({ affects: { profiles: ['hermes'], agents: [{ id: 'a1', name: 'hermes-1', origin: 'enrollment', status: 'active' }], can_split: false } }))
    open(grant)
    await waitFor(() => expect(h.accessSecret).toHaveBeenCalled())
    fireEvent.click(screen.getByRole('radio', { name: /Ask me each time/ }))
    await screen.findByTestId('plan')
    expect(screen.queryByTestId('affects')).toBeNull()
    expect(screen.queryByTestId('acl-note')).toBeNull()
  })

  it('two enrollment agents: the split is not available yet, and no ACL text', async () => {
    h.previewAccessChange.mockResolvedValue(plan({ affects: { profiles: ['hermes'], agents: [{ id: 'a1', name: 'hermes-1', origin: 'enrollment', status: 'active' }, { id: 'a2', name: 'hermes-2', origin: 'enrollment', status: 'active' }], can_split: true } }))
    open(grant)
    await waitFor(() => expect(h.accessSecret).toHaveBeenCalled())
    fireEvent.click(screen.getByRole('radio', { name: /Ask me each time/ }))
    expect((await screen.findByTestId('affects')).textContent).toContain('This affects: hermes-1, hermes-2')
    expect(screen.getByTestId('split-note').textContent).toContain('Give this agent its own copy')
    expect(screen.queryByTestId('acl-note')).toBeNull()
  })

  it('lists the profile\'s other agents and shows the real ACL grant for legacy agents', async () => {
    h.previewAccessChange.mockResolvedValue(plan({ affects: { profiles: ['hermes'], agents: [{ id: 'a1', name: 'hermes-1', origin: 'legacy', status: 'active' }, { id: 'a2', name: 'hermes-2', origin: 'legacy', status: 'active' }], can_split: false } }))
    open({ ...grant, agentId: 'a1' })
    await waitFor(() => expect(h.accessSecret).toHaveBeenCalled())
    fireEvent.click(screen.getByRole('radio', { name: /Ask me each time/ }))
    const affects = await screen.findByTestId('affects')
    expect(affects.textContent).toContain('This also affects: hermes-2')
    expect(screen.getByTestId('acl-note').textContent).toContain('tailnet policy')
    // the same snippet the Policy page renders: the profile's tags and the server's network names
    const snippet = await screen.findByLabelText('Tailscale grant snippet')
    await waitFor(() => expect(snippet.textContent).toContain('tag:agent-hermes'))
    expect(snippet.textContent).toContain('tag:vault-x')
    expect(snippet.textContent).toContain('example.com/cap/agent')
    expect(snippet.textContent).toContain('"hermes"')
  })

  it('409 on apply reloads the preview, says so, and asks again with the new digest', async () => {
    h.previewAccessChange.mockResolvedValueOnce(plan()).mockResolvedValue(plan({ plan_digest: 'b'.repeat(64) }))
    h.applyAccessChange.mockRejectedValueOnce(new ApiError(409, 'conflict', 'the plan is stale')).mockResolvedValue({ policy_version: 5, policy_sha256: 's3', plan_digest: 'b'.repeat(64), diff: [], diff_text: '+ done\n' })
    open(grant)
    await waitFor(() => expect(h.accessSecret).toHaveBeenCalled())
    fireEvent.click(screen.getByRole('radio', { name: /Ask me each time/ }))
    await waitFor(() => expect(confirmBtn().disabled).toBe(false))
    fireEvent.click(confirmBtn())
    await screen.findByTestId('stale-note')
    await waitFor(() => expect(h.previewAccessChange).toHaveBeenCalledTimes(2))
    expect(screen.queryByTestId('applied-diff')).toBeNull()
    await waitFor(() => expect(screen.getByTestId('plan').getAttribute('data-digest')).toBe('b'.repeat(64)))
    await waitFor(() => expect(confirmBtn().disabled).toBe(false))
    fireEvent.click(confirmBtn())
    await screen.findByTestId('applied-diff')
    expect(h.applyAccessChange).toHaveBeenCalledTimes(2)
    expect(h.applyAccessChange.mock.calls[1][1]).toBe('b'.repeat(64))
  })

  it('a non-409 apply error is shown and nothing is reloaded', async () => {
    h.applyAccessChange.mockRejectedValue(new ApiError(400, 'invalid_request', 'acknowledge: needed'))
    open(grant)
    await waitFor(() => expect(h.accessSecret).toHaveBeenCalled())
    fireEvent.click(screen.getByRole('radio', { name: /Ask me each time/ }))
    await waitFor(() => expect(confirmBtn().disabled).toBe(false))
    fireEvent.click(confirmBtn())
    await screen.findByText(/acknowledge: needed/)
    expect(screen.queryByTestId('stale-note')).toBeNull()
    expect(h.previewAccessChange).toHaveBeenCalledTimes(1)
  })

  it('a revoke previews at once with no tier radios', async () => {
    h.previewAccessChange.mockResolvedValue(plan({ action: 'revoke', diff_text: '- hermes may no longer use operator-imported secrets at: shared/prod/dns/*\n' }, { newly_usable: [], total_newly_usable: 0, no_longer_usable: [{ path: 'shared/prod/dns/TOKEN' }] }))
    open({ action: 'revoke', profile: 'hermes', target })
    await screen.findByTestId('diff-text')
    expect(screen.queryAllByRole('radio')).toHaveLength(0)
    expect(h.previewAccessChange).toHaveBeenCalledWith({ action: 'revoke', profile: 'hermes', targets: [target] })
    expect(screen.getByTestId('confirm-line').textContent).toBe('Confirm: hermes can no longer use 1 secret. The secret stays; only this access is removed.')
  })

  it('own folder previews with approve preselected and switches to auto on request', async () => {
    h.previewAccessChange.mockResolvedValue(plan({ action: 'own_folder', diff_text: '+ hermes may now create under agents/hermes/**\n' }))
    open({ action: 'own_folder', agentId: 'a1', agentName: 'hermes' })
    await screen.findByTestId('diff-text')
    expect(h.previewAccessChange).toHaveBeenCalledWith({ action: 'own_folder', agent_id: 'a1', activate: 'approve' })
    expect((screen.getByRole('radio', { name: /After I approve it/ }) as HTMLInputElement).checked).toBe(true)
    fireEvent.click(screen.getByRole('radio', { name: /Automatically/ }))
    await waitFor(() => expect(h.previewAccessChange).toHaveBeenCalledWith({ action: 'own_folder', agent_id: 'a1', activate: 'auto' }))
  })
})
