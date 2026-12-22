// The "Same access as…" and "Tidy up: share a list" dialogs against a fake api: nothing is previewed until the
// operator has chosen, the preview is the server's plan verbatim, and one passkey-backed apply carries the digest.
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
import type { AccessChangePlan } from './api'
import { AccessChangeDialog } from './access-change'
import type { ChangeSpec } from './access-change-model'

const lists = (imm: string[], ask: string[] = []) => ({ secrets: { use: { operator_paths: imm, approve_operator_paths: ask } } })
const many = (n: number) => Array.from({ length: n }, (_, i) => `shared/prod/svc${i}/*`)
const profile = (name: string, imm: string[], extra: object = {}) => ({ name, tailnet: { tags: [`tag:${name}`] }, links: [], dependents: [], ...lists(imm, ['github/pat']), ...extra })

const dedupePlan: AccessChangePlan = {
  plan_digest: 'b'.repeat(64), policy_version: 3, policy_sha256: 's', action: 'dedupe', profile: 'hermes', diff: [], diff_text: '',
  reach: { newly_usable: [], no_longer_usable: [], tier_changed: [], total_newly_usable: 0, truncated: false, warn: false },
  affects: { profiles: ['hermes', 'claude-code-builder'], agents: [{ id: 'a1', name: 'hermes-1', origin: 'enrollment', status: 'active' }, { id: 'a2', name: 'builder-1', origin: 'enrollment', status: 'active' }], can_split: false },
  flags: [], confirm_required: false, notes: ['21 entries move into the shared list shared-secrets (20 immediate, 1 ask first); each profile keeps its own other entries.'], no_access_change: true,
}
const sameAsPlan: AccessChangePlan = {
  ...dedupePlan, plan_digest: 'c'.repeat(64), action: 'same_as', profile: 'claude-code-builder', no_access_change: false,
  diff_text: '+ claude-code-builder may now inject operator-imported secrets at: tooling/ops/*\n',
  reach: { newly_usable: [{ path: 'tooling/ops/KEY', class: 'operator', tier: 'immediate' }], no_longer_usable: [], tier_changed: [], total_newly_usable: 1, truncated: false, warn: false },
  affects: { profiles: ['claude-code-builder', 'hermes'], agents: [{ id: 'agt_1', name: 'builder-1', origin: 'enrollment', status: 'active' }], can_split: false },
  notes: ['Profile claude-code-builder follows hermes-secrets.'],
}

function open(spec: ChangeSpec, onApplied = () => {}) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(<QueryClientProvider client={qc}><AccessChangeDialog spec={spec} onClose={() => {}} onApplied={onApplied} /></QueryClientProvider>)
}
const confirmBtn = () => screen.getByRole('button', { name: 'Confirm with passkey' }) as HTMLButtonElement

beforeEach(() => {
  Object.values(h).forEach((f) => f.mockReset())
  h.policyProfiles.mockResolvedValue({
    version: 3,
    profiles: [profile('hermes', [...many(20), 'tooling/ops/*']), profile('claude-code-builder', many(20)), profile('reporting', [])],
    secret_sets: { 'taken-name': { operator_paths: ['x/y'] } },
  })
  h.policyLinkTargets.mockResolvedValue({ profiles: [], services: [], secrets: [], tags: [], enums: {}, network: { vault_tag: 'tag:vault-x', cap_agent: 'example.com/cap/agent', port: 9443, broker_port: 0 } })
  h.previewAccessChange.mockResolvedValue(dedupePlan)
  h.applyAccessChange.mockResolvedValue({ policy_version: 4, policy_sha256: 's2', plan_digest: 'b'.repeat(64), diff: [], diff_text: '(no policy lines change)\n' })
})
afterEach(cleanup)

describe('Tidy up: share a list', () => {
  const spec: ChangeSpec = { action: 'dedupe', profile: 'hermes', with: ['claude-code-builder'] }

  it('previews the pre-picked pair with the default list name, says no agent’s access changes, and applies once', async () => {
    const applied = vi.fn()
    open(spec, applied)
    await screen.findByTestId('no-access-change')
    expect(h.previewAccessChange).toHaveBeenCalledWith({ action: 'dedupe', profiles: ['hermes', 'claude-code-builder'], set_name: 'shared-secrets' })
    expect(screen.getByTestId('no-access-change').textContent).toContain('No agent’s access changes')
    expect(screen.getByTestId('diff-text').textContent).toContain('(no policy lines change)')
    expect(screen.getByTestId('plan-notes').textContent).toContain('21 entries move')
    expect(screen.getByTestId('confirm-line').textContent).toBe("Confirm: hermes, claude-code-builder share the list shared-secrets. No agent's access changes.")
    expect(screen.getByTestId('affects').textContent).toContain('builder-1, hermes-1')
    await waitFor(() => expect(confirmBtn().disabled).toBe(false))
    fireEvent.click(confirmBtn())
    await screen.findByTestId('applied-diff')
    expect(h.applyAccessChange).toHaveBeenCalledTimes(1)
    expect(h.applyAccessChange).toHaveBeenCalledWith({ action: 'dedupe', profiles: ['hermes', 'claude-code-builder'], set_name: 'shared-secrets' }, 'b'.repeat(64))
    expect(applied).toHaveBeenCalled()
  })

  it('without a partner nothing is previewed and confirm is disabled; the heavy overlap is labelled', async () => {
    open({ action: 'dedupe', profile: 'hermes' })
    await screen.findByLabelText(/claude-code-builder/)
    expect(screen.getByTestId('dedupe-pick').textContent).toContain('21 entries in common')
    expect(h.previewAccessChange).not.toHaveBeenCalled()
    expect(confirmBtn().disabled).toBe(true)
    fireEvent.click(screen.getByLabelText(/claude-code-builder/))
    await screen.findByTestId('plan')
    expect(h.previewAccessChange).toHaveBeenCalledTimes(1)
  })

  it('refuses a bad or taken list name before asking the server', async () => {
    open(spec)
    await screen.findByTestId('plan')
    h.previewAccessChange.mockClear()
    const name = screen.getByLabelText('Shared list name')
    fireEvent.change(name, { target: { value: 'Bad Name' } })
    await screen.findByText(/Use lower-case letters/)
    fireEvent.change(name, { target: { value: 'taken-name' } })
    await screen.findByText(/already exists/)
    expect(h.previewAccessChange).not.toHaveBeenCalledWith(expect.objectContaining({ set_name: 'Bad Name' }))
  })
})

describe('Same access as…', () => {
  const spec: ChangeSpec = { action: 'same_as', agentId: 'agt_1', agentName: 'builder-1', profile: 'claude-code-builder' }

  it('v22 for this dialog: nothing is chosen, nothing is previewed, and the agent’s own profile is not offered', async () => {
    open(spec)
    const select = (await screen.findByLabelText('Same access as profile')) as HTMLSelectElement
    await waitFor(() => expect(select.options.length).toBeGreaterThan(1))
    expect([...select.options].map((o) => o.value)).toEqual(['', 'hermes', 'reporting'])
    for (const r of screen.getAllByRole('radio')) expect((r as HTMLInputElement).checked).toBe(false)
    expect(confirmBtn().disabled).toBe(true)
    expect(h.previewAccessChange).not.toHaveBeenCalled()
    fireEvent.change(select, { target: { value: 'hermes' } })
    expect(h.previewAccessChange).not.toHaveBeenCalled() // a profile alone is not enough: share or copy is explicit
  })

  it('share previews and applies exactly what was chosen', async () => {
    h.previewAccessChange.mockResolvedValue(sameAsPlan)
    open(spec)
    const select = (await screen.findByLabelText('Same access as profile')) as HTMLSelectElement
    await waitFor(() => expect(select.options.length).toBeGreaterThan(1))
    fireEvent.change(select, { target: { value: 'hermes' } })
    fireEvent.click(screen.getByRole('radio', { name: /Keep following it/ }))
    await screen.findByTestId('plan')
    expect(h.previewAccessChange).toHaveBeenLastCalledWith({ action: 'same_as', agent_id: 'agt_1', source_profile: 'hermes', mode: 'share' })
    expect(screen.queryByTestId('no-access-change')).toBeNull()
    expect(screen.getByTestId('confirm-line').textContent).toBe("Confirm: builder-1 follows hermes's secret list, and can use 1 more secret.")
    await waitFor(() => expect(confirmBtn().disabled).toBe(false))
    fireEvent.click(confirmBtn())
    await screen.findByTestId('applied-diff')
    expect(h.applyAccessChange).toHaveBeenCalledWith({ action: 'same_as', agent_id: 'agt_1', source_profile: 'hermes', mode: 'share' }, 'c'.repeat(64))
  })

  it('a widening plan with nothing newly usable (a lease, write rules, a path with no secret yet) never says "No agent’s access changes"', async () => {
    h.previewAccessChange.mockResolvedValue({
      ...sameAsPlan, diff_text: '+ claude-code-builder gains lease pg (dynamic, ttl 10m)\n', no_access_change: false,
      reach: { ...sameAsPlan.reach, newly_usable: [], total_newly_usable: 0 },
    })
    open(spec)
    const select = (await screen.findByLabelText('Same access as profile')) as HTMLSelectElement
    await waitFor(() => expect(select.options.length).toBeGreaterThan(1))
    fireEvent.change(select, { target: { value: 'hermes' } })
    fireEvent.click(screen.getByRole('radio', { name: /Start from it/ }))
    await screen.findByTestId('plan')
    expect(screen.queryByTestId('no-access-change')).toBeNull()
    expect(screen.getByTestId('plan').textContent).toContain('gains lease pg')
  })

  it('copy offers services, leases and write rules as separate unticked rows, and sends only what is ticked', async () => {
    h.previewAccessChange.mockResolvedValue(sameAsPlan)
    h.policyProfiles.mockResolvedValue({
      version: 3,
      profiles: [profile('hermes', many(3), { services: { github: {} }, leases: { pg: {}, redis: {} } }), profile('claude-code-builder', many(3))],
    })
    open(spec)
    const select = (await screen.findByLabelText('Same access as profile')) as HTMLSelectElement
    await waitFor(() => expect(select.options.length).toBeGreaterThan(1))
    fireEvent.change(select, { target: { value: 'hermes' } })
    fireEvent.click(screen.getByRole('radio', { name: /Start from it, then diverge/ }))
    await screen.findByTestId('plan')
    expect(h.previewAccessChange).toHaveBeenLastCalledWith({ action: 'same_as', agent_id: 'agt_1', source_profile: 'hermes', mode: 'copy' })
    const inc = screen.getByTestId('same-as-include')
    expect(inc.textContent).toContain('1 service it can call')
    expect(inc.textContent).toContain('2 leases')
    expect(inc.textContent).toContain('agents/builder-1/**')
    for (const c of inc.querySelectorAll('input[type=checkbox]')) expect((c as HTMLInputElement).checked).toBe(false)
    fireEvent.click(screen.getByLabelText(/Write rules, re-derived/))
    await waitFor(() => expect(h.previewAccessChange).toHaveBeenLastCalledWith({ action: 'same_as', agent_id: 'agt_1', source_profile: 'hermes', mode: 'copy', include: ['writes'] }))
  })

  it('a protected release must be ticked and typed before the passkey button works', async () => {
    h.previewAccessChange.mockResolvedValue({ ...sameAsPlan, flags: ['protected_immediate'], confirm_required: true })
    open(spec)
    const select = (await screen.findByLabelText('Same access as profile')) as HTMLSelectElement
    await waitFor(() => expect(select.options.length).toBeGreaterThan(1))
    fireEvent.change(select, { target: { value: 'hermes' } })
    fireEvent.click(screen.getByRole('radio', { name: /Keep following it/ }))
    await screen.findByTestId('plan')
    expect(confirmBtn().disabled).toBe(true)
    fireEvent.click(screen.getByRole('checkbox', { name: /This is protected/ }))
    fireEvent.change(screen.getByLabelText(/Type 1 to confirm/), { target: { value: '1' } })
    await waitFor(() => expect(confirmBtn().disabled).toBe(false))
    fireEvent.click(confirmBtn())
    await screen.findByTestId('applied-diff')
    expect(h.applyAccessChange).toHaveBeenCalledWith(expect.objectContaining({ acknowledge: ['protected_immediate'], confirm_count: 1 }), 'c'.repeat(64))
  })
})
