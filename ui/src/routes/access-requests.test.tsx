// The access-request card against a fake api: the agent's reason is text only, the tier defaults to "ask",
// one passkey (approveAccessRequest) carries exactly the plan on screen, and Deny never needs one.
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({ previewAccessRequest: vi.fn(), approveAccessRequest: vi.fn(), rejectAccessRequest: vi.fn() }))
vi.mock('./api', async (orig) => ({ ...(await orig<typeof import('./api')>()), api: h }))
import { ApiError, type AccessChangePlan, type AccessRequestPlan, type AccessRequestView, type AccessRequestWriteFolder } from './api'
import { AccessRequestCard } from './access-requests'

afterEach(cleanup)
beforeEach(() => Object.values(h).forEach((f) => f.mockReset()))

const NOW = Date.parse('2026-01-01T12:00:00Z')
const change = (o: Partial<AccessChangePlan> = {}): AccessChangePlan => ({
  plan_digest: 'c'.repeat(64), policy_version: 3, policy_sha256: 's3', action: 'grant', profile: 'hermes',
  diff: [], diff_text: '+ hermes may now request approved injection of operator-imported secrets at: shared/prod/example/TOKEN\n',
  reach: { newly_usable: [{ path: 'shared/prod/example/TOKEN', tier: 'ask' }], no_longer_usable: [], tier_changed: [], total_newly_usable: 1, truncated: false, warn: false },
  affects: { profiles: ['hermes'], agents: [{ id: 'agt_1', name: 'hermes-1', origin: 'enrollment', status: 'active' }], can_split: false },
  flags: [], confirm_required: false, notes: [], ...o,
})
const plan = (o: Partial<AccessRequestPlan> = {}): AccessRequestPlan => ({
  plan_digest: 'd'.repeat(64), request_id: 'acr_1', tier: 'ask', policy_version: 3, policy_sha256: 's3',
  items: [{ path: 'shared/prod/example/TOKEN', flags: [], resolved: [{ path: 'shared/prod/example/TOKEN', flags: [], protected: false }] }],
  grant_paths: ['shared/prod/example/TOKEN'], approvable: true, change: change(), ...o,
})
const req = (o: Partial<AccessRequestView> = {}): AccessRequestView => ({
  id: 'acr_1', status: 'pending', agent: { id: 'agt_1', name: 'hermes-1', profile: 'hermes', origin: 'enrollment' },
  paths: [{ path: 'shared/prod/example/TOKEN' }], reason: 'Update the DNS record for the demo',
  created_at: new Date(NOW).toISOString(), expires_at: new Date(NOW + 12 * 60_000).toISOString(), plan: plan(), ...o,
})
const show = (r = req(), onDone = vi.fn()) => {
  render(<AccessRequestCard r={r} now={NOW} onDone={onDone} />)
  return onDone
}
const approveBtn = () => screen.getByRole('button', { name: /Approve with passkey/ }) as HTMLButtonElement

describe('AccessRequestCard', () => {
  it('shows the agent, exact paths, the plan, a tier chooser defaulting to ask, and one approve plus a deny', () => {
    show()
    expect(screen.getByTestId('access-request-agent').textContent).toBe('hermes-1')
    expect(screen.getByTestId('access-request-paths').textContent).toContain('shared/prod/example/TOKEN')
    expect((screen.getByLabelText(/Ask me each time/) as HTMLInputElement).checked).toBe(true)
    expect((screen.getByLabelText(/Immediately/) as HTMLInputElement).checked).toBe(false)
    expect(screen.getByTestId('diff-text').textContent).toContain('shared/prod/example/TOKEN')
    expect(screen.getByTestId('confirm-line').textContent).toBe('Confirm: hermes-1 can use 1 secret, asking you each time.')
    expect(screen.getAllByRole('button', { name: /Approve with passkey/ }).length).toBe(1)
    expect(screen.getByRole('button', { name: /^Deny/ })).toBeTruthy()
    expect(h.previewAccessRequest).not.toHaveBeenCalled() // the list already carried the plan
  })

  it('renders the reason as plain text: no markup, no markdown, no links', () => {
    const evil = '<img src=x onerror="alert(1)"> **bold** [click](javascript:alert(1)) <script>alert(2)</script>\nline two'
    const { container } = render(<AccessRequestCard r={req({ reason: evil, agent: { id: 'agt_1', name: '<b>boss</b>', profile: 'hermes' } })} now={NOW} />)
    const q = screen.getByTestId('access-request-reason')
    expect(q.textContent).toBe(evil)
    expect(q.children.length).toBe(0)
    expect(container.querySelector('img, script, a, b, strong')).toBeNull()
    expect(screen.getByTestId('access-request-agent').textContent).toBe('<b>boss</b>')
    expect(screen.getByText(/unverified, written by the agent/)).toBeTruthy()
  })

  it('approves exactly the plan on screen, with the ask tier and no extra fields', async () => {
    const onDone = show()
    h.approveAccessRequest.mockResolvedValue(req({ status: 'approved' }))
    fireEvent.click(approveBtn())
    await waitFor(() => expect(onDone).toHaveBeenCalled())
    expect(h.approveAccessRequest).toHaveBeenCalledTimes(1)
    expect(h.approveAccessRequest).toHaveBeenCalledWith('acr_1', { tier: 'ask', plan_digest: 'd'.repeat(64), policy_version: 3, policy_sha256: 's3' })
    expect(h.rejectAccessRequest).not.toHaveBeenCalled()
  })

  it('choosing Immediately re-fetches the plan for that tier, and a protected path demands its acknowledgement and the typed count', async () => {
    show()
    h.previewAccessRequest.mockResolvedValue(plan({
      tier: 'immediate', plan_digest: 'e'.repeat(64),
      items: [{ path: 'shared/prod/example/TOKEN', flags: [], resolved: [{ path: 'shared/prod/example/TOKEN', flags: [], protected: true }] }],
      change: change({ flags: ['protected_immediate'], confirm_required: true, plan_digest: 'f'.repeat(64) }),
    }))
    fireEvent.click(screen.getByLabelText(/Immediately/))
    await waitFor(() => expect(h.previewAccessRequest).toHaveBeenCalledWith('acr_1', 'immediate'))
    await screen.findByText('This is protected. Release it with no approval.')
    expect(approveBtn().disabled).toBe(true)
    fireEvent.click(screen.getByLabelText(/This is protected/))
    expect(approveBtn().disabled).toBe(true)
    fireEvent.change(screen.getByLabelText('Type 1 to confirm'), { target: { value: '1' } })
    expect(approveBtn().disabled).toBe(false)
    h.approveAccessRequest.mockResolvedValue(req({ status: 'approved' }))
    fireEvent.click(approveBtn())
    await waitFor(() => expect(h.approveAccessRequest).toHaveBeenCalled())
    expect(h.approveAccessRequest).toHaveBeenCalledWith('acr_1', { tier: 'immediate', plan_digest: 'e'.repeat(64), policy_version: 3, policy_sha256: 's3', acknowledge: ['protected_immediate'], confirm_count: 1 })
  })

  it('a 409 shows the notice, re-fetches the plan and does not retry the approval', async () => {
    show()
    h.approveAccessRequest.mockRejectedValue(new ApiError(409, 'conflict', 'policy moved'))
    h.previewAccessRequest.mockResolvedValue(plan({ plan_digest: '9'.repeat(64), policy_version: 4 }))
    fireEvent.click(approveBtn())
    await screen.findByTestId('access-request-conflict')
    await waitFor(() => expect(h.previewAccessRequest).toHaveBeenCalledWith('acr_1', 'ask'))
    expect(h.approveAccessRequest).toHaveBeenCalledTimes(1)
  })

  it('Deny rejects with no passkey call and leaves the policy alone', async () => {
    const onDone = show()
    h.rejectAccessRequest.mockResolvedValue(req({ status: 'rejected' }))
    fireEvent.click(screen.getByRole('button', { name: /^Deny/ }))
    await waitFor(() => expect(onDone).toHaveBeenCalled())
    expect(h.rejectAccessRequest).toHaveBeenCalledWith('acr_1')
    expect(h.approveAccessRequest).not.toHaveBeenCalled()
  })

  it('flagged entries are shown, and a request with nothing approvable cannot be approved', () => {
    show(req({
      plan: plan({
        approvable: false, blocked: 'every path is flagged', grant_paths: [], change: undefined,
        items: [
          { path: 'restricted/x', flags: ['restricted'], resolved: [] },
          { path: 'shared/prod/example/GONE', flags: [], resolved: [{ path: 'shared/prod/example/GONE', flags: ['missing_path'], protected: false }] },
        ],
      }),
    }))
    expect(screen.getByText('restricted: never granted')).toBeTruthy()
    expect(screen.getByText('no such secret')).toBeTruthy()
    expect(screen.getByTestId('access-request-blocked').textContent).toContain('every path is flagged')
    expect(approveBtn().disabled).toBe(true)
    expect((screen.getByRole('button', { name: /^Deny/ }) as HTMLButtonElement).disabled).toBe(false)
  })

  it('a folder is shown with a trailing slash and its literal children', () => {
    show(req({
      paths: [{ folder: 'shared/prod/dns' }],
      plan: plan({ items: [{ folder: 'shared/prod/dns', flags: [], resolved: [{ path: 'shared/prod/dns/A', flags: [], protected: false }, { path: 'shared/prod/dns/B', flags: ['already_granted'], protected: true }] }] }),
    }))
    const t = screen.getByTestId('access-request-paths').textContent ?? ''
    expect(t).toContain('shared/prod/dns/')
    expect(t).toContain('2 secrets inside now')
    expect(t).toContain('shared/prod/dns/A')
    expect(t).toContain('already granted')
    expect(t).toContain('protected')
  })

  it('names the other agents that share the profile', () => {
    show(req({ plan: plan({ change: change({ affects: { profiles: ['hermes'], agents: [{ id: 'agt_1', name: 'hermes-1', origin: 'enrollment', status: 'active' }, { id: 'agt_2', name: 'hermes-2', origin: 'legacy', status: 'active' }], can_split: false } }) }) }))
    expect(screen.getByTestId('access-request-shared').textContent).toContain('hermes-2')
  })

  it('an expired request offers no decision, and a request without a plan previews once', async () => {
    show(req({ expires_at: new Date(NOW - 1000).toISOString() }))
    expect(screen.queryByRole('button', { name: /Approve with passkey/ })).toBeNull()
    expect(screen.getByText(/expired/, { selector: 'span.text-sm' })).toBeTruthy()
    cleanup()
    h.previewAccessRequest.mockResolvedValue(plan())
    show(req({ plan: undefined }))
    await waitFor(() => expect(h.previewAccessRequest).toHaveBeenCalledTimes(1))
    expect(h.previewAccessRequest).toHaveBeenCalledWith('acr_1', 'ask')
  })
})

describe('access request for a write folder', () => {
  const agents = [{ id: 'agt_1', name: 'agent-a', origin: 'enrollment' as const, status: 'active' as const }, { id: 'agt_2', name: 'agent-b', origin: 'enrollment' as const, status: 'active' as const }]
  const wf = (o: Partial<AccessRequestWriteFolder> = {}): AccessRequestWriteFolder => ({ folder: 'team/builds', activate: 'approve', flags: [], operator_secrets: 0, agents, ...o })
  const writeOnly = (p: Partial<AccessRequestPlan> = {}, r: Partial<AccessRequestView> = {}) => req({
    paths: [], write_folder: 'team/builds',
    plan: plan({ items: [], grant_paths: [], approvable: true, change: undefined, write_folder: wf(), ...p }), ...r,
  })

  it('shows a second block for the folder asked for, and names every agent that would get it', () => {
    show(writeOnly())
    const b = screen.getByTestId('access-request-write')
    expect(b.textContent).toContain('team/builds/')
    expect(screen.getByText('Wants to write here')).toBeTruthy()
    expect(screen.getByTestId('access-request-write-agents').textContent).toContain('agent-a, agent-b')
    expect(screen.queryByText('Asks for')).toBeNull() // nothing but the folder was asked for
    expect(screen.getByTestId('confirm-line').textContent).toBe('Confirm: agent-a, agent-b can create, rotate and use secrets under `team/builds/**`. New versions go live after you approve them.')
  })

  it('renders the folder the agent wrote as text only', () => {
    const evil = '<img src=x onerror=alert(1)>/x'
    const { container } = render(<AccessRequestCard r={writeOnly({ write_folder: undefined }, { write_folder: evil })} now={NOW} />)
    expect(screen.getByTestId('access-request-write').textContent).toContain(evil)
    expect(container.querySelector('img')).toBeNull()
  })

  it('a request with only a write folder can be approved, with the activation and the ask tier', async () => {
    const onDone = show(writeOnly())
    expect(approveBtn().disabled).toBe(false)
    h.approveAccessRequest.mockResolvedValue(req({ status: 'approved', paths: [], write_folder: 'team/builds', write_granted: true }))
    fireEvent.click(approveBtn())
    await waitFor(() => expect(onDone).toHaveBeenCalled())
    expect(h.approveAccessRequest).toHaveBeenCalledWith('acr_1', { tier: 'ask', activate: 'approve', plan_digest: 'd'.repeat(64), policy_version: 3, policy_sha256: 's3' })
    expect(onDone.mock.calls[0][0].write_granted).toBe(true)
  })

  it('an activation choice defaults to approve, is sent to the plan and to the approval', async () => {
    show(writeOnly())
    expect((screen.getByLabelText(/New versions go live after I approve them/) as HTMLInputElement).checked).toBe(true)
    h.previewAccessRequest.mockResolvedValue(plan({ items: [], grant_paths: [], change: undefined, plan_digest: '7'.repeat(64), write_folder: wf({ activate: 'auto' }) }))
    fireEvent.click(screen.getByLabelText(/New versions go live at once/))
    await waitFor(() => expect(h.previewAccessRequest).toHaveBeenCalledWith('acr_1', 'ask', 'auto'))
    await waitFor(() => expect(screen.getByTestId('confirm-line').textContent).toContain('New versions go live at once.'))
    h.approveAccessRequest.mockResolvedValue(req({ status: 'approved' }))
    fireEvent.click(approveBtn())
    await waitFor(() => expect(h.approveAccessRequest).toHaveBeenCalled())
    expect(h.approveAccessRequest).toHaveBeenCalledWith('acr_1', expect.objectContaining({ tier: 'ask', activate: 'auto', plan_digest: '7'.repeat(64) }))
  })

  it('a request without a write folder shows no activation choice and sends no activate', async () => {
    const onDone = show()
    expect(screen.queryByTestId('access-request-activate')).toBeNull()
    expect(screen.queryByText('Wants to write here')).toBeNull()
    h.approveAccessRequest.mockResolvedValue(req({ status: 'approved' }))
    fireEvent.click(approveBtn())
    await waitFor(() => expect(onDone).toHaveBeenCalled())
    expect(h.approveAccessRequest.mock.calls[0][1]).not.toHaveProperty('activate')
  })

  it.each([
    [{ flags: ['restricted'] }, 'restricted/ is never written by an agent'],
    [{ flags: ['operator_secrets'], operator_secrets: 3 }, '3 secrets here were written by an operator or are protected; an agent could replace them'],
    [{ flags: ['overlaps_profile'], detail: 'ci-runner writes under team/builds/deep' }, 'ci-runner writes under team/builds/deep'],
    [{ flags: ['activation_conflict'], detail: 'the profile already writes under other paths with activate=approve; edit it in the policy editor' }, 'activate=approve; edit it in the policy editor'],
    [{ flags: ['already_granted'] }, 'This profile can already write here'],
  ] as [Partial<AccessRequestWriteFolder>, string][])('shows a plain line for the flag %j', (o, text) => {
    show(writeOnly({ approvable: false, blocked: 'the write folder is flagged', write_folder: wf(o) }))
    expect(screen.getByTestId('access-request-write').textContent).toContain(text)
    expect(approveBtn().disabled).toBe(true)
  })

  it('names services and leases that send a secret from the folder, without blocking approval', () => {
    show(writeOnly({ write_folder: wf({ secret_users: ['lease ws of profile revealer (team/builds/DBA)'] }) }))
    expect(screen.getByTestId('access-request-secret-users').textContent).toContain('lease ws of profile revealer (team/builds/DBA)')
    expect(approveBtn().disabled).toBe(false)
  })

  it('hides the activation choice when the folder is flagged, except to step back from an activation conflict', () => {
    show(writeOnly({ approvable: false, write_folder: wf({ flags: ['restricted'] }) }))
    expect(screen.queryByTestId('access-request-activate')).toBeNull()
    cleanup()
    show(writeOnly({ approvable: false, write_folder: wf({ flags: ['activation_conflict'], detail: 'x' }) }))
    expect(screen.getByTestId('access-request-activate')).toBeTruthy()
  })

  it('together with paths, one approval carries both and the folder block sits beside the paths', () => {
    show(req({ write_folder: 'team/builds', plan: plan({ write_folder: wf() }) }))
    expect(screen.getByTestId('access-request-paths').textContent).toContain('shared/prod/example/TOKEN')
    expect(screen.getByTestId('access-request-write').textContent).toContain('team/builds/')
    expect(screen.getByTestId('confirm-line').textContent).toContain('hermes-1 can use 1 secret, asking you each time.')
    expect(screen.getByTestId('confirm-line').textContent).toContain('agent-a, agent-b can create, rotate and use secrets under `team/builds/**`')
    expect(approveBtn().disabled).toBe(false)
  })

  it('says the folder was given once the request is approved', () => {
    show(req({ status: 'approved', paths: [], write_folder: 'team/builds', write_granted: true, plan: undefined }))
    expect(screen.getByTestId('write-granted').textContent).toBe('Write access to team/builds/ given.')
  })
})
