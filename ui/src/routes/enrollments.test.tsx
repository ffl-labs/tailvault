import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const api = vi.hoisted(() => ({ previewEnrollment: vi.fn(), approveEnrollment: vi.fn(), rejectEnrollment: vi.fn() }))
vi.mock('./api', async (orig) => ({ ...(await orig<typeof import('./api')>()), api }))
import { ApiError, enrollmentPlanQuery, approvalOf, type EnrollmentPlan, type EnrollmentView } from './api'
import { EnrollmentCard } from './enrollments'

afterEach(cleanup)
beforeEach(() => vi.resetAllMocks())

const NOW = Date.parse('2026-01-01T12:00:00Z')
const plan = (o: Partial<EnrollmentPlan> = {}): EnrollmentPlan => ({
  plan_digest: 'digest-1',
  policy_version: 3,
  policy_sha256: 'sha-3',
  effective_access: { kind: 'same_as', name: 'builder' },
  profile: 'builder',
  action: 'attach_profile',
  summary: ['github: GET allowed; DELETE needs approval', 'No leases, no reveal'],
  widens: ['shared_profile', 'pin_bypass'],
  diff: [
    { scope: 'profile', kind: 'grant_added', direction: 'widened', summary: 'builder gains POST on github' },
    { scope: 'profile', kind: 'grant_removed', direction: 'narrowed', summary: 'github is left out of the copy' },
  ],
  ...o,
})
const enr = (o: Partial<EnrollmentView> = {}): EnrollmentView => ({
  id: 'enr_1',
  status: 'pending',
  expires_at: new Date(NOW + 12 * 60_000 + 41_000).toISOString(),
  fingerprint: 'SHA256:examplefp',
  join_required: false,
  join_available: false,
  requester: { node_id: 'n1', node_name: 'devbox', login: 'alice@example.com', addr: '100.64.0.12' },
  declared: { name: 'claude-devbox', host: 'devbox', reason: 'Build PRs for the example org' },
  access: { kind: 'same_as', name: 'builder' },
  path: 'tagged',
  warnings: ['host_mismatch', 'look_alike', 'many_from_login'],
  created_at: new Date(NOW).toISOString(),
  plan: plan(),
  ...o,
})
const targets = { profiles: ['builder', 'reader'], services: ['github', 'slack'] }
const show = (e = enr(), onDone = vi.fn()) => {
  render(<EnrollmentCard e={e} now={NOW} targets={targets} onDone={onDone} />)
  return onDone
}

describe('EnrollmentCard', () => {
  it('shows who, unverified declarations, key, path, warnings, countdown, summary, flags and diff rows', () => {
    show()
    expect(screen.getByText('alice@example.com', { exact: false })).toBeTruthy()
    expect(screen.getAllByText('(unverified, written by the agent)').length).toBe(3)
    expect(screen.getByText('claude-devbox')).toBeTruthy()
    expect(screen.getByText('SHA256:examplefp')).toBeTruthy()
    expect(screen.getByTestId('enrollment-path').textContent).toContain('tagged')
    const warnings = within(screen.getByRole('list', { name: 'Warnings' }))
    expect(warnings.getByText(/differs from the node name/)).toBeTruthy()
    expect(warnings.getByText(/same name or host/)).toBeTruthy()
    expect(warnings.getByText(/more than one request/)).toBeTruthy()
    expect(screen.getByTestId('enrollment-expiry').textContent).toBe('expires in 12:41')
    expect(within(screen.getByTestId('plan-summary')).getAllByRole('listitem').map((l) => l.textContent)).toEqual([
      'github: GET allowed; DELETE needs approval',
      'No leases, no reveal',
    ])
    expect(screen.getByTestId('widen-shared_profile')).toBeTruthy()
    expect(screen.getByTestId('widen-pin_bypass')).toBeTruthy()
    const rows = within(screen.getByTestId('plan-diff')).getAllByRole('listitem')
    expect(rows[0].textContent).toContain('widened')
    expect(rows[1].textContent).toContain('narrowed')
  })

  it('shows the raw policy diff toggle for create plans only, rendering the server YAML read-only', () => {
    const yaml = 'version: 1\nprofiles:\n  builder--x:\n    services: {}\n'
    show(enr({ plan: plan({ action: 'create_profile', profile: 'builder--x', profile_yaml: yaml }) }))
    expect(screen.queryByTestId('raw-diff')).toBeNull()
    fireEvent.click(screen.getByText('show raw policy diff'))
    expect(screen.getByTestId('raw-diff').textContent).toBe(yaml)
    expect(screen.getByTestId('raw-diff').tagName).toBe('PRE')
    fireEvent.click(screen.getByText('hide raw policy diff'))
    expect(screen.queryByTestId('raw-diff')).toBeNull()
  })

  it('has no raw policy diff link for an attach plan', () => {
    show(enr({ plan: plan({ action: 'attach_profile' }) }))
    expect(screen.queryByText(/raw policy diff/)).toBeNull()
    expect(screen.queryByTestId('raw-diff-toggle')).toBeNull()
  })

  it('says so when an attach changes nothing, and tells private_node requests apart', () => {
    show(enr({ path: 'private_node', plan: plan({ diff: [], widens: [] }) }))
    expect(screen.getByText(/No change to the profile/)).toBeTruthy()
    expect(screen.getByTestId('enrollment-path').textContent).toContain('private_node')
  })

  it('truncates long agent text behind a show more control and renders it as text', () => {
    const long = 'x'.repeat(300) + '<b>bold</b>'
    show(enr({ declared: { name: 'n', host: 'h', reason: long } }))
    expect(screen.queryByText(long, { exact: false })).toBeNull()
    fireEvent.click(screen.getByText('show more'))
    expect(screen.getByText(long, { exact: false })).toBeTruthy()
    expect(document.querySelector('b')).toBeNull()
  })

  it('changing the mode re-fetches the preview and Approve sends the plan on screen', async () => {
    const copy = plan({ plan_digest: 'digest-copy', mode: 'copy', action: 'create_profile', profile: 'builder--claude-devbox', widens: ['new_profile'], diff: [] })
    api.previewEnrollment.mockResolvedValue(copy)
    api.approveEnrollment.mockResolvedValue(enr({ status: 'approved' }))
    const onDone = show()
    fireEvent.click(screen.getByLabelText('Own copy'))
    expect(screen.getByRole('button', { name: /Approve with passkey/ }).hasAttribute('disabled')).toBe(true)
    await waitFor(() => expect(screen.getByText('builder--claude-devbox')).toBeTruthy())
    expect(api.previewEnrollment).toHaveBeenCalledWith('enr_1', { mode: 'copy', exclude: undefined, override: undefined })
    fireEvent.click(screen.getByRole('button', { name: /Approve with passkey/ }))
    await waitFor(() => expect(onDone).toHaveBeenCalled())
    expect(api.approveEnrollment).toHaveBeenCalledTimes(1)
    expect(api.approveEnrollment).toHaveBeenCalledWith('enr_1', copy)
    expect(approvalOf(api.approveEnrollment.mock.calls[0][1])).toMatchObject({ plan_digest: 'digest-copy', mode: 'copy' })
  })

  it('excluding a service (copy only) re-fetches with the exclusion; attach offers no exclusion', async () => {
    show()
    expect(screen.queryByLabelText('github')).toBeNull()
    api.previewEnrollment.mockResolvedValue(plan({ mode: 'copy', action: 'create_profile', profile: 'builder--x', widens: ['new_profile'] }))
    fireEvent.click(screen.getByLabelText('Own copy'))
    await waitFor(() => expect(screen.getByLabelText('github')).toBeTruthy())
    fireEvent.click(screen.getByLabelText('github'))
    await waitFor(() => expect(api.previewEnrollment).toHaveBeenLastCalledWith('enr_1', { mode: 'copy', exclude: ['github'], override: undefined }))
  })

  it('overriding the access sends the override and clears mode and exclusions', async () => {
    api.previewEnrollment.mockResolvedValue(plan({ effective_access: { kind: 'template', name: 'hermes-like' }, access_override: { kind: 'template', name: 'hermes-like' }, widens: ['operator_override', 'new_profile'], action: 'create_profile', profile: 'hermes-like-claude-devbox' }))
    show()
    fireEvent.click(screen.getByRole('button', { name: 'Change access' }))
    fireEvent.change(screen.getByLabelText('Access kind'), { target: { value: 'template' } })
    await waitFor(() => expect(api.previewEnrollment).toHaveBeenLastCalledWith('enr_1', { mode: undefined, exclude: undefined, override: { kind: 'template', name: 'builder-namespace-only' } }))
    await waitFor(() => expect(screen.getByTestId('widen-operator_override')).toBeTruthy())
  })

  it('409 on approve: says the policy changed, re-fetches once, never retries the approval', async () => {
    api.approveEnrollment.mockRejectedValue(new ApiError(409, 'conflict', 'stale'))
    api.previewEnrollment.mockResolvedValue(plan({ plan_digest: 'digest-2', policy_version: 4 }))
    const onDone = show()
    fireEvent.click(screen.getByRole('button', { name: /Approve with passkey/ }))
    await waitFor(() => expect(screen.getByTestId('enrollment-conflict').textContent).toContain('policy changed'))
    await waitFor(() => expect(api.previewEnrollment).toHaveBeenCalledTimes(1))
    expect(api.approveEnrollment).toHaveBeenCalledTimes(1)
    expect(onDone).not.toHaveBeenCalled()
    // the next approval carries the fresh plan
    api.approveEnrollment.mockResolvedValue(enr({ status: 'approved' }))
    await waitFor(() => expect((screen.getByRole('button', { name: /Approve with passkey/ }) as HTMLButtonElement).disabled).toBe(false))
    fireEvent.click(screen.getByRole('button', { name: /Approve with passkey/ }))
    await waitFor(() => expect(onDone).toHaveBeenCalled())
    expect(api.approveEnrollment.mock.calls[1][1].plan_digest).toBe('digest-2')
  })

  it('shows other approval errors without refetching', async () => {
    api.approveEnrollment.mockRejectedValue(new ApiError(500, 'internal', 'boom'))
    show()
    fireEvent.click(screen.getByRole('button', { name: /Approve with passkey/ }))
    await waitFor(() => expect(screen.getByRole('alert').textContent).toContain('boom'))
    expect(api.previewEnrollment).not.toHaveBeenCalled()
  })

  it('renders plan_error instead of Approve', () => {
    show(enr({ plan: undefined, plan_error: 'profile builder does not exist' }))
    expect(screen.getByTestId('plan-error').textContent).toContain('profile builder does not exist')
    expect(screen.queryByRole('button', { name: /Approve/ })).toBeNull()
    expect(screen.getByRole('button', { name: /Reject/ })).toBeTruthy()
  })

  it('a failed preview removes Approve until a later preview succeeds', async () => {
    api.previewEnrollment.mockRejectedValueOnce(new ApiError(400, 'invalid_request', 'exclude only applies to created profiles'))
    show()
    fireEvent.click(screen.getByLabelText('Own copy'))
    await waitFor(() => expect(screen.getByTestId('plan-error')).toBeTruthy())
    expect(screen.queryByRole('button', { name: /Approve/ })).toBeNull()
  })

  it('reject takes an optional reason, needs no passkey, and reports done', async () => {
    api.rejectEnrollment.mockResolvedValue(enr({ status: 'rejected' }))
    const onDone = show()
    fireEvent.click(screen.getByRole('button', { name: 'Reject claude-devbox' }))
    fireEvent.change(screen.getByLabelText(/Reason/), { target: { value: 'not mine' } })
    fireEvent.click(screen.getByRole('button', { name: /Confirm reject/ }))
    await waitFor(() => expect(onDone).toHaveBeenCalled())
    expect(api.rejectEnrollment).toHaveBeenCalledWith('enr_1', 'not mine')
    expect(api.approveEnrollment).not.toHaveBeenCalled()
  })

  it('reject without a reason sends none', async () => {
    api.rejectEnrollment.mockResolvedValue(enr({ status: 'rejected' }))
    show()
    fireEvent.click(screen.getByRole('button', { name: 'Reject claude-devbox' }))
    fireEvent.click(screen.getByRole('button', { name: /Confirm reject/ }))
    await waitFor(() => expect(api.rejectEnrollment).toHaveBeenCalledWith('enr_1', undefined))
  })

  it.each([
    ['past expiry', enr({ expires_at: new Date(NOW - 1000).toISOString() }), 'expired'],
    ['status expired', enr({ status: 'expired' }), 'expired'],
    ['rejected', enr({ status: 'rejected' }), 'rejected'],
  ])('%s disables every action', (_n, e, text) => {
    show(e)
    expect(screen.queryByRole('button', { name: /Approve/ })).toBeNull()
    expect(screen.queryByRole('button', { name: /Reject/ })).toBeNull()
    expect(screen.queryByLabelText('Own copy')).toBeNull()
    expect(screen.getByTestId('enrollment-expiry').textContent).toContain(text)
  })
})

describe('enrollmentPlanQuery', () => {
  it('encodes mode, exclusions and override params (ADR 12.6)', () => {
    expect(enrollmentPlanQuery({})).toBe('')
    const q = enrollmentPlanQuery({ mode: 'copy', exclude: ['github'], override: { kind: 'template', name: 'ci', params: { namespace: 'ns', services: ['a', 'b'], leases: ['l'] } } })
    const p = new URLSearchParams(q.slice(1))
    expect(p.get('mode')).toBe('copy')
    expect(p.getAll('exclude')).toEqual(['github'])
    expect([p.get('access_kind'), p.get('access_name')]).toEqual(['template', 'ci'])
    expect(p.getAll('param')).toEqual(['namespace:ns', 'services:a', 'services:b', 'leases:l'])
  })
})
