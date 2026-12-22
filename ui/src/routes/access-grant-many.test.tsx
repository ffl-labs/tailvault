// Multi-profile "Give access": model (partial failure, already-has, no auto-confirm) and dialog.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const h = vi.hoisted(() => ({
  previewAccessChange: vi.fn(),
  applyAccessChange: vi.fn(),
  accessSecret: vi.fn(),
  policyProfiles: vi.fn(),
  agents: vi.fn(),
}))
vi.mock('./api', async (orig) => ({ ...(await orig<typeof import('./api')>()), api: h }))
import { ApiError, type AccessChangePlan, type AccessSecretView } from './api'
import { GrantManyDialog } from './access-grant-many'
import { grantMany, profileChoices, selectable } from './access-grant-many-model'

const target = { path: 'shared/prod/dns/TOKEN', kind: 'secret' as const }
const plan = (profile: string, o: Partial<AccessChangePlan> = {}): AccessChangePlan => ({
  plan_digest: profile.padEnd(64, 'a'), policy_version: 3, policy_sha256: 's', action: 'grant', profile, diff: [], diff_text: `+ ${profile}\n`,
  reach: { newly_usable: [{ path: target.path, tier: 'ask' }], no_longer_usable: [], tier_changed: [], total_newly_usable: 1, truncated: false, warn: false },
  affects: { profiles: [profile], agents: [], can_split: false }, flags: [], confirm_required: false, notes: [], ...o,
})
const shownFor = (ps: string[]) => new Map(ps.map((p) => [p, plan(p)]))
const view = (o: Partial<AccessSecretView> = {}): AccessSecretView => ({
  scope: 'secret', path: target.path, policy_version: 3, protected: false, secrets: [], subfolders: [],
  profiles: [{ profile: 'has-it', agents: [], counts: { immediate: 0, ask: 1, agent_written: 0, of: 1 }, rows: [] }],
  no_access_profiles: ['alpha', 'beta', 'gamma'], truncated: false, ...o,
})
const applied = { policy_version: 4, policy_sha256: 's2', plan_digest: 'x', diff: [], diff_text: '' }

beforeEach(() => {
  Object.values(h).forEach((f) => f.mockReset())
  h.accessSecret.mockResolvedValue(view())
  h.policyProfiles.mockResolvedValue({ version: 3, profiles: [{ name: 'has-it' }, { name: 'alpha' }, { name: 'beta' }, { name: 'gamma' }] })
  h.agents.mockResolvedValue([{ id: 'a1', profile: 'alpha', name: 'bot-1' }, { id: 'a2', profile: 'beta', name: 'bot-2' }])
  h.previewAccessChange.mockImplementation(async (i) => plan(i.profile))
  h.applyAccessChange.mockResolvedValue(applied)
})
afterEach(cleanup)

describe('grantMany (model)', () => {
  it('applies each profile once, in order, with its own digest and no acknowledgements', async () => {
    const rs = await grantMany(h, ['alpha', 'beta', 'alpha'], target, 'ask', { shown: shownFor(['alpha', 'beta', 'alpha']) })
    expect(rs.map((r) => [r.profile, r.outcome])).toEqual([['alpha', 'granted'], ['beta', 'granted']])
    expect(h.applyAccessChange).toHaveBeenCalledTimes(2)
    expect(h.applyAccessChange.mock.calls[0]).toEqual([{ action: 'grant', profile: 'alpha', targets: [target], tier: 'ask' }, 'alpha'.padEnd(64, 'a')])
  })

  it('partial failure: a failed profile is reported with its error, the others still go through', async () => {
    h.applyAccessChange.mockImplementation(async (i) => { if (i.profile === 'beta') throw new ApiError(403, 'forbidden', 'step-up refused'); return applied })
    const rs = await grantMany(h, ['alpha', 'beta', 'gamma'], target, 'ask', { shown: shownFor(['alpha', 'beta', 'gamma']) })
    expect(rs.map((r) => r.outcome)).toEqual(['granted', 'failed', 'granted'])
    expect(rs[1].message).toContain('step-up refused')
  })

  it('never auto-confirms: a plan that needs an acknowledgement is not applied', async () => {
    h.previewAccessChange.mockImplementation(async (i) => plan(i.profile, i.profile === 'beta' ? { flags: ['wide_reach'], confirm_required: true } : {}))
    const rs = await grantMany(h, ['alpha', 'beta'], target, 'ask', { shown: shownFor(['alpha', 'beta']) })
    expect(rs.map((r) => r.outcome)).toEqual(['granted', 'needs_confirmation'])
    expect(h.applyAccessChange).toHaveBeenCalledTimes(1)
  })

  it('409 on preview means it already has access; a 409 on apply is "changed" with no blind retry', async () => {
    h.previewAccessChange.mockImplementation(async (i) => { if (i.profile === 'alpha') throw new ApiError(409, 'conflict', 'no change'); return plan(i.profile) })
    h.applyAccessChange.mockRejectedValueOnce(new ApiError(409, 'conflict', 'stale')).mockResolvedValue(applied)
    const rs = await grantMany(h, ['alpha', 'beta', 'gamma'], target, 'ask', { shown: shownFor(['alpha', 'beta', 'gamma']) })
    expect(rs.map((r) => r.outcome)).toEqual(['already', 'changed', 'granted'])
    expect(h.applyAccessChange).toHaveBeenCalledTimes(2) // beta once (409, not retried), gamma once
    expect(h.previewAccessChange).toHaveBeenCalledTimes(3)
  })

  it('a click-time plan that differs from the one shown is not applied: outcome "changed"', async () => {
    h.previewAccessChange.mockImplementation(async (i) => plan(i.profile, i.profile === 'beta' ? { reach: { ...plan('beta').reach, total_newly_usable: 5 } } : {}))
    const rs = await grantMany(h, ['alpha', 'beta', 'gamma'], target, 'ask', { shown: shownFor(['alpha', 'beta', 'gamma']) })
    expect(rs.map((r) => r.outcome)).toEqual(['granted', 'changed', 'granted'])
    expect(rs[1].message).toContain('The policy changed since you looked')
    expect(h.applyAccessChange.mock.calls.map((c) => c[0].profile)).toEqual(['alpha', 'gamma'])
  })

  it('a new non-blocking flag, a different diff or a moved tier also counts as changed', async () => {
    const variants: Partial<AccessChangePlan>[] = [
      { flags: ['shared_profile'] },
      { diff_text: '+ beta may now inject something else\n' },
      { reach: { ...plan('beta').reach, tier_changed: [{ path: target.path, from: 'ask', to: 'immediate' }] } },
      { reach: { ...plan('beta').reach, newly_usable: [{ path: 'shared/prod/dns/OTHER', tier: 'ask' }] } },
    ]
    for (const v of variants) {
      h.applyAccessChange.mockClear()
      h.previewAccessChange.mockImplementation(async (i) => plan(i.profile, v))
      const rs = await grantMany(h, ['beta'], target, 'ask', { shown: shownFor(['beta']) })
      expect(rs[0].outcome, JSON.stringify(v)).toBe('changed')
      expect(h.applyAccessChange).not.toHaveBeenCalled()
    }
  })

  it('only a different digest, version or sha still applies, with the fresh digest', async () => {
    h.previewAccessChange.mockImplementation(async (i) => plan(i.profile, { plan_digest: 'f'.repeat(64), policy_version: 9, policy_sha256: 'other' }))
    const rs = await grantMany(h, ['alpha', 'beta'], target, 'ask', { shown: shownFor(['alpha', 'beta']) })
    expect(rs.map((r) => r.outcome)).toEqual(['granted', 'granted'])
    expect(h.applyAccessChange.mock.calls[0][1]).toBe('f'.repeat(64))
  })

  it('a profile with no shown plan is never applied', async () => {
    const rs = await grantMany(h, ['alpha'], target, 'ask', { shown: new Map() })
    expect(rs[0].outcome).toBe('changed')
    expect(h.applyAccessChange).not.toHaveBeenCalled()
  })

  it('an aborted signal stops the batch before the next profile', async () => {
    const ctl = new AbortController()
    h.applyAccessChange.mockImplementation(async () => { ctl.abort(); return applied })
    const rs = await grantMany(h, ['alpha', 'beta', 'gamma'], target, 'ask', { shown: shownFor(['alpha', 'beta', 'gamma']), signal: ctl.signal })
    expect(rs.map((r) => r.profile)).toEqual(['alpha'])
    expect(h.applyAccessChange).toHaveBeenCalledTimes(1)
  })
})

describe('profileChoices', () => {
  it('marks profiles that already hold the grant, which are not selectable', () => {
    const cs = profileChoices(view(), [{ profile: 'alpha', name: 'bot-1' }], ['alpha', 'has-it'])
    expect(cs.find((c) => c.profile === 'has-it')?.has).toBe(true)
    expect(selectable(cs)).toEqual(['alpha', 'beta', 'gamma'])
    expect(cs.find((c) => c.profile === 'alpha')?.agents).toEqual(['bot-1'])
  })
})

describe('GrantManyDialog', () => {
  const onReview = vi.fn()
  beforeEach(() => onReview.mockReset())
  const open = () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    return render(<QueryClientProvider client={qc}><GrantManyDialog target={target} open onClose={() => {}} onReview={onReview} /></QueryClientProvider>)
  }
  const grantBtn = () => screen.getByRole('button', { name: /^Grant access/ }) as HTMLButtonElement

  it('grant is disabled until a tier and at least one profile are chosen; already-granted is checked and disabled', async () => {
    open()
    await screen.findByTestId('choice-alpha')
    expect(grantBtn().disabled).toBe(true)
    const has = screen.getByRole('checkbox', { name: 'has-it' }) as HTMLInputElement
    expect(has.checked).toBe(true)
    expect(has.disabled).toBe(true)
    fireEvent.click(screen.getByRole('checkbox', { name: 'alpha' }))
    expect(grantBtn().disabled).toBe(true) // no tier yet
    fireEvent.click(screen.getByRole('radio', { name: /Ask me each time/ }))
    await waitFor(() => expect(grantBtn().disabled).toBe(false))
    fireEvent.click(screen.getByRole('checkbox', { name: 'alpha' }))
    await waitFor(() => expect(grantBtn().disabled).toBe(true))
  })

  it('Select all + one click grants every profile without access, then shows per-profile results with a failure', async () => {
    h.applyAccessChange.mockImplementation(async (i) => { if (i.profile === 'gamma') throw new ApiError(500, 'internal', 'boom'); return applied })
    open()
    await screen.findByTestId('choice-alpha')
    fireEvent.click(screen.getByRole('radio', { name: /Ask me each time/ }))
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select all' }))
    await waitFor(() => expect(screen.getByRole('button', { name: 'Grant access to 3 profiles' })).toBeTruthy())
    fireEvent.click(grantBtn())
    await screen.findByTestId('grant-results')
    expect(h.applyAccessChange.mock.calls.map((c) => c[0].profile)).toEqual(['alpha', 'beta', 'gamma'])
    expect(screen.getByTestId('result-alpha').dataset.outcome).toBe('granted')
    expect(screen.getByTestId('result-beta').dataset.outcome).toBe('granted')
    expect(screen.getByTestId('result-gamma').dataset.outcome).toBe('failed')
    expect(screen.getByTestId('result-gamma').textContent).toContain('boom')
    expect(screen.queryByTestId('result-has-it')).toBeNull()
  })

  it('a single profile still works with the plain "Grant access" label', async () => {
    open()
    await screen.findByTestId('choice-beta')
    fireEvent.click(screen.getByRole('radio', { name: /Immediately/ }))
    fireEvent.click(screen.getByRole('checkbox', { name: 'beta' }))
    await waitFor(() => expect(grantBtn().disabled).toBe(false))
    fireEvent.click(grantBtn())
    await screen.findByTestId('grant-results')
    expect(h.applyAccessChange).toHaveBeenCalledTimes(1)
    expect(h.applyAccessChange.mock.calls[0][0]).toEqual({ action: 'grant', profile: 'beta', targets: [target], tier: 'immediate' })
  })

  it('a profile that needs acknowledgements is flagged, excluded from the batch, and can be reviewed on its own', async () => {
    h.previewAccessChange.mockImplementation(async (i) => plan(i.profile, i.profile === 'beta' ? { flags: ['protected_immediate'], confirm_required: true } : {}))
    open()
    await screen.findByTestId('choice-alpha')
    fireEvent.click(screen.getByRole('radio', { name: /Immediately/ }))
    fireEvent.click(screen.getByRole('checkbox', { name: 'alpha' }))
    fireEvent.click(screen.getByRole('checkbox', { name: 'beta' }))
    await waitFor(() => expect(screen.getByTestId('note-beta').textContent).toContain('own confirmation'))
    expect(grantBtn().textContent).toBe('Grant access')
    fireEvent.click(grantBtn())
    await screen.findByTestId('grant-results')
    expect(h.applyAccessChange.mock.calls.map((c) => c[0].profile)).toEqual(['alpha'])
    expect(screen.getByTestId('result-beta').dataset.outcome).toBe('needs_confirmation')
    fireEvent.click(screen.getByRole('button', { name: 'Review and grant beta' }))
    expect(onReview).toHaveBeenCalledWith('beta', 'immediate')
  })

  it('shows the change in words before the grant: diff text and the confirm line, per profile', async () => {
    open()
    await screen.findByTestId('choice-alpha')
    fireEvent.click(screen.getByRole('radio', { name: /Ask me each time/ }))
    fireEvent.click(screen.getByRole('checkbox', { name: 'alpha' }))
    await screen.findByTestId('diff-text-alpha')
    expect(screen.getByTestId('diff-text-alpha').textContent).toContain('+ alpha')
    expect(screen.getByTestId('confirm-line-alpha').textContent).toContain('alpha can use 1 secret, asking you each time')
  })

  it('a plan that changed since it was shown is not applied; the row is "Not applied" and Back to the list offers it again', async () => {
    open()
    await screen.findByTestId('choice-alpha')
    fireEvent.click(screen.getByRole('radio', { name: /Ask me each time/ }))
    fireEvent.click(screen.getByRole('checkbox', { name: 'alpha' }))
    await waitFor(() => expect(screen.getByTestId('note-alpha').textContent).toContain('Can use 1 more secret'))
    // the policy moves before the click
    h.previewAccessChange.mockImplementation(async (i) => plan(i.profile, { reach: { ...plan(i.profile).reach, total_newly_usable: 5 } }))
    fireEvent.click(grantBtn())
    await screen.findByTestId('grant-results')
    expect(h.applyAccessChange).not.toHaveBeenCalled()
    expect(screen.getByTestId('result-alpha').dataset.outcome).toBe('changed')
    expect(screen.getByTestId('result-alpha').textContent).toContain('The policy changed since you looked')
    fireEvent.click(screen.getByRole('button', { name: 'Back to the list' }))
    await waitFor(() => expect(screen.getByTestId('note-alpha').textContent).toContain('Can use 5 more secrets')) // refreshed note
    expect(screen.getByTestId('diff-text-alpha')).toBeTruthy()
  })

  it('Escape and an outside click do not close the dialog while a batch runs, and the batch carries on', async () => {
    const onClose = vi.fn()
    let release: (v: typeof applied) => void = () => {}
    h.applyAccessChange.mockImplementation((i: { profile: string }) => (i.profile === 'alpha' ? new Promise((r) => { release = r }) : Promise.resolve(applied)))
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(<QueryClientProvider client={qc}><GrantManyDialog target={target} open onClose={onClose} onReview={onReview} /></QueryClientProvider>)
    await screen.findByTestId('choice-alpha')
    fireEvent.click(screen.getByRole('radio', { name: /Ask me each time/ }))
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select all' }))
    await waitFor(() => expect(grantBtn().disabled).toBe(false))
    fireEvent.click(grantBtn())
    await screen.findByTestId('grant-progress')
    await waitFor(() => expect(h.applyAccessChange).toHaveBeenCalledTimes(1)) // alpha's apply is pending
    const dlg = screen.getByTestId('grant-many-dialog')
    fireEvent.keyDown(dlg, { key: 'Escape' })
    fireEvent.pointerDown(document.body)
    expect(onClose).not.toHaveBeenCalled()
    expect(screen.getByTestId('grant-many-dialog')).toBeTruthy()
    release(applied)
    await screen.findByTestId('grant-results')
    expect(h.applyAccessChange.mock.calls.map((c) => c[0].profile)).toEqual(['alpha', 'beta', 'gamma'])
    fireEvent.keyDown(screen.getByTestId('grant-many-dialog'), { key: 'Escape' })
    await waitFor(() => expect(onClose).toHaveBeenCalled()) // closable again once it is over
  })

  it('if the body unmounts mid-batch anyway, the remaining profiles are not applied', async () => {
    let release: (v: typeof applied) => void = () => {}
    h.applyAccessChange.mockImplementation((i: { profile: string }) => (i.profile === 'alpha' ? new Promise((r) => { release = r }) : Promise.resolve(applied)))
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    const ui = (o: boolean) => <QueryClientProvider client={qc}><GrantManyDialog target={target} open={o} onClose={() => {}} onReview={onReview} /></QueryClientProvider>
    const { rerender } = render(ui(true))
    await screen.findByTestId('choice-alpha')
    fireEvent.click(screen.getByRole('radio', { name: /Ask me each time/ }))
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select all' }))
    await waitFor(() => expect(grantBtn().disabled).toBe(false))
    fireEvent.click(grantBtn())
    await waitFor(() => expect(h.applyAccessChange).toHaveBeenCalledTimes(1))
    rerender(ui(false)) // the parent closes it (navigation, for instance)
    release(applied)
    await new Promise((r) => setTimeout(r, 50))
    expect(h.applyAccessChange).toHaveBeenCalledTimes(1)
  })
})
