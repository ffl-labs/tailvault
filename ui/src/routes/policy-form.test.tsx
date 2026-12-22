import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { FieldFailure, type PolicyMutation, type PolicyService } from './api'
import { ProfileForm, ServiceForm, effectiveTier } from './policy-form'
import { FULL_BODY, FULL_PROFILE, TARGETS } from './policy-fixtures'
import { emptyProfile, emptyService, profileFromServer, serviceFromServer } from './policy-model'

afterEach(cleanup)

const OK: PolicyMutation = { apply: { version: 2, sha256: 'abc', changes: [] } }
const btn = (name: string | RegExp) => screen.getByRole('button', { name }) as HTMLButtonElement
const set = (label: string | RegExp, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } })
const pick = (field: string | RegExp, option: string | RegExp) => {
  fireEvent.click(screen.getByLabelText(field))
  fireEvent.click(screen.getByRole('option', { name: option }))
}

function renderProfile(over: Partial<React.ComponentProps<typeof ProfileForm>> = {}) {
  const save = vi.fn().mockResolvedValue(OK)
  const onSaved = vi.fn()
  render(<ProfileForm initial={emptyProfile()} creating targets={TARGETS} save={save} onSaved={onSaved} onCancel={() => undefined} {...over} />)
  return { save, onSaved }
}

describe('ProfileForm: create', () => {
  it('pickers work from the keyboard: arrows move through options and focus returns to the trigger', () => {
    renderProfile()
    fireEvent.click(btn('Add service access'))
    const trigger = screen.getByLabelText('Service')
    fireEvent.click(trigger)
    const search = screen.getByLabelText('Search Service')
    expect(document.activeElement).toBe(search)
    fireEvent.keyDown(search, { key: 'ArrowDown' })
    const opts = within(screen.getByRole('listbox', { name: 'Service' })).getAllByRole('option')
    expect(document.activeElement).toBe(opts[0])
    fireEvent.keyDown(opts[0], { key: 'ArrowDown' })
    expect(document.activeElement).toBe(opts[1])
    fireEvent.keyDown(opts[1], { key: 'ArrowUp' })
    fireEvent.keyDown(opts[0], { key: 'ArrowUp' })
    expect(document.activeElement).toBe(search)
    fireEvent.keyDown(search, { key: 'ArrowDown' })
    fireEvent.keyDown(document.activeElement!, { key: 'ArrowDown' })
    fireEvent.keyDown(document.activeElement!, { key: 'Enter' })
    expect(trigger.textContent).toContain('stripe')
    expect(document.activeElement).toBe(trigger)
    // Escape closes the list and also returns focus
    fireEvent.click(btn('Add tag'))
    fireEvent.keyDown(screen.getByLabelText('Search Tailscale tags options'), { key: 'Escape' })
    expect(screen.queryByRole('listbox')).toBeNull()
    expect(document.activeElement).toBe(btn('Add tag'))
  })

  it('builds the JSON body from inputs and pickers, with no YAML anywhere, and only enables Save when valid', async () => {
    const { save, onSaved } = renderProfile()
    expect(btn('Create profile').disabled).toBe(true)
    expect(document.body.textContent).not.toMatch(/yaml/i)

    set('Profile name', 'ci-bot')
    fireEvent.click(btn('Add tag'))
    fireEvent.click(screen.getByRole('option', { name: /tag:ci/ }))
    expect(screen.getByText('tag:ci')).toBeTruthy()
    expect(btn('Create profile').disabled).toBe(false)

    fireEvent.click(btn('Add service access'))
    expect(btn('Create profile').disabled).toBe(true) // service not chosen yet
    pick('Service', /stripe/)
    expect(btn('Create profile').disabled).toBe(false)
    fireEvent.click(screen.getByLabelText('POST')) // method toggle chip
    set('Paths 1', '/v1/charges/**')

    fireEvent.click(btn('Create profile'))
    await waitFor(() => expect(onSaved).toHaveBeenCalledWith(OK))
    expect(save).toHaveBeenCalledWith(
      { name: 'ci-bot', tailnet: { tags: ['tag:ci'] }, enrollment: 'approve', services: { stripe: { allow: [{ methods: ['GET', 'POST'], paths: ['/v1/charges/**'] }] } } },
      false,
    )
  })

  it('lets you pick a tag from the list or add a new one, but never accepts a malformed tag', () => {
    renderProfile()
    fireEvent.click(btn('Add tag'))
    fireEvent.change(screen.getByLabelText('Search Tailscale tags options'), { target: { value: 'build farm' } })
    expect(screen.queryByRole('option', { name: /Use tag:/ })).toBeNull()
    fireEvent.change(screen.getByLabelText('Search Tailscale tags options'), { target: { value: 'builders' } })
    fireEvent.click(screen.getByRole('option', { name: /Use tag:builders/ }))
    expect(screen.getByText('tag:builders')).toBeTruthy()
    fireEvent.click(screen.getByLabelText('Remove tag:builders'))
    expect(screen.queryByText('tag:builders')).toBeNull()
  })

  it('shows client errors inline as you type and disables Save', () => {
    renderProfile()
    expect(screen.queryByTestId('error-name')).toBeNull() // nothing shouted before you touch a field
    set('Profile name', 'Bad Name')
    expect(screen.getByTestId('error-name').textContent).toMatch(/Lower-case/)
    expect(btn('Create profile').disabled).toBe(true)
    expect(btn(/Fix \d+ problems? to save/).textContent).toMatch(/Fix \d+ problems? to save/)
    set('Profile name', 'good-name')
    expect(screen.queryByTestId('error-name')).toBeNull()
  })

  it('reveals fields that depend on a choice: key lifetime for auto-enrolment, role for dynamic leases, principals for ssh', () => {
    renderProfile()
    expect(screen.queryByLabelText('Agent key lifetime')).toBeNull()
    set('Enrolment', 'auto')
    expect(screen.getByLabelText('Agent key lifetime')).toBeTruthy()
    fireEvent.click(btn('Add lease'))
    expect(screen.getByLabelText(/Database role/)).toBeTruthy()
    set('Mode', 'ssh_cert')
    expect(screen.queryByLabelText(/Database role/)).toBeNull()
    expect(screen.getByRole('group', { name: /Principals/ })).toBeTruthy()
    set('Mode', 'static')
    expect((screen.getByLabelText('Require approval') as HTMLInputElement).checked).toBe(true)
    expect((screen.getByLabelText('Require approval') as HTMLInputElement).disabled).toBe(true)
  })

  it('starts from a template without losing what was typed', () => {
    renderProfile()
    set('Profile name', 'runner')
    fireEvent.click(btn('CI runner'))
    expect((screen.getByLabelText('Profile name') as HTMLInputElement).value).toBe('runner')
    expect((screen.getByLabelText('Enrolment') as HTMLSelectElement).value).toBe('auto')
    expect((screen.getByLabelText('Agent key lifetime') as HTMLInputElement).value).toBe('24')
    expect(screen.getByLabelText('Service')).toBeTruthy() // one access row waiting for a service pick
  })
})

describe('ProfileForm: server field errors', () => {
  it('files each server message next to its input, and clears it when that input is edited', async () => {
    const fields = { 'tailnet.tags[0]': 'tag not allowed by ACL', 'leases.pg.ttl': 'ttl too long', 'services.github.allow[0].paths[0]': 'bad glob', 'secrets.rate': 'rate too high', _: 'document is broken' }
    const save = vi.fn().mockRejectedValue(new FieldFailure(400, 'invalid_request', 'invalid', fields, []))
    renderProfile({ initial: profileFromServer(FULL_PROFILE), creating: false, save })
    fireEvent.click(btn('Save changes'))
    await waitFor(() => expect(screen.getByTestId('error-leases.pg.ttl')).toBeTruthy())
    // the tag error appears on the chip, the path error under the path input, the lease error in the lease group
    expect(within(screen.getByRole('list', { name: 'Tailscale tags' })).getByText(/tag not allowed by ACL/)).toBeTruthy()
    expect(screen.getByTestId('error-leases.pg.ttl').textContent).toBe('ttl too long')
    expect(screen.getByTestId('error-services.github.allow[0].paths[0]').textContent).toBe('bad glob')
    expect(screen.getByTestId('error-secrets.rate').textContent).toBe('rate too high')
    // a message with no input of its own still shows
    expect((await screen.findByRole('alert', { name: 'Server problems' })).textContent).toContain('document is broken')
    // editing the field clears its message
    const ttl = screen.getAllByLabelText('Lifetime')[0]
    fireEvent.change(ttl, { target: { value: '4' } })
    expect(screen.queryByTestId('error-leases.pg.ttl')).toBeNull()
    expect(screen.getByTestId('error-secrets.rate')).toBeTruthy()
  })

  it('shows unexpected failures in an alert instead of swallowing them', async () => {
    const save = vi.fn().mockRejectedValue(new Error('network down'))
    renderProfile({ initial: { ...emptyProfile(), name: 'x', tags: ['tag:a'] }, save })
    fireEvent.click(btn('Create profile'))
    await waitFor(() => expect(screen.getByRole('alert').textContent).toContain('network down'))
  })
})

describe('ProfileForm: edit', () => {
  it('opens an existing policy with every field populated and saves it back unchanged', async () => {
    const { save } = renderProfile({ initial: profileFromServer(FULL_PROFILE), creating: false })
    const v = (l: string | RegExp) => (screen.getByLabelText(l) as HTMLInputElement).value
    expect(v('Profile name')).toBe('builder')
    expect((screen.getByLabelText('Profile name') as HTMLInputElement).readOnly).toBe(true)
    expect(v('Enrolment')).toBe('auto')
    expect(v('Agent key lifetime')).toBe('24')
    expect((screen.getByLabelText('Allow revealing secret values') as HTMLInputElement).checked).toBe(true)
    expect(screen.getByLabelText('Service').textContent).toContain('github')
    expect((screen.getAllByLabelText('Paths 1')[0] as HTMLInputElement).value).toBe('/repos/acme/**')
    expect((screen.getAllByLabelText('GET')[0] as HTMLInputElement).checked).toBe(true)
    expect(v('Database role')).toBe('app_ro')
    expect(v('May create secrets under 1')).toBe('agents/**')
    expect((screen.getByLabelText('ssh_ca') as HTMLInputElement).checked).toBe(true)
    expect(v('Maximum secrets')).toBe('50')
    expect(v('Ask me each time 1')).toBe('shared/prod/root-key')
    expect(btn('Save changes').disabled).toBe(false)
    fireEvent.click(btn('Save changes'))
    await waitFor(() => expect(save).toHaveBeenCalled())
    expect(save.mock.calls[0][0]).toEqual(FULL_BODY)
  })

  it('keeps secret set references on save and lists the set entries read-only, tagged with their set', async () => {
    const sets = { 'dns-ops': { operator_paths: ['shared/prod/dns/*'], approve_operator_paths: ['shared/prod/cf/TOKEN'] } }
    const { save } = renderProfile({ initial: profileFromServer(FULL_PROFILE), creating: false, secretSets: sets })
    const rows = screen.getByTestId('secret-set-rows')
    expect(rows.textContent).toContain('shared/prod/dns/*')
    expect(rows.textContent).toContain('Immediately')
    expect(rows.textContent).toContain('via set dns-ops')
    expect(rows.textContent).toContain('shared/prod/cf/TOKEN')
    expect(rows.textContent).toContain('asks each time · via set dns-ops')
    // The set's entries are not editable rows of the profile's own lists.
    expect(screen.queryByDisplayValue('shared/prod/dns/*')).toBeNull()
    fireEvent.click(btn('Save changes'))
    await waitFor(() => expect(save).toHaveBeenCalled())
    expect(save.mock.calls[0][0].secrets?.use?.sets).toEqual(['dns-ops'])
    expect(save.mock.calls[0][0].secrets?.use?.operator_paths).toEqual(['shared/prod/*'])
  })

  it('set entries follow approval-wins with glob cover: own ask glob over a set literal asks', () => {
    const sets = { 'dns-ops': { operator_paths: ['shared/t0/KEY', 'shared/prod/dns/*'] } }
    renderProfile({ initial: profileFromServer(FULL_PROFILE), creating: false, secretSets: sets })
    const li = screen.getByTestId('secret-set-rows').querySelectorAll('li')
    expect(li[0].textContent).toContain('shared/t0/KEY')
    expect(li[0].querySelector('[data-testid="tier-ask"]')).not.toBeNull() // own approve "shared/t0/*" covers it
    expect(li[0].querySelector('[data-testid="tier-immediate"]')).toBeNull()
    expect(li[1].querySelector('[data-testid="tier-immediate"]')).not.toBeNull()
  })

  it('set entries: another set\'s ask child under a set folder entry shows "Immediately, some ask"', () => {
    const initial = profileFromServer({ ...FULL_PROFILE, secrets: { ...FULL_PROFILE.secrets, use: { ...FULL_PROFILE.secrets!.use, sets: ['dns-ops', 'gate'] } } })
    const sets = { 'dns-ops': { operator_paths: ['shared/dns/*'] }, gate: { approve_operator_paths: ['shared/dns/KEY'] } }
    renderProfile({ initial, creating: false, secretSets: sets })
    const li = screen.getByTestId('secret-set-rows').querySelectorAll('li')
    expect(li[0].textContent).toContain('shared/dns/*')
    expect(li[0].querySelector('[data-testid="tier-mixed"]')).not.toBeNull()
    expect(li[1].textContent).toContain('asks each time · via set gate')
  })

  it('says so when a profile names a set the document does not define', () => {
    renderProfile({ initial: profileFromServer(FULL_PROFILE), creating: false, secretSets: {} })
    expect(screen.getByTestId('secret-set-rows').textContent).toContain('Set dns-ops is not defined')
  })

  it('"Check with server" validates without saving and shows the semantic diff', async () => {
    const check: PolicyMutation = { apply: { version: 0, sha256: 'deadbeefdeadbeef', dry_run: true, changes: [{ scope: 'profile', kind: 'grant_added', direction: 'widened', summary: 'builder gains PUT on github' }] } }
    const save = vi.fn().mockResolvedValue(check)
    const { onSaved } = renderProfile({ initial: profileFromServer(FULL_PROFILE), creating: false, save })
    fireEvent.click(btn('Check with server'))
    await waitFor(() => expect(screen.getByLabelText('Server check').textContent).toContain('builder gains PUT on github'))
    expect(save.mock.calls[0][1]).toBe(true)
    expect(onSaved).not.toHaveBeenCalled()
  })
})

const SVC: PolicyService = { name: 'github', upstream: 'https://api.github.com', hosts: ['api.github.com'], inject: { header: 'Authorization', format: 'Bearer {{secret}}' }, secret: 'github/pat', log_bodies: true, deny_query: ['_method'], links: [], dependents: [] }

describe('ServiceForm', () => {
  it('creates a service from a preset plus a secret picked from the list', async () => {
    const save = vi.fn().mockResolvedValue({ ...OK })
    const onSaved = vi.fn()
    render(<ServiceForm initial={emptyService()} creating targets={TARGETS} save={save} onSaved={onSaved} onCancel={() => undefined} />)
    expect(btn('Create service').disabled).toBe(true)
    fireEvent.click(btn('GitHub'))
    expect((screen.getByLabelText('Upstream URL') as HTMLInputElement).value).toBe('https://api.github.com')
    expect((screen.getByLabelText('Secret').textContent ?? '')).toContain('github/pat') // preset hint matched a stored secret
    expect(btn('Create service').disabled).toBe(false)
    fireEvent.click(btn('Create service'))
    await waitFor(() => expect(onSaved).toHaveBeenCalled())
    expect(save.mock.calls[0][0]).toEqual({ name: 'github', upstream: 'https://api.github.com', hosts: ['api.github.com'], inject: { header: 'Authorization', format: 'Bearer {{secret}}' }, secret: 'github/pat' })
  })

  it('validates inline: plain http, missing {{secret}}, managed headers', () => {
    render(<ServiceForm initial={emptyService()} creating targets={TARGETS} save={vi.fn()} onSaved={() => undefined} onCancel={() => undefined} />)
    set('Upstream URL', 'http://10.0.0.5')
    expect(screen.getByTestId('error-upstream').textContent).toMatch(/Internal service/)
    fireEvent.click(screen.getByLabelText('Internal service'))
    expect(screen.queryByTestId('error-upstream')).toBeNull()
    set('Value format', 'Bearer')
    expect(screen.getByTestId('error-inject.format').textContent).toMatch(/exactly once/)
    set('Header name', 'Host')
    expect(screen.getByTestId('error-inject.header').textContent).toMatch(/managed/)
    set('Inject into', 'query')
    expect(screen.getByLabelText('Parameter name')).toBeTruthy()
  })

  it('shows server errors on the matching input and opens an existing service with all fields', async () => {
    const save = vi.fn().mockRejectedValue(new FieldFailure(400, 'invalid_request', 'invalid', { secret: 'secret path is invalid', 'inject.format': 'nope' }, []))
    render(<ServiceForm initial={serviceFromServer(SVC)} creating={false} targets={TARGETS} save={save} onSaved={() => undefined} onCancel={() => undefined} />)
    expect((screen.getByLabelText('Service name') as HTMLInputElement).readOnly).toBe(true)
    expect((screen.getByLabelText('Log request and response bodies') as HTMLInputElement).checked).toBe(true)
    expect((screen.getByLabelText('Refused query parameters 1') as HTMLInputElement).value).toBe('_method')
    fireEvent.click(btn('Save changes'))
    await waitFor(() => expect(screen.getByTestId('error-secret').textContent).toBe('secret path is invalid'))
    expect(screen.getByTestId('error-inject.format').textContent).toBe('nope')
  })
})

describe('hidden problems while Save is disabled', () => {
  it('a template leaves an access row with no service: "Fix 1 problem" reveals the error next to the field and focuses it', async () => {
    renderProfile()
    fireEvent.click(btn('CI runner'))
    set('Profile name', 'runner')
    fireEvent.click(btn('Add tag'))
    fireEvent.click(screen.getByRole('option', { name: /tag:ci/ }))
    expect(btn('Create profile').disabled).toBe(true)
    expect(screen.queryByTestId('error-services.#0')).toBeNull()
    fireEvent.click(btn(/Fix 1 problem/))
    await waitFor(() => expect(screen.getByTestId('error-services.#0').textContent).toBe('Choose a service'))
    await waitFor(() => expect(document.activeElement?.getAttribute('aria-invalid')).toBe('true'))
  })

  it('an existing profile with a lease that has no secret (valid for the server) opens with the problem already shown', () => {
    const p = structuredClone(FULL_PROFILE)
    p.leases = { pg: { mode: 'dynamic', role: 'app_ro', ttl: '5m0s' } as never }
    renderProfile({ initial: profileFromServer(p), creating: false })
    expect(btn('Save changes').disabled).toBe(true)
    expect(screen.getByTestId('error-leases.pg.secret').textContent).toMatch(/Choose the secret/)
  })
})

describe('ProfileForm: grant uses the server network config', () => {
  it('shows the configured vault tag, capability and ports from link-targets', () => {
    const network = { vault_tag: 'tag:example-vault', cap_agent: 'example.com/vault/cap/agent', port: 9443, broker_port: 9080 }
    renderProfile({ targets: { ...TARGETS, network } })
    const shown = screen.getByLabelText('Tailscale grant snippet').textContent ?? ''
    expect(shown).toContain('example.com/vault/cap/agent')
    expect(shown).toContain('tag:example-vault')
    expect(shown).toContain('tcp:9443')
    expect(shown).not.toContain('tailvault.local')
  })
})

describe('ProfileForm: plain-language lists, tier chips, affects header', () => {
  const entryChips = (list: string) => within(screen.getByRole('group', { name: list })).queryAllByTestId(/^tier-/).map((e) => e.getAttribute('data-testid'))

  it('names the two lists by what they do and shows the raw key as secondary text', () => {
    renderProfile({ initial: profileFromServer(FULL_PROFILE), creating: false })
    expect(screen.getByRole('group', { name: 'Released immediately' })).toBeTruthy()
    expect(screen.getByRole('group', { name: 'Ask me each time' })).toBeTruthy()
    expect(screen.getByTestId('key-secrets.use.operator_paths').textContent).toBe('operator_paths')
    expect(screen.getByTestId('key-secrets.use.approve_operator_paths').textContent).toBe('approve_operator_paths')
    expect(screen.queryByText('Operator secrets it may inject')).toBeNull()
  })

  it('puts the effective tier on each entry; a path in both lists is shown as ask (approval wins)', () => {
    const p = structuredClone(FULL_PROFILE)
    p.secrets = { ...p.secrets, use: { ...p.secrets!.use, operator_paths: ['shared/prod/*', 'shared/prod/root-key'], approve_operator_paths: ['shared/prod/root-key'] } }
    renderProfile({ initial: profileFromServer(p), creating: false })
    expect(entryChips('Released immediately')).toEqual(['tier-mixed', 'tier-ask'])
    expect(entryChips('Ask me each time')).toEqual(['tier-ask'])
    cleanup()
    p.secrets = { ...p.secrets, use: { ...p.secrets!.use, operator_paths: ['shared/prod/root-key', 'shared/dev/key'], approve_operator_paths: ['shared/prod/*'] } }
    renderProfile({ initial: profileFromServer(p), creating: false })
    expect(entryChips('Released immediately')).toEqual(['tier-ask', 'tier-immediate'])
    cleanup()
    p.secrets = { ...p.secrets, use: { ...p.secrets!.use, operator_paths: ['shared/prod/*', 'shared/prod/root-key'], approve_operator_paths: ['shared/prod/root-key'] } }
    renderProfile({ initial: profileFromServer(p), creating: false })
    // an empty row has no chip yet
    fireEvent.click(within(screen.getByRole('group', { name: 'Ask me each time' })).getByRole('button', { name: 'Add path' }))
    expect(entryChips('Ask me each time')).toEqual(['tier-ask'])
  })

  it('shows how many agents the profile affects and points to the click dialogs', () => {
    renderProfile({ initial: profileFromServer(FULL_PROFILE), creating: false, affects: 3 })
    expect(screen.getByTestId('affects-agents').textContent).toContain('Affects 3 agents')
    expect(screen.getByTestId('prefer-dialogs').textContent).toMatch(/Give access.*Remove.*advanced editor/)
    cleanup()
    renderProfile({ initial: profileFromServer(FULL_PROFILE), creating: false, affects: 1 })
    expect(screen.getByTestId('affects-agents').textContent).toContain('Affects 1 agent:')
    cleanup()
    renderProfile({ initial: profileFromServer(FULL_PROFILE), creating: false, affects: 0 })
    expect(screen.getByTestId('affects-agents').textContent).toContain('Affects no agents')
    cleanup()
    renderProfile()
    expect(screen.getByTestId('affects-agents').textContent).toContain('no agents use it yet')
  })

  it('offers "Tidy up: share a list" only on an existing profile that has a heavy-overlap partner', () => {
    const onOpen = vi.fn()
    renderProfile({ initial: profileFromServer(FULL_PROFILE), creating: false, affects: 1, tidy: { partner: 'claude-code-builder', common: 21, onOpen } })
    const box = screen.getByTestId('tidy-up')
    expect(box.textContent).toContain('claude-code-builder')
    expect(box.textContent).toContain('21 of the same secrets')
    fireEvent.click(within(box).getByRole('button', { name: 'Tidy up: share a list' }))
    expect(onOpen).toHaveBeenCalledTimes(1)
    cleanup()
    renderProfile({ initial: profileFromServer(FULL_PROFILE), creating: false, affects: 1 })
    expect(screen.queryByTestId('tidy-up')).toBeNull()
    cleanup()
    renderProfile({ creating: true, tidy: { partner: 'x', common: 9, onOpen } })
    expect(screen.queryByTestId('tidy-up')).toBeNull() // nothing to tidy in a profile that does not exist yet
  })

  it('effectiveTier: approve globs cover literal children, ask wins', () => {
    expect(effectiveTier('a/b', ['a/b'])).toBe('ask')
    expect(effectiveTier('a/b', [])).toBe('immediate')
    expect(effectiveTier('shared/prod/root-key', ['shared/prod/*'])).toBe('ask') // (a) glob covers the literal
    expect(effectiveTier('shared/prod/*', ['shared/prod/root-key'])).toBe('mixed') // (b) child overridden
    expect(effectiveTier('x/*', ['x/*'])).toBe('ask')
    expect(effectiveTier('x/z', ['x/y/*'])).toBe('immediate') // different parent: no cover
    expect(effectiveTier('x/*', ['x/y/*'])).toBe('immediate')
    expect(effectiveTier('x/*', ['x/y/key'])).toBe('immediate') // not a direct child
    expect(effectiveTier(' x/z ', [' x/* ', ''])).toBe('ask')
  })
})
