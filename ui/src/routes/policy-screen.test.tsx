// Flow tests for the policy screen: the real API client talks to a fake in-memory backend through fetch,
// so these cover list -> form -> request body -> refreshed list, including the dependency-aware delete dialog.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { PolicyDependent, PolicyProfile, PolicyService } from './api'
import { PolicyScreen } from './policy'
import { TARGETS } from './policy-fixtures'

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

interface Call {
  method: string
  path: string
  body?: unknown
  headers: Record<string, string>
}

function backend(over: { profiles?: PolicyProfile[]; services?: PolicyService[]; agentsOn?: Record<string, PolicyDependent[]> } = {}) {
  const calls: Call[] = []
  const profiles = over.profiles ?? []
  const services = over.services ?? []
  let version = 1
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
  const apply = () => ({ version: ++version, sha256: `sha${version}`, changes: [{ scope: 'profile', kind: 'grant_added', direction: 'widened', summary: 'something changed' }], warnings: [] })
  const f = vi.fn(async (url: string, init?: RequestInit) => {
    const u = new URL(url, 'http://x')
    const method = init?.method ?? 'GET'
    const body = init?.body ? JSON.parse(init.body as string) : undefined
    const headers = (init?.headers ?? {}) as Record<string, string>
    calls.push({ method, path: u.pathname + u.search, body, headers })
    if (u.pathname === '/v1/policy/link-targets') return json(200, TARGETS)
    if (u.pathname === '/v1/policy/profiles' && method === 'GET') return json(200, { version, sha256: `sha${version}`, profiles })
    if (u.pathname === '/v1/policy/services' && method === 'GET') return json(200, { version, sha256: `sha${version}`, services })
    const m = /^\/v1\/policy\/(profiles|services)\/?([^/]*)$/.exec(u.pathname)
    if (!m) return json(404, { code: 'not_found', detail: 'nope' })
    const [, kind, name] = m
    const list = (kind === 'profiles' ? profiles : services) as unknown as { name: string; dependents: PolicyDependent[]; links: [] }[]
    if (method === 'POST') {
      if (list.some((x) => x.name === body.name)) return json(409, { code: 'conflict', detail: 'exists', fields: { name: 'already exists' } })
      list.push({ ...body, links: [], dependents: [] })
      return json(200, { [kind === 'profiles' ? 'profile' : 'service']: body, apply: apply() })
    }
    const i = list.findIndex((x) => x.name === name)
    if (method === 'PUT') {
      list[i] = { ...body, links: [], dependents: list[i].dependents }
      return json(200, { [kind === 'profiles' ? 'profile' : 'service']: body, apply: apply() })
    }
    if (method === 'DELETE') {
      const deps = list[i].dependents
      if (deps.length && !(kind === 'profiles' && u.searchParams.get('force') === 'true')) return json(409, { code: 'conflict', detail: 'still in use', dependents: deps, fields: { _: 'in use' } })
      list.splice(i, 1)
      return json(200, { deleted: name, apply: apply() })
    }
    return json(400, {})
  })
  vi.stubGlobal('fetch', f)
  return { calls, profiles, services, bump: () => void version++ }
}

const PROFILE: PolicyProfile = {
  id: 'prf_1',
  name: 'builder',
  tailnet: { tags: ['tag:agent-claude'] },
  enrollment: 'approve',
  services: { github: { allow: [{ methods: ['GET'], paths: ['/repos/acme/**'] }] } },
  links: [{ field: 'services.github', kind: 'service', id: 'github', name: 'github', exists: true }, { field: 'tailnet.tags', kind: 'tag', name: 'tag:agent-claude', exists: true }],
  dependents: [{ kind: 'agent', id: 'ag1', name: 'builder-1' }],
}
const OTHER: PolicyProfile = { ...PROFILE, id: 'prf_2', name: 'ci-runner', tailnet: { tags: ['tag:ci'] }, enrollment: 'auto', key_ttl: '24h', services: {}, links: [], dependents: [] }
const SERVICE: PolicyService = {
  name: 'github',
  upstream: 'https://api.github.com',
  inject: { header: 'Authorization', format: 'Bearer {{secret}}' },
  secret: 'github/pat',
  links: [{ field: 'secret', kind: 'secret', name: 'github/pat', exists: true }],
  dependents: [{ kind: 'profile', id: 'builder', name: 'builder' }],
}

const mount = () => {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(<QueryClientProvider client={qc}><PolicyScreen /></QueryClientProvider>)
}
const btn = (name: string | RegExp) => screen.getByRole('button', { name }) as HTMLButtonElement
const set = (label: string | RegExp, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } })

// passkey step-up is not needed by the fake backend; stub nothing else.
beforeEach(() => undefined)

describe('policy list', () => {
  it('shows name, a one-line summary and what each policy is linked to, with Edit/Delete and a New button; search and filter narrow it', async () => {
    backend({ profiles: [structuredClone(PROFILE), structuredClone(OTHER)] })
    mount()
    const row = await screen.findByRole('row', { name: 'Profile builder' })
    expect(within(row).getByText('approve to enrol · 1 service')).toBeTruthy()
    const links = within(row).getByRole('list', { name: 'Linked to' })
    expect(links.textContent).toContain('github')
    expect(links.textContent).toContain('tag:agent-claude')
    expect(within(row).getByRole('button', { name: 'Edit builder' })).toBeTruthy()
    expect(within(row).getByRole('button', { name: 'Delete builder' })).toBeTruthy()
    expect(btn('New profile')).toBeTruthy()

    expect(screen.getAllByTestId('policy-row')).toHaveLength(2)
    set('Search profiles', 'tag:ci')
    expect(screen.getAllByTestId('policy-row')).toHaveLength(1)
    expect(screen.getByRole('row', { name: 'Profile ci-runner' })).toBeTruthy()
    set('Search profiles', '')
    set('Filter by enrolment', 'auto')
    expect(screen.getAllByTestId('policy-row')).toHaveLength(1)
    set('Search profiles', 'zzz')
    expect(screen.getByText('No profile matches the search.')).toBeTruthy()
  })

  it('has an empty state that points at the form, not at YAML', async () => {
    backend()
    mount()
    expect(await screen.findByText('No profiles yet')).toBeTruthy()
    expect(document.body.textContent).not.toMatch(/write rules in yaml/i)
  })
})

describe('create flow', () => {
  it('creates a profile through the form: POST with the JSON body, then the list shows it and the result', async () => {
    const be = backend({ services: [structuredClone(SERVICE)] })
    mount()
    await screen.findByText('No profiles yet')
    fireEvent.click(btn('New profile'))
    await screen.findByRole('form', { name: 'New policy profile' })
    set('Profile name', 'reviewer')
    fireEvent.click(btn('Add tag'))
    fireEvent.click(screen.getByRole('option', { name: /tag:ci/ }))
    fireEvent.click(btn('Add service access'))
    fireEvent.click(screen.getByLabelText('Service'))
    fireEvent.click(screen.getByRole('option', { name: /github/ }))
    fireEvent.click(btn('Create profile'))

    const status = await screen.findByRole('status', { name: 'Saved' })
    expect(status.textContent).toContain('Profile reviewer created.')
    expect(status.textContent).toContain('something changed')
    const post = be.calls.find((c) => c.method === 'POST')!
    expect(post.path).toBe('/v1/policy/profiles')
    expect(post.body).toEqual({ name: 'reviewer', tailnet: { tags: ['tag:ci'] }, enrollment: 'approve', services: { github: { allow: [{ methods: ['GET'], paths: ['/**'] }] } } })
    expect(post.headers['If-Match']).toBe('"sha1"') // guards against a concurrent edit
    expect(await screen.findByRole('row', { name: 'Profile reviewer' })).toBeTruthy()
  })

  it('shows a server rejection next to the input and keeps the form open', async () => {
    backend({ profiles: [structuredClone(PROFILE)] })
    mount()
    await screen.findByRole('row', { name: 'Profile builder' })
    fireEvent.click(btn('New profile'))
    await screen.findByRole('form', { name: 'New policy profile' })
    set('Profile name', 'builder') // already exists
    fireEvent.click(btn('Add tag'))
    fireEvent.click(screen.getByRole('option', { name: /tag:ci/ }))
    fireEvent.click(btn('Create profile'))
    await waitFor(() => expect(screen.getByTestId('error-name').textContent).toBe('already exists'))
    expect(screen.getByRole('form', { name: 'New policy profile' })).toBeTruthy()
  })

  it('creates a service from a preset', async () => {
    const be = backend()
    mount()
    fireEvent.click(await screen.findByRole('tab', { name: 'Services' }))
    await screen.findByText('No policy services yet')
    fireEvent.click(btn('New service'))
    await screen.findByRole('form', { name: 'New policy service' })
    fireEvent.click(btn('GitHub'))
    fireEvent.click(screen.getByLabelText('Secret'))
    fireEvent.click(screen.getByRole('option', { name: /github\/pat/ }))
    fireEvent.click(btn('Create service'))
    expect((await screen.findByRole('status', { name: 'Saved' })).textContent).toContain('Service github created.')
    expect(be.calls.find((c) => c.method === 'POST')!.body).toMatchObject({ name: 'github', upstream: 'https://api.github.com', secret: 'github/pat', inject: { header: 'Authorization', format: 'Bearer {{secret}}' } })
  })
})

describe('edit flow', () => {
  it('opens the existing profile in the form, saves a change with PUT guarded by the document ETag', async () => {
    const be = backend({ profiles: [structuredClone(PROFILE)], services: [structuredClone(SERVICE)] })
    mount()
    fireEvent.click(await screen.findByRole('button', { name: 'Edit builder' }))
    await screen.findByRole('form', { name: 'Edit profile builder' })
    expect((screen.getByLabelText('Profile name') as HTMLInputElement).value).toBe('builder')
    expect((screen.getAllByLabelText('Paths 1')[0] as HTMLInputElement).value).toBe('/repos/acme/**')
    fireEvent.click(screen.getByLabelText('POST'))
    fireEvent.click(btn('Save changes'))
    expect((await screen.findByRole('status', { name: 'Saved' })).textContent).toContain('Profile builder saved.')
    const put = be.calls.find((c) => c.method === 'PUT')!
    expect(put.path).toBe('/v1/policy/profiles/builder')
    expect(put.headers['If-Match']).toBe('"sha1"')
    expect(put.body).toMatchObject({ name: 'builder', services: { github: { allow: [{ methods: ['GET', 'POST'], paths: ['/repos/acme/**'] }] } } })
  })

  it('Cancel leaves without saving', async () => {
    const be = backend({ profiles: [structuredClone(PROFILE)] })
    mount()
    fireEvent.click(await screen.findByRole('button', { name: 'Edit builder' }))
    await screen.findByRole('form', { name: 'Edit profile builder' })
    fireEvent.click(btn('Cancel'))
    expect(await screen.findByRole('row', { name: 'Profile builder' })).toBeTruthy()
    expect(be.calls.some((c) => c.method === 'PUT')).toBe(false)
  })
})

describe('delete flow', () => {
  it('asks for confirmation, then deletes a profile nobody uses', async () => {
    const be = backend({ profiles: [structuredClone(OTHER)] })
    mount()
    fireEvent.click(await screen.findByRole('button', { name: 'Delete ci-runner' }))
    const dlg = await screen.findByRole('dialog')
    expect(dlg.textContent).toContain('Delete profile ci-runner?')
    expect(screen.queryByRole('alert', { name: 'Dependency warning' })).toBeNull()
    expect(be.calls.some((c) => c.method === 'DELETE')).toBe(false) // nothing happens before confirming
    fireEvent.click(within(dlg).getByRole('button', { name: 'Delete profile' }))
    expect((await screen.findByRole('status', { name: 'Saved' })).textContent).toContain('Profile ci-runner deleted.')
    expect(be.calls.find((c) => c.method === 'DELETE')!.path).toBe('/v1/policy/profiles/ci-runner')
    await waitFor(() => expect(screen.queryByRole('row', { name: 'Profile ci-runner' })).toBeNull())
  })

  it('surfaces enrolled agents and requires an explicit "delete anyway" (force)', async () => {
    const be = backend({ profiles: [structuredClone(PROFILE)] })
    mount()
    fireEvent.click(await screen.findByRole('button', { name: 'Delete builder' }))
    const dlg = await screen.findByRole('dialog')
    const warn = within(dlg).getByRole('alert', { name: 'Dependency warning' })
    expect(warn.textContent).toContain('1 enrolled agent is using this profile')
    expect(warn.textContent).toContain('builder-1')
    const confirm = within(dlg).getByRole('button', { name: 'Delete profile' }) as HTMLButtonElement
    expect(confirm.disabled).toBe(true)
    fireEvent.click(within(dlg).getByLabelText(/Delete anyway/))
    expect(confirm.disabled).toBe(false)
    fireEvent.click(confirm)
    await screen.findByRole('status', { name: 'Saved' })
    expect(be.calls.find((c) => c.method === 'DELETE')!.path).toBe('/v1/policy/profiles/builder?force=true')
  })

  it('blocks deleting a service that profiles still grant, and names them', async () => {
    const be = backend({ services: [structuredClone(SERVICE)] })
    mount()
    fireEvent.click(await screen.findByRole('tab', { name: 'Services' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Delete github' }))
    const dlg = await screen.findByRole('dialog')
    expect(within(dlg).getByRole('alert', { name: 'Dependency warning' }).textContent).toMatch(/1 profile grants access to this service/)
    expect(within(dlg).getByRole('alert', { name: 'Dependency warning' }).textContent).toContain('builder')
    expect((within(dlg).getByRole('button', { name: 'Delete service' }) as HTMLButtonElement).disabled).toBe(true)
    expect(be.calls.some((c) => c.method === 'DELETE')).toBe(false)
    fireEvent.click(within(dlg).getByRole('button', { name: 'Cancel' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })

  it('shows what the server reports if the dependencies changed since the list loaded', async () => {
    const be = backend({ profiles: [structuredClone(OTHER)] })
    mount()
    fireEvent.click(await screen.findByRole('button', { name: 'Delete ci-runner' }))
    const dlg = await screen.findByRole('dialog')
    be.profiles[0].dependents = [{ kind: 'agent', id: 'ag9', name: 'late-agent' }] // an agent enrolled meanwhile
    fireEvent.click(within(dlg).getByRole('button', { name: 'Delete profile' }))
    const warn = await within(dlg).findByRole('alert', { name: 'Dependency warning' })
    expect(warn.textContent).toContain('late-agent')
    expect(be.calls.filter((c) => c.method === 'DELETE')).toHaveLength(1)
  })
})

describe('server refusals and stale policy', () => {
  it('shows the server reason when a delete is refused with fields (last entry in the policy)', async () => {
    const be = backend({ services: [{ ...structuredClone(SERVICE), dependents: [] }] })
    const orig = globalThis.fetch as unknown as (u: string, i?: RequestInit) => Promise<Response>
    vi.stubGlobal('fetch', vi.fn(async (u: string, i?: RequestInit) =>
      i?.method === 'DELETE'
        ? new Response(JSON.stringify({ code: 'invalid_request', detail: 'validation failed', fields: { _: 'policy defines no profiles and no services' } }), { status: 400, headers: { 'Content-Type': 'application/json' } })
        : orig(u, i)))
    mount()
    fireEvent.click(await screen.findByRole('tab', { name: 'Services' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Delete github' }))
    const dlg = await screen.findByRole('dialog')
    fireEvent.click(within(dlg).getByRole('button', { name: 'Delete service' }))
    const problems = await within(dlg).findByRole('alert', { name: 'Server problems' })
    expect(problems.textContent).toContain('policy defines no profiles and no services')
    expect(be.calls.length).toBeGreaterThan(0)
  })

  it('a stale If-Match (409) on save reloads the lists so reopening sends the new ETag', async () => {
    const be = backend({ profiles: [structuredClone(OTHER)] })
    const orig = globalThis.fetch as unknown as (u: string, i?: RequestInit) => Promise<Response>
    let first = true
    vi.stubGlobal('fetch', vi.fn(async (u: string, i?: RequestInit) => {
      if (i?.method === 'PUT' && first) {
        be.calls.push({ method: 'PUT', path: u, headers: (i.headers ?? {}) as Record<string, string> })
        first = false
        // another operator changed the document meanwhile: the list now reports sha2
        be.bump()
        return new Response(JSON.stringify({ code: 'conflict', detail: 'policy changed since it was read; reload and retry' }), { status: 409, headers: { 'Content-Type': 'application/json' } })
      }
      return orig(u, i)
    }))
    mount()
    fireEvent.click(await screen.findByRole('button', { name: 'Edit ci-runner' }))
    await screen.findByRole('form', { name: 'Edit profile ci-runner' })
    fireEvent.click(btn('Save changes'))
    await screen.findByText(/policy changed since you opened this form/i)
    fireEvent.click(btn('Cancel'))
    await waitFor(() => expect(be.calls.filter((c) => c.method === 'GET' && c.path === '/v1/policy/profiles').length).toBeGreaterThanOrEqual(2))
    fireEvent.click(await screen.findByRole('button', { name: 'Edit ci-runner' }))
    await screen.findByRole('form', { name: 'Edit profile ci-runner' })
    fireEvent.click(btn('Save changes'))
    await screen.findByRole('status', { name: 'Saved' })
    const puts = be.calls.filter((c) => c.method === 'PUT')
    expect(puts.map((p) => p.headers['If-Match'])).toEqual(['"sha1"', '"sha2"'])
  })
})

describe('update policy modal', () => {
  const yaml = () => screen.getByLabelText('Policy rules (YAML)') as HTMLTextAreaElement
  const open = async (name = 'YAML: update policy builder') => {
    fireEvent.click(await screen.findByRole('button', { name }))
    return screen.findByRole('dialog')
  }

  it('every row has the action; the modal shows a read-only name and the current rules', async () => {
    backend({ profiles: [structuredClone(PROFILE), structuredClone(OTHER)] })
    mount()
    await screen.findByRole('row', { name: 'Profile ci-runner' })
    expect(screen.getAllByRole('button', { name: /^YAML: update policy / })).toHaveLength(2)
    const d = await open()
    expect(within(d).getByText('Update policy')).toBeTruthy()
    expect((within(d).getByLabelText('Profile name') as HTMLInputElement).readOnly).toBe(true)
    expect((within(d).getByLabelText('Profile name') as HTMLInputElement).value).toBe('builder')
    expect(yaml().value).toContain('/repos/acme/**')
    expect(yaml().value).not.toMatch(/dependents|links|^name:/m)
  })

  it('saves with PUT + If-Match, then reopening shows the new content', async () => {
    const be = backend({ profiles: [structuredClone(PROFILE)] })
    mount()
    await open()
    fireEvent.change(yaml(), { target: { value: yaml().value.replace('/repos/acme/**', '/repos/other/**') } })
    fireEvent.click(btn('Save'))
    expect((await screen.findByRole('status', { name: 'Saved' })).textContent).toContain('Profile builder updated.')
    expect(screen.queryByRole('dialog')).toBeNull()
    const put = be.calls.find((c) => c.method === 'PUT')!
    expect(put.path).toBe('/v1/policy/profiles/builder')
    expect(put.headers['If-Match']).toBe('"sha1"')
    expect(put.body).toMatchObject({ name: 'builder', services: { github: { allow: [{ methods: ['GET'], paths: ['/repos/other/**'] }] } } })
    await open()
    expect(yaml().value).toContain('/repos/other/**')
  })

  it('invalid YAML or schema shows an error in the open modal and sends nothing', async () => {
    const be = backend({ profiles: [structuredClone(PROFILE)] })
    mount()
    await open()
    fireEvent.change(yaml(), { target: { value: 'enrollment: [unclosed' } })
    fireEvent.click(btn('Save'))
    expect((await screen.findByRole('alert', { name: 'Update problems' })).textContent).toMatch(/YAML syntax/)
    fireEvent.change(yaml(), { target: { value: 'enrollment: sometimes\n' } })
    fireEvent.click(btn('Save'))
    expect((await screen.findByRole('alert', { name: 'Update problems' })).textContent).toMatch(/Nothing was saved/)
    expect(screen.getByRole('dialog')).toBeTruthy()
    expect(be.calls.some((c) => c.method === 'PUT')).toBe(false)
  })

  it('shows a server rejection inline without closing', async () => {
    const be = backend({ profiles: [structuredClone(PROFILE)] })
    const inner = globalThis.fetch as unknown as (u: string, i?: RequestInit) => Promise<Response>
    vi.stubGlobal('fetch', vi.fn(async (u: string, i?: RequestInit) => (i?.method === 'PUT' ? new Response(JSON.stringify({ code: 'invalid', detail: 'bad', fields: { 'services.github': 'unknown service' } }), { status: 422, headers: { 'Content-Type': 'application/json' } }) : inner(u, i))))
    mount()
    await open()
    fireEvent.click(btn('Save'))
    expect((await screen.findByRole('alert', { name: 'Update problems' })).textContent).toContain('services.github: unknown service')
    expect(screen.getByRole('dialog')).toBeTruthy()
    expect(be.profiles[0].services).toHaveProperty('github')
  })

  it('Cancel discards edits', async () => {
    const be = backend({ profiles: [structuredClone(PROFILE)] })
    mount()
    await open()
    fireEvent.change(yaml(), { target: { value: 'enrollment: auto\n' } })
    fireEvent.click(btn('Cancel'))
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(be.calls.some((c) => c.method === 'PUT')).toBe(false)
    await open()
    expect(yaml().value).toContain('/repos/acme/**')
  })

  it('works for services too', async () => {
    const be = backend({ services: [structuredClone(SERVICE)] })
    mount()
    fireEvent.click(await screen.findByRole('tab', { name: 'Services' }))
    await open('YAML: update policy github')
    expect(yaml().value).toContain('https://api.github.com')
    fireEvent.change(yaml(), { target: { value: yaml().value.replace('github/pat', 'github/pat2') } })
    fireEvent.click(btn('Save'))
    await screen.findByRole('status', { name: 'Saved' })
    expect(be.calls.find((c) => c.method === 'PUT')!.body).toMatchObject({ name: 'github', secret: 'github/pat2' })
  })

  it('focuses the YAML textarea, and the row button has a tooltip', async () => {
    backend({ profiles: [structuredClone(PROFILE)] })
    mount()
    expect((await screen.findByRole('button', { name: 'YAML: update policy builder' })).getAttribute('title')).toBe('Edit builder as YAML')
    await open()
    await waitFor(() => expect(document.activeElement).toBe(yaml()))
  })

  it('an unmodified Save of a profile shaped like the real server response (lease name, Go durations) succeeds', async () => {
    const real = structuredClone(PROFILE) as PolicyProfile & { leases: Record<string, unknown> }
    real.leases = { pg: { name: 'pg', mode: 'dynamic', role: 'app', ttl: '15m0s', max_ttl: '1h0m0s' } }
    const be = backend({ profiles: [real] })
    mount()
    await open()
    expect(yaml().value).not.toMatch(/name:/)
    fireEvent.click(btn('Save'))
    expect((await screen.findByRole('status', { name: 'Saved' })).textContent).toContain('Profile builder updated.')
    const put = be.calls.find((c) => c.method === 'PUT')!
    expect((put.body as { leases: Record<string, object> }).leases.pg).toEqual({ mode: 'dynamic', role: 'app', ttl: '15m0s', max_ttl: '1h0m0s' })
  })

  it('a 409 "changed since" shows the message, keeps the dialog open and refetches the lists', async () => {
    const be = backend({ profiles: [structuredClone(PROFILE)] })
    const inner = globalThis.fetch as unknown as (u: string, i?: RequestInit) => Promise<Response>
    vi.stubGlobal('fetch', vi.fn(async (u: string, i?: RequestInit) => (i?.method === 'PUT' ? new Response(JSON.stringify({ code: 'conflict', detail: 'policy changed since it was read; reload and retry' }), { status: 409, headers: { 'Content-Type': 'application/json' } }) : inner(u, i))))
    mount()
    await open()
    const gets = () => be.calls.filter((c) => c.method === 'GET' && c.path === '/v1/policy/profiles').length
    const before = gets()
    fireEvent.click(btn('Save'))
    expect((await screen.findByRole('alert', { name: 'Update problems' })).textContent).toMatch(/changed since you opened this dialog/)
    expect(screen.getByRole('dialog')).toBeTruthy()
    await waitFor(() => expect(gets()).toBeGreaterThan(before))
  })

  it('an unresolved alias or alias bomb is rejected inline and nothing is sent', async () => {
    const be = backend({ profiles: [structuredClone(PROFILE)] })
    mount()
    await open()
    fireEvent.change(yaml(), { target: { value: 'enrollment: *nope\n' } })
    fireEvent.click(btn('Save'))
    expect((await screen.findByRole('alert', { name: 'Update problems' })).textContent).toMatch(/YAML aliases: Unresolved alias/)
    const names = 'abcdefghij'.split('')
    const bomb = ['a: &a [x, x, x, x, x, x, x, x, x]', ...names.slice(1).map((c, i) => `${c}: &${c} [${Array(9).fill('*' + names[i]).join(', ')}]`), 'enrollment: *j'].join('\n')
    fireEvent.change(yaml(), { target: { value: bomb } })
    fireEvent.click(btn('Save'))
    await waitFor(() => expect(screen.getByRole('alert', { name: 'Update problems' }).textContent).toMatch(/YAML aliases: Excessive alias count/))
    expect(be.calls.some((c) => c.method === 'PUT')).toBe(false)
  })

  it('a "name" key in the YAML is refused and nothing is sent', async () => {
    const be = backend({ profiles: [structuredClone(PROFILE)] })
    mount()
    await open()
    fireEvent.change(yaml(), { target: { value: 'name: other\n' + yaml().value } })
    fireEvent.click(btn('Save'))
    expect((await screen.findByRole('alert', { name: 'Update problems' })).textContent).toContain('The name cannot be changed here')
    expect(be.calls.some((c) => c.method === 'PUT')).toBe(false)
  })
})
