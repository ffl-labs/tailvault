import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { AddAgentDialog } from './add-agent'
import { agentProfileBody, agentPrompt, agentTag, authKeySteps, tailnetSnippet, validateAgent } from './add-agent-model'
import { CAP_AGENT } from './policy-grant'

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

// HuJSON subset used by the snippet: whole-line comments and a trailing comma after the tagOwners entry.
const strip = (s: string) => s.split('\n').filter((l) => !l.trim().startsWith('//')).join('\n')

describe('add-agent model', () => {
  it('builds a minimal profile: one tag, approve enrolment, GET only, nothing else', () => {
    const b = agentProfileBody({ name: ' ci-bot ', services: [{ service: 'github', paths: ['/repos/acme/**'] }], secretFolders: [] })
    expect(b).toEqual({
      name: 'ci-bot',
      tailnet: { tags: ['tag:agent-ci-bot'] },
      enrollment: 'approve',
      services: { github: { allow: [{ methods: ['GET'], paths: ['/repos/acme/**'] }] } },
    })
    expect(b.leases).toBeUndefined()
    expect(b.allow_reveal).toBeUndefined()
    expect(b.secrets).toBeUndefined()
  })
  it('lists secret folders under secrets.use.operator_paths only', () => {
    const b = agentProfileBody({ name: 'x', services: [], secretFolders: ['shared/prod/dns/*'] })
    expect(b.secrets).toEqual({ use: { operator_paths: ['shared/prod/dns/*'] } })
  })
  it('validates name, paths and folders', () => {
    expect(validateAgent({ name: '', services: [], secretFolders: [] }).name).toBeTruthy()
    expect(validateAgent({ name: 'Bad Name', services: [], secretFolders: [] }).name).toBeTruthy()
    expect(validateAgent({ name: 'a', services: [], secretFolders: [] }, ['a']).name).toMatch(/already exists/)
    expect(validateAgent({ name: 'a', services: [{ service: 'g', paths: [] }], secretFolders: [] })['services[0].paths']).toBeTruthy()
    expect(validateAgent({ name: 'a', services: [{ service: 'g', paths: ['no-slash'] }], secretFolders: [] })['services[0].paths']).toBeTruthy()
    expect(validateAgent({ name: 'a', services: [], secretFolders: ['one'] })['secretFolders[0]']).toBeTruthy()
    expect(validateAgent({ name: 'a', services: [{ service: 'g', paths: ['/x/**'] }], secretFolders: ['p/q/*'] })).toEqual({})
  })
  it('the tailnet snippet parses and carries tagOwners, the grant and no real hosts', () => {
    const s = tailnetSnippet('ci-bot')
    const owners = JSON.parse(`{${strip(s).split('\n\n')[0].replace(/,\s*$/, '')}}`)
    expect(owners['tag:agent-ci-bot']).toEqual(['autogroup:admin'])
    const grant = JSON.parse(strip(s).split('\n\n')[1])
    expect(grant.src).toEqual(['tag:agent-ci-bot'])
    expect(grant.dst).toEqual(['tag:tailvault'])
    expect(grant.app[CAP_AGENT]).toEqual([{ profiles: ['ci-bot'] }])
  })
  it('the tailnet snippet follows non-default vault tag, capability and ports', () => {
    const net = { vault_tag: 'tag:example-vault', cap_agent: 'example.com/vault/cap/agent', port: 9443, broker_port: 9080 }
    const s = tailnetSnippet('ci-bot', net)
    const grant = JSON.parse(strip(s).split('\n\n')[1])
    expect(grant.dst).toEqual(['tag:example-vault'])
    expect(grant.ip).toEqual(['tcp:9443', 'tcp:9080'])
    expect(grant.app['example.com/vault/cap/agent']).toEqual([{ profiles: ['ci-bot'] }])
    expect(s).not.toContain('tailvault')
    expect(s).not.toContain('8443')
  })
  it('the auth key steps are one-off, tagged and never ask for the key to be pasted anywhere shared', () => {
    const t = authKeySteps('ci-bot').join('\n')
    expect(t).toContain('Reusable off')
    expect(t).toContain(agentTag('ci-bot'))
    expect(t).toContain('install -m 0600 /dev/null ~/.tailvault-authkey-ci-bot')
    expect(t).toMatch(/Never paste the key/)
    expect(t).not.toMatch(/tskey-|api key for the tailnet/i)
  })
  it('the agent prompt leads with tailvault enroll, keeps the key only on a legacy line, and forbids touching the host Tailscale', () => {
    const p = agentPrompt('ci-bot', 'https://vault.example.ts.net:8443/')
    const ls = p.split('\n')
    expect(p).toContain('https://vault.example.ts.net:8443/llms.txt section 0')
    expect(ls[1]).toBe('    tailvault enroll https://vault.example.ts.net:8443 --same-as ci-bot --reason "<why you need access>"')
    expect(p).toContain('Please approve request <id>')
    expect(p).toMatch(/Do not change this machine's own Tailscale/)
    expect(p).not.toMatch(/advertise-tags|tailscale up|yaml|\bacl\b/i)
    const keyLines = ls.filter((l) => /auth ?key/i.test(l))
    expect(keyLines).toHaveLength(1)
    expect(keyLines[0]).toMatch(/^Legacy flow only/)
    expect(keyLines[0]).toContain('~/.tailvault-authkey-ci-bot')
    expect(ls.indexOf(keyLines[0])).toBe(ls.length - 1)
  })
})

function backend() {
  const posts: { path: string; body: { name: string } & Record<string, unknown> }[] = []
  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
  vi.stubGlobal(
    'fetch',
    vi.fn(async (url: string, init?: RequestInit) => {
      const u = new URL(url, 'http://x')
      const method = init?.method ?? 'GET'
      if (u.pathname === '/v1/policy/profiles' && method === 'GET') return json(200, { version: 1, sha256: 'sha1', profiles: [{ name: 'existing', tailnet: { tags: ['tag:e'] }, links: [], dependents: [] }] })
      if (u.pathname === '/v1/policy/services' && method === 'GET')
        return json(200, { version: 1, sha256: 'sha1', services: [{ name: 'github', upstream: 'https://api.example.com', inject: { format: 'x' }, secret: 's', links: [], dependents: [] }] })
      if (u.pathname === '/v1/policy/profiles' && method === 'POST') {
        const body = JSON.parse(init!.body as string)
        posts.push({ path: u.pathname, body })
        return json(200, { profile: { ...body, links: [], dependents: [] }, apply: { version: 2, sha256: 'sha2', changes: [] } })
      }
      return json(404, { code: 'not_found', detail: 'nope' })
    }),
  )
  return posts
}

describe('AddAgentDialog', () => {
  it('creates the minimal profile through the policy API and then shows snippet, key steps and prompt', async () => {
    const posts = backend()
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(<QueryClientProvider client={qc}><AddAgentDialog onClose={() => undefined} /></QueryClientProvider>)
    fireEvent.change(screen.getByLabelText('Agent name'), { target: { value: 'ci-bot' } })
    fireEvent.click(await screen.findByLabelText('Allow service github'))
    fireEvent.change(screen.getByLabelText('Paths for github'), { target: { value: '/repos/acme/**' } })
    fireEvent.click(screen.getByRole('button', { name: 'Create profile and show setup' }))
    await screen.findByTestId('add-agent-result')
    expect(posts).toHaveLength(1)
    expect(posts[0].body).toEqual({
      name: 'ci-bot',
      tailnet: { tags: ['tag:agent-ci-bot'] },
      enrollment: 'approve',
      services: { github: { allow: [{ methods: ['GET'], paths: ['/repos/acme/**'] }] } },
    })
    expect(screen.getByLabelText('Tailnet policy snippet').textContent).toContain('tagOwners')
    expect(screen.getByLabelText('Agent prompt').textContent).toContain('/llms.txt section 0')
    expect(screen.getByLabelText('Agent prompt').textContent).toContain(`tailvault enroll ${window.location.origin} --same-as ci-bot`)
  })
  it('shows a Legacy flow notice that points to the one-step flow', () => {
    backend()
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(<QueryClientProvider client={qc}><AddAgentDialog onClose={() => undefined} /></QueryClientProvider>)
    const n = screen.getByTestId('legacy-flow-notice').textContent ?? ''
    expect(n).toContain('Legacy flow')
    expect(n).toContain('Agents -> Enrollment requests')
    expect(n).toContain('docs/guide/operator.md#2-onboard-an-agent-host')
    expect(n).toContain('tailvault enroll')
  })
  it('refuses a duplicate name and a service without paths, and posts nothing', async () => {
    const posts = backend()
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(<QueryClientProvider client={qc}><AddAgentDialog onClose={() => undefined} /></QueryClientProvider>)
    fireEvent.change(screen.getByLabelText('Agent name'), { target: { value: 'existing' } })
    await waitFor(() => expect(screen.getByRole('alert').textContent).toMatch(/already exists/))
    fireEvent.click(await screen.findByLabelText('Allow service github'))
    fireEvent.click(screen.getByRole('button', { name: 'Create profile and show setup' }))
    expect(posts).toHaveLength(0)
    await waitFor(() => expect(screen.getAllByRole('alert').map((a) => a.textContent).join(' ')).toMatch(/at least one path/))
  })
})
