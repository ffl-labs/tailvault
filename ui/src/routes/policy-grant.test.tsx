import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { CAP_AGENT, GrantPanel, grantSnippet, type NetworkNames } from './policy-grant'

afterEach(cleanup)

// HuJSON subset used here: whole-line comments only.
const strip = (s: string) => s.split('\n').filter((l) => !l.trim().startsWith('//')).join('\n')

describe('grantSnippet', () => {
  it('parses as JSON once comments are stripped and carries name, tags, dst and capability', () => {
    const g = JSON.parse(strip(grantSnippet('ci-runner', ['tag:agent-ci', 'tag:agent-ci2'])))
    expect(g.src).toEqual(['tag:agent-ci', 'tag:agent-ci2'])
    expect(g.dst).toEqual(['tag:tailvault'])
    expect(g.app[CAP_AGENT]).toEqual([{ profiles: ['ci-runner'] }])
    expect(CAP_AGENT).toBe('tailvault.local/cap/agent')
  })
  it('escapes odd input rather than breaking the JSON', () => {
    const g = JSON.parse(strip(grantSnippet('a"b', ['tag:x'])))
    expect(g.app[CAP_AGENT][0].profiles).toEqual(['a"b'])
  })
  it('honours a different vault tag', () => {
    expect(JSON.parse(strip(grantSnippet('p', ['tag:a'], { ...CUSTOM, vault_tag: 'tag:vault2' }))).dst).toEqual(['tag:vault2'])
  })
})

describe('GrantPanel', () => {
  it('shows the snippet and copies exactly it', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.assign(navigator, { clipboard: { writeText } })
    render(<GrantPanel name="reviewer" tags={['tag:agent-claude']} open />)
    expect(screen.getByLabelText('Tailscale grant snippet').textContent).toContain('"reviewer"')
    fireEvent.click(screen.getByRole('button', { name: 'Copy grant' }))
    await waitFor(() => expect(screen.getByRole('status').textContent).toBe('Copied.'))
    expect(writeText).toHaveBeenCalledWith(grantSnippet('reviewer', ['tag:agent-claude']))
  })
  it('disables Copy until there is a name and a tag', () => {
    render(<GrantPanel name="x" tags={[]} open />)
    expect((screen.getByRole('button', { name: 'Copy grant' }) as HTMLButtonElement).disabled).toBe(true)
  })
})

// Effective names from the server (--cap-prefix, --tag-server, --listen, --broker-http).
const CUSTOM: NetworkNames = { vault_tag: 'tag:example-vault', cap_agent: 'example.com/vault/cap/agent', port: 9443, broker_port: 9080 }

describe('non-default network config', () => {
  it('renders the configured capability, tag and ports', () => {
    const g = JSON.parse(strip(grantSnippet('ci', ['tag:agent-ci'], CUSTOM)))
    expect(g.dst).toEqual(['tag:example-vault'])
    expect(g.ip).toEqual(['tcp:9443', 'tcp:9080'])
    expect(g.app).toEqual({ 'example.com/vault/cap/agent': [{ profiles: ['ci'] }] })
  })
  it('omits the broker port when the broker is disabled', () => {
    expect(JSON.parse(strip(grantSnippet('ci', ['tag:a'], { ...CUSTOM, broker_port: 0 }))).ip).toEqual(['tcp:9443'])
  })
  it('GrantPanel shows and copies the configured values, never the defaults', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.assign(navigator, { clipboard: { writeText } })
    render(<GrantPanel name="ci" tags={['tag:agent-ci']} open network={CUSTOM} />)
    const shown = screen.getByLabelText('Tailscale grant snippet').textContent ?? ''
    for (const want of ['tag:example-vault', 'example.com/vault/cap/agent', 'tcp:9443', 'tcp:9080']) expect(shown).toContain(want)
    for (const bad of ['tailvault.local', 'tag:tailvault', '8443', '8080']) expect(shown).not.toContain(bad)
    fireEvent.click(screen.getByRole('button', { name: 'Copy grant' }))
    await waitFor(() => expect(writeText).toHaveBeenCalledWith(grantSnippet('ci', ['tag:agent-ci'], CUSTOM)))
  })
})
