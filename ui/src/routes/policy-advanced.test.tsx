import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const diffPolicy = vi.fn()
const applyPolicy = vi.fn()
vi.mock('./api', async (orig) => ({
  ...(await orig<typeof import('./api')>()),
  api: { diffPolicy: (t: string) => diffPolicy(t), applyPolicy: (t: string, m?: unknown) => applyPolicy(t, m) },
}))
import { PolicyAdvanced } from './policy-advanced'

const active = `version: 1
profiles:
  b:
    tailnet: { tags: ["tag:agent-claude"] }
    enrollment: approve
services: {}
`
const ETAG = '"etag-1"'
const result = { version: 2, sha256: 'a'.repeat(64), changes: [{ direction: 'widened', summary: 'profile c added' }], dry_run: true }
const incoming = 'version: 1\nprofiles:\n  c:\n    tailnet: { tags: ["tag:agent-x"] }\n    enrollment: approve\n'

function mount(onApplied = vi.fn(), activeText: string | null = active, etag: string | null = ETAG) {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <PolicyAdvanced activeText={activeText} activeEtag={etag} onApplied={onApplied} />
    </QueryClientProvider>,
  )
  fireEvent.click(screen.getByText(/^Advanced/))
  return onApplied
}
const paste = (t: string) => fireEvent.change(screen.getByLabelText('YAML to import'), { target: { value: t } })

beforeEach(() => {
  diffPolicy.mockReset().mockResolvedValue(result)
  applyPolicy.mockReset().mockResolvedValue({ ...result, dry_run: false })
})
afterEach(cleanup)

describe('PolicyAdvanced', () => {
  it('is collapsed by default: YAML tools do not clutter the main flow', () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <PolicyAdvanced activeText={active} activeEtag={ETAG} onApplied={() => {}} />
      </QueryClientProvider>,
    )
    expect(screen.queryByText('Import YAML')).toBeNull()
    expect(screen.getByText(/^Advanced/)).toBeTruthy()
  })

  it('copies an exported profile to the clipboard', async () => {
    const writeText = vi.fn(async () => {})
    Object.assign(navigator, { clipboard: { writeText } })
    mount()
    fireEvent.click(screen.getByLabelText('Copy YAML for profile b'))
    await waitFor(() => expect(writeText).toHaveBeenCalled())
    expect((writeText.mock.calls[0] as unknown as [string])[0]).toContain('profiles:\n  b:')
  })

  it('previews, then saves only after confirmation (one atomic apply of the merged doc)', async () => {
    const onApplied = mount()
    paste(incoming)
    fireEvent.click(screen.getByText('Preview import'))
    await screen.findByTestId('import-preview')
    expect(screen.getByText('profile c added')).toBeTruthy()
    expect(diffPolicy).toHaveBeenCalledTimes(1)
    expect(applyPolicy).not.toHaveBeenCalled()
    fireEvent.click(screen.getByText('Confirm import'))
    await waitFor(() => expect(onApplied).toHaveBeenCalled())
    expect(applyPolicy).toHaveBeenCalledTimes(1)
    const sent = applyPolicy.mock.calls[0][0] as string
    expect(sent).toContain('  b:')
    expect(sent).toContain('  c:')
  })

  it('invalid YAML shows clear errors and calls no API', async () => {
    mount()
    paste('profiles:\n  a: [\n')
    fireEvent.click(screen.getByText('Preview import'))
    const box = await screen.findByLabelText('Import problems')
    expect(box.textContent).toMatch(/Nothing was saved/)
    expect(box.textContent).toMatch(/line \d+/)
    expect(diffPolicy).not.toHaveBeenCalled()
    expect(applyPolicy).not.toHaveBeenCalled()
    expect(screen.queryByText('Confirm import')).toBeNull()
  })

  it('schema-invalid import is rejected client-side with no save', async () => {
    mount()
    paste('version: 1\nprofiles:\n  Bad_Name:\n    enrollment: approve\n')
    fireEvent.click(screen.getByText('Preview import'))
    await screen.findByLabelText('Import problems')
    expect(diffPolicy).not.toHaveBeenCalled()
    expect(applyPolicy).not.toHaveBeenCalled()
  })

  it('a server validation failure on the preview blocks confirm and saves nothing', async () => {
    const { ApiError } = await import('./api')
    diffPolicy.mockRejectedValue(new ApiError(422, 'validation_failed', 'secret does not exist'))
    mount()
    paste(incoming)
    fireEvent.click(screen.getByText('Preview import'))
    const box = await screen.findByLabelText('Import problems')
    expect(box.textContent).toContain('secret does not exist')
    expect(screen.queryByText('Confirm import')).toBeNull()
    expect(applyPolicy).not.toHaveBeenCalled()
  })

  it('sends the server ETag header verbatim as If-Match (not a client-side hash), so a concurrent change cannot be silently reverted', async () => {
    // an ETag that is NOT the sha256 of the text, as for a BOM / non-UTF-8 stored document
    mount(vi.fn(), active, '"server-etag-1"')
    paste(incoming)
    fireEvent.click(screen.getByText('Preview import'))
    await screen.findByTestId('import-preview')
    fireEvent.click(screen.getByText('Confirm import'))
    await waitFor(() => expect(applyPolicy).toHaveBeenCalled())
    expect(applyPolicy.mock.calls[0][1]).toEqual({ ifMatch: '"server-etag-1"' })
  })

  it('with no policy yet, sends If-None-Match: * so a policy applied between Preview and Confirm is not overwritten', async () => {
    mount(vi.fn(), null, null)
    paste(incoming)
    fireEvent.click(screen.getByText('Preview import'))
    await screen.findByTestId('import-preview')
    fireEvent.click(screen.getByText('Confirm import'))
    await waitFor(() => expect(applyPolicy).toHaveBeenCalled())
    expect(applyPolicy.mock.calls[0][1]).toEqual({ ifNoneMatch: true })
  })

  it('refuses to preview against an existing policy when the server gave no ETag', async () => {
    mount(vi.fn(), active, null)
    paste(incoming)
    fireEvent.click(screen.getByText('Preview import'))
    const box = await screen.findByLabelText('Import problems')
    expect(box.textContent).toMatch(/version tag/)
    expect(applyPolicy).not.toHaveBeenCalled()
  })

  it('api.applyPolicy sends the right precondition headers and api.policy returns the ETag header', async () => {
    const { api: real } = await vi.importActual<typeof import('./api')>('./api')
    const calls: { method: string; headers: Record<string, string> }[] = []
    vi.stubGlobal('fetch', vi.fn(async (_u: string, init: RequestInit) => {
      calls.push({ method: init.method!, headers: (init.headers ?? {}) as Record<string, string> })
      if (init.method === 'GET') return new Response('version: 1\n', { status: 200, headers: { 'Content-Type': 'application/yaml', ETag: '"abc"' } })
      return new Response(JSON.stringify(result), { status: 200, headers: { 'Content-Type': 'application/json' } })
    }))
    try {
      expect(await real.policy()).toEqual({ text: 'version: 1\n', etag: '"abc"' })
      await real.applyPolicy('x', { ifMatch: '"abc"' })
      await real.applyPolicy('x', { ifNoneMatch: true })
      expect(calls[1].headers['If-Match']).toBe('"abc"')
      expect(calls[1].headers['If-None-Match']).toBeUndefined()
      expect(calls[2].headers['If-None-Match']).toBe('*')
      expect(calls[2].headers['If-Match']).toBeUndefined()
    } finally {
      vi.unstubAllGlobals()
    }
  })

  it('on a 409 nothing is reported saved, the preview is dropped and the user is told to preview again', async () => {
    const { ApiError } = await import('./api')
    applyPolicy.mockRejectedValue(new ApiError(409, 'conflict', 'policy changed since it was read; reload and retry'))
    const onApplied = mount()
    paste(incoming)
    fireEvent.click(screen.getByText('Preview import'))
    await screen.findByTestId('import-preview')
    fireEvent.click(screen.getByText('Confirm import'))
    const box = await screen.findByLabelText('Import problems')
    expect(box.textContent).toMatch(/policy changed/)
    expect(box.textContent).toMatch(/Preview import again/)
    expect(screen.queryByText('Confirm import')).toBeNull()
    expect(onApplied).not.toHaveBeenCalled()
  })

  it('drops a staged preview when the active policy changes underneath it', async () => {
    const client = new QueryClient()
    const ui = (t: string) => (
      <QueryClientProvider client={client}>
        <PolicyAdvanced activeText={t} activeEtag={ETAG} onApplied={() => {}} />
      </QueryClientProvider>
    )
    const { rerender } = render(ui(active))
    fireEvent.click(screen.getByText(/^Advanced/))
    paste(incoming)
    fireEvent.click(screen.getByText('Preview import'))
    await screen.findByTestId('import-preview')
    rerender(ui(active.replace('approve', 'auto')))
    await waitFor(() => expect(screen.queryByText('Confirm import')).toBeNull())
  })

  it('an alias bomb / unresolved alias shows a problem instead of failing silently', async () => {
    mount()
    paste('version: 1\nservices:\n  a: *nope\n')
    fireEvent.click(screen.getByText('Preview import'))
    const box = await screen.findByLabelText('Import problems')
    expect(box.textContent).toMatch(/alias/i)
    expect(applyPolicy).not.toHaveBeenCalled()
  })

  it('accepts an uploaded file', async () => {
    mount()
    const file = new File([incoming], 'p.yaml', { type: 'application/yaml' })
    fireEvent.change(screen.getByLabelText('YAML file'), { target: { files: [file] } })
    await waitFor(() => expect((screen.getByLabelText('YAML to import') as HTMLTextAreaElement).value).toBe(incoming))
  })
})
