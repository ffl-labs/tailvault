// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Tailvault Authors

import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, describe, expect, it, vi } from 'vitest'

vi.mock('./api', async (orig) => ({
  ...(await orig<typeof import('./api')>()),
  api: { revealSecret: vi.fn(async () => ({ id: 's1', version: 2, value: 'PLAINTEXT-SENTINEL' })) },
}))
import { ApiError, api } from './api'
import { Reveal } from './secrets'

const SENTINEL = 'PLAINTEXT-SENTINEL'
const EXACT = '  pa ss\n\tü€🔑  '
const secret = { id: 's1', path: 'a/b', kind: 'api_key' as const, current_version: 2, created_at: new Date().toISOString() }

const renderReveal = () =>
  render(
    <QueryClientProvider client={new QueryClient()}>
      <Reveal secret={secret} />
    </QueryClientProvider>,
  )
const copyBtn = () => screen.getByRole('button', { name: 'Copy value' })
const copied = () => screen.getByText('Copied to the clipboard')
const defineClip = (v: unknown) => Object.defineProperty(navigator, 'clipboard', { value: v, configurable: true })
const origClip = Object.getOwnPropertyDescriptor(navigator, 'clipboard')
const origExec = Object.getOwnPropertyDescriptor(document, 'execCommand')
/** jsdom has no execCommand; make sure there is something to spy on, then restore it afterwards. */
const mockExec = (impl: (cmd: string) => boolean) => {
  if (!document.execCommand) Object.defineProperty(document, 'execCommand', { value: () => false, configurable: true, writable: true })
  return vi.spyOn(document, 'execCommand').mockImplementation(impl)
}
const deferred = (value: string) => {
  let release!: () => void
  const p = new Promise<{ id: string; version: number; value: string }>((res) => (release = () => res({ id: 's1', version: 2, value })))
  return { p, release }
}
/** Collects every node added under body (text and form values), including nodes removed again before a tick. */
const observeDom = () => {
  const seen: string[] = []
  const grab = (n: Node) => {
    seen.push(n.textContent ?? '')
    if (n instanceof HTMLTextAreaElement || n instanceof HTMLInputElement) seen.push(n.value)
    n.childNodes.forEach(grab)
  }
  const drain = (ms: MutationRecord[]) =>
    ms.forEach((m) => {
      m.addedNodes.forEach(grab)
      if (m.type === 'characterData') seen.push(m.target.textContent ?? '')
    })
  const mo = new MutationObserver(drain)
  mo.observe(document.body, { childList: true, subtree: true, characterData: true })
  return {
    text: () => {
      drain(mo.takeRecords())
      mo.disconnect()
      return seen.join('|')
    },
  }
}

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  if (origClip) Object.defineProperty(navigator, 'clipboard', origClip)
  else delete (navigator as unknown as Record<string, unknown>).clipboard
  if (origExec) Object.defineProperty(document, 'execCommand', origExec)
  else delete (document as unknown as Record<string, unknown>).execCommand
})

describe('Copy', () => {
  it('copies the exact value, announces it and never shows the secret', async () => {
    const writeText = vi.fn(async () => {})
    defineClip({ writeText })
    renderReveal()
    fireEvent.click(copyBtn())
    await waitFor(() => expect(copied()).toBeTruthy())
    expect(writeText).toHaveBeenCalledWith(SENTINEL)
    expect(screen.queryByTestId('revealed-value')).toBeNull()
    expect(document.body.textContent).not.toContain(SENTINEL)
  })

  it('copies spaces, newline, tab and non-ASCII byte-for-byte (no trim)', async () => {
    vi.mocked(api.revealSecret).mockResolvedValueOnce({ id: 's1', version: 2, value: EXACT })
    const writeText = vi.fn(async (_t: string) => {})
    defineClip({ writeText })
    renderReveal()
    fireEvent.click(copyBtn())
    await waitFor(() => expect(writeText).toHaveBeenCalled())
    expect(writeText.mock.calls[0][0]).toBe(EXACT)
  })

  it('keeps the visible label "Copy value" (WCAG 2.5.3) and focus on the button', async () => {
    defineClip({ writeText: vi.fn(async () => {}) })
    renderReveal()
    const b = copyBtn()
    b.focus()
    fireEvent.click(b)
    expect(b.getAttribute('aria-disabled')).toBe('true')
    expect(b.hasAttribute('disabled')).toBe(false)
    expect(document.activeElement).toBe(b)
    await waitFor(() => expect(copied()).toBeTruthy())
    expect(document.activeElement).toBe(b)
    expect(b.textContent).toBe('Copy value')
    expect(b.hasAttribute('aria-label')).toBe(false)
  })

  it('ignores a second click while one is pending', async () => {
    const d = deferred(SENTINEL)
    vi.mocked(api.revealSecret).mockClear()
    vi.mocked(api.revealSecret).mockImplementationOnce(() => d.p)
    defineClip({ writeText: vi.fn(async () => {}) })
    renderReveal()
    fireEvent.click(copyBtn())
    fireEvent.click(copyBtn())
    expect(api.revealSecret).toHaveBeenCalledTimes(1)
    d.release()
    await waitFor(() => expect(copied()).toBeTruthy())
  })

  it('wrong passkey: nothing copied, error shown', async () => {
    const writeText = vi.fn(async () => {})
    defineClip({ writeText })
    vi.mocked(api.revealSecret).mockRejectedValueOnce(new ApiError(403, 'forbidden', 'Passkey verification failed'))
    renderReveal()
    fireEvent.click(copyBtn())
    await waitFor(() => expect(screen.getByRole('alert')).toBeTruthy())
    expect(writeText).not.toHaveBeenCalled()
    expect(screen.queryByText('Copied to the clipboard')).toBeNull()
  })

  it('cancelled passkey prompt: nothing copied, error shown', async () => {
    const writeText = vi.fn(async () => {})
    defineClip({ writeText })
    vi.mocked(api.revealSecret).mockRejectedValueOnce(new DOMException('The operation was cancelled', 'NotAllowedError'))
    renderReveal()
    fireEvent.click(copyBtn())
    await waitFor(() => expect(screen.getByRole('alert')).toBeTruthy())
    expect(writeText).not.toHaveBeenCalled()
  })

  it('permission denied and the fallback refused: error, no Copied, secret never enters the DOM', async () => {
    const dom = observeDom()
    defineClip({
      writeText: async () => {
        throw new Error('denied')
      },
    })
    mockExec(() => false)
    renderReveal()
    fireEvent.click(copyBtn())
    await waitFor(() => expect(screen.getByRole('alert')).toBeTruthy())
    expect(screen.queryByText('Copied to the clipboard')).toBeNull()
    expect(dom.text()).not.toContain(SENTINEL)
  })

  it('permission denied then copy-event fallback works: copied via clipboardData, no DOM node, focus kept', async () => {
    defineClip({
      writeText: async () => {
        throw new Error('denied')
      },
    })
    let got: string | undefined
    mockExec((cmd) => {
      expect(cmd).toBe('copy')
      const ev = Object.assign(new Event('copy', { cancelable: true }), {
        clipboardData: { setData: (_t: string, v: string) => (got = v) },
      })
      document.dispatchEvent(ev)
      return ev.defaultPrevented
    })
    const dom = observeDom()
    renderReveal()
    const b = copyBtn()
    b.focus()
    fireEvent.click(b)
    await waitFor(() => expect(copied()).toBeTruthy())
    expect(got).toBe(SENTINEL)
    expect(dom.text()).not.toContain(SENTINEL)
    expect(document.activeElement).toBe(b)
  })

  it('insecure context (navigator.clipboard undefined): uses the copy-event fallback, byte-for-byte', async () => {
    vi.mocked(api.revealSecret).mockResolvedValueOnce({ id: 's1', version: 2, value: EXACT })
    defineClip(undefined)
    let got: string | undefined
    mockExec(() => {
      const ev = Object.assign(new Event('copy', { cancelable: true }), {
        clipboardData: { setData: (_t: string, v: string) => (got = v) },
      })
      document.dispatchEvent(ev)
      return true
    })
    renderReveal()
    fireEvent.click(copyBtn())
    await waitFor(() => expect(copied()).toBeTruthy())
    expect(got).toBe(EXACT)
  })

  it('insecure context and the fallback is refused: error, no Copied', async () => {
    defineClip(undefined)
    mockExec(() => false)
    renderReveal()
    fireEvent.click(copyBtn())
    await waitFor(() => expect(screen.getByRole('alert')).toBeTruthy())
    expect(screen.queryByText('Copied to the clipboard')).toBeNull()
  })

  it('with ClipboardItem: clipboard.write is called in the click, before the reveal resolves', async () => {
    const d = deferred(EXACT)
    vi.mocked(api.revealSecret).mockImplementationOnce(() => d.p)
    class FakeItem {
      constructor(public items: Record<string, Promise<Blob>>) {}
    }
    vi.stubGlobal('ClipboardItem', FakeItem)
    const write = vi.fn(async (items: FakeItem[]) => {
      await items[0].items['text/plain']
    })
    const writeText = vi.fn(async () => {})
    defineClip({ write, writeText })
    renderReveal()
    fireEvent.click(copyBtn())
    expect(write).toHaveBeenCalledTimes(1) // synchronously; the reveal is still pending
    d.release()
    await waitFor(() => expect(copied()).toBeTruthy())
    const blob = await write.mock.calls[0][0][0].items['text/plain']
    expect(blob.type).toBe('text/plain')
    expect(await blob.text()).toBe(EXACT)
    expect(writeText).not.toHaveBeenCalled()
  })

  it('with ClipboardItem: a wrong passkey surfaces as the passkey error', async () => {
    vi.mocked(api.revealSecret).mockRejectedValueOnce(new ApiError(403, 'forbidden', 'Passkey verification failed'))
    vi.stubGlobal(
      'ClipboardItem',
      class {
        constructor(public items: Record<string, Promise<Blob>>) {}
      },
    )
    const writeText = vi.fn(async () => {})
    defineClip({
      write: async (items: { items: Record<string, Promise<Blob>> }[]) => {
        await items[0].items['text/plain']
      },
      writeText,
    })
    renderReveal()
    fireEvent.click(copyBtn())
    await waitFor(() => expect(screen.getByRole('alert').textContent).toContain('Passkey verification failed'))
    expect(writeText).not.toHaveBeenCalled()
  })

  it('writes nothing when unmounted mid-flight', async () => {
    const d = deferred(SENTINEL)
    vi.mocked(api.revealSecret).mockImplementationOnce(() => d.p)
    const writeText = vi.fn(async () => {})
    defineClip({ writeText })
    const { unmount } = renderReveal()
    fireEvent.click(copyBtn())
    unmount()
    d.release()
    await new Promise((r) => setTimeout(r, 20))
    expect(writeText).not.toHaveBeenCalled()
  })

  it('a failed Copy error is cleared when Reveal starts', async () => {
    defineClip({ writeText: vi.fn() })
    vi.mocked(api.revealSecret).mockRejectedValueOnce(new ApiError(403, 'forbidden', 'Passkey verification failed'))
    renderReveal()
    fireEvent.click(copyBtn())
    await waitFor(() => expect(screen.getByRole('alert')).toBeTruthy())
    fireEvent.click(screen.getByText('Reveal value'))
    await waitFor(() => expect(screen.getByTestId('revealed-value')).toBeTruthy())
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('a failed Reveal error is cleared when Copy starts', async () => {
    defineClip({ writeText: vi.fn(async () => {}) })
    vi.mocked(api.revealSecret).mockRejectedValueOnce(new ApiError(403, 'forbidden', 'Passkey verification failed'))
    renderReveal()
    fireEvent.click(screen.getByText('Reveal value'))
    await waitFor(() => expect(screen.getByRole('alert')).toBeTruthy())
    fireEvent.click(copyBtn())
    await waitFor(() => expect(copied()).toBeTruthy())
    expect(screen.queryByRole('alert')).toBeNull()
  })
})
