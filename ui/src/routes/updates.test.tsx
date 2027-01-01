import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

const api = vi.hoisted(() => ({ updateCheck: vi.fn(), setUpdateInterval: vi.fn(), checkUpdatesNow: vi.fn() }))
vi.mock('./api', async (orig) => ({ ...(await orig<typeof import('./api')>()), api }))
import { ApiError, type UpdateStatus } from './api'
import { UpdatesPanel } from './updates'

afterEach(cleanup)
beforeEach(() => vi.resetAllMocks())

const base: UpdateStatus = {
  interval: 'daily', intervals: ['off', '6h', 'daily', 'weekly'], running_version: '0.2.0', latest_version: 'v0.2.1', status: 'update_available',
  release_url: 'https://github.com/ffl-labs/tailvault/releases/tag/v0.2.1',
  upgrading_url: 'https://github.com/ffl-labs/tailvault/blob/v0.2.1/docs/upgrading.md',
  checked_at: '2027-01-02T03:04:05Z', next_check_at: '2027-01-03T03:04:05Z',
}
const show = () => {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } })
  render(<QueryClientProvider client={qc}><UpdatesPanel /></QueryClientProvider>)
}

describe('UpdatesPanel', () => {
  it('shows a notice with both links when a newer release exists', async () => {
    api.updateCheck.mockResolvedValue(base)
    show()
    const n = await screen.findByTestId('update-notice')
    expect(n.textContent).toContain('v0.2.1')
    expect(n.textContent).toContain('0.2.0')
    const links = n.querySelectorAll('a')
    expect([...links].map((a) => a.getAttribute('href'))).toEqual([base.release_url, base.upgrading_url])
    for (const a of links) expect(a.getAttribute('rel')).toContain('noopener')
  })

  it('shows no notice when up to date, and says so', async () => {
    api.updateCheck.mockResolvedValue({ ...base, running_version: '0.2.1', status: 'up_to_date' })
    show()
    expect((await screen.findByTestId('update-verdict')).textContent).toBe('up to date')
    expect(screen.queryByTestId('update-notice')).toBeNull()
  })

  it('says cannot compare for an unstamped build', async () => {
    api.updateCheck.mockResolvedValue({ ...base, running_version: 'dev', status: 'cannot_compare' })
    show()
    expect((await screen.findByTestId('update-verdict')).textContent).toBe('cannot compare')
    expect(screen.queryByTestId('update-notice')).toBeNull()
  })

  it('shows when keyd is behind', async () => {
    api.updateCheck.mockResolvedValue({ ...base, running_version: '0.2.1', status: 'up_to_date', keyd_version: '0.1.9', keyd_status: 'update_available' })
    show()
    expect((await screen.findByTestId('update-notice')).textContent).toContain('keyd is behind')
    expect(screen.getByText('behind')).toBeTruthy()
  })

  it('never links to anything but the project release pages', async () => {
    api.updateCheck.mockResolvedValue({ ...base, release_url: 'https://evil.example/x', upgrading_url: 'javascript:alert(1)' })
    show()
    const n = await screen.findByTestId('update-notice')
    expect(n.querySelectorAll('a').length).toBe(0)
  })

  it('shows the last error as text, and the last good answer next to it', async () => {
    api.updateCheck.mockResolvedValue({ ...base, status: 'up_to_date', running_version: '0.2.1', error: 'could not reach the release server <b>x</b>', error_at: '2027-01-02T04:00:00Z' })
    show()
    const e = await screen.findByTestId('update-error')
    expect(e.textContent).toContain('could not reach the release server <b>x</b>')
    expect(e.querySelector('b')).toBeNull()
    expect(screen.getByText('v0.2.1')).toBeTruthy()
  })

  it('changes the interval through the server', async () => {
    api.updateCheck.mockResolvedValue(base)
    api.setUpdateInterval.mockResolvedValue({ ...base, interval: 'off', next_check_at: undefined })
    show()
    const sel = (await screen.findByRole('combobox')) as HTMLSelectElement
    expect([...sel.options].map((o) => o.textContent)).toEqual(['Off', 'Every 6 hours', 'Daily', 'Weekly'])
    expect(sel.value).toBe('daily')
    fireEvent.change(sel, { target: { value: 'off' } })
    await waitFor(() => expect(api.setUpdateInterval).toHaveBeenCalledWith('off'))
    await waitFor(() => expect((screen.getByRole('combobox') as HTMLSelectElement).value).toBe('off'))
    expect(screen.getByText('automatic checks are off')).toBeTruthy()
  })

  it('Check now asks the server and shows the new answer', async () => {
    api.updateCheck.mockResolvedValue({ ...base, status: 'unknown', latest_version: undefined, checked_at: undefined })
    api.checkUpdatesNow.mockResolvedValue(base)
    show()
    fireEvent.click(await screen.findByRole('button', { name: 'Check now' }))
    expect((await screen.findByTestId('update-notice')).textContent).toContain('v0.2.1')
    expect(api.checkUpdatesNow).toHaveBeenCalledTimes(1)
  })

  it('a refused second check is a calm message, not an error', async () => {
    api.updateCheck.mockResolvedValue(base)
    api.checkUpdatesNow.mockRejectedValue(new ApiError(429, 'rate_limited', 'an update check was run a moment ago'))
    show()
    fireEvent.click(await screen.findByRole('button', { name: 'Check now' }))
    await screen.findByText(/Try again in a minute/)
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('states what leaves the server', async () => {
    api.updateCheck.mockResolvedValue(base)
    show()
    expect((await screen.findByTestId('updates')).textContent).toMatch(/public IP address/)
    expect(screen.getByTestId('updates').textContent).toMatch(/Off sends no automatic requests/)
  })
})
