import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { afterEach, describe, expect, it, vi } from 'vitest'

vi.mock('./api', async (orig) => ({ ...(await orig<typeof import('./api')>()), api: {} }))
// the policy module lazy-loads Monaco; the diff view does not need it
vi.mock('./yaml-editor', () => ({ default: () => null }))
import type { PolicyResult, ServiceCap } from './api'
import { Changes } from './policy'
import { PolicyServicesNotice, ServiceCard } from './services'

afterEach(cleanup)

const base: ServiceCap = { name: 'demo', base_url: 'https://tv.example/b/demo', allowed: [], needs_approval: [], secret: 'demo/hermes-dummy' }
const wrap = async (ui: React.ReactNode) => {
  // ServiceCard renders router Links, so mount it inside a memory router with a /policy route.
  const { createMemoryHistory, createRootRoute, createRoute, createRouter, RouterProvider } = await import('@tanstack/react-router')
  const root = createRootRoute({ component: () => <QueryClientProvider client={new QueryClient()}>{ui}</QueryClientProvider> })
  const router = createRouter({ routeTree: root.addChildren([createRoute({ getParentRoute: () => root, path: '/policy' })]), history: createMemoryHistory({ initialEntries: ['/'] }), basepath: '/ui' })
  render(<RouterProvider router={router as never} />)
  await screen.findByTestId('service-card')
}

describe('Services screen: missing secret', () => {
  it('flags a service whose bound secret is missing and offers Create secret prefilled with the path', async () => {
    await wrap(<ServiceCard s={{ ...base, status: 'secret_missing' }} />)
    expect(screen.getByText('Secret missing')).toBeTruthy()
    expect(screen.getByRole('alert').textContent).toContain('demo/hermes-dummy')
    fireEvent.click(screen.getByRole('button', { name: 'Create secret' }))
    const path = screen.getByLabelText('Path') as HTMLInputElement
    expect(path.value).toBe('demo/hermes-dummy')
  })

  it('shows no badge or shortcut for a healthy service', async () => {
    await wrap(<ServiceCard s={base} />)
    expect(screen.queryByText('Secret missing')).toBeNull()
    expect(screen.queryByRole('button', { name: 'Create secret' })).toBeNull()
  })
})

describe('Services screen: policy services only', () => {
  it('explains that services are created in Policy → Services and offers no create action', async () => {
    const { createMemoryHistory, createRootRoute, createRoute, createRouter, RouterProvider } = await import('@tanstack/react-router')
    const root = createRootRoute({ component: PolicyServicesNotice })
    const router = createRouter({ routeTree: root.addChildren([createRoute({ getParentRoute: () => root, path: '/policy' })]), history: createMemoryHistory({ initialEntries: ['/'] }), basepath: '/ui' })
    render(<RouterProvider router={router as never} />)
    const note = await screen.findByRole('note', { name: 'Where to create services' })
    expect(screen.queryByRole('button', { name: /new from preset/i })).toBeNull()
    expect(note.textContent).toContain('Only services defined in the policy can be granted')
    expect(screen.getByRole('link', { name: 'Policy → Services' }).getAttribute('href')).toBe('/ui/policy')
  })
})

describe('Services screen: stored-only vs policy cards', () => {
  const mount = async (ui: React.ReactNode) => {
    const { createMemoryHistory, createRootRoute, createRoute, createRouter, RouterProvider } = await import('@tanstack/react-router')
    const root = createRootRoute({ component: () => <>{ui}</> })
    const router = createRouter({ routeTree: root.addChildren([createRoute({ getParentRoute: () => root, path: '/policy' })]), history: createMemoryHistory({ initialEntries: ['/'] }), basepath: '/ui' })
    render(<RouterProvider router={router as never} />)
    await screen.findByTestId('service-card')
  }
  it('a stored-only card shows the badge, the explanation and Delete', async () => {
    await mount(<QueryClientProvider client={new QueryClient()}><ServiceCard s={base} storedOnly /></QueryClientProvider>)
    expect(screen.getByText('Stored only')).toBeTruthy()
    expect(screen.getByRole('note', { name: 'demo is not grantable' }).textContent).toContain('cannot be granted to a profile')
    expect(screen.getByRole('button', { name: 'Delete demo' })).toBeTruthy()
  })
  it('a policy card shows no badge and no Delete, only a link to Policy', async () => {
    await mount(<QueryClientProvider client={new QueryClient()}><ServiceCard s={base} /></QueryClientProvider>)
    expect(screen.queryByText('Stored only')).toBeNull()
    expect(screen.queryByRole('button', { name: /Delete/ })).toBeNull()
    expect(screen.getByRole('link', { name: 'Manage demo in Policy' })).toBeTruthy()
  })
})

describe('Policy diff: warnings', () => {
  const result: PolicyResult = {
    version: 2,
    sha256: 'a'.repeat(64),
    changes: [],
    warnings: [
      { kind: 'secret_missing', scope: 'service', service: 'demo', secret: 'demo/hermes-dummy', summary: 'service demo: no secret exists at "demo/hermes-dummy"; calls will fail until it is created' },
    ],
  }
  it('lists missing-secret warnings before Apply', () => {
    render(<Changes result={result} label="Semantic diff" />)
    const w = screen.getByRole('status', { name: 'Policy warnings' })
    expect(w.textContent).toContain('1 warning')
    expect(w.textContent).toContain('demo/hermes-dummy')
  })
  it('renders nothing extra without warnings', () => {
    render(<Changes result={{ ...result, warnings: [] }} label="Semantic diff" />)
    expect(screen.queryByRole('status', { name: 'Policy warnings' })).toBeNull()
  })
})
