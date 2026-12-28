import { cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'

vi.mock('./api', async (orig) => ({ ...(await orig<typeof import('./api')>()), api: {} }))
import type { Approval, Secret, SecretVersion } from './api'
import { ApprovalCard, DENY, ONCE } from './approvals'
import { SecretsWrittenList } from './agents'
import { authorName, secretActivationTitle } from './secret-meta'
import { VersionsList } from './secrets'

afterEach(cleanup)

const agents = [{ id: 'agt_123', name: 'builder-1' }]
const ver = (o: Partial<SecretVersion>): SecretVersion => ({ version: 1, status: 'active', current: false, created_by: 'agt_123', created_at: new Date().toISOString(), can_rollback: false, ...o })

describe('authorName', () => {
  it('resolves agent ids to names, keeps unknown agent ids, and shows operators as "operator"', () => {
    expect(authorName('agt_123', agents)).toBe('builder-1')
    expect(authorName('agt_gone', agents)).toBe('agt_gone')
    expect(authorName('op_77', agents)).toBe('operator')
    expect(authorName('operator@example', agents)).toBe('operator')
  })
})

describe('VersionsList', () => {
  it('renders Roll back only for versions with can_rollback, and reports the version', () => {
    const onRollback = vi.fn()
    render(
      <VersionsList
        agents={agents}
        onRollback={onRollback}
        versions={[
          ver({ version: 3, status: 'pending_activation', fingerprint: 'fp:cccc' }),
          ver({ version: 2, current: true, fingerprint: 'fp:bbbb' }),
          ver({ version: 1, created_by: 'op_1', fingerprint: 'fp:aaaa', can_rollback: true }),
        ]}
      />,
    )
    expect(screen.queryByTestId('rollback-v3')).toBeNull()
    expect(screen.queryByTestId('rollback-v2')).toBeNull()
    fireEvent.click(screen.getByTestId('rollback-v1'))
    expect(onRollback).toHaveBeenCalledWith(1)
    expect(screen.getByText('v2 · current')).toBeTruthy()
    expect(screen.getByText('pending activation')).toBeTruthy()
    expect(screen.getByText('fp:bbbb').className).toContain('font-mono')
    const r1 = within(screen.getByTestId('version-row-1'))
    expect(r1.getByText('operator')).toBeTruthy()
    expect(within(screen.getByTestId('version-row-2')).getByText('builder-1')).toBeTruthy()
  })
})

const secretApproval: Approval = {
  id: 'ap1', agent_id: 'agt_123', kind: 'secret', status: 'pending', scope: { mode: '' },
  action: { kind: 'secret', secret_op: 'rotate', secret_path: 'stripe/key', secret_version: 4, fingerprint: 'fp:deadbeef', body_preview: 'value masked · fingerprint fp:deadbeef' },
  reason: 'Key leaked in logs', created_at: new Date().toISOString(), expires_at: new Date(Date.now() + 60_000).toISOString(),
}

describe('ApprovalCard for a secret activation', () => {
  it('shows op, path, version, fingerprint, reason, masked text, and offers no 15m window', () => {
    const onAct = vi.fn()
    const { container } = render(<ApprovalCard a={secretApproval} selected now={Date.now()} busy={false} onSelect={() => {}} onAct={onAct} />)
    expect(secretActivationTitle(secretApproval)).toBe('rotate stripe/key v4')
    expect(screen.getByText('Secret activation')).toBeTruthy()
    expect(screen.getByText('rotate stripe/key v4')).toBeTruthy()
    expect(screen.getByText('fp:deadbeef')).toBeTruthy()
    expect(screen.getByText('Key leaked in logs')).toBeTruthy()
    expect(container.textContent).toContain('The value is masked')
    expect(screen.queryByText('Approve 15m')).toBeNull()
    fireEvent.click(screen.getByText('Approve activation'))
    expect(onAct).toHaveBeenLastCalledWith(ONCE)
    fireEvent.click(screen.getByText('Deny'))
    expect(onAct).toHaveBeenLastCalledWith(DENY)
  })

  it('words a use approval as a release, not an activation', () => {
    const use: Approval = { ...secretApproval, action: { kind: 'secret', secret_op: 'use', secret_path: 'shared/prod/proxmox/ROOT,smtp/pass', fingerprint: 'fp:abc', body_preview: 'inject 2 operator secret(s) into a child process' } }
    const onAct = vi.fn()
    const { container } = render(<ApprovalCard a={use} selected now={Date.now()} busy={false} onSelect={() => {}} onAct={onAct} />)
    expect(secretActivationTitle(use)).toBe('use shared/prod/proxmox/ROOT,smtp/pass')
    expect(screen.getByText('Secret use')).toBeTruthy()
    expect(container.textContent).toContain('inject 2 operator secret(s)')
    expect(container.textContent).toContain('releases the current value of these secrets once')
    expect(container.textContent).not.toContain('Secret activation')
    expect(container.textContent).not.toContain('v?')
    expect(container.textContent).not.toContain('never read it back')
    expect(screen.queryByText('Approve activation')).toBeNull()
    fireEvent.click(screen.getByText('Approve use (once)'))
    expect(onAct).toHaveBeenLastCalledWith(ONCE)
  })

  it('never renders a secret value even if a stray field carried one', () => {
    const leaky = { ...secretApproval, action: { ...secretApproval.action, value: 'SUPER-SECRET-SENTINEL' } } as Approval
    const { container } = render(<ApprovalCard a={leaky} selected={false} now={Date.now()} busy={false} onSelect={() => {}} onAct={() => {}} />)
    expect(container.textContent).not.toContain('SUPER-SECRET-SENTINEL')
  })

  it('keeps the 15m option for http approvals', () => {
    const http: Approval = { ...secretApproval, kind: 'http', action: { kind: 'http', service: 'github', method: 'DELETE', path: '/x' } }
    render(<ApprovalCard a={http} selected={false} now={Date.now()} busy={false} onSelect={() => {}} onAct={() => {}} />)
    expect(screen.getByText('Approve 15m')).toBeTruthy()
  })
})

describe('SecretsWrittenList', () => {
  const mk = (o: Partial<Secret>): Secret => ({ id: 's', path: 'p', kind: 'api_key', current_version: 1, created_at: '', ...o })
  it('lists only secrets whose writers include the agent, with status and fingerprint', () => {
    render(
      <SecretsWrittenList
        agent={{ id: 'agt_123', profile: 'builder' }}
        secrets={[
          mk({ id: '1', path: 'mine/a', writers: ['agt_123'], current_fingerprint: 'fp:1111' }),
          mk({ id: '2', path: 'mine/pending', writers: ['agt_123'], status: 'pending_activation', current_version: 0, pending_version: 1 }),
          mk({ id: '3', path: 'other/b', writers: ['agt_999'] }),
        ]}
      />,
    )
    expect(screen.getByText('mine/a')).toBeTruthy()
    expect(screen.getByText('mine/pending')).toBeTruthy()
    expect(screen.queryByText('other/b')).toBeNull()
    expect(screen.getByText('pending activation')).toBeTruthy()
  })
  it('teaches in the empty state', () => {
    const { container } = render(<SecretsWrittenList agent={{ id: 'agt_123', profile: 'builder' }} secrets={[]} />)
    expect(container.textContent).toContain('This agent has not written any secrets. To allow it, edit profile builder on the Policy page under Agent secret writes.')
  })
})

describe('ApprovalCard for an HTTP request', () => {
  const http = (action: Partial<Approval['action']>): Approval => ({
    ...secretApproval, kind: 'http', action: { kind: 'http', service: 'github', method: 'POST', path: '/x', body_sha256: 'b0d1', body_len: 9000, ...action },
  })
  const card = (a: Approval) => render(<ApprovalCard a={a} selected now={Date.now()} busy={false} onSelect={() => {}} onAct={() => {}} />).container

  it('shows the bound headers and their hash', () => {
    const c = card(http({ headers_sha256: 'abc123', headers_preview: 'Accept: text/html\nX-Vendor-Secret: ***' }))
    expect(c.textContent).toContain('X-Vendor-Secret: ***')
    expect(c.textContent).toContain('sha256 abc123')
  })

  it('says none when no header is bound, and nothing for approvals without a header hash', () => {
    expect(card(http({ headers_sha256: 'abc123' })).textContent).toContain('Headersnone')
    cleanup()
    expect(card(http({})).textContent).not.toContain('Headers')
  })

  it('flags a preview as truncated only when it was cut', () => {
    expect(card(http({ body_preview: '{"a":1…' })).textContent).toContain('preview truncated')
    cleanup()
    expect(card(http({ body_preview: '{"password":"***"}' })).textContent).not.toContain('preview truncated')
  })
})
