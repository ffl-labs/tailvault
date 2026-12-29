import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import type { Status } from './api'
import { DegradedNote, StatusBadge, keydLabel } from './status-view'

afterEach(cleanup)

const ok: Status = { sealed: false, version: '0.1.0', keyd_healthy: true, audit_witness: { healthy: true }, degraded: false }
const failing: Status = {
  ...ok,
  keyd_healthy: false,
  degraded: true,
  audit_witness: { healthy: false, last_error: 'register audit key: sealed: keyd unreachable: status Not Found' },
  warnings: ['audit witness is failing: register audit key: sealed: keyd unreachable: status Not Found', 'version skew cannot be checked'],
}

describe('Pulse status', () => {
  it('reads Unsealed when everything is fine and shows no degraded note', () => {
    render(<><StatusBadge s={ok} /><DegradedNote s={ok} /></>)
    expect(screen.getByText('Unsealed')).toBeTruthy()
    expect(screen.queryByLabelText('Degraded')).toBeNull()
  })

  it('does not read Unsealed while the audit witness is failing, and lists the warnings', () => {
    render(<><StatusBadge s={failing} /><DegradedNote s={failing} /></>)
    expect(screen.queryByText('Unsealed')).toBeNull()
    expect(screen.getByText('Audit witness failing')).toBeTruthy()
    expect(screen.getByLabelText('Degraded').textContent).toContain('version skew cannot be checked')
  })

  it('still works against an older server that sends no witness fields', () => {
    render(<StatusBadge s={{ sealed: false, version: 'x', keyd_healthy: true }} />)
    expect(screen.getByText('Unsealed')).toBeTruthy()
  })
})

describe('keyd label', () => {
  it('is neutral when keyd is unhealthy only because the witness fails', () => {
    expect(keydLabel(ok)).toBe('healthy')
    expect(keydLabel(failing)).toBe('unhealthy')
    expect(keydLabel(failing)).not.toMatch(/unreachable/)
  })
})
