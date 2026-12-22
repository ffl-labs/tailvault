import { describe, expect, it } from 'vitest'
import { unwrapOptions } from './api'

// The server (go-webauthn) answers {options: {publicKey: {...}}}; a flat form is also accepted.
describe('unwrapOptions', () => {
  it('unwraps the go-webauthn publicKey wrapper', () => {
    expect(unwrapOptions({ publicKey: { challenge: 'abc' } })).toEqual({ challenge: 'abc' })
  })
  it('passes flat options through', () => {
    expect(unwrapOptions({ challenge: 'abc' })).toEqual({ challenge: 'abc' })
  })
})
