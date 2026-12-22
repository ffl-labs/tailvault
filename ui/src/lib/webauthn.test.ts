import { describe, expect, it } from 'vitest'
import { b64urlToBytes, bytesToB64url } from './webauthn'

describe('base64url', () => {
  it('round-trips arbitrary bytes without padding or +/', () => {
    const src = new Uint8Array([251, 255, 254, 0, 1, 2, 250])
    const s = bytesToB64url(src)
    expect(s).not.toMatch(/[+/=]/)
    expect(Array.from(b64urlToBytes(s))).toEqual(Array.from(src))
  })
  it('decodes unpadded input', () => {
    expect(new TextDecoder().decode(b64urlToBytes('dGFpbHZhdWx0'))).toBe('tailvault')
  })
})
