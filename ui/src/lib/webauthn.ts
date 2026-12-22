// Minimal WebAuthn JSON <-> ArrayBuffer helpers (works without the newer
// PublicKeyCredential.parse*FromJSON helpers).

export function b64urlToBytes(s: string): Uint8Array<ArrayBuffer> {
  const pad = '='.repeat((4 - (s.length % 4)) % 4)
  const bin = atob((s + pad).replace(/-/g, '+').replace(/_/g, '/'))
  const out = new Uint8Array(new ArrayBuffer(bin.length))
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

export function bytesToB64url(buf: ArrayBuffer | Uint8Array): string {
  const b = buf instanceof Uint8Array ? buf : new Uint8Array(buf)
  let s = ''
  for (const x of b) s += String.fromCharCode(x)
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

type Desc = { id: string; type: 'public-key'; transports?: AuthenticatorTransport[] }

export interface CreationOptionsJSON {
  rp: PublicKeyCredentialRpEntity
  user: { id: string; name: string; displayName: string }
  challenge: string
  pubKeyCredParams: PublicKeyCredentialParameters[]
  timeout?: number
  excludeCredentials?: Desc[]
  authenticatorSelection?: AuthenticatorSelectionCriteria
  attestation?: AttestationConveyancePreference
}
export interface RequestOptionsJSON {
  challenge: string
  timeout?: number
  rpId?: string
  allowCredentials?: Desc[]
  userVerification?: UserVerificationRequirement
}

const desc = (d: Desc): PublicKeyCredentialDescriptor => ({ ...d, id: b64urlToBytes(d.id) })

export async function createPasskey(o: CreationOptionsJSON) {
  const cred = (await navigator.credentials.create({
    publicKey: {
      ...o,
      challenge: b64urlToBytes(o.challenge),
      user: { ...o.user, id: b64urlToBytes(o.user.id) },
      excludeCredentials: o.excludeCredentials?.map(desc),
    },
  })) as PublicKeyCredential | null
  if (!cred) throw new Error('No credential was created')
  const r = cred.response as AuthenticatorAttestationResponse
  return {
    id: cred.id,
    rawId: bytesToB64url(cred.rawId),
    type: cred.type,
    response: {
      clientDataJSON: bytesToB64url(r.clientDataJSON),
      attestationObject: bytesToB64url(r.attestationObject),
      transports: r.getTransports?.() ?? [],
    },
  }
}

export async function getPasskey(o: RequestOptionsJSON) {
  const cred = (await navigator.credentials.get({
    publicKey: { ...o, challenge: b64urlToBytes(o.challenge), allowCredentials: o.allowCredentials?.map(desc) },
  })) as PublicKeyCredential | null
  if (!cred) throw new Error('No credential was returned')
  const r = cred.response as AuthenticatorAssertionResponse
  return {
    id: cred.id,
    rawId: bytesToB64url(cred.rawId),
    type: cred.type,
    response: {
      clientDataJSON: bytesToB64url(r.clientDataJSON),
      authenticatorData: bytesToB64url(r.authenticatorData),
      signature: bytesToB64url(r.signature),
      userHandle: r.userHandle ? bytesToB64url(r.userHandle) : null,
    },
  }
}
