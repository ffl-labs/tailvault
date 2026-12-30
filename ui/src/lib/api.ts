import { createPasskey, getPasskey, type CreationOptionsJSON, type RequestOptionsJSON } from './webauthn'

/**
 * API client. `whoami` and the Problem shape come from api/openapi.yaml.
 * The passkey endpoints below were added to api/openapi.yaml by S17 (S6 owns the
 * server side); the mock server (ui/mock) implements the same shape:
 *   POST /v1/auth/passkey/register/begin  {name, setup_code?} -> {challenge_id, options}  (setup_code: first passkey only, body only)
 *   POST /v1/auth/passkey/register/finish {challenge_id, credential} -> {registered, required}
 *   POST /v1/auth/passkey/login/begin     {}                -> {challenge_id, options}
 *   POST /v1/auth/passkey/login/finish    {challenge_id, credential} -> 204 + session cookie
 *   POST /v1/auth/logout                                    -> 204
 */
export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
  ) {
    super(message)
  }
}

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(path, {
    method,
    credentials: 'same-origin',
    headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  if (!res.ok) {
    let p: { code?: string; detail?: string; title?: string } = {}
    try {
      p = await res.json()
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(res.status, p.code ?? 'error', p.detail ?? p.title ?? `Request failed (${res.status})`)
  }
  if (res.status === 204) return undefined as T
  return (await res.json()) as T
}

export interface WhoAmI {
  kind: 'agent' | 'operator'
  operator?: string
  node: string
  tags: string[]
  session_expires_at?: string
}

export const whoami = () => call<WhoAmI>('GET', '/v1/whoami')
export const logout = () => call<void>('POST', '/v1/auth/logout')

interface Begin<O> {
  challenge_id: string
  options: O | { publicKey: O }
}

/** The server returns go-webauthn's `{publicKey: {...}}` wrapper; accept both that and the flat form. */
export function unwrapOptions<O>(o: O | { publicKey: O }): O {
  return o && typeof o === 'object' && 'publicKey' in o ? (o as { publicKey: O }).publicKey : (o as O)
}

export interface PasskeyProgress {
  registered: number
  required: number
  recommended: number
}

/**
 * `setupCode` is the one-time code `tailvault server --init` printed. Only the first passkey of a vault needs it;
 * it travels in the request body, never in the URL, and is not stored or logged here.
 */
export async function registerPasskey(name: string, setupCode = '') {
  const code = setupCode.trim()
  const b = await call<Begin<CreationOptionsJSON>>('POST', '/v1/auth/passkey/register/begin', code ? { name, setup_code: code } : { name })
  const credential = await createPasskey(unwrapOptions(b.options))
  return call<PasskeyProgress>('POST', '/v1/auth/passkey/register/finish', {
    challenge_id: b.challenge_id,
    credential,
  })
}

export async function loginWithPasskey() {
  const b = await call<Begin<RequestOptionsJSON>>('POST', '/v1/auth/passkey/login/begin', {})
  const credential = await getPasskey(unwrapOptions(b.options))
  await call<void>('POST', '/v1/auth/passkey/login/finish', { challenge_id: b.challenge_id, credential })
}

/** Turn WebAuthn/API failures into one calm sentence. */
export function describeError(e: unknown): string {
  if (e instanceof ApiError) return e.message
  if (e instanceof DOMException && e.name === 'NotAllowedError') return 'The passkey prompt was cancelled or timed out. Try again.'
  if (e instanceof DOMException && e.name === 'InvalidStateError') return 'That authenticator already holds a Tailvault passkey. Use a different one.'
  if (e instanceof Error) return e.message
  return 'Something went wrong.'
}
