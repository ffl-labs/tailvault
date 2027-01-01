// Mock Tailvault API + static host for the built UI. Used by Playwright e2e,
// Lighthouse and `npm run dev` (vite proxies /v1 here). NOT a security
// implementation: it checks challenge/type/origin and that the credential id is
// known, but does not verify attestation or assertion signatures. Real
// verification is S6 (go-webauthn).
import http from 'node:http'
import fs from 'node:fs'
import path from 'node:path'
import crypto from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { createAdmin } from './admin.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const DIST = path.resolve(here, '../../internal/ui/dist')
const PORT = Number(process.env.PORT ?? 8787)
const REQUIRED = 1
const RECOMMENDED = 2
const ORIGIN = `http://localhost:${PORT}`
const b64u = (b) => Buffer.from(b).toString('base64url')

const creds = new Map() // credential id -> name
const challenges = new Map() // challenge_id -> {challenge, kind}
const sessions = new Map() // token -> 'operator' | 'agent'
const alerts = [] // SEC-7 security alerts seeded by tests
let alertAck = 0
// One-time setup code for the first passkey (the real server prints it at `server --init`).
const newSetupCode = () => Array.from({ length: 8 }, () => crypto.randomBytes(3).toString('hex').slice(0, 4).toUpperCase()).join('-')
let setupCode = newSetupCode()
let userId = b64u(crypto.randomBytes(16))

const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.woff2': 'font/woff2', '.woff': 'font/woff', '.json': 'application/json' }

function send(res, status, body, headers = {}) {
  const isObj = body !== undefined && typeof body === 'object'
  res.writeHead(status, { ...(isObj ? { 'Content-Type': 'application/json' } : {}), ...headers })
  res.end(isObj ? JSON.stringify(body) : body)
}
const problem = (res, status, code, detail, fields) => send(res, status, { type: `https://tailvault/errors/${code}`, title: code, status, code, detail, ...(fields ? { fields } : {}) })

async function readJSON(req) {
  let s = ''
  for await (const c of req) s += c
  return s ? JSON.parse(s) : {}
}
const sessionOK = (req) => {
  const m = /(?:^|; )__Host-tailvault_session=([^;]+)/.exec(req.headers.cookie ?? '')
  return !!m && sessions.has(m[1])
}
const sessionKind = (req) => {
  const m = /(?:^|; )__Host-tailvault_session=([^;]+)/.exec(req.headers.cookie ?? '')
  return (m && sessions.get(m[1])) || 'operator'
}

function checkClientData(cd, kind, type) {
  const c = challenges.get(kind)
  challenges.delete(kind)
  if (!c) return 'unknown or reused challenge'
  const data = JSON.parse(Buffer.from(cd, 'base64url').toString())
  if (data.type !== type) return 'wrong ceremony type'
  if (data.origin !== ORIGIN) return 'wrong origin'
  if (data.challenge !== c.challenge) return 'challenge mismatch'
  return null
}

const tokenOf = (req) => /(?:^|; )__Host-tailvault_session=([^;]+)/.exec(req.headers.cookie ?? '')?.[1]
const admin = createAdmin({ send, problem, readJSON, tokenOf, sessionKind, sessions, creds, challenges, b64u, checkClientData })

async function api(req, res, url) {
  if ((await admin(req, res, url)) !== false) return

  const key = `${req.method} ${url.pathname}`
  switch (key) {
    case 'GET /v1/whoami':
      if (!sessionOK(req)) return problem(res, 403, 'not_agent_node', 'Operator device: sign in with a passkey.')
      return send(res, 200, { kind: sessionKind(req), operator: 'operator@example', node: 'mock-node', tags: [], services: [], leases: [] })
    case 'POST /v1/auth/logout': {
      const m = /__Host-tailvault_session=([^;]+)/.exec(req.headers.cookie ?? '')
      if (m) sessions.delete(m[1])
      return send(res, 204, undefined, { 'Set-Cookie': '__Host-tailvault_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict' })
    }
    case 'POST /v1/auth/passkey/register/begin': {
      const { name, setup_code: code } = await readJSON(req)
      if (!name) return problem(res, 400, 'invalid_request', 'A passkey name is required.')
      if (creds.size >= REQUIRED && !sessionOK(req)) return problem(res, 401, 'session_expired', 'Setup is complete. Sign in to add more passkeys.')
      // First passkey: the one-time setup code (body only; a query string is never read), spent when the passkey is stored.
      if (creds.size < REQUIRED && (!setupCode || typeof code !== 'string' || code.replace(/[-\s]/g, '').toUpperCase() !== setupCode.replace(/-/g, ''))) {
        return problem(res, 403, 'not_granted', 'A valid setup_code is required to register the first passkey; use the one-time code printed by `tailvault server --init`.')
      }
      const id = crypto.randomUUID()
      const challenge = b64u(crypto.randomBytes(32))
      challenges.set(id, { challenge })
      return send(res, 200, {
        challenge_id: id,
        options: { publicKey: {
          rp: { name: 'Tailvault', id: 'localhost' },
          user: { id: userId, name: 'operator', displayName: name },
          challenge,
          pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
          authenticatorSelection: { residentKey: 'required', requireResidentKey: true, userVerification: 'required' },
          excludeCredentials: [...creds.keys()].map((id) => ({ type: 'public-key', id })),
          attestation: 'none',
        } },
      })
    }
    case 'POST /v1/auth/passkey/register/finish': {
      const { challenge_id, credential } = await readJSON(req)
      const err = checkClientData(credential?.response?.clientDataJSON ?? '', challenge_id, 'webauthn.create')
      if (err) return problem(res, 400, 'invalid_request', err)
      creds.set(credential.rawId, 'passkey')
      setupCode = ''  // spent by the first stored passkey
      return send(res, 200, { registered: creds.size, required: REQUIRED, recommended: RECOMMENDED })
    }
    case 'POST /v1/auth/passkey/login/begin': {
      if (creds.size < REQUIRED) return problem(res, 400, 'invalid_request', 'Register a passkey before signing in.')
      const id = crypto.randomUUID()
      const challenge = b64u(crypto.randomBytes(32))
      challenges.set(id, { challenge })
      return send(res, 200, { challenge_id: id, options: { publicKey: { challenge, rpId: 'localhost', userVerification: 'required' } } })
    }
    case 'POST /v1/auth/passkey/login/finish': {
      const { challenge_id, credential } = await readJSON(req)
      const err = checkClientData(credential?.response?.clientDataJSON ?? '', challenge_id, 'webauthn.get')
      if (err) return problem(res, 400, 'invalid_request', err)
      if (!creds.has(credential.rawId)) return problem(res, 401, 'session_expired', 'That passkey is not registered.')
      const tok = b64u(crypto.randomBytes(24))
      sessions.set(tok, 'operator')
      return send(res, 204, undefined, { 'Set-Cookie': `__Host-tailvault_session=${tok}; Path=/; HttpOnly; Secure; SameSite=Strict` })
    }
    case 'GET /v1/operator/passkeys': // SEC-7 list (read-only in the mock; the real flows run in e2e-journey against a throwaway vault)
      if (!sessionOK(req)) return problem(res, 401, 'session_expired', 'Sign in with a passkey.')
      return send(res, 200, {
        passkeys: [...creds.keys()].map((id, i) => ({ id: `pk_${i}`, name: `Passkey ${i + 1}`, fingerprint: id.slice(0, 12), created_at: new Date().toISOString(), current: i === 0 })),
        recommended: RECOMMENDED,
        ...(creds.size < RECOMMENDED ? { warning: 'Only 1 passkey is registered.' } : {}),
      })
    case 'GET /v1/operator/alerts': // SEC-7 inbox (the mock holds whatever /__alerts seeded)
      if (!sessionOK(req)) return problem(res, 401, 'session_expired', 'Sign in with a passkey.')
      return send(res, 200, { ack_through: -1, alerts: alerts.filter((a) => a.seq > alertAck).sort((x, y) => y.seq - x.seq) })
    case 'POST /v1/operator/alerts/ack': {
      if (!sessionOK(req)) return problem(res, 401, 'session_expired', 'Sign in with a passkey.')
      const { seq } = await readJSON(req)
      alertAck = Math.max(alertAck, Number(seq) || 0)
      return send(res, 200, { ok: true })
    }
    case 'POST /__alerts':
      alerts.push(...(await readJSON(req)).alerts)
      return send(res, 204)
    case 'GET /__setup_code':
      return send(res, 200, setupCode, { 'Content-Type': 'text/plain' })
    case 'POST /__reset':
      alerts.length = 0; alertAck = 0; setupCode = newSetupCode()
      creds.clear(); challenges.clear(); sessions.clear(); userId = b64u(crypto.randomBytes(16))
      return send(res, 204)
    case 'POST /__session': {
      const tok = b64u(crypto.randomBytes(24))
      sessions.set(tok, url.searchParams.get('kind') === 'agent' ? 'agent' : 'operator')
      return send(res, 200, { token: tok }, { 'Set-Cookie': `__Host-tailvault_session=${tok}; Path=/; HttpOnly; Secure; SameSite=Strict` })
    }
  }
  return problem(res, 404, 'not_found', 'Not implemented in the mock.')
}

function serveStatic(req, res, url) {
  let rel = url.pathname.replace(/^\/ui\/?/, '')
  let file = path.join(DIST, rel)
  if (!file.startsWith(DIST) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) file = path.join(DIST, 'index.html')
  // Keep the CSP in sync with internal/ui/ui.go so e2e catches CSP breakage.
  const headers = {
    'Content-Type': MIME[path.extname(file)] ?? 'application/octet-stream',
    'Content-Security-Policy':
      "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  }
  if (file.includes(`${path.sep}assets${path.sep}`)) headers['Cache-Control'] = 'public, max-age=31536000, immutable'
  res.writeHead(200, headers)
  fs.createReadStream(file).pipe(res)
}

http
  .createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost')
    try {
      if (url.pathname === '/') return send(res, 302, undefined, { Location: '/ui/' })
      if (url.pathname.startsWith('/v1/') || url.pathname.startsWith('/b/') || url.pathname.startsWith('/__')) return await api(req, res, url)
      if (url.pathname.startsWith('/ui')) return serveStatic(req, res, url)
      return problem(res, 404, 'not_found', 'Not found.')
    } catch (e) {
      console.error('mock: request failed:', e)
      return problem(res, 400, 'invalid_request', 'Invalid request.')
    }
  })
  .listen(PORT, '127.0.0.1', () => console.log(`tailvault mock listening on http://127.0.0.1:${PORT}/ui/`))
