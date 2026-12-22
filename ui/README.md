# Tailvault UI (shell, design system and screens)

Vite + React 19 + TS + Tailwind v4 + shadcn-style components + TanStack Router/Query + Motion + cmdk.
Built to `../internal/ui/dist` (committed) and served under `/ui/*` by `internal/ui` via `go:embed`.

    npm ci
    npm run dev        # vite on :5173/ui/, proxies /v1 to the mock API (node mock/server.mjs, :8787)
    npm run build      # tsc + vite build -> internal/ui/dist  (commit the result)
    npm test           # vitest unit tests
    npm run e2e        # Playwright: passkey flow (virtual authenticator), theme, nav, ⌘K, Lighthouse a11y >= 95
                       # first run: npx playwright install chromium (and `sudo npx playwright install-deps chromium` on bare hosts)
    npm run e2e:journey  # Playwright passkey journey (add/remove passkey, recovery with the kit, alerts inbox) against a THROWAWAY real vault:
                       # playwright.journey.config.ts starts `go run ../e2e/passkeyjourney` on 127.0.0.1:8788 (needs Go); specs in e2e-journey/

`make ui-test` (repo root) runs typecheck, unit tests, `e2e` and `e2e:journey` in order. Run one Chromium at a time.

Design tokens live in `src/index.css` (`--tv-*`, dark default, `.dark` toggled on `<html>`).
The screens live in `src/routes/*`, wired by `src/routes/index.ts`; sub-views such as Settings → Passkeys (`passkeys.tsx`) and the security-alert inbox (`security-alerts.tsx`) sit beside them. `mock/admin.mjs` is the mock of the operator/admin API (`POST /__seed` loads fixtures); e2e journeys in `e2e/screens.spec.ts` run real WebAuthn sign-in and step-up ceremonies against it. Monaco (policy editor) is a lazy chunk; `src/routes/policy-schema.ts` gives instant client-side validation, the server stays authoritative.

## Operator API

The passkey, session, alert and recovery endpoints the UI calls are in `../api/openapi.yaml` (`/v1/auth/passkey/*`, `/v1/operator/passkeys`, `/v1/operator/sessions/revoke-others`, `/v1/operator/alerts`, `/v1/system/operator-recovery`) and are implemented in `internal/authn/human`; see also the doc comment in `src/lib/api.ts`. `mock/server.mjs` implements them for the fast e2e run but does not verify attestation/assertion signatures; the real verification (go-webauthn) is exercised by the journey above.
