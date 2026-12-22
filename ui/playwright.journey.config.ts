import { defineConfig } from '@playwright/test'

// SEC-7 passkey journey: runs against a THROWAWAY real vault (e2e/passkeyjourney:
// real API + go-webauthn + SQLite in a temp dir; only tailnet identity and keyd are
// stand-ins). Virtual authenticators are only ever attached to this server.
// JOURNEY_PORT (default 8788) lets concurrent runs avoid colliding.
const PORT = Number(process.env.JOURNEY_PORT ?? 8788)

export default defineConfig({
  testDir: 'e2e-journey',
  testIgnore: /(enrollment|access-request)-journey\.spec\.ts/, // their own vaults: playwright.enroll-journey.config.ts, playwright.access-request-journey.config.ts
  workers: 1,
  fullyParallel: false,
  reporter: [['list']],
  timeout: 90_000,
  use: { baseURL: `http://localhost:${PORT}`, trace: 'retain-on-failure' },
  webServer: {
    command: 'go run ../e2e/passkeyjourney',
    url: `http://127.0.0.1:${PORT}/__ready`,
    reuseExistingServer: false,
    timeout: 240_000,
    env: { PASSKEYJOURNEY_ADDR: `127.0.0.1:${PORT}` },
  },
})
