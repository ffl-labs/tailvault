import { defineConfig } from '@playwright/test'

// One-step enrollment journey: a throwaway real vault (e2e/passkeyjourney, same server as the
// SEC-7 passkey journey) on its own port, because passkey registration is first-run only and
// each journey needs a fresh vault. Virtual authenticators are only ever attached to it.
const PORT = Number(process.env.ENROLL_JOURNEY_PORT ?? 8789)

export default defineConfig({
  testDir: 'e2e-journey',
  testMatch: /enrollment-journey\.spec\.ts/,
  workers: 1,
  fullyParallel: false,
  reporter: [['list']],
  timeout: 120_000,
  use: { baseURL: `http://localhost:${PORT}`, trace: 'retain-on-failure' },
  webServer: {
    command: 'go run ../e2e/passkeyjourney',
    url: `http://127.0.0.1:${PORT}/__ready`,
    reuseExistingServer: false,
    timeout: 240_000,
    env: { PASSKEYJOURNEY_ADDR: `127.0.0.1:${PORT}` },
  },
})
