import { defineConfig } from '@playwright/test'

// Agent access-request journey (policy UX C11): a throwaway real vault (e2e/passkeyjourney) on its own
// port, because passkey registration is first-run only and each journey needs a fresh vault.
const PORT = Number(process.env.ACCESS_JOURNEY_PORT ?? 8790)

export default defineConfig({
  testDir: 'e2e-journey',
  testMatch: /access-request-journey\.spec\.ts/,
  workers: 1,
  fullyParallel: false,
  reporter: [['list']],
  timeout: 180_000,
  use: { baseURL: `http://localhost:${PORT}`, trace: 'retain-on-failure' },
  webServer: {
    command: 'go run ../e2e/passkeyjourney',
    url: `http://127.0.0.1:${PORT}/__ready`,
    reuseExistingServer: false,
    timeout: 240_000,
    env: { PASSKEYJOURNEY_ADDR: `127.0.0.1:${PORT}` },
  },
})
