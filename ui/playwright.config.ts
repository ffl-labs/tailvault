import { defineConfig } from '@playwright/test'

// Concurrent e2e runs (different workers) set PORT to avoid colliding on the mock server.
const PORT = Number(process.env.PORT ?? 8787)

export default defineConfig({
  testDir: 'e2e',
  workers: 1, // tests share the mock server's in-memory state
  fullyParallel: false,
  reporter: [['list']],
  use: { baseURL: `http://localhost:${PORT}`, trace: 'retain-on-failure' },
  webServer: {
    command: 'node mock/server.mjs',
    env: { PORT: String(PORT) },
    url: `http://127.0.0.1:${PORT}/ui/`,
    reuseExistingServer: false,
  },
})
