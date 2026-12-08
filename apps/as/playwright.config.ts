import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: './e2e',
  timeout: 30_000,
  retries: 0,
  use: {
    baseURL: 'http://localhost:4100',
  },
  webServer: {
    command: 'npm run dev',
    url: 'http://localhost:4100',
    reuseExistingServer: true,
    timeout: 120_000,
  },
});
