import { defineConfig } from '@playwright/test';
import { BASE, PORT, serverEnv } from './e2e-passkey/env';

/**
 * Passkey register + sign-in in real browsers (Chrome and Microsoft Edge, installed on the machine: `channel`), with the
 * Chromium DevTools virtual authenticator. Run by the CI job `passkey-windows` on a Windows runner; runs anywhere
 * with a Postgres (the spec's header says how). Only the specs in e2e-passkey/.
 *
 * The server is the production build (`next build`, then `next start`) of this checkout in the self-hosted edition, on
 * PASSKEY_PORT (default 4190, away from the local lanes), with SUVEREN_DB_URL a database of its own: the web server
 * command migrates it first with this checkout's `suveren-as` command (`npm run build:runtime`).
 */
const base = BASE;
const channels = (process.env.PASSKEY_BROWSERS ?? 'chrome,msedge').split(',').map((s) => s.trim()).filter(Boolean);

export default defineConfig({
  testDir: './e2e-passkey',
  timeout: 60_000,
  retries: 0,
  workers: 1,
  reporter: [['list']],
  use: { baseURL: base, trace: 'retain-on-failure' },
  projects: channels.map((channel) => ({ name: channel, use: { channel, baseURL: base } })),
  webServer: {
    command: `node dist-runtime/cli.js migrate && npx next start -p ${PORT}`,
    url: `${base}/api/health`,
    reuseExistingServer: false,
    timeout: 120_000,
    stdout: 'pipe',
    stderr: 'pipe',
    env: serverEnv() as Record<string, string>,
  },
});
