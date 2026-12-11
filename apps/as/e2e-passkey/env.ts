/**
 * The server's settings for the passkey browser check, shared by global-setup.ts (migrate), the spec (the
 * `suveren-as` command makes the administrators) and the web server (playwright.passkey.config.ts inherits them).
 * SUVEREN_DB_URL comes from the caller: a database of its own, migrated here, never a lane's.
 */
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { join } from 'node:path';

export const PORT = Number(process.env.PASSKEY_PORT ?? 4190);
export const BASE = `http://localhost:${PORT}`;

/** A throwaway signing key for this run (the production server refuses to start without one; nothing here is signed for anyone). */
const signingSeed = process.env.SP_PRIVATE_KEY ?? randomBytes(32).toString('hex');

export function serverEnv(): NodeJS.ProcessEnv {
  if (!process.env.SUVEREN_DB_URL) throw new Error('set SUVEREN_DB_URL to a database of its own for the passkey browser check');
  return {
    ...process.env,
    SUVEREN_EDITION: 'self-hosted',
    SUVEREN_ISSUER_NAME: 'Passkey Check',
    SUVEREN_TRUSTED_PROXY: 'none',
    SUVEREN_DEVICE_KEYS: 'on',
    SUVEREN_PUBLIC_URL: BASE,
    SUVEREN_DASHBOARD_ORIGIN: BASE,
    // http://localhost as the dashboard address: a test lane's opt-in (lib/device-keys/app-origin.ts).
    SUVEREN_ALLOW_HTTP_LOCAL_ORIGINS: '1',
    SUVEREN_PROFILE_SOURCE: 'bundled',
    EMAIL_TRANSPORT: 'none',
    SP_PRIVATE_KEY: signingSeed,
  };
}

/** The `suveren-as` command of this checkout (dist-runtime/cli.js, from `npm run build:runtime`). */
export function suverenAs(...args: string[]): string {
  const r = spawnSync(process.execPath, [join(__dirname, '..', 'dist-runtime', 'cli.js'), ...args], { env: serverEnv(), encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`suveren-as ${args[0]} failed (${r.status}): ${r.stderr || r.stdout}`);
  return r.stdout;
}
