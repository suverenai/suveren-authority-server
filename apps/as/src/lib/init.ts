/**
 * Lazy initialization — globalThis-cached so seed runs exactly once per process.
 *
 * In dev mode with HMR, modules reload but globalThis persists.
 * We use a version counter to detect module reloads and re-run init.
 */

import { runMigrations } from './db';
import { initUsers } from './users';
import { initGroups } from './groups-store';
import { initProfileSources } from './profiles-store';
import { syncLiveEventsSetting } from './live-events';

const initKey = Symbol.for('suveren-as-init');
const versionKey = Symbol.for('suveren-as-init-version');
const CURRENT_VERSION = Date.now(); // Changes on every module reload

export async function ensureInit(): Promise<void> {
  const g = globalThis as Record<symbol, unknown>;

  // If the version matches, init already ran for this module instance
  if (g[versionKey] === CURRENT_VERSION && g[initKey]) {
    return g[initKey] as Promise<void>;
  }

  g[versionKey] = CURRENT_VERSION;
  g[initKey] = (async () => {
    // Postgres is mandatory (lib/db.ts) — every server start (dev, `next
    // start`, and every hap-e2e-spawned instance) applies pending migrations
    // under an advisory lock before serving a single request.
    await runMigrations();
    // The triggers' switch follows SUVEREN_LIVE_EVENTS (off: writes pay nothing for live events).
    await syncLiveEventsSetting();
    await initUsers();
    await initGroups();
    await initProfileSources();
  })();

  return g[initKey] as Promise<void>;
}
