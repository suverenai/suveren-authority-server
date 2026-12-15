/**
 * Start-up steps, called by start.js (through the bundle built by scripts/build-runtime.mjs) BEFORE any
 * server listens, for every server started by start.js (the image), whatever its settings. Never imported by a route;
 * a Vercel deployment does not use any of it.
 *
 *  0. SUVEREN_DB_URL_FILE / SMTP_URL_FILE (secrets given as files) are read into the environment;
 *  1. the same configuration check the server runs (config.ts validateConfig), so a wrong setting is refused
 *     before the database is touched;
 *  2. the schema guard: a database that holds a migration this image does not ship (an older image on a newer
 *     schema) is refused, with nothing applied;
 *  3. the company-mode fail-safe (lib/company-mode-guard.ts): a one-company server on a database with Personal
 *     workspaces is refused, with nothing applied;
 *  4. pending migrations, by db.ts applyMigrationsListed (one transaction under the advisory lock, so a second
 *     instance waits and then finds nothing to do).
 */
import { getDb, applyMigrationsListed } from '../lib/db';
import { validateConfig } from '../lib/config';
import { assertNoUnknownMigrations } from '../lib/schema-guard';
import { applySecretFiles } from '../lib/secret-files';
import { assertCompanyModeMatchesData } from '../lib/company-mode-guard';

export interface MigrateAtStartResult {
  applied: string[];
  total: number;
}

export async function migrateAtStart(): Promise<MigrateAtStartResult> {
  applySecretFiles();
  validateConfig();
  const db = getDb();
  await assertNoUnknownMigrations(db);
  await assertCompanyModeMatchesData(db);
  const applied = await applyMigrationsListed(db);
  const state = await assertNoUnknownMigrations(db);
  // The health route reports the migrations wherever this start-up applied them (api/health).
  process.env.SUVEREN_MIGRATED_AT_START = '1';
  return { applied, total: state.expected.length };
}

export { startScheduler, SCHEDULER_JOBS } from './scheduler';
