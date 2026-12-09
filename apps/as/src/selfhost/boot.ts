/**
 * Self-hosted start-up steps, called by start.js (through the bundle built by scripts/build-runtime.mjs) BEFORE any
 * server listens. Never imported by a route; the hosted edition on Vercel does not use any of it.
 *
 *  0. SUVEREN_DB_URL_FILE / SMTP_URL_FILE (secrets given as files) are read into the environment;
 *  1. the same configuration check the server runs (config.ts validateConfig), so a wrong setting is refused
 *     before the database is touched;
 *  2. the schema guard: a database that holds a migration this image does not ship (an older image on a newer
 *     schema) is refused, with nothing applied;
 *  3. pending migrations, by db.ts applyMigrationsListed (one transaction under the advisory lock, so a second
 *     instance waits and then finds nothing to do).
 */
import { getDb, applyMigrationsListed } from '../lib/db';
import { validateConfig } from '../lib/config';
import { assertNoUnknownMigrations } from '../lib/schema-guard';
import { applySecretFiles } from '../lib/secret-files';

export interface MigrateAtStartResult {
  applied: string[];
  total: number;
}

export async function migrateAtStart(): Promise<MigrateAtStartResult> {
  applySecretFiles();
  validateConfig();
  const db = getDb();
  await assertNoUnknownMigrations(db);
  const applied = await applyMigrationsListed(db);
  const state = await assertNoUnknownMigrations(db);
  return { applied, total: state.expected.length };
}

export { startScheduler, SCHEDULER_JOBS } from './scheduler';
