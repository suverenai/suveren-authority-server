/**
 * Vitest global setup — a fresh Postgres database per test run.
 *
 * There is no in-memory fallback (see lib/db.ts): every AS test now needs a
 * real Postgres. This creates a throwaway database on the admin connection,
 * points SUVEREN_DB_URL at it (inherited by the worker processes vitest
 * spawns), runs migrations, and drops the database again on teardown.
 *
 * Admin connection: SUVEREN_TEST_DB_ADMIN_URL, defaulting to the local
 * Postgres used throughout this branch's development
 * (postgres://postgres:suveren_test@localhost:55432/postgres). CI supplies
 * its own via a service container (see .github/workflows/ci.yml).
 */
import { Client } from 'pg';
import { randomBytes } from 'crypto';

const ADMIN_URL =
  process.env.SUVEREN_TEST_DB_ADMIN_URL ?? 'postgres://postgres:suveren_test@localhost:55432/postgres';

export default async function setup(): Promise<() => Promise<void>> {
  // SUVEREN_TEST_DB_PREFIX: a run that shares the Postgres with other work can name its databases apart.
  const prefix = /^[a-z_][a-z0-9_]{0,30}$/.test(process.env.SUVEREN_TEST_DB_PREFIX ?? '') ? process.env.SUVEREN_TEST_DB_PREFIX : 'suveren_as_test_';
  const dbName = `${prefix}${randomBytes(6).toString('hex')}`;

  const admin = new Client({ connectionString: ADMIN_URL });
  await admin.connect();
  await admin.query(`create database ${dbName}`);
  await admin.end();

  const adminUrl = new URL(ADMIN_URL);
  adminUrl.pathname = `/${dbName}`;
  process.env.SUVEREN_DB_URL = adminUrl.toString();

  // Run migrations now (main process) so every worker sees a ready schema —
  // workers inherit process.env but not this process's already-imported
  // modules, so importing db.ts here is a separate instance; that's fine,
  // migrations only need to run once and are themselves idempotent/locked.
  const { runMigrations, closeDb } = await import('../lib/db');
  await runMigrations();
  await closeDb();

  return async () => {
    const teardownAdmin = new Client({ connectionString: ADMIN_URL });
    await teardownAdmin.connect();
    // Terminate any lingering connections from worker processes before DROP.
    await teardownAdmin.query(
      `select pg_terminate_backend(pid) from pg_stat_activity where datname = $1 and pid <> pg_backend_pid()`,
      [dbName],
    );
    await teardownAdmin.query(`drop database if exists ${dbName}`);
    await teardownAdmin.end();
  };
}
