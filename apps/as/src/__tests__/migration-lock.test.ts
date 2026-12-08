/**
 * Regression test for the migration-lock hang (production incident,
 * 2026-10-02): `runMigrations()` used to take a SESSION-level advisory lock
 * (`pg_advisory_lock` / `pg_advisory_unlock`) against a pool-backed Kysely
 * instance. Two statements against a pool can land on two different
 * connections — the old code's `finally` block unlocked on whatever
 * connection was free, not necessarily the one that locked, so the lock
 * sometimes stayed held forever on a connection that went back into the
 * pool. Every later cold-start instance then blocked in `pg_advisory_lock`
 * indefinitely. This file:
 *
 *   1. Reproduces the session-lock/unlock-on-different-connection mechanism
 *      directly (real Postgres, no mocks) and shows the lock evidence in
 *      `pg_locks`, plus a third connection hanging on the same key.
 *   2. Exercises the NEW code (`applyMigrations`, the exported core of
 *      `runMigrations`) with several independently-constructed Pool/Kysely
 *      instances — simulating several cold-start processes, each with its
 *      own pool and no shared in-process cache — run concurrently against
 *      both an empty database and an already-fully-migrated one. Confirms
 *      no advisory lock is left behind and every instance finishes quickly.
 *   3. Confirms the new pool config (`connectionTimeoutMillis`, no
 *      `query_timeout`) makes a checkout from an exhausted pool reject
 *      within the timeout instead of hanging forever.
 *
 * Uses its own throwaway database per test (not the shared one from
 * src/test/global-setup.ts) and its own directly-constructed Pool/Kysely
 * instances — never the app's getPool()/getDb() singletons — so this file
 * is independent of, and does not interfere with, the rest of the suite.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Client, Pool } from 'pg';
import { Kysely, PostgresDialect } from 'kysely';
import { randomBytes } from 'crypto';
import { applyMigrations, buildPoolConfig, type Database } from '../lib/db';

const ADMIN_URL =
  process.env.SUVEREN_TEST_DB_ADMIN_URL ?? 'postgres://postgres:suveren_test@localhost:55432/postgres';

// Mirrors the fixed key in lib/db.ts — duplicated deliberately: this test
// treats the migration lock as a black box and should not need an export
// just to name the same arbitrary constant.
const MIGRATION_LOCK_KEY = '5390212004552202';

async function createThrowawayDb(): Promise<string> {
  const dbName = `suveren_as_miglock_${randomBytes(6).toString('hex')}`;
  const admin = new Client({ connectionString: ADMIN_URL });
  await admin.connect();
  await admin.query(`create database ${dbName}`);
  await admin.end();
  const url = new URL(ADMIN_URL);
  url.pathname = `/${dbName}`;
  return url.toString();
}

async function dropThrowawayDb(dbUrl: string): Promise<void> {
  const dbName = new URL(dbUrl).pathname.slice(1);
  const admin = new Client({ connectionString: ADMIN_URL });
  await admin.connect();
  await admin.query(
    `select pg_terminate_backend(pid) from pg_stat_activity where datname = $1 and pid <> pg_backend_pid()`,
    [dbName],
  );
  await admin.query(`drop database if exists ${dbName}`);
  await admin.end();
}

function makeInstance(dbUrl: string): { pool: Pool; db: Kysely<Database> } {
  const pool = new Pool(buildPoolConfig(dbUrl));
  const db = new Kysely<Database>({ dialect: new PostgresDialect({ pool }) });
  return { pool, db };
}

async function countAdvisoryLocks(client: Client): Promise<number> {
  const { rowCount } = await client.query(`select 1 from pg_locks where locktype = 'advisory'`);
  return rowCount ?? 0;
}

describe('migration lock — session-level advisory lock is unsafe against a pool', () => {
  let dbUrl: string;

  beforeAll(async () => {
    dbUrl = await createThrowawayDb();
  });

  afterAll(async () => {
    await dropThrowawayDb(dbUrl);
  });

  it('OLD pattern: lock on one connection, unlock on another leaves the lock held forever', async () => {
    const a = new Client({ connectionString: dbUrl });
    const b = new Client({ connectionString: dbUrl });
    const c = new Client({ connectionString: dbUrl });
    await a.connect();
    await b.connect();
    await c.connect();

    try {
      // Connection A takes the session-level lock — this is what
      // `sql\`select pg_advisory_lock(...)\`.execute(db)` did against a
      // pool-backed Kysely instance: whichever connection the pool handed
      // out for that one statement.
      await a.query(`select pg_advisory_lock(${MIGRATION_LOCK_KEY})`);

      // Connection B — a DIFFERENT connection, exactly what the pool (or a
      // PgBouncer transaction-mode proxy) can hand out for the very next
      // statement — attempts the unlock the old `finally` block issued.
      const { rows } = await b.query(`select pg_advisory_unlock(${MIGRATION_LOCK_KEY}) as unlocked`);
      expect(rows[0].unlocked).toBe(false); // unlock from the wrong session is a documented no-op

      // The lock is still held, visible in pg_locks, even though connection
      // A is sitting idle — this is the lock a recycled pooled connection
      // carries back into the pool.
      expect(await countAdvisoryLocks(a)).toBeGreaterThan(0);

      // A third connection trying to take the same lock blocks indefinitely
      // — this is the production hang: every later cold-start instance
      // calling pg_advisory_lock never returns.
      const outcome = await Promise.race([
        c.query(`select pg_advisory_lock(${MIGRATION_LOCK_KEY})`).then(() => 'acquired' as const),
        new Promise<'timed-out'>((resolve) => setTimeout(() => resolve('timed-out'), 2000)),
      ]);
      expect(outcome).toBe('timed-out');
    } finally {
      // Clean up deliberately: release from A (the session that actually
      // holds it) so the lock doesn't leak into later tests, then cancel
      // connection C's still-pending lock attempt by closing it.
      await a.query(`select pg_advisory_unlock(${MIGRATION_LOCK_KEY})`).catch(() => {});
      await Promise.all([a.end(), b.end(), c.end()]);
    }
  }, 10_000);
});

describe('migration lock — new code (pg_advisory_xact_lock, one transaction)', () => {
  it('N concurrent cold starts against an EMPTY database all complete quickly and leave no advisory lock', async () => {
    const dbUrl = await createThrowawayDb();
    try {
      const instances = Array.from({ length: 5 }, () => makeInstance(dbUrl));

      const started = Date.now();
      await Promise.all(instances.map(({ db }) => applyMigrations(db)));
      const elapsedMs = Date.now() - started;
      expect(elapsedMs).toBeLessThan(5_000);

      const check = new Client({ connectionString: dbUrl });
      await check.connect();
      try {
        expect(await countAdvisoryLocks(check)).toBe(0);

        const { rows } = await check.query(`select version from schema_migrations order by version`);
        const versions = rows.map((r) => r.version as string);
        // Each migration file applied exactly once — no duplicate-insert
        // errors from racing instances, no missing file.
        expect(versions).toEqual([...new Set(versions)].sort());
        expect(versions.length).toBeGreaterThan(0);
      } finally {
        await check.end();
      }

      await Promise.all(instances.map(({ pool }) => pool.end()));
    } finally {
      await dropThrowawayDb(dbUrl);
    }
  }, 15_000);

  it('N concurrent cold starts against an ALREADY fully-migrated database all complete quickly (fast path) with no advisory lock left', async () => {
    const dbUrl = await createThrowawayDb();
    try {
      // Migrate once up front, as if one earlier instance already ran.
      const first = makeInstance(dbUrl);
      await applyMigrations(first.db);
      await first.pool.end();

      const instances = Array.from({ length: 5 }, () => makeInstance(dbUrl));

      const started = Date.now();
      await Promise.all(instances.map(({ db }) => applyMigrations(db)));
      const elapsedMs = Date.now() - started;
      // No lock contention expected at all on the fast path — generously
      // bounded well under the old code's "forever".
      expect(elapsedMs).toBeLessThan(3_000);

      const check = new Client({ connectionString: dbUrl });
      await check.connect();
      try {
        expect(await countAdvisoryLocks(check)).toBe(0);
      } finally {
        await check.end();
      }

      await Promise.all(instances.map(({ pool }) => pool.end()));
    } finally {
      await dropThrowawayDb(dbUrl);
    }
  }, 15_000);
});

describe('pool config — bounded waits', () => {
  it('sets no client-side query_timeout (it poisons connections inside transactions)', () => {
    const cfg = buildPoolConfig('postgres://u:p@localhost:5432/x');
    expect(cfg).not.toHaveProperty('query_timeout');
    expect(cfg.connectionTimeoutMillis).toBeGreaterThan(0);
    expect(cfg.keepAlive).toBe(true);
  });

  it('a checkout from an exhausted pool rejects within connectionTimeoutMillis instead of waiting forever', async () => {
    const dbUrl = await createThrowawayDb();
    // max 1 + a short timeout for test speed; production values are in
    // lib/db.ts — the mechanism doesn't depend on them.
    const pool = new Pool({ ...buildPoolConfig(dbUrl), max: 1, connectionTimeoutMillis: 500 });
    const held = await pool.connect();
    try {
      const started = Date.now();
      await expect(pool.connect()).rejects.toThrow(/timeout/i);
      expect(Date.now() - started).toBeLessThan(2_000);
    } finally {
      held.release();
      await pool.end().catch(() => {});
      await dropThrowawayDb(dbUrl);
    }
  }, 10_000);
});
