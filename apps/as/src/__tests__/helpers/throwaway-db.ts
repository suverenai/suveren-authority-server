/** A throwaway Postgres database on the shared test server, for tests that must migrate, corrupt or inspect a schema of their own. */
import { Client } from 'pg';
import { randomBytes } from 'crypto';

const ADMIN_URL =
  process.env.SUVEREN_TEST_DB_ADMIN_URL ?? 'postgres://postgres:suveren_test@localhost:55432/postgres';

export async function createThrowawayDb(prefix: string): Promise<string> {
  const dbName = `${prefix}_${randomBytes(6).toString('hex')}`;
  const admin = new Client({ connectionString: ADMIN_URL });
  await admin.connect();
  await admin.query(`create database ${dbName}`);
  await admin.end();
  const url = new URL(ADMIN_URL);
  url.pathname = `/${dbName}`;
  return url.toString();
}

export async function dropThrowawayDb(dbUrl: string): Promise<void> {
  const dbName = new URL(dbUrl).pathname.slice(1);
  const admin = new Client({ connectionString: ADMIN_URL });
  await admin.connect();
  await admin.query(`select pg_terminate_backend(pid) from pg_stat_activity where datname = $1 and pid <> pg_backend_pid()`, [dbName]);
  await admin.query(`drop database if exists ${dbName}`);
  await admin.end();
}

export async function queryDb<T = Record<string, unknown>>(dbUrl: string, text: string, params: unknown[] = []): Promise<T[]> {
  const c = new Client({ connectionString: dbUrl });
  await c.connect();
  try {
    return (await c.query(text, params)).rows as T[];
  } finally {
    await c.end();
  }
}
