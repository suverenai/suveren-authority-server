/**
 * /api/health and migrations: a server started by start.js (which applies the migrations before it listens;
 * selfhost/boot.ts sets SUVEREN_MIGRATED_AT_START) carries `migrations: {applied, expected}`, whatever its company
 * mode; a server not started that way (Vercel) keeps exactly its old keys (gateways read it). Real Postgres (the suite's shared database, rows restored).
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import { sql } from 'kysely';
import { getDb, runMigrations, expectedMigrationFiles } from '../lib/db';
import { GET } from '../app/api/health/route';

afterEach(async () => {
  vi.unstubAllEnvs();
  await sql`delete from schema_migrations where version like '99%'`.execute(getDb());
  await runMigrations();
});

describe('GET /api/health migrations', () => {
  it.each(['on', 'off'])('not started by start.js (SUVEREN_MULTI_COMPANY=%s): exactly the old keys, no migrations, even with a row from the future', async (multi) => {
    vi.stubEnv('SUVEREN_MIGRATED_AT_START', '');
    vi.stubEnv('SUVEREN_MULTI_COMPANY', multi);
    vi.stubEnv('SUVEREN_APPROVE_APP_SHA', '');
    await runMigrations();
    await sql`insert into schema_migrations (version) values ('9990_future.sql')`.execute(getDb());
    const res = await GET();
    const body = await res.json();
    expect(res.status).toBe(200);
    expect(Object.keys(body).sort()).toEqual(['checks', 'status', 'timestamp', 'version']);
    expect(Object.keys(body.checks).sort()).toEqual(['config', 'signingKey', 'store']);
    expect(body.status).toBe('ok');
  });

  it.each(['on', 'off'])('started by start.js (SUVEREN_MULTI_COMPANY=%s): applied equals expected when current', async (multi) => {
    vi.stubEnv('SUVEREN_MIGRATED_AT_START', '1');
    vi.stubEnv('SUVEREN_MULTI_COMPANY', multi);
    await runMigrations();
    const n = expectedMigrationFiles().length;
    const res = await GET();
    const body = await res.json();
    expect(res.status).toBe(200);
    expect(body.migrations).toEqual({ applied: n, expected: n });
    expect(body.status).toBe('ok');
    expect(Object.keys(body.checks).sort()).toEqual(['config', 'signingKey', 'store']);
  });

  it('started by start.js: a database ahead of the image, or behind it, is not healthy', async () => {
    vi.stubEnv('SUVEREN_MIGRATED_AT_START', '1');
    await runMigrations();
    const n = expectedMigrationFiles().length;

    await sql`insert into schema_migrations (version) values ('9990_future.sql')`.execute(getDb());
    let res = await GET();
    expect(res.status).toBe(503);
    expect((await res.json()).migrations).toEqual({ applied: n + 1, expected: n });
    await sql`delete from schema_migrations where version = '9990_future.sql'`.execute(getDb());

    const last = expectedMigrationFiles().at(-1)!;
    await sql`delete from schema_migrations where version = ${last}`.execute(getDb());
    res = await GET();
    expect(res.status).toBe(503);
    expect((await res.json()).migrations).toEqual({ applied: n - 1, expected: n });
    await sql`insert into schema_migrations (version) values (${last})`.execute(getDb());
  });
});
