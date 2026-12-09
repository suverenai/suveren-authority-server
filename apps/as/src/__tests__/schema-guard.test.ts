/**
 * Schema guard + migration list (self-hosted start, step 4): real Postgres, a database of its own per test file.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { Pool } from 'pg';
import { Kysely, PostgresDialect } from 'kysely';
import { applyMigrationsListed, buildPoolConfig, expectedMigrationFiles, type Database } from '../lib/db';
import { readSchemaState, assertNoUnknownMigrations, migrationCounts, unknownMigrationsMessage } from '../lib/schema-guard';
import { createThrowawayDb, dropThrowawayDb } from './helpers/throwaway-db';

let url: string;
let pool: Pool;
let db: Kysely<Database>;

beforeAll(async () => {
  url = await createThrowawayDb('suveren_as_guard');
  pool = new Pool(buildPoolConfig(url));
  db = new Kysely<Database>({ dialect: new PostgresDialect({ pool }) });
});
afterAll(async () => {
  await db.destroy();
  await dropThrowawayDb(url);
});

describe('schema guard', () => {
  it('a fresh database: nothing applied, everything pending, nothing unknown', async () => {
    const s = await readSchemaState(db);
    expect(s.applied).toEqual([]);
    expect(s.unknown).toEqual([]);
    expect(s.pending).toEqual(expectedMigrationFiles());
    expect((await assertNoUnknownMigrations(db)).pending.length).toBe(s.expected.length);
  });

  it('applyMigrationsListed returns what it applied, and nothing the second time', async () => {
    const files = expectedMigrationFiles();
    expect(await applyMigrationsListed(db)).toEqual(files);
    expect(await applyMigrationsListed(db)).toEqual([]);
    const s = await readSchemaState(db);
    expect(s.pending).toEqual([]);
    expect(s.unknown).toEqual([]);
    expect(await migrationCounts(db)).toEqual({ applied: files.length, expected: files.length });
  });

  it('a migration row this image does not ship is refused, by name, with the older-image explanation', async () => {
    await pool.query(`insert into schema_migrations (version) values ('9998_from_a_newer_image.sql'), ('9999_another.sql')`);
    const s = await readSchemaState(db);
    expect(s.unknown).toEqual(['9998_from_a_newer_image.sql', '9999_another.sql']);
    await expect(assertNoUnknownMigrations(db)).rejects.toThrow(/Refusing to start: the database holds 2 migrations this image does not know \(9998_from_a_newer_image\.sql, 9999_another\.sql\)/);
    await expect(assertNoUnknownMigrations(db)).rejects.toThrow(/older than the database/);
    // The message is one line.
    expect(unknownMigrationsMessage(s.unknown)).not.toContain('\n');
    expect(await migrationCounts(db)).toEqual({ applied: s.expected.length + 2, expected: s.expected.length });
    await pool.query(`delete from schema_migrations where version like '99%'`);
    await expect(assertNoUnknownMigrations(db)).resolves.toBeTruthy();
  });

  it('many unknown rows are cut to five names', () => {
    const msg = unknownMigrationsMessage(['a', 'b', 'c', 'd', 'e', 'f', 'g']);
    expect(msg).toContain('7 migrations');
    expect(msg).toContain('and 2 more');
  });
});
