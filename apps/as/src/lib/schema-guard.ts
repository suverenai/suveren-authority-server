/**
 * Schema guard (self-hosted only; the hosted edition never calls this).
 *
 * Migrations are forward-only. An OLDER image started against a database a NEWER image has migrated would run
 * code that does not match the tables, so the self-hosted start refuses when `schema_migrations` holds a version
 * this image does not ship. Also feeds `migrations: {applied, expected}` in the self-hosted /api/health.
 */
import { sql, type Kysely } from 'kysely';
import { expectedMigrationFiles, getDb, type Database } from './db';

export interface SchemaState {
  /** Migration files this image ships. */
  expected: string[];
  /** Versions recorded in the database (empty when the table does not exist yet: a fresh database). */
  applied: string[];
  /** Recorded in the database, unknown to this image: the image is older than the schema. */
  unknown: string[];
  /** Shipped by this image, not yet recorded. */
  pending: string[];
}

export async function readSchemaState(db: Kysely<Database>): Promise<SchemaState> {
  const expected = expectedMigrationFiles();
  const exists = await sql<{ t: string | null }>`select to_regclass('schema_migrations')::text as t`.execute(db);
  let applied: string[] = [];
  if (exists.rows[0]?.t) {
    const { rows } = await sql<{ version: string }>`select version from schema_migrations order by version`.execute(db);
    applied = rows.map((r) => r.version);
  }
  const have = new Set(applied);
  const known = new Set(expected);
  return {
    expected,
    applied,
    unknown: applied.filter((v) => !known.has(v)),
    pending: expected.filter((f) => !have.has(f)),
  };
}

/** The one line the start (and the CLI) prints when the database is ahead of this image. */
export function unknownMigrationsMessage(unknown: string[]): string {
  const shown = unknown.slice(0, 5).join(', ') + (unknown.length > 5 ? `, and ${unknown.length - 5} more` : '');
  return (
    `Refusing to start: the database holds ${unknown.length} migration${unknown.length === 1 ? '' : 's'} this image does not know (${shown}). ` +
    'This image is older than the database; start the newer image, or restore a backup taken before the upgrade.'
  );
}

/** Throws the one-line refusal when the database is ahead of this image. */
export async function assertNoUnknownMigrations(db: Kysely<Database>): Promise<SchemaState> {
  const state = await readSchemaState(db);
  if (state.unknown.length > 0) throw new Error(unknownMigrationsMessage(state.unknown));
  return state;
}

/** For /api/health (self-hosted): counts only, never names. `applied` counts the recorded versions. */
export async function migrationCounts(db: Kysely<Database>): Promise<{ applied: number; expected: number }> {
  const s = await readSchemaState(db);
  return { applied: s.applied.length, expected: s.expected.length };
}

export function currentMigrationCounts(): Promise<{ applied: number; expected: number }> {
  return migrationCounts(getDb());
}
