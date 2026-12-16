/**
 * Migration 047: the index a cumulative bound over every action type reads by. Additive and idempotent.
 */
import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { sql } from 'kysely';
import { getDb } from '../lib/db';

const FILE = path.join(process.cwd(), 'migrations', '047_receipts_all_action_types_idx.sql');

const indexDef = async () => {
  const { rows } = await sql<{ indexdef: string }>`
    select indexdef from pg_indexes where tablename = 'receipts' and indexname = 'receipts_group_profile_time_idx'
  `.execute(getDb());
  return rows[0]?.indexdef;
};

describe('migration 047 receipts_group_profile_time_idx', () => {
  it('exists on (group_id, profile_id, "timestamp")', async () => {
    await getDb().selectFrom('schema_migrations').select('version').execute(); // schema is migrated
    expect(await indexDef()).toMatch(/\(group_id, profile_id, "timestamp"\)/);
  });

  it('runs a second time without error', async () => {
    await sql.raw(fs.readFileSync(FILE, 'utf-8')).execute(getDb());
    expect(await indexDef()).toBeDefined();
  });

  it('is plain CREATE INDEX: the runner applies migrations inside a transaction, where CONCURRENTLY is refused', () => {
    const body = fs.readFileSync(FILE, 'utf-8').split('\n').filter((l) => !l.trim().startsWith('--')).join('\n');
    expect(body).not.toMatch(/concurrently/i);
  });
});
