/**
 * Migration 042_personal_owner_backfill.sql, against a real Postgres database of its own (`ownerfix_<hex>`).
 *
 * Production holds Personal workspaces (`groups.is_personal`) with `owner_user_id` NULL: the Upstash -> Postgres copy
 * stored `ownerUserId ?? null`. Every lookup of a person's Personal workspace goes by `owner_user_id`, so for such an
 * account today:
 *   - getPersonalGroup finds nothing;
 *   - getActiveWorkspace throws (GET /api/mandates/mine and GET /api/proposals answer 500 while it has no team);
 *   - personalPausedError never refuses (the Personal-paused check is skipped while it is in a team).
 *
 * This file builds the schema up to the migration before 042 with the real files, seeds an ownerless row that must be
 * fixed plus every kind of row that must stay untouched, shows the three code paths broken, applies the pending
 * migrations with the real runner (`applyMigrationsListed`), checks that only owner_user_id of the right rows changed,
 * shows the code paths working, and runs 042 a second time to show it changes nothing.
 *
 * The app's own getDb() is pointed at this database for the duration of the file and handed back afterwards.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import fs from 'fs';
import path from 'path';
import { Client, Pool } from 'pg';
import { Kysely, PostgresDialect } from 'kysely';
import { randomBytes } from 'crypto';
import { applyMigrationsListed, buildPoolConfig, closeDb, type Database } from '../lib/db';
import { getGroup, getPersonalGroup } from '../lib/groups-store';
import { getActiveWorkspace, personalPausedError } from '../lib/active-workspace';

const ADMIN_URL =
  process.env.SUVEREN_TEST_DB_ADMIN_URL ?? 'postgres://postgres:suveren_test@localhost:55432/postgres';
const MIGRATION = '042_personal_owner_backfill.sql';
const MIGRATIONS_DIR = path.join(process.cwd(), 'migrations');

let dbName = '';
let dbUrl = '';
let client: Client;
let previousDbUrl: string | undefined;

async function adminQuery(text: string, values?: unknown[]): Promise<void> {
  const admin = new Client({ connectionString: ADMIN_URL });
  await admin.connect();
  try {
    await admin.query(text, values);
  } finally {
    await admin.end();
  }
}

async function user(id: string): Promise<void> {
  await client.query(`insert into users (id, name, email, did) values ($1, $1, $2, $3)`, [id, `${id}@example.test`, `did:key:${id}`]);
}

async function group(id: string, createdBy: string, isPersonal: boolean, owner: string | null, lazy: boolean): Promise<void> {
  await client.query(
    `insert into groups (id, name, created_by, invite_code, created_at, is_personal, owner_user_id, allow_lazy_enable)
     values ($1, $1, $2, $3, 1758000000, $4, $5, $6)`,
    [id, createdBy, `inv-${id}`, isPersonal, owner, lazy],
  );
}

async function member(groupId: string, userId: string, domains: string[]): Promise<void> {
  await client.query(`insert into group_members (group_id, user_id, domains, joined_at) values ($1, $2, $3::jsonb, 1758000000)`, [
    groupId,
    userId,
    JSON.stringify(domains),
  ]);
}

async function snapshot(): Promise<{ groups: Record<string, unknown>[]; members: Record<string, unknown>[] }> {
  const groups = await client.query(`select * from groups order by id`);
  const members = await client.query(`select * from group_members order by group_id, user_id`);
  return { groups: groups.rows, members: members.rows };
}

/** Runs the migration file's SQL on its own and returns the notice it raised. */
async function runFileAgain(): Promise<string> {
  const notices: string[] = [];
  const onNotice = (n: { message?: string }) => notices.push(n.message ?? '');
  client.on('notice', onNotice);
  try {
    await client.query(fs.readFileSync(path.join(MIGRATIONS_DIR, MIGRATION), 'utf-8'));
  } finally {
    client.off('notice', onNotice);
  }
  return notices.join('\n');
}

beforeAll(async () => {
  dbName = `ownerfix_${randomBytes(6).toString('hex')}`;
  await adminQuery(`create database ${dbName}`);
  const url = new URL(ADMIN_URL);
  url.pathname = `/${dbName}`;
  dbUrl = url.toString();

  client = new Client({ connectionString: dbUrl });
  await client.connect();

  // The schema exactly as production has it before this migration: every shipped file before 042, recorded the way
  // the runner records them.
  await client.query(`create table schema_migrations (version text primary key, applied_at timestamptz not null default now())`);
  const before = fs.readdirSync(MIGRATIONS_DIR).filter((f) => f.endsWith('.sql') && f < MIGRATION).sort();
  for (const file of before) {
    await client.query(fs.readFileSync(path.join(MIGRATIONS_DIR, file), 'utf-8'));
    await client.query(`insert into schema_migrations (version) values ($1)`, [file]);
  }

  // ana: the production case. Ownerless Personal row, she is its creator and only member. No team. -> fixed
  await user('ana');
  await group('personal-ana', 'ana', true, null, false);
  await member('personal-ana', 'ana', []);

  // fred: same case, and he is active in a team. -> fixed
  await user('fred');
  await group('personal-fred', 'fred', true, null, false);
  await member('personal-fred', 'fred', []);

  // bea: a normal Personal workspace. -> untouched
  await user('bea');
  await group('grp_bea', 'bea', true, 'bea', true);
  await member('grp_bea', 'bea', ['owner']);

  // tom's team, fred is a member of it. A team row has no owner. -> untouched
  await user('tom');
  await group('team-1', 'tom', false, null, false);
  await member('team-1', 'tom', []);
  await member('team-1', 'fred', ['fred']);

  // cem: an ownerless Personal row AND a normal one. Filling in the owner would give him two. -> untouched
  await user('cem');
  await group('personal-cem', 'cem', true, null, false);
  await member('personal-cem', 'cem', []);
  await group('grp_cem', 'cem', true, 'cem', true);
  await member('grp_cem', 'cem', ['owner']);

  // dan: ownerless Personal row with two members. -> untouched
  await user('dan');
  await group('personal-dan', 'dan', true, null, false);
  await member('personal-dan', 'dan', []);
  await member('personal-dan', 'bea', []);

  // eva: ownerless Personal row whose only member is not its creator. -> untouched
  await user('eva');
  await group('personal-eva', 'eva', true, null, false);
  await member('personal-eva', 'bea', []);

  // gus: two ownerless Personal rows; we cannot tell which is his. -> both untouched
  await user('gus');
  await group('personal-gus-1', 'gus', true, null, false);
  await member('personal-gus-1', 'gus', []);
  await group('personal-gus-2', 'gus', true, null, false);
  await member('personal-gus-2', 'gus', []);

  // no account behind the creator any more. -> untouched
  await group('personal-gone', 'gone', true, null, false);
  await member('personal-gone', 'gone', []);

  // The app's getDb() (used by getActiveWorkspace / personalPausedError) now reads this database.
  await closeDb();
  previousDbUrl = process.env.SUVEREN_DB_URL;
  process.env.SUVEREN_DB_URL = dbUrl;
});

afterAll(async () => {
  await closeDb();
  if (previousDbUrl === undefined) delete process.env.SUVEREN_DB_URL;
  else process.env.SUVEREN_DB_URL = previousDbUrl;
  await client?.end();
  if (dbName) {
    await adminQuery(`select pg_terminate_backend(pid) from pg_stat_activity where datname = $1 and pid <> pg_backend_pid()`, [dbName]);
    await adminQuery(`drop database if exists ${dbName}`);
  }
});

describe('042_personal_owner_backfill', () => {
  let before: Awaited<ReturnType<typeof snapshot>>;

  it('before: an ownerless Personal workspace is invisible to every lookup', async () => {
    // The normal row works.
    expect((await getPersonalGroup('bea'))?.id).toBe('grp_bea');
    expect((await getActiveWorkspace('bea')).group.id).toBe('grp_bea');

    // ana: no Personal workspace found, and the active workspace throws (the 500 of GET /api/mandates/mine).
    expect(await getPersonalGroup('ana')).toBeNull();
    await expect(getActiveWorkspace('ana')).rejects.toThrow('has no active team and no Personal group');

    // fred is active in a team, yet a mandate/ticket/proposal against his own Personal row is not refused.
    expect((await getActiveWorkspace('fred')).isTeam).toBe(true);
    const fredPersonal = await getGroup('personal-fred');
    expect(fredPersonal?.isPersonal).toBe(true);
    expect(await personalPausedError(fredPersonal!, 'fred')).toBeNull();

    before = await snapshot();
  });

  it('the real runner applies exactly this migration, and it changes only owner_user_id of the two right rows', async () => {
    const pool = new Pool(buildPoolConfig(dbUrl));
    const db = new Kysely<Database>({ dialect: new PostgresDialect({ pool }) });
    try {
      expect(await applyMigrationsListed(db)).toEqual([MIGRATION]);
    } finally {
      await db.destroy();
    }

    const after = await snapshot();
    expect(after.members).toEqual(before.members);

    const changed = after.groups.filter((g, i) => JSON.stringify(g) !== JSON.stringify(before.groups[i]));
    expect(changed.map((g) => g.id).sort()).toEqual(['personal-ana', 'personal-fred']);
    for (const g of changed) {
      const old = before.groups.find((b) => b.id === g.id)!;
      expect(g).toEqual({ ...old, owner_user_id: old.created_by });
    }
    expect(after.groups.map((g) => g.id)).toEqual(before.groups.map((g) => g.id));
  });

  it('after: the lookups find the workspace and the Personal-paused check refuses', async () => {
    expect((await getPersonalGroup('ana'))?.id).toBe('personal-ana');
    const anaWorkspace = await getActiveWorkspace('ana');
    expect(anaWorkspace).toMatchObject({ isTeam: false, group: { id: 'personal-ana' } });

    const fredPersonal = await getGroup('personal-fred');
    expect(fredPersonal?.ownerUserId).toBe('fred');
    expect(await personalPausedError(fredPersonal!, 'fred')).toMatchObject({ code: 'PERSONAL_PAUSED' });

    // Untouched cases look the same as before.
    expect((await getPersonalGroup('cem'))?.id).toBe('grp_cem');
    expect(await getPersonalGroup('dan')).toBeNull();
    expect(await getPersonalGroup('eva')).toBeNull();
    expect(await getPersonalGroup('gus')).toBeNull();
  });

  it('is idempotent: a second run changes nothing and says how many rows it left', async () => {
    const snap = await snapshot();
    const notice = await runFileAgain();
    expect(await snapshot()).toEqual(snap);
    expect(notice).toBe(
      '042_personal_owner_backfill: 0 Personal workspace(s) got their owner; 6 ownerless Personal row(s) left untouched',
    );
  });
});
