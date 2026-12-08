/**
 * Regression test for the 4 field-level MISMATCHes a Neon-dev apply+verify
 * run against prod Upstash surfaced (386 written, 0 failed — but verify
 * flagged group-limits x2, group-path-domains x1, user x1). Root causes,
 * each fixed independently here:
 *
 *   - group-limits / group-path-domains: Postgres `jsonb` does not preserve
 *     source key order (confirmed empirically — see canonicalize()'s doc
 *     comment in the script). A plain JSON.stringify comparison of a
 *     multi-key object against its jsonb readback is a false MISMATCH no
 *     matter how correct the data is. Fixed generically via canonicalize().
 *   - user :: status: writeUser() defaults a missing status to 'active'
 *     before insert; the old comparison compared the RAW (possibly
 *     undefined) Redis-side value against that defaulted Postgres value —
 *     false MISMATCH for every user relying on the default. Fixed by
 *     normalizing the same default before comparing.
 *   - Also covered: `--apply`'s ON CONFLICT DO NOTHING on group_limits /
 *     group_path_domains / group_profile_configs / user_pubkeys /
 *     authorization_attestations meant a second apply run (over changed
 *     source data) never converged — their live-server store functions all
 *     upsert on the same conflict target; fixed to match.
 *   - `personal-alice` turned out to be dead pre-098a014 dev-seed data
 *     (initGroups() used to create demo-team/personal-alice/personal-bob on
 *     every server start, with literal non-uuid ids) — classified as
 *     group-seed-demo and skipped, not migrated.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { createServer, type Server } from 'node:http';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { sql } from 'kysely';
import { getDb } from '@/lib/db';

const execFileAsync = promisify(execFile);
const thisDir = path.dirname(fileURLToPath(import.meta.url));
const scriptFile = path.resolve(thisDir, '../../scripts/migrate-upstash-to-postgres.ts');

/**
 * All migrate-script test files share ONE Postgres database for the whole
 * `vitest run` (src/test/global-setup.ts — fileParallelism is off precisely
 * because of this). A leftover row from a different file's fixture (or an
 * earlier describe block in this file) makes the strict per-table count
 * check see more rows than THIS fixture accounts for and fail on cross-test
 * pollution, not a real bug. Truncate every table any of these tests touch
 * before seeding, so each describe block's counts are self-contained.
 */
async function resetMigrateTables(): Promise<void> {
  const db = getDb();
  await sql`
    truncate table
      users, sessions, user_pubkeys, groups, group_members, group_limits,
      group_path_domains, group_profile_configs, authorizations,
      authorization_user_index
    restart identity cascade
  `.execute(db); // cascade: identity_resets references users since migration 032
}

const GROUP_ID = 'b2a6f1b0-0000-4000-8000-0000000000aa';
const USER_ID = 'c3b7f2c1-0000-4000-8000-0000000000bb';

type FixtureValue = { type: 'string'; value: unknown } | { type: 'set'; value: string[] };

function buildFixture(groupLimitsValue: Record<string, unknown>): Map<string, FixtureValue> {
  const fixture = new Map<string, FixtureValue>();

  // A multi-key object under both a top-level and a nested key — exactly the
  // shape that trips jsonb's key reordering.
  fixture.set(`group-limits:${GROUP_ID}`, { type: 'string', value: groupLimitsValue });
  fixture.set(`group-path-domains:${GROUP_ID}`, {
    type: 'string',
    value: { 'publish@0.4': { 'path-a': ['alpha', 'beta'], 'path-b': ['gamma'] }, 'email@0.3': { 'path-c': ['delta'] } },
  });

  // A user record with NO status field at all (relies on the 'active' default).
  fixture.set(`user:id:${USER_ID}`, {
    type: 'string',
    value: { id: USER_ID, name: 'No Status User', email: 'nostatus@example.com', apiKeyHash: 'h'.repeat(16), did: 'did:key:nostatus' },
  });

  // Dead pre-098a014 seed data — must be classified as group-seed-demo and
  // never written to `groups`/`group_limits`.
  fixture.set('group:personal-alice', {
    type: 'string',
    value: { id: 'personal-alice', name: 'Alice', createdBy: 'alice', inviteCode: 'x', createdAt: Date.now(), isPersonal: true },
  });
  fixture.set('group-limits:personal-alice', { type: 'string', value: { 'publish@0.4': { post_daily_max: 20 } } });

  return fixture;
}

function execCommand(fixture: Map<string, FixtureValue>, rawCommand: unknown[]): unknown {
  const [cmd, ...args] = rawCommand.map((c) => (typeof c === 'string' ? c.toLowerCase() : c));
  if (cmd === 'scan') return ['0', [...fixture.keys()]];
  if (cmd === 'get') {
    const entry = fixture.get(String(args[0]));
    return entry && entry.type === 'string' ? JSON.stringify(entry.value) : null;
  }
  if (cmd === 'ttl') return -1;
  if (cmd === 'smembers') {
    const entry = fixture.get(String(args[0]));
    return entry && entry.type === 'set' ? entry.value : [];
  }
  if (cmd === 'eval') {
    const numkeys = Number(args[1]);
    const entry = fixture.get(String(args[2 + numkeys - 1]));
    return entry ? entry.type : 'none';
  }
  return null;
}

function startFakeUpstash(fixture: Map<string, FixtureValue>): Promise<{ server: Server; url: string }> {
  return new Promise((resolve) => {
    const server = createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => (body += chunk));
      req.on('end', () => {
        const parsed = JSON.parse(body || '[]');
        if (req.url === '/pipeline' || req.url === '/multi-exec') {
          const results = (parsed as unknown[][]).map((c) => ({ result: execCommand(fixture, c) }));
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(results));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ result: execCommand(fixture, parsed as unknown[]) }));
      });
    });
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      const port = typeof address === 'object' && address ? address.port : 0;
      resolve({ server, url: `http://127.0.0.1:${port}` });
    });
  });
}

async function run(redisUrl: string, mode: '--apply' | '--verify'): Promise<{ stdout: string; stderr: string }> {
  return execFileAsync('npx', ['tsx', scriptFile, mode], {
    env: { ...process.env, SP_KV_REST_API_URL: redisUrl, SP_KV_REST_API_TOKEN: 'test-token' },
    maxBuffer: 10 * 1024 * 1024,
  });
}

describe('migrate-upstash-to-postgres.ts — verify field-level false positives, seed-data skip, upsert convergence', () => {
  let server: Server;
  let redisUrl: string;
  let fixture: Map<string, FixtureValue>;

  beforeAll(async () => {
    await resetMigrateTables();
    fixture = buildFixture({ 'publish@0.4': { post_daily_max: 10 }, 'email@0.3': { send_daily_max: 5 } });
    const started = await startFakeUpstash(fixture);
    server = started.server;
    redisUrl = started.url;
  });

  afterAll(async () => {
    await new Promise((resolve) => server.close(resolve));
  });

  it('apply then verify: no false MISMATCH on multi-key jsonb objects or a defaulted status', async () => {
    await run(redisUrl, '--apply');
    const { stdout } = await run(redisUrl, '--verify');

    expect(stdout).not.toContain('MISMATCH');
    // Confirms the sampler actually reached these kinds (not vacuously green).
    expect(stdout).toMatch(/group-limits .*OK/);
    expect(stdout).toMatch(/group-path-domains .*OK/);
    expect(stdout).toMatch(/\buser .*OK/);
  }, 30_000);

  it('personal-alice / demo-team are classified as dead seed data, never written', async () => {
    const { stdout } = await run(redisUrl, '--apply');
    expect(stdout).toMatch(/group-seed-demo\s+\(skipped:/);

    const db = getDb();
    const { rows } = await sql<{ count: string }>`select count(*)::text as count from groups where id = 'personal-alice'`.execute(db);
    expect(Number(rows[0]?.count ?? '1')).toBe(0);
  }, 30_000);

  it('a second apply over changed source data converges (upsert, not first-write-wins)', async () => {
    await run(redisUrl, '--apply');

    // Mutate the source — simulating "the record changed after the first apply".
    fixture.set(`group-limits:${GROUP_ID}`, {
      type: 'string',
      value: { 'publish@0.4': { post_daily_max: 999 }, 'email@0.3': { send_daily_max: 999 } },
    });

    await run(redisUrl, '--apply');

    const db = getDb();
    const { rows } = await sql<{ limits: { 'publish@0.4': { post_daily_max: number } } }>`
      select limits from group_limits where group_id = ${GROUP_ID}
    `.execute(db);
    expect(rows[0]?.limits?.['publish@0.4']?.post_daily_max).toBe(999);
  }, 30_000);
});

describe('migrate-upstash-to-postgres.ts — verify per-table counts are strict (EXTRA hides duplicates otherwise)', () => {
  let server: Server;
  let redisUrl: string;
  const REAL_GROUP_ID = 'd4c8e3d2-0000-4000-8000-0000000000cc';

  beforeAll(async () => {
    await resetMigrateTables();
    const fixture = new Map<string, FixtureValue>();
    // One real group, so `groups`' source count is 1, not 0 (a 0 source
    // count is skipped entirely by the per-table check — nothing to be
    // strict about if the fixture contains no 'group' keys at all).
    fixture.set(`group:${REAL_GROUP_ID}`, {
      type: 'string',
      value: { id: REAL_GROUP_ID, name: 'Real Group', createdBy: 'u1', inviteCode: 'inv1', createdAt: Date.now(), isPersonal: false },
    });
    // A single authz-user-index KEY (one Redis set) — its member count has no
    // fixed relationship to the number of Postgres rows it fans out to; see
    // EXPECTED_FANOUT_KINDS.
    fixture.set('user:u1:authz', { type: 'set', value: ['authz_00000000-0000-4000-8000-0000000000ee-seed'] });
    const started = await startFakeUpstash(fixture);
    server = started.server;
    redisUrl = started.url;
  });

  afterAll(async () => {
    await new Promise((resolve) => server.close(resolve));
  });

  it('reports EXTRA (not OK) with a seed-row breakdown, and exits non-zero, when postgres has more rows than the source', async () => {
    await run(redisUrl, '--apply');

    const db = getDb();
    // Simulate exactly what the lead's earlier dev-branch apply (run before
    // the group-seed-demo classification existed) left behind: a leftover
    // personal-alice row...
    await sql`
      insert into groups (id, name, created_by, invite_code, created_at, is_personal)
      values ('personal-alice', 'Alice', 'alice', 'demo-join', ${Date.now()}, true)
    `.execute(db);
    // ...plus one genuinely unexplained extra row that is NOT seed data —
    // this must NOT be silently folded into the seed-row count.
    await sql`
      insert into groups (id, name, created_by, invite_code, created_at, is_personal)
      values ('e5d9f4e3-0000-4000-8000-0000000000dd', 'Mystery Group', 'u2', 'inv2', ${Date.now()}, false)
    `.execute(db);

    let stdout = '';
    let failed = false;
    try {
      const result = await run(redisUrl, '--verify');
      stdout = result.stdout;
    } catch (err) {
      failed = true;
      stdout = (err as { stdout?: string }).stdout ?? '';
    }

    expect(failed).toBe(true); // strict check must exit non-zero on EXTRA
    expect(stdout).toMatch(/EXTRA\s+groups\s+.*→ \+2/);
    expect(stdout).toMatch(/1 of which match known-dead seed ids/);
    expect(stdout).not.toContain('OK   groups');
  }, 30_000);

  it('a fan-out kind (authorization_user_index) is never flagged EXTRA even when postgres rows greatly outnumber source keys', async () => {
    const db = getDb();
    // 1 source key expanding to many rows is the NORMAL case for this table
    // (see EXPECTED_FANOUT_KINDS) — insert far more rows than there are
    // source keys and confirm the strict check still reports OK, not EXTRA.
    const authId = 'authz_00000000-0000-4000-8000-0000000000ee';
    await sql`
      insert into authorizations (authorization_id, bounds_hash, context_hash, gate_content_hashes, profile_id, bounds,
        required_domains, deferred_commitment_domains, created_at, created_by, group_id, version)
      values (${authId}, 'h', 'h', '{}'::jsonb, 'p', '{}'::jsonb, '[]'::jsonb, '[]'::jsonb, ${Date.now()}, 'u1', ${REAL_GROUP_ID}, 1)
      on conflict do nothing
    `.execute(db);
    for (let i = 0; i < 5; i++) {
      await sql`
        insert into authorization_user_index (user_id, authorization_id) values ('u1', ${authId + '-' + i})
        on conflict do nothing
      `.execute(db);
    }

    // The previous test in this block deliberately left `groups` EXTRA (exit
    // code 1 is expected from that, independent of this test) — only assert
    // on the fan-out kind's own line, via stdout captured either way.
    let stdout = '';
    try {
      stdout = (await run(redisUrl, '--verify')).stdout;
    } catch (err) {
      stdout = (err as { stdout?: string }).stdout ?? '';
    }
    expect(stdout).toMatch(/OK\s+authorization_user_index.*expected fan-out/);
    expect(stdout).not.toMatch(/EXTRA\s+authorization_user_index/);
  }, 30_000);
});
