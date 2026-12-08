/**
 * Regression test for the migrate-upstash-to-postgres.ts privacy bugs a
 * prod dry run surfaced: --verify printed raw sampled values (emails,
 * apiKeyHash, and — for one pre-hash-era row — a legacy plaintext `apiKey`
 * field), and the copy path could in principle carry that plaintext field
 * into Postgres via `users.identity`. Fixed by:
 *   - verify()/spotCheck() comparing field NAMES only (never printing values)
 *   - writeUser() stripping secret-shaped fields from `identity` before write
 *   - migrations/002_strip_plaintext_secrets.sql cleaning already-written rows
 *
 * This test runs the real script (as a child process, exactly like an
 * operator would) against:
 *   - a tiny in-process fake Upstash REST server (no docker/external Redis —
 *     CI has no Redis service; see .github/workflows/ci.yml) seeded with a
 *     user record carrying a legacy plaintext `apiKey` field, an email, a
 *     uuid-shaped id, and hash-shaped fields
 *   - the real per-run Postgres from src/test/global-setup.ts (SUVEREN_DB_URL
 *     is already in process.env — child processes inherit it)
 *
 * and asserts that neither --apply's nor --verify's stdout ever contains the
 * seeded email, uuid, hashes, or the plaintext secret value, and that the
 * plaintext apiKey field never lands in the `users` table.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { createServer, type Server } from 'node:http';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { sql } from 'kysely';
import { getDb } from '@/lib/db';

const thisDir = path.dirname(fileURLToPath(import.meta.url));

const execFileAsync = promisify(execFile);

/**
 * src/test/global-setup.ts gives the whole `vitest run` invocation ONE
 * Postgres database (fileParallelism is off precisely because tests share
 * it) — so without this, a leftover row this file's --apply writes to
 * `users` (or any other migrate-script test file writes to the same table)
 * makes a LATER file's strict per-table count check see more rows than
 * its own fixture accounts for, and fail on cross-file pollution rather
 * than a real bug. Truncate before seeding so this file's counts are
 * self-contained regardless of what ran before it in the same run.
 */
async function resetMigrateTables(): Promise<void> {
  const db = getDb();
  // `cascade`: identity_resets references users since migration 032 (its rows go with the accounts).
  await sql`truncate table users, sessions, user_pubkeys restart identity cascade`.execute(db);
}

const SECRET_EMAIL = 'legacy.person@customer-domain.example';
const SECRET_UUID = '8e441d1d-2305-4207-84c3-52c19c80129c';
const SECRET_HASH = 'deadbeef'.repeat(8);
const SECRET_PLAINTEXT_APIKEY = 'plaintext-legacy-api-key-SECRET-VALUE';
const SECRET_PUBKEY = 'pubkey-base64-super-secret-material';

type FixtureValue = { type: 'string'; value: unknown } | { type: 'set'; value: string[] };

function buildFixture(): Map<string, FixtureValue> {
  const fixture = new Map<string, FixtureValue>();

  // A normal user (control — nothing secret-shaped beyond the ordinary PII
  // every user row carries, which is expected to be redacted, not absent).
  fixture.set(`user:id:${SECRET_UUID}`, {
    type: 'string',
    value: {
      id: SECRET_UUID,
      name: 'Legacy Person',
      email: SECRET_EMAIL,
      apiKeyHash: SECRET_HASH,
      // The exact leak this test guards against: a pre-hash-era plaintext
      // apiKey field alongside the (authoritative) hash.
      apiKey: SECRET_PLAINTEXT_APIKEY,
      did: 'did:key:legacyuser1',
      status: 'active',
      createdAt: Date.now(),
    },
  });

  fixture.set('user-pubkey:8e441d1d-2305-4207-84c3-52c19c80129c', {
    type: 'string',
    value: SECRET_PUBKEY,
  });

  fixture.set('session:sess-abc123', {
    type: 'string',
    value: { userId: SECRET_UUID, createdAt: Date.now(), expiresAt: Date.now() + 3600_000 },
  });

  return fixture;
}

function execCommand(fixture: Map<string, FixtureValue>, rawCommand: unknown[]): unknown {
  const [cmd, ...args] = rawCommand.map((c) => (typeof c === 'string' ? c.toLowerCase() : c));

  if (cmd === 'scan') {
    return ['0', [...fixture.keys()]];
  }
  if (cmd === 'get') {
    const key = String(args[0]);
    const entry = fixture.get(key);
    return entry && entry.type === 'string' ? JSON.stringify(entry.value) : null;
  }
  if (cmd === 'ttl') {
    return -1;
  }
  if (cmd === 'smembers') {
    const key = String(args[0]);
    const entry = fixture.get(key);
    return entry && entry.type === 'set' ? entry.value : [];
  }
  if (cmd === 'eval') {
    // args = [script, numkeys, ...keys, ...evalArgs] — the script only ever
    // calls TYPE on KEYS[1] in this codebase (see redisType()).
    const numkeys = Number(args[1]);
    const key = String(args[2 + numkeys - 1]);
    const entry = fixture.get(key);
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
        const parsed: unknown = JSON.parse(body || '[]');
        // The @upstash/redis client auto-pipelines concurrent calls (e.g. the
        // Promise.all([get, ttl]) in readValue()) as `POST /pipeline` with an
        // array of commands, expecting an array of `{result}` back — plain
        // single commands post to `/` with the command itself as the body.
        if (req.url === '/pipeline' || req.url === '/multi-exec') {
          const commands = parsed as unknown[][];
          const results = commands.map((command) => ({ result: execCommand(fixture, command) }));
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(results));
          return;
        }
        const result = execCommand(fixture, parsed as unknown[]);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ result }));
      });
    });
    server.listen(0, '127.0.0.1', () => {
      const address = server.address();
      const port = typeof address === 'object' && address ? address.port : 0;
      resolve({ server, url: `http://127.0.0.1:${port}` });
    });
  });
}

describe('migrate-upstash-to-postgres.ts — never prints values, never carries plaintext apiKey', () => {
  let server: Server;
  let redisUrl: string;
  const scriptDir = path.resolve(thisDir, '../../scripts');
  const scriptFile = path.join(scriptDir, 'migrate-upstash-to-postgres.ts');

  beforeAll(async () => {
    await resetMigrateTables();
    const started = await startFakeUpstash(buildFixture());
    server = started.server;
    redisUrl = started.url;
  });

  afterAll(async () => {
    await new Promise((resolve) => server.close(resolve));
  });

  async function run(mode: '--apply' | '--verify'): Promise<{ stdout: string; stderr: string }> {
    const { stdout, stderr } = await execFileAsync(
      'npx',
      ['tsx', scriptFile, mode],
      {
        cwd: scriptDir,
        env: {
          ...process.env,
          SP_KV_REST_API_URL: redisUrl,
          SP_KV_REST_API_TOKEN: 'test-token',
        },
        maxBuffer: 10 * 1024 * 1024,
      },
    );
    return { stdout, stderr };
  }

  function assertNoSecretsLeaked(output: string) {
    expect(output).not.toContain(SECRET_EMAIL);
    expect(output).not.toContain(SECRET_UUID);
    expect(output).not.toContain(SECRET_HASH);
    expect(output).not.toContain(SECRET_PLAINTEXT_APIKEY);
    expect(output).not.toContain(SECRET_PUBKEY);
    // Generic sweeps, not just the specific fixture values above — catches
    // any *other* value-shaped leak this fixture didn't happen to name.
    expect(output).not.toMatch(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i);
    expect(output.replace(/<uuid>/g, '')).not.toMatch(
      /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i,
    );
  }

  it('--apply never prints a value, and drops the plaintext apiKey field', async () => {
    const { stdout } = await run('--apply');
    assertNoSecretsLeaked(stdout);

    const db = getDb();
    const row = await sql<{ identity: unknown }>`
      select identity from users where id = ${SECRET_UUID}
    `.execute(db);
    const identity = row.rows[0]?.identity;
    expect(JSON.stringify(identity ?? null)).not.toContain('apiKey');
    expect(JSON.stringify(identity ?? null)).not.toContain(SECRET_PLAINTEXT_APIKEY);
  }, 30_000);

  it('--verify reports field-name-only OK/MISMATCH, never values', async () => {
    const { stdout } = await run('--verify');
    assertNoSecretsLeaked(stdout);
    expect(stdout).toMatch(/\bOK\b/);
    expect(stdout).not.toContain('MISMATCH');
  }, 30_000);
});
