/**
 * `suveren-as` commands (step 5). Real Postgres (a database of its own per test), real files in a temp folder,
 * real local HTTP servers for push-check. The output of every key command is checked for leaked key material.
 */
import { describe, it, expect, beforeAll, afterAll, afterEach } from 'vitest';
import { createHash, createPrivateKey, createPublicKey } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { closeDb, expectedMigrationFiles } from '../lib/db';
import { vapidKeys } from '../lib/device-keys/web-push';
import { runCli, checkPush, signingKeyFingerprint, writeNewSecretFile } from '../selfhost/cli';
import { createThrowawayDb, dropThrowawayDb, queryDb } from './helpers/throwaway-db';

function capture() {
  const out: string[] = [];
  const err: string[] = [];
  return { io: { out: (l: string) => out.push(l), err: (l: string) => err.push(l) }, out, err, all: () => [...out, ...err].join('\n') };
}

const dir = mkdtempSync(join(tmpdir(), 'suveren-cli-test-'));
const savedEnv = { ...process.env };
afterAll(() => rmSync(dir, { recursive: true, force: true }));
afterEach(() => {
  for (const k of Object.keys(process.env)) if (!(k in savedEnv)) delete process.env[k];
  Object.assign(process.env, savedEnv);
  delete (globalThis as Record<symbol, unknown>)[Symbol.for('suveren-as-keypair')];
});

/** The gateway's own rule (as-pairing.ts fingerprintOf): SHA-256 of the raw key bytes, upper-case hex in groups of four. */
function gatewayFingerprint(pubHex: string): string {
  const d = createHash('sha256').update(Buffer.from(pubHex, 'hex')).digest('hex').toUpperCase();
  return d.match(/.{1,4}/g)!.join(':');
}
function pubFromSeed(seedHex: string): string {
  const k = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(seedHex, 'hex')]), format: 'der', type: 'pkcs8' });
  return Buffer.from(createPublicKey(k).export({ type: 'spki', format: 'der' })).subarray(-32).toString('hex');
}

describe('key-fingerprint', () => {
  it('prints the public key and its fingerprint in the gateway format, never the seed', async () => {
    const seed = 'ab'.repeat(32);
    const f = join(dir, 'fp_key');
    writeFileSync(f, seed + '\n', { mode: 0o400 });
    process.env.SUVEREN_SIGNING_KEY_FILE = f;
    delete process.env.SP_PRIVATE_KEY;
    const c = capture();
    expect(await runCli(['key-fingerprint'], c.io)).toBe(0);
    const pub = pubFromSeed(seed);
    expect(c.all()).toContain(`Signing public key: ${pub}`);
    expect(c.all()).toContain(`Fingerprint (SHA-256): ${gatewayFingerprint(pub)}`);
    expect(c.all()).not.toContain(seed);
    expect(gatewayFingerprint(pub)).toMatch(/^([0-9A-F]{4}:){15}[0-9A-F]{4}$/);
    expect(signingKeyFingerprint(pub)).toBe(gatewayFingerprint(pub));
  });

  it('fails with one line when the key file cannot be read', async () => {
    process.env.SUVEREN_SIGNING_KEY_FILE = join(dir, 'missing_key');
    delete process.env.SP_PRIVATE_KEY;
    const c = capture();
    expect(await runCli(['key-fingerprint'], c.io)).toBe(1);
    expect(c.err).toHaveLength(1);
    expect(c.err[0]).toMatch(/Could not read SUVEREN_SIGNING_KEY_FILE/);
  });
});

describe('generate-signing-key', () => {
  it('writes a 0400 file with a loadable seed, prints only the public key and fingerprint, and refuses to overwrite', async () => {
    const f = join(dir, 'new_signing_key');
    const c = capture();
    expect(await runCli(['generate-signing-key', f], c.io)).toBe(0);
    expect(statSync(f).mode & 0o777).toBe(0o400);
    const seed = readFileSync(f, 'utf8').trim();
    expect(seed).toMatch(/^[0-9a-f]{64}$/);
    const pub = pubFromSeed(seed);
    expect(c.all()).toContain(`Signing public key: ${pub}`);
    expect(c.all()).toContain(gatewayFingerprint(pub));
    expect(c.all()).not.toContain(seed);

    const before = readFileSync(f, 'utf8');
    const c2 = capture();
    expect(await runCli(['generate-signing-key', f], c2.io)).toBe(1);
    expect(c2.err[0]).toMatch(/already exists; refusing to overwrite/);
    expect(readFileSync(f, 'utf8')).toBe(before);
  });

  it('needs a path, and a folder that exists', async () => {
    const c = capture();
    expect(await runCli(['generate-signing-key'], c.io)).toBe(2);
    const c2 = capture();
    expect(await runCli(['generate-signing-key', join(dir, 'nope', 'k')], c2.io)).toBe(1);
    expect(c2.err[0]).toMatch(/does not exist/);
  });

  it('writeNewSecretFile never replaces an existing file, even an empty one', () => {
    const f = join(dir, 'existing');
    writeFileSync(f, '');
    expect(() => writeNewSecretFile(f, 'x')).toThrow(/already exists/);
    expect(readFileSync(f, 'utf8')).toBe('');
  });
});

describe('generate-vapid-key', () => {
  it('writes a 0400 file the server loads, prints only the public key, refuses to overwrite', async () => {
    const f = join(dir, 'new_vapid_key');
    const c = capture();
    expect(await runCli(['generate-vapid-key', f], c.io)).toBe(0);
    expect(statSync(f).mode & 0o777).toBe(0o400);
    const priv = readFileSync(f, 'utf8').trim();
    const loaded = vapidKeys({ SUVEREN_VAPID_PRIVATE_KEY_FILE: f });
    expect(loaded).not.toBeNull();
    expect(c.all()).toContain(`Push public key: ${loaded!.publicKey}`);
    expect(c.all()).not.toContain(priv);
    expect(c.all()).toContain('SUVEREN_VAPID_SUBJECT');

    const before = readFileSync(f, 'utf8');
    const c2 = capture();
    expect(await runCli(['generate-vapid-key', f], c2.io)).toBe(1);
    expect(readFileSync(f, 'utf8')).toBe(before);
  });

  it('every key it writes loads (the scalar is always 32 bytes, also when it starts with zeros)', async () => {
    for (let i = 0; i < 40; i++) {
      const f = join(dir, `vapid_${i}`);
      expect(await runCli(['generate-vapid-key', f], capture().io)).toBe(0);
      expect(vapidKeys({ SUVEREN_VAPID_PRIVATE_KEY_FILE: f })).not.toBeNull();
    }
  });
});

describe('migrate and create-admin (real database)', () => {
  let url: string;
  beforeAll(async () => {
    url = await createThrowawayDb('suveren_as_cli');
  });
  afterAll(async () => {
    await closeDb();
    await dropThrowawayDb(url);
  });
  const switchToTestDb = async () => { await closeDb(); process.env.SUVEREN_DB_URL = url; };

  it('create-admin on an unmigrated database says to run migrate and creates nothing', async () => {
    await switchToTestDb();
    const c = capture();
    expect(await runCli(['create-admin', '--email', 'ops@example.com'], c.io)).toBe(1);
    expect(c.err[0]).toMatch(/not migrated .* Run: suveren-as migrate/);
  });

  it('migrate applies everything, naming each file, then reports nothing to apply', async () => {
    await switchToTestDb();
    const files = expectedMigrationFiles();
    const c = capture();
    expect(await runCli(['migrate'], c.io)).toBe(0);
    expect(c.out[0]).toBe(`Applied ${files.length} migrations:`);
    for (const f of files) expect(c.out).toContain(`  ${f}`);
    expect(c.out.at(-1)).toBe(`The database is now at ${files.length} of ${files.length}.`);
    const c2 = capture();
    expect(await runCli(['migrate'], c2.io)).toBe(0);
    expect(c2.out).toEqual([`Nothing to apply: all ${files.length} migrations are already applied.`]);
  });

  it('schema-status is read-only: it reports the counts and never creates the migrations table', async () => {
    const fresh = await createThrowawayDb('suveren_as_cli_status');
    try {
      await closeDb();
      process.env.SUVEREN_DB_URL = fresh;
      const files = expectedMigrationFiles();
      const c = capture();
      expect(await runCli(['schema-status'], c.io)).toBe(0);
      expect(c.out.at(-1)).toBe(`applied=0 expected=${files.length}`);
      expect(await queryDb(fresh, `select 1 from information_schema.tables where table_schema = 'public'`)).toEqual([]);
      await switchToTestDb();
      expect(await runCli(['migrate'], capture().io)).toBe(0);
      await closeDb();
      process.env.SUVEREN_DB_URL = url;
      const c2 = capture();
      expect(await runCli(['schema-status'], c2.io)).toBe(0);
      expect(c2.out.at(-1)).toBe(`applied=${files.length} expected=${files.length}`);
    } finally {
      await closeDb();
      await dropThrowawayDb(fresh);
    }
  });

  it('schema-status without a database URL says so in one line', async () => {
    await closeDb();
    delete process.env.SUVEREN_DB_URL;
    delete process.env.SUVEREN_DB_URL_FILE;
    const c = capture();
    expect(await runCli(['schema-status'], c.io)).toBe(1);
    expect(c.err).toEqual(['suveren-as schema-status: SUVEREN_DB_URL (or SUVEREN_DB_URL_FILE) is not set']);
  });

  it('create-admin: creates the account, prints the exact ADMIN_USER_IDS value (keeping the existing admins) and refuses a second time', async () => {
    await switchToTestDb();
    process.env.ADMIN_USER_IDS = 'existing-admin';
    const c = capture();
    expect(await runCli(['create-admin', '--email', 'Ops@Example.com', '--name', 'Ops'], c.io)).toBe(0);
    const id = c.out.find((l) => l.startsWith('  User id:'))!.split(/\s+/).pop()!;
    expect(id).toMatch(/^[0-9a-f-]{36}$/);
    expect(c.out).toContain(`  ADMIN_USER_IDS=existing-admin,${id}`);
    expect(c.all()).toMatch(/ADMIN_USER_IDS/);
    expect(c.all()).toMatch(/not stored in the database/);
    const rows = await queryDb<{ email: string; name: string }>(url, 'select email, name from users where id = $1', [id]);
    expect(rows).toEqual([{ email: 'ops@example.com', name: 'Ops' }]);

    const c2 = capture();
    expect(await runCli(['create-admin', '--email', 'ops@example.com'], c2.io)).toBe(1);
    expect(c2.err[0]).toMatch(/already registered/);
  });

  it('create-admin without ADMIN_USER_IDS set prints just the new id; a bad email is a usage error', async () => {
    await switchToTestDb();
    delete process.env.ADMIN_USER_IDS;
    const c = capture();
    expect(await runCli(['create-admin', '--email', 'second@example.com'], c.io)).toBe(0);
    const id = c.out.find((l) => l.startsWith('  User id:'))!.split(/\s+/).pop()!;
    expect(c.out).toContain(`  ADMIN_USER_IDS=${id}`);
    const rows = await queryDb<{ name: string }>(url, 'select name from users where id = $1', [id]);
    expect(rows[0].name).toBe('second');
    const c2 = capture();
    expect(await runCli(['create-admin', '--email', 'nope'], c2.io)).toBe(2);
    expect(await runCli(['create-admin'], capture().io)).toBe(2);
  });

  it('a database ahead of this image: migrate and create-admin refuse and change nothing', async () => {
    await switchToTestDb();
    await queryDb(url, `insert into schema_migrations (version) values ('9999_newer.sql')`);
    const c = capture();
    expect(await runCli(['migrate'], c.io)).toBe(1);
    expect(c.err[0]).toMatch(/Refusing to start: the database holds 1 migration this image does not know \(9999_newer\.sql\)/);
    const c2 = capture();
    expect(await runCli(['create-admin', '--email', 'third@example.com'], c2.io)).toBe(1);
    expect(await queryDb(url, `select 1 from users where email = 'third@example.com'`)).toEqual([]);
    await queryDb(url, `delete from schema_migrations where version = '9999_newer.sql'`);
  });
});

describe('backup and restore', () => {
  it('are not in the image: exit 2 with the reason and the way to do it', async () => {
    for (const cmd of ['backup', 'restore']) {
      const c = capture();
      expect(await runCli([cmd, '/tmp/x.dump'], c.io)).toBe(2);
      expect(c.err[0]).toMatch(/no pg_dump or pg_restore/);
      expect(c.err[0]).toMatch(/docker exec <database-container> pg_dump/);
    }
  });
  it('an unknown command and no command show the usage', async () => {
    const c = capture();
    expect(await runCli(['frobnicate'], c.io)).toBe(2);
    expect(c.err[0]).toMatch(/Unknown command: frobnicate/);
    const c2 = capture();
    expect(await runCli([], c2.io)).toBe(2);
    expect(c2.out[0]).toMatch(/^Usage: suveren-as <command>/);
  });
});

describe('push-check', () => {
  const servers: Server[] = [];
  afterEach(async () => { await Promise.all(servers.splice(0).map((s) => new Promise((r) => s.close(r)))); });
  function listen(status: number, headers: Record<string, string> = {}): Promise<number> {
    return new Promise((resolve) => {
      const s = createServer((_req, res) => { res.writeHead(status, headers); res.end('x'); });
      servers.push(s);
      s.listen(0, '127.0.0.1', () => resolve((s.address() as { port: number }).port));
    });
  }

  it('any HTTP answer counts as reachable (a 404 or 400 from the push service is the normal answer); exit 0', async () => {
    const p1 = await listen(404, { server: 'push-test' });
    const p2 = await listen(400);
    const c = capture();
    expect(await checkPush(c.io, [`http://127.0.0.1:${p1}/`, `http://127.0.0.1:${p2}/`], 3000)).toBe(0);
    expect(c.out[0]).toMatch(/^reachable    127\.0\.0\.1:\d+  HTTP 404 \(server: push-test\)  direct  \d+ ms$/);
    expect(c.out[1]).toMatch(/HTTP 400/);
    expect(c.out).toContain('2 of 2 push services reachable.');
  });

  it('a refused connection is UNREACHABLE and the exit code is 1', async () => {
    const p = await listen(200);
    const closed = await new Promise<number>((resolve) => { const s = createServer(); s.listen(0, '127.0.0.1', () => { const port = (s.address() as { port: number }).port; s.close(() => resolve(port)); }); });
    const c = capture();
    expect(await checkPush(c.io, [`http://127.0.0.1:${p}/`, `http://127.0.0.1:${closed}/`], 3000)).toBe(1);
    expect(c.out.some((l) => /^UNREACHABLE  127\.0\.0\.1:\d+  ECONNREFUSED/.test(l))).toBe(true);
    expect(c.out).toContain('1 of 2 push services reachable.');
  });

  it('goes through the configured proxy, names it without credentials, and reports a dead proxy', async () => {
    const deadProxy = await new Promise<number>((resolve) => { const s = createServer(); s.listen(0, '127.0.0.1', () => { const port = (s.address() as { port: number }).port; s.close(() => resolve(port)); }); });
    process.env.HTTPS_PROXY = `http://user:secret@127.0.0.1:${deadProxy}`;
    delete process.env.NO_PROXY; delete process.env.no_proxy;
    delete process.env.https_proxy;
    const c = capture();
    expect(await checkPush(c.io, ['https://push.example.invalid/'], 3000)).toBe(1);
    expect(c.out[0]).toBe(`UNREACHABLE  push.example.invalid  ECONNREFUSED  via proxy http://127.0.0.1:${deadProxy}`);
    expect(c.all()).not.toContain('secret');
  });

  it('says what it proves and what it does not', async () => {
    const p = await listen(204);
    const c = capture();
    await checkPush(c.io, [`http://127.0.0.1:${p}/`], 3000);
    expect(c.out.at(-1)).toMatch(/does not show that a notification is delivered/);
  });
});

