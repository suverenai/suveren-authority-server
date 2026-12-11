/**
 * start.js as a real process: for every server it starts, whatever its company mode, it applies migrations and
 * checks the schema and the company mode BEFORE the server is loaded (a Vercel deployment never runs start.js). Real Postgres, real node processes, the
 * real bundle built by scripts/build-runtime.mjs. Only Next's `server.js` is a stand-in here (the Docker image
 * check, scripts/selfhost-image-check.sh, runs the real one): it reports what the database looked like at the
 * moment it was loaded.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { spawn, execFileSync, type ChildProcess } from 'node:child_process';
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { expectedMigrationFiles } from '../lib/db';
import { createThrowawayDb, dropThrowawayDb, queryDb } from './helpers/throwaway-db';

const APP = resolve(__dirname, '../..');
let work: string;

beforeAll(() => {
  execFileSync('node', ['scripts/build-runtime.mjs'], { cwd: APP, stdio: 'pipe' });
  work = mkdtempSync(join(tmpdir(), 'suveren-start-test-'));
  cpSync(join(APP, 'start.js'), join(work, 'start.js'));
  cpSync(join(APP, 'app-server.js'), join(work, 'app-server.js'));
  cpSync(join(APP, 'dist-runtime'), join(work, 'dist-runtime'), { recursive: true });
  cpSync(join(APP, 'migrations'), join(work, 'migrations'), { recursive: true });
  mkdirSync(join(work, 'node_modules'));
  // Next's server.js stand-in: counts the migration rows it can see the moment it is loaded, then stays up.
  writeFileSync(join(work, 'server.js'), `
    const { Client } = require(${JSON.stringify(join(APP, '../../node_modules/pg'))});
    console.log('SERVER_LOADED');
    (async () => {
      const c = new Client({ connectionString: process.env.SUVEREN_DB_URL });
      await c.connect();
      let n = 'no-table';
      try { n = (await c.query('select count(*)::int as n from schema_migrations')).rows[0].n; } catch {}
      await c.end();
      console.log('SERVER_SAW migrations=' + n);
      setInterval(() => {}, 1000);
    })();
  `);
});
afterAll(() => rmSync(work, { recursive: true, force: true }));

interface Run { code: number | null; out: string; killed: boolean }

/** Runs start.js; resolves when it exits, or `until` appears in the output (then kills it). */
function runStart(env: Record<string, string>, until?: RegExp, timeoutMs = 20_000): Promise<Run> {
  return new Promise((res) => {
    const child: ChildProcess = spawn('node', ['start.js'], {
      cwd: work,
      env: { PATH: process.env.PATH!, HOME: process.env.HOME!, ...env } as unknown as NodeJS.ProcessEnv,
    });
    let out = '';
    let killed = false;
    const finish = (code: number | null) => { clearTimeout(timer); res({ code, out, killed }); };
    const onData = (d: Buffer) => {
      out += d.toString();
      if (until && until.test(out) && !killed) { killed = true; child.kill('SIGTERM'); }
    };
    child.stdout!.on('data', onData);
    child.stderr!.on('data', onData);
    child.on('exit', (code) => finish(code));
    const timer = setTimeout(() => { killed = true; child.kill('SIGKILL'); }, timeoutMs);
  });
}

describe('start.js, one company (the default)', () => {
  let url: string;
  beforeAll(async () => { url = await createThrowawayDb('suveren_as_start'); });
  afterAll(async () => { await dropThrowawayDb(url); });

  const base = () => ({ SUVEREN_DB_URL: url });

  it('applies every migration before the server is loaded, then starts the scheduler', async () => {
    const n = expectedMigrationFiles().length;
    const r = await runStart(base(), /SERVER_SAW/);
    expect(r.out).toMatch(new RegExp(`\\[suveren\\] applied ${n} migrations: 001_initial\\.sql, `));
    expect(r.out).toContain(`SERVER_SAW migrations=${n}`);
    expect(r.out.indexOf('[suveren] applied')).toBeLessThan(r.out.indexOf('SERVER_LOADED'));
    expect(r.out.indexOf('SERVER_LOADED')).toBeLessThan(r.out.indexOf('[scheduler] started'));
    expect(r.out).toContain('[scheduler] started: housekeeping every 60 s');
    const rows = await queryDb<{ n: number }>(url, 'select count(*)::int as n from schema_migrations');
    expect(rows[0].n).toBe(n);
  });

  it('a second start finds the database current and says so', async () => {
    const n = expectedMigrationFiles().length;
    const r = await runStart(base(), /SERVER_SAW/);
    expect(r.out).toContain(`[suveren] database is current (${n} migrations)`);
  });

  it('a migration this image does not know: exit 1, one clear line, the server never loaded, nothing applied', async () => {
    const guarded = await createThrowawayDb('suveren_as_start_guard');
    try {
      await queryDb(guarded, 'create table schema_migrations (version text primary key, applied_at timestamptz not null default now())');
      await queryDb(guarded, `insert into schema_migrations (version) values ('9999_from_a_newer_image.sql')`);
      const r = await runStart({ ...base(), SUVEREN_DB_URL: guarded });
      expect(r.code).toBe(1);
      expect(r.killed).toBe(false);
      expect(r.out).not.toContain('SERVER_LOADED');
      const lines = r.out.trim().split('\n');
      expect(lines).toHaveLength(1);
      expect(lines[0]).toMatch(/^\[suveren\] Refusing to start: the database holds 1 migration this image does not know \(9999_from_a_newer_image\.sql\)\. This image is older than the database/);
      const rows = await queryDb<{ version: string }>(guarded, 'select version from schema_migrations');
      expect(rows.map((x) => x.version)).toEqual(['9999_from_a_newer_image.sql']);
    } finally {
      await dropThrowawayDb(guarded);
    }
  });

  it('SUVEREN_DB_URL_FILE is read before anything else; both the value and the file is refused', async () => {
    const f = join(work, 'db_url');
    writeFileSync(f, url + '\n');
    const n = expectedMigrationFiles().length;
    const r = await runStart({ SUVEREN_DB_URL_FILE: f }, /SERVER_SAW/);
    expect(r.out).toContain(`[suveren] database is current (${n} migrations)`);
    const both = await runStart({ ...base(), SUVEREN_DB_URL_FILE: f });
    expect(both.code).toBe(1);
    expect(both.out.trim()).toBe('[suveren] Set only one of SUVEREN_DB_URL and SUVEREN_DB_URL_FILE, not both.');
  });

  it('phone app without the suveren-as-url tag: exit 1, one clear line, the server never loaded', async () => {
    const dir = join(work, 'app-no-tag');
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, 'index.html'), '<!doctype html><html><head></head><body></body></html>');
    const r = await runStart({ ...base(), SUVEREN_PUBLIC_URL: 'https://as.firma.test', SUVEREN_APP_ORIGIN: 'https://approve.firma.test', SUVEREN_APP_DIR: dir });
    expect(r.code).toBe(1);
    expect(r.killed).toBe(false);
    expect(r.out).not.toContain('SERVER_LOADED');
    const lines = r.out.trim().split('\n');
    expect(lines.filter((l) => l.includes('phone app not served'))).toHaveLength(1);
    expect(lines.at(-1)).toMatch(/^\[suveren\] phone app not served: this build has no suveren-as-url tag/);
  });

  it('phone app with the tag: served, and the server loads', async () => {
    const dir = join(work, 'app-tag');
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, 'index.html'), '<!doctype html><html><head><meta name="suveren-as-url" content="" /></head><body></body></html>');
    const r = await runStart({ ...base(), SUVEREN_PUBLIC_URL: 'https://as.firma.test', SUVEREN_APP_ORIGIN: 'https://approve.firma.test', SUVEREN_APP_DIR: dir, SUVEREN_APP_PORT: '38931' }, /SERVER_SAW/);
    expect(r.out).toContain('[suveren] phone app served on port 38931');
    expect(r.out).toContain('SERVER_LOADED');
  });

  it('a wrong configuration is refused before the database is touched', async () => {
    const untouched = await createThrowawayDb('suveren_as_start_cfg');
    try {
      const r = await runStart({ NODE_ENV: 'production', SUVEREN_DB_URL: untouched, SUVEREN_DB_TLS: 'off', SUVEREN_ALLOW_EPHEMERAL: '1' });
      expect(r.code).toBe(1);
      expect(r.out).not.toContain('SERVER_LOADED');
      for (const v of ['SUVEREN_PUBLIC_URL', 'SUVEREN_ISSUER_NAME', 'SUVEREN_TRUSTED_PROXY']) expect(r.out).toContain(v);
      // SUVEREN_ALLOW_EPHEMERAL=1 is set above: in production it does not stand in for a signing key.
      expect(r.out).toContain('No signing key: set SP_PRIVATE_KEY or SUVEREN_SIGNING_KEY_FILE');
      const tables = await queryDb(untouched, `select 1 from information_schema.tables where table_schema = 'public'`);
      expect(tables).toEqual([]);
    } finally {
      await dropThrowawayDb(untouched);
    }
  });
});

describe('start.js, several companies (SUVEREN_MULTI_COMPANY=on)', () => {
  it('runs the same start-up: migrations before the server, then the scheduler', async () => {
    const db = await createThrowawayDb('suveren_as_start_multi');
    try {
      const n = expectedMigrationFiles().length;
      const r = await runStart({ SUVEREN_MULTI_COMPANY: 'on', SUVEREN_DB_URL: db }, /SERVER_SAW/);
      expect(r.out).toContain(`SERVER_SAW migrations=${n}`);
      expect(r.out.indexOf('SERVER_LOADED')).toBeLessThan(r.out.indexOf('[scheduler] started'));
    } finally {
      await dropThrowawayDb(db);
    }
  });
});

describe('start.js, the company-mode fail-safe', () => {
  let db: string;
  beforeAll(async () => {
    db = await createThrowawayDb('suveren_as_start_personal');
    // A database a multi-company server made: migrated, with one Personal workspace.
    const r = await runStart({ SUVEREN_MULTI_COMPANY: 'on', SUVEREN_DB_URL: db }, /SERVER_SAW/);
    expect(r.out).toContain('SERVER_SAW');
    await queryDb(db, `insert into groups (id, name, created_by, invite_code, invite_expires_at, created_at, is_personal, owner_user_id, allow_lazy_enable)
      values ('g-personal', 'Personal', 'u1', 'abc12345', null, 1, true, 'u1', false)`);
  });
  afterAll(async () => { await dropThrowawayDb(db); });

  it('one company (nothing set) on a database with Personal workspaces: exit 1, one clear line, the server never loaded', async () => {
    const before = await queryDb<{ n: number }>(db, 'select count(*)::int as n from schema_migrations');
    const r = await runStart({ SUVEREN_DB_URL: db });
    expect(r.code).toBe(1);
    expect(r.out).not.toContain('SERVER_LOADED');
    expect(r.out.trim()).toBe('[AS] Refusing to start: this database holds 1 Personal workspace, which only a server with several companies makes, but SUVEREN_MULTI_COMPANY is off (the default is one company). If this server hosts several companies, set SUVEREN_MULTI_COMPANY=on. Nothing was changed.');
    const after = await queryDb<{ n: number }>(db, 'select count(*)::int as n from schema_migrations');
    expect(after).toEqual(before);
  });

  it('SUVEREN_MULTI_COMPANY=on (or the deprecated SUVEREN_EDITION=master) on the same database starts', async () => {
    expect((await runStart({ SUVEREN_MULTI_COMPANY: 'on', SUVEREN_DB_URL: db }, /SERVER_SAW/)).out).toContain('SERVER_LOADED');
    const alias = await runStart({ SUVEREN_EDITION: 'master', SUVEREN_DB_URL: db }, /SERVER_SAW/);
    expect(alias.out).toContain('SERVER_LOADED');
    expect(alias.out).toContain('SUVEREN_EDITION is deprecated');
  });

  it('the deprecated SUVEREN_EDITION=self-hosted is one company: refused the same way, with the deprecation line', async () => {
    const r = await runStart({ SUVEREN_EDITION: 'self-hosted', SUVEREN_DB_URL: db });
    expect(r.code).toBe(1);
    expect(r.out).toContain('SUVEREN_EDITION is deprecated');
    expect(r.out).toContain('Personal workspace');
  });
});
