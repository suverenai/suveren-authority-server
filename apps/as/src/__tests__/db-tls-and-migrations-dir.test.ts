/**
 * db.ts — SUVEREN_DB_TLS / SUVEREN_DB_CA_FILE and the missing-migrations
 * guard. Pure config logic: builds pool configs and never connects.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import fs from 'fs';
import os from 'os';
import path from 'path';

const REMOTE = 'postgres://u:p@db.internal:5432/x?sslmode=require';
const LOCAL = 'postgres://u:p@localhost:5432/x';

async function load() {
  vi.resetModules();
  return import('../lib/db');
}

describe('buildPoolConfig — TLS setting', () => {
  beforeEach(() => {
    vi.stubEnv('SUVEREN_DB_TLS', '');
    vi.stubEnv('SUVEREN_DB_CA_FILE', '');
  });
  afterEach(() => vi.unstubAllEnvs());

  it('default: remote host verifies, local host has no TLS (unchanged)', async () => {
    const { buildPoolConfig } = await load();
    expect(buildPoolConfig(REMOTE).ssl).toEqual({ rejectUnauthorized: true });
    expect(buildPoolConfig(LOCAL).ssl).toBeUndefined();
    expect(buildPoolConfig(REMOTE).connectionString).not.toContain('sslmode');
  });

  it('explicit verify equals the default', async () => {
    vi.stubEnv('SUVEREN_DB_TLS', 'verify');
    const { buildPoolConfig } = await load();
    expect(buildPoolConfig(REMOTE).ssl).toEqual({ rejectUnauthorized: true });
  });

  it('off: no TLS even for a remote host name', async () => {
    vi.stubEnv('SUVEREN_DB_TLS', 'off');
    const { buildPoolConfig } = await load();
    expect(buildPoolConfig(REMOTE).ssl).toBeUndefined();
  });

  it('unknown value is an error', async () => {
    vi.stubEnv('SUVEREN_DB_TLS', 'require');
    const { buildPoolConfig, validateDbTlsSettings } = await load();
    expect(() => buildPoolConfig(REMOTE)).toThrow(/SUVEREN_DB_TLS must be "verify" or "off"/);
    expect(() => validateDbTlsSettings()).toThrow(/SUVEREN_DB_TLS/);
  });

  it('CA file: verifies against that CA', async () => {
    const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ca-')), 'ca.pem');
    fs.writeFileSync(f, '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n');
    vi.stubEnv('SUVEREN_DB_CA_FILE', f);
    const { buildPoolConfig, validateDbTlsSettings } = await load();
    expect(() => validateDbTlsSettings()).not.toThrow();
    const ssl = buildPoolConfig(REMOTE).ssl as { rejectUnauthorized: boolean; ca: string };
    expect(ssl.rejectUnauthorized).toBe(true);
    expect(ssl.ca).toContain('BEGIN CERTIFICATE');
  });

  it.each([['an empty file', ''], ['a file without a certificate', 'not a certificate\n']])('CA file that is %s is a start-up error', async (_n, content) => {
    const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ca-')), 'ca.pem');
    fs.writeFileSync(f, content);
    vi.stubEnv('SUVEREN_DB_CA_FILE', f);
    const { buildPoolConfig, validateDbTlsSettings } = await load();
    expect(() => validateDbTlsSettings()).toThrow(/empty or holds no PEM certificate/);
    expect(() => buildPoolConfig(REMOTE)).toThrow(/empty or holds no PEM certificate/);
  });

  it('CA file that cannot be read is a start-up error', async () => {
    vi.stubEnv('SUVEREN_DB_CA_FILE', '/nonexistent/ca.pem');
    const { validateDbTlsSettings } = await load();
    expect(() => validateDbTlsSettings()).toThrow(/Could not read SUVEREN_DB_CA_FILE/);
  });

  it('CA file together with TLS off is an error', async () => {
    vi.stubEnv('SUVEREN_DB_TLS', 'off');
    vi.stubEnv('SUVEREN_DB_CA_FILE', '/x.pem');
    const { buildPoolConfig } = await load();
    expect(() => buildPoolConfig(REMOTE)).toThrow(/cannot be combined/);
  });

  it('validateConfig lists a bad SUVEREN_DB_TLS at start-up', async () => {
    vi.stubEnv('NODE_ENV', 'production');
    vi.stubEnv('NEXT_PHASE', '');
    vi.stubEnv('SP_PRIVATE_KEY', 'aa'.repeat(32));
    vi.stubEnv('SUVEREN_DB_URL', 'postgres://u:p@db:5432/x');
    vi.stubEnv('SUVEREN_DB_TLS', 'maybe');
    vi.resetModules();
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).toThrow(/SUVEREN_DB_TLS must be/);
  });
});

describe('buildPoolConfig — TLS parameters in the URL', () => {
  const MANY = 'postgres://u:p@db.internal:5432/x?sslmode=require&ssl=false&sslrootcert=%2Ftmp%2Fx.pem&sslcert=c&sslkey=k&sslnegotiation=direct&channel_binding=require&application_name=a';
  afterEach(() => vi.unstubAllEnvs());

  it('self-hosted: every TLS parameter is removed (they would override the ssl object); other parameters stay', async () => {
    vi.stubEnv('SUVEREN_EDITION', 'self-hosted');
    const { buildPoolConfig } = await load();
    const c = buildPoolConfig(MANY);
    const q = new URL(c.connectionString!).searchParams;
    for (const k of ['sslmode', 'ssl', 'sslrootcert', 'sslcert', 'sslkey', 'sslnegotiation']) expect(q.has(k)).toBe(false);
    expect(q.get('channel_binding')).toBe('require');
    expect(q.get('application_name')).toBe('a');
    expect(c.ssl).toEqual({ rejectUnauthorized: true });
  });

  it('master twin: every TLS parameter is removed too (now the same rule for every server)', async () => {
    vi.stubEnv('SUVEREN_EDITION', 'master');
    const { buildPoolConfig } = await load();
    const q = new URL(buildPoolConfig(MANY).connectionString!).searchParams;
    for (const k of ['sslmode', 'ssl', 'sslrootcert', 'sslcert', 'sslkey', 'sslnegotiation']) expect(q.has(k)).toBe(false);
    expect(q.get('channel_binding')).toBe('require');
  });

  it('hosted twin: a typical Neon URL comes out as before (sslmode gone, channel_binding kept, verified TLS)', async () => {
    vi.stubEnv('SUVEREN_EDITION', 'master');
    vi.stubEnv('SUVEREN_DB_TLS', '');
    vi.stubEnv('SUVEREN_DB_CA_FILE', '');
    const { buildPoolConfig } = await load();
    const c = buildPoolConfig('postgresql://u:p@ep-x-pooler.eu-central-1.aws.neon.tech/neondb?sslmode=require&channel_binding=require');
    expect(c.connectionString).toBe('postgresql://u:p@ep-x-pooler.eu-central-1.aws.neon.tech/neondb?channel_binding=require');
    expect(c.ssl).toStrictEqual({ rejectUnauthorized: true });
  });
});

describe('buildPoolConfig — self-hosted: verify always means TLS (except loopback / socket)', () => {
  beforeEach(() => {
    vi.stubEnv('SUVEREN_DB_TLS', '');
    vi.stubEnv('SUVEREN_DB_CA_FILE', '');
  });
  afterEach(() => vi.unstubAllEnvs());

  it.each(['', 'verify'])('self-hosted, SUVEREN_DB_TLS=%j, no CA file: host.docker.internal and other names get verified TLS (system CA roots)', async (tls) => {
    vi.stubEnv('SUVEREN_EDITION', 'self-hosted');
    vi.stubEnv('SUVEREN_DB_TLS', tls);
    const { buildPoolConfig } = await load();
    expect(buildPoolConfig('postgres://u:p@host.docker.internal:5432/x').ssl).toEqual({ rejectUnauthorized: true });
    expect(buildPoolConfig('postgres://u:p@db.company.example:5432/x').ssl).toEqual({ rejectUnauthorized: true });
  });

  it.each([
    'postgres://u:p@localhost:5432/x',
    'postgres://u:p@127.0.0.1:5432/x',
    'postgres://u:p@[::1]:5432/x',
    'postgres://u@%2Fvar%2Frun%2Fpostgresql/x',
    'postgres:///x?host=/var/run/postgresql',
  ])('self-hosted: %s (loopback or Unix socket) still runs without TLS', async (u) => {
    vi.stubEnv('SUVEREN_EDITION', 'self-hosted');
    const { buildPoolConfig } = await load();
    expect(buildPoolConfig(u).ssl).toBeUndefined();
  });

  it('self-hosted with off: still no TLS for host.docker.internal (the operator chose it)', async () => {
    vi.stubEnv('SUVEREN_EDITION', 'self-hosted');
    vi.stubEnv('SUVEREN_DB_TLS', 'off');
    const { buildPoolConfig } = await load();
    expect(buildPoolConfig('postgres://u:p@host.docker.internal:5432/x').ssl).toBeUndefined();
  });

  it('master twin: localhost runs without TLS, host.docker.internal now gets verified TLS like any name (the same rule for every server)', async () => {
    vi.stubEnv('SUVEREN_EDITION', 'master');
    const { buildPoolConfig } = await load();
    expect(buildPoolConfig('postgres://u:p@host.docker.internal:5432/x').ssl).toStrictEqual({ rejectUnauthorized: true });
    expect(buildPoolConfig(LOCAL).ssl).toBeUndefined();
    expect(buildPoolConfig('postgres://u:p@127.0.0.1:55432/x').ssl).toBeUndefined();
    expect(buildPoolConfig(REMOTE).ssl).toStrictEqual({ rejectUnauthorized: true });
  });
});

describe('buildPoolConfig — a database reached by IP address', () => {
  beforeEach(() => {
    vi.stubEnv('SUVEREN_DB_TLS', '');
    vi.stubEnv('SUVEREN_DB_CA_FILE', '');
  });
  afterEach(() => vi.unstubAllEnvs());

  it.each(['self-hosted', 'master'])('edition %j: the certificate is checked against the IP (not "localhost")', async (edition) => {
    vi.stubEnv('SUVEREN_EDITION', edition);
    const { buildPoolConfig } = await load();
    expect(buildPoolConfig('postgres://u:p@10.0.0.5:5432/x').ssl).toStrictEqual({ rejectUnauthorized: true, host: '10.0.0.5' });
    expect(buildPoolConfig('postgres://u:p@[fd00::5]:5432/x').ssl).toStrictEqual({ rejectUnauthorized: true, host: 'fd00::5' });
  });

  it('with a CA file: verified against that CA and checked against the IP', async () => {
    const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ca-')), 'ca.pem');
    fs.writeFileSync(f, '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n');
    vi.stubEnv('SUVEREN_EDITION', 'self-hosted');
    vi.stubEnv('SUVEREN_DB_CA_FILE', f);
    const { buildPoolConfig } = await load();
    const ssl = buildPoolConfig('postgres://u:p@172.17.0.1:5432/x').ssl as Record<string, unknown>;
    expect(ssl.host).toBe('172.17.0.1');
    expect(ssl.rejectUnauthorized).toBe(true);
    expect(ssl.ca).toContain('BEGIN CERTIFICATE');
  });

  it('a host NAME gets no `host` field: the ssl object is unchanged (pg sends the name as servername itself)', async () => {
    vi.stubEnv('SUVEREN_EDITION', 'self-hosted');
    const { buildPoolConfig } = await load();
    expect(buildPoolConfig('postgres://u:p@172-17-0-1.sslip.io:5432/x').ssl).toStrictEqual({ rejectUnauthorized: true });
  });
});

describe('applyMigrations — missing migrations folder', () => {
  let cwd: string;
  beforeEach(() => {
    cwd = process.cwd();
    process.chdir(fs.mkdtempSync(path.join(os.tmpdir(), 'nomig-')));
  });
  afterEach(() => {
    process.chdir(cwd);
    vi.unstubAllEnvs();
  });

  it('production: refuses (never connects, so no database is needed)', async () => {
    vi.stubEnv('NODE_ENV', 'production');
    vi.stubEnv('VERCEL', '');
    const { applyMigrations } = await load();
    await expect(applyMigrations({} as never)).rejects.toThrow(/No migration files found/);
  });

  it('production with an empty folder: refuses', async () => {
    fs.mkdirSync('migrations');
    vi.stubEnv('NODE_ENV', 'production');
    vi.stubEnv('VERCEL', '');
    const { applyMigrations } = await load();
    await expect(applyMigrations({} as never)).rejects.toThrow(/No migration files found/);
  });

  it('hosted (NODE_ENV=production + VERCEL=1) with no folder: resolves as before, no refusal', async () => {
    vi.stubEnv('NODE_ENV', 'production');
    vi.stubEnv('VERCEL', '1');
    const { applyMigrations } = await load();
    await expect(applyMigrations({} as never)).resolves.toBeUndefined();
  });

  it('outside production: unchanged, a missing folder is empty', async () => {
    vi.stubEnv('NODE_ENV', 'test');
    const { applyMigrations } = await load();
    await expect(applyMigrations({} as never)).resolves.toBeUndefined();
  });
});
