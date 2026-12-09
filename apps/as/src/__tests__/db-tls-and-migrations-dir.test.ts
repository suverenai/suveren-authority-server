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

  it('hosted twin: only sslmode is removed, exactly as before', async () => {
    vi.stubEnv('SUVEREN_EDITION', '');
    const { buildPoolConfig } = await load();
    const q = new URL(buildPoolConfig(MANY).connectionString!).searchParams;
    expect(q.has('sslmode')).toBe(false);
    for (const k of ['ssl', 'sslrootcert', 'sslcert', 'sslkey', 'sslnegotiation']) expect(q.has(k)).toBe(true);
  });

  it('hosted twin: a typical Neon URL comes out as before (sslmode gone, channel_binding kept, verified TLS)', async () => {
    vi.stubEnv('SUVEREN_EDITION', '');
    vi.stubEnv('SUVEREN_DB_TLS', '');
    vi.stubEnv('SUVEREN_DB_CA_FILE', '');
    const { buildPoolConfig } = await load();
    const c = buildPoolConfig('postgresql://u:p@ep-x-pooler.eu-central-1.aws.neon.tech/neondb?sslmode=require&channel_binding=require');
    expect(c.connectionString).toBe('postgresql://u:p@ep-x-pooler.eu-central-1.aws.neon.tech/neondb?channel_binding=require');
    expect(c.ssl).toEqual({ rejectUnauthorized: true });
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
