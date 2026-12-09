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

  it('outside production: unchanged, a missing folder is empty', async () => {
    vi.stubEnv('NODE_ENV', 'test');
    const { applyMigrations } = await load();
    await expect(applyMigrations({} as never)).resolves.toBeUndefined();
  });
});
