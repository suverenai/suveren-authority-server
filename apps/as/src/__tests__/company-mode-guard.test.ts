/**
 * The fail-safe for the one-company default, on the path a Vercel deployment and `next start` take: instrumentation
 * register() at start. A one-company server (nothing set) on a database with Personal workspaces exits like a
 * configuration error; with SUVEREN_MULTI_COMPANY=on (suveren.ai's setting) it starts; a fresh database starts in
 * both modes. Real Postgres, a database of its own. (start.js, the image's path: selfhost-start.test.ts.)
 */
import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from 'vitest';
import { createThrowawayDb, dropThrowawayDb, queryDb } from './helpers/throwaway-db';

let url: string;
beforeAll(async () => {
  url = await createThrowawayDb('suveren_as_mode_guard');
  vi.stubEnv('SUVEREN_DB_URL', url);
  vi.resetModules();
  const { runMigrations, closeDb } = await import('../lib/db');
  await runMigrations();
  await closeDb();
  vi.unstubAllEnvs();
});
afterAll(async () => { await dropThrowawayDb(url); });
afterEach(async () => {
  const { closeDb } = await import('../lib/db');
  await closeDb();
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

async function register(env: Record<string, string>): Promise<{ exited: number | null; errors: string[] }> {
  vi.resetModules();
  vi.stubEnv('NEXT_RUNTIME', 'nodejs');
  vi.stubEnv('NODE_ENV', 'test');
  vi.stubEnv('SUVEREN_DB_URL', url);
  for (const [k, v] of Object.entries(env)) vi.stubEnv(k, v);
  let exited: number | null = null;
  vi.spyOn(process, 'exit').mockImplementation(((code?: number) => { exited = code ?? 0; return undefined as never; }) as typeof process.exit);
  const errors: string[] = [];
  vi.spyOn(console, 'error').mockImplementation((m: unknown) => { errors.push(String(m)); });
  const { register: run } = await import('../instrumentation');
  await run();
  return { exited, errors };
}

describe('instrumentation register(): the company mode against the data', () => {
  it.each([['one company (nothing set)', { SUVEREN_EDITION: '' }], ['several companies', { SUVEREN_EDITION: '', SUVEREN_MULTI_COMPANY: 'on' }]])(
    'a fresh database starts: %s', async (_name, env) => {
      expect((await register(env)).exited).toBeNull();
    });

  describe('a database with a Personal workspace', () => {
    beforeAll(async () => {
      await queryDb(url, `insert into groups (id, name, created_by, invite_code, invite_expires_at, created_at, is_personal, owner_user_id, allow_lazy_enable)
        values ('g-personal-guard', 'Personal', 'u1', 'guard123', null, 1, true, 'u1', false)`);
    });

    it('one company (nothing set): exits 1 with one clear message', async () => {
      const r = await register({ SUVEREN_EDITION: '' });
      expect(r.exited).toBe(1);
      expect(r.errors).toEqual([expect.stringMatching(/^\[AS\] Refusing to start: this database holds 1 Personal workspace, .*set SUVEREN_MULTI_COMPANY=on/)]);
    });

    it('SUVEREN_MULTI_COMPANY=off: the same', async () => {
      expect((await register({ SUVEREN_EDITION: '', SUVEREN_MULTI_COMPANY: 'off' })).exited).toBe(1);
    });

    it('SUVEREN_MULTI_COMPANY=on starts; so does the deprecated SUVEREN_EDITION=master', async () => {
      expect((await register({ SUVEREN_EDITION: '', SUVEREN_MULTI_COMPANY: 'on' })).exited).toBeNull();
      expect((await register({ SUVEREN_EDITION: 'master' })).exited).toBeNull();
    });

    it('a database that cannot be reached is logged, not a refusal (an outage, not a missing setting)', async () => {
      const r = await register({ SUVEREN_EDITION: '', SUVEREN_DB_URL: 'postgres://nobody:x@127.0.0.1:1/none' });
      expect(r.exited).toBeNull();
      expect(r.errors.some((e) => e.startsWith('[AS] Could not check the company mode'))).toBe(true);
    });
  });
});

describe('the same checks as a Vercel build step (selfhost/settings-check.ts)', () => {
  const base = { NODE_ENV: 'production', NEXT_PHASE: '', SUVEREN_EDITION: '', SP_PRIVATE_KEY: 'aa'.repeat(32), SUVEREN_SIGNING_KEY_FILE: '',
    SUVEREN_ISSUER_NAME: 'suveren.ai', NEXT_PUBLIC_SITE_URL: 'https://www.suveren.ai', SUVEREN_PUBLIC_URL: '', SUVEREN_TRUSTED_PROXY: 'vercel',
    SUVEREN_PROFILE_SOURCE: '', HAP_PROFILE_SOURCES: '', EMAIL_TRANSPORT: '', SUVEREN_SEED_DEV_USERS: '', SUVEREN_VAPID_PRIVATE_KEY: '' };
  async function check(vercelEnv: string, env: Record<string, string>) {
    vi.resetModules();
    for (const [k, v] of Object.entries({ ...base, SUVEREN_DB_URL: url, ...env })) vi.stubEnv(k, v);
    const { checkSettingsAtBuild } = await import('../selfhost/settings-check');
    return checkSettingsAtBuild(vercelEnv);
  }

  for (const vercelEnv of ['production', 'preview']) {
    it(`${vercelEnv}: a missing setting stops the build with the start-up message`, async () => {
      const r = await check(vercelEnv, { SUVEREN_MULTI_COMPANY: 'on', SUVEREN_ISSUER_NAME: '' });
      expect(r.ok).toBe(false);
      expect(r.lines[0]).toMatch(/Set SUVEREN_ISSUER_NAME/);
    });
  }

  it('production: no SUVEREN_DB_URL stops the build', async () => {
    const r = await check('production', { SUVEREN_MULTI_COMPANY: 'on', SUVEREN_DB_URL: '' });
    expect(r.ok).toBe(false);
    expect(r.lines[0]).toMatch(/No durable store: set SUVEREN_DB_URL/);
  });

  it('preview: no SUVEREN_DB_URL builds, and one line says the database checks are left out', async () => {
    const r = await check('preview', { SUVEREN_MULTI_COMPANY: 'on', SUVEREN_DB_URL: '' });
    expect(r.ok).toBe(true);
    expect(r.lines).toEqual([expect.stringMatching(/^\[AS\] Not a production build \(VERCEL_ENV=preview\): settings checked without the database/)]);
  });

  it('production: one company on this database (it holds a Personal workspace) stops the build; several companies pass', async () => {
    const off = await check('production', { SUVEREN_MULTI_COMPANY: '' });
    expect(off.ok).toBe(false);
    expect(off.lines[0]).toMatch(/Refusing to start: this database holds 1 Personal workspace/);
    expect((await check('production', { SUVEREN_MULTI_COMPANY: 'on' })).ok).toBe(true);
  });

  it('preview: the company-mode check does not run (no database of its own), even with a database setting', async () => {
    expect((await check('preview', { SUVEREN_MULTI_COMPANY: '' })).ok).toBe(true);
  });

  it('production: an unreachable database is reported, not counted', async () => {
    const r = await check('production', { SUVEREN_MULTI_COMPANY: '', SUVEREN_DB_URL: 'postgres://nobody:x@127.0.0.1:1/none' });
    expect(r.ok).toBe(true);
    expect(r.lines[0]).toMatch(/could not reach the database/);
  });
});
