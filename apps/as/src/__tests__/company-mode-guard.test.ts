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
