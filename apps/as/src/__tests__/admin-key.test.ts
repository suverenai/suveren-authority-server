/**
 * An administrator's API key after the passkey (lib/admin-key.ts): `suveren-as rotate-admin-key` and
 * `suveren-as admin-key-status` (what install.sh asks before it removes the kit's key file). Both editions, twin tests.
 *
 * Real Postgres (a database of its own per edition), the real `suveren-as` command and the real sign-in route.
 */
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { createThrowawayDb, dropThrowawayDb, queryDb } from './helpers/throwaway-db';

function capture(stdin?: string) {
  const out: string[] = [];
  const err: string[] = [];
  return { io: { out: (l: string) => out.push(l), err: (l: string) => err.push(l), ...(stdin !== undefined ? { stdin: async () => stdin } : {}) }, out, err };
}

const saved = { ...process.env };
function restoreEnv() {
  for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k];
  Object.assign(process.env, saved);
}

async function edition(selfHosted: boolean, url: string) {
  vi.resetModules();
  const db0 = await import('../lib/db');
  await db0.closeDb();
  restoreEnv();
  process.env.SUVEREN_DB_URL = url;
  process.env.SUVEREN_DEVICE_KEYS = 'on';
  process.env.EMAIL_TRANSPORT = 'none';
  if (selfHosted) {
    process.env.SUVEREN_EDITION = 'self-hosted';
    process.env.SUVEREN_ISSUER_NAME = 'Acme GmbH';
  } else {
    process.env.SUVEREN_EDITION = 'master'; // the suite default (src/test/hosted-defaults.ts)
    delete process.env.SUVEREN_ISSUER_NAME;
  }
  delete process.env.ADMIN_USER_IDS;
  const cli = await import('../selfhost/cli');
  expect(await cli.runCli(['migrate'], capture().io)).toBe(0);
  return {
    cli,
    db: await import('../lib/db'),
    session: await import('../lib/session'),
    users: await import('../lib/users'),
    admins: await import('../lib/server-admins'),
    sessionRoute: await import('../app/api/auth/session/route'),
  };
}
type Edition = Awaited<ReturnType<typeof edition>>;

const signIn = (m: Edition, apiKey: string) =>
  m.sessionRoute.POST(new NextRequest('http://localhost/api/auth/session', { method: 'POST', headers: { 'x-api-key': apiKey } }));

for (const selfHosted of [true, false]) {
  describe(`${selfHosted ? 'self-hosted' : 'hosted twin'}: an administrator's API key`, () => {
    let url: string;
    let m: Edition;
    let ops: { id: string; apiKey: string };
    let member: { id: string; apiKey: string };

    beforeAll(async () => {
      url = await createThrowawayDb(selfHosted ? 'adminkey_sh' : 'adminkey_ho');
      m = await edition(selfHosted, url);
      if (selfHosted) {
        const c = capture();
        expect(await m.cli.runCli(['create-admin', '--email', 'ops@acme.example'], c.io)).toBe(0);
        ops = {
          id: c.out.find((l) => l.startsWith('  User id:'))!.split(/\s+/).pop()!,
          apiKey: c.out.find((l) => l.startsWith('  API key:'))!.split(/\s+/).pop()!,
        };
      } else {
        const { user } = await m.users.registerUser('ops', 'ops@acme.example');
        ops = { id: user.id, apiKey: await m.users.generateApiKey(user.id) };
        process.env.ADMIN_USER_IDS = ops.id;
      }
      const { user } = await m.users.registerUser('Mia', 'mia@acme.example');
      member = { id: user.id, apiKey: await m.users.generateApiKey(user.id) };
    }, 60_000);
    afterAll(async () => {
      await m.db.closeDb();
      restoreEnv();
      await dropThrowawayDb(url);
    });

    it('admin-key-status: one line about the key\'s account, never the key', async () => {
      const ask = async (stdin: string) => {
        const c = capture(stdin);
        const code = await m.cli.runCli(['admin-key-status'], c.io);
        return { code, out: c.out, err: c.err };
      };
      expect(await ask(`${ops.apiKey}\n`)).toEqual({ code: 0, out: ['passkey: no'], err: [] });
      expect(await ask('not-a-key')).toEqual({ code: 0, out: ['key: unknown'], err: [] });
      expect(await ask('  \n')).toEqual({ code: 2, out: [], err: ['Usage: suveren-as admin-key-status < <key file>'] });
      // A phone passkey (kind 'app') is no sign-in passkey; a dashboard or administrator passkey is.
      await queryDb(url, `insert into passkeys (credential_id, user_id, kind, origin, public_key, registered_by_key_id, created_at) values ('c-app', $1, 'app', 'x', 'x', 'k', 1)`, [ops.id]);
      expect((await ask(ops.apiKey)).out).toEqual(['passkey: no']);
      await queryDb(url, `insert into passkeys (credential_id, user_id, kind, origin, public_key, registered_by_key_id, created_at) values ('c-admin', $1, 'admin', 'x', 'x', null, 1)`, [ops.id]);
      const yes = await ask(ops.apiKey);
      expect(yes.out).toEqual(['passkey: yes']);
      expect(JSON.stringify(yes)).not.toContain(ops.apiKey);
    });

    it('rotate-admin-key: a new key printed once; the old key and every sign-in it made end at once; passkey sign-ins stay; logged', async () => {
      const keyBrowser = await m.session.createSession(ops.id, 'browser', 'apikey');
      const unknownOrigin = await m.session.createSession(ops.id, 'browser', 'apikey');
      await queryDb(url, 'update sessions set opened_by = null where token = $1', [unknownOrigin]);
      const gateway = (await m.session.createGatewaySession(ops.id)).token;
      const passkey = await m.session.createSession(ops.id, 'browser', 'passkey');
      expect((await signIn(m, ops.apiKey)).status).toBe(200); // one more key-opened browser session

      const c = capture();
      expect(await m.cli.runCli(['rotate-admin-key', '--email', 'OPS@acme.example'], c.io), c.err.join('\n')).toBe(0);
      expect(c.out[0]).toBe('A new API key for ops@acme.example:');
      expect(c.out[1]).toMatch(/^ {2}API key: {2}[0-9a-f-]{36}$/);
      expect(c.out.slice(2)).toEqual([
        'The old key stopped working, and 4 sign-ins made with it ended. The new key is shown once and cannot be recovered; store it now.',
        'A gateway that keeps its local data locked with the old key cannot open that data any more. A computer connected with Connect is not affected.',
      ]);
      const newKey = c.out[1].split(/\s+/).pop()!;
      expect(newKey).not.toBe(ops.apiKey);

      expect((await signIn(m, ops.apiKey)).status).toBe(401);
      expect(await m.users.getUserByApiKey(ops.apiKey)).toBeUndefined();
      expect((await signIn(m, newKey)).status).toBe(200);
      for (const t of [keyBrowser, unknownOrigin, gateway]) expect(await m.session.validateSession(t)).toBeNull();
      expect(await m.session.validateSession(passkey)).toMatchObject({ userId: ops.id, openedBy: 'passkey' });
      if (selfHosted) {
        expect((await m.admins.recentAdminEvents())[0]).toMatchObject({ action: 'key-rotate', userEmail: 'ops@acme.example', byEmail: null });
      } else {
        expect(await queryDb(url, 'select count(*)::int n from server_admin_events')).toEqual([{ n: 0 }]);
      }
      // The new key is the one the status command knows now.
      const s = capture(newKey);
      expect(await m.cli.runCli(['admin-key-status'], s.io)).toBe(0);
      expect(s.out).toEqual(['passkey: yes']);
      ops.apiKey = newKey;
    });

    it('rotate-admin-key refuses a non-administrator, an unknown address and a bad call, and changes nothing', async () => {
      const before = await queryDb(url, 'select id, api_key_hash from users order by id');
      for (const [args, code, err] of [
        [['--email', 'mia@acme.example'], 1, 'mia@acme.example is not an administrator. Nothing changed.'],
        [['--email', 'nobody@acme.example'], 1, 'No account has the address nobody@acme.example.'],
        [[], 2, 'Usage: suveren-as rotate-admin-key --email <email>'],
        [['--email', 'not-an-address'], 2, 'Usage: suveren-as rotate-admin-key --email <email>'],
      ] as Array<[string[], number, string]>) {
        const c = capture();
        expect(await m.cli.runCli(['rotate-admin-key', ...args], c.io)).toBe(code);
        expect(c.err).toEqual([err]);
        expect(c.out).toEqual([]);
      }
      expect(await queryDb(url, 'select id, api_key_hash from users order by id')).toEqual(before);
      expect((await signIn(m, member.apiKey)).status).toBe(200);
    });

    it('with API key retirement on, a retired account gets no new key', async () => {
      process.env.SUVEREN_API_KEY_RETIRE = 'on';
      try {
        await queryDb(url, 'update users set api_key_retired_at = 1 where id = $1', [ops.id]);
        const before = await queryDb(url, 'select api_key_hash from users where id = $1', [ops.id]);
        const c = capture();
        expect(await m.cli.runCli(['rotate-admin-key', '--email', 'ops@acme.example'], c.io)).toBe(1);
        expect(c.err).toEqual(['ops@acme.example no longer signs in with an API key. Nothing changed.']);
        expect(await queryDb(url, 'select api_key_hash from users where id = $1', [ops.id])).toEqual(before);
      } finally {
        delete process.env.SUVEREN_API_KEY_RETIRE;
        await queryDb(url, 'update users set api_key_retired_at = null where id = $1', [ops.id]);
      }
    });
  });
}
