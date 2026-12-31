/**
 * Every older admin route that CHANGES something needs the administrator's passkey sign-in (owner decision 2026-12-11,
 * lib/admin-in-person.ts `adminChange`). The API key alone only READS admin data. Both editions, twin tests.
 *
 * Real Postgres (a database of its own per edition), the real `suveren-as` command, the real route handlers and a real
 * P-256 passkey (helpers/phone.ts) registered and signed in through the real routes; nothing mocked.
 *
 * - The API key header, a browser session opened with the API key, and an email-link session: every changing route
 *   answers 403 ADMIN_SIGNIN_REQUIRED (the email-link session its own refusal) and nothing changes.
 * - The GET routes (invites, waitlist) still answer the API key.
 * - A non-administrator gets the same answers as before.
 * - Another site is refused (403 CROSS_SITE), also with a passkey session.
 * - The administrator signed in with a passkey does every change.
 */
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { createThrowawayDb, dropThrowawayDb, queryDb } from './helpers/throwaway-db';
import { newPasskey, registration, assertion } from './helpers/phone';

const DASH = 'https://as.acme.example';
const DASH_RP = 'as.acme.example';
const IN_PERSON = 'Sign in to the admin dashboard with your passkey to do this.';

function capture() {
  const out: string[] = [];
  const err: string[] = [];
  return { io: { out: (l: string) => out.push(l), err: (l: string) => err.push(l) }, out, err };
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
  process.env.SUVEREN_DASHBOARD_ORIGIN = DASH;
  process.env.SUVEREN_APP_ORIGIN = 'https://approve.acme.example';
  process.env.EMAIL_TRANSPORT = 'none';
  // The profiles route reloads the profiles: from the image's own copy, never the network.
  process.env.SUVEREN_PROFILE_SOURCE = 'bundled';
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
    reg: await import('../lib/registration-store'),
    dash: await import('../lib/device-keys/dashboard-passkeys'),
    sessionRoute: await import('../app/api/auth/session/route'),
    optionsRoute: await import('../app/api/admin/passkey/options/route'),
    credentialRoute: await import('../app/api/admin/passkey/credential/route'),
    loginOptionsRoute: await import('../app/api/passkeys/login/options/route'),
    loginRoute: await import('../app/api/passkeys/login/route'),
    suspend: await import('../app/api/admin/users/[userId]/suspend/route'),
    activate: await import('../app/api/admin/users/[userId]/activate/route'),
    user: await import('../app/api/admin/users/[userId]/route'),
    verify: await import('../app/api/admin/users/[userId]/verify/route'),
    approve: await import('../app/api/admin/waitlist/[email]/approve/route'),
    reject: await import('../app/api/admin/waitlist/[email]/reject/route'),
    waitlistEntry: await import('../app/api/admin/waitlist/[email]/route'),
    waitlist: await import('../app/api/admin/waitlist/route'),
    invites: await import('../app/api/admin/invites/route'),
    pending: await import('../app/api/admin/pending/[email]/route'),
    profiles: await import('../app/api/admin/profiles/route'),
    backfill: await import('../app/api/admin/backfill-content-index/route'),
  };
}
type Edition = Awaited<ReturnType<typeof edition>>;

interface Auth { cookie?: string; apiKey?: string; origin?: string; sameOrigin?: boolean }
function req(method: string, path: string, auth: Auth = {}, body?: unknown) {
  const headers: Record<string, string> = { 'content-type': 'application/json' };
  if (auth.cookie) headers.cookie = `hap-session=${auth.cookie}`;
  if (auth.apiKey) headers['x-api-key'] = auth.apiKey;
  if (auth.origin) headers.origin = auth.origin;
  // What a browser sends with a fetch from the admin pages.
  if (auth.sameOrigin) headers['sec-fetch-site'] = 'same-origin';
  return new NextRequest(`http://localhost${path}`, { method, headers, body: method === 'GET' ? undefined : JSON.stringify(body ?? {}) });
}
const fakeIp = () => `10.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}`;
const answer = async (res: Response): Promise<[number, string | undefined, string | undefined]> => {
  const b = await res.clone().json().catch(() => ({}));
  return [res.status, b.code, b.error];
};

/** Every changing route of this check, against `t` (its accounts and addresses), called with `auth`. */
function changes(m: Edition, auth: Auth, t: Targets): Array<[string, () => Promise<Response>]> {
  const e = encodeURIComponent;
  return [
    ['suspend', () => m.suspend.POST(req('POST', `/api/admin/users/${t.suspendee}/suspend`, auth), { params: Promise.resolve({ userId: t.suspendee }) })],
    ['activate', () => m.activate.POST(req('POST', `/api/admin/users/${t.suspended}/activate`, auth), { params: Promise.resolve({ userId: t.suspended }) })],
    ['verify', () => m.verify.POST(req('POST', `/api/admin/users/${t.verifyee}/verify`, auth, { name: 'Vera Verified' }), { params: Promise.resolve({ userId: t.verifyee }) })],
    ['unverify', () => m.verify.DELETE(req('DELETE', `/api/admin/users/${t.verified}/verify`, auth), { params: Promise.resolve({ userId: t.verified }) })],
    ['delete user', () => m.user.DELETE(req('DELETE', `/api/admin/users/${t.deletee}`, auth), { params: Promise.resolve({ userId: t.deletee }) })],
    ['approve', () => m.approve.POST(req('POST', `/api/admin/waitlist/${e(t.approvee)}/approve`, auth), { params: Promise.resolve({ email: e(t.approvee) }) })],
    ['reject', () => m.reject.POST(req('POST', `/api/admin/waitlist/${e(t.rejectee)}/reject`, auth), { params: Promise.resolve({ email: e(t.rejectee) }) })],
    ['remove from waitlist', () => m.waitlistEntry.DELETE(req('DELETE', `/api/admin/waitlist/${e(t.removee)}`, auth), { params: Promise.resolve({ email: e(t.removee) }) })],
    ['make invite', () => m.invites.POST(req('POST', '/api/admin/invites', auth, { maxUses: 1 }))],
    ['clear pending', () => m.pending.DELETE(req('DELETE', `/api/admin/pending/${e(t.pendee)}`, auth), { params: Promise.resolve({ email: e(t.pendee) }) })],
    ['reload profiles', () => m.profiles.POST(req('POST', '/api/admin/profiles', auth))],
    ['backfill content index', () => m.backfill.POST(req('POST', '/api/admin/backfill-content-index', auth))],
  ];
}

interface Targets {
  suspendee: string; suspended: string; verifyee: string; verified: string; deletee: string;
  approvee: string; rejectee: string; removee: string; pendee: string;
}

/** Everything the routes could change, read from the database. */
async function snapshot(url: string, t: Targets) {
  return {
    users: await queryDb(url, `select id, status, identity from users where id = any($1) order by id`, [[t.suspendee, t.suspended, t.verifyee, t.verified, t.deletee]]),
    waitlist: await queryDb(url, `select email, status from waitlist_entries where email = any($1) order by email`, [[t.approvee, t.rejectee, t.removee]]),
    accounts: await queryDb(url, `select count(*)::int n from users where email = $1`, [t.approvee]),
    invites: await queryDb(url, 'select count(*)::int n from invite_codes'),
    pending: await queryDb(url, 'select count(*)::int n from pending_registrations where email = $1', [t.pendee]),
  };
}

for (const selfHosted of [true, false]) {
  const label = selfHosted ? 'self-hosted' : 'hosted twin';

  describe(`${label}: admin changes need the administrator's passkey sign-in; the API key only reads`, () => {
    let url: string;
    let m: Edition;
    let ops: { id: string; apiKey: string };
    let member: { id: string; apiKey: string };
    let t: Targets;
    let passkeyCookie: string;

    async function newAdmin(email: string) {
      if (selfHosted) {
        const c = capture();
        expect(await m.cli.runCli(['create-admin', '--email', email], c.io), c.err.join('\n')).toBe(0);
        const id = c.out.find((l) => l.startsWith('  User id:'))!.split(/\s+/).pop()!;
        const apiKey = c.out.find((l) => l.startsWith('  API key:'))!.split(/\s+/).pop()!;
        return { id, apiKey };
      }
      const { user } = await m.users.registerUser(email.split('@')[0], email);
      const apiKey = await m.users.generateApiKey(user.id);
      process.env.ADMIN_USER_IDS = [...(process.env.ADMIN_USER_IDS ?? '').split(',').filter(Boolean), user.id].join(',');
      return { id: user.id, apiKey };
    }
    const account = async (name: string) => (await m.users.registerUser(name, `${name.toLowerCase()}@acme.example`)).user.id;

    async function keySignIn(apiKey: string) {
      const res = await m.sessionRoute.POST(req('POST', '/api/auth/session', { apiKey }));
      expect(res.status).toBe(200);
      return res.headers.get('set-cookie')!.match(/hap-session=([^;]+)/)![1];
    }

    beforeAll(async () => {
      url = await createThrowawayDb(selfHosted ? 'adminchg_sh' : 'adminchg_ho');
      m = await edition(selfHosted, url);
      ops = await newAdmin('ops@acme.example');
      const mia = await account('Mia');
      member = { id: mia, apiKey: await m.users.generateApiKey(mia) };
      t = {
        suspendee: await account('Sam'), suspended: await account('Sue'), verifyee: await account('Vera'),
        verified: await account('Val'), deletee: await account('Dora'),
        approvee: 'ann@acme.example', rejectee: 'rex@acme.example', removee: 'rob@acme.example', pendee: 'pia@acme.example',
      };
      await m.users.updateUser(t.suspended, { status: 'suspended' });
      await m.users.updateUser(t.verified, {
        identity: { verified_name: 'Val Before', method: 'as_vouched', trust_root: 'as', verifier: 'did:web:acme.example', verified_at: 1 },
      });
      for (const email of [t.approvee, t.rejectee, t.removee]) await m.reg.addToWaitlist(email, email.split('@')[0]);
      await m.reg.createPendingRegistration(t.pendee, 'Pia');
    }, 60_000);
    afterAll(async () => {
      await m.db.closeDb();
      restoreEnv();
      await dropThrowawayDb(url);
    });

    it('the API key header: every changing route answers 403 ADMIN_SIGNIN_REQUIRED and nothing changes', async () => {
      const before = await snapshot(url, t);
      for (const [name, call] of changes(m, { apiKey: ops.apiKey }, t)) {
        expect([name, ...(await answer(await call()))]).toEqual([name, 403, 'ADMIN_SIGNIN_REQUIRED', IN_PERSON]);
      }
      expect(await snapshot(url, t)).toEqual(before);
    });

    it('a browser session opened with the API key, before and after the passkey exists: refused the same way', async () => {
      const before = await snapshot(url, t);
      const cookie = await keySignIn(ops.apiKey);
      for (const [name, call] of changes(m, { cookie, sameOrigin: true }, t)) {
        expect([name, ...(await answer(await call()))]).toEqual([name, 403, 'ADMIN_SIGNIN_REQUIRED', IN_PERSON]);
      }
      // An email-link session (whoever reads the administrator's mail) changes nothing either.
      const emailLink = await m.session.createSession(ops.id, 'email-link');
      for (const [name, call] of changes(m, { cookie: emailLink, sameOrigin: true }, t)) {
        const [status] = await answer(await call());
        expect([name, status >= 400]).toEqual([name, true]);
      }
      expect(await snapshot(url, t)).toEqual(before);
    });

    it('the API key still READS: the invites and the waitlist', async () => {
      expect((await m.invites.GET(req('GET', '/api/admin/invites', { apiKey: ops.apiKey }))).status).toBe(200);
      const w = await m.waitlist.GET(req('GET', '/api/admin/waitlist', { apiKey: ops.apiKey }));
      expect(w.status).toBe(200);
      expect(JSON.stringify(await w.json())).toContain(t.approvee);
    });

    it('a non-administrator gets the answers it got before (401, or 403 where the route said so)', async () => {
      const before = await snapshot(url, t);
      const expected: Record<string, number> = { verify: 403, unverify: 403, 'reload profiles': 403 };
      for (const auth of [{ apiKey: member.apiKey }, { cookie: await m.session.createSession(member.id, 'browser', 'passkey'), sameOrigin: true }]) {
        for (const [name, call] of changes(m, auth, t)) {
          const [status, code] = await answer(await call());
          expect([name, status, code]).toEqual([name, expected[name] ?? 401, undefined]);
        }
      }
      expect(await snapshot(url, t)).toEqual(before);
    });

    it('the administrator signs in with a passkey; from another site that session is refused (403 CROSS_SITE)', async () => {
      // The bootstrap through the real routes: the key-opened session registers the passkey, the passkey signs in.
      const keyCookie = await keySignIn(ops.apiKey);
      const o = await m.optionsRoute.POST(req('POST', '/api/admin/passkey/options', { cookie: keyCookie }));
      expect(o.status).toBe(201);
      const opts = await o.json();
      const pk = await newPasskey();
      const reg = registration(pk, 'unused', { origin: DASH, rpId: DASH_RP, challenge: opts.publicKey.challenge });
      const c = await m.credentialRoute.POST(req('POST', '/api/admin/passkey/credential', { cookie: keyCookie }, { request_id: opts.request_id, registration: reg }));
      expect(c.status, JSON.stringify(await c.clone().json())).toBe(200);
      const lo = await m.loginOptionsRoute.POST(new NextRequest('http://localhost/api/passkeys/login/options', { method: 'POST', headers: { 'x-forwarded-for': fakeIp() } }));
      const { challenge } = await lo.json();
      const a = await assertion(pk, 'sha256:' + Buffer.from(challenge, 'base64url').toString('hex'), { rpId: DASH_RP, origin: DASH });
      const login = await m.loginRoute.POST(req('POST', '/api/passkeys/login', {}, {
        challenge, cred_id: reg.cred_id, authenticator_data: a.authenticatorData, client_data_json: a.clientDataJSON, signature: a.signature,
        user_handle: m.dash.userHandleOf(ops.id),
      }));
      expect(login.status, JSON.stringify(await login.clone().json())).toBe(200);
      passkeyCookie = login.headers.get('set-cookie')!.match(/hap-session=([^;]+)/)![1];
      expect(await queryDb(url, 'select opened_by from sessions where token = $1', [passkeyCookie])).toEqual([{ opened_by: 'passkey' }]);

      const before = await snapshot(url, t);
      for (const [name, call] of changes(m, { cookie: passkeyCookie, origin: 'https://evil.example' }, t)) {
        const [status, code] = await answer(await call());
        expect([name, status, code]).toEqual([name, 403, 'CROSS_SITE']);
      }
      expect(await snapshot(url, t)).toEqual(before);
    });

    it('signed in with the passkey, the administrator does every change', async () => {
      const auth = { cookie: passkeyCookie, sameOrigin: true };
      const results: Record<string, number> = {};
      for (const [name, call] of changes(m, auth, t)) {
        const [status, , error] = await answer(await call());
        expect([name, status, error]).toEqual([name, name === 'make invite' ? 201 : 200, undefined]);
        results[name] = status;
      }
      const status = async (id: string) => (await queryDb<{ status: string }>(url, 'select status from users where id = $1', [id]))[0]?.status;
      expect(await status(t.suspendee)).toBe('suspended');
      expect(await status(t.suspended)).toBe('active');
      expect(await status(t.deletee)).toBeUndefined();
      expect((await m.users.getUserById(t.verifyee))?.identity).toMatchObject({ verified_name: 'Vera Verified', method: 'as_vouched' });
      expect((await m.users.getUserById(t.verified))?.identity).toBeUndefined();
      expect(await queryDb(url, `select email, status from waitlist_entries where email = any($1) order by email`, [[t.approvee, t.rejectee, t.removee]])).toEqual([
        { email: t.approvee, status: 'approved' }, { email: t.rejectee, status: 'rejected' },
      ]);
      expect(await queryDb(url, 'select count(*)::int n from users where email = $1', [t.approvee])).toEqual([{ n: 1 }]);
      expect(await queryDb(url, 'select created_by from invite_codes')).toEqual([{ created_by: ops.id }]);
      expect(await queryDb(url, 'select count(*)::int n from pending_registrations where email = $1', [t.pendee])).toEqual([{ n: 0 }]);
    });
  });
}
