/**
 * Administrators act only after a passkey sign-in (lib/admin-passkey.ts). Both editions, twin tests.
 *
 * Real Postgres (a database of its own per edition), the real `suveren-as` command, the real route handlers and a real
 * P-256 passkey (helpers/phone.ts) at the dashboard address; nothing mocked.
 *
 * - The API key opens a browser session (api/auth/session), which passes NO administrator-in-person check, before or after
 *   the account has a passkey. Before: it reaches exactly the passkey registration (api/admin/passkey/*). After: not
 *   even that (ADMIN_PASSKEY_EXISTS).
 * - The new passkey signs in (api/passkeys/login); that session passes every in-person check.
 * - Break-glass: another administrator removes the passkeys on the dashboard; the `suveren-as` command does the same.
 * - A non-administrator's key-opened browser session is unchanged.
 */
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { createThrowawayDb, dropThrowawayDb, queryDb } from './helpers/throwaway-db';
import { newPasskey, registration, assertion, type Passkey } from './helpers/phone';

const DASH = 'https://as.acme.example';
const DASH_RP = 'as.acme.example';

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
    gate: await import('../lib/admin-passkey'),
    dash: await import('../lib/device-keys/dashboard-passkeys'),
    sessionRoute: await import('../app/api/auth/session/route'),
    optionsRoute: await import('../app/api/admin/passkey/options/route'),
    credentialRoute: await import('../app/api/admin/passkey/credential/route'),
    loginOptionsRoute: await import('../app/api/passkeys/login/options/route'),
    loginRoute: await import('../app/api/passkeys/login/route'),
    resetRoute: await import('../app/api/admin/users/[userId]/passkeys/route'),
    membersRoute: await import('../app/api/admin/members/route'),
    codeRoute: await import('../app/api/admin/users/[userId]/signin-code/route'),
    adminRoute: await import('../app/api/admin/users/[userId]/admin/route'),
    sendLoginRoute: await import('../app/api/admin/users/[userId]/send-login/route'),
    overrideRoute: await import('../app/api/admin/identity-resets/[id]/override/route'),
    supportRoute: await import('../app/api/admin/groups/[id]/members/[userId]/identity-confirmation/route'),
    disclosureRoute: await import('../app/api/users/me/identity-disclosure/route'),
  };
}
type Edition = Awaited<ReturnType<typeof edition>>;

interface Auth { cookie?: string; apiKey?: string; origin?: string; headers?: Record<string, string> }
function req(method: string, path: string, auth: Auth = {}, body?: unknown) {
  const headers: Record<string, string> = { 'content-type': 'application/json', ...(auth.headers ?? {}) };
  if (auth.cookie) headers.cookie = `hap-session=${auth.cookie}`;
  if (auth.apiKey) headers['x-api-key'] = auth.apiKey;
  if (auth.origin) headers.origin = auth.origin;
  return new NextRequest(`http://localhost${path}`, { method, headers, body: method === 'GET' ? undefined : JSON.stringify(body ?? {}) });
}
const fakeIp = () => `10.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}`;
const codeOf = async (res: Response) => {
  const b = await res.clone().json();
  return b.code ?? b.errors?.[0]?.code;
};

/** The browser's sign-in with the API key, as LoginForm does it (no gateway header). Returns the cookie and the answer. */
async function keySignIn(m: Edition, apiKey: string) {
  const res = await m.sessionRoute.POST(req('POST', '/api/auth/session', { apiKey }));
  expect(res.status).toBe(200);
  const cookie = res.headers.get('set-cookie')!.match(/hap-session=([^;]+)/)![1];
  return { cookie, body: await res.json() };
}

/** Steps 1 and 2 of an administrator passkey, from `cookie`'s session. */
async function registerAdminPasskey(m: Edition, cookie: string, pk?: Passkey) {
  const o = await m.optionsRoute.POST(req('POST', '/api/admin/passkey/options', { cookie }));
  if (o.status !== 201) return { res: o, pk: undefined, credId: '' };
  const opts = await o.json();
  expect(opts.publicKey.rp.id).toBe(DASH_RP);
  expect(opts.publicKey.authenticatorSelection.userVerification).toBe('required');
  const key = pk ?? (await newPasskey());
  const reg = registration(key, 'unused', { origin: DASH, rpId: DASH_RP, challenge: opts.publicKey.challenge });
  const res = await m.credentialRoute.POST(req('POST', '/api/admin/passkey/credential', { cookie }, { request_id: opts.request_id, registration: reg }));
  return { res, pk: key, credId: reg.cred_id };
}

/** Sign in with the passkey (api/passkeys/login). Returns the response and, on success, the new session cookie. */
async function passkeySignIn(m: Edition, pk: Passkey, credId: string, userId: string) {
  const o = await m.loginOptionsRoute.POST(req('POST', '/api/passkeys/login/options', { headers: { 'x-forwarded-for': fakeIp() } }));
  expect(o.status).toBe(200);
  const { challenge } = await o.json();
  const a = await assertion(pk, 'sha256:' + Buffer.from(challenge, 'base64url').toString('hex'), { rpId: DASH_RP, origin: DASH });
  const res = await m.loginRoute.POST(req('POST', '/api/passkeys/login', {}, {
    challenge, cred_id: credId, authenticator_data: a.authenticatorData, client_data_json: a.clientDataJSON, signature: a.signature,
    user_handle: m.dash.userHandleOf(userId),
  }));
  const cookie = res.status === 200 ? res.headers.get('set-cookie')!.match(/hap-session=([^;]+)/)![1] : '';
  return { res, cookie };
}

/**
 * Every administrator-in-person route, called with `auth`. Returns [route, status, code] for each. The target is
 * `target` (an existing account). The identity-reset ids do not exist: the check of the caller comes first.
 */
async function inPersonAnswers(m: Edition, auth: Auth, target: string, selfHosted: boolean) {
  const calls: Array<[string, () => Promise<Response>]> = [
    ['send-login', () => m.sendLoginRoute.POST(req('POST', `/api/admin/users/${target}/send-login`, auth), { params: Promise.resolve({ userId: target }) })],
    ['remove passkeys', () => m.resetRoute.DELETE(req('DELETE', `/api/admin/users/${target}/passkeys`, auth), { params: Promise.resolve({ userId: target }) })],
    ['identity-reset override', () => m.overrideRoute.POST(req('POST', '/api/admin/identity-resets/nope/override', auth, { call_attestation: {} }), { params: Promise.resolve({ id: 'nope' }) })],
    ['support identity confirmation', () => m.supportRoute.POST(req('POST', `/api/admin/groups/g/members/${target}/identity-confirmation`, auth, {}), { params: Promise.resolve({ id: 'g', userId: target }) })],
  ];
  if (selfHosted) {
    calls.push(
      ['add a member', () => m.membersRoute.POST(req('POST', '/api/admin/members', auth, { name: 'X', email: `x${Math.random().toString(36).slice(2)}@acme.example` }))],
      ['sign-in code', () => m.codeRoute.POST(req('POST', `/api/admin/users/${target}/signin-code`, auth), { params: Promise.resolve({ userId: target }) })],
      ['make administrator', () => m.adminRoute.POST(req('POST', `/api/admin/users/${target}/admin`, auth), { params: Promise.resolve({ userId: target }) })],
    );
  }
  const out: Array<[string, number, string | undefined]> = [];
  for (const [name, call] of calls) {
    const res = await call();
    out.push([name, res.status, await codeOf(res)]);
  }
  return out;
}

function expectAllRefused(answers: Array<[string, number, string | undefined]>) {
  for (const [name, status, code] of answers) expect([name, status, code]).toEqual([name, 403, 'ADMIN_SIGNIN_REQUIRED']);
}

for (const selfHosted of [true, false]) {
  const label = selfHosted ? 'self-hosted' : 'hosted twin';

  describe(`${label}: administrators act only after a passkey sign-in`, () => {
    let url: string;
    let m: Edition;
    let ops: { id: string; apiKey: string };
    let bea: { id: string; apiKey: string };
    let member: { id: string; apiKey: string };
    let opsPasskey: { pk: Passkey; credId: string };

    /** An administrator with an API key: the command (self-hosted) or ADMIN_USER_IDS (hosted). */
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

    beforeAll(async () => {
      url = await createThrowawayDb(selfHosted ? 'adminpk_sh' : 'adminpk_ho');
      m = await edition(selfHosted, url);
      ops = await newAdmin('ops@acme.example');
      bea = await newAdmin('bea@acme.example');
      const { user } = await m.users.registerUser('Mia', 'mia@acme.example');
      member = { id: user.id, apiKey: await m.users.generateApiKey(user.id) };
    }, 60_000);
    afterAll(async () => {
      await m.db.closeDb();
      restoreEnv();
      await dropThrowawayDb(url);
    });

    it('before a passkey: the key-opened session passes no in-person check; the first sign-in leads to registration', async () => {
      const { cookie, body } = await keySignIn(m, ops.apiKey);
      expect(body.next).toBe('/admin/users');
      expect(await m.gate.adminGate(ops.id, 'apikey')).toBe('register');
      expectAllRefused(await inPersonAnswers(m, { cookie }, member.id, selfHosted));
      // The API key header itself, too.
      expectAllRefused((await inPersonAnswers(m, { apiKey: ops.apiKey }, member.id, selfHosted)).filter(([n]) => n !== 'identity-reset override' && n !== 'support identity confirmation'));
    });

    it('registration is reachable only from an administrator\'s browser session of this site', async () => {
      const gateway = (await m.session.createGatewaySession(ops.id)).token;
      const emailLink = await m.session.createSession(ops.id, 'email-link');
      const memberBrowser = (await keySignIn(m, member.apiKey)).cookie;
      const opsBrowser = (await keySignIn(m, ops.apiKey)).cookie;
      for (const [name, auth, status, code] of [
        ['API key header', { apiKey: ops.apiKey }, 401, 'BROWSER_SESSION_REQUIRED'],
        ['gateway session', { cookie: gateway }, 401, 'BROWSER_SESSION_REQUIRED'],
        ['email-link session', { cookie: emailLink }, 401, 'BROWSER_SESSION_REQUIRED'],
        ['a member', { cookie: memberBrowser }, 403, 'ADMIN_REQUIRED'],
        ['another site', { cookie: opsBrowser, origin: 'https://evil.example' }, 403, 'CROSS_SITE'],
        ['nobody', {}, 401, 'BROWSER_SESSION_REQUIRED'],
      ] as Array<[string, Auth, number, string]>) {
        const res = await m.optionsRoute.POST(req('POST', '/api/admin/passkey/options', auth));
        expect([name, res.status, await codeOf(res)]).toEqual([name, status, code]);
      }
      expect(await queryDb(url, `select count(*)::int n from passkeys where kind = 'admin'`)).toEqual([{ n: 0 }]);
    });

    it('the key-opened session registers the first passkey; the passkey signs in; that session passes', async () => {
      const { cookie } = await keySignIn(m, ops.apiKey);
      const r = await registerAdminPasskey(m, cookie);
      expect(r.res.status, JSON.stringify(await r.res.clone().json())).toBe(200);
      opsPasskey = { pk: r.pk!, credId: r.credId };
      expect(await queryDb(url, `select kind, registered_by_key_id, origin from passkeys where user_id = $1`, [ops.id])).toEqual([
        { kind: 'admin', registered_by_key_id: null, origin: DASH },
      ]);
      // The key-opened session is still not enough.
      expectAllRefused(await inPersonAnswers(m, { cookie }, member.id, selfHosted));

      const login = await passkeySignIn(m, opsPasskey.pk, opsPasskey.credId, ops.id);
      expect(login.res.status, JSON.stringify(await login.res.clone().json())).toBe(200);
      expect(await queryDb(url, `select kind, opened_by from sessions where token = $1`, [login.cookie])).toEqual([{ kind: 'browser', opened_by: 'passkey' }]);
      expect(await m.gate.adminGate(ops.id, 'passkey')).toBe('ok');
      // In person now: send-login answers, and on a self-hosted server adding a member works.
      const sl = await m.sendLoginRoute.POST(req('POST', `/api/admin/users/${member.id}/send-login`, { cookie: login.cookie }), { params: Promise.resolve({ userId: member.id }) });
      expect(sl.status).toBe(200);
      if (selfHosted) {
        const add = await m.membersRoute.POST(req('POST', '/api/admin/members', { cookie: login.cookie }, { name: 'Nia', email: 'nia@acme.example' }));
        expect(add.status, JSON.stringify(await add.clone().json())).toBe(201);
        const events = await m.admins.recentAdminEvents();
        expect(events.find((e) => e.action === 'passkey-add')).toMatchObject({ userEmail: 'ops@acme.example', byEmail: 'ops@acme.example' });
      } else {
        // suveren.ai never writes the self-hosted administrator log.
        expect(await queryDb(url, 'select count(*)::int n from server_admin_events')).toEqual([{ n: 0 }]);
      }
    });

    it('after the passkey: a new key-opened session passes nothing, cannot register another, and is not sent to registration', async () => {
      const { cookie, body } = await keySignIn(m, ops.apiKey);
      expect(body.next).toBeUndefined();
      expect(await m.gate.adminGate(ops.id, 'apikey')).toBe('signin');
      expect(await m.gate.adminGate(ops.id, 'email-link')).toBe('signin');
      expectAllRefused(await inPersonAnswers(m, { cookie }, member.id, selfHosted));
      const second = await m.optionsRoute.POST(req('POST', '/api/admin/passkey/options', { cookie }));
      expect([second.status, await codeOf(second)]).toEqual([409, 'ADMIN_PASSKEY_EXISTS']);
      expect((await second.json()).errors[0].message).toBe('This account already has a passkey. Sign in with it. If you did not register it, ask another administrator to remove it.');
      // A session from before migration 037 (opened_by null) is not a passkey sign-in either.
      const old = await m.session.createSession(ops.id, 'browser', 'apikey');
      await queryDb(url, 'update sessions set opened_by = null where token = $1', [old]);
      expectAllRefused(await inPersonAnswers(m, { cookie: old }, member.id, selfHosted));
      // A passkey session may add a second passkey (a security key in a drawer).
      const login = await passkeySignIn(m, opsPasskey.pk, opsPasskey.credId, ops.id);
      const more = await registerAdminPasskey(m, login.cookie);
      expect(more.res.status).toBe(200);
      expect(await queryDb(url, `select count(*)::int n from passkeys where user_id = $1 and kind = 'admin'`, [ops.id])).toEqual([{ n: 2 }]);
    });

    it('two registrations at once in the bootstrap: only the first is stored', async () => {
      const a = (await keySignIn(m, bea.apiKey)).cookie;
      const b = (await keySignIn(m, bea.apiKey)).cookie;
      const oa = await (await m.optionsRoute.POST(req('POST', '/api/admin/passkey/options', { cookie: a }))).json();
      const ob = await (await m.optionsRoute.POST(req('POST', '/api/admin/passkey/options', { cookie: b }))).json();
      const [pa, pb] = [await newPasskey(), await newPasskey()];
      const send = (cookie: string, o: { request_id: string; publicKey: { challenge: string } }, pk: Passkey) => m.credentialRoute.POST(req('POST', '/api/admin/passkey/credential', { cookie }, {
        request_id: o.request_id, registration: registration(pk, 'unused', { origin: DASH, rpId: DASH_RP, challenge: o.publicKey.challenge }),
      }));
      const results = await Promise.all([send(a, oa, pa), send(b, ob, pb)]);
      expect(results.map((r) => r.status).sort()).toEqual([200, 409]);
      expect(await codeOf(results.find((r) => r.status === 409)!)).toBe('ADMIN_PASSKEY_EXISTS');
      expect(await queryDb(url, `select count(*)::int n from passkeys where user_id = $1`, [bea.id])).toEqual([{ n: 1 }]);
    });

    it('a passkey made for another request, at another address, or replayed is refused', async () => {
      const { user } = await m.users.registerUser('Cem', 'cem@acme.example');
      const cem = { id: user.id, apiKey: await m.users.generateApiKey(user.id) };
      if (selfHosted) await m.admins.grantServerAdmin(cem.id, null);
      else process.env.ADMIN_USER_IDS = `${process.env.ADMIN_USER_IDS},${cem.id}`;
      const { cookie } = await keySignIn(m, cem.apiKey);
      const o = await (await m.optionsRoute.POST(req('POST', '/api/admin/passkey/options', { cookie }))).json();
      const pk = await newPasskey();
      const post = (registrationBody: unknown, requestId = o.request_id) => m.credentialRoute.POST(req('POST', '/api/admin/passkey/credential', { cookie }, { request_id: requestId, registration: registrationBody }));
      expect(await codeOf(await post(registration(pk, 'unused', { origin: DASH, rpId: DASH_RP, challenge: 'x'.repeat(43) })))).toBe('PASSKEY_INVALID');
      expect((await post(registration(pk, 'unused', { origin: 'https://evil.example', rpId: DASH_RP, challenge: o.publicKey.challenge }))).status).toBe(400);
      expect((await post(registration(pk, 'unused', { origin: DASH, rpId: 'evil.example', challenge: o.publicKey.challenge }))).status).toBe(400);
      expect(await codeOf(await post(registration(pk, 'unused', { origin: DASH, rpId: DASH_RP, challenge: o.publicKey.challenge }), 'A'.repeat(22)))).toBe('NOT_FOUND');
      expect((await post(registration(pk, 'unused', { origin: DASH, rpId: DASH_RP, challenge: o.publicKey.challenge }))).status).toBe(200);
      // the same request again: the bootstrap is closed now
      expect(await codeOf(await post(registration(await newPasskey(), 'unused', { origin: DASH, rpId: DASH_RP, challenge: o.publicKey.challenge })))).toBe('ADMIN_PASSKEY_EXISTS');
    });

    it('an administrator passkey stops signing in when the account is no longer an administrator', async () => {
      const { user } = await m.users.registerUser('Dan', 'dan@acme.example');
      const dan = { id: user.id, apiKey: await m.users.generateApiKey(user.id) };
      if (selfHosted) await m.admins.grantServerAdmin(dan.id, null);
      else process.env.ADMIN_USER_IDS = `${process.env.ADMIN_USER_IDS},${dan.id}`;
      const r = await registerAdminPasskey(m, (await keySignIn(m, dan.apiKey)).cookie);
      expect(r.res.status).toBe(200);
      expect((await passkeySignIn(m, r.pk!, r.credId, dan.id)).res.status).toBe(200);
      if (selfHosted) await queryDb(url, 'delete from server_admins where user_id = $1', [dan.id]);
      else process.env.ADMIN_USER_IDS = process.env.ADMIN_USER_IDS!.split(',').filter((x) => x !== dan.id).join(',');
      expect((await passkeySignIn(m, r.pk!, r.credId, dan.id)).res.status).toBe(401);
    });

    it('break-glass on the dashboard: another administrator in person removes the passkeys; the account is back at the bootstrap', async () => {
      const beaLogin = await passkeySignIn(m, ...(await (async () => {
        // Bea registered one passkey in the race above; register a known one for her through a passkey-free path:
        // remove hers by the command (self-hosted) or directly (hosted), then bootstrap again.
        await queryDb(url, `delete from passkeys where user_id = $1`, [bea.id]);
        const r = await registerAdminPasskey(m, (await keySignIn(m, bea.apiKey)).cookie);
        expect(r.res.status).toBe(200);
        return [r.pk!, r.credId, bea.id] as const;
      })()));
      expect(beaLogin.res.status).toBe(200);
      const opsLogin = await passkeySignIn(m, opsPasskey.pk, opsPasskey.credId, ops.id);
      const del = (target: string, auth: Auth) => m.resetRoute.DELETE(req('DELETE', `/api/admin/users/${target}/passkeys`, auth), { params: Promise.resolve({ userId: target }) });

      // refused: your own, a non-administrator, an unknown account, a key-opened session
      expect([(await del(ops.id, { cookie: opsLogin.cookie })).status, await codeOf(await del(ops.id, { cookie: opsLogin.cookie }))]).toEqual([409, 'OWN']);
      expect(await codeOf(await del(member.id, { cookie: beaLogin.cookie }))).toBe('NOT_ADMIN');
      expect((await del('no-such-account', { cookie: beaLogin.cookie })).status).toBe(404);
      expect(await codeOf(await del(ops.id, { cookie: (await keySignIn(m, bea.apiKey)).cookie }))).toBe('ADMIN_SIGNIN_REQUIRED');
      expect(await queryDb(url, `select count(*)::int n from passkeys where user_id = $1`, [ops.id])).toEqual([{ n: 2 }]);

      const ok = await del(ops.id, { cookie: beaLogin.cookie });
      expect(ok.status).toBe(200);
      expect(await ok.json()).toEqual({ removed: 2 });
      expect(await queryDb(url, `select count(*)::int n from passkeys where user_id = $1`, [ops.id])).toEqual([{ n: 0 }]);
      // Ops's passkey sessions ended; the passkey signs in no more.
      expect(await m.session.validateSession(opsLogin.cookie)).toBeNull();
      expect((await passkeySignIn(m, opsPasskey.pk, opsPasskey.credId, ops.id)).res.status).toBe(401);
      if (selfHosted) {
        expect((await m.admins.recentAdminEvents())[0]).toMatchObject({ action: 'passkey-reset', userEmail: 'ops@acme.example', byEmail: 'bea@acme.example' });
      }
      // Back at the bootstrap: one sign-in with the key, a new passkey.
      const { cookie, body } = await keySignIn(m, ops.apiKey);
      expect(body.next).toBe('/admin/users');
      const again = await registerAdminPasskey(m, cookie);
      expect(again.res.status).toBe(200);
      opsPasskey = { pk: again.pk!, credId: again.credId };
    });

    if (selfHosted) {
      it('break-glass by the server\'s own command: suveren-as reset-admin-passkey', async () => {
        const c = capture();
        expect(await m.cli.runCli(['reset-admin-passkey', '--email', 'OPS@acme.example'], c.io), c.err.join('\n')).toBe(0);
        expect(c.out).toEqual([
          'Removed 1 passkey of ops@acme.example and ended its passkey sign-ins.',
          'Next: the administrator signs in once with the API key and registers a new passkey.',
        ]);
        expect(await queryDb(url, `select count(*)::int n from passkeys where user_id = $1`, [ops.id])).toEqual([{ n: 0 }]);
        expect((await m.admins.recentAdminEvents())[0]).toMatchObject({ action: 'passkey-reset', userEmail: 'ops@acme.example', byEmail: null });
        const notAdmin = capture();
        expect(await m.cli.runCli(['reset-admin-passkey', '--email', 'mia@acme.example'], notAdmin.io)).toBe(1);
        expect(notAdmin.err).toEqual(['mia@acme.example is not an administrator. Nothing changed.']);
        const unknown = capture();
        expect(await m.cli.runCli(['reset-admin-passkey', '--email', 'nobody@acme.example'], unknown.io)).toBe(1);
        expect(unknown.err).toEqual(['No account has the address nobody@acme.example.']);
        const usage = capture();
        expect(await m.cli.runCli(['reset-admin-passkey'], usage.io)).toBe(2);
        expect(usage.err).toEqual(['Usage: suveren-as reset-admin-passkey --email <email>']);
      });
    }

    it('a non-administrator\'s key-opened browser session is unchanged', async () => {
      const { cookie, body } = await keySignIn(m, member.apiKey);
      expect(body.next).toBeUndefined();
      expect(Object.keys(body).sort()).toEqual(['sessionExpiresAt', 'user']);
      const read = await m.disclosureRoute.GET(req('GET', '/api/users/me/identity-disclosure', { cookie }));
      expect(read.status).toBe(200);
      const write = await m.disclosureRoute.PUT(req('PUT', '/api/users/me/identity-disclosure', { cookie }, { always: false }));
      expect(write.status).toBe(200);
    });

    it('a gateway\'s sign-in answer is unchanged (no `next`), even for an administrator without a passkey', async () => {
      const { user } = await m.users.registerUser('Eda', 'eda@acme.example');
      const key = await m.users.generateApiKey(user.id);
      if (selfHosted) await m.admins.grantServerAdmin(user.id, null);
      else process.env.ADMIN_USER_IDS = `${process.env.ADMIN_USER_IDS},${user.id}`;
      const res = await m.sessionRoute.POST(req('POST', '/api/auth/session', { apiKey: key, headers: { 'x-suveren-gateway-version': '0.53.0' } }));
      expect(res.status).toBe(200);
      expect(Object.keys(await res.json()).sort()).toEqual(['sessionExpiresAt', 'user']);
    });
  });
}

describe('no dashboard passkey on this server (device keys off): the admin pages say so; nothing passes', () => {
  let url: string;
  let m: Edition;
  beforeAll(async () => {
    url = await createThrowawayDb('adminpk_off');
    m = await edition(true, url);
  }, 60_000);
  afterAll(async () => {
    await m.db.closeDb();
    restoreEnv();
    await dropThrowawayDb(url);
  });

  it('gate is "unavailable"; registration answers 404; the sign-in answer sends nobody to it', async () => {
    const c = capture();
    expect(await m.cli.runCli(['create-admin', '--email', 'ops@acme.example'], c.io)).toBe(0);
    const id = c.out.find((l) => l.startsWith('  User id:'))!.split(/\s+/).pop()!;
    const apiKey = c.out.find((l) => l.startsWith('  API key:'))!.split(/\s+/).pop()!;
    process.env.SUVEREN_DEVICE_KEYS = 'off';
    expect(await m.gate.adminGate(id, 'apikey')).toBe('unavailable');
    const { cookie, body } = await keySignIn(m, apiKey);
    expect(body.next).toBeUndefined();
    expect((await m.optionsRoute.POST(req('POST', '/api/admin/passkey/options', { cookie }))).status).toBe(404);
    const add = await m.membersRoute.POST(req('POST', '/api/admin/members', { cookie }, { name: 'X', email: 'x@acme.example' }));
    expect([add.status, await codeOf(add)]).toEqual([403, 'ADMIN_SIGNIN_REQUIRED']);
  });
});
