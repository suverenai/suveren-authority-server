/**
 * Self-hosted: adding members, and the administrator's one-time sign-in code (owner decision 2026-12-11;
 * lib/member-signin-code.ts, lib/company-team.ts `addTeamMember`, api/admin/members, api/admin/users/:id/signin-code).
 *
 * Real Postgres (a database of its own per edition), the real `suveren-as` command, the real route handlers, and the
 * real Connect sign-in through to the loopback redirect. Email is off (EMAIL_TRANSPORT=none): nothing reaches an inbox.
 *
 * Self-hosted:
 *   - `create-user` makes a member with a one-time code and no API key; `create-admin` (= `create-user --admin`) says
 *     exactly that the account is no administrator until ADMIN_USER_IDS is set;
 *   - the code connects a gateway: Connect start → the code → authorize → the loopback redirect; once only;
 *   - bound to exactly one account; runs out after 24 hours; the Connect wrong-try counters apply; a new code ends the
 *     lock; the admin can cancel it;
 *   - only the administrator in person (a browser session) reaches the code or adds a member: not the API key, not a
 *     gateway session, not another member, not another site; the plain code is stored nowhere;
 *   - the Connect page says where the code comes from.
 * Hosted twin: a code row (made by hand) is NOT accepted by Connect, the two admin routes are 404, and the Connect page
 * script is CONNECT_SCRIPT byte for byte.
 */
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { b64uEncode } from '@humanagencyp/hap-core/device-keys';
import { createThrowawayDb, dropThrowawayDb, queryDb } from './helpers/throwaway-db';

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

/** A fresh module registry for one edition, on its own database. Device keys on, no email. */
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
    codes: await import('../lib/member-signin-code'),
    connectPage: await import('../lib/device-keys/connect-page'),
    connectPageRoute: await import('../app/connect/route'),
    membersRoute: await import('../app/api/admin/members/route'),
    codeRoute: await import('../app/api/admin/users/[userId]/signin-code/route'),
    sendLoginRoute: await import('../app/api/admin/users/[userId]/send-login/route'),
    startRoute: await import('../app/api/connect/signin/start/route'),
    completeRoute: await import('../app/api/connect/signin/complete/route'),
    statusRoute: await import('../app/api/connect/signin/status/route'),
    authorizeRoute: await import('../app/api/connect/authorize/route'),
  };
}
type Edition = Awaited<ReturnType<typeof edition>>;

let ipCounter = 0;
/** One browser on the Connect page: its own cookie jar, filled only from the Set-Cookie headers the routes send. */
class Browser {
  jar = new Map<string, string>();
  ip = `10.9.${Math.floor(++ipCounter / 250)}.${ipCounter % 250}`;
  verifier = b64uEncode(randomBytes(32));
  challenge = b64uEncode(new Uint8Array(createHash('sha256').update(this.verifier, 'ascii').digest()));
  state = b64uEncode(randomBytes(16));
  constructor(private m: Edition) {}
  private cookie() { return [...this.jar].map(([k, v]) => `${k}=${v}`).join('; '); }
  private absorb(res: Response) {
    for (const line of res.headers.getSetCookie()) {
      const [pair, ...attrs] = line.split(';');
      const [k, v] = pair.split('=');
      if (attrs.some((a) => /max-age=0/i.test(a))) this.jar.delete(k.trim());
      else this.jar.set(k.trim(), v);
    }
  }
  async post(route: { POST: (r: NextRequest) => Promise<Response> }, path: string, body: unknown) {
    const res = await route.POST(new NextRequest(`http://localhost${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': this.ip, cookie: this.cookie() },
      body: JSON.stringify(body),
    }));
    this.absorb(res);
    return res;
  }
  /** Connect start. A start counts against the address's mail limit (5 an hour) even when no email goes out. */
  async start(email: string) {
    const res = await this.post(this.m.startRoute, '/api/connect/signin/start', { email, port: '53682', state: this.state, code_challenge: this.challenge });
    expect(res.status, `start ${email}`).toBe(200);
    return res;
  }
  complete(code: string) { return this.post(this.m.completeRoute, '/api/connect/signin/complete', { code }); }
  async authorize(csrf: string) {
    return this.m.authorizeRoute.POST(new NextRequest('http://localhost/api/connect/authorize', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: this.cookie(), 'x-forwarded-for': this.ip },
      body: new URLSearchParams({ port: '53682', state: this.state, code_challenge: this.challenge, csrf }).toString(),
    }));
  }
}

async function errCode(res: Response): Promise<string> {
  return (await res.json()).errors?.[0]?.code;
}

/** A request to an admin route, the way the dashboard (or something else) sends it. */
function adminReq(method: string, path: string, auth: { cookie?: string; apiKey?: string; origin?: string }, body?: unknown) {
  const headers: Record<string, string> = { 'content-type': 'application/json' };
  if (auth.cookie) headers.cookie = `hap-session=${auth.cookie}`;
  if (auth.apiKey) headers['x-api-key'] = auth.apiKey;
  if (auth.origin) headers.origin = auth.origin;
  return new NextRequest(`http://localhost${path}`, { method, headers, body: JSON.stringify(body ?? {}) });
}

async function newMember(m: Edition, email: string): Promise<{ id: string; code: string }> {
  const c = capture();
  expect(await m.cli.runCli(['create-user', '--email', email], c.io)).toBe(0);
  return { id: c.out.find((l) => l.startsWith('  User id:'))!.split(/\s+/).pop()!, code: codeOf(c.out) };
}

function codeOf(out: string[]): string {
  return out.find((l) => l.startsWith('  Sign-in code:'))?.split(/\s+/).pop() ?? '';
}


/**
 * send-login needs the administrator's own dashboard sign-in, like the member routes, on both editions. The dashboard's
 * "Send Login" button (a browser session, same origin) answers exactly as before.
 */
async function sendLoginCases(url: string, m: Edition, adminId: string, adminKey: string, target: { id: string; email: string }) {
  process.env.ADMIN_USER_IDS = adminId;
  // Administrators act only after a passkey sign-in (lib/admin-passkey.ts).
  const browser = await m.session.createSession(adminId, 'browser', 'passkey');
  const keyOpened = await m.session.createSession(adminId, 'browser', 'apikey');
  const emailLink = await m.session.createSession(adminId, 'email-link');
  const gateway = (await m.session.createGatewaySession(adminId)).token;
  const call = (auth: { cookie?: string; apiKey?: string; origin?: string }) =>
    m.sendLoginRoute.POST(adminReq('POST', `/api/admin/users/${target.id}/send-login`, auth), { params: Promise.resolve({ userId: target.id }) });
  const ok = await call({ cookie: browser, origin: 'http://localhost' });
  expect(ok.status).toBe(200);
  const body = await ok.json();
  expect(Object.keys(body).sort()).toEqual(['delivered', 'loginUrl', 'message']);
  expect(body.message).toBe(`Email is not configured to deliver — copy this link for ${target.email}:`);
  const tokensBefore = await queryDb(url, 'select token from login_tokens order by token');
  for (const [who, auth, status, code] of [
    ['admin API key', { apiKey: adminKey }, 403, 'ADMIN_SIGNIN_REQUIRED'],
    ['admin gateway session', { cookie: gateway }, 403, 'ADMIN_SIGNIN_REQUIRED'],
    ['admin browser session opened with the API key', { cookie: keyOpened }, 403, 'ADMIN_SIGNIN_REQUIRED'],
    ['admin email-link session', { cookie: emailLink }, 403, 'ADMIN_SIGNIN_REQUIRED'],
    ['the admin, from another site', { cookie: browser, origin: 'https://evil.example' }, 403, 'CROSS_SITE'],
  ] as const) {
    const res = await call(auth);
    expect(res.status, who).toBe(status);
    const b = await res.json();
    expect(b.code, who).toBe(code);
    expect(b.loginUrl, who).toBeUndefined();
  }
  expect(await queryDb(url, 'select token from login_tokens order by token')).toEqual(tokensBefore);
  expect((await call({})).status).toBe(401);
}

describe('self-hosted: members and the one-time sign-in code', () => {
  let url: string;
  let m: Edition;
  let admin: { id: string; apiKey: string; browser: string };
  let anna: { id: string; code: string };

  beforeAll(async () => {
    url = await createThrowawayDb('members_sh');
    m = await edition(true, url);
    const c = capture();
    expect(await m.cli.runCli(['create-admin', '--email', 'ops@acme.example', '--name', 'Ops'], c.io)).toBe(0);
    const id = c.out.find((l) => l.startsWith('  User id:'))!.split(/\s+/).pop()!;
    const apiKey = c.out.find((l) => l.startsWith('  API key:'))!.split(/\s+/).pop()!;
    process.env.ADMIN_USER_IDS = id;
    admin = { id, apiKey, browser: await m.session.createSession(id, 'browser', 'passkey') };
  }, 60_000);
  afterAll(async () => {
    await m.db.closeDb();
    restoreEnv();
    await dropThrowawayDb(url);
  });

  it('create-admin says exactly what it made: an administrator, with the optional ADMIN_USER_IDS emergency line', async () => {
    const c = capture();
    expect(await m.cli.runCli(['create-admin', '--email', 'second@acme.example'], c.io)).toBe(0);
    const id = c.out.find((l) => l.startsWith('  User id:'))!.split(/\s+/).pop()!;
    expect(c.out[0]).toBe('Account created: second@acme.example');
    expect(c.out).not.toContain('Admin account created.');
    expect(c.out.some((l) => /^ {2}API key: {2}\S+$/.test(l))).toBe(true);
    expect(c.out).toContain('This account is an administrator.');
    expect(c.out).not.toContain('This account is not an administrator yet.');
    expect(c.out).toContain(`  ADMIN_USER_IDS=${admin.id},${id}`);
    expect(codeOf(c.out)).toBe('');
    // create-user --admin is the same command
    const c2 = capture();
    expect(await m.cli.runCli(['create-user', '--admin', '--email', 'third@acme.example'], c2.io)).toBe(0);
    expect(c2.out[0]).toBe('Account created: third@acme.example');
    expect(c2.out.some((l) => l.startsWith('  ADMIN_USER_IDS='))).toBe(true);
  });

  it('create-user makes a team member with a one-time code and no API key, and says it is no administrator', async () => {
    const c = capture();
    expect(await m.cli.runCli(['create-user', '--email', 'Anna@Acme.example', '--name', 'Anna'], c.io)).toBe(0);
    const id = c.out.find((l) => l.startsWith('  User id:'))!.split(/\s+/).pop()!;
    const code = codeOf(c.out);
    expect(code).toMatch(/^\d{6}$/);
    anna = { id, code };
    expect(c.out[0]).toBe('Account created: anna@acme.example');
    expect(c.out).toContain('  Team: Acme GmbH. This account is a member.');
    expect(c.out).toContain('This account is not an administrator.');
    expect(c.out.join('\n')).not.toMatch(/API key|ADMIN_USER_IDS/);
    expect(await queryDb(url, 'select api_key_hash from users where id = $1', [id])).toEqual([{ api_key_hash: '' }]);
    const row = (await queryDb<Record<string, unknown>>(url, 'select * from member_signin_codes where user_id = $1', [id]))[0];
    expect(row.created_by).toBeNull();
    expect(Number(row.expires_at) - Number(row.created_at)).toBe(24 * 3600);
    // Only a hash is stored: no column of the row holds the code.
    expect(Object.values(row).map(String)).not.toContain(code);
    expect(row.code_hash).toBe(createHash('sha256').update(`${id}:${code}`).digest('hex'));
    // An existing account: refused, nothing made
    const c2 = capture();
    expect(await m.cli.runCli(['create-user', '--email', 'anna@acme.example'], c2.io)).toBe(1);
    expect(c2.err[0]).toMatch(/already has an account/);
  });

  it('the code connects a gateway: Connect start, the code, authorize, the loopback redirect; then it is used up', async () => {
    const b = new Browser(m);
    expect((await b.start('anna@acme.example')).status).toBe(200);
    const done = await b.complete(anna.code);
    expect(done.status).toBe(200);
    const body = await done.json();
    expect(body).toMatchObject({ signed_in: true, account: { email: 'anna@acme.example' } });
    const auth = await b.authorize(body.csrf);
    expect(auth.status).toBe(302);
    expect(auth.headers.get('location')).toMatch(/^http:\/\/127\.0\.0\.1:53682\/connect\/callback\?code=/);
    expect(await queryDb(url, 'select 1 from member_signin_codes where user_id = $1', [anna.id])).toEqual([]);
    // Once only: a second Connect with the same code is a wrong code.
    const b2 = new Browser(m);
    await b2.start('anna@acme.example');
    const again = await b2.complete(anna.code);
    expect(again.status).toBe(403);
    expect(await errCode(again)).toBe('CODE_INVALID');
  });

  it('is bound to exactly one account: the code of one member does not sign in another', async () => {
    const c = capture();
    expect(await m.cli.runCli(['create-user', '--email', 'ben@acme.example'], c.io)).toBe(0);
    const benCode = codeOf(c.out);
    const b = new Browser(m);
    await b.start('anna@acme.example');
    const r = await b.complete(benCode);
    expect(r.status).toBe(403);
    expect(await errCode(r)).toBe('CODE_INVALID');
    // and still works for its own account
    const own = new Browser(m);
    await own.start('ben@acme.example');
    expect((await own.complete(benCode)).status).toBe(200);
  });

  it('runs out after 24 hours', async () => {
    const { code } = await m.codes.issueMemberSigninCode(anna.id, admin.id);
    await queryDb(url, 'update member_signin_codes set expires_at = $2 where user_id = $1', [anna.id, Math.floor(Date.now() / 1000) - 1]);
    const b = new Browser(m);
    await b.start('anna@acme.example');
    const r = await b.complete(code);
    expect(r.status).toBe(403);
    expect(await errCode(r)).toBe('CODE_INVALID');
  });

  it('the Connect wrong-try counters apply; a new code from the admin ends the lock', async () => {
    const eva = await newMember(m, 'eva@acme.example');
    const code = eva.code;
    const wrong = code === '000000' ? '111111' : '000000';
    const b = new Browser(m);
    await b.start('eva@acme.example');
    for (let i = 0; i < 3; i++) expect(await errCode(await b.complete(wrong))).toBe('CODE_INVALID');
    const locked = await b.complete(code);
    expect(locked.status).toBe(429);
    expect(await errCode(locked)).toBe('CODE_ATTEMPTS_EXCEEDED');
    // The admin makes a new code: the old one stops working, the lock ends.
    const res = await m.codeRoute.POST(adminReq('POST', `/api/admin/users/${eva.id}/signin-code`, { cookie: admin.browser }), { params: Promise.resolve({ userId: eva.id }) });
    expect(res.status).toBe(201);
    expect(res.headers.get('cache-control')).toBe('no-store');
    const fresh = (await res.json()) as { code: string; expires_at: number };
    const b2 = new Browser(m);
    await b2.start('eva@acme.example');
    if (fresh.code !== code) expect(await errCode(await b2.complete(code))).toBe('CODE_INVALID');
    expect((await b2.complete(fresh.code)).status).toBe(200);
  });

  it('the admin can cancel an open code', async () => {
    const fil = await newMember(m, 'fil@acme.example');
    const code = fil.code;
    expect([...(await m.codes.openMemberSigninCodes()).keys()]).toContain(fil.id);
    const del = await m.codeRoute.DELETE(adminReq('DELETE', `/api/admin/users/${fil.id}/signin-code`, { cookie: admin.browser }), { params: Promise.resolve({ userId: fil.id }) });
    expect(await del.json()).toEqual({ cancelled: true });
    expect([...(await m.codes.openMemberSigninCodes()).keys()]).not.toContain(fil.id);
    const b = new Browser(m);
    await b.start('fil@acme.example');
    expect(await errCode(await b.complete(code))).toBe('CODE_INVALID');
  });

  it('only the administrator in person gets a code: not the API key, a gateway session, a member, nobody, another site', async () => {
    const before = await queryDb(url, 'select code_hash, created_at from member_signin_codes where user_id = $1', [anna.id]);
    const gateway = (await m.session.createGatewaySession(admin.id)).token;
    const annaBrowser = await m.session.createSession(anna.id, 'browser');
    const cases: Array<[string, { cookie?: string; apiKey?: string; origin?: string }, number]> = [
      ['admin API key', { apiKey: admin.apiKey }, 403],
      ['admin gateway session', { cookie: gateway }, 403],
      ['admin browser session opened with the API key', { cookie: await m.session.createSession(admin.id, 'browser', 'apikey') }, 403],
      ['a member in the browser', { cookie: annaBrowser }, 401],
      ['nobody', {}, 401],
      ['the admin, from another site', { cookie: admin.browser, origin: 'https://evil.example' }, 403],
    ];
    for (const [who, auth, status] of cases) {
      for (const method of ['POST', 'DELETE'] as const) {
        const res = await m.codeRoute[method](adminReq(method, `/api/admin/users/${anna.id}/signin-code`, auth), { params: Promise.resolve({ userId: anna.id }) });
        expect(res.status, `${who} ${method}`).toBe(status);
        expect(JSON.stringify(await res.json()), who).not.toMatch(/"code":"\d{6}"/);
      }
      const add = await m.membersRoute.POST(adminReq('POST', '/api/admin/members', auth, { name: 'X', email: `x${Math.random()}@acme.example` }));
      expect(add.status, `${who} add`).toBe(status);
    }
    const key = await m.codeRoute.POST(adminReq('POST', `/api/admin/users/${anna.id}/signin-code`, { apiKey: admin.apiKey }), { params: Promise.resolve({ userId: anna.id }) });
    expect(await key.json()).toMatchObject({ code: 'ADMIN_SIGNIN_REQUIRED' });
    // Nothing changed by any of them.
    expect(await queryDb(url, 'select code_hash, created_at from member_signin_codes where user_id = $1', [anna.id])).toEqual(before);
  });

  it('the code is not retrievable through any non-admin route: only the admin route returns it, and it is stored nowhere', async () => {
    // Every route or page under src/app that uses the code module, and what it uses.
    const appDir = join(__dirname, '..', 'app');
    const users: Record<string, string[]> = {};
    const walk = (dir: string) => {
      for (const f of readdirSync(dir)) {
        const p = join(dir, f);
        if (statSync(p).isDirectory()) walk(p);
        else if (/\.(ts|tsx)$/.test(f)) {
          const src = readFileSync(p, 'utf8');
          const m1 = src.match(/import \{([^}]*)\} from '@\/lib\/member-signin-code'/);
          if (m1) users[relative(appDir, p)] = m1[1].split(',').map((s) => s.trim()).filter(Boolean).sort();
        }
      }
    };
    walk(appDir);
    expect(users).toEqual({
      'admin/users/page.tsx': ['openMemberSigninCodes'],
      'api/admin/users/[userId]/signin-code/route.ts': ['issueMemberSigninCode', 'revokeMemberSigninCode'],
    });
    // The page reads when a code runs out, never the code: the row has no code to read.
    const open = await m.codes.openMemberSigninCodes();
    for (const v of open.values()) expect(Object.keys(v).sort()).toEqual(['createdAt', 'createdBy', 'expiresAt']);
    // The Connect routes a gateway's person uses answer with no code: status while waiting holds none.
    const { code } = await newMember(m, 'gil@acme.example');
    const b = new Browser(m);
    await b.start('gil@acme.example');
    const st = await (await b.post(m.statusRoute, '/api/connect/signin/status', {})).json();
    expect(st.stage).toBe('waiting');
    expect(JSON.stringify(st)).not.toContain(code);
    // And no table holds it in plain text.
    const hits = await queryDb(url, `select table_name, column_name from information_schema.columns where table_schema = 'public' and data_type in ('text', 'character varying')`);
    for (const { table_name, column_name } of hits as Array<{ table_name: string; column_name: string }>) {
      const found = await queryDb(url, `select 1 from "${table_name}" where "${column_name}" = $1 limit 1`, [code]);
      expect(found, `${table_name}.${column_name}`).toEqual([]);
    }
  });

  it('adding a member in the dashboard: one transaction into the team, no key; administrator only by the ADMIN_USER_IDS line', async () => {
    const res = await m.membersRoute.POST(adminReq('POST', '/api/admin/members', { cookie: admin.browser }, { name: ' Clara ', email: 'Clara@Acme.example' }));
    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body).toMatchObject({ user: { name: 'Clara', email: 'clara@acme.example' }, team: { name: 'Acme GmbH' }, email_delivers: false, signin_code_available: true });
    expect(body.admin).toBe(false);
    expect(await queryDb(url, 'select api_key_hash, status from users where id = $1', [body.user.id])).toEqual([{ api_key_hash: '', status: 'active' }]);
    const member = await queryDb<{ domains: string[] }>(url, 'select domains from group_members where user_id = $1', [body.user.id]);
    expect(member).toEqual([{ domains: [body.user.id] }]);
    expect(await queryDb(url, 'select 1 from member_signin_codes where user_id = $1', [body.user.id])).toEqual([]);

    const asAdmin = await m.membersRoute.POST(adminReq('POST', '/api/admin/members', { cookie: admin.browser }, { name: 'Dora', email: 'dora@acme.example', admin: true }));
    const a = await asAdmin.json();
    expect(a.admin).toBe(true);
    // An administrator by this (lib/server-admins.ts): Dora can add people herself.
    const doraBrowser = await m.session.createSession(a.user.id, 'browser', 'passkey');
    expect((await m.membersRoute.POST(adminReq('POST', '/api/admin/members', { cookie: doraBrowser }, { name: 'E', email: 'e@acme.example' }))).status).toBe(201);

    const dup = await m.membersRoute.POST(adminReq('POST', '/api/admin/members', { cookie: admin.browser }, { name: 'Clara 2', email: 'CLARA@acme.example' }));
    expect(dup.status).toBe(409);
    expect(await dup.json()).toEqual({ error: 'This email address already has an account.' });
    for (const bad of [{ name: '', email: 'f@acme.example' }, { name: 'F', email: 'nope' }, { name: 'x'.repeat(81), email: 'f@acme.example' }]) {
      expect((await m.membersRoute.POST(adminReq('POST', '/api/admin/members', { cookie: admin.browser }, bad))).status).toBe(400);
    }
    expect(await queryDb(url, `select 1 from users where email = 'f@acme.example'`)).toEqual([]);
  });

  it('send-login needs the administrator in person; the dashboard button answers as before', async () => {
    await sendLoginCases(url, m, admin.id, admin.apiKey, { id: anna.id, email: 'anna@acme.example' });
  });

  it('a suspended account gets no code; an unknown account is 404', async () => {
    await queryDb(url, `update users set status = 'suspended' where id = $1`, [anna.id]);
    const res = await m.codeRoute.POST(adminReq('POST', `/api/admin/users/${anna.id}/signin-code`, { cookie: admin.browser }), { params: Promise.resolve({ userId: anna.id }) });
    expect(res.status).toBe(409);
    await queryDb(url, `update users set status = 'active' where id = $1`, [anna.id]);
    const none = await m.codeRoute.POST(adminReq('POST', '/api/admin/users/nobody/signin-code', { cookie: admin.browser }), { params: Promise.resolve({ userId: 'nobody' }) });
    expect(none.status).toBe(404);
  });

  it('the Connect page says where the code comes from: without email the administrator, with email both', async () => {
    const html = await (await m.connectPageRoute.GET()).text();
    expect(html).toContain("sentTitle: 'Type your sign-in code'");
    expect(html).toContain("codeLabel: 'Sign-in code'");
    expect(html).not.toContain("We sent you a link'");
    expect(html).not.toContain("'We wrote to '");
    process.env.EMAIL_TRANSPORT = 'smtp';
    try {
      const withEmail = m.connectPage.connectScript();
      expect(withEmail).toContain("codeLabel: 'Code from the email or from your administrator'");
      expect(withEmail).toContain("sentTitle: 'We sent you a link'");
    } finally {
      process.env.EMAIL_TRANSPORT = 'none';
    }
    // A text the script no longer has fails loudly instead of being skipped.
    expect(() => m.connectPage.withTexts('x', [['y', 'z']])).toThrow(/not found exactly once/);
  });
});

describe('hosted twin: suveren.ai is unchanged', () => {
  let url: string;
  let m: Edition;

  beforeAll(async () => {
    url = await createThrowawayDb('members_hosted');
    m = await edition(false, url);
  }, 60_000);
  afterAll(async () => {
    await m.db.closeDb();
    restoreEnv();
    await dropThrowawayDb(url);
  });

  it('a code row is not accepted by Connect, and no code can be made', async () => {
    const { user } = await m.users.registerUser('Hosted', 'hosted@example.com');
    const code = '123456';
    const now = Math.floor(Date.now() / 1000);
    await queryDb(url, 'insert into member_signin_codes (user_id, code_hash, created_by, created_at, expires_at) values ($1, $2, null, $3, $4)',
      [user.id, createHash('sha256').update(`${user.id}:${code}`).digest('hex'), now, now + 3600]);
    const b = new Browser(m);
    await b.start('hosted@example.com');
    const r = await b.complete(code);
    expect(r.status).toBe(403);
    expect(await errCode(r)).toBe('CODE_INVALID');
    await expect(m.codes.issueMemberSigninCode(user.id, null)).rejects.toThrow(/self-hosted/);
  });

  it('send-login (hosted twin): the dashboard button answers as before; other callers are refused the same way', async () => {
    const { user: op } = await m.users.registerUser('Op2', 'op2@example.com');
    const key = await m.users.generateApiKey(op.id);
    const { user: t } = await m.users.registerUser('Target', 'target@example.com');
    await sendLoginCases(url, m, op.id, key, { id: t.id, email: t.email });
  });

  it('the admin routes are 404 and the Connect page script is CONNECT_SCRIPT byte for byte', async () => {
    const { user } = await m.users.registerUser('Op', 'op@example.com');
    process.env.ADMIN_USER_IDS = user.id;
    const cookie = await m.session.createSession(user.id, 'browser');
    expect((await m.membersRoute.POST(adminReq('POST', '/api/admin/members', { cookie }, { name: 'A', email: 'a@example.com' }))).status).toBe(404);
    expect((await m.codeRoute.POST(adminReq('POST', `/api/admin/users/${user.id}/signin-code`, { cookie }), { params: Promise.resolve({ userId: user.id }) })).status).toBe(404);
    expect(m.connectPage.connectScript()).toBe(m.connectPage.CONNECT_SCRIPT);
    const html = await (await m.connectPageRoute.GET()).text();
    expect(html).toContain(`<script>${m.connectPage.CONNECT_SCRIPT}</script>`);
  });
});
