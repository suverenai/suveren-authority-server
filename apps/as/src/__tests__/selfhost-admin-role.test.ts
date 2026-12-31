/**
 * Self-hosted: administrator rights stored in the database (lib/server-admins.ts, api/admin/users/:id/admin).
 *
 * Real Postgres (a database of its own per edition), the real `suveren-as` command and the real route handlers.
 *
 * How the two sources combine (self-hosted): an account is an administrator when its id is in ADMIN_USER_IDS OR it has
 * a `server_admins` row. ADMIN_USER_IDS is the emergency route: it holds whatever the database says, and only the
 * setting can take it away. The last ACTIVE administrator (both sources counted) cannot be removed, suspended or deleted.
 * Every grant and removal is logged.
 * Hosted twin: only ADMIN_USER_IDS counts; a `server_admins` row grants nothing; the route is 404; suspending works as
 * before.
 */
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { NextRequest } from 'next/server';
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
    adminRoute: await import('../app/api/admin/users/[userId]/admin/route'),
    suspendRoute: await import('../app/api/admin/users/[userId]/suspend/route'),
    userRoute: await import('../app/api/admin/users/[userId]/route'),
    invitesRoute: await import('../app/api/admin/invites/route'),
  };
}
type Edition = Awaited<ReturnType<typeof edition>>;

function req(method: string, path: string, auth: { cookie?: string; apiKey?: string; origin?: string }) {
  const headers: Record<string, string> = { 'content-type': 'application/json' };
  if (auth.cookie) headers.cookie = `hap-session=${auth.cookie}`;
  if (auth.apiKey) headers['x-api-key'] = auth.apiKey;
  if (auth.origin) headers.origin = auth.origin;
  return new NextRequest(`http://localhost${path}`, { method, headers, body: method === 'GET' ? undefined : '{}' });
}

async function cliUser(m: Edition, email: string, admin: boolean) {
  const c = capture();
  const args = ['create-user', '--email', email, ...(admin ? ['--admin'] : [])];
  expect(await m.cli.runCli(args, c.io), c.err.join('\n')).toBe(0);
  const id = c.out.find((l) => l.startsWith('  User id:'))!.split(/\s+/).pop()!;
  const apiKey = c.out.find((l) => l.startsWith('  API key:'))?.split(/\s+/).pop() ?? '';
  return { id, apiKey, out: c.out };
}

describe('self-hosted: administrator rights in the database', () => {
  let url: string;
  let m: Edition;
  let ops: { id: string; apiKey: string; browser: string };
  let bea: { id: string; browser: string };

  const grant = (who: string, target: string, auth: { cookie?: string; apiKey?: string; origin?: string } = { cookie: who }) =>
    m.adminRoute.POST(req('POST', `/api/admin/users/${target}/admin`, auth), { params: Promise.resolve({ userId: target }) });
  const remove = (who: string, target: string, auth: { cookie?: string; apiKey?: string; origin?: string } = { cookie: who }) =>
    m.adminRoute.DELETE(req('DELETE', `/api/admin/users/${target}/admin`, auth), { params: Promise.resolve({ userId: target }) });
  const isAdminByRoute = async (apiKey: string) => (await m.invitesRoute.GET(req('GET', '/api/admin/invites', { apiKey }))).status === 200;

  beforeAll(async () => {
    url = await createThrowawayDb('adminrole_sh');
    m = await edition(true, url);
  }, 60_000);
  afterAll(async () => {
    await m.db.closeDb();
    restoreEnv();
    await dropThrowawayDb(url);
  });

  it('create-user --admin stores the role, logs it as the command, and still prints the lines install.sh reads', async () => {
    const r = await cliUser(m, 'ops@acme.example', true);
    ops = { id: r.id, apiKey: r.apiKey, browser: await m.session.createSession(r.id, 'browser', 'passkey') };
    expect(r.out).toContain('This account is an administrator.');
    expect(r.out.some((l) => /^ {2}API key: {2}\S+$/.test(l))).toBe(true);
    expect(r.out).toContain(`  ADMIN_USER_IDS=${r.id}`);
    expect(await queryDb(url, 'select user_id, granted_by from server_admins')).toEqual([{ user_id: r.id, granted_by: null }]);
    expect(await queryDb(url, 'select action, user_email, by_user_id from server_admin_events')).toEqual([
      { action: 'grant', user_email: 'ops@acme.example', by_user_id: null },
    ]);
    // An administrator now, with ADMIN_USER_IDS empty.
    expect(process.env.ADMIN_USER_IDS).toBeUndefined();
    expect(await isAdminByRoute(r.apiKey)).toBe(true);
  });

  it('a member is no administrator; an administrator in person grants the role on the dashboard; it is logged', async () => {
    const r = await cliUser(m, 'bea@acme.example', false);
    bea = { id: r.id, browser: await m.session.createSession(r.id, 'browser', 'passkey') };
    expect(await m.admins.isServerAdmin(bea.id)).toBe(false);
    // Bea cannot make herself an administrator.
    expect((await grant(bea.browser, bea.id)).status).toBe(401);
    const res = await grant(ops.browser, bea.id);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ admin: true, changed: true });
    expect(await m.admins.isServerAdmin(bea.id)).toBe(true);
    expect(await (await grant(ops.browser, bea.id)).json()).toEqual({ admin: true, changed: false });
    const events = await m.admins.recentAdminEvents();
    expect(events[0]).toMatchObject({ action: 'grant', userEmail: 'bea@acme.example', byEmail: 'ops@acme.example' });
    expect(events[0].at).toBeGreaterThan(Date.now() / 1000 - 60);
  });

  it('only the administrator in person: the API key, a gateway session and another site are refused and change nothing', async () => {
    const r = await cliUser(m, 'cem@acme.example', false);
    const gateway = (await m.session.createGatewaySession(ops.id)).token;
    const keyOpened = await m.session.createSession(ops.id, 'browser', 'apikey');
    const before = await queryDb(url, 'select count(*)::int n from server_admin_events');
    for (const [who, auth, status] of [
      ['API key', { apiKey: ops.apiKey }, 403],
      ['gateway session', { cookie: gateway }, 403],
      ['browser session opened with the API key', { cookie: keyOpened }, 403],
      ['another site', { cookie: ops.browser, origin: 'https://evil.example' }, 403],
      ['nobody', {}, 401],
    ] as const) {
      expect((await grant('', r.id, auth)).status, who).toBe(status);
      expect((await remove('', bea.id, auth)).status, who).toBe(status);
    }
    expect(await m.admins.isServerAdmin(r.id)).toBe(false);
    expect(await m.admins.isServerAdmin(bea.id)).toBe(true);
    expect(await queryDb(url, 'select count(*)::int n from server_admin_events')).toEqual(before);
  });

  it('removing: allowed while another active administrator remains; the last one is refused (remove, suspend, delete)', async () => {
    const res = await remove(ops.browser, bea.id);
    expect(await res.json()).toEqual({ admin: false, changed: true });
    expect((await m.admins.recentAdminEvents())[0]).toMatchObject({ action: 'remove', userEmail: 'bea@acme.example', byEmail: 'ops@acme.example' });
    // Ops is the last administrator now.
    const last = await remove(ops.browser, ops.id);
    expect(last.status).toBe(409);
    expect(await last.json()).toEqual({ error: 'This is the last administrator. Make someone else an administrator first.', code: 'LAST_ADMIN' });
    const sus = await m.suspendRoute.POST(req('POST', `/api/admin/users/${ops.id}/suspend`, { cookie: ops.browser }), { params: Promise.resolve({ userId: ops.id }) });
    expect(sus.status).toBe(409);
    // An administrator may remove herself while another remains.
    await grant(ops.browser, bea.id);
    expect(await (await remove(bea.browser, bea.id)).json()).toEqual({ admin: false, changed: true });
    expect(await m.admins.isServerAdmin(bea.id)).toBe(false);
    expect(await queryDb(url, `select status from users where id = $1`, [ops.id])).toEqual([{ status: 'active' }]);
  });

  it('a suspended administrator does not count: the last ACTIVE one stays protected', async () => {
    await grant(ops.browser, bea.id);
    const bs = await m.suspendRoute.POST(req('POST', `/api/admin/users/${bea.id}/suspend`, { cookie: ops.browser }), { params: Promise.resolve({ userId: bea.id }) });
    expect(bs.status).toBe(200);
    expect((await remove(ops.browser, ops.id)).status).toBe(409);
    const del = await m.userRoute.DELETE(req('DELETE', `/api/admin/users/${ops.id}`, { cookie: ops.browser }), { params: Promise.resolve({ userId: ops.id }) });
    expect(del.status).toBe(400); // own account: refused before the guard, as before
    await queryDb(url, `update users set status = 'active' where id = $1`, [bea.id]);
    // Now Bea (active again) deletes Ops: allowed, one administrator remains.
    const beaKey = await m.users.generateApiKey(bea.id);
    const ok = await m.userRoute.DELETE(req('DELETE', `/api/admin/users/${ops.id}`, { cookie: bea.browser }), { params: Promise.resolve({ userId: ops.id }) });
    expect(ok.status).toBe(200);
    expect(await queryDb(url, 'select user_id from server_admins')).toEqual([{ user_id: bea.id }]);
    // The log keeps the lines about the deleted account.
    expect((await queryDb(url, `select count(*)::int n from server_admin_events where user_email = 'ops@acme.example'`))[0]).toEqual({ n: 1 });
    // Bea is the last one now: removing her role is refused.
    expect((await remove(bea.browser, bea.id)).status).toBe(409);
    ops = { id: bea.id, apiKey: beaKey, browser: bea.browser };
  });

  it('ADMIN_USER_IDS: an id there is an administrator without a row, keeps it whatever the dashboard does, and counts for the last-admin rule', async () => {
    const eve = await cliUser(m, 'eve@acme.example', false);
    const eveKey = await m.users.generateApiKey(eve.id);
    expect(await isAdminByRoute(eveKey)).toBe(false);
    process.env.ADMIN_USER_IDS = eve.id;
    try {
      expect(await isAdminByRoute(eveKey)).toBe(true);
      // The dashboard cannot take it away.
      const r = await remove(ops.browser, eve.id);
      expect(r.status).toBe(409);
      expect((await r.json()).code).toBe('SET_ON_SERVER');
      // With Eve (setting) active, the last database administrator may go.
      expect(await (await remove(ops.browser, ops.id)).json()).toEqual({ admin: false, changed: true });
      expect(await queryDb(url, 'select count(*)::int n from server_admins')).toEqual([{ n: 0 }]);
      // Eve alone, through the setting, is the last one: she cannot be suspended.
      const eveBrowser = await m.session.createSession(eve.id, 'browser', 'passkey');
      const s = await m.suspendRoute.POST(req('POST', `/api/admin/users/${eve.id}/suspend`, { cookie: eveBrowser }), { params: Promise.resolve({ userId: eve.id }) });
      expect(s.status).toBe(409);
      // Eve grants Ops again on the dashboard.
      expect((await grant(eveBrowser, ops.id)).status).toBe(200);
    } finally {
      delete process.env.ADMIN_USER_IDS;
    }
    expect(await isAdminByRoute(eveKey)).toBe(false);
    expect(await m.admins.isServerAdmin(ops.id)).toBe(true);
  });

  it('an install from before (ADMIN_USER_IDS only, no rows) keeps working unchanged', async () => {
    const legacy = await m.users.registerUser('Legacy', 'legacy@acme.example');
    const key = await m.users.generateApiKey(legacy.user.id);
    process.env.ADMIN_USER_IDS = legacy.user.id;
    try {
      expect(await isAdminByRoute(key)).toBe(true);
      expect(await queryDb(url, 'select 1 from server_admins where user_id = $1', [legacy.user.id])).toEqual([]);
    } finally {
      delete process.env.ADMIN_USER_IDS;
    }
  });

  it('an unknown account is 404', async () => {
    expect((await grant(ops.browser, 'nobody')).status).toBe(404);
    expect((await remove(ops.browser, 'nobody')).status).toBe(404);
  });
});

describe('hosted twin: administrators are ADMIN_USER_IDS only, as before', () => {
  let url: string;
  let m: Edition;

  beforeAll(async () => {
    url = await createThrowawayDb('adminrole_hosted');
    m = await edition(false, url);
  }, 60_000);
  afterAll(async () => {
    await m.db.closeDb();
    restoreEnv();
    await dropThrowawayDb(url);
  });

  it('a server_admins row grants nothing; the route is 404; the last env administrator can be suspended as before', async () => {
    const { user } = await m.users.registerUser('Op', 'op@example.com');
    const key = await m.users.generateApiKey(user.id);
    await queryDb(url, 'insert into server_admins (user_id, granted_by, granted_at) values ($1, null, 1)', [user.id]);
    expect((await m.invitesRoute.GET(req('GET', '/api/admin/invites', { apiKey: key }))).status).toBe(401);
    expect(await m.admins.isServerAdmin(user.id)).toBe(false);
    process.env.ADMIN_USER_IDS = user.id;
    try {
      expect((await m.invitesRoute.GET(req('GET', '/api/admin/invites', { apiKey: key }))).status).toBe(200);
      const cookie = await m.session.createSession(user.id, 'browser');
      expect((await m.adminRoute.POST(req('POST', `/api/admin/users/${user.id}/admin`, { cookie }), { params: Promise.resolve({ userId: user.id }) })).status).toBe(404);
      const { user: other } = await m.users.registerUser('Other', 'other@example.com');
      process.env.ADMIN_USER_IDS = other.id;
      const otherBrowser = await m.session.createSession(other.id, 'browser', 'passkey');
      // Hosted: suspending the only administrator is not refused (unchanged behaviour).
      const s = await m.suspendRoute.POST(req('POST', `/api/admin/users/${other.id}/suspend`, { cookie: otherBrowser }), { params: Promise.resolve({ userId: other.id }) });
      expect(s.status).toBe(200);
    } finally {
      delete process.env.ADMIN_USER_IDS;
    }
    await expect(m.admins.grantServerAdmin(user.id, null)).rejects.toThrow(/self-hosted/);
    expect(await m.admins.recentAdminEvents()).toEqual([]);
  });
});
