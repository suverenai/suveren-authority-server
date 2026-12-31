/**
 * Self-hosted: accounts are team only (owner decision 2026-12-10; lib/company-team.ts).
 *
 * Real Postgres, a database of its own per edition, the real `suveren-as` command and the real route handlers.
 * Every self-hosted case has a hosted twin that proves suveren.ai answers exactly as before.
 *
 * Self-hosted:
 *   - the first `create-admin` creates the company team, named after SUVEREN_ISSUER_NAME, as its team admin;
 *   - every later account is a member; no Personal workspace is ever created;
 *   - an existing account an older image left with no workspace is added to the team, with no new key;
 *   - two first accounts at once still make one team;
 *   - creating, leaving and deleting a team are refused with TEAM_ONLY.
 * Hosted twin: create-admin touches no workspace, provisionWorkspace makes a Personal group, the three team actions
 * answer as before.
 */
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { createThrowawayDb, dropThrowawayDb, queryDb } from './helpers/throwaway-db';
import { SUVEREN_AI_SETTINGS, companySettings } from '../test/modes';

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

/** A fresh module registry for one edition, on its own database. */
async function edition(selfHosted: boolean, url: string) {
  vi.resetModules();
  const db0 = await import('../lib/db');
  await db0.closeDb();
  restoreEnv();
  process.env.SUVEREN_DB_URL = url;
  // By the settings' names (src/test/modes.ts): the company default, or suveren.ai's production settings.
  Object.assign(process.env, selfHosted ? companySettings('http://localhost:4100', 'Acme GmbH') : SUVEREN_AI_SETTINGS);
  delete process.env.ADMIN_USER_IDS;
  const cli = await import('../selfhost/cli');
  expect(await cli.runCli(['migrate'], capture().io)).toBe(0);
  return {
    cli,
    db: await import('../lib/db'),
    team: await import('../lib/company-team'),
    users: await import('../lib/users'),
    groupsRoute: await import('../app/api/groups/route'),
    groupRoute: await import('../app/api/groups/[id]/route'),
    leaveRoute: await import('../app/api/groups/[id]/leave/route'),
    mineRoute: await import('../app/api/mandates/mine/route'),
    proposalsRoute: await import('../app/api/proposals/route'),
  };
}

async function createAdminCli(cli: { runCli: (a: string[], io: ReturnType<typeof capture>['io']) => Promise<number> }, email: string, name: string) {
  const c = capture();
  const code = await cli.runCli(['create-admin', '--email', email, '--name', name], c.io);
  const id = c.out.find((l) => l.startsWith('  User id:'))?.split(/\s+/).pop() ?? '';
  const apiKey = c.out.find((l) => l.startsWith('  API key:'))?.split(/\s+/).pop() ?? '';
  return { code, id, apiKey, out: c.out, err: c.err };
}

function req(method: string, path: string, apiKey: string, body?: unknown) {
  return new NextRequest(`http://localhost${path}`, {
    method,
    headers: { 'content-type': 'application/json', 'x-api-key': apiKey },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
}

describe('self-hosted: accounts are team only', () => {
  let url: string;
  let m: Awaited<ReturnType<typeof edition>>;
  let admin: { id: string; apiKey: string };
  let member: { id: string; apiKey: string };

  beforeAll(async () => {
    url = await createThrowawayDb('teamonly_sh');
    m = await edition(true, url);
  }, 60_000);
  afterAll(async () => {
    await m.db.closeDb();
    restoreEnv();
    await dropThrowawayDb(url);
  });

  it('the first create-admin creates the company team, named after SUVEREN_ISSUER_NAME, as its team admin', async () => {
    const r = await createAdminCli(m.cli, 'ops@acme.example', 'Ops');
    expect(r.code).toBe(0);
    admin = { id: r.id, apiKey: r.apiKey };
    expect(r.out).toContain('  Team: Acme GmbH. This account is its team admin.');
    const groups = await queryDb<{ name: string; created_by: string; is_personal: boolean }>(url, 'select name, created_by, is_personal from groups');
    expect(groups).toEqual([{ name: 'Acme GmbH', created_by: admin.id, is_personal: false }]);
  });

  it('a later create-admin account is a member of that team; no Personal workspace exists anywhere', async () => {
    const r = await createAdminCli(m.cli, 'anna@acme.example', 'Anna');
    expect(r.code).toBe(0);
    member = { id: r.id, apiKey: r.apiKey };
    expect(r.out).toContain('  Team: Acme GmbH. This account is a member.');
    const rows = await queryDb<{ user_id: string; domains: string[] }>(url, 'select user_id, domains from group_members order by joined_at, user_id');
    expect(rows).toHaveLength(2);
    expect(rows.find((x) => x.user_id === member.id)?.domains).toEqual([member.id]);
    expect(await queryDb(url, 'select 1 from groups where is_personal')).toEqual([]);
  });

  it('GET /api/groups lists the one team, not personal, admin flag for its admin — same shape as hosted', async () => {
    const res = await m.groupsRoute.GET(req('GET', '/api/groups', member.apiKey));
    expect(res.status).toBe(200);
    const body = await res.json() as { groups: Array<{ name: string; isPersonal?: boolean; isAdmin: boolean; myDomains: string[] }> };
    expect(body.groups).toHaveLength(1);
    expect(body.groups[0]).toMatchObject({ name: 'Acme GmbH', isAdmin: false, myDomains: [member.id] });
    expect(body.groups[0].isPersonal).toBeUndefined();
  });

  it('an account an older image made with no workspace is added to the team; no new key is made', async () => {
    await queryDb(url, `insert into users (id, name, email, api_key_hash, did, status, created_at) values ('old-1', 'Old', 'old@acme.example', 'kept-hash', 'did:key:zOld', 'active', 1)`);
    const c = capture();
    expect(await m.cli.runCli(['create-admin', '--email', 'old@acme.example'], c.io)).toBe(0);
    expect(c.out).toEqual(['old@acme.example already exists and has been added to Acme GmbH. Its API key is unchanged.']);
    expect(c.out.join('\n')).not.toMatch(/API key:/);
    expect(await queryDb(url, `select api_key_hash from users where id = 'old-1'`)).toEqual([{ api_key_hash: 'kept-hash' }]);
    expect(await queryDb(url, `select 1 from group_members where user_id = 'old-1'`)).toHaveLength(1);
    // Already in the team now: a second run refuses, as for any existing account.
    const c2 = capture();
    expect(await m.cli.runCli(['create-admin', '--email', 'old@acme.example'], c2.io)).toBe(1);
    expect(c2.err[0]).toMatch(/already registered/);
  });

  it('creating a team is refused with TEAM_ONLY, and nothing is created', async () => {
    const res = await m.groupsRoute.POST(req('POST', '/api/groups', member.apiKey, { name: 'Side team' }));
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: 'This server has one team. Your administrator adds people to it.', code: 'TEAM_ONLY' });
    expect(await queryDb(url, 'select 1 from groups')).toHaveLength(1);
  });

  it('leaving the team is refused with TEAM_ONLY; the membership stays active', async () => {
    const [{ id }] = await queryDb<{ id: string }>(url, 'select id from groups');
    const res = await m.leaveRoute.POST(req('POST', `/api/groups/${id}/leave`, member.apiKey), { params: Promise.resolve({ id }) });
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: 'You cannot leave the team yourself. Ask your administrator to remove your account.', code: 'TEAM_ONLY' });
    expect(await queryDb(url, 'select status from group_members where user_id = $1', [member.id])).toEqual([{ status: null }]);
  });

  it('deleting the team is refused with TEAM_ONLY, even for its team admin', async () => {
    const [{ id, name }] = await queryDb<{ id: string; name: string }>(url, 'select id, name from groups');
    const res = await m.groupRoute.DELETE(req('DELETE', `/api/groups/${id}`, admin.apiKey, { confirmation: `Delete team ${name}` }), { params: Promise.resolve({ id }) });
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: 'The company team cannot be deleted. Remove accounts one by one instead.', code: 'TEAM_ONLY' });
    expect(await queryDb(url, 'select 1 from groups')).toHaveLength(1);
  });

  it('an account in the team lists its mandates and proposals as usual', async () => {
    expect((await m.mineRoute.GET(req('GET', '/api/mandates/mine', member.apiKey))).status).toBe(200);
    expect((await m.proposalsRoute.GET(req('GET', '/api/proposals?status=committed', member.apiKey))).status).toBe(200);
  });

  it('an account removed from the team gets NO_TEAM, not a 500, on its mandate and proposal lists', async () => {
    const [{ id }] = await queryDb<{ id: string }>(url, 'select id from groups');
    // What the team admin's "remove" does to the row (groups-store disableMember).
    await queryDb(url, `update group_members set status = 'disabled', disabled_at = 1, disabled_by = $1 where group_id = $2 and user_id = $3`, [admin.id, id, member.id]);
    const noTeam = { error: 'Your account is in no team right now. Ask your administrator.', code: 'NO_TEAM' };
    const mine = await m.mineRoute.GET(req('GET', '/api/mandates/mine', member.apiKey));
    expect(mine.status).toBe(403);
    expect(await mine.json()).toEqual(noTeam);
    for (const q of ['', '?status=committed', '?status=rejected', '?approver=me']) {
      const res = await m.proposalsRoute.GET(req('GET', `/api/proposals${q}`, member.apiKey));
      expect(res.status, q).toBe(403);
      expect(await res.json()).toEqual(noTeam);
    }
    await queryDb(url, `update group_members set status = null, disabled_at = null, disabled_by = null where user_id = $1`, [member.id]);
  });

  it('provisionWorkspace (every other account-making path) adds to the team, never a Personal group', async () => {
    const { user } = await m.users.registerUser('Bea', 'bea@acme.example');
    await m.team.provisionWorkspace(user.id, user.name);
    expect(await queryDb(url, 'select 1 from groups where is_personal')).toEqual([]);
    expect(await queryDb(url, 'select 1 from group_members where user_id = $1', [user.id])).toHaveLength(1);
  });
});

describe('self-hosted: two first accounts at once make one team', () => {
  let url: string;
  let m: Awaited<ReturnType<typeof edition>>;
  beforeAll(async () => {
    url = await createThrowawayDb('teamonly_race');
    m = await edition(true, url);
  }, 60_000);
  afterAll(async () => {
    await m.db.closeDb();
    restoreEnv();
    await dropThrowawayDb(url);
  });

  it('one team, one team admin, the other a member', async () => {
    const a = await m.users.registerUser('A', 'a@acme.example');
    const b = await m.users.registerUser('B', 'b@acme.example');
    const [pa, pb] = await Promise.all([m.team.joinCompanyTeam(a.user.id), m.team.joinCompanyTeam(b.user.id)]);
    expect([pa.created, pb.created].filter(Boolean)).toHaveLength(1);
    expect(pa.group.id).toBe(pb.group.id);
    expect(await queryDb(url, 'select 1 from groups')).toHaveLength(1);
    expect(await queryDb(url, 'select 1 from group_members')).toHaveLength(2);
  });
});

describe('hosted twin: suveren.ai is unchanged', () => {
  let url: string;
  let m: Awaited<ReturnType<typeof edition>>;
  beforeAll(async () => {
    url = await createThrowawayDb('teamonly_master');
    m = await edition(false, url);
  }, 60_000);
  afterAll(async () => {
    await m.db.closeDb();
    restoreEnv();
    await dropThrowawayDb(url);
  });

  it('create-admin makes the account and touches no workspace; no Team line', async () => {
    const r = await createAdminCli(m.cli, 'ops@example.com', 'Ops');
    expect(r.code).toBe(0);
    expect(r.out.join('\n')).not.toMatch(/Team:/);
    expect(await queryDb(url, 'select 1 from groups')).toEqual([]);
    // An existing account with no workspace is refused as before (no repair on master).
    const c = capture();
    expect(await m.cli.runCli(['create-admin', '--email', 'ops@example.com'], c.io)).toBe(1);
    expect(await queryDb(url, 'select 1 from group_members')).toEqual([]);
  });

  it('provisionWorkspace makes the Personal workspace, exactly as createPersonalWorkspace did', async () => {
    const { user } = await m.users.registerUser('Pia', 'pia@example.com');
    await m.team.provisionWorkspace(user.id, user.name);
    expect(await queryDb(url, 'select name, is_personal, owner_user_id, allow_lazy_enable from groups where owner_user_id = $1', [user.id]))
      .toEqual([{ name: "Pia's Workspace", is_personal: true, owner_user_id: user.id, allow_lazy_enable: true }]);
    expect(await queryDb(url, 'select domains from group_members where user_id = $1', [user.id])).toEqual([{ domains: ['owner'] }]);
  });

  it('creating, leaving and deleting a team answer as before', async () => {
    const owner = await m.users.registerUser('Tom', 'tom@example.com');
    await m.team.provisionWorkspace(owner.user.id, owner.user.name);
    const ownerKey = await m.users.generateApiKey(owner.user.id);
    const created = await m.groupsRoute.POST(req('POST', '/api/groups', ownerKey, { name: 'Sales' }));
    expect(created.status).toBe(201);
    const { group } = await created.json() as { group: { id: string; name: string } };

    const bob = await m.users.registerUser('Bob', 'bob@example.com');
    await m.team.provisionWorkspace(bob.user.id, bob.user.name);
    const bobKey = await m.users.generateApiKey(bob.user.id);
    await queryDb(url, 'insert into group_members (group_id, user_id, domains, joined_at) values ($1, $2, $3::jsonb, 1)', [group.id, bob.user.id, JSON.stringify([bob.user.id])]);
    const left = await m.leaveRoute.POST(req('POST', `/api/groups/${group.id}/leave`, bobKey), { params: Promise.resolve({ id: group.id }) });
    expect(left.status).toBe(200);

    const deleted = await m.groupRoute.DELETE(req('DELETE', `/api/groups/${group.id}`, ownerKey, { confirmation: 'Delete team Sales' }), { params: Promise.resolve({ id: group.id }) });
    expect(deleted.status).toBe(200);

    // Bob left the team: back in Personal, his lists answer as before.
    expect((await m.mineRoute.GET(req('GET', '/api/mandates/mine', bobKey))).status).toBe(200);
    expect((await m.proposalsRoute.GET(req('GET', '/api/proposals?status=committed', bobKey))).status).toBe(200);
  });
});
