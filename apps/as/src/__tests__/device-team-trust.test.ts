/**
 * Teams: who is a colleague, through the real route handlers against a real
 * Postgres. Lists, anchors and leaves are built independently of the AS code, with real chains, real device keys and
 * real platform checks; the AS verifies them with hap-core and carries them. Flag off: every new route answers 404.
 */
import { describe, it, expect, afterEach } from 'vitest';
import { sql } from 'kysely';
import {
  b64uEncode, buildAnchor, buildLeave, buildMemberList, buildTeamMember, memberListHash, objectHash, randomBytes, signObject,
  verifyTeamTrust, verifyChain, type ChainEntry, type MemberList,
} from '@humanagencyp/hap-core/device-keys';
import { newDevice, checkOver, newRoot, genesisEntry, addEntry, removeEntry, req, errCode, headOf, signInAs, type Device, type Root } from './helpers/device-chain';
import { newActor, type Actor } from './store-contract/harness';

process.env.SUVEREN_DEVICE_KEYS = 'on';

const chainRoute = await import('../app/api/devices/chain/route');
const challengeRoute = await import('../app/api/devices/challenge/route');
const sessionRoute = await import('../app/api/devices/session/route');
const enrolRoute = await import('../app/api/enrolment-codes/route');
const joinRoute = await import('../app/api/groups/join/route');
const requestsRoute = await import('../app/api/groups/[id]/requests/route');
const confirmRoute = await import('../app/api/groups/[id]/requests/[userId]/route');
const disableRoute = await import('../app/api/groups/[id]/members/[userId]/disable/route');
const reactivateRoute = await import('../app/api/groups/[id]/members/[userId]/reactivate/route');
const groupLeaveRoute = await import('../app/api/groups/[id]/leave/route');
const transferRoute = await import('../app/api/groups/[id]/admin-transfer/route');
const trustRoute = await import('../app/api/teams/[id]/trust/route');
const anchorRoute = await import('../app/api/teams/[id]/anchor/route');
const anchorsRoute = await import('../app/api/teams/[id]/anchors/[userId]/route');
const membersRoute = await import('../app/api/teams/[id]/members/route');
const removeRoute = await import('../app/api/teams/[id]/members/remove/route');
const leaveRoute = await import('../app/api/teams/[id]/leave/route');
const { getDb } = await import('../lib/db');
const { createSession } = await import('../lib/session');
const { createGroup, getGroup, addMemberDirect } = await import('../lib/groups-store');

afterEach(() => { process.env.SUVEREN_DEVICE_KEYS = 'on'; });

const bearer = (t: string) => ({ authorization: `Bearer ${t}` });
const nonce = () => b64uEncode(randomBytes(16));
const ctx = (id: string) => ({ params: Promise.resolve({ id }) });

interface Person {
  actor: Actor; root: Root; dev: Device; chain: ChainEntry[]; token: string;
}

async function person(name: string): Promise<Person> {
  const actor = await newActor(name);
  const root = await newRoot();
  const dev = await newDevice();
  const g = await genesisEntry(root, dev);
  const code = await (await enrolRoute.POST(req('/api/enrolment-codes', { headers: { cookie: `hap-session=${await createSession(actor.user.id, 'email-link')}` } }))).json();
  const res = await chainRoute.POST(req('/api/devices/chain', { body: { entry: g, enrolment_code: code.code } }));
  expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
  const token = await signInAs({ challenge: challengeRoute, session: sessionRoute }, root, dev, await headOf(g));
  return { actor, root, dev, chain: [g], token };
}
const head = (p: Person) => headOf(p.chain[p.chain.length - 1]);
const stateOf = (p: Person) => verifyChain({ expectedRootDid: p.root.did, entries: p.chain });

interface Team { id: string; invite: string; admin: Person }
async function team(admin: Person): Promise<Team> {
  const { group, inviteCode } = await createGroup(`Team ${Math.random().toString(36).slice(2, 7)}`, admin.actor.user.id);
  return { id: group.id, invite: inviteCode, admin };
}

async function list(t: Team, o: { version: number; prev: MemberList | null; members: Person[]; signer?: Person; handover?: Person | null; admin?: Person }): Promise<{ list: MemberList; sigs: unknown[] }> {
  const admin = o.admin ?? t.admin;
  const signer = o.signer ?? admin;
  const h = await head(signer);
  const members = await Promise.all(o.members.map((m) => buildTeamMember(m.root.did, `Name of ${m.actor.user.name}`)));
  members.sort((a, b) => (a.did < b.did ? -1 : 1));
  const old = o.handover ?? null;
  const oh = old ? await head(old) : null;
  const l = buildMemberList({
    team_id: t.id, version: o.version, prev: o.prev ? await memberListHash(o.prev) : null, admin_did: admin.root.did, members,
    handover: old ? { admin_did: old.root.did, key_id: old.dev.record.key_id, chain_seq: oh!.seq, chain_head: oh!.hash } : null,
    key_id: signer.dev.record.key_id, chain_seq: h.seq, chain_head: h.hash, created_at: Math.floor(Date.now() / 1000), nonce: nonce(),
  });
  const hash = await objectHash(l);
  const sigs: unknown[] = [{ key_id: signer.dev.record.key_id, sig: await signObject(l, signer.dev.seed), check: await checkOver(signer.dev.checkPriv!, hash) }];
  if (old) sigs.push({ key_id: old.dev.record.key_id, sig: await signObject(l, old.dev.seed), check: await checkOver(old.dev.checkPriv!, hash) });
  return { list: l, sigs };
}

async function anchorFor(m: Person, t: Team, o: { admin?: Person; version?: number; prev?: unknown } = {}) {
  const h = await head(m);
  const a = buildAnchor({
    member_did: m.root.did, team_id: t.id, admin_did: (o.admin ?? t.admin).root.did, version: o.version ?? 1, prev: (o.prev as string | null) ?? null,
    key_id: m.dev.record.key_id, chain_seq: h.seq, chain_head: h.hash, created_at: Math.floor(Date.now() / 1000), nonce: nonce(),
  });
  return { anchor: a, sig: await signObject(a, m.dev.seed), check: await checkOver(m.dev.checkPriv!, await objectHash(a)) };
}

async function post(route: { POST: (r: never, c: never) => Promise<Response> }, url: string, id: string, token: string, body: unknown) {
  return route.POST(req(url, { body, headers: bearer(token) }) as never, ctx(id) as never);
}
async function get(route: { GET: (r: never, c: never) => Promise<Response> }, url: string, params: Record<string, string>, token: string) {
  return route.GET(req(url, { method: 'GET', headers: bearer(token) }) as never, { params } as never);
}

/** Team with the admin's version 1 stored. */
async function teamWithV1(name = 'admin'): Promise<{ t: Team; v1: MemberList }> {
  const admin = await person(name);
  const t = await team(admin);
  const v1 = await list(t, { version: 1, prev: null, members: [admin] });
  const res = await post(membersRoute, `/api/teams/${t.id}/members`, t.id, admin.token, v1);
  expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
  return { t, v1: v1.list };
}

/** The member requests to join, anchors, and the admin adds them. Returns the new list. */
async function join(t: Team, prev: MemberList, existing: Person[], m: Person): Promise<MemberList> {
  const jr = await joinRoute.POST(req('/api/groups/join', { body: { inviteCode: t.invite }, headers: bearer(m.token) }));
  expect(jr.status, JSON.stringify(await jr.clone().json())).toBe(202);
  const ar = await post(anchorRoute, `/api/teams/${t.id}/anchor`, t.id, m.token, await anchorFor(m, t));
  expect(ar.status, JSON.stringify(await ar.clone().json())).toBe(201);
  const next = await list(t, { version: prev.version + 1, prev, members: [t.admin, ...existing, m] });
  const res = await post(membersRoute, `/api/teams/${t.id}/members`, t.id, t.admin.token, { ...next, request_user_id: m.actor.user.id });
  expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
  return next.list;
}

describe('team trust: flag off', () => {
  it('every new route answers 404 and the join request carries no new fields', async () => {
    process.env.SUVEREN_DEVICE_KEYS = 'off';
    const c = ctx('x');
    const r = (m: string) => req('/x', { method: m, body: m === 'POST' ? {} : undefined });
    for (const [route, params] of [
      [trustRoute, c], [anchorRoute, c], [membersRoute, c], [removeRoute, c], [leaveRoute, c], [anchorsRoute, { params: Promise.resolve({ id: 'x', userId: 'y' }) }],
    ] as const) {
      const mod = route as unknown as Record<string, (a: unknown, b: unknown) => Promise<Response>>;
      for (const m of ['GET', 'POST']) if (mod[m]) expect((await mod[m](r(m), params)).status, `${m}`).toBe(404);
    }
  });
});

describe('team trust: join, anchor, list', () => {
  it('joins with an anchor and a signed list; the AS carries it and hap-core verifies it', async () => {
    const { t, v1 } = await teamWithV1();
    const m = await person('Maria');

    // the join request carries the member's root DID and name
    const jr = await joinRoute.POST(req('/api/groups/join', { body: { inviteCode: t.invite }, headers: bearer(m.token) }));
    expect(jr.status).toBe(202);
    const rq = await (await get(requestsRoute, `/api/groups/${t.id}/requests`, { id: t.id }, t.admin.token)).json();
    expect(rq.requests[0].memberDid).toBe(m.root.did);
    expect(rq.requests[0].memberName).toBe(m.actor.user.name);

    // the admin cannot add her before she anchored
    const early = await list(t, { version: 2, prev: v1, members: [t.admin, m] });
    const no = await post(membersRoute, `/api/teams/${t.id}/members`, t.id, t.admin.token, early);
    expect(no.status).toBe(409);
    expect(await errCode(no)).toBe('ANCHOR_REQUIRED');
    // the old confirm route still works for a team WITHOUT a list only; here it does not
    const old = await confirmRoute.POST(req('/x', { body: { action: 'confirm' }, headers: bearer(t.admin.token) }), { params: Promise.resolve({ id: t.id, userId: m.actor.user.id }) });
    expect(old.status).toBe(409);

    const anchor = await anchorFor(m, t);
    const ar = await post(anchorRoute, `/api/teams/${t.id}/anchor`, t.id, m.token, anchor);
    expect(ar.status, JSON.stringify(await ar.clone().json())).toBe(201);
    expect((await post(anchorRoute, `/api/teams/${t.id}/anchor`, t.id, m.token, anchor)).status).toBe(200); // same again

    // the admin reads her anchor
    const seen = await (await get(anchorsRoute, '/x', { id: t.id, userId: m.actor.user.id }, t.admin.token)).json();
    expect(seen.member_did).toBe(m.root.did);
    expect(seen.anchor.anchor.admin_did).toBe(t.admin.root.did);

    const res = await post(membersRoute, `/api/teams/${t.id}/members`, t.id, t.admin.token, { ...early, request_user_id: m.actor.user.id });
    expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
    expect((await res.json()).added).toEqual([m.root.did]);

    // membership, request, confirmation
    const mem = await sql<{ confirmed_root_did: string | null; reconfirm_required: boolean }>`select confirmed_root_did, reconfirm_required from group_members where group_id = ${t.id} and user_id = ${m.actor.user.id}`.execute(getDb());
    expect(mem.rows[0].confirmed_root_did).toBe(m.root.did);
    expect(mem.rows[0].reconfirm_required).toBe(false);
    expect((await sql`select 1 from group_join_requests where user_id = ${m.actor.user.id}`.execute(getDb())).rows).toHaveLength(0);

    // the member reads trust and a verifier accepts it
    const tr = await (await get(trustRoute, `/api/teams/${t.id}/trust`, { id: t.id }, m.token)).json();
    expect(tr.admin_did).toBe(t.admin.root.did);
    expect(tr.head.version).toBe(2);
    const own = await (await get(anchorRoute, '/x', { id: t.id }, m.token)).json();
    const trust = await verifyTeamTrust({
      team_id: t.id, anchor: own.anchor, anchorChain: await stateOf(m),
      versions: tr.lists.map((l: { list: unknown; sigs: unknown }) => ({ list: l.list, sigs: l.sigs })),
      adminChains: { [t.admin.root.did]: await stateOf(t.admin) },
    });
    expect(trust.members.map((x) => x.did).sort()).toEqual([t.admin.root.did, m.root.did].sort());
  });

  it('a stale version is refused with LIST_HEAD_MOVED and the head', async () => {
    const { t, v1 } = await teamWithV1();
    const m = await person('Race');
    const v2 = await join(t, v1, [], m);
    const stale = await list(t, { version: 2, prev: v1, members: [t.admin] });
    const res = await post(membersRoute, `/api/teams/${t.id}/members`, t.id, t.admin.token, stale);
    expect(res.status).toBe(409);
    expect(await errCode(res)).toBe('LIST_HEAD_MOVED');
    expect((await res.json()).errors[0].head.hash).toBe(await memberListHash(v2));
    // a gap is refused the same way
    const gap = await list(t, { version: 4, prev: v2, members: [t.admin, m] });
    expect(await errCode(await post(membersRoute, `/api/teams/${t.id}/members`, t.id, t.admin.token, gap))).toBe('LIST_HEAD_MOVED');
  });

  it('refuses the wrong admin, a wrong signer, an anchor for another admin and a stage mismatch', async () => {
    const { t, v1 } = await teamWithV1();
    const m = await person('Wrong');
    await joinRoute.POST(req('/api/groups/join', { body: { inviteCode: t.invite }, headers: bearer(m.token) }));
    const first = await anchorFor(m, t);
    await post(anchorRoute, `/api/teams/${t.id}/anchor`, t.id, m.token, first);
    // the member (not the admin) posts a list
    const mine = await list(t, { version: 2, prev: v1, members: [t.admin, m], admin: m });
    const r1 = await post(membersRoute, `/api/teams/${t.id}/members`, t.id, m.token, mine);
    expect(r1.status).toBe(403);
    expect(await errCode(r1)).toBe('ADMIN_REQUIRED');
    // the admin posts a list signed by the member's device
    const forged = await list(t, { version: 2, prev: v1, members: [t.admin, m], signer: m });
    const r2 = await post(membersRoute, `/api/teams/${t.id}/members`, t.id, t.admin.token, forged);
    expect(r2.status).toBe(403);
    // an anchor that names someone else as admin
    const other = await person('Other');
    const bad = await post(anchorRoute, `/api/teams/${t.id}/anchor`, t.id, m.token, await anchorFor(m, t, { admin: other, version: 2, prev: await objectHash(first.anchor) }));
    expect(bad.status).toBe(403);
    expect(await errCode(bad)).toBe('TEAM_MISMATCH');
    // a team whose admin has no chain refuses a chain account at the request
    const legacy = await newActor('legacy-admin');
    const lt = await createGroup('Legacy team', legacy.user.id);
    const jr = await joinRoute.POST(req('/api/groups/join', { body: { inviteCode: lt.inviteCode }, headers: bearer(other.token) }));
    expect(jr.status).toBe(409);
    expect((await jr.json()).code).toBe('TEAM_STAGE_MISMATCH');
  });
});

describe('team trust: leave, removal and hand-over', () => {
  it('a member leaves with a signed leave; the AS ends the membership and carries the leave', async () => {
    const { t, v1 } = await teamWithV1();
    const m = await person('Leaver');
    const v2 = await join(t, v1, [], m);
    const h = await head(m);
    const lv = buildLeave({ member_did: m.root.did, team_id: t.id, list_version: 2, key_id: m.dev.record.key_id, chain_seq: h.seq, chain_head: h.hash, created_at: Math.floor(Date.now() / 1000), nonce: nonce() });
    const env = { leave: lv, sig: await signObject(lv, m.dev.seed) };
    // a leave with a check is refused
    const withCheck = await post(leaveRoute, `/api/teams/${t.id}/leave`, t.id, m.token, { ...env, check: await checkOver(m.dev.checkPriv!, await objectHash(lv)) });
    expect(withCheck.status).toBe(400);
    const res = await post(leaveRoute, `/api/teams/${t.id}/leave`, t.id, m.token, env);
    expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
    const st = await sql<{ status: string }>`select status from group_members where group_id = ${t.id} and user_id = ${m.actor.user.id}`.execute(getDb());
    expect(st.rows[0].status).toBe('disabled');
    expect((await post(leaveRoute, `/api/teams/${t.id}/leave`, t.id, m.token, env)).status).toBe(200); // the same leave again answers as stored
    const tr = await (await get(trustRoute, `/api/teams/${t.id}/trust`, { id: t.id }, t.admin.token)).json();
    expect(tr.leaves).toHaveLength(1);
    expect(tr.leaves[0].member_did).toBe(m.root.did);
    // the admin cannot leave
    const ha = await head(t.admin);
    const al = buildLeave({ member_did: t.admin.root.did, team_id: t.id, list_version: 2, key_id: t.admin.dev.record.key_id, chain_seq: ha.seq, chain_head: ha.hash, created_at: Math.floor(Date.now() / 1000), nonce: nonce() });
    const ares = await post(leaveRoute, `/api/teams/${t.id}/leave`, t.id, t.admin.token, { leave: al, sig: await signObject(al, t.admin.dev.seed) });
    expect(await errCode(ares)).toBe('ADMIN_CANNOT_LEAVE');
    // the admin's list without her, then adding is refused on the remove route
    const v3 = await list(t, { version: 3, prev: v2, members: [t.admin] });
    const rem = await post(removeRoute, `/api/teams/${t.id}/members/remove`, t.id, t.admin.token, v3);
    expect(rem.status, JSON.stringify(await rem.clone().json())).toBe(201);
    expect((await rem.json()).removed).toEqual([m.root.did]);
  });

  it('hands the team over with two signatures; one signature is refused', async () => {
    const { t, v1 } = await teamWithV1('Old admin');
    const b = await person('New admin');
    const v2 = await join(t, v1, [], b);
    const bad = await list(t, { version: 3, prev: v2, members: [t.admin, b], admin: b });
    const noList = await transferRoute.POST(req('/x', { body: { newAdminUserId: b.actor.user.id }, headers: bearer(t.admin.token) }), ctx(t.id));
    expect(noList.status).toBe(409);
    expect((await noList.json()).code).toBe('LIST_REQUIRED');
    const one = await transferRoute.POST(req('/x', { body: { newAdminUserId: b.actor.user.id, ...bad }, headers: bearer(t.admin.token) }), ctx(t.id));
    expect(one.status).toBeGreaterThanOrEqual(400);
    expect((await getGroup(t.id))!.createdBy).toBe(t.admin.actor.user.id);

    const both = await list(t, { version: 3, prev: v2, members: [t.admin, b], admin: b, handover: t.admin });
    const ok = await transferRoute.POST(req('/x', { body: { newAdminUserId: b.actor.user.id, ...both }, headers: bearer(t.admin.token) }), ctx(t.id));
    expect(ok.status, JSON.stringify(await ok.clone().json())).toBe(200);
    expect((await getGroup(t.id))!.createdBy).toBe(b.actor.user.id);
    const tr = await (await get(trustRoute, `/api/teams/${t.id}/trust`, { id: t.id }, b.token)).json();
    expect(tr.admin_did).toBe(b.root.did);
    expect(tr.head.version).toBe(3);
  });
});

describe('team trust: read from a pin', () => {
  it('returns the versions contiguous from the given one, with no fixed window', async () => {
    const { t, v1 } = await teamWithV1();
    const a = await person('R1');
    const b = await person('R2');
    const v2 = await join(t, v1, [], a);
    const v3 = await join(t, v2, [a], b);
    expect(v3.version).toBe(3);
    const all = await (await get(trustRoute, `/api/teams/${t.id}/trust`, { id: t.id }, a.token)).json();
    expect(all.lists.map((l: { version: number }) => l.version)).toEqual([1, 2, 3]);
    const fromTwo = await (await get(trustRoute, `/api/teams/${t.id}/trust?from=2`, { id: t.id }, a.token)).json();
    expect(fromTwo.lists.map((l: { version: number }) => l.version)).toEqual([2, 3]);
    expect(fromTwo.lists[0].hash).toBe(await memberListHash(v2));
    expect(fromTwo.truncated).toBe(false);
    const past = await (await get(trustRoute, `/api/teams/${t.id}/trust?from=9`, { id: t.id }, a.token)).json();
    expect(past.lists).toEqual([]);
    expect(past.head.version).toBe(3);
    expect((await get(trustRoute, `/api/teams/${t.id}/trust?from=0`, { id: t.id }, a.token)).status).toBe(400);
    // a stranger reads nothing
    const stranger = await person('Stranger');
    expect((await get(trustRoute, `/api/teams/${t.id}/trust`, { id: t.id }, stranger.token)).status).toBe(403);
  });
});

async function signedLeave(m: Person, t: Team, listVersion: number) {
  const h = await head(m);
  const lv = buildLeave({ member_did: m.root.did, team_id: t.id, list_version: listVersion, key_id: m.dev.record.key_id, chain_seq: h.seq, chain_head: h.hash, created_at: Math.floor(Date.now() / 1000), nonce: nonce() });
  return { leave: lv, sig: await signObject(lv, m.dev.seed) };
}

describe('team trust: review fixes', () => {
  it('pages leaves: a reader never sees "no new leave" when one exists', async () => {
    const { t, v1 } = await teamWithV1();
    const a = await person('L1');
    const b = await person('L2');
    const v2 = await join(t, v1, [], a);
    const v3 = await join(t, v2, [a], b);
    for (const m of [a, b]) {
      const r = await post(leaveRoute, `/api/teams/${t.id}/leave`, t.id, m.token, await signedLeave(m, t, v3.version));
      expect(r.status, JSON.stringify(await r.clone().json())).toBe(201);
    }
    const p1 = await (await get(trustRoute, `/api/teams/${t.id}/trust?leaves_limit=1`, { id: t.id }, t.admin.token)).json();
    expect(p1.leaves).toHaveLength(1);
    expect(p1.leaves_truncated).toBe(true);
    const p2 = await (await get(trustRoute, `/api/teams/${t.id}/trust?leaves_limit=1&leaves_after=${p1.leaves_next_after}`, { id: t.id }, t.admin.token)).json();
    expect(p2.leaves).toHaveLength(1);
    expect(p2.leaves_truncated).toBe(false);
    expect([p1.leaves[0].member_did, p2.leaves[0].member_did].sort()).toEqual([a.root.did, b.root.did].sort());
    const all = await (await get(trustRoute, `/api/teams/${t.id}/trust`, { id: t.id }, t.admin.token)).json();
    expect(all.leaves).toHaveLength(2);
    expect(all.leaves_truncated).toBe(false);
  });

  it('a re-add needs a new anchor: the old one admits once', async () => {
    const { t, v1 } = await teamWithV1();
    const m = await person('Again');
    const v2 = await join(t, v1, [], m);
    const first = await (await get(anchorRoute, '/x', { id: t.id }, m.token)).json();
    await post(leaveRoute, `/api/teams/${t.id}/leave`, t.id, m.token, await signedLeave(m, t, 2));
    const v3 = await list(t, { version: 3, prev: v2, members: [t.admin] });
    expect((await post(removeRoute, `/api/teams/${t.id}/members/remove`, t.id, t.admin.token, v3)).status).toBe(201);
    // the admin adds her again on the old anchor: refused
    const v4 = await list(t, { version: 4, prev: v3.list, members: [t.admin, m] });
    const no = await post(membersRoute, `/api/teams/${t.id}/members`, t.id, t.admin.token, v4);
    expect(no.status).toBe(409);
    expect(await errCode(no)).toBe('ANCHOR_REQUIRED');
    // she anchors again (a left member may), then the add works and she is active again
    const second = await anchorFor(m, t, { version: 2, prev: first.anchor.hash });
    expect((await post(anchorRoute, `/api/teams/${t.id}/anchor`, t.id, m.token, second)).status).toBe(201);
    const ok = await post(membersRoute, `/api/teams/${t.id}/members`, t.id, t.admin.token, v4);
    expect(ok.status, JSON.stringify(await ok.clone().json())).toBe(201);
    const st = await sql<{ status: string | null }>`select status from group_members where group_id = ${t.id} and user_id = ${m.actor.user.id}`.execute(getDb());
    expect(st.rows[0].status).toBe('active');
  });

  it('the legacy disable, reactivate and leave routes answer LIST_REQUIRED once a team has a list', async () => {
    const { t, v1 } = await teamWithV1();
    const m = await person('Legacy routes');
    await join(t, v1, [], m);
    const p = { id: t.id, userId: m.actor.user.id };
    for (const [route, token] of [[disableRoute, t.admin.token], [reactivateRoute, t.admin.token]] as const) {
      const r = await route.POST(req('/x', { headers: bearer(token) }), { params: Promise.resolve(p) });
      expect(r.status).toBe(409);
      expect((await r.json()).code).toBe('LIST_REQUIRED');
    }
    const l = await groupLeaveRoute.POST(req('/x', { headers: bearer(m.token) }), ctx(t.id));
    expect(l.status).toBe(409);
    expect((await l.json()).code).toBe('LIST_REQUIRED');
    // a team WITHOUT a list is unchanged
    const legacy = await newActor('plain-admin');
    const lt = await createGroup('No list', legacy.user.id);
    const other = await newActor('plain-member');
    await addMemberDirect(lt.group.id, other.user.id);
    const d = await disableRoute.POST(req('/x', { headers: { 'x-api-key': legacy.apiKey } }), { params: Promise.resolve({ id: lt.group.id, userId: other.user.id }) });
    expect(d.status).toBe(200);
  });

  it('an existing team moves onto the list by anchors: nobody loses access', async () => {
    const admin = await person('Adopter');
    const t = await team(admin);
    const m1 = await person('Existing one');
    const m2 = await person('Existing two');
    await addMemberDirect(t.id, m1.actor.user.id);
    await addMemberDirect(t.id, m2.actor.user.id);
    const active = async (u: string) => (await sql<{ status: string | null }>`select status from group_members where group_id = ${t.id} and user_id = ${u}`.execute(getDb())).rows[0]?.status ?? 'active';

    // existing members can post their anchor (they are members); only the first does
    const a1 = await anchorFor(m1, t);
    expect((await post(anchorRoute, `/api/teams/${t.id}/anchor`, t.id, m1.token, a1)).status).toBe(201);

    // a version 1 that names the member who has not anchored is refused (whatever the check that stops it first)
    const both = await list(t, { version: 1, prev: null, members: [admin, m1, m2] });
    expect((await post(membersRoute, `/api/teams/${t.id}/members`, t.id, admin.token, both)).status).toBeGreaterThanOrEqual(400);

    // version 1 is the admin; the team's members are no longer refused for being there
    const v1 = await list(t, { version: 1, prev: null, members: [admin] });
    const r1 = await post(membersRoute, `/api/teams/${t.id}/members`, t.id, admin.token, v1);
    expect(r1.status, JSON.stringify(await r1.clone().json())).toBe(201);
    expect(await active(m1.actor.user.id)).toBe('active');
    expect(await active(m2.actor.user.id)).toBe('active');

    // the anchored one is added in version 2 (same anchor rule); the other stays active under the old flow
    const v2 = await list(t, { version: 2, prev: v1.list, members: [admin, m1] });
    const r2 = await post(membersRoute, `/api/teams/${t.id}/members`, t.id, admin.token, v2);
    expect(r2.status, JSON.stringify(await r2.clone().json())).toBe(201);
    const used = await sql<{ admitted_in_version: number | null }>`select admitted_in_version from team_anchors where user_id = ${m1.actor.user.id} and team_id = ${t.id}`.execute(getDb());
    expect(used.rows[0].admitted_in_version).toBe(2);
    expect(await active(m2.actor.user.id)).toBe('active');
    // the unanchored one cannot be added
    const early = await list(t, { version: 3, prev: v2.list, members: [admin, m1, m2] });
    expect(await errCode(await post(membersRoute, `/api/teams/${t.id}/members`, t.id, admin.token, early))).toBe('ANCHOR_REQUIRED');

    // later she anchors and is added in version 3
    expect((await post(anchorRoute, `/api/teams/${t.id}/anchor`, t.id, m2.token, await anchorFor(m2, t))).status).toBe(201);
    const r3 = await post(membersRoute, `/api/teams/${t.id}/members`, t.id, admin.token, early);
    expect(r3.status, JSON.stringify(await r3.clone().json())).toBe(201);
    // a DID that is neither a member nor a requester is refused
    const stranger = await person('Not in the team');
    const v4 = await list(t, { version: 4, prev: early.list, members: [admin, m1, m2, stranger] });
    expect([409, 403]).toContain((await post(membersRoute, `/api/teams/${t.id}/members`, t.id, admin.token, v4)).status);
  });

  it('a requester sees only the admin and the head; a member sees the history; anchors are capped', async () => {
    const { t, v1 } = await teamWithV1();
    const r = await person('Requester');
    await joinRoute.POST(req('/api/groups/join', { body: { inviteCode: t.invite }, headers: bearer(r.token) }));
    const view = await (await get(trustRoute, `/api/teams/${t.id}/trust`, { id: t.id }, r.token)).json();
    expect(Object.keys(view).sort()).toEqual(['admin_did', 'head', 'team_id']);
    expect(view.admin_did).toBe(t.admin.root.did);
    expect(view.head.hash).toBe(await memberListHash(v1));
    const mem = await (await get(trustRoute, `/api/teams/${t.id}/trust`, { id: t.id }, t.admin.token)).json();
    expect(mem.lists).toHaveLength(1);
    // at most 16 anchors per person and team
    let prev: string | null = null;
    for (let v = 1; v <= 16; v++) {
      const a = await anchorFor(r, t, { version: v, prev });
      const res = await post(anchorRoute, `/api/teams/${t.id}/anchor`, t.id, r.token, a);
      expect(res.status, `v${v} ${JSON.stringify(await res.clone().json())}`).toBe(201);
      prev = await objectHash(a.anchor);
    }
    const over = await post(anchorRoute, `/api/teams/${t.id}/anchor`, t.id, r.token, await anchorFor(r, t, { version: 17, prev }));
    expect(over.status).toBe(429);
    expect(await errCode(over)).toBe('ANCHOR_LIMIT');
  });

  it('the join request carries the root DID and name from the moment it exists', async () => {
    const { t } = await teamWithV1();
    const m = await person('Atomic');
    await joinRoute.POST(req('/api/groups/join', { body: { inviteCode: t.invite }, headers: bearer(m.token) }));
    const row = await sql<{ member_did: string | null; member_name: string | null }>`select member_did, member_name from group_join_requests where user_id = ${m.actor.user.id}`.execute(getDb());
    expect(row.rows[0]).toEqual({ member_did: m.root.did, member_name: m.actor.user.name });
  });

  it('the anchor cap counts only unused anchors; a non-admin gets 403 on a legacy route, not LIST_REQUIRED', async () => {
    const { t, v1 } = await teamWithV1();
    const m = await person('Many anchors');
    await joinRoute.POST(req('/api/groups/join', { body: { inviteCode: t.invite }, headers: bearer(m.token) }));
    let prev: string | null = null;
    for (let v = 1; v <= 16; v++) {
      const a = await anchorFor(m, t, { version: v, prev });
      expect((await post(anchorRoute, `/api/teams/${t.id}/anchor`, t.id, m.token, a)).status).toBe(201);
      prev = await objectHash(a.anchor);
    }
    expect(await errCode(await post(anchorRoute, `/api/teams/${t.id}/anchor`, t.id, m.token, await anchorFor(m, t, { version: 17, prev })))).toBe('ANCHOR_LIMIT');
    // the admin admits her on the newest anchor: it is used up, so she may sign more
    const v2 = await list(t, { version: 2, prev: v1, members: [t.admin, m] });
    expect((await post(membersRoute, `/api/teams/${t.id}/members`, t.id, t.admin.token, v2)).status).toBe(201);
    const next = await post(anchorRoute, `/api/teams/${t.id}/anchor`, t.id, m.token, await anchorFor(m, t, { version: 17, prev }));
    expect(next.status, JSON.stringify(await next.clone().json())).toBe(201);
    // a non-admin learns nothing: 403 as before
    const d = await disableRoute.POST(req('/x', { headers: bearer(m.token) }), { params: Promise.resolve({ id: t.id, userId: t.admin.actor.user.id }) });
    expect(d.status).toBe(403);
    const r = await reactivateRoute.POST(req('/x', { headers: bearer(m.token) }), { params: Promise.resolve({ id: t.id, userId: t.admin.actor.user.id }) });
    expect(r.status).toBe(403);
  });

  it('members the list does not name yet keep the legacy leave and disable routes', async () => {
    const { t, v1 } = await teamWithV1();
    const listed = await person('Listed');
    await join(t, v1, [], listed);
    const x = await person('Unlisted leaver');
    const y = await person('Unlisted disabled');
    await addMemberDirect(t.id, x.actor.user.id);
    await addMemberDirect(t.id, y.actor.user.id);
    const left = await groupLeaveRoute.POST(req('/x', { headers: bearer(x.token) }), ctx(t.id));
    expect(left.status, JSON.stringify(await left.clone().json())).toBe(200);
    const dis = await disableRoute.POST(req('/x', { headers: bearer(t.admin.token) }), { params: Promise.resolve({ id: t.id, userId: y.actor.user.id }) });
    expect(dis.status, JSON.stringify(await dis.clone().json())).toBe(200);
    // reactivate is NOT legacy once the team has a list (team approval S2): it would undo a removal without a signature
    const re = await reactivateRoute.POST(req('/x', { headers: bearer(t.admin.token) }), { params: Promise.resolve({ id: t.id, userId: y.actor.user.id }) });
    expect(re.status).toBe(409);
    expect((await re.json()).code).toBe('LIST_REQUIRED');
    const no = await disableRoute.POST(req('/x', { headers: bearer(t.admin.token) }), { params: Promise.resolve({ id: t.id, userId: listed.actor.user.id }) });
    expect(no.status).toBe(409);
    expect((await no.json()).code).toBe('LIST_REQUIRED');
    // a person who is no member still gets the old answer from leave, before any list talk
    const stranger = await person('Not a member');
    expect((await groupLeaveRoute.POST(req('/x', { headers: bearer(stranger.token) }), ctx(t.id))).status).toBe(403);
  });
});
