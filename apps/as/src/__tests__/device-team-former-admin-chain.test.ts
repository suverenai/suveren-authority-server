/**
 * Teams: a past admin's device chain stays readable by DID (pilot point P2, review risk 2), AS side, through the real
 * route handlers against a real Postgres. After a hand-over the old admin takes a new identity, or the account is
 * deleted: the chain read route still answers for that DID with the chain as it was, and the team's list history
 * still verifies with hap-core, with the chains fetched the way a gateway fetches them (GET /api/devices/chain).
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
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
const trustRoute = await import('../app/api/teams/[id]/trust/route');
const anchorRoute = await import('../app/api/teams/[id]/anchor/route');
const membersRoute = await import('../app/api/teams/[id]/members/route');
const removeRoute = await import('../app/api/teams/[id]/members/remove/route');
const replaceRoute = await import('../app/api/teams/[id]/members/replace/route');
const resignRoute = await import('../app/api/teams/[id]/members/resign/route');
const leaveRoute = await import('../app/api/teams/[id]/leave/route');
const handoverRoute = await import('../app/api/teams/[id]/handover/route');
const handoverSignRoute = await import('../app/api/teams/[id]/handover/sign/route');
const handoverListRoute = await import('../app/api/teams/[id]/handover/list/route');
const offersRoute = await import('../app/api/teams/[id]/offers/route');
const { getDb } = await import('../lib/db');
const { createSession } = await import('../lib/session');
const { createGroup, getGroup, deleteGroup, disableMember, reactivateMember } = await import('../lib/groups-store');
const { deleteUser } = await import("../lib/users");
const { requestReset, applyDueResets, RESET_DELAY_SECONDS } = await import('../lib/device-keys/identity-reset');
const { setIdentityResetAvailableForTests } = await import('../lib/device-keys/identity-cancel');

setIdentityResetAvailableForTests(true);
afterEach(() => { process.env.SUVEREN_DEVICE_KEYS = 'on'; vi.useRealTimers(); });

const bearer = (t: string) => ({ authorization: `Bearer ${t}` });
const nonce = () => b64uEncode(randomBytes(16));
const ctx = (id: string) => ({ params: { id } });
const nowSec = () => Math.floor(Date.now() / 1000);

interface Person { actor: Actor; root: Root; dev: Device; chain: ChainEntry[]; token: string }

async function enrol(p: Pick<Person, 'actor'>, root: Root, dev: Device): Promise<{ g: ChainEntry; token: string }> {
  const g = await genesisEntry(root, dev);
  const code = await (await enrolRoute.POST(req('/api/enrolment-codes', { headers: { cookie: `hap-session=${await createSession(p.actor.user.id, 'email-link')}` } }))).json();
  const res = await chainRoute.POST(req('/api/devices/chain', { body: { entry: g, enrolment_code: code.code } }));
  expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
  return { g, token: await signInAs({ challenge: challengeRoute, session: sessionRoute }, root, dev, await headOf(g)) };
}
async function person(name: string): Promise<Person> {
  const actor = await newActor(name);
  const root = await newRoot();
  const dev = await newDevice();
  const { g, token } = await enrol({ actor }, root, dev);
  return { actor, root, dev, chain: [g], token };
}
const head = (p: Person) => headOf(p.chain[p.chain.length - 1]);
const stateOf = (p: Person) => verifyChain({ expectedRootDid: p.root.did, entries: p.chain });
const relogin = async (p: Person) => { p.token = await signInAs({ challenge: challengeRoute, session: sessionRoute }, p.root, p.dev, await head(p)); };

/** The person takes a new identity (72 h later) and enrols a new chain: new root DID, new device, no recovery code. */
async function reidentify(p: Person, o: { enrolNew?: boolean } = {}): Promise<void> {
  const r = await requestReset(p.actor.user.id);
  expect(r.id).toBeTruthy();
  vi.useFakeTimers({ toFake: ['Date'], now: Date.now() });
  vi.setSystemTime(Date.now() + (RESET_DELAY_SECONDS + 5) * 1000);
  expect(await applyDueResets(p.actor.user.id)).toBe(1);
  if (o.enrolNew === false) return;
  const root = await newRoot();
  const dev = await newDevice();
  const { g, token } = await enrol(p, root, dev);
  Object.assign(p, { root, dev, chain: [g], token });
}

interface Team { id: string; invite: string; admin: Person }
async function team(admin: Person): Promise<Team> {
  const { group, inviteCode } = await createGroup(`Team ${Math.random().toString(36).slice(2, 7)}`, admin.actor.user.id);
  return { id: group.id, invite: inviteCode, admin };
}

async function list(t: Team, o: { version: number; prev: MemberList | null; members: Person[]; signer?: Person; signerDev?: Device; handover?: Person | null; admin?: Person; onlySig?: 'first' }): Promise<{ list: MemberList; sigs: unknown[] }> {
  const admin = o.admin ?? t.admin;
  const signer = o.signer ?? admin;
  const sdev = o.signerDev ?? signer.dev;
  const h = await head(signer);
  const members = await Promise.all(o.members.map((m) => buildTeamMember(m.root.did, `Name of ${m.actor.user.name}`)));
  members.sort((a, b) => (a.did < b.did ? -1 : 1));
  const old = o.handover ?? null;
  const oh = old ? await head(old) : null;
  const l = buildMemberList({
    team_id: t.id, version: o.version, prev: o.prev ? await memberListHash(o.prev) : null, admin_did: admin.root.did, members,
    handover: old ? { admin_did: old.root.did, key_id: old.dev.record.key_id, chain_seq: oh!.seq, chain_head: oh!.hash } : null,
    key_id: sdev.record.key_id, chain_seq: h.seq, chain_head: h.hash, created_at: nowSec(), nonce: nonce(),
  });
  const hash = await objectHash(l);
  const sigs: unknown[] = [{ key_id: sdev.record.key_id, sig: await signObject(l, sdev.seed), check: await checkOver(sdev.checkPriv!, hash) }];
  if (old) sigs.push({ key_id: old.dev.record.key_id, sig: await signObject(l, old.dev.seed), check: await checkOver(old.dev.checkPriv!, hash) });
  return { list: l, sigs };
}

async function anchorFor(m: Person, t: Team, o: { admin?: Person; version?: number; prev?: string | null } = {}) {
  const h = await head(m);
  const a = buildAnchor({
    member_did: m.root.did, team_id: t.id, admin_did: (o.admin ?? t.admin).root.did, version: o.version ?? 1, prev: o.prev ?? null,
    key_id: m.dev.record.key_id, chain_seq: h.seq, chain_head: h.hash, created_at: nowSec(), nonce: nonce(),
  });
  return { anchor: a, sig: await signObject(a, m.dev.seed), check: await checkOver(m.dev.checkPriv!, await objectHash(a)) };
}

async function post(route: { POST: (r: never, c: never) => Promise<Response> }, id: string, token: string, body: unknown) {
  return route.POST(req('/x', { body, headers: bearer(token) }) as never, ctx(id) as never);
}
async function get(route: { GET: (r: never, c: never) => Promise<Response> }, id: string, token: string) {
  return route.GET(req('/x', { method: 'GET', headers: bearer(token) }) as never, ctx(id) as never);
}
async function ok(res: Response, status = 201) {
  expect(res.status, JSON.stringify(await res.clone().json())).toBe(status);
  return res.json();
}

async function teamWithV1(name = 'admin'): Promise<{ t: Team; v1: MemberList }> {
  const admin = await person(name);
  const t = await team(admin);
  const v1 = await list(t, { version: 1, prev: null, members: [admin] });
  await ok(await post(membersRoute, t.id, admin.token, v1));
  return { t, v1: v1.list };
}

/** The member requests, anchors (version 1) and is added by the admin. Returns the new list. */
async function join(t: Team, prev: MemberList, others: Person[], m: Person): Promise<MemberList> {
  const jr = await joinRoute.POST(req('/api/groups/join', { body: { inviteCode: t.invite }, headers: bearer(m.token) }));
  expect(jr.status, JSON.stringify(await jr.clone().json())).toBe(202);
  await ok(await post(anchorRoute, t.id, m.token, await anchorFor(m, t)));
  const next = await list(t, { version: prev.version + 1, prev, members: [t.admin, ...others, m] });
  await ok(await post(membersRoute, t.id, t.admin.token, { ...next, request_user_id: m.actor.user.id }));
  return next.list;
}

const anchorOf = async (m: Person, t: Team) => (await (await get(anchorRoute, t.id, m.token)).json()).anchor;
async function versionsOf(t: Team, token: string) {
  const tr = await (await get(trustRoute, t.id, token)).json();
  return tr.lists.map((l: { list: unknown; sigs: unknown }) => ({ list: l.list, sigs: l.sigs }));
}

async function handoverDevice(p: Person) {
  const h = await head(p);
  return { key_id: p.dev.record.key_id, chain_seq: h.seq, chain_head: h.hash };
}

/** The chain of a DID as a gateway reads it: the read route, then hap-core's verifyChain. */
async function fetchChain(did: string, token: string) {
  const res = await chainRoute.GET(req(`/api/devices/chain?did=${encodeURIComponent(did)}`, { method: 'GET', headers: bearer(token) }));
  if (res.status !== 200) return { status: res.status, state: null, body: await res.json() };
  const body = await res.json();
  return { status: 200, body, state: await verifyChain({ expectedRootDid: did, entries: body.entries }) };
}

/** Old admin A hands over to B; C is a colleague whose anchor still names A. Returns everything a check needs. */
async function handedOver() {
  const { t, v1 } = await teamWithV1('Old admin');
  const b = await person('New admin');
  const c = await person('Colleague');
  const v2 = await join(t, v1, [], b);
  const v3 = await join(t, v2, [b], c);
  const both = await list(t, { version: 4, prev: v3, members: [t.admin, b, c], admin: b, handover: t.admin });
  await ok(await post(handoverRoute, t.id, t.admin.token, { new_admin_did: b.root.did, handover: await handoverDevice(t.admin) }));
  await ok(await post(handoverListRoute, t.id, b.token, { list: both.list, sigs: [both.sigs[0]] }), 200);
  await ok(await post(handoverSignRoute, t.id, t.admin.token, { sigs: [both.sigs[1]] }), 200);
  const oldChain = [...t.admin.chain];
  return { t, b, c, oldChain, oldRoot: t.admin.root, oldDid: t.admin.root.did, anchor: await anchorOf(c, t) };
}

/** Colleague C's device re-verifies the whole history with chains read from the AS by DID, as the gateway does. */
async function colleagueTrust(x: Awaited<ReturnType<typeof handedOver>>) {
  const a = await fetchChain(x.oldDid, x.c.token);
  const b = await fetchChain(x.b.root.did, x.c.token);
  expect(a.status, JSON.stringify(a.body)).toBe(200);
  expect(b.status).toBe(200);
  const trust = await verifyTeamTrust({
    team_id: x.t.id, anchor: x.anchor, anchorChain: await stateOf(x.c), versions: await versionsOf(x.t, x.c.token),
    adminChains: { [x.oldDid]: a.state!, [x.b.root.did]: b.state! },
  });
  expect(trust.admin_did).toBe(x.b.root.did);
  expect(trust.members.map((m) => m.did).sort()).toEqual([x.oldDid, x.b.root.did, x.c.root.did].sort());
  return a;
}

describe('a past admin chain stays readable', () => {
  it('the old admin takes a new identity after the hand-over: the history still verifies, the chain is the one that was', async () => {
    const x = await handedOver();
    await colleagueTrust(x); // before: the live chain
    const before = await fetchChain(x.oldDid, x.c.token);
    const oldHead = await headOf(x.oldChain[x.oldChain.length - 1]);

    await reidentify(x.t.admin);
    expect(x.t.admin.root.did).not.toBe(x.oldDid);
    await relogin(x.c); // the clock moved 72 hours
    await relogin(x.b);

    const after = await colleagueTrust(x);
    expect(after.body.entries).toEqual(x.oldChain);
    expect(after.body.entries).toEqual(before.body.entries);
    expect(after.body.head).toEqual({ seq: oldHead.seq, hash: oldHead.hash });
    expect(after.body.root_did).toBe(x.oldDid);
    // `since` works on the retained chain too, and a DID with no team history is still not served
    const since = await chainRoute.GET(req(`/api/devices/chain?did=${encodeURIComponent(x.oldDid)}&since=0`, { method: 'GET', headers: bearer(x.c.token) }));
    expect((await since.json()).entries).toEqual(x.oldChain.filter((e) => e.seq > 0));
    // the new identity of the old admin is served as the live chain it is
    expect((await fetchChain(x.t.admin.root.did, x.c.token)).status).toBe(200);
  });

  it('the old admin account is deleted after the hand-over: the history still verifies', async () => {
    const x = await handedOver();
    expect(await deleteUser(x.t.admin.actor.user.id)).toBe(true);
    const { rows } = await sql`select 1 from users where id = ${x.t.admin.actor.user.id}`.execute(getDb());
    expect(rows.length).toBe(0);
    const a = await colleagueTrust(x);
    expect(a.body.entries).toEqual(x.oldChain);
  });

  it('a new member who anchors to the NEW admin still verifies after the old admin is deleted (its first list is the hand-over list)', async () => {
    const x = await handedOver();
    const v4 = (await versionsOf(x.t, x.b.token)).at(-1).list as MemberList;
    const t2: Team = { ...x.t, admin: x.b }; // from here on the new admin signs
    const d = await person('Late joiner');
    await join(t2, v4, [x.t.admin, x.c], d);
    await deleteUser(x.t.admin.actor.user.id);
    const lists = await versionsOf(x.t, d.token);
    expect(lists.length).toBe(5);
    const a = await fetchChain(x.oldDid, d.token);
    const bch = await fetchChain(x.b.root.did, d.token);
    expect(a.status, JSON.stringify(a.body)).toBe(200);
    const trust = await verifyTeamTrust({
      team_id: x.t.id, anchor: await anchorOf(d, x.t), anchorChain: await stateOf(d), versions: lists,
      adminChains: { [x.oldDid]: a.state!, [x.b.root.did]: bch.state! },
    });
    expect(trust.admin_did).toBe(x.b.root.did);
    expect(trust.members.length).toBe(4);
  });

  it('the retained chain is only for a DID that team history names; the route stays behind the flag', async () => {
    const x = await handedOver();
    const loner = await person('Not an admin ever');
    const lonerDid = loner.root.did;
    await reidentify(loner);
    await relogin(x.c); // the clock moved 72 hours
    const miss = await fetchChain(lonerDid, x.c.token);
    expect(miss.status).toBe(404);
    expect(JSON.stringify(miss.body)).toContain('NO_CHAIN');
    const gone = await person('Deleted, no team');
    await deleteUser(gone.actor.user.id);
    expect((await fetchChain(gone.root.did, x.c.token)).status).toBe(404);
    const { rows } = await sql`select 1 from device_chain_history where reset_id = ${'deleted:' + gone.actor.user.id}`.execute(getDb());
    expect(rows.length).toBe(0); // nothing is copied for an account no team names
    process.env.SUVEREN_DEVICE_KEYS = 'off';
    const off = await chainRoute.GET(req(`/api/devices/chain?did=${encodeURIComponent(x.oldDid)}`, { method: 'GET', headers: bearer(x.c.token) }));
    expect(off.status).toBe(404);
  });

  it('the retired chain is marked, a live one is not; a stranger gets 404, a member the chain', async () => {
    const x = await handedOver();
    const stranger = await person('Stranger');
    const live = await fetchChain(x.oldDid, x.c.token);
    expect(live.body.retired).toBeUndefined(); // still a live chain
    await reidentify(x.t.admin);
    await relogin(x.c); await relogin(stranger);
    const member = await fetchChain(x.oldDid, x.c.token);
    expect(member.status).toBe(200);
    expect(member.body.retired).toBe(true);
    expect(Object.keys(member.body).sort()).toEqual(['entries', 'head', 'retired', 'root_did']);
    const out = await fetchChain(x.oldDid, stranger.token);
    expect(out.status).toBe(404);
    expect(JSON.stringify(out.body)).toContain('NO_CHAIN');
    // a former member who left is a stranger too: the old admin's own new account is not in a team naming the old DID... but is a member
    expect((await fetchChain(x.t.admin.root.did, x.c.token)).body.retired).toBeUndefined();
  });

  it('a member who was disabled (removed from the team) reads no retired chain; reactivated, they do again', async () => {
    const x = await handedOver();
    await reidentify(x.t.admin);
    await relogin(x.c);
    expect((await fetchChain(x.oldDid, x.c.token)).status).toBe(200);
    await disableMember(x.t.id, x.c.actor.user.id, x.b.actor.user.id);
    const gone = await fetchChain(x.oldDid, x.c.token);
    expect(gone.status).toBe(404);
    expect(JSON.stringify(gone.body)).toContain('NO_CHAIN');
    await reactivateMember(x.t.id, x.c.actor.user.id);
    expect((await fetchChain(x.oldDid, x.c.token)).status).toBe(200);
  });

  it('the same recovery code cannot start the chain again after a deletion, and the retained chain is not replaced', async () => {
    const x = await handedOver();
    await deleteUser(x.t.admin.actor.user.id);
    const again = await newActor('Same person again');
    const dev = await newDevice();
    const g = await genesisEntry(x.oldRoot, dev);
    const code = await (await enrolRoute.POST(req('/api/enrolment-codes', { headers: { cookie: `hap-session=${await createSession(again.user.id, 'email-link')}` } }))).json();
    const res = await chainRoute.POST(req('/api/devices/chain', { body: { entry: g, enrolment_code: code.code } }));
    expect(res.status).toBe(409);
    expect(await errCode(res)).toBe('ROOT_DID_RETIRED');
    const a = await colleagueTrust(x); // still the old chain, still verifies
    expect(a.body.entries).toEqual(x.oldChain);
  });

  it('a reset, then deletion: the history still verifies and the old DID cannot be enrolled again', async () => {
    const x = await handedOver();
    await reidentify(x.t.admin, { enrolNew: false });
    await deleteUser(x.t.admin.actor.user.id);
    await relogin(x.c);
    const a = await colleagueTrust(x);
    expect(a.body.retired).toBe(true);
    const again = await newActor('Same person again');
    const g = await genesisEntry(x.oldRoot, await newDevice());
    const code = await (await enrolRoute.POST(req('/api/enrolment-codes', { headers: { cookie: `hap-session=${await createSession(again.user.id, 'email-link')}` } }))).json();
    const res = await chainRoute.POST(req('/api/devices/chain', { body: { entry: g, enrolment_code: code.code } }));
    expect(await errCode(res)).toBe('ROOT_DID_RETIRED');
  });

  it('deleting the team removes the retained chain with the last team record naming it', async () => {
    const x = await handedOver();
    await deleteUser(x.t.admin.actor.user.id);
    const count = async () => Number((await sql<{ n: string }>`select count(*)::text as n from device_chain_history where entry->>'root_did' = ${x.oldDid}`.execute(getDb())).rows[0].n);
    expect(await count()).toBe(x.oldChain.length);
    expect(await deleteGroup(x.t.id, x.b.actor.user.id)).toBe(true);
    expect(await count()).toBe(0);
    const lists = await sql`select 1 from team_member_lists where team_id = ${x.t.id}`.execute(getDb());
    expect(lists.rows.length).toBe(0);
    expect((await fetchChain(x.oldDid, x.c.token)).status).toBe(404);
  });

  it('a chain another team still names is kept when one team is deleted', async () => {
    const x = await handedOver();
    // a second team of the same old admin: version 1, the admin alone
    const t2 = await team(x.t.admin);
    await ok(await post(membersRoute, t2.id, x.t.admin.token, await list(t2, { version: 1, prev: null, members: [x.t.admin] })));
    await deleteGroup(x.t.id, x.b.actor.user.id);
    const { rows } = await sql`select 1 from device_chain_entries where user_id = ${x.t.admin.actor.user.id}`.execute(getDb());
    expect(rows.length).toBeGreaterThan(0); // live chain untouched (nothing is retained for a live account)
    await deleteUser(x.t.admin.actor.user.id);
    await deleteGroup(t2.id, x.t.admin.actor.user.id);
    const h = await sql`select 1 from device_chain_history where entry->>'root_did' = ${x.oldDid}`.execute(getDb());
    expect(h.rows.length).toBe(0);
  });

  it('the CURRENT admin is deleted without a hand-over: the existing lists still verify; the team has no admin who can sign', async () => {
    const { t, v1 } = await teamWithV1('Only admin');
    const c = await person('Colleague');
    await join(t, v1, [], c);
    const adminDid = t.admin.root.did;
    await deleteUser(t.admin.actor.user.id);
    const a = await fetchChain(adminDid, c.token);
    expect(a.status, JSON.stringify(a.body)).toBe(200);
    expect(a.body.retired).toBe(true);
    const trust = await verifyTeamTrust({
      team_id: t.id, anchor: await anchorOf(c, t), anchorChain: await stateOf(c), versions: await versionsOf(t, c.token),
      adminChains: { [adminDid]: a.state! },
    });
    expect(trust.admin_did).toBe(adminDid);
    // what does NOT work any more: nobody can sign the next list (risk 1, not this PR)
    expect((await getGroup(t.id))!.createdBy).toBe(t.admin.actor.user.id);
  });
});
