/**
 * Teams, DEC-73 step 5 (design 20.21.5 "Change of admin" and "A new identity", 20.21.3 re-sign rule, 20.21.8), AS side,
 * through the real route handlers against a real Postgres. Lists, anchors and leaves are built independently of the AS
 * code with real chains and real platform checks; hap-core verifies. The application clock is moved with fake Date.
 * NOT RUN YET when written (the machine was held by a full e2e run): run before merge.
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
const { createGroup, getGroup } = await import('../lib/groups-store');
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

describe('admin change: flag off', () => {
  it('every new route answers 404', async () => {
    process.env.SUVEREN_DEVICE_KEYS = 'off';
    for (const route of [replaceRoute, resignRoute, handoverRoute, handoverSignRoute, handoverListRoute, offersRoute]) {
      const mod = route as unknown as Record<string, (a: unknown, b: unknown) => Promise<Response>>;
      for (const m of ['GET', 'POST', 'DELETE']) if (mod[m]) expect((await mod[m](req('/x', { method: m, body: m === 'POST' ? {} : undefined }), ctx('x'))).status, m).toBe(404);
    }
  });
});

/** What the old admin names as the hand-over device: a granting device of her own chain and its head. */
async function handoverDevice(p: Person) {
  const h = await head(p);
  return { key_id: p.dev.record.key_id, chain_seq: h.seq, chain_head: h.hash };
}

describe('admin change: hand-over signed by both', () => {
  it('three steps: she names her device, he builds and signs, she adds her signature; every member stays trusted without doing anything', async () => {
    const { t, v1 } = await teamWithV1('Old admin');
    const b = await person('New admin');
    const c = await person('Colleague');
    const v2 = await join(t, v1, [], b);
    const v3 = await join(t, v2, [b], c);
    const both = await list(t, { version: 4, prev: v3, members: [t.admin, b, c], admin: b, handover: t.admin });
    const [bSig, aSig] = both.sigs;
    const dev = await handoverDevice(t.admin);

    // step 1: only the admin proposes, and only with a device of hers
    expect((await post(handoverRoute, t.id, b.token, { new_admin_did: c.root.did, handover: dev })).status).toBe(403);
    expect(await errCode(await post(handoverRoute, t.id, t.admin.token, { new_admin_did: b.root.did, handover: { ...dev, key_id: b.dev.record.key_id } }))).toBe('NO_GRANTING_DEVICE');
    await ok(await post(handoverRoute, t.id, t.admin.token, { new_admin_did: b.root.did, handover: dev }));
    expect((await getGroup(t.id))!.createdBy).toBe(t.admin.actor.user.id); // nothing changed yet

    // the two admins read it, a colleague does not; the list is not there yet, so she cannot sign
    const seenB = (await (await get(handoverRoute, t.id, b.token)).json()).handover;
    expect(seenB).toMatchObject({ you: 'new_admin', list: null, handover: dev });
    expect((await (await get(handoverRoute, t.id, t.admin.token)).json()).handover.you).toBe('old_admin');
    expect((await get(handoverRoute, t.id, c.token)).status).toBe(403);
    expect(await errCode(await post(handoverSignRoute, t.id, t.admin.token, { sigs: [aSig] }))).toBe('LIST_NOT_SIGNED');

    // step 2: only the new admin posts, with the device she named, the same members and one signature
    expect((await post(handoverListRoute, t.id, c.token, { list: both.list, sigs: [bSig] })).status).toBe(403);
    const other = await list(t, { version: 4, prev: v3, members: [t.admin, b], admin: b, handover: t.admin });
    expect(await errCode(await post(handoverListRoute, t.id, b.token, { list: other.list, sigs: [other.sigs[0]] }))).toBe('MEMBERS_CHANGED');
    expect(await errCode(await post(handoverListRoute, t.id, b.token, { list: both.list, sigs: both.sigs }))).toBe('MALFORMED');
    await ok(await post(handoverListRoute, t.id, b.token, { list: both.list, sigs: [bSig] }), 200);

    // step 3: only she completes, with her own signature
    expect((await post(handoverSignRoute, t.id, b.token, { sigs: [aSig] })).status).toBe(403);
    expect(await errCode(await post(handoverSignRoute, t.id, t.admin.token, { sigs: [bSig] }))).toBe('MALFORMED');
    const done = await ok(await post(handoverSignRoute, t.id, t.admin.token, { sigs: [aSig] }), 200);
    expect(done.version).toBe(4);
    expect((await getGroup(t.id))!.createdBy).toBe(b.actor.user.id);
    expect((await (await get(handoverRoute, t.id, b.token)).json()).handover).toBeNull();

    // the colleague's anchor still names the OLD admin; her device follows the hand-over and still trusts everyone
    const trust = await verifyTeamTrust({
      team_id: t.id, anchor: await anchorOf(c, t), anchorChain: await stateOf(c), versions: await versionsOf(t, c.token),
      adminChains: { [t.admin.root.did]: await stateOf(t.admin), [b.root.did]: await stateOf(b) },
    });
    expect(trust.admin_did).toBe(b.root.did);
    expect(trust.members.map((m) => m.did).sort()).toEqual([t.admin.root.did, b.root.did, c.root.did].sort());
  });

  it('a proposal is dropped when the head moved; a withdrawn one is gone', async () => {
    const { t, v1 } = await teamWithV1();
    const b = await person('B');
    const v2 = await join(t, v1, [], b);
    const dev = await handoverDevice(t.admin);
    const p = await list(t, { version: 3, prev: v2, members: [t.admin, b], admin: b, handover: t.admin });
    await ok(await post(handoverRoute, t.id, t.admin.token, { new_admin_did: b.root.did, handover: dev }));
    await ok(await post(handoverListRoute, t.id, b.token, { list: p.list, sigs: [p.sigs[0]] }), 200);
    const c = await person('C');
    const v3 = await join(t, v2, [b], c); // head moves to 3
    expect(await errCode(await post(handoverSignRoute, t.id, t.admin.token, { sigs: [p.sigs[1]] }))).toBe('LIST_HEAD_MOVED');
    expect((await (await get(handoverRoute, t.id, t.admin.token)).json()).handover).toBeNull();
    await ok(await post(handoverRoute, t.id, t.admin.token, { new_admin_did: b.root.did, handover: dev }));
    const del = await handoverRoute.DELETE(req('/x', { method: 'DELETE', headers: bearer(b.token) }) as never, ctx(t.id) as never);
    expect(del.status).toBe(200);
    const q = await list(t, { version: 4, prev: v3, members: [t.admin, b, c], admin: b, handover: t.admin });
    expect(await errCode(await post(handoverListRoute, t.id, b.token, { list: q.list, sigs: [q.sigs[0]] }))).toBe('NO_HANDOVER');
  });
});

describe('admin change: the admin took a new identity', () => {
  it('members see that the admin is gone; the take-over is deferred (DEC-82)', async () => {
    const { t, v1 } = await teamWithV1('Admin');
    const b = await person('B');
    await join(t, v1, [], b);
    await reidentify(t.admin, { enrolNew: false });
    await relogin(b);
    const seen = await (await get(offersRoute, t.id, b.token)).json();
    expect(seen.admin_gone).toBe(true);
    expect(seen.remove).toBeUndefined();
  });
});

describe('admin change: a member took a new identity (a new join)', () => {
  it('is offered as a replacement; needs a new anchor; the list replaces the old DID in one version', async () => {
    const { t, v1 } = await teamWithV1();
    const m = await person('Maria');
    const o = await person('Other');
    const v2 = await join(t, v1, [], m);
    const v3 = await join(t, v2, [m], o);
    const oldDid = m.root.did;

    await reidentify(m, { enrolNew: false });
    await relogin(t.admin); await relogin(o);
    // no new identity yet: offered with no new DID
    let offers = await (await get(offersRoute, t.id, t.admin.token)).json();
    expect(offers.replace).toEqual([expect.objectContaining({ old_did: oldDid, new_did: null, user_id: m.actor.user.id, anchored: false })]);
    expect(offers.remove).toEqual([]);

    // she enrols a new chain (new root DID)
    const root = await newRoot(); const dev = await newDevice();
    const { g, token } = await enrol(m, root, dev);
    Object.assign(m, { root, dev, chain: [g], token });
    offers = await (await get(offersRoute, t.id, t.admin.token)).json();
    expect(offers.replace[0]).toMatchObject({ new_did: m.root.did, anchored: false });

    // the replacement is refused before she compared the admin, and the add route refuses a swap
    const swap = await list(t, { version: 4, prev: v3, members: [t.admin, m, o] });
    expect(await errCode(await post(replaceRoute, t.id, t.admin.token, swap))).toBe('ANCHOR_REQUIRED');
    expect(await errCode(await post(membersRoute, t.id, t.admin.token, swap))).toBe('USE_REMOVE');

    // she anchors anew: a new identity is a new line (version 1, prev null), then it is offered as ready
    await ok(await post(anchorRoute, t.id, m.token, await anchorFor(m, t)));
    offers = await (await get(offersRoute, t.id, t.admin.token)).json();
    expect(offers.replace[0].anchored).toBe(true);

    // a list that also drops someone else is not a replacement
    const greedy = await list(t, { version: 4, prev: v3, members: [t.admin, m] });
    expect(await errCode(await post(replaceRoute, t.id, t.admin.token, greedy))).toBe('NOT_A_REPLACEMENT');
    const done = await ok(await post(replaceRoute, t.id, t.admin.token, swap));
    expect(done.replaced).toEqual([{ old_did: oldDid, new_did: m.root.did }]);
    const row = await sql<{ confirmed_root_did: string | null; reconfirm_required: boolean; status: string | null }>`select confirmed_root_did, reconfirm_required, status from group_members where group_id = ${t.id} and user_id = ${m.actor.user.id}`.execute(getDb());
    expect(row.rows[0]).toMatchObject({ confirmed_root_did: m.root.did, reconfirm_required: false });
    expect(row.rows[0].status ?? 'active').toBe('active');
    offers = await (await get(offersRoute, t.id, t.admin.token)).json();
    expect(offers.replace).toEqual([]);

    // the other member's device trusts the new list: new DID in, old DID out
    const trust = await verifyTeamTrust({
      team_id: t.id, anchor: await anchorOf(o, t), anchorChain: await stateOf(o), versions: await versionsOf(t, o.token),
      adminChains: { [t.admin.root.did]: await stateOf(t.admin) },
    });
    const set = trust.members.map((x) => x.did);
    expect(set).toContain(m.root.did);
    expect(set).not.toContain(oldDid);
  });

  it('a person who never took a new identity cannot be swapped in for a listed DID', async () => {
    const { t, v1 } = await teamWithV1();
    const m = await person('M');
    const n = await person('N');
    const v2 = await join(t, v1, [], m);
    const swap = await list(t, { version: 3, prev: v2, members: [t.admin, n] });
    const code = await errCode(await post(replaceRoute, t.id, t.admin.token, swap));
    expect(['NOT_A_REPLACEMENT', 'ANCHOR_REQUIRED', 'NO_ACCOUNT_FOR_DID', 'NOT_IN_TEAM']).toContain(code);
  });
});

describe('admin change: someone leaves or is removed', () => {
  it('the offer names the leaver until the admin signs the list without her', async () => {
    const { t, v1 } = await teamWithV1();
    const m = await person('Leaver');
    const stay = await person('Stays');
    const v2 = await join(t, v1, [], m);
    const v3 = await join(t, v2, [m], stay);
    expect((await (await get(offersRoute, t.id, t.admin.token)).json()).remove).toEqual([]);
    const h = await head(m);
    const lv = buildLeave({ member_did: m.root.did, team_id: t.id, list_version: 3, key_id: m.dev.record.key_id, chain_seq: h.seq, chain_head: h.hash, created_at: nowSec(), nonce: nonce() });
    await ok(await post(leaveRoute, t.id, m.token, { leave: lv, sig: await signObject(lv, m.dev.seed) }));
    const offers = await (await get(offersRoute, t.id, t.admin.token)).json();
    expect(offers.remove).toEqual([expect.objectContaining({ did: m.root.did, reason: 'left', user_id: m.actor.user.id })]);
    expect(offers.head.version).toBe(3);
    // a member (not the admin) sees no list of names
    expect((await (await get(offersRoute, t.id, stay.token)).json()).remove).toBeUndefined();
    // the admin signs it; the offer is gone
    await ok(await post(removeRoute, t.id, t.admin.token, await list(t, { version: 4, prev: v3, members: [t.admin, stay] })));
    expect((await (await get(offersRoute, t.id, t.admin.token)).json()).remove).toEqual([]);
  });

  it('a member the AS disabled is offered as removed', async () => {
    const { t, v1 } = await teamWithV1();
    const m = await person('Gone');
    await join(t, v1, [], m);
    await sql`update group_members set status = 'disabled', disabled_at = ${nowSec()}, disabled_by = ${t.admin.actor.user.id} where group_id = ${t.id} and user_id = ${m.actor.user.id}`.execute(getDb());
    const offers = await (await get(offersRoute, t.id, t.admin.token)).json();
    expect(offers.remove).toEqual([expect.objectContaining({ did: m.root.did, reason: 'removed' })]);
  });
});

describe('admin change: re-sign when the signing device is removed', () => {
  it('the admin who replaces a computer publishes the same list again, signed by the device that stays', async () => {
    const { t, v1 } = await teamWithV1();
    const m = await person('Member');
    const v2 = await join(t, v1, [], m);
    const admin = t.admin;
    const d1 = admin.dev;
    // nothing to re-sign while the signer is active
    expect((await (await get(offersRoute, t.id, admin.token)).json()).resign).toBeNull();
    expect(await errCode(await post(resignRoute, t.id, admin.token, await list(t, { version: 3, prev: v2, members: [admin, m] })))).toBe('RESIGN_NOT_NEEDED');

    // a second device is added, then the first (the signer of version 2) is removed by the second
    const d2 = await newDevice();
    const add = await addEntry(admin.root, admin.chain[0], d1, d2);
    expect((await chainRoute.POST(req('/api/devices/chain', { body: { entry: add }, headers: bearer(admin.token) }))).status).toBe(201);
    admin.chain.push(add);
    const t2 = await signInAs({ challenge: challengeRoute, session: sessionRoute }, admin.root, d2, await headOf(add));
    const rem = await removeEntry(admin.root, add, d2, d1);
    expect((await chainRoute.POST(req('/api/devices/chain', { body: { entry: rem }, headers: bearer(t2) }))).status).toBe(201);
    admin.chain.push(rem);
    admin.dev = d2; admin.token = t2;

    const offers = await (await get(offersRoute, t.id, admin.token)).json();
    expect(offers.resign).toEqual({ signer_key_id: d1.record.key_id });

    // the same list again, version 3, by d2; changing the members is refused
    expect(await errCode(await post(resignRoute, t.id, admin.token, await list(t, { version: 3, prev: v2, members: [admin] })))).toBe('MEMBERS_CHANGED');
    const again = await list(t, { version: 3, prev: v2, members: [admin, m] });
    const res = await ok(await post(resignRoute, t.id, admin.token, again));
    expect(res.version).toBe(3);
    expect((await (await get(offersRoute, t.id, admin.token)).json()).resign).toBeNull();
    expect(await errCode(await post(resignRoute, t.id, admin.token, await list(t, { version: 4, prev: again.list, members: [admin, m] })))).toBe('RESIGN_NOT_NEEDED');

    // a fresh device of the member with no pin trusts the newest list (its signer is active now)
    const trust = await verifyTeamTrust({
      team_id: t.id, anchor: await anchorOf(m, t), anchorChain: await stateOf(m), versions: await versionsOf(t, m.token),
      adminChains: { [admin.root.did]: await stateOf(admin) },
    });
    expect(trust.version).toBe(3);
    expect(trust.members).toHaveLength(2);
  });
});
