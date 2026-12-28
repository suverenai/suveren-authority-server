/**
 * GET /api/teams/:id/unlisted — the admin's read of the active members the member list does not name yet (an existing team
 * moving onto the list), through the real route handlers against a real Postgres. Lists and chains are built independently of
 * the AS code; hap-core verifies the version 1 list the admin signs.
 */
import { describe, it, expect, afterEach } from 'vitest';
import {
  b64uEncode, buildAnchor, buildMemberList, buildTeamMember, memberListHash, objectHash, randomBytes, signObject,
  type ChainEntry, type MemberList,
} from '@humanagencyp/hap-core/device-keys';
import { newDevice, checkOver, newRoot, genesisEntry, req, headOf, signInAs, type Device, type Root } from './helpers/device-chain';
import { newActor, type Actor } from './store-contract/harness';

process.env.SUVEREN_DEVICE_KEYS = 'on';

const chainRoute = await import('../app/api/devices/chain/route');
const challengeRoute = await import('../app/api/devices/challenge/route');
const sessionRoute = await import('../app/api/devices/session/route');
const enrolRoute = await import('../app/api/enrolment-codes/route');
const anchorRoute = await import('../app/api/teams/[id]/anchor/route');
const membersRoute = await import('../app/api/teams/[id]/members/route');
const unlistedRoute = await import('../app/api/teams/[id]/unlisted/route');
const { createSession } = await import('../lib/session');
const { createGroup } = await import('../lib/groups-store');
const { getDb } = await import('../lib/db');
const { sql } = await import('kysely');

afterEach(() => { process.env.SUVEREN_DEVICE_KEYS = 'on'; });

const bearer = (t: string) => ({ authorization: `Bearer ${t}` });
const nonce = () => b64uEncode(randomBytes(16));
const ctx = (id: string) => ({ params: { id } });
const nowSec = () => Math.floor(Date.now() / 1000);

interface Person { actor: Actor; root: Root; dev: Device; chain: ChainEntry[]; token: string }

async function person(name: string, withChain = true): Promise<Person> {
  const actor = await newActor(name);
  const root = await newRoot();
  const dev = await newDevice();
  if (!withChain) return { actor, root, dev, chain: [], token: '' };
  const g = await genesisEntry(root, dev);
  const code = await (await enrolRoute.POST(req('/api/enrolment-codes', { headers: { cookie: `hap-session=${await createSession(actor.user.id, 'email-link')}` } }))).json();
  const res = await chainRoute.POST(req('/api/devices/chain', { body: { entry: g, enrolment_code: code.code } }));
  expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
  const token = await signInAs({ challenge: challengeRoute, session: sessionRoute }, root, dev, await headOf(g));
  return { actor, root, dev, chain: [g], token };
}

async function get(id: string, token: string) {
  return unlistedRoute.GET(req('/x', { method: 'GET', headers: bearer(token) }) as never, ctx(id) as never);
}

/** An existing team: the members are in `group_members` as an older server made them, no join request, no list. */
async function existingTeam(admin: Person, members: Person[]): Promise<string> {
  const { group } = await createGroup(`Team ${Math.random().toString(36).slice(2, 7)}`, admin.actor.user.id);
  for (const m of members) {
    await sql`insert into group_members (group_id, user_id, domains, joined_at) values (${group.id}, ${m.actor.user.id}, ${JSON.stringify([m.actor.user.id])}::jsonb, ${nowSec()})`.execute(getDb());
  }
  return group.id;
}

async function signedList(teamId: string, admin: Person, version: number, prev: MemberList | null, members: Person[]) {
  const h = await headOf(admin.chain[admin.chain.length - 1]);
  const ms = await Promise.all(members.map((m) => buildTeamMember(m.root.did, `Name of ${m.actor.user.name}`)));
  ms.sort((a, b) => (a.did < b.did ? -1 : 1));
  const l = buildMemberList({
    team_id: teamId, version, prev: prev ? await memberListHash(prev) : null, admin_did: admin.root.did, members: ms, handover: null,
    key_id: admin.dev.record.key_id, chain_seq: h.seq, chain_head: h.hash, created_at: nowSec(), nonce: nonce(),
  });
  const hash = await objectHash(l);
  return { list: l, sigs: [{ key_id: admin.dev.record.key_id, sig: await signObject(l, admin.dev.seed), check: await checkOver(admin.dev.checkPriv!, hash) }] };
}

describe('GET /api/teams/:id/unlisted', () => {
  it('flag off: 404', async () => {
    process.env.SUVEREN_DEVICE_KEYS = 'off';
    expect((await get('x', 'x')).status).toBe(404);
  });

  it('names every active member but the admin while there is no list, then only those the list leaves out', async () => {
    const admin = await person('Admin');
    const bob = await person('Bob');
    const carol = await person('Carol');
    const dave = await person('Dave', false);
    const id = await existingTeam(admin, [bob, carol, dave]);

    const first = await (await get(id, admin.token)).json();
    expect(first.head).toBeNull();
    expect(first.admin_did).toBe(admin.root.did);
    expect(first.members.map((m: { user_id: string }) => m.user_id).sort()).toEqual([bob, carol, dave].map((p) => p.actor.user.id).sort());
    expect(first.members.find((m: { user_id: string }) => m.user_id === dave.actor.user.id).did, 'no chain yet').toBeNull();
    expect(first.members.find((m: { user_id: string }) => m.user_id === bob.actor.user.id)).toMatchObject({ did: bob.root.did, name: bob.actor.user.name });

    // version 1: the admin alone (the route that exists already)
    const v1 = await signedList(id, admin, 1, null, [admin]);
    const stored = await membersRoute.POST(req('/x', { body: v1, headers: bearer(admin.token) }) as never, ctx(id) as never);
    expect(stored.status, JSON.stringify(await stored.clone().json())).toBe(201);
    const afterV1 = await (await get(id, admin.token)).json();
    expect(afterV1.head.version).toBe(1);
    expect(afterV1.members).toHaveLength(3);

    // Bob anchors and the admin adds him as an EXISTING member (no join request): he leaves the unlisted set
    const h = await headOf(bob.chain[0]);
    const a = buildAnchor({
      member_did: bob.root.did, team_id: id, admin_did: admin.root.did, version: 1, prev: null,
      key_id: bob.dev.record.key_id, chain_seq: h.seq, chain_head: h.hash, created_at: nowSec(), nonce: nonce(),
    });
    const anchored = await anchorRoute.POST(req('/x', { body: { anchor: a, sig: await signObject(a, bob.dev.seed), check: await checkOver(bob.dev.checkPriv!, await objectHash(a)) }, headers: bearer(bob.token) }) as never, ctx(id) as never);
    expect(anchored.status, JSON.stringify(await anchored.clone().json())).toBe(201);
    const v2 = await signedList(id, admin, 2, v1.list, [admin, bob]);
    const added = await membersRoute.POST(req('/x', { body: v2, headers: bearer(admin.token) }) as never, ctx(id) as never);
    expect(added.status, JSON.stringify(await added.clone().json())).toBe(201);
    const afterV2 = await (await get(id, admin.token)).json();
    expect(afterV2.head.version).toBe(2);
    expect(afterV2.members.map((m: { user_id: string }) => m.user_id).sort()).toEqual([carol, dave].map((p) => p.actor.user.id).sort());
  });

  it('only the admin reads it', async () => {
    const admin = await person('Admin');
    const bob = await person('Bob');
    const id = await existingTeam(admin, [bob]);
    const res = await get(id, bob.token);
    expect(res.status).toBe(403);
    expect(JSON.stringify(await res.json())).toContain('ADMIN_REQUIRED');
    expect((await get(id, 'not-a-token')).status).toBe(401);
  });
});
