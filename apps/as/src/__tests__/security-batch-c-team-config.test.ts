/**
 * C6 (security plan): a team's caps and approvers change only with the admin's own device signature, through the
 * existing change-confirmation channel. Real handlers, real Postgres, real chains and a real passkey (the fixture
 * of device-change-confirmations.test.ts). With SUVEREN_TEAM_CONFIG_SIGNED off the route is as it was.
 */
import { describe, it, expect, afterEach } from 'vitest';
import { randomBytes } from 'node:crypto';
import { sql } from 'kysely';
import { b64uEncode, objectHash, signObject, type ChainEntry } from '@humanagencyp/hap-core/device-keys';
import { newDevice, newRoot, genesisEntry, headOf, req, errCode, signInAs, type Device, type Root } from './helpers/device-chain';
import { addBy, assertion, newPhone, phoneSigninBody, registration, type Phone } from './helpers/phone';
import { newActor } from './store-contract/harness';
import { NextRequest } from 'next/server';

process.env.SUVEREN_DEVICE_KEYS = 'on';
process.env.SUVEREN_APP_ORIGIN = 'https://approve.suveren.ai';

const chainRoute = await import('../app/api/devices/chain/route');
const challengeRoute = await import('../app/api/devices/challenge/route');
const sessionRoute = await import('../app/api/devices/session/route');
const enrolRoute = await import('../app/api/enrolment-codes/route');
const pairingsRoute = await import('../app/api/devices/pairings/route');
const passkeyRoute = await import('../app/api/devices/pairings/[id]/passkey/route');
const listRoute = await import('../app/api/devices/confirmations/route');
const oneRoute = await import('../app/api/devices/confirmations/[id]/route');
const answerRoute = await import('../app/api/devices/confirmations/[id]/answer/route');
const { createSession } = await import('../lib/session');
const { getDb } = await import('../lib/db');
const { approveAppMayCall } = await import('../lib/auth');
const { deleteUser } = await import('../lib/users');
const { REQUEST_TTL_SECONDS, MAX_OPEN_PER_PERSON } = await import('../lib/device-keys/change-confirmations');

const ids = (id: string) => ({ params: Promise.resolve({ id }) });
const ip = () => ({ 'x-forwarded-for': `10.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}` });
const rid = () => b64uEncode(new Uint8Array(randomBytes(16)));
const now = () => Math.floor(Date.now() / 1000);
const HEX = 'a'.repeat(64);

interface Person {
  apiKey: string; userId: string; root: Root; gw: Device; phone: Phone; tip: ChainEntry; head: { seq: number; hash: string };
  gwBearer: Record<string, string>; phoneBearer: Record<string, string>;
}

async function person(): Promise<Person> {
  const actor = await newActor('change-confirm');
  const root = await newRoot();
  const gw = await newDevice({ check: false, label: 'Home Mac' });
  // A computer without a check key cannot admit a phone; a second computer with one does, then stays in the chain.
  const admitter = await newDevice();
  const g = await genesisEntry(root, admitter);
  const code = (await (await enrolRoute.POST(req('/api/enrolment-codes', { headers: { cookie: `hap-session=${await createSession(actor.user.id, 'email-link')}` } }))).json()).code;
  expect((await chainRoute.POST(req('/api/devices/chain', { body: { entry: g, enrolment_code: code } }))).status).toBe(201);
  let head = await headOf(g);
  const admitterToken = await signInAs({ challenge: challengeRoute, session: sessionRoute }, root, admitter, head);
  const ab = { authorization: `Bearer ${admitterToken}` };
  // the check-less computer
  const e1 = await addBy(root, g, admitter, gw);
  expect((await chainRoute.POST(req('/api/devices/chain', { body: { entry: e1 }, headers: ab }))).status).toBe(201);
  // the phone, through a pairing id
  const phone = await newPhone();
  const pid = rid();
  expect((await pairingsRoute.POST(req('/api/devices/pairings', { body: { pairing_id: pid, expires_at: now() + 600 }, headers: ab }))).status).toBe(201);
  expect((await passkeyRoute.POST(req(`/api/devices/pairings/${pid}/passkey`, { body: registration(phone.pk, phone.record.key_id), headers: ip() }), ids(pid))).status).toBe(201);
  const e2 = await addBy(root, e1, admitter, phone);
  const r2 = await chainRoute.POST(req('/api/devices/chain', { body: { entry: e2, pairing_id: pid }, headers: ab }));
  expect(r2.status, JSON.stringify(await r2.clone().json())).toBe(201);
  head = await headOf(e2);
  const gwToken = await signInAs({ challenge: challengeRoute, session: sessionRoute }, root, gw, head);
  const ps = await sessionRoute.POST(req('/api/devices/session', { body: await phoneSigninBody(challengeRoute, root, phone, head) }));
  expect(ps.status, JSON.stringify(await ps.clone().json())).toBe(200);
  const phoneToken = (await ps.json()).token;
  return { apiKey: actor.apiKey, userId: actor.user.id, root, gw, phone, tip: e2, head, gwBearer: { authorization: `Bearer ${gwToken}` }, phoneBearer: { authorization: `Bearer ${phoneToken}` } };
}

async function envelope(p: Person, signer: Device = p.gw, over: Record<string, unknown> = {}) {
  const env = {
    typ: 'suveren-gateway-envelope', v: 1, kind: 'change-request', gateway_key_id: signer.record.key_id,
    chain_seq: p.head.seq, chain_head: p.head.hash, content_hash: `sha256:${'b'.repeat(64)}`, issued_at: now(), ...over,
  };
  return { envelope: env, sender_sig: await signObject(env, signer.seed) };
}

async function post(p: Person, o: { id?: string; wraps?: Record<string, unknown>; env?: Awaited<ReturnType<typeof envelope>>; bearer?: Record<string, string>; extra?: Record<string, unknown> } = {}) {
  const id = o.id ?? rid();
  const env = o.env ?? await envelope(p);
  const body = {
    request_id: id, ...env, ciphertext: b64uEncode(new Uint8Array(randomBytes(80))),
    device_keys: o.wraps ?? { [p.phone.record.key_id]: { ct: b64uEncode(new Uint8Array(randomBytes(48))), enc: b64uEncode(new Uint8Array(randomBytes(32))) } },
    ...o.extra,
  };
  return { id, res: await listRoute.POST(req('/api/devices/confirmations', { body, headers: o.bearer ?? p.gwBearer })) };
}

async function confirmation(p: Person, id: string, over: Record<string, unknown> = {}) {
  return {
    typ: 'suveren-change-confirmation', v: 1, root_did: p.root.did, key_id: p.phone.record.key_id, chain_seq: p.head.seq, chain_head: p.head.hash,
    request_id: id, change_hash: HEX, gateway_key_id: p.gw.record.key_id, decision: 'allow', confirmed_at: now(), ...over,
  };
}

async function answer(p: Person, id: string, c: Record<string, unknown>, o: { sigBy?: Device; check?: unknown | null; bearer?: Record<string, string> } = {}) {
  const sig = await signObject(c, (o.sigBy ?? p.phone).seed);
  const check = o.check === null ? undefined : o.check ?? await assertion(p.phone.pk, await objectHash(c));
  return answerRoute.POST(req(`/api/devices/confirmations/${id}/answer`, { body: { confirmation: c, sig, ...(check !== undefined ? { check } : {}) }, headers: o.bearer ?? p.phoneBearer }), ids(id));
}


const configRoute = await import('../app/api/groups/[id]/profile-config/[profileId]/route');
const { createGroup } = await import('../lib/groups-store');
const { teamConfigChangeHash } = await import('../lib/device-keys/team-config-confirmation');

const PROFILE = 'p@0.1';
const put = (p: Person, groupId: string, body: Record<string, unknown>) =>
  configRoute.PUT(
    new NextRequest(`http://localhost/api/groups/${groupId}/profile-config/${PROFILE}`, { method: 'PUT', headers: { 'Content-Type': 'application/json', 'X-API-Key': p.apiKey }, body: JSON.stringify(body) }),
    { params: Promise.resolve({ id: groupId, profileId: PROFILE }) },
  );
const change = (p: Person) => ({ approvers: [p.userId], approvals: 1 });

afterEach(() => { delete process.env.SUVEREN_TEAM_CONFIG_SIGNED; });

/** Post a request and have the phone answer it with `allow` for the given change hash. */
async function confirmed(p: Person, hash: string) {
  const { id, res } = await post(p);
  expect(res.status).toBe(201);
  const a = await answer(p, id, await confirmation(p, id, { change_hash: hash }));
  expect(a.status).toBe(201);
  return id;
}

describe('C6 — team caps and approvers change only with the admin\'s device signature', () => {
  it('C6: switch off — a plain login changes the config, as before', async () => {
    const p = await person();
    const { group } = await createGroup('C6 off', p.userId);
    expect((await put(p, group.id, change(p))).status).toBe(200);
  });

  it('C6: switch on — a plain login without a confirmation is refused', async () => {
    process.env.SUVEREN_TEAM_CONFIG_SIGNED = 'on';
    const p = await person();
    const { group } = await createGroup('C6 none', p.userId);
    const res = await put(p, group.id, change(p));
    expect(res.status).toBe(403);
    expect((await res.json()).errors[0].code).toBe('DEVICE_CONFIRMATION_REQUIRED');
  });

  it('C6: switch on — a confirmation for this exact change applies it once; a second use, or another change, is refused', async () => {
    process.env.SUVEREN_TEAM_CONFIG_SIGNED = 'on';
    const p = await person();
    const { group } = await createGroup('C6 on', p.userId);
    const hash = await teamConfigChangeHash(group.id, PROFILE, change(p));
    const id = await confirmed(p, hash);
    expect((await put(p, group.id, { ...change(p), change_request_id: id })).status).toBe(200);
    const again = await put(p, group.id, { ...change(p), change_request_id: id });
    expect(again.status).toBe(403);

    const other = await confirmed(p, hash);
    const res = await put(p, group.id, { approvers: [p.userId, 'someone-else'], approvals: 1, change_request_id: other });
    expect(res.status).toBe(403);
    expect((await res.json()).errors[0].code).toBe('DEVICE_CONFIRMATION_MISMATCH');
  });
});
