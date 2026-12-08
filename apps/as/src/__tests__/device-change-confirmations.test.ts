/**
 * A computer's change to a connector login, confirmed on the person's phone (device-keys plan 7 phone path, 6.1, 6.2, 20.4,
 * 20.13; stage D3). Real handlers, real Postgres, real chains (hap-core), real Ed25519 device keys and a real P-256 passkey
 * with WebAuthn-shaped assertions; nothing is mocked.
 *
 * The Authority Server only carries: it never reads the change. These tests check what it does refuse: unsigned or foreign
 * envelopes, wraps for devices that are not the person's phones, answers for another request, device or identity, a bad
 * signature or check, a second answer, an expired request; and who may read what (a phone its own wrap only, the sending
 * gateway the answer only).
 */
import { describe, it, expect } from 'vitest';
import { randomBytes } from 'node:crypto';
import { sql } from 'kysely';
import { b64uEncode, objectHash, signObject, type ChainEntry } from '@humanagencyp/hap-core/device-keys';
import { newDevice, newRoot, genesisEntry, headOf, req, errCode, signInAs, type Device, type Root } from './helpers/device-chain';
import { addBy, assertion, newPhone, phoneSigninBody, registration, type Phone } from './helpers/phone';
import { newActor } from './store-contract/harness';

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
  userId: string; root: Root; gw: Device; phone: Phone; tip: ChainEntry; head: { seq: number; hash: string };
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
  return { userId: actor.user.id, root, gw, phone, tip: e2, head, gwBearer: { authorization: `Bearer ${gwToken}` }, phoneBearer: { authorization: `Bearer ${phoneToken}` } };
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

describe('switch off', () => {
  it('every route answers 404 and nothing is written', async () => {
    process.env.SUVEREN_DEVICE_KEYS = 'off';
    try {
      const id = rid();
      expect((await listRoute.POST(req('/api/devices/confirmations', { body: {} }))).status).toBe(404);
      expect((await listRoute.GET(req('/api/devices/confirmations'))).status).toBe(404);
      expect((await oneRoute.GET(req(`/api/devices/confirmations/${id}`), ids(id))).status).toBe(404);
      expect((await oneRoute.DELETE(req(`/api/devices/confirmations/${id}`, { method: 'DELETE' }), ids(id))).status).toBe(404);
      expect((await answerRoute.POST(req(`/api/devices/confirmations/${id}/answer`, { body: {} }), ids(id))).status).toBe(404);
    } finally {
      process.env.SUVEREN_DEVICE_KEYS = 'on';
    }
  });
});

describe('a computer sends a change request', () => {
  it('is stored and carried to the phone, its own wrap only; the gateway then reads the answer', async () => {
    const p = await person();
    const other = await newPhone();
    const { id, res } = await post(p);
    expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
    const made = await res.json();
    expect(made.request_id).toBe(id);
    expect(made.expires_at).toBeGreaterThanOrEqual(now() + REQUEST_TTL_SECONDS - 5);

    const list = await (await listRoute.GET(req('/api/devices/confirmations', { headers: p.phoneBearer }))).json();
    expect(list.requests.map((r: { request_id: string }) => r.request_id)).toContain(id);
    const mine = list.requests.find((r: { request_id: string }) => r.request_id === id);
    expect(Object.keys(mine.device_keys)).toEqual([p.phone.record.key_id]);
    expect(mine.envelope.gateway_key_id).toBe(p.gw.record.key_id);
    expect(mine.status).toBe('waiting');
    expect(other.record.key_id).not.toBe(p.phone.record.key_id);

    // waiting, then answered: the gateway gets the answer exactly as the phone signed it
    expect((await (await oneRoute.GET(req(`/api/devices/confirmations/${id}`, { headers: p.gwBearer }), ids(id))).json()).status).toBe('waiting');
    const c = await confirmation(p, id);
    const a = await answer(p, id, c);
    expect(a.status, JSON.stringify(await a.clone().json())).toBe(201);
    const got = await (await oneRoute.GET(req(`/api/devices/confirmations/${id}`, { headers: p.gwBearer }), ids(id))).json();
    expect(got.status).toBe('answered');
    expect(got.answer.confirmation).toEqual(c);
    expect(typeof got.answer.sig).toBe('string');
    expect(got.answer.check).toBeTruthy();
    // an answered request leaves the phone's list
    const after = await (await listRoute.GET(req('/api/devices/confirmations', { headers: p.phoneBearer }))).json();
    expect(after.requests.map((r: { request_id: string }) => r.request_id)).not.toContain(id);
  });

  it('the row never holds anything but what the gateway sealed and signed', async () => {
    const p = await person();
    const { id } = await post(p);
    const { rows } = await sql<Record<string, unknown>>`select * from change_confirmations where request_id = ${id}`.execute(getDb());
    expect(Object.keys(rows[0]).sort()).toEqual(['answer', 'answer_check', 'answer_sig', 'answered_at', 'answered_by_key_id', 'ciphertext', 'created_at', 'device_keys', 'envelope', 'expires_at', 'gateway_key_id', 'request_id', 'sender_sig', 'user_id']);
  });

  it('refuses a phone session, an unsigned or foreign envelope, and an envelope naming another device', async () => {
    const p = await person();
    expect((await post(p, { bearer: p.phoneBearer })).res.status).toBe(403);
    const env = await envelope(p);
    expect(await errCode((await post(p, { env: { ...env, sender_sig: env.sender_sig.slice(0, -2) + (env.sender_sig.endsWith('AA') ? 'BB' : 'AA') } })).res)).toBe('BAD_SIGNATURE');
    // signed by another key while naming this gateway
    const stranger = await newDevice();
    const forged = { envelope: (await envelope(p)).envelope, sender_sig: (await envelope(p, stranger)).sender_sig };
    forged.envelope.gateway_key_id = p.gw.record.key_id;
    expect(await errCode((await post(p, { env: forged })).res)).toBe('BAD_SIGNATURE');
    // names another device
    expect(await errCode((await post(p, { env: await envelope(p, stranger) })).res)).toBe('NOT_THIS_GATEWAY');
    // another kind, an extra member
    expect(await errCode((await post(p, { env: await envelope(p, p.gw, { kind: 'prepared-mandate' }) })).res)).toBe('MALFORMED');
    expect(await errCode((await post(p, { extra: { note: 'x' } })).res)).toBe('MALFORMED');
  });

  it('refuses a wrap for a device that is not an active phone of this person', async () => {
    const p = await person();
    const q = await person();
    const w = () => ({ ct: b64uEncode(new Uint8Array(randomBytes(48))), enc: b64uEncode(new Uint8Array(randomBytes(32))) });
    expect(await errCode((await post(p, { wraps: { [q.phone.record.key_id]: w() } })).res)).toBe('NOT_YOUR_PHONE');
    expect(await errCode((await post(p, { wraps: { [p.gw.record.key_id]: w() } })).res)).toBe('NOT_YOUR_PHONE');
    expect(await errCode((await post(p, { wraps: {} })).res)).toBe('MALFORMED');
  });

  it('a request id is used once, and a person has at most a few open requests', async () => {
    const p = await person();
    const { id } = await post(p);
    expect(await errCode((await post(p, { id })).res)).toBe('REQUEST_EXISTS');
    for (let i = 1; i < MAX_OPEN_PER_PERSON; i += 1) expect((await post(p)).res.status).toBe(201);
    expect(await errCode((await post(p)).res)).toBe('TOO_MANY_REQUESTS');
  });

  it('only unanswered requests count as open, and concurrent sends never pass the limit (L4)', async () => {
    const p = await person();
    const made: string[] = [];
    for (let i = 0; i < MAX_OPEN_PER_PERSON; i += 1) { const r = await post(p); expect(r.res.status).toBe(201); made.push(r.id); }
    expect(await errCode((await post(p)).res)).toBe('TOO_MANY_REQUESTS');
    // One is answered: it no longer counts, so one more fits.
    expect((await answer(p, made[0], await confirmation(p, made[0], { decision: 'deny' }), { check: null })).status).toBe(201);
    expect((await post(p)).res.status).toBe(201);
    // Six at once for a fresh person: exactly five are stored.
    const q = await person();
    const all = await Promise.all(Array.from({ length: MAX_OPEN_PER_PERSON + 1 }, () => post(q)));
    expect(all.filter((r) => r.res.status === 201)).toHaveLength(MAX_OPEN_PER_PERSON);
    expect(all.filter((r) => r.res.status === 429)).toHaveLength(1);
  });

  it('the sending gateway withdraws its request; another person cannot', async () => {
    const p = await person();
    const q = await person();
    const { id } = await post(p);
    expect((await oneRoute.DELETE(req(`/api/devices/confirmations/${id}`, { method: 'DELETE', headers: q.gwBearer }), ids(id))).status).toBe(204);
    expect((await oneRoute.GET(req(`/api/devices/confirmations/${id}`, { headers: p.gwBearer }), ids(id))).status).toBe(200);
    expect((await oneRoute.DELETE(req(`/api/devices/confirmations/${id}`, { method: 'DELETE', headers: p.gwBearer }), ids(id))).status).toBe(204);
    expect((await oneRoute.GET(req(`/api/devices/confirmations/${id}`, { headers: p.gwBearer }), ids(id))).status).toBe(404);
    expect((await oneRoute.DELETE(req(`/api/devices/confirmations/${id}`, { method: 'DELETE', headers: p.phoneBearer }), ids(id))).status).toBe(403);
  });
});

describe('who reads what', () => {
  it('another person\'s phone and gateway get 404; the phone of the person gets the request, not the answer', async () => {
    const p = await person();
    const q = await person();
    const { id } = await post(p);
    expect((await oneRoute.GET(req(`/api/devices/confirmations/${id}`, { headers: q.phoneBearer }), ids(id))).status).toBe(404);
    expect((await oneRoute.GET(req(`/api/devices/confirmations/${id}`, { headers: q.gwBearer }), ids(id))).status).toBe(404);
    const mine = await (await oneRoute.GET(req(`/api/devices/confirmations/${id}`, { headers: p.phoneBearer }), ids(id))).json();
    expect(mine.ciphertext).toBeTruthy();
    expect(mine.answer).toBeUndefined();
    expect((await listRoute.GET(req('/api/devices/confirmations', { headers: p.gwBearer }))).status).toBe(403);
  });

  it('the phone routes are on the phone\'s allow-list, nothing more', () => {
    expect(approveAppMayCall('GET', '/api/devices/confirmations')).toBe(true);
    expect(approveAppMayCall('GET', '/api/devices/confirmations/abc')).toBe(true);
    expect(approveAppMayCall('POST', '/api/devices/confirmations/abc/answer')).toBe(true);
    expect(approveAppMayCall('POST', '/api/devices/confirmations')).toBe(false);
    expect(approveAppMayCall('DELETE', '/api/devices/confirmations/abc')).toBe(false);
  });
});

describe('the phone answers', () => {
  it('a deny is stored without a check; an allow without one is refused', async () => {
    const p = await person();
    const { id } = await post(p);
    expect(await errCode(await answer(p, id, await confirmation(p, id), { check: null }))).toBe('CHECK_REQUIRED');
    const deny = await confirmation(p, id, { decision: 'deny' });
    expect((await answer(p, id, deny, { check: null })).status).toBe(201);
    const got = await (await oneRoute.GET(req(`/api/devices/confirmations/${id}`, { headers: p.gwBearer }), ids(id))).json();
    expect(got.answer.confirmation.decision).toBe('deny');
    expect(got.answer.check).toBeUndefined();
  });

  it('the first answer wins', async () => {
    const p = await person();
    const { id } = await post(p);
    expect((await answer(p, id, await confirmation(p, id))).status).toBe(201);
    expect(await errCode(await answer(p, id, await confirmation(p, id, { decision: 'deny' }), { check: null }))).toBe('ALREADY_ANSWERED');
  });

  it('refuses an answer for another request, gateway, device or identity, a bad signature and a check over something else', async () => {
    const p = await person();
    const { id } = await post(p);
    const { id: other } = await post(p);
    expect(await errCode(await answer(p, id, await confirmation(p, other)))).toBe('WRONG_REQUEST');
    expect(await errCode(await answer(p, id, await confirmation(p, id, { gateway_key_id: p.phone.record.key_id })))).toBe('WRONG_REQUEST');
    expect(await errCode(await answer(p, id, await confirmation(p, id, { key_id: p.gw.record.key_id })))).toBe('NOT_THIS_DEVICE');
    const q = await person();
    expect(await errCode(await answer(p, id, await confirmation(p, id, { root_did: q.root.did })))).toBe('WRONG_ROOT');
    expect(await errCode(await answer(p, id, await confirmation(p, id), { sigBy: p.gw }))).toBe('BAD_SIGNATURE');
    const c = await confirmation(p, id);
    const elsewhere = await assertion(p.phone.pk, await objectHash({ ...c, decision: 'deny' }));
    expect(await errCode(await answer(p, id, c, { check: elsewhere }))).toBe('BAD_CHECK');
    expect(await errCode(await answer(p, id, await confirmation(p, id, { confirmed_at: now() + 3600 })))).toBe('BAD_TIME');
    expect(await errCode(await answer(p, id, await confirmation(p, id, { extra: 1 })))).toBe('MALFORMED');
    // a gateway session cannot answer
    expect((await answer(p, id, await confirmation(p, id), { bearer: p.gwBearer })).status).toBe(403);
    // nothing was stored by any of these
    expect((await (await oneRoute.GET(req(`/api/devices/confirmations/${id}`, { headers: p.gwBearer }), ids(id))).json()).status).toBe('waiting');
  });

  it('another person\'s phone cannot answer', async () => {
    const p = await person();
    const q = await person();
    const { id } = await post(p);
    const c = { ...(await confirmation(q, id)), gateway_key_id: p.gw.record.key_id };
    expect((await answer(q, id, c)).status).toBe(404);
  });
});

describe('expiry and clean-up', () => {
  it('an expired request is gone for everyone, and cannot be answered', async () => {
    const p = await person();
    const { id } = await post(p);
    await sql`update change_confirmations set expires_at = ${now() - 1} where request_id = ${id}`.execute(getDb());
    expect((await oneRoute.GET(req(`/api/devices/confirmations/${id}`, { headers: p.gwBearer }), ids(id))).status).toBe(404);
    expect((await answer(p, id, await confirmation(p, id))).status).toBe(404);
    const { rows } = await sql`select 1 from change_confirmations where request_id = ${id}`.execute(getDb());
    expect(rows).toHaveLength(0);
  });

  it('a deleted account takes its requests with it', async () => {
    const p = await person();
    const { id } = await post(p);
    expect(await deleteUser(p.userId)).toBe(true);
    const { rows } = await sql`select 1 from change_confirmations where request_id = ${id}`.execute(getDb());
    expect(rows).toHaveLength(0);
  });
});
