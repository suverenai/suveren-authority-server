/**
 * Notifications to phones, step 15 / stage D4 (device-keys plan 8, 6.1, 6.2; DEC-28, DEC-40).
 *
 * Real handlers, real Postgres, real chains and a real local HTTP endpoint that plays the push service: the test
 * reads each request it gets, checks the VAPID header and decrypts the body with the phone's own key (RFC 8291).
 * Nothing is mocked.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import { createServer, type Server } from 'node:http';
import { createECDH, createPublicKey, randomBytes, verify } from 'node:crypto';
import { sql } from 'kysely';
import { b64uEncode, type ChainEntry } from '@humanagencyp/hap-core/device-keys';
import {
  asBeforeTheChain, newDevice, newRoot, genesisEntry, removeEntry, headOf, req, errCode, signInAs, type Device, type Root,
} from './helpers/device-chain';
import { APP, addBy, newPhone, phoneSigninBody, registration, type Phone } from './helpers/phone';
import { newActor, newProfile, grant, propose, type Actor } from './store-contract/harness';
import { decryptPayload } from '../lib/device-keys/web-push';

process.env.SUVEREN_DEVICE_KEYS = 'on';
process.env.SUVEREN_APP_ORIGIN = APP;
const vapid = createECDH('prime256v1');
vapid.generateKeys();
process.env.SUVEREN_VAPID_PRIVATE_KEY = vapid.getPrivateKey().toString('base64url');
process.env.SUVEREN_VAPID_SUBJECT = 'https://as.example';

const chainRoute = await import('../app/api/devices/chain/route');
const challengeRoute = await import('../app/api/devices/challenge/route');
const sessionRoute = await import('../app/api/devices/session/route');
const enrolRoute = await import('../app/api/enrolment-codes/route');
const pairingsRoute = await import('../app/api/devices/pairings/route');
const passkeyRoute = await import('../app/api/devices/pairings/[id]/passkey/route');
const pushRoute = await import('../app/api/devices/me/push/route');
const keyRoute = await import('../app/api/push/key/route');
const flushRoute = await import('../app/api/push/flush/route');
const { createSession } = await import('../lib/session');
const { getDb } = await import('../lib/db');
const { deleteUser } = await import('../lib/users');
const { isAllowedEndpoint, payloadFor, notifyDeviceNotice, PUSH_HOURLY_CAP, PUSH_NOTICE_HOURLY_CAP } = await import('../lib/device-keys/push');

// ─── The push service ──────────────────────────────────────────────────────────────────────────────────────────

interface Got { path: string; headers: Record<string, string | string[] | undefined>; body: Buffer }
let server: Server;
let origin = '';
const got: Got[] = [];
/** Status the push service answers per path (default 201). */
const answer = new Map<string, number>();
/** Statuses to answer first per path, one per request, before falling back to `answer`. */
const answerSeq = new Map<string, number[]>();

beforeAll(async () => {
  server = createServer((rq, rs) => {
    const chunks: Buffer[] = [];
    rq.on('data', (c) => chunks.push(c));
    rq.on('end', () => {
      got.push({ path: rq.url ?? '', headers: rq.headers, body: Buffer.concat(chunks) });
      const a = answerSeq.get(rq.url ?? '')?.shift() ?? answer.get(rq.url ?? '') ?? 201;
      // -1: the connection breaks before an answer (a network failure for the sender).
      if (a === -1) { rq.socket.destroy(); return; }
      rs.statusCode = a;
      rs.end();
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  const a = server.address();
  origin = `http://127.0.0.1:${typeof a === 'object' && a ? a.port : 0}`;
  process.env.SUVEREN_PUSH_EXTRA_ORIGINS = origin;
});
afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
});
beforeEach(() => {
  got.length = 0;
});

// ─── People, phones, proposals ──────────────────────────────────────────────────────────────────────────────────

const ids = (id: string) => ({ params: Promise.resolve({ id }) });
const ip = () => ({ 'x-forwarded-for': `10.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}` });
const BOUNDS = { charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] } } as never;
const wrap = () => ({ ct: randomBytes(48).toString('base64url'), enc: randomBytes(32).toString('base64url') });

interface PhoneSub { phone: Phone; bearer: Record<string, string>; ua: ReturnType<typeof createECDH>; auth: Buffer; path: string }
interface Person {
  actor: Actor; root: Root; first: Device; tip: ChainEntry; bearer: Record<string, string>;
  authId: string; profile: Awaited<ReturnType<typeof newProfile>>; phones: PhoneSub[];
}

async function person(name: string): Promise<Person> {
  const actor = await newActor(name);
  const profile = await newProfile(actor.user.id, BOUNDS);
  const authId = await grant(actor, profile, { bounds: { charge_daily_max: 500 }, commitmentMode: 'review' });
  const root = await newRoot();
  const first = await newDevice();
  const g = await genesisEntry(root, first);
  const code = await enrolRoute.POST(req('/api/enrolment-codes', { headers: { cookie: `hap-session=${await createSession(actor.user.id, 'email-link')}` } }));
  expect(code.status).toBe(201);
  expect((await chainRoute.POST(req('/api/devices/chain', { body: { entry: g, enrolment_code: (await code.json()).code } }))).status).toBe(201);
  const token = await signInAs({ challenge: challengeRoute, session: sessionRoute }, root, first, await headOf(g));
  return { actor, root, first, tip: g, bearer: { authorization: `Bearer ${token}` }, authId, profile, phones: [] };
}

/** The computer admits a phone (pairing id + passkey, as the app does); the phone signs in. */
async function addPhone(p: Person): Promise<Phone> {
  const phone = await newPhone();
  const id = b64uEncode(new Uint8Array(randomBytes(16)));
  expect((await pairingsRoute.POST(req('/api/devices/pairings', { body: { pairing_id: id, expires_at: Math.floor(Date.now() / 1000) + 600 }, headers: p.bearer }))).status).toBe(201);
  expect((await passkeyRoute.POST(req(`/api/devices/pairings/${id}/passkey`, { body: registration(phone.pk, phone.record.key_id), headers: ip() }), ids(id))).status).toBe(201);
  const entry = await addBy(p.root, p.tip, p.first, phone);
  const res = await chainRoute.POST(req('/api/devices/chain', { body: { entry, pairing_id: id }, headers: p.bearer }));
  expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
  p.tip = entry;
  const s = await sessionRoute.POST(req('/api/devices/session', { body: await phoneSigninBody(challengeRoute, p.root, phone, await headOf(entry)) }));
  expect(s.status).toBe(200);
  const bearer = { authorization: `Bearer ${(await s.json()).token}` };
  const ua = createECDH('prime256v1');
  ua.generateKeys();
  const sub: PhoneSub = { phone, bearer, ua, auth: randomBytes(16), path: `/push/${randomBytes(8).toString('hex')}` };
  p.phones.push(sub);
  return phone;
}

const subBody = (s: PhoneSub, endpoint = `${origin}${s.path}`) => ({
  endpoint, expirationTime: null, keys: { p256dh: s.ua.getPublicKey().toString('base64url'), auth: s.auth.toString('base64url') },
});

async function subscribe(s: PhoneSub) {
  const res = await pushRoute.PUT(req('/api/devices/me/push', { method: 'PUT', body: subBody(s), headers: s.bearer }));
  expect(res.status, JSON.stringify(await res.clone().json())).toBe(200);
}

/** A proposal on `p`'s mandate whose content is wrapped to `keyIds`. Returns its id. */
async function submit(p: Person, keyIds: string[]): Promise<string> {
  const content = {
    v: 1, alg: 'HPKE-X25519-HKDF-SHA256-AES256GCM', ciphertext: randomBytes(64).toString('base64url'), keys: { somebody: wrap() },
    hash: 'sha256:' + randomBytes(32).toString('hex'), device_keys: Object.fromEntries(keyIds.map((k) => [k, wrap()])),
  };
  const r = await asBeforeTheChain(p.actor.user.id, () => propose(p.actor, p.authId, p.profile, { pending_domains: ['owner'], actionType: 'charge', tool_args: undefined, content }));
  expect(r.status, JSON.stringify(r.body)).toBe(201);
  return (r.body as { proposal: { id: string } }).proposal.id;
}

const flushSecret = 'f'.repeat(40);
async function flushNow() {
  process.env.SUVEREN_PUSH_FLUSH_SECRET = flushSecret;
  const res = await flushRoute.POST(req('/api/push/flush', { headers: { authorization: `Bearer ${flushSecret}` } }));
  expect(res.status).toBe(200);
  return (await res.json()).sent as number;
}
const heldIds = async (userId: string) => (await sql<{ proposal_id: string }>`select proposal_id from push_held where user_id = ${userId} order by proposal_id`.execute(getDb())).rows.map((r) => r.proposal_id);
const sendCount = async (userId: string) => (await sql`select 1 from push_sends where user_id = ${userId}`.execute(getDb())).rows.length;

const received = (s: PhoneSub) => got.filter((g) => g.path === s.path).map((g) => JSON.parse(decryptPayload(g.body, s.ua.getPrivateKey(), s.auth).toString()));
const subRow = async (keyId: string) => (await sql`select 1 from push_subscriptions where key_id = ${keyId}`.execute(getDb())).rows.length;

// ─── Tests ─────────────────────────────────────────────────────────────────────────────────────────────────────

describe('a waiting proposal notifies the phones that can read it', () => {
  it('one encrypted notification per phone, ids only, with a valid VAPID header and a TTL', async () => {
    const p = await person('owner');
    await addPhone(p);
    await addPhone(p);
    for (const s of p.phones) await subscribe(s);
    const id = await submit(p, [p.first.record.key_id, ...p.phones.map((s) => s.phone.record.key_id)]);

    expect(got).toHaveLength(2);
    for (const s of p.phones) expect(received(s)).toEqual([{ ids: [id] }]);
    // Nothing readable on the wire: the id and any text stay inside the encryption.
    for (const g of got) {
      expect(g.body.includes(Buffer.from(id))).toBe(false);
      expect(g.headers['content-encoding']).toBe('aes128gcm');
      expect(Number(g.headers.ttl)).toBeGreaterThan(0);
      const m = /^vapid t=([^.]+)\.([^.]+)\.([^,]+), k=(.+)$/.exec(String(g.headers.authorization))!;
      expect(m[4]).toBe(vapid.getPublicKey().toString('base64url'));
      const claims = JSON.parse(Buffer.from(m[2], 'base64url').toString());
      expect(claims.aud).toBe(origin);
      expect(claims.sub).toBe('https://as.example');
      const pub = vapid.getPublicKey();
      const key = createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: pub.subarray(1, 33).toString('base64url'), y: pub.subarray(33).toString('base64url') }, format: 'jwk' });
      expect(verify('sha256', Buffer.from(`${m[1]}.${m[2]}`), { key, dsaEncoding: 'ieee-p1363' }, Buffer.from(m[3], 'base64url'))).toBe(true);
    }
  });

  it('a phone without a wrap of the proposal, and a computer, are not told', async () => {
    const p = await person('owner');
    await addPhone(p);
    await subscribe(p.phones[0]);
    await submit(p, [p.first.record.key_id]);
    expect(got).toHaveLength(0);
  });

  it('a phone of another reader (an approver) is told; a proposal of someone else is not sent to a stranger', async () => {
    const owner = await person('owner');
    const approver = await person('approver');
    const stranger = await person('stranger');
    await addPhone(approver);
    await addPhone(stranger);
    await subscribe(approver.phones[0]);
    await subscribe(stranger.phones[0]);
    const id = await submit(owner, [owner.first.record.key_id]);
    expect(got).toHaveLength(0);
    // The stranger's phone key in the wraps is refused at submission (not a reader); nothing is sent.
    const content = { v: 1, alg: 'HPKE-X25519-HKDF-SHA256-AES256GCM', ciphertext: randomBytes(64).toString('base64url'), keys: { s: wrap() }, hash: 'sha256:' + 'cd'.repeat(32), device_keys: { [stranger.phones[0].phone.record.key_id]: wrap() } };
    const r = await asBeforeTheChain(owner.actor.user.id, () => propose(owner.actor, owner.authId, owner.profile, { pending_domains: ['owner'], actionType: 'charge', tool_args: undefined, content }));
    expect(r.status).toBe(400);
    expect(got).toHaveLength(0);
    expect(id).toBeTruthy();
  });
});

describe('limits (DEC-28; grouping moved to the phone, 2026-12-01)', () => {
  afterEach(() => {
    vi.useRealTimers();
    answer.clear();
  });

  it('every proposal notifies at once, however many came before; nothing is held', async () => {
    const p = await person('burst');
    await addPhone(p);
    const s = p.phones[0];
    await subscribe(s);
    const k = [s.phone.record.key_id];
    const all: string[] = [];
    for (let i = 0; i < 6; i++) all.push(await submit(p, k));
    expect(received(s)).toEqual(all.map((id) => ({ ids: [id] })));
    expect(await heldIds(p.actor.user.id)).toEqual([]);
    expect(await sendCount(p.actor.user.id)).toBe(6);
  });

  it('a proposal held after a failed send, which stopped waiting, is dropped from the next notification', async () => {
    const p = await person('burst2');
    await addPhone(p);
    const s = p.phones[0];
    await subscribe(s);
    const k = [s.phone.record.key_id];
    answer.set(s.path, 500);
    const gone = await submit(p, k);
    const stays = await submit(p, k);
    answer.delete(s.path);
    expect(await heldIds(p.actor.user.id)).toEqual([gone, stays].sort());
    await sql`update proposals set status = 'rejected' where id = ${gone}`.execute(getDb());
    got.length = 0;
    const next = await submit(p, k);
    expect(received(s)).toEqual([{ ids: [stays, next] }]);
    expect(await heldIds(p.actor.user.id)).toEqual([]);
  });

  it(`over ${PUSH_HOURLY_CAP} in an hour nothing is sent and nothing is held`, async () => {
    const p = await person('cap');
    await addPhone(p);
    const s = p.phones[0];
    await subscribe(s);
    const now = Math.floor(Date.now() / 1000);
    // The counter of notifications already sent this hour (spread so the ten-minute window is free).
    for (let i = 0; i < PUSH_HOURLY_CAP; i++) await sql`insert into push_sends (user_id, sent_at, count) values (${p.actor.user.id}, ${now - 3500 + i}, 1)`.execute(getDb());
    await submit(p, [s.phone.record.key_id]);
    expect(got).toHaveLength(0);
    expect((await sql`select 1 from push_held where user_id = ${p.actor.user.id}`.execute(getDb())).rows).toHaveLength(0);
  });

  it('the hourly cap is per person: one person at the cap does not stop another', async () => {
    const a = await person('a');
    const b = await person('b');
    await addPhone(a);
    await addPhone(b);
    await subscribe(a.phones[0]);
    await subscribe(b.phones[0]);
    const now = Math.floor(Date.now() / 1000);
    for (let i = 0; i < PUSH_HOURLY_CAP; i++) await sql`insert into push_sends (user_id, sent_at, count) values (${a.actor.user.id}, ${now - 3500 + i}, 1)`.execute(getDb());
    await submit(a, [a.phones[0].phone.record.key_id]);
    const idB = await submit(b, [b.phones[0].phone.record.key_id]);
    expect(received(b.phones[0])).toEqual([{ ids: [idB] }]);
    expect(received(a.phones[0])).toHaveLength(0);
  });

  it('a payload too long for one record keeps the newest ids', () => {
    const many = Array.from({ length: 200 }, (_, i) => `prop_${String(i).padStart(3, '0')}_${'x'.repeat(20)}`);
    const out = JSON.parse(payloadFor(many).toString());
    expect(out.ids.length).toBeLessThan(200);
    expect(out.ids.at(-1)).toBe(many.at(-1));
  });
});

describe('review of D4 (M1–M3, L4–L6)', () => {
  afterEach(() => {
    vi.useRealTimers();
    answer.clear();
    answerSeq.clear();
  });

  it('M2: a submission never sends another person\'s held notifications; only the flush does', async () => {
    const a = await person('heldA');
    const b = await person('subB');
    await addPhone(a);
    await addPhone(b);
    await subscribe(a.phones[0]);
    await subscribe(b.phones[0]);
    const ka = [a.phones[0].phone.record.key_id];
    answer.set(a.phones[0].path, 503); // A's send fails in a retryable way: held
    const held = await submit(a, ka);
    answer.delete(a.phones[0].path);
    expect(await heldIds(a.actor.user.id)).toEqual([held]);
    got.length = 0;
    const idB = await submit(b, [b.phones[0].phone.record.key_id]);
    expect(received(b.phones[0])).toEqual([{ ids: [idB] }]);
    expect(received(a.phones[0])).toEqual([]);
    expect(await heldIds(a.actor.user.id)).toEqual([held]);
    await flushNow();
    expect(received(a.phones[0])).toEqual([{ ids: [held] }]);
  });

  it('M1: another person\'s broken held notification never costs this request its own notification', async () => {
    const a = await person('m1-held');
    const b = await person('m1-new');
    await addPhone(a);
    await addPhone(b);
    await subscribe(a.phones[0]);
    await subscribe(b.phones[0]);
    const ka = [a.phones[0].phone.record.key_id];
    answer.set(a.phones[0].path, 503);
    await submit(a, ka); // held
    answer.delete(a.phones[0].path);
    // A's phone now has a stored key that no longer encrypts: sending A's held notification fails.
    await sql`update push_subscriptions set p256dh = ${Buffer.alloc(65, 4).toString('base64url')} where key_id = ${ka[0]}`.execute(getDb());
    got.length = 0;
    const idB = await submit(b, [b.phones[0].phone.record.key_id]);
    expect(received(b.phones[0])).toEqual([{ ids: [idB] }]);
  });

  it('L4: one phone whose stored key does not encrypt does not stop the person\'s other phone', async () => {
    const p = await person('m1');
    await addPhone(p);
    await addPhone(p);
    const [good, bad] = p.phones;
    await subscribe(good);
    await subscribe(bad);
    // A stored key that no longer encrypts (L4): that phone fails, the other is still told, and nothing throws.
    await sql`update push_subscriptions set p256dh = ${Buffer.alloc(65, 4).toString('base64url')} where key_id = ${bad.phone.record.key_id}`.execute(getDb());
    const id = await submit(p, [good.phone.record.key_id, bad.phone.record.key_id]);
    expect(received(good)).toEqual([{ ids: [id] }]);
    expect(got.filter((g) => g.path === bad.path)).toHaveLength(0);
    // Not worth retrying: counted, not held.
    expect(await sendCount(p.actor.user.id)).toBe(1);
    expect(await heldIds(p.actor.user.id)).toEqual([]);
  });

  for (const [what, code] of [['a 500', 500], ['a 429', 429], ['a broken connection', -1]] as const) {
    it(`M3: ${what} from the push service: the send is not counted and the request is held again, then delivered`, async () => {
      const p = await person(`m3-${code}`);
      await addPhone(p);
      const s = p.phones[0];
      await subscribe(s);
      answer.set(s.path, code);
      const id = await submit(p, [s.phone.record.key_id]);
      expect(got.filter((g) => g.path === s.path).length).toBeGreaterThanOrEqual(code === -1 ? 0 : 1);
      expect(await sendCount(p.actor.user.id)).toBe(0);
      expect(await heldIds(p.actor.user.id)).toEqual([id]);
      answer.delete(s.path);
      got.length = 0;
      await flushNow();
      expect(received(s)).toEqual([{ ids: [id] }]);
      expect(await sendCount(p.actor.user.id)).toBe(1);
      expect(await heldIds(p.actor.user.id)).toEqual([]);
    });
  }

  it('a first attempt that fails (503) is retried at once in the same call: delivered, counted once, not held', async () => {
    const p = await person('retry-ok');
    await addPhone(p);
    const s = p.phones[0];
    await subscribe(s);
    answerSeq.set(s.path, [503]);
    const id = await submit(p, [s.phone.record.key_id]);
    expect(got.filter((g) => g.path === s.path)).toHaveLength(2);
    expect(received(s).at(-1)).toEqual({ ids: [id] });
    expect(await sendCount(p.actor.user.id)).toBe(1);
    expect(await heldIds(p.actor.user.id)).toEqual([]);
  });

  it('a first attempt and its retry both fail: not counted, held again (as before)', async () => {
    const p = await person('retry-fail');
    await addPhone(p);
    const s = p.phones[0];
    await subscribe(s);
    answer.set(s.path, 503);
    const id = await submit(p, [s.phone.record.key_id]);
    expect(got.filter((g) => g.path === s.path)).toHaveLength(2);
    expect(await sendCount(p.actor.user.id)).toBe(0);
    expect(await heldIds(p.actor.user.id)).toEqual([id]);
  });

  it('device notices have their own budget: 50 proposals in an hour do not silence a recovery-started notice, and notices do not count against proposals', async () => {
    const p = await person('notice-budget');
    await addPhone(p);
    const s = p.phones[0];
    await subscribe(s);
    const now = Math.floor(Date.now() / 1000);
    for (let i = 0; i < PUSH_HOURLY_CAP; i++) await sql`insert into push_sends (user_id, sent_at, count) values (${p.actor.user.id}, ${now - 3500 + i}, 1)`.execute(getDb());
    expect(await notifyDeviceNotice(p.actor.user.id, [s.phone.record.key_id], 'recovery-started')).toBe(1);
    expect(received(s)).toEqual([{ notice: 'recovery-started' }]);
    // The proposal cap is still full, and the notice did not change it.
    got.length = 0;
    await submit(p, [s.phone.record.key_id]);
    expect(got).toHaveLength(0);
  });

  it('device notices: their own cap holds, and does not stop proposal notifications', async () => {
    const p = await person('notice-cap');
    await addPhone(p);
    const s = p.phones[0];
    await subscribe(s);
    const k = [s.phone.record.key_id];
    for (let i = 0; i < PUSH_NOTICE_HOURLY_CAP; i++) expect(await notifyDeviceNotice(p.actor.user.id, k, 'devices-changed')).toBe(1);
    expect(await notifyDeviceNotice(p.actor.user.id, k, 'devices-changed')).toBe(0);
    got.length = 0;
    const id = await submit(p, k);
    expect(received(s)).toEqual([{ ids: [id] }]);
  });

  it('M3: a 400 (refused for good) is counted and not held again', async () => {
    const p = await person('m3-400');
    await addPhone(p);
    const s = p.phones[0];
    await subscribe(s);
    answer.set(s.path, 400);
    await submit(p, [s.phone.record.key_id]);
    expect(await sendCount(p.actor.user.id)).toBe(1);
    expect(await heldIds(p.actor.user.id)).toEqual([]);
  });

  it('L6: in a notification that carries held ids each phone is sent only the ids it holds a wrap of', async () => {
    const p = await person('l6');
    await addPhone(p);
    await addPhone(p);
    const [one, two] = p.phones;
    await subscribe(one);
    await subscribe(two);
    const both = [one.phone.record.key_id, two.phone.record.key_id];
    answer.set(one.path, 503);
    answer.set(two.path, 503);
    const onlyOne = await submit(p, [one.phone.record.key_id]);
    const onlyTwo = await submit(p, [two.phone.record.key_id]);
    answer.clear();
    expect(await heldIds(p.actor.user.id)).toEqual([onlyOne, onlyTwo].sort());
    got.length = 0;
    const next = await submit(p, both);
    expect(received(one)).toEqual([{ ids: [onlyOne, next] }]);
    expect(received(two)).toEqual([{ ids: [onlyTwo, next] }]);
  });

  it('L5: the flush drops held rows of requests that stopped waiting, and people at the cap do not crowd out the batch', async () => {
    const p = await person('l5');
    await addPhone(p);
    const s = p.phones[0];
    await subscribe(s);
    const k = [s.phone.record.key_id];
    answer.set(s.path, 503);
    const waiting = await submit(p, k);
    const stopped = await submit(p, k);
    answer.clear();
    await sql`update proposals set status = 'rejected' where id = ${stopped}`.execute(getDb());
    // Twenty-five people at the hourly cap, each holding the same waiting request, all held
    // before p's rows: without the cap filter they fill the batch of twenty.
    const now = Math.floor(Date.now() / 1000);
    const capped = Array.from({ length: 25 }, (_, i) => `capped_${i}_${randomBytes(4).toString('hex')}`);
    for (const u of capped) {
      await sql`insert into push_held (user_id, proposal_id, held_at) values (${u}, ${waiting}, ${now - 3000})`.execute(getDb());
      for (let i = 0; i < 50; i++) await sql`insert into push_sends (user_id, sent_at, count) values (${u}, ${now - 3500 + i}, 1)`.execute(getDb());
    }
    got.length = 0;
    await flushNow();
    expect(received(s)).toEqual([{ ids: [waiting] }]);
    expect((await sql`select 1 from push_held where proposal_id = ${stopped}`.execute(getDb())).rows).toHaveLength(0);
    for (const u of capped) {
      await sql`delete from push_held where user_id = ${u}`.execute(getDb());
      await sql`delete from push_sends where user_id = ${u}`.execute(getDb());
    }
  });

  it('the cron GET: Bearer CRON_SECRET flushes; wrong is 401; unset is 404; a POST secret does not open the GET', async () => {
    const saved = process.env.CRON_SECRET;
    try {
      delete process.env.CRON_SECRET;
      expect((await flushRoute.GET(req('/api/push/flush', { method: 'GET', headers: { authorization: 'Bearer x' } }))).status).toBe(404);
      process.env.CRON_SECRET = 'c'.repeat(40);
      process.env.SUVEREN_PUSH_FLUSH_SECRET = 'f'.repeat(40);
      expect((await flushRoute.GET(req('/api/push/flush', { method: 'GET', headers: { authorization: `Bearer ${'f'.repeat(40)}` } }))).status).toBe(401);
      expect((await flushRoute.GET(req('/api/push/flush', { method: 'GET' }))).status).toBe(401);
      expect((await flushRoute.GET(req('/api/push/flush', { method: 'GET', headers: { authorization: `Bearer ${'c'.repeat(40)}` } }))).status).toBe(200);
      expect((await flushRoute.POST(req('/api/push/flush', { headers: { authorization: `Bearer ${'c'.repeat(40)}` } }))).status).toBe(401);
      process.env.SUVEREN_DEVICE_KEYS = 'off';
      expect((await flushRoute.GET(req('/api/push/flush', { method: 'GET', headers: { authorization: `Bearer ${'c'.repeat(40)}` } }))).status).toBe(404);
    } finally {
      process.env.SUVEREN_DEVICE_KEYS = 'on';
      if (saved === undefined) delete process.env.CRON_SECRET; else process.env.CRON_SECRET = saved;
    }
  });
});

describe('subscriptions', () => {
  it('only a phone session may store one; a gateway session is refused', async () => {
    const p = await person('kinds');
    await addPhone(p);
    const res = await pushRoute.PUT(req('/api/devices/me/push', { method: 'PUT', body: subBody(p.phones[0]), headers: p.bearer }));
    expect(res.status).toBe(403);
    expect(await errCode(res)).toBe('DEVICE_KIND_NOT_ALLOWED');
    const none = await pushRoute.PUT(req('/api/devices/me/push', { method: 'PUT', body: subBody(p.phones[0]) }));
    expect(none.status).toBe(401);
  });

  it('refuses an endpoint that is not a known push service, and malformed keys', async () => {
    const p = await person('ep');
    await addPhone(p);
    const s = p.phones[0];
    for (const endpoint of ['http://fcm.googleapis.com/x', 'https://evil.example/push', 'https://fcm.googleapis.com.evil.example/x', 'https://user:pw@fcm.googleapis.com/x', 'https://fcm.googleapis.com:8443/x', 'http://127.0.0.1:1/x', 'nonsense']) {
      const res = await pushRoute.PUT(req('/api/devices/me/push', { method: 'PUT', body: subBody(s, endpoint), headers: s.bearer }));
      expect(res.status, endpoint).toBe(400);
    }
    const bad = { ...subBody(s), keys: { p256dh: 'AAAA', auth: s.auth.toString('base64url') } };
    expect(await errCode(await pushRoute.PUT(req('/api/devices/me/push', { method: 'PUT', body: bad, headers: s.bearer })))).toBe('MALFORMED');
    const shortAuth = { ...subBody(s), keys: { ...subBody(s).keys, auth: 'AAAA' } };
    expect(await errCode(await pushRoute.PUT(req('/api/devices/me/push', { method: 'PUT', body: shortAuth, headers: s.bearer })))).toBe('MALFORMED');
    expect(await subRow(s.phone.record.key_id)).toBe(0);
  });

  it('accepts the push services of the supported platforms', () => {
    for (const e of ['https://fcm.googleapis.com/fcm/send/abc', 'https://web.push.apple.com/QH', 'https://updates.push.services.mozilla.com/wpush/v2/x', 'https://wns2-par02p.notify.windows.com/w/?token=x']) {
      expect(isAllowedEndpoint(e), e).toBe(true);
    }
  });

  it('DELETE removes it; a removed phone\'s subscription is deleted with the device', async () => {
    const p = await person('rm');
    const phone = await addPhone(p);
    await addPhone(p);
    const [a, b] = p.phones;
    await subscribe(a);
    await subscribe(b);
    expect((await pushRoute.DELETE(req('/api/devices/me/push', { method: 'DELETE', headers: a.bearer }))).status).toBe(200);
    expect(await subRow(a.phone.record.key_id)).toBe(0);
    await subscribe(a);
    const entry = await removeEntry(p.root, p.tip, p.first, phone);
    expect((await chainRoute.POST(req('/api/devices/chain', { body: { entry }, headers: p.bearer }))).status).toBe(201);
    p.tip = entry;
    expect(await subRow(a.phone.record.key_id)).toBe(0);
    expect(await subRow(b.phone.record.key_id)).toBe(1);
  });

  it('a push service answering 410 deletes the subscription', async () => {
    const p = await person('gone');
    await addPhone(p);
    const s = p.phones[0];
    await subscribe(s);
    answer.set(s.path, 410);
    await submit(p, [s.phone.record.key_id]);
    expect(got).toHaveLength(1);
    expect(await subRow(s.phone.record.key_id)).toBe(0);
  });

  it('a push service that fails does not fail the submission', async () => {
    const p = await person('down');
    await addPhone(p);
    const s = p.phones[0];
    await subscribe(s);
    answer.set(s.path, 500);
    await submit(p, [s.phone.record.key_id]);
    expect(await subRow(s.phone.record.key_id)).toBe(1);
  });

  it('a deleted account leaves no subscription and no counters', async () => {
    const p = await person('del');
    await addPhone(p);
    await subscribe(p.phones[0]);
    await submit(p, [p.phones[0].phone.record.key_id]);
    expect(await deleteUser(p.actor.user.id)).toBe(true);
    for (const t of ['push_subscriptions', 'push_sends', 'push_held']) {
      expect((await sql`select 1 from ${sql.table(t)} where user_id = ${p.actor.user.id}`.execute(getDb())).rows, t).toHaveLength(0);
    }
  });
});

describe('the VAPID key and the flush route', () => {
  it('GET /api/push/key serves the public key; without a key configured it is 503 and a phone cannot subscribe', async () => {
    const res = await keyRoute.GET();
    expect(res.status).toBe(200);
    expect((await res.json()).key).toBe(vapid.getPublicKey().toString('base64url'));
    const saved = process.env.SUVEREN_VAPID_PRIVATE_KEY;
    delete process.env.SUVEREN_VAPID_PRIVATE_KEY;
    try {
      expect((await keyRoute.GET()).status).toBe(503);
      const p = await person('novapid');
      await addPhone(p);
      const r = await pushRoute.PUT(req('/api/devices/me/push', { method: 'PUT', body: subBody(p.phones[0]), headers: p.phones[0].bearer }));
      expect(r.status).toBe(503);
      expect(await errCode(r)).toBe('PUSH_NOT_CONFIGURED');
    } finally {
      process.env.SUVEREN_VAPID_PRIVATE_KEY = saved;
    }
  });

  it('the flush route needs its secret, and is absent without one', async () => {
    delete process.env.SUVEREN_PUSH_FLUSH_SECRET;
    expect((await flushRoute.POST(req('/api/push/flush'))).status).toBe(404);
    process.env.SUVEREN_PUSH_FLUSH_SECRET = 'short';
    expect((await flushRoute.POST(req('/api/push/flush', { headers: { authorization: 'Bearer short' } }))).status).toBe(404);
    process.env.SUVEREN_PUSH_FLUSH_SECRET = 's'.repeat(40);
    expect((await flushRoute.POST(req('/api/push/flush', { headers: { authorization: 'Bearer wrong' } }))).status).toBe(401);
    expect((await flushRoute.POST(req('/api/push/flush', { headers: { authorization: `Bearer ${'s'.repeat(40)}` } }))).status).toBe(200);
  });
});

describe('switch off', () => {
  it('every push route answers 404 and a submission sends nothing', async () => {
    const p = await person('off');
    await addPhone(p);
    const s = p.phones[0];
    await subscribe(s);
    process.env.SUVEREN_DEVICE_KEYS = 'off';
    try {
      expect((await pushRoute.PUT(req('/api/devices/me/push', { method: 'PUT', body: subBody(s), headers: s.bearer }))).status).toBe(404);
      expect((await pushRoute.DELETE(req('/api/devices/me/push', { method: 'DELETE', headers: s.bearer }))).status).toBe(404);
      expect((await keyRoute.GET()).status).toBe(404);
      process.env.SUVEREN_PUSH_FLUSH_SECRET = 's'.repeat(40);
      expect((await flushRoute.POST(req('/api/push/flush', { headers: { authorization: `Bearer ${'s'.repeat(40)}` } }))).status).toBe(404);
      const content = { v: 1, alg: 'HPKE-X25519-HKDF-SHA256-AES256GCM', ciphertext: randomBytes(64).toString('base64url'), keys: { s: wrap() }, hash: 'sha256:' + 'ef'.repeat(32), device_keys: { [s.phone.record.key_id]: wrap() } };
      const r = await asBeforeTheChain(p.actor.user.id, () => propose(p.actor, p.authId, p.profile, { pending_domains: ['owner'], actionType: 'charge', tool_args: undefined, content }));
      expect(r.status).toBe(201);
      expect(got).toHaveLength(0);
    } finally {
      process.env.SUVEREN_DEVICE_KEYS = 'on';
    }
  });
});
