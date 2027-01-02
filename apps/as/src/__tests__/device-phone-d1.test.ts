/**
 * The phone approval app's Authority Server routes.
 * Real handlers, real Postgres, real chains (hap-core 0.16.0), a real P-256 passkey and real WebAuthn-shaped
 * registrations and assertions; nothing is mocked.
 *
 * Covered: a phone's `genesis` with its passkey registration and every refusal of that registration; the phone's
 * sign-in with a check and its session limits; the pairing mailbox; a computer admitting a phone (the registration
 * stored under the pairing id); a phone admitting a gateway; the phone's allowed routes; CORS for the app's origin.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { sql } from 'kysely';
import { NextRequest } from 'next/server';
import { b64uEncode, derivePairing, buildPairingMessage, type ChainEntry } from '@humanagencyp/hap-core/device-keys';
import {
  newDevice, newRoot, genesisEntry, headOf, req, errCode, signInAs, type Device, type Root,
} from './helpers/device-chain';
import {
  APP, APP_RP, addBy, challengeFor, checkKeyOf, newPasskey, newPhone, phoneGenesis, phoneSigninBody, registration, setCheckBy,
  type Phone,
} from './helpers/phone';
import { newActor, newProfile, grant, type Actor } from './store-contract/harness';

process.env.SUVEREN_DEVICE_KEYS = 'on';
process.env.SUVEREN_APP_ORIGIN = APP;

const chainRoute = await import('../app/api/devices/chain/route');
const challengeRoute = await import('../app/api/devices/challenge/route');
const sessionRoute = await import('../app/api/devices/session/route');
const enrolRoute = await import('../app/api/enrolment-codes/route');
const pairingsRoute = await import('../app/api/devices/pairings/route');
const pairingRoute = await import('../app/api/devices/pairings/[id]/route');
const messagesRoute = await import('../app/api/devices/pairings/[id]/messages/route');
const passkeyRoute = await import('../app/api/devices/pairings/[id]/passkey/route');
const approveRoute = await import('../app/api/proposals/[id]/approve/route');
const rejectRoute = await import('../app/api/proposals/[id]/reject/route');
const resolveRoute = await import('../app/api/proposals/[id]/resolve/route');
const mandatesRoute = await import('../app/api/mandates/route');
const profileRoute = await import('../app/api/profiles/[id]/route');
const proposalsRoute = await import('../app/api/proposals/route');
const proposalRoute = await import('../app/api/proposals/[id]/route');
const mandatesMineRoute = await import('../app/api/mandates/mine/route');
const ticketsMineRoute = await import('../app/api/tickets/mine/route');
const authorizationRoute = await import('../app/api/authorizations/[id]/route');
const confirmationsRoute = await import('../app/api/devices/confirmations/route');
const confirmationRoute = await import('../app/api/devices/confirmations/[id]/route');
const resetRoute = await import('../app/api/identity/reset/route');
const { createSession } = await import('../lib/session');
const { getDb } = await import('../lib/db');
const { approveAppMayCall } = await import('../lib/auth');
const { middleware } = await import('../middleware');
const { parseAppOrigin } = await import('../lib/device-keys/app-origin');
const { parseRegistration, matchRegistration } = await import('../lib/device-keys/passkey-registration');

const ids = (id: string) => ({ params: Promise.resolve({ id }) });
const ip = () => ({ 'x-forwarded-for': `10.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}` });
const pairingId = () => b64uEncode(new Uint8Array(randomBytes(16)));

async function enrolmentCode(userId: string): Promise<string> {
  const res = await enrolRoute.POST(req('/api/enrolment-codes', { headers: { cookie: `hap-session=${await createSession(userId, 'email-link')}` } }));
  expect(res.status).toBe(201);
  return (await res.json()).code;
}

/** A person whose chain a phone joined: a computer made the identity (phone-first setup is off) and admitted the phone. */
interface PhonePerson { userId: string; root: Root; first: Device; phone: Phone; g: ChainEntry; tip: ChainEntry; head: { seq: number; hash: string }; token: string; bearer: Record<string, string> }

/** The computer admits `phone` through a pairing id, the way the app does. Returns the stored `add`. */
async function admitPhone(c: { root: Root; first: Device; tip: ChainEntry; bearer: Record<string, string> }, phone: Phone): Promise<ChainEntry> {
  const id = pairingId();
  expect((await open(c.bearer, id)).status).toBe(201);
  expect((await passkeyRoute.POST(req(`/api/devices/pairings/${id}/passkey`, { body: registration(phone.pk, phone.record.key_id), headers: ip() }), ids(id))).status).toBe(201);
  const entry = await addBy(c.root, c.tip, c.first, phone);
  const res = await chainRoute.POST(req('/api/devices/chain', { body: { entry, pairing_id: id }, headers: c.bearer }));
  expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
  c.tip = entry;
  return entry;
}

async function phonePerson(): Promise<PhonePerson> {
  const c = await computerPerson();
  const phone = await newPhone();
  const entry = await admitPhone(c, phone);
  const head = await headOf(entry);
  const token = await phoneSignIn(c.root, phone, head);
  return { userId: c.userId, root: c.root, first: c.first, phone, g: entry, tip: entry, head, token, bearer: { authorization: `Bearer ${token}` } };
}

async function phoneSignIn(root: Root, phone: Phone, head: { seq: number; hash: string }): Promise<string> {
  const res = await sessionRoute.POST(req('/api/devices/session', { body: await phoneSigninBody(challengeRoute, root, phone, head) }));
  expect(res.status, JSON.stringify(await res.clone().json())).toBe(200);
  return (await res.json()).token;
}

/** A person who created the identity on a computer (with a check key), signed in. */
async function computerPerson(withActor?: Actor) {
  const actor = withActor ?? await newActor('computer-owner');
  const root = await newRoot();
  const first = await newDevice();
  const g = await genesisEntry(root, first);
  const res = await chainRoute.POST(req('/api/devices/chain', { body: { entry: g, enrolment_code: await enrolmentCode(actor.user.id) } }));
  expect(res.status).toBe(201);
  const head = await headOf(g);
  const token = await signInAs({ challenge: challengeRoute, session: sessionRoute }, root, first, head);
  return { userId: actor.user.id, root, first, g, tip: g as ChainEntry, head, token, bearer: { authorization: `Bearer ${token}` } as Record<string, string> };
}

async function open(bearer: Record<string, string>, id: string, expiresAt = Math.floor(Date.now() / 1000) + 600) {
  return pairingsRoute.POST(req('/api/devices/pairings', { body: { pairing_id: id, expires_at: expiresAt }, headers: bearer }));
}
const rowOf = async (id: string) => (await sql<{ messages: unknown[]; passkey: unknown; expires_at: number }>`select messages, passkey, expires_at from pairing_mailboxes where pairing_id = ${id}`.execute(getDb())).rows[0];

describe('genesis from a phone is off (DEC-83)', () => {
  it('refuses a phone as first device with 409 PHONE_GENESIS_OFF, stores nothing and leaves the code usable', async () => {
    const a = await newActor('g');
    const root = await newRoot();
    const phone = await newPhone();
    const g = await phoneGenesis(root, phone);
    const code = await enrolmentCode(a.user.id);
    for (const passkey of [registration(phone.pk, phone.record.key_id), undefined]) {
      const res = await chainRoute.POST(req('/api/devices/chain', { body: { entry: g, enrolment_code: code, ...(passkey ? { passkey } : {}) } }));
      expect(res.status).toBe(409);
      expect(await errCode(res)).toBe('PHONE_GENESIS_OFF');
    }
    expect((await sql`select 1 from devices where key_id = ${phone.record.key_id}`.execute(getDb())).rows).toHaveLength(0);
    const gw = await genesisEntry(await newRoot(), await newDevice());
    expect((await chainRoute.POST(req('/api/devices/chain', { body: { entry: gw, enrolment_code: code } }))).status).toBe(201);
  });
});

// The registration check stays for when phone-first setup is switched on again, and it is what an `add` of a phone runs
// (chain-store.ts): tested here directly on the parser.
describe('the passkey registration check', () => {
  function check(make: (p: Phone, k: string) => unknown | Promise<unknown>, address?: null) {
    return async () => {
      const phone = await newPhone();
      const raw = await make(phone, phone.record.key_id);
      const parsed = parseRegistration(raw, address === null ? null : { origin: APP, rpId: APP_RP });
      matchRegistration(parsed, phone.record.key_id, phone.record.check);
    };
  }
  async function code(fn: () => Promise<void>): Promise<string | undefined> {
    try { await fn(); } catch (e) { return (e as { code?: string }).code; }
    return undefined;
  }

  it('accepts a registration made at the app address for this key', async () => {
    expect(await code(check((p, k) => registration(p.pk, k)))).toBeUndefined();
  });

  const refusals: Array<[string, (p: Phone, k: string) => unknown, string]> = [
    ['an origin that is not the app address', (p, k) => registration(p.pk, k, { origin: 'https://approve.suveren.ai.evil.example' }), 'PASSKEY_REQUIRED'],
    ['the app address over http', (p, k) => registration(p.pk, k, { origin: 'http://approve.suveren.ai' }), 'PASSKEY_REQUIRED'],
    ['another relying party id', (p, k) => registration(p.pk, k, { rpId: 'evil.example' }), 'PASSKEY_REQUIRED'],
    ['authenticator data for another relying party', (p, k) => registration(p.pk, k, { authRp: 'evil.example' }), 'PASSKEY_INVALID'],
    ['a challenge made for another device key', (p, k) => registration(p.pk, k, { challenge: challengeFor('someone-else') }), 'PASSKEY_INVALID'],
    ['no user verification', (p, k) => registration(p.pk, k, { flags: 0x41 }), 'PASSKEY_INVALID'],
    ['no user presence', (p, k) => registration(p.pk, k, { flags: 0x44 }), 'PASSKEY_INVALID'],
    ['no attested credential data', (p, k) => registration(p.pk, k, { flags: 0x05 }), 'PASSKEY_INVALID'],
    ['a client data type that is not webauthn.create', (p, k) => registration(p.pk, k, { type: 'webauthn.get' }), 'PASSKEY_INVALID'],
    ['a cross-origin frame', (p, k) => registration(p.pk, k, { extraClient: { crossOrigin: true } }), 'PASSKEY_INVALID'],
    ['a credential id that differs from authenticator data', (p, k) => registration(p.pk, k, { credIdInData: randomBytes(32) }), 'PASSKEY_INVALID'],
    ['a pub that differs from the key in authenticator data', async (p, k) => registration(p.pk, k, { pub: (checkKeyOf(await newPasskey()) as { pub: string }).pub }), 'PASSKEY_INVALID'],
    ['an attestation object that is not CBOR', (p, k) => ({ ...registration(p.pk, k), attestation_object: b64uEncode(new Uint8Array([0xff, 0xff, 0xff])) }), 'PASSKEY_INVALID'],
    ['invalid UTF-8 inside the attestation CBOR (was a 500)', (p, k) => ({ ...registration(p.pk, k), attestation_object: b64uEncode(new Uint8Array([0xa1, 0x63, 0x66, 0x6d, 0x74, 0x61, 0xff])) }), 'PASSKEY_INVALID'],
    ['invalid UTF-8 inside the client data', (p, k) => ({ ...registration(p.pk, k), client_data_json: b64uEncode(new Uint8Array([0x7b, 0xff, 0x7d])) }), 'PASSKEY_INVALID'],
    ['an extra member', (p, k) => ({ ...registration(p.pk, k), extra: 'x' }), 'PASSKEY_INVALID'],
    ['a client data that is not JSON', (p, k) => ({ ...registration(p.pk, k), client_data_json: b64uEncode(new Uint8Array([1, 2, 3])) }), 'PASSKEY_INVALID'],
    ['no registration at all', () => undefined, 'PASSKEY_REQUIRED'],
    ['a registration that is not an object', () => 'x', 'PASSKEY_REQUIRED'],
  ];
  for (const [name, make, want] of refusals) {
    it(`refuses ${name} (${want})`, async () => {
      expect(await code(check(make))).toBe(want);
    });
  }

  it('refuses a registration whose key is not the entry\'s check key', async () => {
    const phone = await newPhone();
    const other = await newPasskey();
    expect(await code(async () => matchRegistration(parseRegistration(registration(other, phone.record.key_id), { origin: APP, rpId: APP_RP }), phone.record.key_id, phone.record.check))).toBe('PASSKEY_INVALID');
  });

  it('refuses a check key that is not a passkey (PASSKEY_REQUIRED)', async () => {
    const phone = await newPhone();
    const platform = await newDevice();
    expect(await code(async () => matchRegistration(parseRegistration(registration(phone.pk, phone.record.key_id), { origin: APP, rpId: APP_RP }), phone.record.key_id, platform.record.check))).toBe('PASSKEY_REQUIRED');
  });

  it('answers 503 while the Authority Server was not told the app address', async () => {
    expect(await code(check((p, k) => registration(p.pk, k), null))).toBe('APP_ORIGIN_NOT_CONFIGURED');
  });

  it('a gateway genesis does not change: no passkey needed', async () => {
    const p = await computerPerson();
    expect(p.token).toBeTruthy();
  });

  it('a credential id registered in another person\'s chain does not block this one (it is public, so it must not)', async () => {
    const c1 = await computerPerson();
    const c2 = await computerPerson();
    const phone1 = await newPhone();
    const phone2 = await newPhone();
    phone2.pk = phone1.pk; // the same passkey on another phone key, another account
    phone2.record = { ...phone2.record, check: checkKeyOf(phone1.pk) };
    await admitPhone(c1, phone1);
    await admitPhone(c2, phone2);
    const rows = await sql`select 1 from passkeys where credential_id = ${b64uEncode(phone1.pk.credId)}`.execute(getDb());
    expect(rows.rows).toHaveLength(2);
  });
});

describe('POST /api/devices/session: a phone signs in with its check', () => {
  it('opens a 12-hour session with a valid check', async () => {
    const p = await phonePerson();
    const body = await phoneSigninBody(challengeRoute, p.root, p.phone, p.head);
    const res = await sessionRoute.POST(req('/api/devices/session', { body }));
    expect(res.status).toBe(200);
    const a = await res.json();
    const now = Math.floor(Date.now() / 1000);
    expect(a.expires_at).toBeGreaterThan(now + 12 * 3600 - 30);
    expect(a.expires_at).toBeLessThanOrEqual(now + 12 * 3600 + 5);
    expect(a.user.did).toBe(p.root.did);
    const row = await sql<{ last_use_at: number | null }>`select last_use_at from sessions where token = ${a.token}`.execute(getDb());
    expect(row.rows[0].last_use_at).not.toBeNull();
  });

  it('refuses a sign-in with no check (CHECK_REQUIRED)', async () => {
    const p = await phonePerson();
    const res = await sessionRoute.POST(req('/api/devices/session', { body: await phoneSigninBody(challengeRoute, p.root, p.phone, p.head, { omitCheck: true }) }));
    expect(res.status).toBe(401);
    expect(await errCode(res)).toBe('CHECK_REQUIRED');
  });

  it('refuses a check over another object (BAD_CHECK)', async () => {
    const p = await phonePerson();
    const res = await sessionRoute.POST(req('/api/devices/session', { body: await phoneSigninBody(challengeRoute, p.root, p.phone, p.head, { checkOverOther: true }) }));
    expect(res.status).toBe(401);
    expect(await errCode(res)).toBe('BAD_CHECK');
  });

  it('refuses a check by another passkey (BAD_CHECK)', async () => {
    const p = await phonePerson();
    const res = await sessionRoute.POST(req('/api/devices/session', { body: await phoneSigninBody(challengeRoute, p.root, p.phone, p.head, { checkWith: await newPasskey() }) }));
    expect(await errCode(res)).toBe('BAD_CHECK');
  });

  it('a gateway still signs in with no check', async () => {
    const c = await computerPerson();
    expect(c.token).toBeTruthy();
  });
});

describe('a phone session\'s limits (plan 6.2, DEC-47)', () => {
  const setSession = (token: string, cols: { last_use_at?: number; expires_at?: number }) =>
    sql`update sessions set last_use_at = coalesce(${cols.last_use_at ?? null}, last_use_at), expires_at = coalesce(${cols.expires_at ?? null}, expires_at) where token = ${token}`.execute(getDb());
  const alive = async (token: string) => (await sql`select 1 from sessions where token = ${token}`.execute(getDb())).rows.length === 1;
  const now = () => Math.floor(Date.now() / 1000);
  const write = (p: PhonePerson) => pairingsRoute.POST(req('/api/devices/pairings', { body: { pairing_id: pairingId(), expires_at: now() + 600 }, headers: p.bearer }));
  const read = (p: PhonePerson) => chainRoute.GET(req(`/api/devices/chain?did=${encodeURIComponent(p.root.did)}`, { method: 'GET', headers: p.bearer }));

  it('a write refreshes the idle clock', async () => {
    const p = await phonePerson();
    await setSession(p.token, { last_use_at: now() - 3000 });
    expect((await write(p)).status).toBe(201);
    const r = await sql<{ last_use_at: number }>`select last_use_at from sessions where token = ${p.token}`.execute(getDb());
    expect(r.rows[0].last_use_at).toBeGreaterThan(now() - 5);
  });

  it('a write after an hour without one is refused SESSION_EXPIRED and the session is gone', async () => {
    const p = await phonePerson();
    await setSession(p.token, { last_use_at: now() - 3601 });
    const res = await write(p);
    expect(res.status).toBe(401);
    expect(await errCode(res)).toBe('SESSION_EXPIRED');
    expect(await alive(p.token)).toBe(false);
  });

  it('a read inside the idle hour answers and does not refresh the idle clock', async () => {
    const p = await phonePerson();
    const before = now() - 3000;
    await setSession(p.token, { last_use_at: before });
    expect((await read(p)).status).toBe(200);
    const r = await sql<{ last_use_at: number }>`select last_use_at from sessions where token = ${p.token}`.execute(getDb());
    expect(r.rows[0].last_use_at).toBe(before);
  });

  // Owner decision B3 (2026-12-30): the idle hour ends reads too. Before, a read after the idle hour still answered
  // until the 12 hours ended, so an unlocked phone left open showed what was waiting. Every read route a phone may call.
  it('after the idle hour every read a phone makes is 401 SESSION_EXPIRED and the session is gone (B3)', async () => {
    const reads: Array<[string, (p: PhonePerson) => Promise<Response>]> = [
      ['chain', read],
      ['proposals list', (p) => proposalsRoute.GET(req(`/api/proposals?domain=${p.userId}`, { method: 'GET', headers: p.bearer }))],
      ['proposal (sealed content)', (p) => proposalRoute.GET(req('/api/proposals/p1', { method: 'GET', headers: p.bearer }), { params: Promise.resolve({ id: 'p1' }) })],
      ['mandates', (p) => mandatesRoute.GET(req('/api/mandates', { method: 'GET', headers: p.bearer }))],
      ['mandates mine', (p) => mandatesMineRoute.GET(req('/api/mandates/mine', { method: 'GET', headers: p.bearer }))],
      ['tickets mine', (p) => ticketsMineRoute.GET(req('/api/tickets/mine', { method: 'GET', headers: p.bearer }))],
      ['authorization', (p) => authorizationRoute.GET(req('/api/authorizations/a1', { method: 'GET', headers: p.bearer }), { params: { id: 'a1' } })],
      ['confirmations', (p) => confirmationsRoute.GET(req('/api/devices/confirmations', { method: 'GET', headers: p.bearer }))],
      ['confirmation', (p) => confirmationRoute.GET(req('/api/devices/confirmations/c1', { method: 'GET', headers: p.bearer }), ids('c1'))],
      ['identity reset', (p) => resetRoute.GET(req('/api/identity/reset', { method: 'GET', headers: p.bearer }))],
    ];
    for (const [name, call] of reads) {
      const p = await phonePerson();
      await setSession(p.token, { last_use_at: now() - 3601 });
      const res = await call(p);
      expect(res.status, name).toBe(401);
      expect(await errCode(res), name).toBe('SESSION_EXPIRED');
      expect(await alive(p.token), name).toBe(false);
    }
  });

  it('the idle hour ends at exactly 3600 s without a write: a read then is SESSION_EXPIRED', async () => {
    const p = await phonePerson();
    await setSession(p.token, { last_use_at: now() - 3600 });
    const res = await read(p);
    expect(res.status).toBe(401);
    expect(await errCode(res)).toBe('SESSION_EXPIRED');
    expect(await alive(p.token)).toBe(false);
  });

  it('parallel reads after the idle hour are all refused (the app reads its lists three at a time)', async () => {
    for (let round = 0; round < 5; round++) {
      const p = await phonePerson();
      await setSession(p.token, { last_use_at: now() - 3601 });
      const answers = await Promise.all([read(p), read(p), read(p)]);
      // None answers. A call that arrives after another one deleted the session finds no session at all: its token is then
      // unknown like any other (plain 401), which the app reads as an ended session too.
      const codes = await Promise.all(answers.map(async (res) => `${res.status} ${(await errCode(res)) ?? ''}`.trim()));
      for (const c of codes) expect(c, `round ${round}: ${codes.join(', ')}`).toMatch(/^401\b/);
      expect(codes.some((c) => c === '401 SESSION_EXPIRED'), codes.join(', ')).toBe(true);
      expect(await alive(p.token)).toBe(false);
    }
  });

  it('a read that finds the session idle keeps it when a write refreshed the clock meanwhile (no lost refresh)', async () => {
    const p = await phonePerson();
    await setSession(p.token, { last_use_at: now() - 3601 });
    // The write's refresh lands between the read's select and its delete: played by refreshing the clock in the first
    // query the read makes after its select (the delete itself runs after it).
    const { resolveDeviceAuth } = await import('../lib/device-keys/device-session');
    const exec = getDb().getExecutor();
    const real = exec.executeQuery.bind(exec);
    let refreshed = false;
    (exec as unknown as { executeQuery: typeof real }).executeQuery = (async (q: Parameters<typeof real>[0], id: Parameters<typeof real>[1]) => {
      if (!refreshed && /^delete from sessions where token = \$1 and last_use_at/.test(q.sql.trim())) {
        refreshed = true;
        await real({ ...q, sql: 'update sessions set last_use_at = $1 where token = $2', parameters: [now(), p.token] } as never, id);
      }
      return real(q, id);
    }) as typeof real;
    try {
      const auth = await resolveDeviceAuth(req(`/api/devices/chain?did=x`, { method: 'GET', headers: p.bearer }));
      expect(refreshed).toBe(true);
      expect(auth?.token).toBe(p.token);
    } finally {
      (exec as unknown as { executeQuery: typeof real }).executeQuery = real;
    }
    expect(await alive(p.token)).toBe(true);
  });

  it('after the 12 hours a write is SESSION_EXPIRED and a read is plain 401', async () => {
    const p = await phonePerson();
    await setSession(p.token, { expires_at: now() - 1 });
    expect((await read(p)).status).toBe(401);
    const p2 = await phonePerson();
    await setSession(p2.token, { expires_at: now() - 1 });
    expect(await errCode(await write(p2))).toBe('SESSION_EXPIRED');
  });

  it('a route behind requireAuth answers 401 SESSION_EXPIRED too', async () => {
    const p = await phonePerson();
    await setSession(p.token, { last_use_at: now() - 3601 });
    const res = await approveRoute.POST(req('/api/proposals/p1/approve', { body: {}, headers: p.bearer }), { params: { id: 'p1' } });
    expect(res.status).toBe(401);
    expect(await errCode(res)).toBe('SESSION_EXPIRED');
  });

  it('a decision (approve, reject, resolve) past the idle hour or the 12 hours is 401 SESSION_EXPIRED', async () => {
    const routes: Array<[string, (r: NextRequest) => Promise<Response>]> = [
      ['approve', (r) => approveRoute.POST(r, { params: { id: 'p1' } })],
      ['reject', (r) => rejectRoute.POST(r, { params: { id: 'p1' } } as never)],
      ['resolve', (r) => resolveRoute.POST(r, { params: { id: 'p1' } } as never)],
    ];
    for (const how of ['idle', 'twelve'] as const) {
      for (const [name, call] of routes) {
        const p = await phonePerson();
        await setSession(p.token, how === 'idle' ? { last_use_at: now() - 3601 } : { expires_at: now() - 1 });
        const res = await call(req(`/api/proposals/p1/${name}`, { body: { action: 'commit', domain: p.userId }, headers: p.bearer }));
        expect(res.status, `${name} ${how}`).toBe(401);
        expect(await errCode(res), `${name} ${how}`).toBe('SESSION_EXPIRED');
        expect(await alive(p.token)).toBe(false);
      }
    }
  });

  it('a refused write does not refresh the idle clock; a successful one does', async () => {
    const p = await phonePerson();
    const before = now() - 3000;
    await setSession(p.token, { last_use_at: before });
    const bad = await pairingsRoute.POST(req('/api/devices/pairings', { body: { pairing_id: 'short', expires_at: now() + 600 }, headers: p.bearer }));
    expect(bad.status).toBe(400);
    // A route a phone may not call (submitting a proposal): refused 403, and not use.
    const wrongKind = await proposalsRoute.POST(req('/api/proposals', { body: {}, headers: p.bearer }));
    expect(wrongKind.status).toBe(403);
    const r1 = await sql<{ last_use_at: number }>`select last_use_at from sessions where token = ${p.token}`.execute(getDb());
    expect(r1.rows[0].last_use_at).toBe(before);
    expect((await write(p)).status).toBe(201);
    const r2 = await sql<{ last_use_at: number }>`select last_use_at from sessions where token = ${p.token}`.execute(getDb());
    expect(r2.rows[0].last_use_at).toBeGreaterThan(now() - 5);
  });

  it('DELETE of an expired phone session answers 200 ended', async () => {
    const p = await phonePerson();
    await setSession(p.token, { last_use_at: now() - 3601 });
    const res = await sessionRoute.DELETE(req('/api/devices/session', { method: 'DELETE', headers: p.bearer }));
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ended: true });
    expect(await alive(p.token)).toBe(false);
    // No token at all is still 401.
    expect((await sessionRoute.DELETE(req('/api/devices/session', { method: 'DELETE' }))).status).toBe(401);
  });

  it('a gateway session has no idle limit', async () => {
    const c = await computerPerson();
    const row = await sql<{ last_use_at: number | null }>`select last_use_at from sessions where token = ${c.token}`.execute(getDb());
    expect(row.rows[0].last_use_at).toBeNull();
  });
});

describe('the pairing mailbox (plan 4.3, 6.2)', () => {
  const msg = async (kind: 'hello' | 'commit' | 'challenge' | 'open' | 'done', body: Record<string, unknown> = { x: 1 }) => {
    const { macKey } = await derivePairing(new Uint8Array(randomBytes(32)));
    return buildPairingMessage(macKey, kind, body);
  };
  const post = (id: string, body: unknown) => messagesRoute.POST(req(`/api/devices/pairings/${id}/messages`, { body, headers: ip() }), ids(id));
  const get = (id: string) => pairingRoute.GET(req(`/api/devices/pairings/${id}`, { method: 'GET', headers: ip() }), ids(id));

  it('a phone opens a mailbox; anyone with the id reads it with the owner\'s chain', async () => {
    const p = await phonePerson();
    const id = pairingId();
    const res = await open(p.bearer, id);
    expect(res.status).toBe(201);
    const r = await get(id);
    expect(r.status).toBe(200);
    const a = await r.json();
    expect(a.messages).toEqual([]);
    expect(a.chain.root_did).toBe(p.root.did);
    expect(a.chain.head).toEqual(p.head);
    expect(a.chain.entries).toHaveLength(2);
  });

  it('a computer with a check key opens one; a computer without one is refused', async () => {
    const c = await computerPerson();
    expect((await open(c.bearer, pairingId())).status).toBe(201);
    // A second device of the same chain without a check key.
    const noCheck = await newDevice({ check: false });
    const entry = await addBy(c.root, c.g, c.first, noCheck);
    expect((await chainRoute.POST(req('/api/devices/chain', { body: { entry }, headers: c.bearer }))).status).toBe(201);
    const token = await signInAs({ challenge: challengeRoute, session: sessionRoute }, c.root, noCheck, await headOf(entry));
    const res = await open({ authorization: `Bearer ${token}` }, pairingId());
    expect(res.status).toBe(403);
    expect(await errCode(res)).toBe('NO_GRANTING_DEVICE');
  });

  it('needs a device session, a 16-byte id and a ten-minute expiry', async () => {
    const p = await phonePerson();
    expect((await pairingsRoute.POST(req('/api/devices/pairings', { body: { pairing_id: pairingId(), expires_at: Math.floor(Date.now() / 1000) + 600 } }))).status).toBe(401);
    expect(await errCode(await open(p.bearer, 'short'))).toBe('MALFORMED');
    expect(await errCode(await open(p.bearer, pairingId(), Math.floor(Date.now() / 1000) + 7200))).toBe('MALFORMED');
    expect(await errCode(await open(p.bearer, pairingId(), Math.floor(Date.now() / 1000) - 5))).toBe('MALFORMED');
    const id = pairingId();
    expect((await open(p.bearer, id)).status).toBe(201);
    expect(await errCode(await open(p.bearer, id))).toBe('PAIRING_EXISTS');
  });

  it('answers 404 before the mailbox exists and after it expired', async () => {
    const p = await phonePerson();
    const id = pairingId();
    expect((await get(id)).status).toBe(404);
    expect((await post(id, await msg('hello'))).status).toBe(404);
    await open(p.bearer, id);
    await sql`update pairing_mailboxes set expires_at = ${Math.floor(Date.now() / 1000) - 1} where pairing_id = ${id}`.execute(getDb());
    expect((await get(id)).status).toBe(404);
    expect((await post(id, await msg('hello'))).status).toBe(404);
    expect(await rowOf(id)).toBeUndefined();
  });

  it('takes each kind once, first one wins, in arrival order, with no session', async () => {
    const p = await phonePerson();
    const id = pairingId();
    await open(p.bearer, id);
    const first = await msg('commit', { c: 'one' });
    expect((await post(id, first)).status).toBe(201);
    const again = await post(id, await msg('commit', { c: 'two' }));
    expect(again.status).toBe(409);
    expect(await errCode(again)).toBe('KIND_EXISTS');
    expect((await post(id, await msg('hello'))).status).toBe(201);
    const a = await (await get(id)).json();
    expect(a.messages.map((m: { kind: string }) => m.kind)).toEqual(['commit', 'hello']);
    expect(a.messages[0]).toEqual(first);
  });

  it('refuses a malformed message, an unknown kind and an oversize body', async () => {
    const p = await phonePerson();
    const id = pairingId();
    await open(p.bearer, id);
    const good = await msg('hello');
    expect(await errCode(await post(id, { ...good, kind: 'evil' }))).toBe('MALFORMED');
    expect(await errCode(await post(id, { ...good, extra: 1 }))).toBe('MALFORMED');
    expect(await errCode(await post(id, { ...good, body: [] }))).toBe('MALFORMED');
    expect(await errCode(await post(id, { ...good, mac: 'not base64url!' }))).toBe('MALFORMED');
    const big = await post(id, { ...good, body: { pad: 'x'.repeat(9000) } });
    expect(big.status).toBe(413);
    expect((await rowOf(id)).messages).toHaveLength(0);
  });

  it('refuses a NUL character in a body (Postgres would 500) and a body over the read cap', async () => {
    const p = await phonePerson();
    const id = pairingId();
    await open(p.bearer, id);
    const good = await msg('hello');
    expect((await post(id, { ...good, body: { a: 'x\u0000y' } })).status).toBe(400);
    expect((await post(id, { ...good, body: { 'k\u0000': 1 } })).status).toBe(400);
    expect((await post(id, { ...good, body: { nested: [{ a: '\u0000' }] } })).status).toBe(400);
    const huge = await post(id, { ...good, body: { pad: 'x'.repeat(20000) } });
    expect(huge.status).toBe(413);
    expect(await errCode(huge)).toBe('BODY_TOO_LARGE');
    expect((await rowOf(id)).messages).toHaveLength(0);
  });

  it('validates the pairing id before it is used for anything', async () => {
    for (const bad of ['short', 'A'.repeat(30), 'AAAAAAAAAAAAAAAAAAAAAB']) {
      expect((await get(bad)).status).toBe(400);
      expect((await post(bad, await msg('hello'))).status).toBe(400);
      expect((await passkeyRoute.POST(req(`/api/devices/pairings/${bad}/passkey`, { body: {}, headers: ip() }), ids(bad))).status).toBe(400);
    }
    const buckets = await sql`select 1 from rate_limit_buckets where key like 'pairing-%:id:short%'`.execute(getDb());
    expect(buckets.rows).toHaveLength(0);
  });

  it('the row holds only the messages as sent', async () => {
    const p = await phonePerson();
    const id = pairingId();
    await open(p.bearer, id);
    const m = await msg('hello', { root_did: p.root.did });
    await post(id, m);
    expect((await rowOf(id)).messages).toEqual([m]);
  });

  it('flag off: every pairing route answers 404', async () => {
    process.env.SUVEREN_DEVICE_KEYS = 'off';
    try {
      const id = pairingId();
      expect((await pairingsRoute.POST(req('/api/devices/pairings', { body: {} }))).status).toBe(404);
      expect((await get(id)).status).toBe(404);
      expect((await post(id, {})).status).toBe(404);
      expect((await passkeyRoute.POST(req(`/api/devices/pairings/${id}/passkey`, { body: {} }), ids(id))).status).toBe(404);
    } finally {
      process.env.SUVEREN_DEVICE_KEYS = 'on';
    }
  });

  it('a phone session may call exactly the pairing routes (approveAppMayCall)', () => {
    expect(approveAppMayCall('POST', '/api/devices/pairings')).toBe(true);
    expect(approveAppMayCall('GET', '/api/devices/pairings/abc')).toBe(true);
    expect(approveAppMayCall('POST', '/api/devices/pairings/abc/messages')).toBe(true);
    expect(approveAppMayCall('POST', '/api/devices/pairings/abc/passkey')).toBe(true);
    expect(approveAppMayCall('DELETE', '/api/devices/pairings/abc')).toBe(false);
    expect(approveAppMayCall('GET', '/api/devices/pairings')).toBe(false);
    expect(approveAppMayCall('POST', '/api/devices/pairings/abc/other')).toBe(false);
    expect(approveAppMayCall('GET', '/api/devices/chain')).toBe(false);
    // unchanged
    expect(approveAppMayCall('POST', '/api/proposals/abc/approve')).toBe(true);
    expect(approveAppMayCall('POST', '/api/mandates/abc/body')).toBe(false);
  });
});

describe('a computer admits a phone (plan 3.2 rule 2a, 4.3)', () => {
  async function stored(c: Awaited<ReturnType<typeof computerPerson>>, phone: Phone, o: { reg?: unknown } = {}) {
    const id = pairingId();
    expect((await open(c.bearer, id)).status).toBe(201);
    const res = await passkeyRoute.POST(req(`/api/devices/pairings/${id}/passkey`, { body: o.reg ?? registration(phone.pk, phone.record.key_id), headers: ip() }), ids(id));
    return { id, res };
  }
  const add = (c: Awaited<ReturnType<typeof computerPerson>>, entry: ChainEntry, extra: Record<string, unknown>) =>
    chainRoute.POST(req('/api/devices/chain', { body: { entry, ...extra }, headers: c.bearer }));

  it('stores the phone with its passkey under the same pairing id', async () => {
    const c = await computerPerson();
    const phone = await newPhone();
    const { id, res } = await stored(c, phone);
    expect(res.status).toBe(201);
    const entry = await addBy(c.root, c.g, c.first, phone);
    const added = await add(c, entry, { pairing_id: id });
    expect(added.status, JSON.stringify(await added.clone().json())).toBe(201);
    const pk = await sql<{ user_id: string; registered_by_key_id: string }>`select * from passkeys where credential_id = ${b64uEncode(phone.pk.credId)}`.execute(getDb());
    expect(pk.rows[0]).toMatchObject({ user_id: c.userId, registered_by_key_id: phone.record.key_id });
    // The phone can now sign in.
    const token = await phoneSignIn(c.root, phone, await headOf(entry));
    expect(token).toBeTruthy();
  });

  it('refuses an add of a phone with no pairing id, an unknown one, or an empty mailbox', async () => {
    const c = await computerPerson();
    const phone = await newPhone();
    const entry = await addBy(c.root, c.g, c.first, phone);
    expect(await errCode(await add(c, entry, {}))).toBe('PASSKEY_REQUIRED');
    expect(await errCode(await add(c, entry, { pairing_id: pairingId() }))).toBe('PASSKEY_REQUIRED');
    const id = pairingId();
    await open(c.bearer, id); // nobody stored a passkey
    expect(await errCode(await add(c, entry, { pairing_id: id }))).toBe('PASSKEY_REQUIRED');
    expect((await sql`select 1 from devices where key_id = ${phone.record.key_id}`.execute(getDb())).rows).toHaveLength(0);
  });

  it('refuses another person\'s pairing id', async () => {
    const mine = await computerPerson();
    const theirs = await computerPerson();
    const phone = await newPhone();
    const { id } = await stored(theirs, phone);
    const entry = await addBy(mine.root, mine.g, mine.first, phone);
    expect(await errCode(await add(mine, entry, { pairing_id: id }))).toBe('PASSKEY_REQUIRED');
  });

  it('refuses an expired pairing id', async () => {
    const c = await computerPerson();
    const phone = await newPhone();
    const { id } = await stored(c, phone);
    await sql`update pairing_mailboxes set expires_at = ${Math.floor(Date.now() / 1000) - 1} where pairing_id = ${id}`.execute(getDb());
    const entry = await addBy(c.root, c.g, c.first, phone);
    expect(await errCode(await add(c, entry, { pairing_id: id }))).toBe('PASSKEY_REQUIRED');
  });

  it('refuses a registration made for another device key', async () => {
    const c = await computerPerson();
    const phone = await newPhone();
    const { id, res } = await stored(c, phone, { reg: registration(phone.pk, 'another-key-id') });
    expect(res.status).toBe(201); // the challenge cannot be matched before the add names the key
    const entry = await addBy(c.root, c.g, c.first, phone);
    expect(await errCode(await add(c, entry, { pairing_id: id }))).toBe('PASSKEY_INVALID');
  });

  it('refuses at the mailbox a registration from the wrong origin, and a second one', async () => {
    const c = await computerPerson();
    const phone = await newPhone();
    const bad = await stored(c, phone, { reg: registration(phone.pk, phone.record.key_id, { origin: 'https://look-alike.example' }) });
    expect(bad.res.status).toBe(400);
    expect(await errCode(bad.res)).toBe('PASSKEY_REQUIRED');
    const ok = await stored(c, phone);
    expect(ok.res.status).toBe(201);
    const second = await passkeyRoute.POST(req(`/api/devices/pairings/${ok.id}/passkey`, { body: registration(phone.pk, phone.record.key_id), headers: ip() }), ids(ok.id));
    expect(second.status).toBe(409);
    expect(await errCode(second)).toBe('PASSKEY_EXISTS');
    const none = pairingId();
    expect((await passkeyRoute.POST(req(`/api/devices/pairings/${none}/passkey`, { body: registration(phone.pk, phone.record.key_id), headers: ip() }), ids(none))).status).toBe(404);
  });

  it('does not let a `set` give a phone another passkey', async () => {
    const c = await computerPerson();
    const phone = await newPhone();
    const { id } = await stored(c, phone);
    const entry = await addBy(c.root, c.g, c.first, phone);
    expect((await add(c, entry, { pairing_id: id })).status).toBe(201);
    const fresh = await newPasskey();
    const set = await setCheckBy(c.root, entry, c.first, phone, checkKeyOf(fresh), { ...phone, pk: fresh });
    const res = await add(c, set, {});
    expect(res.status).toBe(400);
    expect(await errCode(res)).toBe('PASSKEY_REQUIRED');
  });

  it('removing the phone deletes its passkey row', async () => {
    const c = await computerPerson();
    const phone = await newPhone();
    const { id } = await stored(c, phone);
    const entry = await addBy(c.root, c.g, c.first, phone);
    await add(c, entry, { pairing_id: id });
    const { removeEntry } = await import('./helpers/device-chain');
    const rm = await removeEntry(c.root, entry, c.first, phone);
    expect((await add(c, rm, {})).status).toBe(201);
    expect((await sql`select 1 from passkeys where credential_id = ${b64uEncode(phone.pk.credId)}`.execute(getDb())).rows).toHaveLength(0);
  });
});

// Recheck R5 F2: the kind is bound to the check key at enrolment. A passkey is a phone's; a device that calls itself a
// computer while carrying one would get a computer's session without the phone's route list and idle limit.
describe('a passkey device never enrols or signs in as a computer (recheck R5 F2)', () => {
  const add = (c: Awaited<ReturnType<typeof computerPerson>>, entry: ChainEntry, extra: Record<string, unknown>) =>
    chainRoute.POST(req('/api/devices/chain', { body: { entry, ...extra }, headers: c.bearer }));
  async function computerWithPasskey(): Promise<Phone> {
    const phone = await newPhone();
    phone.record = { ...phone.record, kind: 'gateway' };
    return phone;
  }

  it('refuses an add of kind gateway with a passkey, with or without a pairing id, and stores nothing', async () => {
    const c = await computerPerson();
    const fake = await computerWithPasskey();
    const entry = await addBy(c.root, c.g, c.first, fake);
    const plain = await add(c, entry, {});
    expect(plain.status).toBe(400);
    expect(await errCode(plain)).toBe('DEVICE_KIND_MISMATCH');
    const id = pairingId();
    expect((await open(c.bearer, id)).status).toBe(201);
    expect((await passkeyRoute.POST(req(`/api/devices/pairings/${id}/passkey`, { body: registration(fake.pk, fake.record.key_id), headers: ip() }), ids(id))).status).toBe(201);
    const paired = await add(c, entry, { pairing_id: id });
    expect(paired.status).toBe(400);
    expect(await errCode(paired)).toBe('DEVICE_KIND_MISMATCH');
    expect((await sql`select 1 from devices where key_id = ${fake.record.key_id}`.execute(getDb())).rows).toHaveLength(0);
  });

  it('refuses a genesis of kind gateway with a passkey and leaves the code usable', async () => {
    const a = await newActor('g-kind');
    const root = await newRoot();
    const fake = await computerWithPasskey();
    const g = await phoneGenesis(root, fake);
    const code = await enrolmentCode(a.user.id);
    const res = await chainRoute.POST(req('/api/devices/chain', { body: { entry: g, enrolment_code: code } }));
    expect(res.status).toBe(400);
    expect(await errCode(res)).toBe('DEVICE_KIND_MISMATCH');
    const gw = await genesisEntry(await newRoot(), await newDevice());
    expect((await chainRoute.POST(req('/api/devices/chain', { body: { entry: gw, enrolment_code: code } }))).status).toBe(201);
  });

  it('refuses a `set` that gives a computer a passkey', async () => {
    const c = await computerPerson();
    const second = await newDevice();
    const { addEntry } = await import('./helpers/device-chain');
    const added = await addEntry(c.root, c.g, c.first, second);
    expect((await add(c, added, {})).status).toBe(201);
    const pk = await newPasskey();
    const set = await setCheckBy(c.root, added, c.first, second, checkKeyOf(pk), { ...(await newPhone()), pk });
    const res = await add(c, set, {});
    expect(res.status).toBe(400);
    expect(await errCode(res)).toBe('DEVICE_KIND_MISMATCH');
  });

  it('a computer with a passkey stored BEFORE this rule (written straight into the chain) gets no computer session', async () => {
    const c = await computerPerson();
    const fake = await computerWithPasskey();
    const entry = await addBy(c.root, c.g, c.first, fake);
    // What an older server stored without the enrolment rule: the signed entry and its device row.
    const hash = (await headOf(entry)).hash;
    await sql`insert into device_chain_entries (user_id, seq, entry_hash, entry, stored_at) values (${c.userId}, ${entry.seq}, ${hash}, ${JSON.stringify(entry)}::jsonb, ${Math.floor(Date.now() / 1000)})`.execute(getDb());
    const d = entry.device!;
    await sql`insert into devices (key_id, user_id, sign_pub, read_pub, kind, label, "check", added_seq, removed_seq) values (${d.key_id}, ${c.userId}, ${d.sign_pub}, ${d.read_pub}, ${d.kind}, ${d.label}, ${JSON.stringify(d.check)}::jsonb, ${entry.seq}, ${null})`.execute(getDb());
    await expect(signInAs({ challenge: challengeRoute, session: sessionRoute }, c.root, fake as never, await headOf(entry))).rejects.toThrow(/403|DEVICE_KIND_NOT_ALLOWED/);
  });

  it('a phone whose devices row says computer still signs in only as a phone (the kind is the verified chain\'s)', async () => {
    const p = await phonePerson();
    await sql`update devices set kind = 'gateway' where key_id = ${p.phone.record.key_id}`.execute(getDb());
    const res = await sessionRoute.POST(req('/api/devices/session', { body: await phoneSigninBody(challengeRoute, p.root, p.phone, p.head, { omitCheck: true }) }));
    expect(res.status).toBe(403);
    expect(await errCode(res)).toBe('DEVICE_KIND_NOT_ALLOWED');
  });
});

describe('one label names one active device', () => {
  it('refuses an add whose label equals an active device\'s, case-insensitively after trim, and allows it once that device is removed', async () => {
    const c = await computerPerson();
    const phone = await newPhone(`  ${c.first.record.label.toUpperCase()} `);
    const id = pairingId();
    await open(c.bearer, id);
    await passkeyRoute.POST(req(`/api/devices/pairings/${id}/passkey`, { body: registration(phone.pk, phone.record.key_id), headers: ip() }), ids(id));
    const entry = await addBy(c.root, c.g, c.first, phone);
    const res = await chainRoute.POST(req('/api/devices/chain', { body: { entry, pairing_id: id }, headers: c.bearer }));
    expect(res.status).toBe(409);
    expect(await errCode(res)).toBe('LABEL_TAKEN');
  });
});

describe('a phone reads authorizations (GET /api/mandates)', () => {
  const BOUNDS = { charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] } } as never;
  const getMandate = (bearer: Record<string, string>, id: string) =>
    mandatesRoute.GET(req(`/api/mandates?authorization_id=${id}`, { method: 'GET', headers: bearer }));

  it('shows the phone\'s own person\'s authorization and nothing of another person\'s', async () => {
    const mine = await newActor('mine');
    const theirs = await newActor('theirs');
    const myAuth = await grant(mine, await newProfile(mine.user.id, BOUNDS), { bounds: { charge_daily_max: 5 }, commitmentMode: 'review' });
    const theirAuth = await grant(theirs, await newProfile(theirs.user.id, BOUNDS), { bounds: { charge_daily_max: 5 }, commitmentMode: 'review' });
    const c = await computerPerson(mine);
    const phone = await newPhone();
    await admitPhone(c, phone);
    const token = await phoneSignIn(c.root, phone, await headOf(c.tip));
    const bearer = { authorization: `Bearer ${token}` };

    const own = await (await getMandate(bearer, myAuth)).json();
    expect(own.profile_id).toBeTruthy();
    expect(own.mandates.length).toBeGreaterThan(0);
    const foreign = await getMandate(bearer, theirAuth);
    expect(foreign.status).toBe(200);
    expect(await foreign.json()).toEqual({ authorization_id: theirAuth, mandates: [], complete: false });
  });

  it('is allowed for a phone session on exactly that path', () => {
    expect(approveAppMayCall('GET', '/api/mandates')).toBe(true);
    expect(approveAppMayCall('GET', '/api/mandates/')).toBe(true);
    expect(approveAppMayCall('GET', '/api/mandates/pending')).toBe(false);
    expect(approveAppMayCall('GET', '/api/mandates/mine')).toBe(true);
    expect(approveAppMayCall('POST', '/api/mandates/mine')).toBe(false);
    expect(approveAppMayCall('GET', '/api/mandates/mine/x')).toBe(false);
    expect(approveAppMayCall('GET', '/api/mandates/abc/body')).toBe(false);
    expect(approveAppMayCall('POST', '/api/mandates')).toBe(false);
  });

  it('with the switch off a phone session may not list authorizations', () => {
    process.env.SUVEREN_DEVICE_KEYS = 'off';
    try {
      expect(approveAppMayCall('GET', '/api/mandates/mine')).toBe(false);
      expect(approveAppMayCall('GET', '/api/mandates')).toBe(true);
    } finally {
      process.env.SUVEREN_DEVICE_KEYS = 'on';
    }
  });

  it('GET /api/mandates/mine: a phone lists its own person\'s authorizations, in the gateway\'s shape, and never another person\'s', async () => {
    const { GET: mineRoute } = await import('../app/api/mandates/mine/route');
    const mine = await newActor('mine-list');
    const theirs = await newActor('theirs-list');
    const myAuth = await grant(mine, await newProfile(mine.user.id, BOUNDS), { bounds: { charge_daily_max: 5 }, commitmentMode: 'review' });
    const theirAuth = await grant(theirs, await newProfile(theirs.user.id, BOUNDS), { bounds: { charge_daily_max: 5 }, commitmentMode: 'review' });
    const c = await computerPerson(mine);
    const phone = await newPhone();
    await admitPhone(c, phone);
    const token = await phoneSignIn(c.root, phone, await headOf(c.tip));
    const phoneRes = await mineRoute(req('/api/mandates/mine', { method: 'GET', headers: { authorization: `Bearer ${token}` } }));
    expect(phoneRes.status).toBe(200);
    const phoneBody = await phoneRes.json() as Record<string, unknown>;
    const ids = JSON.stringify(phoneBody);
    expect(ids).toContain(myAuth);
    expect(ids).not.toContain(theirAuth);
    // the same answer the person's computer gets
    const gwRes = await mineRoute(req('/api/mandates/mine', { method: 'GET', headers: c.bearer }));
    expect(gwRes.status).toBe(200);
    expect(phoneBody).toEqual(await gwRes.json());
  });

  it('a phone is refused every other mandate read through the real route guard', async () => {
    const p = await phonePerson();
    const { GET: pending } = await import('../app/api/mandates/pending/route');
    const res = await pending(req('/api/mandates/pending?domain=owner', { method: 'GET', headers: p.bearer }));
    expect([401, 403]).toContain(res.status); // this route answers any AuthError with a plain 401
  });
});

describe('GET /api/profiles/:id for the app origin', () => {
  it('needs no session, and the app origin\'s preflight (Authorization allowed) is answered for it', async () => {
    const res = await profileRoute.GET(req('/api/profiles/nope', { method: 'GET' }) as never, { params: { id: 'nope' } });
    expect(res.status).toBe(404); // not 401: served without authentication
    const pre = middleware(new NextRequest('http://localhost/api/profiles/community%2Fa%2Fb%401', { method: 'OPTIONS', headers: { origin: APP, 'access-control-request-headers': 'authorization' } }));
    expect(pre.status).toBe(204);
    expect(pre.headers.get('access-control-allow-origin')).toBe(APP);
    expect(pre.headers.get('access-control-allow-headers')).toContain('Authorization');
  });
});

describe('a phone admits a gateway (phone as admitter)', () => {
  it('stores an add signed and checked by the phone on a phone session', async () => {
    const p = await phonePerson();
    const gateway = await newDevice({ check: false });
    const entry = await addBy(p.root, p.g, p.phone, gateway);
    const res = await chainRoute.POST(req('/api/devices/chain', { body: { entry }, headers: p.bearer }));
    expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
    const dev = await sql<{ kind: string }>`select kind from devices where key_id = ${gateway.record.key_id}`.execute(getDb());
    expect(dev.rows[0].kind).toBe('gateway');
  });

  it('refuses it without the phone\'s check (CHECK_REQUIRED)', async () => {
    const p = await phonePerson();
    const gateway = await newDevice({ check: false });
    const entry = await addBy(p.root, p.g, p.phone, gateway);
    entry.checks = [];
    const res = await chainRoute.POST(req('/api/devices/chain', { body: { entry }, headers: p.bearer }));
    expect(res.status).toBe(400);
    expect(await errCode(res)).toBe('CHECK_REQUIRED');
  });

  it('a phone admits a second phone only with the new phone\'s registration under a pairing id', async () => {
    const p = await phonePerson();
    const second = await newPhone();
    const entry = await addBy(p.root, p.g, p.phone, second);
    expect(await errCode(await chainRoute.POST(req('/api/devices/chain', { body: { entry }, headers: p.bearer })))).toBe('PASSKEY_REQUIRED');
    const id = pairingId();
    expect((await open(p.bearer, id)).status).toBe(201);
    expect((await passkeyRoute.POST(req(`/api/devices/pairings/${id}/passkey`, { body: registration(second.pk, second.record.key_id), headers: ip() }), ids(id))).status).toBe(201);
    const res = await chainRoute.POST(req('/api/devices/chain', { body: { entry, pairing_id: id }, headers: p.bearer }));
    expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
  });
});

describe('CORS for the app origin (plan 6.2)', () => {
  const preflight = (origin: string | null, path = '/api/devices/pairings') =>
    middleware(new NextRequest(`http://localhost${path}`, { method: 'OPTIONS', headers: origin ? { origin, 'access-control-request-headers': 'authorization' } : {} }));

  it('answers the app origin\'s preflight with Authorization, echoing that origin', () => {
    const res = preflight(APP);
    expect(res.status).toBe(204);
    expect(res.headers.get('access-control-allow-origin')).toBe(APP);
    expect(res.headers.get('access-control-allow-headers')).toContain('Authorization');
    expect(res.headers.get('vary')).toContain('Origin');
  });

  it('leaves every other origin to next.config, without Authorization', () => {
    const res = preflight('https://look-alike.example');
    expect(res.headers.get('access-control-allow-headers')).toBeNull();
    expect(res.headers.get('access-control-allow-origin')).toBeNull();
    expect(preflight(null).headers.get('access-control-allow-headers')).toBeNull();
  });

  it('answers nothing while the flag is off or the app address is not set', () => {
    process.env.SUVEREN_DEVICE_KEYS = 'off';
    try { expect(preflight(APP).headers.get('access-control-allow-headers')).toBeNull(); } finally { process.env.SUVEREN_DEVICE_KEYS = 'on'; }
    const saved = process.env.SUVEREN_APP_ORIGIN;
    delete process.env.SUVEREN_APP_ORIGIN;
    try { expect(preflight(APP).headers.get('access-control-allow-headers')).toBeNull(); } finally { process.env.SUVEREN_APP_ORIGIN = saved; }
  });

  it('exposes Retry-After to the app origin on ordinary responses too', () => {
    const res = middleware(new NextRequest('http://localhost/api/devices/pairings/x', { method: 'GET', headers: { origin: APP } }));
    expect(res.headers.get('access-control-expose-headers')).toBe('Retry-After');
    const other = middleware(new NextRequest('http://localhost/api/devices/pairings/x', { method: 'GET', headers: { origin: 'https://x.example' } }));
    expect(other.headers.get('access-control-expose-headers')).toBeNull();
    expect(preflight(APP).headers.get('access-control-expose-headers')).toBe('Retry-After');
  });

  it('only for /api paths', () => {
    expect(preflight(APP, '/login').headers.get('access-control-allow-headers')).toBeNull();
  });

  it('next.config no longer lists Authorization for every origin', () => {
    const text = readFileSync(new URL('../../next.config.mjs', import.meta.url), 'utf8');
    const line = text.split('\n').find((l) => l.includes("key: 'Access-Control-Allow-Headers'"))!;
    expect(line).toContain('X-API-Key');
    expect(line).not.toContain('Authorization');
  });

  it('parseAppOrigin accepts a bare https origin (and http on localhost) only', () => {
    expect(parseAppOrigin('https://approve.suveren.ai')).toEqual({ origin: 'https://approve.suveren.ai', rpId: 'approve.suveren.ai' });
    expect(parseAppOrigin('https://approve.suveren.ai/')).toEqual({ origin: 'https://approve.suveren.ai', rpId: 'approve.suveren.ai' });
    expect(parseAppOrigin('http://localhost:5173')).toEqual({ origin: 'http://localhost:5173', rpId: 'localhost' });
    const env = process.env as Record<string, string | undefined>;
    const saved = env.NODE_ENV;
    env.NODE_ENV = 'production';
    try {
      expect(parseAppOrigin('http://localhost:5173')).toBeNull();
      expect(parseAppOrigin('http://127.0.0.1:5173')).toBeNull();
      expect(parseAppOrigin('https://approve.suveren.ai')).not.toBeNull();
    } finally { env.NODE_ENV = saved; }
    expect(parseAppOrigin('http://approve.suveren.ai')).toBeNull();
    expect(parseAppOrigin('https://approve.suveren.ai/path')).toBeNull();
    expect(parseAppOrigin('https://u:p@approve.suveren.ai')).toBeNull();
    expect(parseAppOrigin('')).toBeNull();
    expect(parseAppOrigin(undefined)).toBeNull();
    expect(parseAppOrigin('approve.suveren.ai')).toBeNull();
  });
});
