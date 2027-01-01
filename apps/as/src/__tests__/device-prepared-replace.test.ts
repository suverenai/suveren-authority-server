/**
 * Replacing a prepared mandate that nobody granted yet (`grant_members_hash` of POST /api/mandates/prepared), through the real
 * routes against a real Postgres: the rule, who may use it, the answers older gateways and phone apps get, and the races between a
 * phone that signs and a computer that replaces. Grants are real signatures with real checks (the phone's with its passkey).
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import { randomBytes as nodeRandom } from 'node:crypto';
import { sql } from 'kysely';
import { b64uEncode, buildGrant, objectHash, randomBytes, signObject, type ChainEntry } from '@humanagencyp/hap-core/device-keys';
import { computeBoundsHash, computeExecutionContextHash, computeProfileHash } from '@humanagencyp/hap-core';
import { addEntry, checkOver, errCode, genesisEntry, headOf, newDevice, newRoot, removeEntry, req, signInAs, type Device, type Root } from './helpers/device-chain';
import { APP, addBy, assertion, newPhone, phoneSigninBody, registration, type Phone } from './helpers/phone';
import { newActor, newProfile, type Actor } from './store-contract/harness';

process.env.SUVEREN_DEVICE_KEYS = 'on';
process.env.SUVEREN_APP_ORIGIN = APP;

const chainRoute = await import('../app/api/devices/chain/route');
const challengeRoute = await import('../app/api/devices/challenge/route');
const sessionRoute = await import('../app/api/devices/session/route');
const enrolRoute = await import('../app/api/enrolment-codes/route');
const pairingsRoute = await import('../app/api/devices/pairings/route');
const passkeyRoute = await import('../app/api/devices/pairings/[id]/passkey/route');
const grantsRoute = await import('../app/api/mandates/[id]/grants/route');
const bodyRoute = await import('../app/api/mandates/[id]/body/route');
const preparedRoute = await import('../app/api/mandates/prepared/route');
const { getDb } = await import('../lib/db');
const { createSession } = await import('../lib/session');
const { mintAuthorizationId } = await import('../lib/authz-store');
const { MAX_PREPARED_PER_USER, GRANT_BODY_WINDOW } = await import('../lib/device-keys/mandate-bodies');

afterEach(() => { vi.useRealTimers(); });
const nowSec = () => Math.floor(Date.now() / 1000);
const bearer = (t: string) => ({ authorization: `Bearer ${t}` });
const ctx = (id: string) => ({ params: { id } });
const ip = () => ({ 'x-forwarded-for': `10.9.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}` });
type Profile = Awaited<ReturnType<typeof newProfile>>;

interface World { actor: Actor; root: Root; chain: ChainEntry[]; pc: Device; pcToken: string; pc2: Device; pc2Token: string; phone: Phone; phoneToken: string; profile: Profile; keyIds: string[] }

/** A person with two computers and a phone, all signed in. */
async function world(): Promise<World> {
  const actor = await newActor('replace');
  const root = await newRoot();
  const pc = await newDevice();
  const g = await genesisEntry(root, pc);
  const code = await (await enrolRoute.POST(req('/api/enrolment-codes', { headers: { cookie: `hap-session=${await createSession(actor.user.id, 'email-link')}` } }))).json();
  expect((await chainRoute.POST(req('/api/devices/chain', { body: { entry: g, enrolment_code: code.code } }))).status).toBe(201);
  actor.user.did = root.did;
  const first = await signInAs({ challenge: challengeRoute, session: sessionRoute }, root, pc, await headOf(g));
  const pc2 = await newDevice();
  const e1 = await addEntry(root, g, pc, pc2);
  expect((await chainRoute.POST(req('/api/devices/chain', { body: { entry: e1 }, headers: bearer(first) }))).status).toBe(201);
  const phone = await newPhone();
  const pairing = b64uEncode(new Uint8Array(nodeRandom(16)));
  expect((await pairingsRoute.POST(req('/api/devices/pairings', { body: { pairing_id: pairing, expires_at: nowSec() + 600 }, headers: bearer(first) }))).status).toBe(201);
  expect((await passkeyRoute.POST(req(`/api/devices/pairings/${pairing}/passkey`, { body: registration(phone.pk, phone.record.key_id), headers: ip() }), { params: Promise.resolve({ id: pairing }) })).status).toBe(201);
  const e2 = await addBy(root, e1, pc, phone);
  expect((await chainRoute.POST(req('/api/devices/chain', { body: { entry: e2, pairing_id: pairing }, headers: bearer(first) }))).status).toBe(201);
  const head = await headOf(e2);
  const pcToken = await signInAs({ challenge: challengeRoute, session: sessionRoute }, root, pc, head);
  const pc2Token = await signInAs({ challenge: challengeRoute, session: sessionRoute }, root, pc2, head);
  const s = await sessionRoute.POST(req('/api/devices/session', { body: await phoneSigninBody(challengeRoute, root, phone, head) }));
  expect(s.status, JSON.stringify(await s.clone().json())).toBe(200);
  const profile = await newProfile(actor.user.id, { charge_count_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] } });
  return { actor, root, chain: [g, e1, e2], pc, pcToken, pc2, pc2Token, phone, phoneToken: (await s.json()).token, profile, keyIds: [pc, pc2, phone].map((d) => d.record.key_id) };
}

/** One give: what its grant says about the mandate, and a sealed body of its own. */
interface Give { id: string; version: number; op: 'grant' | 'change'; members: Record<string, unknown>; ciphertext: string; hash: string }
async function give(w: World, o: { id?: string; version?: number; max?: number; replaces?: string } = {}): Promise<Give> {
  const version = o.version ?? 1;
  const members = {
    version: '0.8', profile_id: w.profile.id, profile_hash: computeProfileHash(w.profile),
    bounds_hash: computeBoundsHash({ profile: w.profile.id, charge_count_daily_max: o.max ?? 10 }, w.profile), scope_hash: 'sha256:ctx',
    execution_context_hash: computeExecutionContextHash(w.profile), gate_content_hashes: { intent: 'sha256:intent' },
    commitment_mode: 'automatic', expires_at: nowSec() + 3600, intent_disclosure_hash: null, above_cap_caps: null, above_cap_approvers: null,
    above_cap_approvals: null, disclose_fields: null, subjects_disclosed: false, authorization_id: mintAuthorizationId(), group_id: w.actor.group.id,
    replaces: o.replaces ?? null, chain_dids: [w.root.did],
  };
  return { id: o.id ?? crypto.randomUUID(), version, op: version === 1 ? 'grant' : 'change', members, ciphertext: b64uEncode(randomBytes(64)), hash: await objectHash(members) };
}
/** A version 1 granted on the computer, and a first change of it (what the phone is offered). */
async function granted(w: World): Promise<Give> {
  const v1 = await give(w);
  expect((await postGrant(w.pcToken, v1, await sign(w, v1, w.pc))).status).toBe(201);
  return v1;
}
const changeOf = (w: World, v1: Give, max: number) => give(w, { id: v1.id, version: 2, max, replaces: v1.members.authorization_id as string });

async function sign(w: World, g: Give, by: Device | Phone) {
  const head = await headOf(w.chain[w.chain.length - 1]);
  const grant = buildGrant({
    op: g.op, owner_did: w.root.did, key_id: by.record.key_id, chain_seq: head.seq, chain_head: head.hash,
    mandate_id: g.id, mandate_version: g.version, granted_at: nowSec(), nonce: b64uEncode(randomBytes(16)),
  }, g.members);
  const h = await objectHash(grant);
  return { grant, sig: await signObject(grant, by.seed), check: 'pk' in by ? await assertion(by.pk, h) : await checkOver(by.checkPriv!, h) };
}
const postGrant = (token: string, g: Give, env: unknown) => grantsRoute.POST(req(`/api/mandates/${g.id}/grants`, { body: env, headers: bearer(token) }), ctx(g.id));

const wrap = () => ({ ct: b64uEncode(randomBytes(48)), enc: b64uEncode(randomBytes(32)) });
const wraps = (w: World) => Object.fromEntries(w.keyIds.map((k) => [k, wrap()]));
/** Today's request (gateways up to 0.59.0): four members. */
const old = (w: World, g: Give) => ({ mandate_id: g.id, mandate_version: g.version, ciphertext: g.ciphertext, device_keys: wraps(w) });
const named = (w: World, g: Give, hash: unknown = g.hash) => ({ ...old(w, g), grant_members_hash: hash });
const post = (headers: Record<string, string>, body: unknown) => preparedRoute.POST(req('/api/mandates/prepared', { body, headers }));
const send = (token: string, body: unknown) => post(bearer(token), body);
const answer = async (r: Response): Promise<[number, string | undefined]> => [r.status, r.status < 300 ? undefined : await errCode(r.clone())];

const waiting = async (token: string): Promise<Array<Record<string, unknown>>> => (await (await preparedRoute.GET(req('/api/mandates/prepared', { method: 'GET', headers: bearer(token) }))).json()).prepared;
const bodies = async (token: string, id: string): Promise<Array<Record<string, unknown>>> => (await (await bodyRoute.GET(req('/x', { method: 'GET', headers: bearer(token) }), ctx(id))).json()).bodies;
const grantOf = async (g: Give): Promise<Record<string, unknown> | undefined> =>
  (await sql<{ grant: Record<string, unknown> }>`select "grant" as grant from mandate_grants where mandate_id = ${g.id} and mandate_version = ${g.version} and op <> 'revoke'`.execute(getDb())).rows[0]?.grant;

const blocked = (n: number) => vi.waitFor(async () => {
  const { rows } = await sql<{ n: string }>`select count(*)::text as n from pg_stat_activity where datname = current_database() and wait_event_type = 'Lock'`.execute(getDb()); // never inside a transaction: there this view is a snapshot
  expect(Number(rows[0].n)).toBe(n);
}, { timeout: 10_000, interval: 10 });

/** Start the requests one after the other while the owner's row is locked, so they take the lock in exactly this order. */
async function inOrder(w: World, ...run: Array<() => Promise<Response>>): Promise<Response[]> {
  const started: Array<Promise<Response>> = [];
  await getDb().transaction().execute(async (trx) => {
    await sql`select id from users where id = ${w.actor.user.id} for update`.execute(trx);
    for (const [i, r] of run.entries()) {
      started.push(r());
      await blocked(i + 1);
    }
  });
  return Promise.all(started);
}

describe('a prepared mandate nobody granted can be replaced', () => {
  it('another change goes to the phone at once, also over one an older gateway sent; the phone is served only the new one', async () => {
    const w = await world();
    const v1 = await granted(w);
    const a = await changeOf(w, v1, 20);
    const b = await changeOf(w, v1, 30);
    const c = await changeOf(w, v1, 40);
    expect(await answer(await send(w.pcToken, old(w, a)))).toEqual([201, undefined]);
    const r = await send(w.pc2Token, named(w, b));
    expect(await answer(r)).toEqual([201, undefined]);
    expect(Object.keys(await r.json()).sort()).toEqual(['expires_at', 'mandate_id', 'mandate_version']);
    expect((await waiting(w.phoneToken)).map((p) => [p.ciphertext, p.submitted_by_key_id])).toEqual([[b.ciphertext, w.pc2.record.key_id]]);
    expect(await answer(await send(w.pcToken, named(w, c)))).toEqual([201, undefined]);
    expect((await waiting(w.phoneToken)).map((p) => p.ciphertext)).toEqual([c.ciphertext]);
    expect(await answer(await postGrant(w.phoneToken, c, await sign(w, c, w.phone)))).toEqual([201, undefined]);
    expect((await bodies(w.pc2Token, v1.id)).map((x) => [x.mandate_version, x.ciphertext, x.granted, x.expires_at])).toEqual([[2, c.ciphertext, true, c.members.expires_at]]);
  });

  it('the same body sent again after a lost answer is stored again', async () => {
    const w = await world();
    const a = await give(w);
    const body = named(w, a);
    expect((await send(w.pcToken, body)).status).toBe(201);
    expect((await send(w.pcToken, body)).status).toBe(201);
    expect((await waiting(w.pcToken)).map((p) => p.ciphertext)).toEqual([a.ciphertext]);
  });

  it('a person at the limit of waiting mandates can still replace one, and not add one', async () => {
    const w = await world();
    const gives: Give[] = [];
    for (let i = 0; i < MAX_PREPARED_PER_USER; i++) {
      gives.push(await give(w));
      expect((await send(w.pcToken, named(w, gives[i]))).status).toBe(201);
    }
    expect(await answer(await send(w.pcToken, named(w, await give(w))))).toEqual([429, 'TOO_MANY_PREPARED']);
    expect(await answer(await send(w.pcToken, named(w, await give(w, { id: gives[0].id, max: 20 }))))).toEqual([201, undefined]);
  });

  it('a malformed hash, and anything else beside it, is refused and replaces nothing', async () => {
    const w = await world();
    const a = await give(w);
    expect((await send(w.pcToken, named(w, a))).status).toBe(201);
    for (const hash of [null, '', 1, 'sha256:x', a.hash.toUpperCase(), [a.hash]]) expect(await answer(await send(w.pcToken, named(w, a, hash))), String(hash)).toEqual([400, 'MALFORMED']);
    expect(await answer(await send(w.pcToken, { ...named(w, a), intent: 'pay' }))).toEqual([400, 'MALFORMED']);
    expect((await waiting(w.pcToken)).map((p) => p.ciphertext)).toEqual([a.ciphertext]);
  });
});

describe('what the phone signed for a replaced version', () => {
  it('is refused with a code every phone app knows, nothing is stored, and the new version can be given', async () => {
    const w = await world();
    const v1 = await granted(w);
    const a = await changeOf(w, v1, 20);
    const b = await changeOf(w, v1, 30);
    await send(w.pcToken, old(w, a));
    const signedA = await sign(w, a, w.phone);
    await send(w.pcToken, named(w, b));
    const r = await postGrant(w.phoneToken, a, signedA);
    expect(await answer(r)).toEqual([409, 'GRANT_VERSION_REFUSED']);
    expect(JSON.stringify(await r.json())).toContain('PREPARED_REPLACED');
    // Nor through a computer's session: what counts is who signed.
    expect(await answer(await postGrant(w.pcToken, a, signedA))).toEqual([409, 'GRANT_VERSION_REFUSED']);
    expect(await grantOf(a)).toBeUndefined();
    expect(await answer(await postGrant(w.phoneToken, b, await sign(w, b, w.phone)))).toEqual([201, undefined]);
    expect(await answer(await postGrant(w.phoneToken, a, signedA))).toEqual([409, 'GRANT_VERSION_REFUSED']);
    expect((await bodies(w.pcToken, v1.id)).map((x) => x.ciphertext)).toEqual([b.ciphertext]);
  });

  it('race, the phone first: the grant stands with its body, the replacement is refused', async () => {
    const w = await world();
    const v1 = await granted(w);
    const a = await changeOf(w, v1, 20);
    const b = await changeOf(w, v1, 30);
    for (const first of [old(w, a), named(w, a)]) await send(w.pcToken, first);
    const signedA = await sign(w, a, w.phone);
    const [g, r] = await inOrder(w, () => postGrant(w.phoneToken, a, signedA), () => send(w.pcToken, named(w, b)));
    expect(await answer(g)).toEqual([201, undefined]);
    expect(await answer(r)).toEqual([409, 'PREPARED_GRANTED']);
    expect((await grantOf(a))?.bounds_hash).toBe(a.members.bounds_hash);
    expect((await bodies(w.pcToken, a.id)).map((x) => [x.mandate_version, x.ciphertext])).toEqual([[2, a.ciphertext]]);
  });

  it('race, the computer first: the replacement stands, what the phone signed is refused', async () => {
    const w = await world();
    const v1 = await granted(w);
    const a = await changeOf(w, v1, 20);
    const b = await changeOf(w, v1, 30);
    await send(w.pcToken, old(w, a));
    const signedA = await sign(w, a, w.phone);
    const [r, g] = await inOrder(w, () => send(w.pcToken, named(w, b)), () => postGrant(w.phoneToken, a, signedA));
    expect(await answer(r)).toEqual([201, undefined]);
    expect(await answer(g)).toEqual([409, 'GRANT_VERSION_REFUSED']);
    expect(await grantOf(a)).toBeUndefined();
    expect((await waiting(w.phoneToken)).map((p) => p.ciphertext)).toEqual([b.ciphertext]);
  });

  it('race, unordered, many times: a stored grant always has exactly its own body', async () => {
    const w = await world();
    for (let i = 0; i < 25; i++) {
      const a = await give(w);
      const b = await give(w, { id: a.id, max: 20 });
      const c = await give(w, { id: a.id, max: 30 });
      await send(w.pcToken, i % 2 ? old(w, a) : named(w, a));
      const signed = await sign(w, a, w.phone);
      const all = await Promise.all([send(w.pcToken, named(w, b)), postGrant(w.phoneToken, a, signed), send(w.pc2Token, named(w, c))]);
      const phoneWon = all[1].status === 201;
      const stored = await bodies(w.pcToken, a.id);
      expect(stored).toHaveLength(1);
      expect(!!(await grantOf(a))).toBe(phoneWon);
      if (phoneWon) expect([stored[0].ciphertext, stored[0].granted]).toEqual([a.ciphertext, true]);
      else expect([b.ciphertext, c.ciphertext]).toContain(stored[0].ciphertext);
    }
  });
});

describe('the person gives another change on the computer', () => {
  it('the phone\'s version is dropped and the computer\'s body is stored, also for an older gateway that sends four members', async () => {
    const w = await world();
    for (const body of [old, named]) {
      const v1 = await granted(w);
      const a = await changeOf(w, v1, 20);
      const b = await changeOf(w, v1, 30);
      await send(w.pcToken, named(w, a));
      expect(await answer(await postGrant(w.pcToken, b, await sign(w, b, w.pc)))).toEqual([201, undefined]);
      expect((await bodies(w.pc2Token, v1.id)).filter((x) => x.mandate_version === 2)).toEqual([]); // never the other change under this grant
      expect(await answer(await send(w.pcToken, body(w, b)))).toEqual([201, undefined]);
      expect((await bodies(w.pc2Token, v1.id)).map((x) => [x.mandate_version, x.ciphertext, x.expires_at])).toEqual([[2, b.ciphertext, b.members.expires_at]]);
      expect(await answer(await postGrant(w.phoneToken, a, await sign(w, a, w.phone)))).toEqual([409, 'GRANT_VERSION_REFUSED']);
    }
  });

  it('over a body of an older gateway: only the body of the stored grant takes its place, and then nothing does', async () => {
    const w = await world();
    const v1 = await granted(w);
    const a = await changeOf(w, v1, 20);
    const b = await changeOf(w, v1, 30);
    await send(w.pcToken, old(w, a));
    expect((await postGrant(w.pcToken, b, await sign(w, b, w.pc))).status).toBe(201);
    expect(await answer(await send(w.pcToken, old(w, b)))).toEqual([409, 'PREPARED_EXISTS']); // as today
    expect(await answer(await send(w.pc2Token, named(w, a)))).toEqual([409, 'PREPARED_GRANTED']);
    expect(await answer(await send(w.pcToken, named(w, b)))).toEqual([201, undefined]);
    const again = { ...b, ciphertext: b64uEncode(randomBytes(64)) };
    expect(await answer(await send(w.pc2Token, named(w, again)))).toEqual([409, 'PREPARED_EXISTS']);
    expect((await bodies(w.pc2Token, v1.id)).map((x) => [x.ciphertext, x.expires_at])).toEqual([[b.ciphertext, b.members.expires_at]]);
  });

  it('no body at all is stored under a grant it does not belong to, and none after the window', async () => {
    const w = await world();
    const a = await give(w);
    const b = await give(w, { id: a.id, max: 20 });
    expect((await postGrant(w.pcToken, a, await sign(w, a, w.pc))).status).toBe(201);
    expect(await answer(await send(w.pcToken, named(w, b)))).toEqual([409, 'PREPARED_GRANTED']);
    expect(await bodies(w.pcToken, a.id)).toEqual([]);
    await sql`update mandate_grants set stored_at = ${nowSec() - GRANT_BODY_WINDOW - 5} where mandate_id = ${a.id}`.execute(getDb());
    expect(await answer(await send(w.pcToken, named(w, a)))).toEqual([409, 'GRANT_VERSION_REFUSED']);
  });

  it('race, both at once: whoever is first wins, and the grant has its own body', async () => {
    const w = await world();
    for (const phoneFirst of [true, false]) {
      const a = await give(w);
      const b = await give(w, { id: a.id, max: 20 });
      await send(w.pcToken, named(w, a));
      const byPhone = await sign(w, a, w.phone);
      const byPc = await sign(w, b, w.pc);
      const runs = [() => postGrant(w.phoneToken, a, byPhone), () => postGrant(w.pcToken, b, byPc)];
      const done = await inOrder(w, ...(phoneFirst ? runs : [...runs].reverse()));
      expect(await answer(done[0])).toEqual([201, undefined]);
      expect(await answer(done[1])).toEqual([409, 'GRANT_VERSION_REFUSED']);
      expect((await bodies(w.pcToken, a.id)).map((x) => x.ciphertext)).toEqual(phoneFirst ? [a.ciphertext] : []);
      if (!phoneFirst) expect(await answer(await send(w.pcToken, named(w, b)))).toEqual([201, undefined]);
    }
  });
});

describe('who may replace', () => {
  it('not the phone, not an API key or cookie, not another person, not a removed computer', async () => {
    const w = await world();
    const a = await give(w);
    const b = await give(w, { id: a.id, max: 20 });
    await send(w.pcToken, named(w, a));
    expect(await answer(await send(w.phoneToken, named(w, b)))).toEqual([403, 'DEVICE_KIND_NOT_ALLOWED']);
    expect(await answer(await post({ 'x-api-key': w.actor.apiKey }, named(w, b)))).toEqual([401, 'DEVICE_SESSION_REQUIRED']);
    expect(await answer(await post({ cookie: `hap-session=${await createSession(w.actor.user.id, 'email-link')}` }, named(w, b)))).toEqual([401, 'DEVICE_SESSION_REQUIRED']);
    const other = await world();
    expect(await answer(await send(other.pcToken, { ...named(w, b), device_keys: wraps(other) }))).toEqual([409, 'MANDATE_ID_TAKEN']);
    expect((await waiting(w.phoneToken)).map((p) => p.ciphertext)).toEqual([a.ciphertext]);
    const out = await removeEntry(w.root, w.chain[w.chain.length - 1], w.pc, w.pc2);
    expect((await chainRoute.POST(req('/api/devices/chain', { body: { entry: out }, headers: bearer(w.pcToken) }))).status).toBe(201);
    expect((await send(w.pc2Token, named(w, b))).status).toBe(401);
    expect((await waiting(w.phoneToken)).map((p) => p.ciphertext)).toEqual([a.ciphertext]);
  });

  it('another person\'s waiting body under the same id never decides over this person\'s grant', async () => {
    const w = await world();
    const other = await world();
    const a = await give(w);
    await send(other.pcToken, { ...named(w, a, 'sha256:' + '0'.repeat(64)), device_keys: wraps(other) });
    expect((await postGrant(w.phoneToken, a, await sign(w, a, w.phone))).status).toBe(201);
    expect((await bodies(other.pcToken, a.id)).length).toBe(1);
  });

  it('another person who stores a body under the same id while the request runs keeps it', async () => {
    const w = await world();
    const other = await world();
    const mine = await give(w);
    const theirs = await give(other, { id: mine.id });
    let sent!: Promise<Response>;
    let free!: () => void;
    const row = getDb().transaction().execute(async (trx) => {
      await sql`select id from users where id = ${w.actor.user.id} for update`.execute(trx);
      sent = send(w.pcToken, named(w, mine));
      await new Promise<void>((done) => { free = done; });
    });
    await blocked(1);
    // The request goes on past its look at who owns the id, and stops where it reads the chain.
    await getDb().transaction().execute(async (trx) => {
      await sql`lock table device_chain_entries in access exclusive mode`.execute(trx);
      free();
      await row;
      await blocked(1);
      await sql`insert into mandate_bodies (mandate_id, mandate_version, user_id, submitted_by_key_id, ciphertext, device_keys, stored_at, expires_at)
        values (${theirs.id}, 1, ${other.actor.user.id}, ${other.pc.record.key_id}, ${theirs.ciphertext}, '{}'::jsonb, ${nowSec()}, ${nowSec() + 600})`.execute(getDb());
    });
    expect(await answer(await sent)).toEqual([409, 'PREPARED_EXISTS']);
    expect((await bodies(other.pcToken, mine.id)).map((x) => x.ciphertext)).toEqual([theirs.ciphertext]);
  });

  it('a computer removed while its request waits replaces nothing', async () => {
    const w = await world();
    const a = await give(w);
    const b = await give(w, { id: a.id, max: 20 });
    await send(w.pcToken, named(w, a));
    const out = await removeEntry(w.root, w.chain[w.chain.length - 1], w.pc, w.pc2);
    const [removed, r] = await inOrder(w,
      () => chainRoute.POST(req('/api/devices/chain', { body: { entry: out }, headers: bearer(w.pcToken) })),
      () => send(w.pc2Token, named(w, b)));
    expect(removed.status).toBe(201);
    expect(await answer(r)).toEqual([409, 'CHAIN_HEAD_MOVED']);
    expect((await waiting(w.phoneToken)).map((p) => p.ciphertext)).toEqual([a.ciphertext]);
  });
});

describe('gateways up to 0.59.0 and today\'s phone apps', () => {
  it('four members: a second body is refused before and after the grant, whoever prepared the first', async () => {
    const w = await world();
    for (const first of [old, named]) {
      const a = await give(w);
      const b = await give(w, { id: a.id, max: 20 });
      expect((await send(w.pcToken, first(w, a))).status).toBe(201);
      expect(await answer(await send(w.pc2Token, old(w, b)))).toEqual([409, 'PREPARED_EXISTS']);
      expect((await postGrant(w.phoneToken, a, await sign(w, a, w.phone))).status).toBe(201);
      expect(await answer(await send(w.pcToken, old(w, a)))).toEqual([409, 'PREPARED_EXISTS']);
      expect((await bodies(w.pcToken, a.id)).map((x) => x.ciphertext)).toEqual([a.ciphertext]);
    }
  });

  it('a body that names no grant is taken with whatever the phone or the computer signs, and the rows have the same members', async () => {
    const w = await world();
    for (const by of ['phone', 'pc'] as const) {
      const a = await give(w);
      const b = await give(w, { id: a.id, max: 20 });
      await send(w.pcToken, old(w, a));
      expect(Object.keys((await waiting(w.phoneToken)).find((p) => p.mandate_id === a.id)!).sort())
        .toEqual(['ciphertext', 'device_key', 'expires_at', 'mandate_id', 'mandate_version', 'stored_at', 'submitted_by_key_id']);
      expect((await postGrant(by === 'phone' ? w.phoneToken : w.pcToken, b, await sign(w, b, w[by]))).status).toBe(201);
      expect((await bodies(w.pcToken, a.id)).map((x) => x.ciphertext)).toEqual([a.ciphertext]);
    }
  });
});

describe('wraps for a device added later', () => {
  it('race with a replacement: a wrap sent at the same moment for a device the new body already names never replaces its wrap', async () => {
    const w = await world();
    const a = await give(w);
    const b = await give(w, { id: a.id, max: 20 });
    await send(w.pcToken, old(w, a));
    await sql`update mandate_bodies set device_keys = device_keys - ${w.pc2.record.key_id} where mandate_id = ${a.id}`.execute(getDb());
    const late = wrap();
    const addWrap = () => bodyRoute.POST(req('/x', { body: { mandate_version: 1, device_keys: { [w.pc2.record.key_id]: late } }, headers: bearer(w.pcToken) }), ctx(a.id));
    const [r, added] = await Promise.all([send(w.pcToken, named(w, b)), addWrap()]);
    expect(r.status).toBe(201);
    expect([201, 404, 409]).toContain(added.status);
    const row = (await bodies(w.pc2Token, a.id))[0];
    expect(row.ciphertext).toBe(b.ciphertext);
    expect(row.device_key).not.toEqual(late);
  });
});
