/**
 * Proposal content encrypted to every device, AS side (device-keys plan 5, build step 8).
 * Real handlers, real Postgres, real chains (hap-core 0.15.0); nothing mocked. The AS never reads a wrap, so the
 * wraps here are random base64url strings: what is tested is WHO may hold one and who may add one.
 */
import { describe, it, expect } from 'vitest';
import { randomBytes } from 'node:crypto';
import { sql } from 'kysely';
import type { ChainEntry } from '@humanagencyp/hap-core/device-keys';
import {
  asBeforeTheChain, newDevice, newRoot, genesisEntry, addEntry, removeEntry, headOf, req, errCode, signInAs,
  type Device, type Root,
} from './helpers/device-chain';
import { newActor, newProfile, grant, propose, type Actor } from './store-contract/harness';

process.env.SUVEREN_DEVICE_KEYS = 'on';

const chainRoute = await import('../app/api/devices/chain/route');
const challengeRoute = await import('../app/api/devices/challenge/route');
const sessionRoute = await import('../app/api/devices/session/route');
const enrolRoute = await import('../app/api/enrolment-codes/route');
const proposalRoute = await import('../app/api/proposals/[id]/route');
const proposalsRoute = await import('../app/api/proposals/route');
const wrapsRoute = await import('../app/api/proposals/[id]/wraps/route');
const { createSession } = await import('../lib/session');
const { getDb } = await import('../lib/db');
const { approveAppMayCall } = await import('../lib/auth');

const BOUNDS = { charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] } } as never;
const wrap = () => ({ ct: randomBytes(48).toString('base64url'), enc: randomBytes(32).toString('base64url') });
const ids = { params: (id: string) => Promise.resolve({ id }) };

interface Person { actor: Actor; root: Root; first: Device; g: ChainEntry; /** the newest entry this person's chain ends in */ tip: ChainEntry; head: { seq: number; hash: string }; token: string; bearer: Record<string, string> }

async function personWithChain(name: string, actor?: Actor): Promise<Person> {
  actor ??= await newActor(name);
  const root = await newRoot();
  const first = await newDevice();
  const g = await genesisEntry(root, first);
  const code = await enrolRoute.POST(req('/api/enrolment-codes', { headers: { cookie: `hap-session=${await createSession(actor.user.id, 'email-link')}` } }));
  expect(code.status).toBe(201);
  const posted = await chainRoute.POST(req('/api/devices/chain', { body: { entry: g, enrolment_code: (await code.json()).code } }));
  expect(posted.status).toBe(201);
  const head = await headOf(g);
  const token = await signInAs({ challenge: challengeRoute, session: sessionRoute }, root, first, head);
  return { actor, root, first, g, tip: g, head, token, bearer: { authorization: `Bearer ${token}` } };
}

/** Add a device to the person's chain through the real chain route (signed by their first device). */
async function addDevice(p: Person): Promise<{ dev: Device; token: string; entry: ChainEntry }> {
  const dev = await newDevice();
  const entry = await addEntry(p.root, p.tip, p.first, dev);
  const res = await chainRoute.POST(req('/api/devices/chain', { body: { entry }, headers: p.bearer }));
  expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
  p.tip = entry;
  const token = await signInAs({ challenge: challengeRoute, session: sessionRoute }, p.root, dev, await headOf(entry));
  return { dev, token, entry };
}

interface Case { owner: Person; approver: Person; stranger: Person; authId: string; profile: Awaited<ReturnType<typeof newProfile>> }

async function theCase(): Promise<Case> {
  // The mandate is made as a released gateway makes one, before the chain exists (the guards bite for a chain account).
  const ownerActor = await newActor('owner');
  const profile = await newProfile(ownerActor.user.id, BOUNDS);
  const authId = await grant(ownerActor, profile, { bounds: { charge_daily_max: 50 }, commitmentMode: 'review' });
  const owner = await personWithChain('owner', ownerActor);
  const [approver, stranger] = [await personWithChain('approver'), await personWithChain('stranger')];
  return { owner, approver, stranger, authId, profile };
}

function envelope(extra: Record<string, unknown> = {}, keys: Record<string, unknown> = {}) {
  return { v: 1, alg: 'HPKE-X25519-HKDF-SHA256-AES256GCM', ciphertext: randomBytes(64).toString('base64url'), keys: { somebody: wrap(), ...keys }, hash: 'sha256:' + 'ab'.repeat(32), ...extra };
}

async function submit(c: Case, content: Record<string, unknown>, approvers: string[] = []) {
  const r = await asBeforeTheChain(c.owner.actor.user.id, () => propose(c.owner.actor, c.authId, c.profile, {
    pending_domains: approvers.length ? [] : ['owner'], actionType: 'charge', tool_args: undefined, content,
    ...(approvers.length ? { pending_approvers: approvers } : {}),
  }));
  return r;
}

const getAs = (id: string, headers: Record<string, string>) =>
  proposalRoute.GET(req(`/api/proposals/${id}`, { method: 'GET', headers }), { params: ids.params(id) });
const postWraps = (id: string, body: unknown, headers: Record<string, string>) =>
  wrapsRoute.POST(req(`/api/proposals/${id}/wraps`, { body, headers }), { params: ids.params(id) });
const rowOf = async (id: string) => (await sql<{ content_device_keys: Record<string, unknown> | null; content_context: string | null }>`select content_device_keys, content_context from proposals where id = ${id}`.execute(getDb())).rows[0];

describe('proposal wraps: flag off', () => {
  it('the re-wrap route answers 404, and a submitted device_keys / context are ignored and not stored', async () => {
    const c = await theCase();
    process.env.SUVEREN_DEVICE_KEYS = '';
    try {
      expect((await postWraps('p', { device_keys: {} }, { authorization: 'Bearer x' })).status).toBe(404);
      const ownKey = c.owner.first.record.key_id;
      const r = await submit(c, envelope({ device_keys: { [ownKey]: wrap() }, context: randomBytes(40).toString('base64url') }));
      expect(r.status).toBe(201);
      expect(await rowOf(r.body.proposal.id)).toEqual({ content_device_keys: null, content_context: null });
    } finally {
      process.env.SUVEREN_DEVICE_KEYS = 'on';
    }
  });
});

describe('proposal wraps: stored at submission, served to a device by its own wrap', () => {
  it('stores one wrap per active device of each reader; a device reads only its own; cookie and API key get today\'s body', async () => {
    const c = await theCase();
    const second = await addDevice(c.owner);
    const own1 = c.owner.first.record.key_id, own2 = second.dev.record.key_id, appr = c.approver.first.record.key_id;
    const w = { [own1]: wrap(), [own2]: wrap(), [appr]: wrap() };
    const ctx = randomBytes(90).toString('base64url');
    const r = await submit(c, envelope({ device_keys: w, context: ctx }), [c.approver.actor.user.id]);
    expect(r.status, JSON.stringify(r.body)).toBe(201);
    const id = r.body.proposal.id as string;
    expect((await rowOf(id)).content_device_keys).toEqual(w);

    // The submission's own response is today's shape: no device members.
    expect(r.body.proposal.content.device_keys).toBeUndefined();
    expect(r.body.proposal.content.context).toBeUndefined();

    const asFirst = (await (await getAs(id, c.owner.bearer)).json()).proposal.content;
    expect(asFirst.device_keys).toEqual({ [own1]: w[own1] });
    expect(asFirst.context).toBe(ctx);
    const asSecond = (await (await getAs(id, { authorization: `Bearer ${second.token}` })).json()).proposal.content;
    expect(asSecond.device_keys).toEqual({ [own2]: w[own2] });
    const asApprover = (await (await getAs(id, c.approver.bearer)).json()).proposal.content;
    expect(asApprover.device_keys).toEqual({ [appr]: w[appr] });

    for (const headers of [{ 'x-api-key': c.owner.actor.apiKey }, { cookie: `hap-session=${await createSession(c.owner.actor.user.id)}` }] as Array<Record<string, string>>) {
      const content = (await (await getAs(id, headers)).json()).proposal.content;
      expect('device_keys' in content).toBe(false);
      expect('context' in content).toBe(false);
    }
    // A list read by a device session carries the same rule.
    const list = await proposalsRoute.GET(req('/api/proposals?domain=owner', { method: 'GET', headers: c.owner.bearer }));
    expect(list.status).toBe(200);
    for (const p of (await list.json()).proposals.filter((x: { id: string }) => x.id === id)) expect(Object.keys(p.content.device_keys)).toEqual([own1]);
  });

  it('refuses a wrap for a key that is no active device of a reader, and stores nothing', async () => {
    const c = await theCase();
    const own = c.owner.first.record.key_id;
    const strangerKey = c.stranger.first.record.key_id;
    for (const bad of [strangerKey, 'A'.repeat(43)]) {
      const before = (await sql<{ n: string }>`select count(*)::text as n from proposals`.execute(getDb())).rows[0].n;
      const r = await submit(c, envelope({ device_keys: { [own]: wrap(), [bad]: wrap() } }));
      expect(r.status).toBe(400);
      expect(r.body.errors[0].code).toBe('PROPOSAL_APPROVERS_INVALID');
      expect((await sql<{ n: string }>`select count(*)::text as n from proposals`.execute(getDb())).rows[0].n).toBe(before);
    }
  });

  it('refuses a wrap for a removed device', async () => {
    const c = await theCase();
    const second = await addDevice(c.owner);
    const removed = await chainRoute.POST(req('/api/devices/chain', { body: { entry: await removeEntry(c.owner.root, c.owner.tip, c.owner.first, second.dev) }, headers: c.owner.bearer }));
    expect(removed.status, JSON.stringify(await removed.clone().json())).toBe(201);
    const r = await submit(c, envelope({ device_keys: { [c.owner.first.record.key_id]: wrap(), [second.dev.record.key_id]: wrap() } }));
    expect(r.status).toBe(400);
    expect(r.body.errors[0].code).toBe('PROPOSAL_APPROVERS_INVALID');
  });

  it('refuses malformed wraps, and a context that is too large', async () => {
    const c = await theCase();
    const own = c.owner.first.record.key_id;
    const bads: Array<Record<string, unknown>> = [
      { device_keys: { [own]: { ct: 'x' } } },
      { device_keys: { [own]: { ...wrap(), extra: 'plaintext' } } },
      { device_keys: { [own]: { ct: 'not base64url!', enc: 'abc' } } },
      { device_keys: { notAKeyId: wrap() } },
      { device_keys: {} },
      { device_keys: [wrap()] },
    ];
    for (const b of bads) {
      const r = await submit(c, envelope(b));
      expect(r.status, JSON.stringify(b)).toBe(400);
      expect(r.body.errors[0].code).toBe('PROPOSAL_NOT_ENCRYPTED');
    }
    const big = await submit(c, envelope({ device_keys: { [own]: wrap() }, context: 'A'.repeat(64 * 1024 + 1) }));
    expect(big.status).toBe(413);
  });
});

describe('proposal wraps: re-wrap for a device added later', () => {
  async function openProposal(c: Case) {
    const w = { [c.owner.first.record.key_id]: wrap(), [c.approver.first.record.key_id]: wrap() };
    const r = await submit(c, envelope({ device_keys: w }), [c.approver.actor.user.id]);
    expect(r.status, JSON.stringify(r.body)).toBe(201);
    return r.body.proposal.id as string;
  }

  it('a device that holds a wrap adds one for a later device of its own person; the new device then reads it', async () => {
    const c = await theCase();
    const id = await openProposal(c);
    const later = await addDevice(c.owner);
    const laterKey = later.dev.record.key_id;
    const laterHeaders = { authorization: `Bearer ${later.token}` };

    // Before the re-wrap the new device sees the proposal but holds no wrap.
    expect((await (await getAs(id, laterHeaders)).json()).proposal.content.device_keys).toEqual({});

    const w = wrap();
    const res = await postWraps(id, { device_keys: { [laterKey]: w } }, c.owner.bearer);
    expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
    expect(await res.json()).toEqual({ added: [laterKey], existing: [] });
    expect((await (await getAs(id, laterHeaders)).json()).proposal.content.device_keys).toEqual({ [laterKey]: w });

    // A stored wrap is never replaced.
    const again = await postWraps(id, { device_keys: { [laterKey]: wrap() } }, c.owner.bearer);
    expect(again.status).toBe(201);
    expect(await again.json()).toEqual({ added: [], existing: [laterKey] });
    expect((await rowOf(id)).content_device_keys![laterKey]).toEqual(w);
  });

  it('refuses a wrap for another person\'s device, whoever asks', async () => {
    const c = await theCase();
    const id = await openProposal(c);
    const before = (await rowOf(id)).content_device_keys;
    // The owner for the approver's device, the approver for the owner's, anyone for the stranger's.
    for (const [who, key] of [[c.owner, c.approver.first.record.key_id], [c.approver, c.owner.first.record.key_id], [c.owner, c.stranger.first.record.key_id]] as const) {
      const res = await postWraps(id, { device_keys: { [key]: wrap() } }, who.bearer);
      expect(res.status).toBe(409);
      expect(await errCode(res)).toBe('WRAP_NOT_YOURS');
    }
    expect((await rowOf(id)).content_device_keys).toEqual(before);
  });

  it('refuses a device without a wrap of its own, a person who is no reader, an unknown or removed device, and a session that is not a device', async () => {
    const c = await theCase();
    const id = await openProposal(c);
    const later = await addDevice(c.owner);
    const third = await addDevice(c.owner);
    // `later` holds no wrap yet, so it cannot hand the content key on.
    const noWrap = await postWraps(id, { device_keys: { [third.dev.record.key_id]: wrap() } }, { authorization: `Bearer ${later.token}` });
    expect(noWrap.status).toBe(403);
    expect(await errCode(noWrap)).toBe('NOT_A_READER_DEVICE');

    // The stranger is no reader: the proposal does not exist for them.
    expect((await postWraps(id, { device_keys: { [c.stranger.first.record.key_id]: wrap() } }, c.stranger.bearer)).status).toBe(404);

    // A key that is no device at all.
    const unknown = await postWraps(id, { device_keys: { ['B'.repeat(43)]: wrap() } }, c.owner.bearer);
    expect(unknown.status).toBe(409);
    expect(await errCode(unknown)).toBe('DEVICE_KEYS_INVALID');

    // A removed device.
    expect((await chainRoute.POST(req('/api/devices/chain', { body: { entry: await removeEntry(c.owner.root, c.owner.tip, c.owner.first, third.dev) }, headers: c.owner.bearer }))).status).toBe(201);
    const gone = await postWraps(id, { device_keys: { [third.dev.record.key_id]: wrap() } }, c.owner.bearer);
    expect(gone.status).toBe(409);
    expect(await errCode(gone)).toBe('DEVICE_KEYS_INVALID');

    // An API key or cookie never adds a wrap.
    for (const headers of [{ 'x-api-key': c.owner.actor.apiKey }, { cookie: `hap-session=${await createSession(c.owner.actor.user.id)}` }] as Array<Record<string, string>>) {
      const res = await postWraps(id, { device_keys: { [later.dev.record.key_id]: wrap() } }, headers);
      expect(res.status).toBe(401);
      expect(await errCode(res)).toBe('DEVICE_SESSION_REQUIRED');
    }

    // Exactly { device_keys }.
    expect((await postWraps(id, { device_keys: { [later.dev.record.key_id]: wrap() }, context: 'x' }, c.owner.bearer)).status).toBe(400);
  });

  it('a proposal that has no device wraps (filed by a gateway without a chain) is not re-wrapped', async () => {
    const c = await theCase();
    const r = await submit(c, envelope());
    expect(r.status).toBe(201);
    const later = await addDevice(c.owner);
    const res = await postWraps(r.body.proposal.id, { device_keys: { [later.dev.record.key_id]: wrap() } }, c.owner.bearer);
    expect(res.status).toBe(409);
    expect(await errCode(res)).toBe('NO_DEVICE_WRAPS');
  });
});

describe('proposal wraps: the list a re-wrap reads (?readable=me)', () => {
  const listAs = async (headers: Record<string, string>, q = 'readable=me') => {
    const res = await proposalsRoute.GET(req(`/api/proposals?${q}`, { method: 'GET', headers }));
    return { status: res.status, ids: res.status === 200 ? ((await res.json()).proposals as Array<{ id: string }>).map((p) => p.id) : [] };
  };

  it('lists the owner\'s own open proposal that carries no created_by and no pending domain, and the approver\'s; never a stranger\'s', async () => {
    const c = await theCase();
    // review_above_cap with another approver: no created_by (the MCP path sends none), pending_domains empty.
    const w = { [c.owner.first.record.key_id]: wrap(), [c.approver.first.record.key_id]: wrap() };
    const r = await submit(c, envelope({ device_keys: w }), [c.approver.actor.user.id]);
    expect(r.status, JSON.stringify(r.body)).toBe(201);
    const id = r.body.proposal.id as string;

    // None of the four lists the re-wrap read before shows it to the owner: this is the gap.
    for (const q of ['creator=me', 'approver=me', 'domain=owner', `domain=${c.owner.actor.user.id}`]) {
      expect((await listAs(c.owner.bearer, q)).ids, q).not.toContain(id);
    }
    // The new list does, for the owner's device.
    expect((await listAs(c.owner.bearer)).ids).toContain(id);
    // Scoped to the active workspace like every list: this approver is in no team with the owner, so their active
    // workspace is their own Personal one and the owner's proposal is not listed there, although a device of theirs holds
    // a wrap. (A team approver, whose active workspace is the mandate's team, is listed: the stage C e2e test covers it.)
    expect((await listAs(c.approver.bearer)).ids).not.toContain(id);
    // A person whose devices hold no wrap never sees it.
    expect((await listAs(c.stranger.bearer)).ids).not.toContain(id);

    // A device served from this list reads only its own wrap, as from every other list.
    const res = await proposalsRoute.GET(req('/api/proposals?readable=me', { method: 'GET', headers: c.owner.bearer }));
    const p = ((await res.json()).proposals as Array<{ id: string; content: { device_keys?: Record<string, unknown> } }>).find((x) => x.id === id)!;
    expect(Object.keys(p.content.device_keys ?? {})).toEqual([c.owner.first.record.key_id]);

    // A device added later is listed for the person (the list is per person, not per device), so the re-wrap finds it.
    const later = await addDevice(c.owner);
    expect((await listAs({ authorization: `Bearer ${later.token}` })).ids).toContain(id);
  });

  it('drops a proposal once its only wrapped device of the caller is removed, and lists no ended proposal', async () => {
    const c = await theCase();
    const second = await addDevice(c.owner);
    const w = { [second.dev.record.key_id]: wrap(), [c.approver.first.record.key_id]: wrap() };
    const r = await submit(c, envelope({ device_keys: w }), [c.approver.actor.user.id]);
    expect(r.status, JSON.stringify(r.body)).toBe(201);
    const id = r.body.proposal.id as string;
    expect((await listAs(c.owner.bearer)).ids).toContain(id);
    expect((await chainRoute.POST(req('/api/devices/chain', { body: { entry: await removeEntry(c.owner.root, c.owner.tip, c.owner.first, second.dev) }, headers: c.owner.bearer }))).status).toBe(201);
    expect((await listAs(c.owner.bearer)).ids).not.toContain(id);

    // Ended: a proposal is listed while pending or committed, never after.
    const own = { [c.owner.first.record.key_id]: wrap() };
    const r2 = await submit(c, envelope({ device_keys: own }), [c.approver.actor.user.id]);
    expect(r2.status, JSON.stringify(r2.body)).toBe(201);
    const id2 = r2.body.proposal.id as string;
    expect((await listAs(c.owner.bearer)).ids).toContain(id2);
    await sql`update proposals set status = 'committed' where id = ${id2}`.execute(getDb());
    expect((await listAs(c.owner.bearer)).ids).toContain(id2);
    await sql`update proposals set status = 'rejected' where id = ${id2}`.execute(getDb());
    expect((await listAs(c.owner.bearer)).ids).not.toContain(id2);
  });

  it('with the switch off the parameter is unknown, as today', async () => {
    const c = await theCase();
    process.env.SUVEREN_DEVICE_KEYS = '';
    try {
      expect((await listAs({ 'x-api-key': c.owner.actor.apiKey })).status).toBe(400);
    } finally {
      process.env.SUVEREN_DEVICE_KEYS = 'on';
    }
  });
});

describe('proposal wraps: cap and phone', () => {
  const keyId = (i: number) => Buffer.from(String(i).padStart(32, 'x')).toString('base64url');   // 43 chars: a key id by shape

  it('the cap is readers x devices of the wire contract (50 x 5 = 250): 65 shaped wraps get past the shape check, 251 do not', async () => {
    const c = await theCase();
    const many = (n: number) => Object.fromEntries(Array.from({ length: n }, (_, i) => [keyId(i), wrap()]));
    // 65 unknown devices: no longer a size refusal (it was at 64), but still refused as no reader's device.
    const a = await submit(c, envelope({ device_keys: many(65) }));
    expect(a.status).toBe(400);
    expect(a.body.errors[0].code).toBe('PROPOSAL_APPROVERS_INVALID');
    const b = await submit(c, envelope({ device_keys: many(251) }));
    expect(b.status).toBe(400);
    expect(b.body.errors[0].code).toBe('PROPOSAL_NOT_ENCRYPTED');
  });

  it('a phone session may call the re-wrap route, and only the listed proposal routes besides', () => {
    expect(approveAppMayCall('POST', '/api/proposals/abc/wraps')).toBe(true);
    expect(approveAppMayCall('POST', '/api/proposals/abc/approve')).toBe(true);
    expect(approveAppMayCall('POST', '/api/proposals/abc/spend')).toBe(false);
    expect(approveAppMayCall('GET', '/api/proposals/abc/wraps')).toBe(false);
    expect(approveAppMayCall('POST', '/api/mandates/abc/body')).toBe(false);
  });
});
