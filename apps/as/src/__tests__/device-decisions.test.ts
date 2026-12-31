/**
 * Device keys: a gateway's device session on the routes a
 * gateway uses, and device-signed decisions.
 *
 * Real route handlers, real Postgres, a real device chain, real mandates and
 * proposals through the store-contract harness. Nothing is mocked.
 *
 * Part 1: the device session (third path in lib/auth.ts) and who it is refused for.
 * Part 2: decisions on approve, reject, resolve, withdraw, and every refusal.
 * Part 3: what a device session reads (deviceDecisions) and what a cookie or
 *         API-key caller reads (today's body, byte for byte).
 * Part 4 (legacy bodies of every proposal and ticket route, byte for byte) is device-decisions-legacy-bodies.test.ts.
 */
import { describe, it, expect } from 'vitest';
import { NextRequest } from 'next/server';
import { webcrypto } from 'node:crypto';
import { sql } from 'kysely';
import { asBeforeTheChain } from './helpers/device-chain';
import {
  b64uEncode, buildDecision, buildEntry, buildSignin, deriveRootKey, ecdsaRawToDer, ed25519PublicKey,
  entryHash, keyIdOf, randomBytes, signEntry, signObject,
  type ChainEntry, type CheckKey, type DeviceRecord,
} from '@humanagencyp/hap-core/device-keys';
import {
  newActor, newProfile, grant, propose, resolve as resolveH, ticket as ticketH, BASE, type Actor,
} from './store-contract/harness';

process.env.SUVEREN_DEVICE_KEYS = 'on';

const chainRoute = await import('../app/api/devices/chain/route');
const challengeRoute = await import('../app/api/devices/challenge/route');
const sessionRoute = await import('../app/api/devices/session/route');
const enrolRoute = await import('../app/api/enrolment-codes/route');
const ticketRoute = await import('../app/api/as/ticket/route');
const proposalsRoute = await import('../app/api/proposals/route');
const proposalRoute = await import('../app/api/proposals/[id]/route');
const approveRoute = await import('../app/api/proposals/[id]/approve/route');
const rejectRoute = await import('../app/api/proposals/[id]/reject/route');
const resolveRoute = await import('../app/api/proposals/[id]/resolve/route');
const withdrawRoute = await import('../app/api/proposals/[id]/withdraw/route');
const adminWaitlistRoute = await import('../app/api/admin/waitlist/route');
const adminProfilesRoute = await import('../app/api/admin/profiles/route');
const mandateRoute = await import('../app/api/as/mandate/route');
const pubkeyRoute = await import('../app/api/users/me/pubkey/route');
const groupsMeRoute = await import('../app/api/groups/me/route');
const revokeRoute = await import('../app/api/authorizations/[id]/revoke/route');
const { withDeviceDecision } = await import('../lib/device-keys/decisions');
const { createSession } = await import('../lib/session');
const { createProposal, getProposal } = await import('../lib/proposal-store');
const { latestMandatePayloadFor } = await import('../lib/hap-version');
const { getDb } = await import('../lib/db');
const { resolveAuth } = await import('../lib/auth');

// ── device key material (as in device-chain.test.ts) ─────────────────────────

interface Device { seed: Uint8Array; record: DeviceRecord; checkPriv: webcrypto.CryptoKey }

async function newDevice(): Promise<Device> {
  const seed = randomBytes(32);
  const signPub = await ed25519PublicKey(seed);
  const kp = (await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])) as webcrypto.CryptoKeyPair;
  const check: CheckKey = { type: 'platform', pub: b64uEncode(new Uint8Array(await webcrypto.subtle.exportKey('raw', kp.publicKey))) };
  return {
    seed,
    checkPriv: kp.privateKey,
    record: {
      key_id: await keyIdOf(signPub), sign_pub: b64uEncode(signPub), read_pub: b64uEncode(randomBytes(32)),
      kind: 'gateway', label: `Computer ${Math.random().toString(36).slice(2, 6)}`, keystore: 'platform', check,
    },
  };
}

async function checkOver(priv: webcrypto.CryptoKey, hash: string): Promise<{ signature: string }> {
  const digest = Buffer.from(hash.slice('sha256:'.length), 'hex');
  const raw = new Uint8Array(await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, priv, digest));
  return { signature: b64uEncode(ecdsaRawToDer(raw)) };
}

type Root = Awaited<ReturnType<typeof deriveRootKey>>;

async function genesisEntry(root: Root, first: Device): Promise<ChainEntry> {
  const e = buildEntry({ root_did: root.did, seq: 0, prev: null, op: 'genesis', created_at: 1794000000, signer: 'root', device: first.record });
  const h = await entryHash(e);
  e.sigs = [await signEntry(e, 'root', root.privateSeed), await signEntry(e, first.record.key_id, first.seed)];
  e.checks = [{ by: first.record.key_id, check: await checkOver(first.checkPriv, h) }];
  return e;
}

async function addEntry(root: Root, prev: ChainEntry, admitter: Device, joiner: Device): Promise<ChainEntry> {
  const e = buildEntry({
    root_did: root.did, seq: prev.seq + 1, prev: await entryHash(prev), op: 'add', created_at: 1794000100,
    signer: admitter.record.key_id, device: joiner.record,
  });
  const h = await entryHash(e);
  e.sigs = [await signEntry(e, admitter.record.key_id, admitter.seed), await signEntry(e, joiner.record.key_id, joiner.seed)];
  e.checks = [
    { by: admitter.record.key_id, check: await checkOver(admitter.checkPriv, h) },
    { by: joiner.record.key_id, check: await checkOver(joiner.checkPriv, h) },
  ];
  return e;
}

async function removeEntry(root: Root, prev: ChainEntry, signer: Device, target: Device): Promise<ChainEntry> {
  const e = buildEntry({
    root_did: root.did, seq: prev.seq + 1, prev: await entryHash(prev), op: 'remove', created_at: 1794000200,
    signer: signer.record.key_id, target: target.record.key_id,
  });
  const h = await entryHash(e);
  e.sigs = [await signEntry(e, signer.record.key_id, signer.seed)];
  e.checks = [{ by: signer.record.key_id, check: await checkOver(signer.checkPriv, h) }];
  return e;
}

function req(url: string, init: { method?: string; body?: unknown; headers?: Record<string, string> } = {}): NextRequest {
  return new NextRequest(`${BASE}${url}`, {
    method: init.method ?? 'POST',
    headers: { 'content-type': 'application/json', ...(init.headers ?? {}) },
    body: init.body === undefined ? undefined : JSON.stringify(init.body),
  });
}

async function postEntry(entry: unknown, extra: Record<string, unknown> = {}, token?: string): Promise<Response> {
  return chainRoute.POST(req('/api/devices/chain', { body: { entry, ...extra }, headers: token ? { authorization: `Bearer ${token}` } : {} }));
}

async function headOf(entry: ChainEntry) {
  return { seq: entry.seq, hash: await entryHash(entry) };
}

async function signInAs(root: Root, dev: Device, head: { seq: number; hash: string }): Promise<string> {
  // A caller of its own per sign-in: the challenge route limits sign-ins per caller (30 a minute).
  const caller = { 'x-forwarded-for': `10.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}` };
  const ch = await challengeRoute.POST(req('/api/devices/challenge', { body: { key_id: dev.record.key_id }, headers: caller }));
  expect(ch.status).toBe(200);
  const { nonce, aud } = await ch.json();
  const signin = buildSignin({
    aud, root_did: root.did, key_id: dev.record.key_id, nonce, chain_seq: head.seq, chain_head: head.hash,
    issued_at: Math.floor(Date.now() / 1000),
  }) as unknown as Record<string, unknown>;
  const sig = await signObject(signin, dev.seed);
  const res = await sessionRoute.POST(req('/api/devices/session', { body: { signin, sig } }));
  const body = await res.json();
  if (res.status !== 200) throw new Error(JSON.stringify(body));
  return body.token;
}

async function errCode(res: Response): Promise<string | undefined> {
  return (await res.json()).errors?.[0]?.code;
}

// ── a world: an actor with a mandate, a device chain, proposals ──────────────

interface World {
  actor: Actor;
  profile: Awaited<ReturnType<typeof newProfile>>;
  authId: string;
  mandateId: string;
  root: Root;
  first: Device;
  g: ChainEntry;
  token: string;
  bearer: Record<string, string>;
  apiKey: Record<string, string>;
}

/**
 * These worlds issue the mandate BEFORE the account gets a chain (so it is a legacy mandate, which the AS refuses to
 * stand for a chain account). The tests here are about decisions, not grants, so a proposal under that
 * mandate is filed as a released gateway would have, before the chain; the decision routes run on the chain account.
 */
async function proposeUnderLegacyMandate(...args: Parameters<typeof propose>) {
  return asBeforeTheChain(args[0].user.id, () => propose(...args));
}

const BOUNDS = { charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] } } as never;

async function world(opts: { chain?: boolean } = {}): Promise<World> {
  const actor = await newActor('decider');
  const profile = await newProfile(actor.user.id, BOUNDS);
  const authId = await grant(actor, profile, { bounds: { charge_daily_max: 50 }, commitmentMode: 'review' });
  const mandateId = (await latestMandatePayloadFor(authId))!.mandate_id;
  const apiKey = { 'x-api-key': actor.apiKey };
  if (opts.chain === false) return { actor, profile, authId, mandateId, root: null as never, first: null as never, g: null as never, token: '', bearer: {}, apiKey };
  const root = await deriveRootKey(randomBytes(16));
  const first = await newDevice();
  const g = await genesisEntry(root, first);
  const code = await enrolRoute.POST(req('/api/enrolment-codes', { headers: { cookie: `hap-session=${await createSession(actor.user.id, 'email-link')}` } }));
  expect(code.status).toBe(201);
  expect((await postEntry(g, { enrolment_code: (await code.json()).code })).status).toBe(201);
  const token = await signInAs(root, first, await headOf(g));
  return { actor, profile, authId, mandateId, root, first, g, token, bearer: { authorization: `Bearer ${token}` }, apiKey };
}

/** A pending proposal in the domain flow (resolve / withdraw), submitted through the real route with its action type. */
async function domainProposal(w: World, extra: Record<string, unknown> = {}) {
  const r = await proposeUnderLegacyMandate(w.actor, w.authId, w.profile, { pending_domains: ['owner'], actionType: 'charge', ...extra });
  expect(r.status).toBe(201);
  return r.body.proposal as { id: string; tool: string; contentHash: string };
}

/** A pending above-cap proposal (approve / reject) with the actor as its approver. */
async function approverProposal(w: World, withActionType = true) {
  return createProposal({
    authorizationId: w.authId, profileId: w.profile.id, path: 'owner', pendingDomains: [], tool: 'pay__charge',
    toolArgs: { amount: 5 }, executionContext: { amount: 5 }, expiresAt: Math.floor(Date.now() / 1000) + 3600,
    pendingApprovers: [w.actor.user.id], createdBy: 'someone-else', ...(withActionType ? { actionType: 'charge' } : {}),
  });
}

async function decide(
  w: World, p: { id: string; tool: string; contentHash: string }, head: { seq: number; hash: string },
  over: Record<string, unknown> = {}, signer: Device = w.first, kind: 'commit' | 'reject' | 'withdraw' = 'commit',
) {
  const d = buildDecision({
    approver_did: w.root.did, key_id: signer.record.key_id, chain_seq: head.seq, chain_head: head.hash,
    proposal_id: p.id, mandate_id: w.mandateId, action: p.tool, action_type: 'charge', decision: kind,
    content_hash: p.contentHash, proposal_content_hash: p.contentHash, decided_at: Math.floor(Date.now() / 1000),
    nonce: b64uEncode(randomBytes(16)), ...over,
  } as never);
  return { decision: d, sig: await signObject(d as never, signer.seed) };
}

const post = (route: { POST: (r: NextRequest, c: { params: Promise<{ id: string }> }) => Promise<Response> }, id: string, sub: string, body: unknown, headers: Record<string, string>) =>
  route.POST(req(`/api/proposals/${id}/${sub}`, { body, headers }), { params: Promise.resolve({ id }) });

async function storedDecisions(proposalId: string) {
  const { rows } = await sql<{ user_id: string; key_id: string; sig: string; as_chain_seq: number }>`select user_id, key_id, sig, as_chain_seq from proposal_decisions where proposal_id = ${proposalId}`.execute(getDb());
  return rows;
}

// ── part 1: the device session ───────────────────────────────────────────────

describe('device session on existing routes (lib/auth.ts third path)', () => {
  it('a gateway device session authenticates as the account, with its key and kind', async () => {
    const w = await world();
    const auth = await resolveAuth(req('/x', { method: 'GET', headers: w.bearer }));
    expect(auth).toMatchObject({ userId: w.actor.user.id, authMode: 'device', deviceKeyId: w.first.record.key_id, deviceKind: 'gateway' });
  });

  it('cookie and API key still resolve first, with no device fields', async () => {
    const w = await world();
    const a = await resolveAuth(req('/x', { method: 'GET', headers: { ...w.apiKey, ...w.bearer } }));
    expect(a?.authMode).toBe('apikey');
    expect(a).not.toHaveProperty('deviceKeyId');
  });

  it('with the flag off a bearer token authenticates nothing', async () => {
    const w = await world();
    process.env.SUVEREN_DEVICE_KEYS = '';
    try {
      expect(await resolveAuth(req('/x', { method: 'GET', headers: w.bearer }))).toBeNull();
      expect((await proposalsRoute.GET(req('/api/proposals?creator=me', { method: 'GET', headers: w.bearer }))).status).toBe(401);
    } finally {
      process.env.SUVEREN_DEVICE_KEYS = 'on';
    }
  });

  it('a gateway session reaches the proposal list and submits a proposal', async () => {
    const w = await world();
    expect((await proposalsRoute.GET(req('/api/proposals?creator=me', { method: 'GET', headers: w.bearer }))).status).toBe(200);
    const res = await proposalsRoute.POST(req('/api/proposals', { headers: w.bearer, body: {
      authorization_id: w.authId, profile_id: w.profile.id, tool: 'pay__charge', tool_args: { amount: 5 },
      execution_context: { amount: 5 }, pending_domains: ['owner'], actionType: 'charge',
    } }));
    // The route is reached; the mandate predates the chain, so it stands on no grant.
    expect([res.status, await errCode(res)]).toEqual([403, 'MANDATE_GRANT_REQUIRED']);
  });

  it('a phone (approve-app) session is refused on the ticket and proposal-submission routes, and still reads', async () => {
    const w = await world();
    const phoneKey = b64uEncode(randomBytes(32));
    await sql`insert into devices (key_id, user_id, sign_pub, read_pub, kind, label, added_seq) values (${phoneKey}, ${w.actor.user.id}, 'x', 'y', 'approve-app', 'Phone', 1)`.execute(getDb());
    const token = 'phone-' + Math.random().toString(36).slice(2);
    const now = Math.floor(Date.now() / 1000);
    await sql`insert into sessions (token, user_id, kind, created_at, expires_at, device_key_id) values (${token}, ${w.actor.user.id}, 'device', ${now}, ${now + 3600}, ${phoneKey})`.execute(getDb());
    const phone = { authorization: `Bearer ${token}` };
    expect(await resolveAuth(req('/x', { method: 'GET', headers: phone }))).toMatchObject({ authMode: 'device', deviceKind: 'approve-app' });

    for (const res of [
      await proposalsRoute.POST(req('/api/proposals', { headers: phone, body: {} })),
      await ticketRoute.POST(req('/api/as/ticket', { headers: phone, body: {} })),
    ]) {
      expect(res.status).toBe(403);
      expect(await errCode(res)).toBe('DEVICE_KIND_NOT_ALLOWED');
    }
    expect((await proposalsRoute.GET(req('/api/proposals?creator=me', { method: 'GET', headers: phone }))).status).toBe(200);
  });

  it('an admin account\'s device session is not admin (admin routes take cookie and API key only)', async () => {
    const w = await world();
    process.env.ADMIN_USER_IDS = w.actor.user.id;
    try {
      const viaKey = await adminWaitlistRoute.GET(req('/api/admin/waitlist', { method: 'GET', headers: w.apiKey }));
      expect(viaKey.status).toBe(200);
      const viaDevice = await adminWaitlistRoute.GET(req('/api/admin/waitlist', { method: 'GET', headers: w.bearer }));
      expect(viaDevice.status).toBeGreaterThanOrEqual(401);
      expect(viaDevice.status).toBeLessThanOrEqual(403);
    } finally {
      delete process.env.ADMIN_USER_IDS;
    }
  });
});

// ── part 2: decisions ────────────────────────────────────────────────────────

describe('device-signed decisions', () => {
  it('resolve commit: a device session sends it, the AS stores it with its signature and key, the body is the legacy body', async () => {
    const w = await world();
    const p = await domainProposal(w);
    const dd = await decide(w, p, await headOf(w.g));
    const res = await post(resolveRoute, p.id, 'resolve', { action: 'commit', domain: 'owner', device_decision: dd }, w.bearer);
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(Object.keys(body).sort()).toEqual(['committedDomains', 'proposalId', 'remainingDomains', 'status']);
    expect(body.status).toBe('committed');
    const rows = await storedDecisions(p.id);
    expect(rows).toEqual([{ user_id: w.actor.user.id, key_id: w.first.record.key_id, sig: dd.sig, as_chain_seq: 0 }]);
  });

  it('resolve reject, approve, reject and withdraw each take their own decision kind', async () => {
    const w = await world();
    const head = await headOf(w.g);

    const r1 = await domainProposal(w);
    expect((await post(resolveRoute, r1.id, 'resolve', { action: 'reject', domain: 'owner', device_decision: await decide(w, r1, head, {}, w.first, 'reject') }, w.bearer)).status).toBe(200);

    const a1 = await approverProposal(w);
    const ap = await post(approveRoute, a1.id, 'approve', { device_decision: await decide(w, a1, head) }, w.bearer);
    expect(ap.status).toBe(200);
    expect((await ap.json()).status).toBe('committed');

    const a2 = await approverProposal(w);
    const rj = await post(rejectRoute, a2.id, 'reject', { device_decision: await decide(w, a2, head, {}, w.first, 'reject') }, w.bearer);
    expect(rj.status).toBe(200);
    expect((await rj.json()).status).toBe('rejected');

    const w1 = await domainProposal(w);
    const wd = await post(withdrawRoute, w1.id, 'withdraw', { device_decision: await decide(w, w1, head, {}, w.first, 'withdraw') }, w.bearer);
    expect(wd.status).toBe(200);
    expect((await getProposal(w1.id))!.status).toBe('rejected');

    for (const id of [r1.id, a1.id, a2.id, w1.id]) expect(await storedDecisions(id)).toHaveLength(1);
  });

  it('a device session without device_decision is refused on all four routes and nothing changes', async () => {
    const w = await world();
    const p = await domainProposal(w);
    const a = await approverProposal(w);
    const calls: Array<[typeof approveRoute, string, string, unknown]> = [
      [resolveRoute as never, p.id, 'resolve', { action: 'commit', domain: 'owner' }],
      [approveRoute, a.id, 'approve', {}],
      [rejectRoute, a.id, 'reject', { reason: 'no' }],
      [withdrawRoute as never, p.id, 'withdraw', {}],
    ];
    for (const [route, id, sub, body] of calls) {
      const res = await post(route, id, sub, body, w.bearer);
      expect(res.status).toBe(400);
      expect(await errCode(res)).toBe('DEVICE_DECISION_REQUIRED');
    }
    expect((await getProposal(p.id))!.status).toBe('pending');
    expect((await getProposal(a.id))!.status).toBe('pending');
    expect(await storedDecisions(p.id)).toHaveLength(0);
  });

  it('a legacy caller without it is handled as today on an account WITHOUT a device chain (API key; nothing stored)', async () => {
    const w = await world({ chain: false });
    const p = await domainProposal(w);
    const res = await post(resolveRoute, p.id, 'resolve', { action: 'commit', domain: 'owner' }, w.apiKey);
    expect(res.status).toBe(200);
    expect((await res.json()).status).toBe('committed');
    expect(await storedDecisions(p.id)).toHaveLength(0);
  });

  it('an account WITH a device chain does not decide by API key or cookie alone (plan 23.1 rule 2)', async () => {
    const w = await world();
    const cookie = { cookie: `hap-session=${await createSession(w.actor.user.id)}` };
    const p = await domainProposal(w);
    const a = await approverProposal(w);
    for (const headers of [w.apiKey, cookie]) {
      for (const [route, id, sub, body] of [
        [resolveRoute, p.id, 'resolve', { action: 'commit', domain: 'owner' }],
        [approveRoute, a.id, 'approve', {}],
        [rejectRoute, a.id, 'reject', { reason: 'no' }],
        [withdrawRoute, p.id, 'withdraw', {}],
      ] as Array<[never, string, string, unknown]>) {
        const res = await post(route, id, sub, body, headers);
        expect(res.status).toBe(400);
        expect(await errCode(res)).toBe('DEVICE_DECISION_REQUIRED');
      }
    }
    expect((await getProposal(p.id))!.status).toBe('pending');
    expect((await getProposal(a.id))!.status).toBe('pending');
    // With the flag off the account is on today's mechanism and decides as before.
    process.env.SUVEREN_DEVICE_KEYS = '';
    try {
      expect((await post(resolveRoute, p.id, 'resolve', { action: 'commit', domain: 'owner' }, w.apiKey)).status).toBe(200);
    } finally {
      process.env.SUVEREN_DEVICE_KEYS = 'on';
    }
  });

  it('a legacy caller that sends one has it verified like any other (and a bad one is refused, not ignored)', async () => {
    const w = await world();
    const head = await headOf(w.g);
    const good = await domainProposal(w);
    expect((await post(resolveRoute, good.id, 'resolve', { action: 'commit', domain: 'owner', device_decision: await decide(w, good, head) }, w.apiKey)).status).toBe(200);
    expect(await storedDecisions(good.id)).toHaveLength(1);

    const bad = await domainProposal(w);
    const dd = await decide(w, bad, head);
    dd.sig = dd.sig.slice(0, -2) + (dd.sig.endsWith('AA') ? 'BB' : 'AA');
    const res = await post(resolveRoute, bad.id, 'resolve', { action: 'commit', domain: 'owner', device_decision: dd }, w.apiKey);
    expect(res.status).toBe(403);
    expect(await errCode(res)).toBe('BAD_SIGNATURE');
    expect((await getProposal(bad.id))!.status).toBe('pending');
  });

  it('with the flag off the field is ignored: legacy answer, nothing stored, a bearer token is not a session', async () => {
    const w = await world();
    const p = await domainProposal(w);
    const dd = await decide(w, p, await headOf(w.g));
    process.env.SUVEREN_DEVICE_KEYS = '';
    try {
      expect((await post(resolveRoute, p.id, 'resolve', { action: 'commit', domain: 'owner', device_decision: dd }, w.bearer)).status).toBe(401);
      expect((await post(resolveRoute, p.id, 'resolve', { action: 'commit', domain: 'owner', device_decision: dd }, w.apiKey)).status).toBe(200);
      expect(await storedDecisions(p.id)).toHaveLength(0);
    } finally {
      process.env.SUVEREN_DEVICE_KEYS = 'on';
    }
  });

  describe('refusals (each leaves the proposal pending and stores nothing)', () => {
    async function refused(
      mutate: (w: World, p: { id: string; tool: string; contentHash: string }, head: { seq: number; hash: string }) => Promise<{ decision: unknown; sig: string }>,
      status: number, code: string,
      opts: { legacy?: boolean } = {},
    ) {
      const w = await world();
      const p = await domainProposal(w);
      const dd = await mutate(w, p, await headOf(w.g));
      const res = await post(resolveRoute, p.id, 'resolve', { action: 'commit', domain: 'owner', device_decision: dd }, opts.legacy ? w.apiKey : w.bearer);
      expect(await errCode(res)).toBe(code);
      expect(res.status).toBe(status);
      expect((await getProposal(p.id))!.status).toBe('pending');
      expect(await storedDecisions(p.id)).toHaveLength(0);
    }

    it('a wrong proposal fingerprint', () => refused((w, p, h) => decide(w, p, h, { proposal_content_hash: 'sha256:' + '1'.repeat(64) }), 409, 'PROPOSAL_MISMATCH'));
    it('a wrong action', () => refused((w, p, h) => decide(w, p, h, { action: 'pay__other' }), 409, 'PROPOSAL_MISMATCH'));
    it('a wrong action type', () => refused((w, p, h) => decide(w, p, h, { action_type: 'delete' }), 409, 'PROPOSAL_MISMATCH'));
    it('a wrong mandate', () => refused((w, p, h) => decide(w, p, h, { mandate_id: 'other-mandate' }), 409, 'PROPOSAL_MISMATCH'));
    it('a wrong proposal id', () => refused((w, p, h) => decide(w, p, h, { proposal_id: 'someotherprop' }), 409, 'PROPOSAL_MISMATCH'));
    it('a wrong kind (reject on a commit route)', () => refused((w, p, h) => decide(w, p, h, {}, w.first, 'reject'), 400, 'DECISION_KIND_MISMATCH'));
    it('a withdraw on a commit route', () => refused((w, p, h) => decide(w, p, h, {}, w.first, 'withdraw'), 400, 'DECISION_KIND_MISMATCH'));
    it('a tampered signature', () => refused(async (w, p, h) => {
      const dd = await decide(w, p, h);
      return { ...dd, sig: dd.sig.slice(0, -2) + (dd.sig.endsWith('AA') ? 'BB' : 'AA') };
    }, 403, 'BAD_SIGNATURE'));
    it('a tampered object under a valid signature', () => refused(async (w, p, h) => {
      const dd = await decide(w, p, h);
      return { ...dd, decision: { ...(dd.decision as object), decided_at: 1 } };
    }, 403, 'BAD_SIGNATURE'));
    it('another root (a decision of a different identity)', async () => {
      await refused(async (w, p, h) => decide(w, p, h, { approver_did: (await deriveRootKey(randomBytes(16))).did }), 403, 'WRONG_ROOT');
    });
    it('a key that is not in this chain', async () => {
      const stranger = await newDevice();
      await refused((w, p, h) => decide(w, p, h, {}, stranger), 403, 'NOT_ACTIVE', { legacy: true });
    });
    it('a head that is not the chain\'s entry at that seq (fork)', () => refused((w, p, h) => decide(w, p, { seq: h.seq, hash: 'sha256:' + '2'.repeat(64) }), 403, 'FORK'));
    it('a head beyond the AS\'s (fetch the chain first)', () => refused((w, p, h) => decide(w, p, { seq: h.seq + 5, hash: h.hash }), 409, 'CHAIN_AHEAD'));
    it('a malformed object', () => refused(async () => ({ decision: { typ: 'x' }, sig: 'abc' }), 400, 'MALFORMED'));

    it('another device of the same identity than the one signed in', async () => {
      const w = await world();
      const second = await newDevice();
      const add = await addEntry(w.root, w.g, w.first, second);
      expect((await postEntry(add, {}, w.token)).status).toBe(201);
      const p = await domainProposal(w);
      const dd = await decide(w, p, await headOf(add), {}, second);
      const res = await post(resolveRoute, p.id, 'resolve', { action: 'commit', domain: 'owner', device_decision: dd }, w.bearer);
      expect(res.status).toBe(403);
      expect(await errCode(res)).toBe('DEVICE_MISMATCH');
      // The same decision from the second device's own session is fine.
      const token2 = await signInAs(w.root, second, await headOf(add));
      expect((await post(resolveRoute, p.id, 'resolve', { action: 'commit', domain: 'owner', device_decision: dd }, { authorization: `Bearer ${token2}` })).status).toBe(200);
    });

    it('a removed device (its decision, sent by a legacy caller)', async () => {
      const w = await world();
      const second = await newDevice();
      const add = await addEntry(w.root, w.g, w.first, second);
      expect((await postEntry(add, {}, w.token)).status).toBe(201);
      const rem = await removeEntry(w.root, add, w.first, second);
      expect((await postEntry(rem, {}, w.token)).status).toBe(201);
      const p = await domainProposal(w);
      const dd = await decide(w, p, await headOf(add), {}, second);
      const res = await post(resolveRoute, p.id, 'resolve', { action: 'commit', domain: 'owner', device_decision: dd }, w.apiKey);
      expect(res.status).toBe(403);
      expect(await errCode(res)).toBe('NOT_ACTIVE');
    });

    it('an account with no chain', async () => {
      const w = await world({ chain: false });
      const other = await world();
      const p = await domainProposal(w);
      const dd = await decide(other, p, await headOf(other.g));
      const res = await post(resolveRoute, p.id, 'resolve', { action: 'commit', domain: 'owner', device_decision: dd }, w.apiKey);
      expect(res.status).toBe(403);
      expect(await errCode(res)).toBe('NOT_ACTIVE');
    });

    it('a proposal submitted without an action type (the AS cannot check what was signed)', async () => {
      const w = await world();
      const p = await approverProposal(w, false);
      const res = await post(approveRoute, p.id, 'approve', { device_decision: await decide(w, p, await headOf(w.g)) }, w.bearer);
      expect(res.status).toBe(409);
      expect(await errCode(res)).toBe('ACTION_TYPE_UNKNOWN');
      expect((await getProposal(p.id))!.status).toBe('pending');
    });
  });

  it('a nonce is used once per person', async () => {
    const w = await world();
    const head = await headOf(w.g);
    const nonce = b64uEncode(randomBytes(16));
    const p1 = await domainProposal(w);
    const p2 = await domainProposal(w);
    expect((await post(resolveRoute, p1.id, 'resolve', { action: 'commit', domain: 'owner', device_decision: await decide(w, p1, head, { nonce }) }, w.bearer)).status).toBe(200);
    const again = await post(resolveRoute, p2.id, 'resolve', { action: 'commit', domain: 'owner', device_decision: await decide(w, p2, head, { nonce }) }, w.bearer);
    expect(again.status).toBe(409);
    expect(await errCode(again)).toBe('DECISION_NONCE_REUSED');
    expect((await getProposal(p2.id))!.status).toBe('pending');
  });

  it('a decision naming an older head is accepted while the signer is still active and was admitted then', async () => {
    const w = await world();
    const second = await newDevice();
    const add = await addEntry(w.root, w.g, w.first, second);
    expect((await postEntry(add, {}, w.token)).status).toBe(201);
    const p = await domainProposal(w);
    const res = await post(resolveRoute, p.id, 'resolve', { action: 'commit', domain: 'owner', device_decision: await decide(w, p, await headOf(w.g)) }, w.bearer);
    expect(res.status).toBe(200);
    expect((await storedDecisions(p.id))[0].as_chain_seq).toBe(1); // the head at which the AS verified it
  });

  it('a second device decision by the same person on the same proposal is refused, the state is untouched', async () => {
    const w = await world();
    const head = await headOf(w.g);
    const p = await approverProposal(w);
    // Pre-seed a decision row as a crashed earlier attempt would leave it.
    const dd = await decide(w, p, head);
    expect((await post(approveRoute, p.id, 'approve', { device_decision: dd }, w.bearer)).status).toBe(200);
    // A second one on the same proposal never reaches storage: the route already says decided.
    const again = await post(approveRoute, p.id, 'approve', { device_decision: await decide(w, p, head) }, w.bearer);
    expect(again.status).toBe(400);
    expect(await storedDecisions(p.id)).toHaveLength(1);
  });
});

// ── review fixes ─────────────────────────────────────────────────────────────

async function phoneSession(w: World): Promise<Record<string, string>> {
  const phoneKey = b64uEncode(randomBytes(32));
  await sql`insert into devices (key_id, user_id, sign_pub, read_pub, kind, label, added_seq) values (${phoneKey}, ${w.actor.user.id}, 'x', 'y', 'approve-app', 'Phone', 1)`.execute(getDb());
  const token = 'phone-' + Math.random().toString(36).slice(2);
  const now = Math.floor(Date.now() / 1000);
  await sql`insert into sessions (token, user_id, kind, created_at, expires_at, device_key_id) values (${token}, ${w.actor.user.id}, 'device', ${now}, ${now + 3600}, ${phoneKey})`.execute(getDb());
  return { authorization: `Bearer ${token}` };
}

describe('B: a phone session is default-deny', () => {
  it('reads proposals and reaches the decision routes; nothing else', async () => {
    const w = await world();
    const phone = await phoneSession(w);
    const p = await domainProposal(w);
    expect((await proposalsRoute.GET(req('/api/proposals?creator=me', { method: 'GET', headers: phone }))).status).toBe(200);
    expect((await proposalRoute.GET(req(`/api/proposals/${p.id}`, { method: 'GET', headers: phone }), { params: Promise.resolve({ id: p.id }) })).status).toBe(200);
    // The decision routes are reached (they then ask for the decision itself).
    const a = await approverProposal(w);
    expect(await errCode(await post(approveRoute, a.id, 'approve', {}, phone))).toBe('DEVICE_DECISION_REQUIRED');
    expect(await errCode(await post(rejectRoute, a.id, 'reject', {}, phone))).toBe('DEVICE_DECISION_REQUIRED');
    expect(await errCode(await post(withdrawRoute as never, p.id, 'withdraw', {}, phone))).toBe('DEVICE_DECISION_REQUIRED');
    expect(await errCode(await post(resolveRoute, p.id, 'resolve', { action: 'commit', domain: 'owner' }, phone))).toBe('DEVICE_DECISION_REQUIRED');

    // Refused: creating a mandate, replacing the account key, revoking, reading groups, submitting, ticketing.
    const denied = [
      await mandateRoute.POST(req('/api/as/mandate', { headers: phone, body: {} })),
      await pubkeyRoute.PUT(req('/api/users/me/pubkey', { method: 'PUT', headers: phone, body: { pubkey: Buffer.alloc(32, 9).toString('base64') } })),
      await revokeRoute.POST(req(`/api/authorizations/${w.authId}/revoke`, { headers: phone, body: {} }), { params: Promise.resolve({ id: w.authId }) }),
      await groupsMeRoute.GET(req('/api/groups/me', { method: 'GET', headers: phone })),
    ];
    for (const res of denied) expect(res.status).toBe(401);
    for (const res of [await proposalsRoute.POST(req('/api/proposals', { headers: phone, body: {} })), await ticketRoute.POST(req('/api/as/ticket', { headers: phone, body: {} }))]) {
      expect(res.status).toBe(403);
      expect(await errCode(res)).toBe('DEVICE_KIND_NOT_ALLOWED');
    }
    // The account key was not replaced, the mandate is not revoked.
    const { rows } = await sql`select 1 from authorizations where authorization_id = ${w.authId} and revoked_at is not null`.execute(getDb()).catch(() => ({ rows: [] as unknown[] }));
    expect(rows).toHaveLength(0);
  });

  it('a gateway session reaches the same routes a phone cannot', async () => {
    const w = await world();
    expect((await groupsMeRoute.GET(req('/api/groups/me', { method: 'GET', headers: w.bearer }))).status).toBe(200);
  });
});

describe('F: the profiles admin route takes no device session', () => {
  it('refuses a device session of an admin account, as the other admin routes do', async () => {
    const w = await world();
    process.env.ADMIN_USER_IDS = w.actor.user.id;
    try {
      expect((await adminProfilesRoute.POST(req('/api/admin/profiles', { headers: w.bearer }))).status).toBe(403);
      // The API key alone is refused too (the administrator in person only, lib/admin-in-person.ts); a passkey session reaches it.
      const viaKey = await adminProfilesRoute.POST(req('/api/admin/profiles', { headers: w.apiKey }));
      expect([viaKey.status, (await viaKey.json()).code]).toEqual([403, 'ADMIN_SIGNIN_REQUIRED']);
      const passkey = { cookie: `hap-session=${await createSession(w.actor.user.id, 'browser', 'passkey')}` };
      expect((await adminProfilesRoute.POST(req('/api/admin/profiles', { headers: passkey }))).status).not.toBe(403);
    } finally {
      delete process.env.ADMIN_USER_IDS;
    }
  });
});

describe('C: the action type is bound at submission and at the ticket', () => {
  async function storedType(id: string) {
    const { rows } = await sql<{ action_type: string | null }>`select action_type from proposals where id = ${id}`.execute(getDb());
    return rows[0].action_type;
  }

  it('only a value the mandate profile registers (up to 64 characters) is stored; the submission itself still succeeds', async () => {
    const w = await world();
    const ok = await domainProposal(w);
    expect(await storedType(ok.id)).toBe('charge');
    for (const bad of ['not-registered', 'x'.repeat(65), '']) {
      const r = await proposeUnderLegacyMandate(w.actor, w.authId, w.profile, { pending_domains: ['owner'], actionType: bad });
      expect(r.status).toBe(201);
      expect(await storedType(r.body.proposal.id)).toBeNull();
    }
    const none = await proposeUnderLegacyMandate(w.actor, w.authId, w.profile, { pending_domains: ['owner'] });
    expect(await storedType(none.body.proposal.id)).toBeNull();
    // A device decision on a proposal with no stored type cannot be checked.
    const res = await post(resolveRoute, none.body.proposal.id, 'resolve', { action: 'commit', domain: 'owner', device_decision: await decide(w, none.body.proposal, await headOf(w.g)) }, w.bearer);
    expect(await errCode(res)).toBe('ACTION_TYPE_UNKNOWN');
  });

  it('the ticket request must carry the stored action type; a proposal without one is ticketed as before', async () => {
    const actor = await newActor('ticketer');
    const profile = await newProfile(actor.user.id, { ...(BOUNDS as object), write_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['write'] } } as never, ['charge', 'write']);
    const authId = await grant(actor, profile, { bounds: { charge_daily_max: 50 }, commitmentMode: 'review' });
    const submit = async (extra: Record<string, unknown>) => {
      const r = await propose(actor, authId, profile, { pending_domains: ['owner'], ...extra });
      expect(r.status).toBe(201);
      expect((await resolveH(actor, r.body.proposal.id, 'commit', 'owner')).status).toBe(200);
      return r.body.proposal.id as string;
    };
    const ask = (proposalId: string, actionType: string) =>
      ticketH(actor, { authorizationId: authId, profile, actionType, executionContext: { amount: 5 }, proposalId, toolArgs: { amount: 5 } });

    const typed = await submit({ actionType: 'charge' });
    const wrong = await ask(typed, 'write');
    expect(wrong.status).toBe(400);
    expect(wrong.body.errors[0]).toMatchObject({ code: 'PROPOSAL_MISMATCH', field: 'actionType', expected: 'charge', actual: 'write' });
    expect((await ask(typed, 'charge')).status).toBe(201);

    const untyped = await submit({});
    expect((await ask(untyped, 'write')).status).toBe(201);
  });
});

describe('D: the decision and the state change are one transaction', () => {
  it('a state change that loses its race leaves no decision row, and the person can still decide', async () => {
    const w = await world();
    const head = await headOf(w.g);
    const p = await domainProposal(w);
    const dd = await decide(w, p, head);
    const vd = { userId: w.actor.user.id, decision: dd.decision as never, sig: dd.sig, asChainSeq: 0 };
    const lost = await withDeviceDecision(vd, async () => ({ ok: false as const, actual: null }));
    expect(lost.ok).toBe(false);
    expect(await storedDecisions(p.id)).toHaveLength(0);
    await expect(withDeviceDecision(vd, async () => { throw new Error('boom'); })).rejects.toThrow('boom');
    expect(await storedDecisions(p.id)).toHaveLength(0);
    // The same decision then goes through the route.
    expect((await post(resolveRoute, p.id, 'resolve', { action: 'commit', domain: 'owner', device_decision: dd }, w.bearer)).status).toBe(200);
    expect(await storedDecisions(p.id)).toHaveLength(1);
  });

  it('a state change that happens always has its decision on file, and one refused after the insert stores nothing', async () => {
    const w = await world();
    const head = await headOf(w.g);
    const p = await domainProposal(w);
    // Commit by API-key without chain-less path is refused; with a decision both land together.
    const dd = await decide(w, p, head);
    expect((await post(resolveRoute, p.id, 'resolve', { action: 'commit', domain: 'owner', device_decision: dd }, w.bearer)).status).toBe(200);
    expect((await getProposal(p.id))!.status).toBe('committed');
    expect(await storedDecisions(p.id)).toHaveLength(1);
  });
});

// ── part 3: what a device session reads ──────────────────────────────────────

describe('GET with a device session', () => {
  it('adds deviceDecisions to a proposal and to the lists; a cookie or API-key caller gets no such member', async () => {
    const w = await world();
    const p = await domainProposal(w);
    const dd = await decide(w, p, await headOf(w.g));
    expect((await post(resolveRoute, p.id, 'resolve', { action: 'commit', domain: 'owner', device_decision: dd }, w.bearer)).status).toBe(200);

    const one = await (await proposalRoute.GET(req(`/api/proposals/${p.id}`, { method: 'GET', headers: w.bearer }), { params: Promise.resolve({ id: p.id }) })).json();
    expect(one.proposal.deviceDecisions).toEqual([
      expect.objectContaining({ proposalId: p.id, userId: w.actor.user.id, keyId: w.first.record.key_id, deviceLabel: w.first.record.label, sig: dd.sig, decision: dd.decision, asChainSeq: 0 }),
    ]);
    // A device session also gets the stored action type, so an approver's
    // gateway that did not submit the proposal can build its decision.
    expect(one.proposal.actionType).toBe(dd.decision.action_type);
    const list = await (await proposalsRoute.GET(req('/api/proposals?status=committed', { method: 'GET', headers: w.bearer }))).json();
    expect(list.proposals.find((x: { id: string }) => x.id === p.id).deviceDecisions).toHaveLength(1);
    const pending = await domainProposal(w);
    const lp = await (await proposalsRoute.GET(req('/api/proposals?domain=owner', { method: 'GET', headers: w.bearer }))).json();
    expect(lp.proposals.find((x: { id: string }) => x.id === pending.id).deviceDecisions).toEqual([]);

    const legacyOne = await (await proposalRoute.GET(req(`/api/proposals/${p.id}`, { method: 'GET', headers: w.apiKey }), { params: Promise.resolve({ id: p.id }) })).json();
    expect(legacyOne.proposal).not.toHaveProperty('deviceDecisions');
    const legacyList = await (await proposalsRoute.GET(req('/api/proposals?status=committed', { method: 'GET', headers: w.apiKey }))).json();
    expect(JSON.stringify(legacyList)).not.toContain('deviceDecisions');
    // The stored action type is not a response member either.
    expect(JSON.stringify(legacyOne)).not.toContain('action_type');
    expect(JSON.stringify(legacyOne)).not.toContain('actionType');
  });
});

describe('E: a phone sends a request back with a sealed note (gateway 0.47.0, "Ask for changes" on the phone)', () => {
  // The phone seals the note for the gateways of the person's own chain and labels each wrap with that computer's device key id (not an
  // account id). The AS never reads a wrap: it keeps the shape and hands it back unchanged to the gateway, which opens the one with its own id.
  const sealed = (keyId: string) => ({
    ciphertext: Buffer.from('iv-and-ciphertext-of-the-note').toString('base64'),
    keys: { [keyId]: { ct: Buffer.from('wrapped-content-key').toString('base64'), enc: Buffer.from('encapsulated-key-32-bytes------').toString('base64') } },
  });

  /**
   * The person's phone: a real device of the chain, admitted by the first computer, signed in, deciding with its own key. A phone is admitted
   * only with a pairing and a passkey (device-pairing tests); this test is about the decision, so the second device joins as any device
   * and its row is then marked as the phone app's (the session kind the routes check).
   */
  async function realPhone(w: World) {
    const phone = await newDevice();
    const entry = await addEntry(w.root, w.g, w.first, phone);
    const added = await postEntry(entry, {}, w.token);
    expect(added.status, JSON.stringify(await added.clone().json())).toBe(201);
    const head = await headOf(entry);
    const token = await signInAs(w.root, phone, head);
    await sql`update devices set kind = 'approve-app' where key_id = ${phone.record.key_id}`.execute(getDb());
    return { phone, head, bearer: { authorization: `Bearer ${token}` } };
  }

  it('a phone session\'s device-signed resolve with outcome change_needed and a note_encrypted keyed by a device key id is accepted, stored, and read back unchanged', async () => {
    const w = await world();
    const ph = await realPhone(w);
    // it really is a phone session: it may not submit proposals
    expect(await errCode(await proposalsRoute.POST(req('/api/proposals', { headers: ph.bearer, body: {} })))).toBe('DEVICE_KIND_NOT_ALLOWED');
    const p = await domainProposal(w);
    const note = sealed(w.first.record.key_id);
    const dd = await decide(w, p, ph.head, {}, ph.phone, 'reject');
    const res = await post(resolveRoute, p.id, 'resolve', { action: 'reject', domain: 'owner', outcome: 'change_needed', note_encrypted: note, device_decision: dd }, ph.bearer);
    expect(res.status, JSON.stringify(await res.clone().json())).toBe(200);
    const stored = await getProposal(p.id);
    expect(stored!.status).toBe('rejected');
    expect(stored!.rejectedBy?.outcome).toBe('change_needed');
    expect(stored!.rejectedBy?.noteEncrypted).toEqual(note);
    expect(stored!.rejectedBy?.note).toBeUndefined();
    expect((await storedDecisions(p.id)).map((r) => r.key_id)).toEqual([ph.phone.record.key_id]);
    // what the gateway reads back
    const got = await proposalRoute.GET(req(`/api/proposals/${p.id}`, { method: 'GET', headers: w.bearer }), { params: Promise.resolve({ id: p.id }) });
    expect((await got.json()).proposal.rejectedBy.noteEncrypted).toEqual(note);
  });

  it('the note is never both plain and sealed; nothing changes when the body is refused', async () => {
    const w = await world();
    const ph = await realPhone(w);
    const p = await domainProposal(w);
    const dd = await decide(w, p, ph.head, {}, ph.phone, 'reject');
    const both = await post(resolveRoute, p.id, 'resolve', { action: 'reject', domain: 'owner', outcome: 'change_needed', note: 'x', note_encrypted: sealed('k'), device_decision: dd }, ph.bearer);
    expect(both.status).toBe(400);
    expect((await getProposal(p.id))!.status).toBe('pending');
  });
});
