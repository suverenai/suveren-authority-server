/**
 * Approval from any own device, AS side (design 20.21.6, step 6): committed lookup, decisions,
 * spend / release. Real handlers, real Postgres, real chain; nothing mocked.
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
  newActor, newProfile, grant, propose, BASE, type Actor,
} from './store-contract/harness';

process.env.SUVEREN_DEVICE_KEYS = 'on';

const chainRoute = await import('../app/api/devices/chain/route');
const challengeRoute = await import('../app/api/devices/challenge/route');
const sessionRoute = await import('../app/api/devices/session/route');
const enrolRoute = await import('../app/api/enrolment-codes/route');
const resolveRoute = await import('../app/api/proposals/[id]/resolve/route');
const { createSession } = await import('../lib/session');
const { latestMandatePayloadFor } = await import('../lib/hap-version');
const { getDb } = await import('../lib/db');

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
 * These worlds issue the mandate BEFORE the account gets a chain (so it is a legacy mandate, which step 13 refuses to
 * stand for a chain account: plan 4.4). The tests here are about decisions, not grants, so a proposal under that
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

const post = (route: { POST: (r: NextRequest, c: { params: { id: string } }) => Promise<Response> }, id: string, sub: string, body: unknown, headers: Record<string, string>) =>
  route.POST(req(`/api/proposals/${id}/${sub}`, { body, headers }), { params: { id } });



const committedRoute = await import('../app/api/proposals/committed/route');
const decisionsRoute = await import('../app/api/proposals/[id]/decisions/route');
const spendRoute = await import('../app/api/proposals/[id]/spend/route');
const releaseRoute = await import('../app/api/proposals/[id]/release/route');

const call = (route: { POST: (r: NextRequest, c: { params: Promise<{ id: string }> }) => Promise<Response> }, id: string, sub: string, body: unknown, headers: Record<string, string>) =>
  route.POST(req(`/api/proposals/${id}/${sub}`, { body, headers }), { params: Promise.resolve({ id }) });
const mid = () => 'mandate_' + Math.random().toString(36).slice(2, 12);
const spend = (id: string, w: World, body: unknown = { mandate_id: mid() }) => call(spendRoute, id, 'spend', body, w.bearer);
const release = (id: string, w: World) => call(releaseRoute, id, 'release', {}, w.bearer);

/** A committed proposal with the person's device-signed commit decision stored. */
async function committed(w: World) {
  const p = await domainProposal(w);
  const dd = await decide(w, p, await headOf(w.g));
  const res = await post(resolveRoute, p.id, 'resolve', { action: 'commit', domain: 'owner', device_decision: dd }, w.bearer);
  expect(res.status).toBe(200);
  return { p, dd };
}

async function issue(w: World, mandateId: string, version = 1) {
  await sql`insert into mandate_issuances (mandate_id, mandate_version, user_id, authorization_id, issued_at) values (${mandateId}, ${version}, ${w.actor.user.id}, ${w.authId}, ${Math.floor(Date.now() / 1000)})`.execute(getDb());
}

describe('approval from any own device: flag off', () => {
  it('every new route answers 404', async () => {
    process.env.SUVEREN_DEVICE_KEYS = '';
    try {
      const h = { authorization: 'Bearer x' };
      expect((await committedRoute.GET(req('/api/proposals/committed?content_hash=x', { method: 'GET', headers: h }))).status).toBe(404);
      expect((await decisionsRoute.GET(req('/api/proposals/p/decisions', { method: 'GET', headers: h }), { params: Promise.resolve({ id: 'p' }) })).status).toBe(404);
      for (const [route, sub] of [[spendRoute, 'spend'], [releaseRoute, 'release']] as const) {
        expect((await route.POST(req(`/api/proposals/p/${sub}`, { body: {}, headers: h }), { params: Promise.resolve({ id: 'p' }) })).status).toBe(404);
      }
    } finally {
      process.env.SUVEREN_DEVICE_KEYS = 'on';
    }
  });
});

describe('approval from any own device: reads', () => {
  it('committed returns the stored decision as stored, and the spend state', async () => {
    const w = await world();
    const { p, dd } = await committed(w);
    const res = await committedRoute.GET(req(`/api/proposals/committed?content_hash=${p.contentHash}&tool=${encodeURIComponent(p.tool)}`, { method: 'GET', headers: w.bearer }));
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.proposals).toHaveLength(1);
    expect(body.proposals[0].proposal.id).toBe(p.id);
    expect(body.proposals[0].decision).toMatchObject({ key_id: w.first.record.key_id, sig: dd.sig, decision: dd.decision });
    expect(body.proposals[0].spend).toEqual({ state: 'free' });
  });

  it('committed shows nothing of another person, and a pending proposal is not listed', async () => {
    const w = await world();
    const other = await world();
    const { p } = await committed(w);
    const pending = await domainProposal(w);
    const mine = await (await committedRoute.GET(req(`/api/proposals/committed?content_hash=${pending.contentHash}`, { method: 'GET', headers: w.bearer }))).json();
    expect(mine.proposals.map((x: { proposal: { id: string } }) => x.proposal.id)).not.toContain(pending.id);
    const theirs = await (await committedRoute.GET(req(`/api/proposals/committed?content_hash=${p.contentHash}`, { method: 'GET', headers: other.bearer }))).json();
    expect(theirs.proposals).toEqual([]);
  });

  it('committed needs a gateway device session and a well-formed hash', async () => {
    const w = await world();
    expect((await committedRoute.GET(req('/api/proposals/committed?content_hash=sha256:ab', { method: 'GET', headers: w.bearer }))).status).toBe(400);
    expect((await committedRoute.GET(req(`/api/proposals/committed?content_hash=sha256:${'a'.repeat(64)}`, { method: 'GET', headers: w.apiKey }))).status).toBe(401);
  });

  it('decisions: the owner reads them as stored; a stranger is refused; an API key is refused', async () => {
    const w = await world();
    const other = await world();
    const { p, dd } = await committed(w);
    const ok = await decisionsRoute.GET(req(`/api/proposals/${p.id}/decisions`, { method: 'GET', headers: w.bearer }), { params: Promise.resolve({ id: p.id }) });
    expect(ok.status).toBe(200);
    const body = await ok.json();
    expect(body.decisions).toHaveLength(1);
    expect(body.decisions[0]).toMatchObject({ user_id: w.actor.user.id, key_id: w.first.record.key_id, sig: dd.sig, decision: dd.decision });
    const no = await decisionsRoute.GET(req(`/api/proposals/${p.id}/decisions`, { method: 'GET', headers: other.bearer }), { params: Promise.resolve({ id: p.id }) });
    expect(no.status).toBe(403);
    const key = await decisionsRoute.GET(req(`/api/proposals/${p.id}/decisions`, { method: 'GET', headers: w.apiKey }), { params: Promise.resolve({ id: p.id }) });
    expect(key.status).toBe(401);
  });
});

describe('approval from any own device: spend and release', () => {
  it('spend once, the second spend is refused', async () => {
    const w = await world();
    const { p } = await committed(w);
    const a = await spend(p.id, w);
    expect(a.status).toBe(200);
    expect(await a.json()).toMatchObject({ claimed: true, proposal_id: p.id });
    const b = await spend(p.id, w);
    expect([b.status, await errCode(b)]).toEqual([409, 'SPEND_CLAIMED']);
  });

  it('release before issue frees it for a new claim', async () => {
    const w = await world();
    const { p } = await committed(w);
    const M = mid();
    expect((await spend(p.id, w, { mandate_id: M })).status).toBe(200);
    expect((await release(p.id, w)).status).toBe(200);
    expect((await spend(p.id, w, { mandate_id: M })).status).toBe(200);
  });

  it('no release after the mandate was issued, nor after done; done is final and never twice', async () => {
    const w = await world();
    const { p } = await committed(w);
    const M = mid();
    expect((await spend(p.id, w, { mandate_id: M })).status).toBe(200);
    // done before the AS issued it is refused
    expect(await errCode(await spend(p.id, w, { phase: 'done', mandate_id: M }))).toBe('MANDATE_NOT_ISSUED');
    await issue(w, M);
    const rel = await release(p.id, w);
    expect([rel.status, await errCode(rel)]).toEqual([409, 'SPEND_DONE']);
    expect((await spend(p.id, w, { phase: 'done', mandate_id: M })).status).toBe(200);
    const rel2 = await release(p.id, w);
    expect([rel2.status, await errCode(rel2)]).toEqual([409, 'SPEND_DONE']);
    const again = await spend(p.id, w);
    expect([again.status, await errCode(again)]).toEqual([409, 'SPEND_DONE']);
  });

  it('a lapsed claim can be taken over, unless its mandate was issued', async () => {
    const w = await world();
    const { p } = await committed(w);
    const M = mid();
    expect((await spend(p.id, w, { mandate_id: M })).status).toBe(200);
    await sql`update approval_spends set claimed_at = claimed_at - 700 where proposal_id = ${p.id}`.execute(getDb());
    await issue(w, M);
    expect(await errCode(await spend(p.id, w))).toBe('SPEND_DONE');

    const { p: q } = await committed(w);
    expect((await spend(q.id, w)).status).toBe(200);
    await sql`update approval_spends set claimed_at = claimed_at - 700 where proposal_id = ${q.id}`.execute(getDb());
    expect((await spend(q.id, w)).status).toBe(200);
  });

  it('another user is refused (404, as for an unknown proposal), for spend and release', async () => {
    const w = await world();
    const other = await world();
    const { p } = await committed(w);
    expect((await spend(p.id, other)).status).toBe(404);
    expect((await release(p.id, other)).status).toBe(404);
    expect((await spend(p.id, w)).status).toBe(200);
  });

  it('a computer that does not hold the claim cannot release or finish it', async () => {
    const w = await world();
    const { p } = await committed(w);
    expect(await errCode(await release(p.id, w))).toBe('SPEND_NOT_HELD');
    expect((await spend(p.id, w)).status).toBe(200);
    await sql`update approval_spends set key_id = 'someone-else' where proposal_id = ${p.id}`.execute(getDb());
    expect(await errCode(await release(p.id, w))).toBe('SPEND_NOT_HELD');
  });

  it('a proposal that is not committed is refused', async () => {
    const w = await world();
    const pending = await domainProposal(w);
    const r = await spend(pending.id, w);
    expect([r.status, await errCode(r)]).toEqual([409, 'PROPOSAL_NOT_COMMITTED']);
  });

  it('an API key cannot spend', async () => {
    const w = await world();
    const { p } = await committed(w);
    expect((await call(spendRoute, p.id, 'spend', {}, w.apiKey)).status).toBe(401);
  });

  it('two spends at once: exactly one wins', async () => {
    const w = await world();
    const { p } = await committed(w);
    const rs = await Promise.all(Array.from({ length: 6 }, () => spend(p.id, w)));
    const codes = await Promise.all(rs.map(async (r) => (r.status === 200 ? 'ok' : await errCode(r))));
    expect(codes.filter((c) => c === 'ok')).toHaveLength(1);
    expect(codes.filter((c) => c === 'SPEND_CLAIMED')).toHaveLength(5);
  });
});

describe('approval from any own device: review fixes', () => {
  it('claim without mandate_id is 400', async () => {
    const w = await world();
    const { p } = await committed(w);
    expect((await spend(p.id, w, {})).status).toBe(400);
  });

  it('done must name the mandate named at claim', async () => {
    const w = await world();
    const { p } = await committed(w);
    const A = mid(); const B = mid();
    expect((await spend(p.id, w, { mandate_id: A })).status).toBe(200);
    await issue(w, B);
    expect(await errCode(await spend(p.id, w, { phase: 'done', mandate_id: B }))).toBe('SPEND_MANDATE_MISMATCH');
  });

  it('a re-claim by the same computer with the same mandate while live is 200; another mandate is refused', async () => {
    const w = await world();
    const { p } = await committed(w);
    const M = mid();
    const a = await (await spend(p.id, w, { mandate_id: M })).json();
    const b = await spend(p.id, w, { mandate_id: M });
    expect(b.status).toBe(200);
    expect((await b.json()).claimed_at).toBe(a.claimed_at);
    expect(await errCode(await spend(p.id, w, { mandate_id: mid() }))).toBe('SPEND_CLAIMED');
  });

  it('late issuance race: claim A with M, lapse, M is issued, claim B is refused and the evidence stays', async () => {
    const w = await world();
    const { p } = await committed(w);
    const M = mid();
    expect((await spend(p.id, w, { mandate_id: M })).status).toBe(200);
    await sql`update approval_spends set claimed_at = claimed_at - 700 where proposal_id = ${p.id}`.execute(getDb());
    await issue(w, M);
    expect(await errCode(await spend(p.id, w, { mandate_id: mid() }))).toBe('SPEND_DONE');
    const { rows } = await sql<{ mandate_id: string }>`select mandate_id from approval_spends where proposal_id = ${p.id}`.execute(getDb());
    expect(rows[0].mandate_id).toBe(M);
  });

  it('a creator who is not the owner sees, claims and releases nothing', async () => {
    const w = await world();
    const { p } = await committed(w);
    // The device account becomes only the proposal's creator; the authorization belongs to someone else.
    await sql`update authorizations set created_by = 'someone-else' where authorization_id = ${w.authId}`.execute(getDb());
    try {
      const list = await (await committedRoute.GET(req(`/api/proposals/committed?content_hash=${p.contentHash}`, { method: 'GET', headers: w.bearer }))).json();
      expect(list.proposals).toEqual([]);
      expect((await spend(p.id, w)).status).toBe(404);
      expect((await release(p.id, w)).status).toBe(404);
    } finally {
      await sql`update authorizations set created_by = ${w.actor.user.id} where authorization_id = ${w.authId}`.execute(getDb());
    }
  });

  it('a claim on a revoked mandate is refused, and committed marks it', async () => {
    const w = await world();
    const { p } = await committed(w);
    const { revokeAuthorization } = await import('../lib/authz-store');
    await revokeAuthorization(w.authId, w.actor.user.id, 'test');
    const r = await spend(p.id, w);
    expect([r.status, await errCode(r)]).toEqual([409, 'MANDATE_REVOKED']);
    const list = await (await committedRoute.GET(req(`/api/proposals/committed?content_hash=${p.contentHash}`, { method: 'GET', headers: w.bearer }))).json();
    expect(list.proposals[0].mandate_ended).toBe('revoked');
  });
});

describe('approval from any own device: a change of an already issued mandate', () => {
  it('claim, cancelled touch, release is fine: the old issuance alone does not count', async () => {
    const w = await world();
    const { p } = await committed(w);
    const M = mid();
    await issue(w, M, 1);
    expect((await spend(p.id, w, { mandate_id: M })).status).toBe(200);
    expect(await errCode(await spend(p.id, w, { phase: 'done', mandate_id: M }))).toBe('MANDATE_NOT_ISSUED');
    expect((await release(p.id, w)).status).toBe(200);
    expect((await spend(p.id, w, { mandate_id: M })).status).toBe(200);
  });

  it('a lapsed change claim can be taken over while only the old version exists', async () => {
    const w = await world();
    const { p } = await committed(w);
    const M = mid();
    await issue(w, M, 1);
    expect((await spend(p.id, w, { mandate_id: M })).status).toBe(200);
    await sql`update approval_spends set claimed_at = claimed_at - 700 where proposal_id = ${p.id}`.execute(getDb());
    expect((await spend(p.id, w, { mandate_id: M })).status).toBe(200);
  });

  it('claim, new version issued: release refused, done works, takeover refused', async () => {
    const w = await world();
    const { p } = await committed(w);
    const M = mid();
    await issue(w, M, 1);
    expect((await spend(p.id, w, { mandate_id: M })).status).toBe(200);
    await issue(w, M, 2);
    expect(await errCode(await release(p.id, w))).toBe('SPEND_DONE');
    await sql`update approval_spends set claimed_at = claimed_at - 700 where proposal_id = ${p.id}`.execute(getDb());
    expect(await errCode(await spend(p.id, w, { mandate_id: M }))).toBe('SPEND_DONE');
    await sql`update approval_spends set claimed_at = claimed_at + 700 where proposal_id = ${p.id}`.execute(getDb());
    expect((await spend(p.id, w, { phase: 'done', mandate_id: M })).status).toBe(200);
  });
});
