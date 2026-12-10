/**
 * Device keys, build step 13 (AS side): mandate grants, sealed bodies and receipts (plan 4.4, 6.2, 20.3,
 * 20.19, 20.20), through the real routes against a real Postgres. Grants are built independently of the
 * AS code: the members of the mandate are written out by hand here, signed with real device keys and real
 * platform checks, and the AS verifies them with hap-core.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import { sql } from 'kysely';
import {
  buildGrant, buildReceipt, grantHash, objectHash, randomBytes, b64uEncode, signObject, type ChainEntry,
} from '@humanagencyp/hap-core/device-keys';
import { computeBoundsHash, computeProfileHash, computeExecutionContextHash, decodeMandateBlob } from '@humanagencyp/hap-core';
import { newDevice, checkOver, newRoot, genesisEntry, addEntry, removeEntry, req, errCode, headOf, signInAs, type Device, type Root } from './helpers/device-chain';
import { newActor, newProfile, type Actor, type BoundDef } from './store-contract/harness';
import { buildVerifyingMandateBlob } from './helpers/mandate-blob';

process.env.SUVEREN_DEVICE_KEYS = 'on';

const chainRoute = await import('../app/api/devices/chain/route');
const challengeRoute = await import('../app/api/devices/challenge/route');
const sessionRoute = await import('../app/api/devices/session/route');
const enrolRoute = await import('../app/api/enrolment-codes/route');
const mandateRoute = await import('../app/api/as/mandate/route');
const ticketRoute = await import('../app/api/as/ticket/route');
const proposalsRoute = await import('../app/api/proposals/route');
const grantsRoute = await import('../app/api/mandates/[id]/grants/route');
const receiptsRoute = await import('../app/api/mandates/[id]/receipts/route');
const bodyRoute = await import('../app/api/mandates/[id]/body/route');
const preparedRoute = await import('../app/api/mandates/prepared/route');
const { getDb } = await import('../lib/db');
const { createSession } = await import('../lib/session');
const { createGroup, addMemberDirect } = await import('../lib/groups-store');
const { setProfileConfig } = await import('../lib/profile-config-store');
const resetRoute = await import('../app/api/identity/reset/route');
const revokeRoute = await import('../app/api/authorizations/[id]/revoke/route');
const { setIdentityResetAvailableForTests } = await import('../lib/device-keys/identity-cancel');
const { applyDueResets, RESET_DELAY_SECONDS } = await import('../lib/device-keys/identity-reset');
const { applyMemberSideEffects } = await import('../lib/member-side-effects');
const { deleteUser } = await import('../lib/users');
const { removeMember } = await import('../lib/groups-store');
const { deleteAuthorization } = await import('../lib/authz-store');
const { computeProposalContentHash } = await import('@humanagencyp/hap-core');
const { mintAuthorizationId, createAuthorization, addAttestedDomain, publishAuthzAttestation } = await import('../lib/authz-store');

// C0: a ticketed action type must be governed by something in the profile; a per-transaction bound alone governs
// nothing without `requiredFor`, so the profile also counts charges.
const PERTX: Record<string, BoundDef> = { charge_max: { kind: 'per_transaction', of: 'charge_amount' }, charge_count_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] } };
const nowSec = () => Math.floor(Date.now() / 1000);
afterEach(() => { vi.useRealTimers(); process.env.SUVEREN_DEVICE_KEYS = 'on'; });

interface World {
  actor: Actor; root: Root; first: Device; chain: ChainEntry[]; token: string;
}

async function chainFor(actor: Actor): Promise<World> {
  const root = await newRoot();
  const first = await newDevice();
  const g = await genesisEntry(root, first);
  const code = await (await enrolRoute.POST(req('/api/enrolment-codes', { headers: { cookie: `hap-session=${await createSession(actor.user.id, 'email-link')}` } }))).json();
  const res = await chainRoute.POST(req('/api/devices/chain', { body: { entry: g, enrolment_code: code.code } }));
  expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
  actor.user.did = root.did;
  const token = await signInAs({ challenge: challengeRoute, session: sessionRoute }, root, first, await headOf(g));
  return { actor, root, first, chain: [g], token };
}
async function world(name = 'owner'): Promise<World> { return chainFor(await newActor(name)); }
const headNow = (w: World) => headOf(w.chain[w.chain.length - 1]);

async function addDevice(w: World, opts: { check?: boolean } = {}): Promise<{ dev: Device; token: string }> {
  const dev = await newDevice(opts);
  const e = await addEntry(w.root, w.chain[w.chain.length - 1], w.first, dev);
  const res = await chainRoute.POST(req('/api/devices/chain', { body: { entry: e }, headers: { authorization: `Bearer ${w.token}` } }));
  expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
  w.chain.push(e);
  return { dev, token: await signInAs({ challenge: challengeRoute, session: sessionRoute }, w.root, dev, await headNow(w)) };
}
async function removeDevice(w: World, target: Device): Promise<void> {
  const e = await removeEntry(w.root, w.chain[w.chain.length - 1], w.first, target);
  const res = await chainRoute.POST(req('/api/devices/chain', { body: { entry: e }, headers: { authorization: `Bearer ${w.token}` } }));
  expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
  w.chain.push(e);
}

interface Spec {
  authorizationId: string; mandateId: string; groupId: string; bounds: Record<string, number>; expiresAt: number;
  replaces?: string; mode: 'automatic' | 'review' | 'review_above_cap'; caps?: Record<string, number>; approvers?: string[]; approvals?: number;
}
type Profile = Awaited<ReturnType<typeof newProfile>>;
function spec(w: World, o: Partial<Spec> = {}): Spec {
  return { authorizationId: mintAuthorizationId(), mandateId: crypto.randomUUID(), groupId: w.actor.group.id, bounds: { charge_max: 10 }, expiresAt: nowSec() + 3600, mode: 'automatic', ...o };
}
/** The members of the mandate, written out by hand (independent of the AS's own builder). */
function fieldsOf(w: World, profile: Profile, s: Spec): Record<string, unknown> {
  return {
    version: '0.8', profile_id: profile.id, profile_hash: computeProfileHash(profile),
    bounds_hash: computeBoundsHash({ profile: profile.id, ...s.bounds }, profile), scope_hash: 'sha256:ctx',
    execution_context_hash: computeExecutionContextHash(profile), gate_content_hashes: { intent: 'sha256:intent' },
    commitment_mode: s.mode, expires_at: s.expiresAt, intent_disclosure_hash: null,
    above_cap_caps: s.caps ?? null, above_cap_approvers: s.approvers ?? null, above_cap_approvals: s.approvals ?? null,
    disclose_fields: null, subjects_disclosed: false, authorization_id: s.authorizationId, group_id: s.groupId, replaces: s.replaces ?? null,
    chain_dids: [w.root.did, ...(s.approvers ?? [])].sort(),
  };
}
interface GrantOpts {
  op?: 'grant' | 'change' | 'revoke'; version?: number; signer?: Device; check?: 'own' | 'none' | 'other'; otherCheck?: Device;
  fields?: Record<string, unknown>; head?: { seq: number; hash: string }; ownerDid?: string; nonce?: string; drop?: string[]; add?: Record<string, unknown>;
}
async function signedGrant(w: World, profile: Profile, s: Spec, o: GrantOpts = {}) {
  const dev = o.signer ?? w.first;
  const head = o.head ?? (await headNow(w));
  const fields = { ...(o.fields ?? fieldsOf(w, profile, s)), ...(o.add ?? {}) };
  for (const k of o.drop ?? []) delete fields[k];
  const grant = buildGrant({
    op: o.op ?? 'grant', owner_did: o.ownerDid ?? w.root.did, key_id: dev.record.key_id, chain_seq: head.seq, chain_head: head.hash,
    mandate_id: s.mandateId, mandate_version: o.version ?? 1, granted_at: nowSec(), nonce: o.nonce ?? b64uEncode(randomBytes(16)),
  }, fields);
  const sig = await signObject(grant, dev.seed);
  const mode = o.check ?? (o.op === 'revoke' ? 'none' : 'own');
  let check: { signature: string } | undefined;
  if (mode === 'own' && dev.checkPriv) check = await checkOver(dev.checkPriv, await objectHash(grant));
  if (mode === 'other') check = await checkOver((o.otherCheck ?? dev).checkPriv!, await objectHash(await signedOther()));
  return { grant, sig, ...(check ? { check } : {}) };
}
async function signedOther() { return buildGrant({ op: 'grant', owner_did: 'x', key_id: 'x', chain_seq: 0, chain_head: 'sha256:' + '0'.repeat(64), mandate_id: 'other', mandate_version: 1, granted_at: 1, nonce: 'x' }, {}); }

const bearer = (t: string) => ({ authorization: `Bearer ${t}` });
const ctx = (id: string) => ({ params: { id } });
const postGrant = (token: string, id: string, env: unknown) => grantsRoute.POST(req(`/api/mandates/${id}/grants`, { body: env, headers: bearer(token) }), ctx(id));
const getGrants = (token: string, id: string) => grantsRoute.GET(req(`/api/mandates/${id}/grants`, { method: 'GET', headers: bearer(token) }), ctx(id));

function mandateBody(w: World, profile: Profile, s: Spec, extra: Record<string, unknown> = {}) {
  return {
    authorization_id: s.authorizationId, profile_id: profile.id, profile_hash: computeProfileHash(profile), supported_versions: ['0.8', '0.7'],
    group_id: s.groupId, bounds: { profile: profile.id, ...s.bounds }, scope_hash: 'sha256:ctx', domain: 'owner', did: w.root.did,
    gate_content_hashes: { intent: 'sha256:intent' }, execution_context_hash: computeExecutionContextHash(profile),
    expires_at: s.expiresAt, commitment_mode: s.mode, mandate_id: s.mandateId, mandate_version: 1, ...(s.replaces ? { replaces: s.replaces } : {}),
    ...(s.caps ? { above_cap_caps: s.caps } : {}), ...(s.approvers ? { above_cap_approvers: s.approvers } : {}), ...(s.approvals !== undefined ? { above_cap_approvals: s.approvals } : {}),
    ...extra,
  };
}
const issue = (w: World, body: unknown, key = w.actor.apiKey) =>
  mandateRoute.POST(req('/api/as/mandate', { body, headers: { 'x-api-key': key } }));
const ticketFor = (w: World, profile: Profile, authz: string, amount = 5) =>
  ticketRoute.POST(req('/api/as/ticket', { headers: { 'x-api-key': w.actor.apiKey }, body: { authorizationId: authz, profileId: profile.id, action: 'pay__charge', actionType: 'charge', executionContext: { charge_amount: amount }, idempotencyKey: 'k' + Math.random() } }));

/** Store a grant and issue the mandate under it. */
async function grantAndIssue(w: World, profile: Profile, s: Spec) {
  const g = await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s));
  expect(g.status, JSON.stringify(await g.clone().json())).toBe(201);
  const m = await issue(w, mandateBody(w, profile, s));
  expect(m.status, JSON.stringify(await m.clone().json())).toBe(201);
  return m;
}
async function rowCount(table: string, col: string, val: string): Promise<number> {
  const { rows } = await sql<{ n: string }>`select count(*)::text as n from ${sql.table(table)} where ${sql.ref(col)} = ${val}`.execute(getDb());
  return Number(rows[0].n);
}

describe('the flag is off', () => {
  it('every device route answers 404 and nothing is stored; the guards still hold for an account with a chain', async () => {
    const w = await world('flagoff');
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    process.env.SUVEREN_DEVICE_KEYS = '';
    expect((await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s))).status).toBe(404);
    expect((await getGrants(w.token, s.mandateId)).status).toBe(404);
    expect((await receiptsRoute.GET(req('/x', { method: 'GET' }), ctx(s.mandateId))).status).toBe(404);
    expect((await bodyRoute.GET(req('/x', { method: 'GET' }), ctx(s.mandateId))).status).toBe(404);
    expect((await preparedRoute.GET(req('/x', { method: 'GET' }))).status).toBe(404);
    expect((await preparedRoute.POST(req('/x', { body: {} }))).status).toBe(404);
    // The flag only opens the device routes. A server-made mandate for a chain account is refused, flag or not.
    const m = await issue(w, { ...mandateBody(w, profile, s), mandate_id: undefined, mandate_version: undefined, expires_at: undefined, ttl: 3600 });
    expect([m.status, await errCode(m)]).toEqual([403, 'MANDATE_GRANT_REQUIRED']);
    expect(await rowCount('mandate_grants', 'mandate_id', s.mandateId)).toBe(0);
    expect(await rowCount('authorizations', 'authorization_id', s.authorizationId)).toBe(0);
  });
});

describe('POST /api/mandates/:id/grants', () => {
  it('stores a grant with its check, serves it, and an independent verifier accepts what is served', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    const env = await signedGrant(w, profile, s);
    const res = await postGrant(w.token, s.mandateId, env);
    expect([res.status, (await res.json()).mandate_version]).toEqual([201, 1]);
    const again = await postGrant(w.token, s.mandateId, env);
    expect(again.status).toBe(200); // the very same grant answers as stored
    const got = (await (await getGrants(w.token, s.mandateId)).json()).grants;
    expect(got).toHaveLength(1);
    expect(got[0].grant).toEqual(JSON.parse(JSON.stringify(env.grant)));
    expect(got[0].check).toEqual(env.check);
    expect(got[0].grant_hash).toBe(await grantHash(env.grant));
  });

  it('refuses a grant with the device signature alone, and a check over another object', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    for (const check of ['none', 'other'] as const) {
      const s = spec(w);
      const res = await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s, { check }));
      expect([res.status, await errCode(res)], check).toEqual([403, 'CHECK_REQUIRED']);
      expect(await rowCount('mandate_grants', 'mandate_id', s.mandateId)).toBe(0);
    }
  });

  it('refuses a bad signature, an unknown device, a removed device, and another owner', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    const env = await signedGrant(w, profile, s);
    const tampered = { ...env, grant: { ...env.grant, bounds_hash: 'sha256:' + 'a'.repeat(64) } };
    expect(await errCode(await postGrant(w.token, s.mandateId, tampered))).toBe('BAD_SIGNATURE');
    const stranger = await newDevice();
    expect(await errCode(await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s, { signer: stranger })))).toBe('NOT_ACTIVE');
    const second = await addDevice(w);
    await removeDevice(w, second.dev);
    expect(await errCode(await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s, { signer: second.dev })))).toBe('NOT_ACTIVE');
    // a grant of ANOTHER person's chain, posted under this session: verified against this session's chain only
    const other = await world('other');
    const otherEnv = await signedGrant(other, profile, spec(other));
    const res = await postGrant(w.token, otherEnv.grant.mandate_id, otherEnv);
    expect([res.status, await errCode(res)]).toEqual([403, 'WRONG_ROOT']);
    expect(await rowCount('mandate_grants', 'mandate_id', s.mandateId)).toBe(0);
  });

  it('refuses a named head that is not the chain\'s, and one ahead of it', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    const head = await headNow(w);
    expect(await errCode(await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s, { head: { seq: head.seq, hash: 'sha256:' + 'b'.repeat(64) } })))).toBe('FORK');
    expect(await errCode(await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s, { head: { seq: head.seq + 5, hash: head.hash } })))).toBe('CHAIN_AHEAD');
  });

  it('refuses a grant that misses a member of the mandate, carries an extra one, or names another mandate', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    expect(await errCode(await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s, { drop: ['above_cap_approvers'] })))).toBe('GRANT_FIELDS_INVALID');
    expect(await errCode(await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s, { add: { note: 'x' } })))).toBe('GRANT_FIELDS_INVALID');
    expect(await errCode(await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s, { add: { profile_id: null } })))).toBe('GRANT_FIELDS_INVALID');
    expect(await errCode(await postGrant(w.token, 'another-mandate-1234', await signedGrant(w, profile, s)))).toBe('GRANT_MISMATCH');
    expect(await errCode(await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s, { add: { chain_dids: [] } })))).toBe('GRANT_MISMATCH');
  });

  it('versions: grant is 1, change is exactly the next one, an older one is refused (even the one on file), a nonce is used once', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    expect(await errCode(await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s, { version: 2 })))).toBe('GRANT_VERSION_REFUSED');
    const v1 = await signedGrant(w, profile, s);
    expect((await postGrant(w.token, s.mandateId, v1)).status).toBe(201);
    expect(await errCode(await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s, { op: 'change', version: 3 })))).toBe('GRANT_VERSION_REFUSED');
    const s2 = { ...s, expiresAt: s.expiresAt + 100 };
    const v2 = await signedGrant(w, profile, s2, { op: 'change', version: 2 });
    expect((await postGrant(w.token, s.mandateId, v2)).status).toBe(201);
    expect((await postGrant(w.token, s.mandateId, v2)).status).toBe(200);
    // replay of the old version, byte for byte, and a freshly signed older one
    expect(await errCode(await postGrant(w.token, s.mandateId, v1))).toBe('GRANT_VERSION_REFUSED');
    expect(await errCode(await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s)))).toBe('GRANT_VERSION_REFUSED');
    expect(await errCode(await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s2, { op: 'change', version: 2 })))).toBe('GRANT_VERSION_REFUSED');
    // nonce reuse under another mandate
    const t = spec(w);
    const reuse = await postGrant(w.token, t.mandateId, await signedGrant(w, profile, t, { nonce: v1.grant.nonce }));
    expect([reuse.status, await errCode(reuse)]).toEqual([409, 'GRANT_NONCE_REUSED']);
  });

  it('is for a device session only, and another account cannot take the mandate id', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    const env = await signedGrant(w, profile, s);
    const legacy: Record<string, string>[] = [{ 'x-api-key': w.actor.apiKey }, { cookie: `hap-session=${await createSession(w.actor.user.id)}` }, {}];
    for (const headers of legacy) {
      const res = await grantsRoute.POST(req(`/api/mandates/${s.mandateId}/grants`, { body: env, headers }), ctx(s.mandateId));
      expect(res.status).toBe(401);
    }
    expect((await postGrant(w.token, s.mandateId, env)).status).toBe(201);
    const other = await world('squatter');
    const o = await postGrant(other.token, s.mandateId, await signedGrant(other, profile, { ...spec(other), mandateId: s.mandateId }));
    expect([o.status, await errCode(o)]).toEqual([409, 'MANDATE_ID_TAKEN']);
    // an unrelated account reads nothing
    expect((await (await getGrants(other.token, s.mandateId)).json()).grants).toEqual([]);
  });
});

describe('POST /api/as/mandate for an account with a chain', () => {
  it('refuses without a grant and writes nothing; issues under the grant with the id the grant names', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    const noId = await issue(w, { ...mandateBody(w, profile, s), mandate_id: undefined, mandate_version: undefined });
    expect([noId.status, await errCode(noId)]).toEqual([403, 'MANDATE_GRANT_REQUIRED']);
    const noGrant = await issue(w, mandateBody(w, profile, s));
    expect([noGrant.status, await errCode(noGrant)]).toEqual([403, 'MANDATE_GRANT_REQUIRED']);
    expect(await rowCount('authorizations', 'authorization_id', s.authorizationId)).toBe(0);
    const ok = await grantAndIssue(w, profile, s);
    const body = await ok.json();
    expect(body.mandate_id).toBe(s.mandateId);
    const payload = decodeMandateBlob(body.blob).payload;
    expect([payload.mandate_id, payload.expires_at]).toEqual([s.mandateId, s.expiresAt]);
  });

  it('refuses a request that differs from the grant in any member, and signs nothing', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    for (const [label, tweak] of [
      ['bounds', { bounds: { profile: 'x', charge_max: 99 } }],
      ['expires_at', { expires_at: nowSec() + 1800 }],
      ['mode', { commitment_mode: 'review' }],
      ['scope', { scope_hash: 'sha256:other' }],
      ['intent gate', { gate_content_hashes: { intent: 'sha256:evil' } }],
    ] as const) {
      const s = spec(w);
      expect((await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s))).status).toBe(201);
      const b = mandateBody(w, profile, s, label === 'bounds' ? { bounds: { profile: profile.id, charge_max: 99 } } : tweak);
      const res = await issue(w, b);
      expect([res.status, await errCode(res), label]).toEqual([403, 'MANDATE_GRANT_REQUIRED', label]);
      expect((await res.json()).errors[0].reason).toBe('GRANT_MISMATCH');
      expect(await rowCount('authorizations', 'authorization_id', s.authorizationId)).toBe(0);
    }
  });

  it('refuses a ttl, a signature in mandate_owners, v0.7, and a wrong group or authorization', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    expect((await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s))).status).toBe(201);
    expect(await errCode(await issue(w, mandateBody(w, profile, s, { ttl: 60 })))).toBe('MALFORMED_MANDATE');
    expect(await errCode(await issue(w, mandateBody(w, profile, s, { mandate_owners: [{ did: w.root.did, note: 'x' }] })))).toBe('MALFORMED_MANDATE');
    expect(await errCode(await issue(w, mandateBody(w, profile, s, { supported_versions: ['0.7'] })))).toBe('VERSION_UNSUPPORTED');
    expect(await errCode(await issue(w, mandateBody(w, profile, s, { authorization_id: mintAuthorizationId() })))).toBe('MANDATE_GRANT_REQUIRED');
    const res = await issue(w, mandateBody(w, profile, s));
    expect(res.status).toBe(201);
  });

  it('versions: a stored change makes the older version unissuable; the new one issues; a removed signer ends the grant', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    await grantAndIssue(w, profile, s);
    const s2 = { ...s, expiresAt: s.expiresAt + 600 };
    expect((await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s2, { op: 'change', version: 2 }))).status).toBe(201);
    const old = await issue(w, mandateBody(w, profile, s));
    expect([old.status, (await old.json()).errors[0].reason]).toEqual([403, 'GRANT_VERSION_REFUSED']);
    const fresh = await issue(w, mandateBody(w, profile, s2, { mandate_version: 2 }));
    expect(fresh.status, JSON.stringify(await fresh.clone().json())).toBe(201);
    // the second device grants and is removed; its grant no longer holds
    const second = await addDevice(w);
    const t = spec(w);
    expect((await postGrant(second.token, t.mandateId, await signedGrant(w, profile, t, { signer: second.dev }))).status).toBe(201);
    await removeDevice(w, second.dev);
    const res = await issue(w, mandateBody(w, profile, t));
    expect([res.status, (await res.json()).errors[0].reason]).toEqual([403, 'NOT_ACTIVE']);
  });

  it('team: the AS fills in nothing. The team\'s promotion, approvers and caps must already be in the request and the grant', async () => {
    const owner = await world('t-owner');
    const bob = await world('t-bob');
    const carol = await world('t-carol');
    const profile = await newProfile(owner.actor.user.id, PERTX);
    const { group } = await createGroup(`Team ${Math.random().toString(36).slice(2, 6)}`, owner.actor.user.id);
    await addMemberDirect(group.id, bob.actor.user.id);
    await addMemberDirect(group.id, carol.actor.user.id);
    await setProfileConfig(group.id, profile.id, { approvers: [bob.actor.user.id, carol.actor.user.id], grantors: [owner.actor.user.id], approvals: 1, caps: { charge_max: { value: 5, kind: 'approval' } } });
    const approvers = [bob.root.did, carol.root.did].sort();
    const mk = (o: Partial<Spec>) => spec(owner, { groupId: group.id, bounds: { charge_max: 10 }, mode: 'review_above_cap', caps: { charge_max: 5 }, approvers, approvals: 1, ...o });
    const tryIssue = async (s: Spec, bodyExtra: Record<string, unknown> = {}, grantSpec: Spec = s) => {
      expect((await postGrant(owner.token, s.mandateId, await signedGrant(owner, profile, grantSpec))).status).toBe(201);
      return issue(owner, mandateBody(owner, profile, s, bodyExtra));
    };
    // automatic: the AS would have promoted it; it refuses instead, and the grant did not say so
    const auto = mk({ mode: 'automatic', caps: undefined, approvers: undefined, approvals: undefined });
    const r1 = await tryIssue(auto);
    expect([r1.status, await errCode(r1)]).toEqual([400, 'MALFORMED_MANDATE']);
    expect(await rowCount('authorizations', 'authorization_id', auto.authorizationId)).toBe(0);
    // an approver left out, an approver swapped, caps above the team's, the count changed
    for (const extra of [{ above_cap_approvers: [bob.root.did] }, { above_cap_approvers: [bob.root.did, owner.root.did].sort() }, { above_cap_caps: { charge_max: 9 } }, { above_cap_approvals: 2 }]) {
      const s = mk({});
      const r = await tryIssue(s, extra);
      expect([r.status, await errCode(r), JSON.stringify(extra)]).toEqual([400, 'MALFORMED_MANDATE', JSON.stringify(extra)]);
    }
    // exactly the team's settings, granted with them: issued, the approvers are the signed ones
    const good = mk({});
    const ok = await tryIssue(good);
    expect(ok.status, JSON.stringify(await ok.clone().json())).toBe(201);
    const p = decodeMandateBlob((await ok.json()).blob).payload;
    expect([p.commitment_mode, [...(p.above_cap_approvers ?? [])].sort(), p.above_cap_caps]).toEqual(['review_above_cap', [...approvers].sort(), { charge_max: 5 }]);
  });

  it('team: approvers are signed ascending whatever order the team lists them in; a grant that names them unsorted is refused', async () => {
    const owner = await world('o-owner');
    const a = await world('o-a');
    const b = await world('o-b');
    const profile = await newProfile(owner.actor.user.id, PERTX);
    const { group } = await createGroup(`Ord ${Math.random().toString(36).slice(2, 6)}`, owner.actor.user.id);
    await addMemberDirect(group.id, a.actor.user.id);
    await addMemberDirect(group.id, b.actor.user.id);
    const [lo, hi] = a.root.did < b.root.did ? [a, b] : [b, a];
    // the team lists the larger DID first, so the database hands them back in descending order
    await setProfileConfig(group.id, profile.id, { approvers: [hi.actor.user.id, lo.actor.user.id], grantors: [owner.actor.user.id], approvals: 1, caps: { charge_max: { value: 5, kind: 'approval' } } });
    const mk = (approvers: string[]) => spec(owner, { groupId: group.id, bounds: { charge_max: 10 }, mode: 'review_above_cap', caps: { charge_max: 5 }, approvers, approvals: 1 });
    const unsorted = mk([hi.root.did, lo.root.did]);
    const g0 = await postGrant(owner.token, unsorted.mandateId, await signedGrant(owner, profile, unsorted));
    expect([g0.status, await errCode(g0)]).toEqual([400, 'GRANT_FIELDS_INVALID']);
    const good = mk([lo.root.did, hi.root.did]);
    expect((await postGrant(owner.token, good.mandateId, await signedGrant(owner, profile, good))).status).toBe(201);
    const ok = await issue(owner, mandateBody(owner, profile, good));
    expect(ok.status, JSON.stringify(await ok.clone().json())).toBe(201);
    expect(decodeMandateBlob((await ok.json()).blob).payload.above_cap_approvers).toEqual([lo.root.did, hi.root.did]);
  });

  it('team: an approver without a device chain is refused (no mixing), and gets no new DID from the AS', async () => {
    const owner = await world('m-owner');
    const legacy = await newActor('m-legacy');
    const profile = await newProfile(owner.actor.user.id, PERTX);
    const { group } = await createGroup(`Mix ${Math.random().toString(36).slice(2, 6)}`, owner.actor.user.id);
    await addMemberDirect(group.id, legacy.user.id);
    await setProfileConfig(group.id, profile.id, { approvers: [legacy.user.id], grantors: [owner.actor.user.id], approvals: 1, caps: { charge_max: { value: 5, kind: 'approval' } } });
    const before = (await sql<{ did: string }>`select did from users where id = ${legacy.user.id}`.execute(getDb())).rows[0].did;
    const s = spec(owner, { groupId: group.id, mode: 'review_above_cap', caps: { charge_max: 5 }, approvers: [before], approvals: 1 });
    const g = await postGrant(owner.token, s.mandateId, await signedGrant(owner, profile, s));
    expect([g.status, await errCode(g)]).toEqual([409, 'MIXED_CHAIN_ACCOUNTS']);
    const t = spec(owner, { groupId: group.id, mode: 'automatic' });
    expect((await postGrant(owner.token, t.mandateId, await signedGrant(owner, profile, t))).status).toBe(201);
    const r = await issue(owner, mandateBody(owner, profile, t));
    expect([r.status, await errCode(r)]).toEqual([409, 'MIXED_CHAIN_ACCOUNTS']);
    const after = (await sql<{ did: string }>`select did from users where id = ${legacy.user.id}`.execute(getDb())).rows[0].did;
    expect(after).toBe(before);
  });
});

describe('a mandate without a valid grant is not honoured', () => {
  async function seeded(w: World, profile: Profile, ownerDid = w.root.did) {
    const now = nowSec();
    const bounds = { profile: profile.id, charge_max: 100 };
    const boundsHash = computeBoundsHash(bounds, profile);
    const authz = mintAuthorizationId();
    await createAuthorization({
      authorizationId: authz, boundsHash, contextHash: 'sha256:ctx', gateContentHashes: { intent: 'sha256:intent' }, profileId: profile.id, bounds,
      requiredDomains: [w.actor.user.id], deferredCommitmentDomains: [], createdAt: now, createdBy: w.actor.user.id, groupId: w.actor.group.id, commitmentMode: 'review', version: 1,
    });
    await addAttestedDomain(authz, w.actor.user.id);
    await publishAuthzAttestation({ authorizationId: authz, domain: w.actor.user.id, blob: await buildVerifyingMandateBlob(profile, boundsHash, 'sha256:ctx', now + 3600, { ownerDid, version: '0.8', commitmentMode: 'review' }), expiresAt: now + 3600, publishedAt: now });
    return authz;
  }

  it('a mandate written into the database with a valid AS signature and no grant gets no ticket and no proposal', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const authz = await seeded(w, profile);
    const t = await ticketFor(w, profile, authz);
    expect([t.status, await errCode(t)]).toEqual([403, 'MANDATE_GRANT_REQUIRED']);
    const p = await proposalsRoute.POST(req('/api/proposals', { headers: { 'x-api-key': w.actor.apiKey }, body: { authorization_id: authz, profile_id: profile.id, tool: 'pay__charge', tool_args: { amount: 5 }, execution_context: { charge_amount: 5 }, pending_domains: ['owner'], actionType: 'charge' } }));
    expect([p.status, await errCode(p)]).toEqual([403, 'MANDATE_GRANT_REQUIRED']);
  });

  it('a granted mandate gets its ticket; a stored change waits until it is issued; the signer of the change may be removed', async () => {
    const w = await world();
    const second = await addDevice(w);
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    expect((await postGrant(second.token, s.mandateId, await signedGrant(w, profile, s, { signer: second.dev }))).status).toBe(201);
    expect((await issue(w, mandateBody(w, profile, s))).status).toBe(201);
    expect((await ticketFor(w, profile, s.authorizationId)).status).toBe(201);
    const s2 = { ...s, expiresAt: s.expiresAt + 60 };
    expect((await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s2, { op: 'change', version: 2 }))).status).toBe(201);
    // version 1 keeps working until version 2 is actually issued
    expect((await ticketFor(w, profile, s.authorizationId)).status).toBe(201);
    expect((await issue(w, mandateBody(w, profile, s2, { mandate_version: 2 }))).status).toBe(201);
    expect((await ticketFor(w, profile, s.authorizationId)).status).toBe(201);
    await removeDevice(w, second.dev); // the change was signed by the first device: unaffected
    expect((await ticketFor(w, profile, s.authorizationId)).status).toBe(201);
  });

  it('the signer of the only grant removed: no ticket any more', async () => {
    const w = await world();
    const second = await addDevice(w);
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    expect((await postGrant(second.token, s.mandateId, await signedGrant(w, profile, s, { signer: second.dev }))).status).toBe(201);
    expect((await issue(w, mandateBody(w, profile, s))).status).toBe(201);
    await removeDevice(w, second.dev);
    const t = await ticketFor(w, profile, s.authorizationId);
    expect([t.status, (await t.json()).errors[0].reason]).toEqual([403, 'NOT_ACTIVE']);
  });
});

describe('revocation signed by a device', () => {
  it('takes effect without a check: the authorization ends, tickets stop, the body is deleted, nothing can follow', async () => {
    const w = await world();
    const second = await addDevice(w, { check: false });
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    await grantAndIssue(w, profile, s);
    expect((await ticketFor(w, profile, s.authorizationId)).status).toBe(201);
    await sql`insert into mandate_bodies (mandate_id, mandate_version, user_id, submitted_by_key_id, ciphertext, device_keys, stored_at, expires_at) values (${s.mandateId}, 1, ${w.actor.user.id}, ${w.first.record.key_id}, 'abc', '{}'::jsonb, ${nowSec()}, ${s.expiresAt})`.execute(getDb());
    const rev = await signedGrant(w, profile, s, { op: 'revoke', version: 1, signer: second.dev, check: 'none' });
    const res = await postGrant(second.token, s.mandateId, rev);
    expect([res.status, (await res.json()).revoked_authorization_id]).toEqual([201, s.authorizationId]);
    expect(await rowCount('authorization_revocations', 'authorization_id', s.authorizationId)).toBe(1);
    expect(await rowCount('mandate_bodies', 'mandate_id', s.mandateId)).toBe(0);
    const t = await ticketFor(w, profile, s.authorizationId);
    expect([t.status, await errCode(t)]).toEqual([403, 'MANDATE_REVOKED']);
    // final: no change, no second grant, a repeat answers as stored
    expect(await errCode(await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s, { op: 'change', version: 2 })))).toBe('MANDATE_REVOKED');
    expect((await postGrant(w.token, s.mandateId, rev)).status).toBe(200);
    expect(await errCode(await issue(w, mandateBody(w, profile, s)))).toBe('MANDATE_REVOKED');
  });

  it('a removed device cannot revoke, a revoke with other members than the grant is refused, an unknown mandate is 404', async () => {
    const w = await world();
    const second = await addDevice(w);
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    expect(await errCode(await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s, { op: 'revoke', version: 1 })))).toBe('MANDATE_UNKNOWN');
    await grantAndIssue(w, profile, s);
    const wrong = await postGrant(w.token, s.mandateId, await signedGrant(w, profile, { ...s, expiresAt: s.expiresAt + 5 }, { op: 'revoke', version: 1 }));
    expect([wrong.status, await errCode(wrong)]).toEqual([409, 'GRANT_MISMATCH']);
    const env = await signedGrant(w, profile, s, { op: 'revoke', version: 1, signer: second.dev });
    await removeDevice(w, second.dev);
    expect(await errCode(await postGrant(w.token, s.mandateId, env))).toBe('NOT_ACTIVE');
    expect((await ticketFor(w, profile, s.authorizationId)).status).toBe(201);
  });
});

describe('sealed bodies', () => {
  const wrap = () => ({ ct: b64uEncode(randomBytes(48)), enc: b64uEncode(randomBytes(32)) });
  const post = (token: string, body: unknown) => preparedRoute.POST(req('/api/mandates/prepared', { body, headers: bearer(token) }));
  const prepared = (token: string) => preparedRoute.GET(req('/api/mandates/prepared', { method: 'GET', headers: bearer(token) }));
  const bodies = (token: string, id: string) => bodyRoute.GET(req('/x', { method: 'GET', headers: bearer(token) }), ctx(id));

  it('stores ciphertext and one wrap per active device only; serves each device its own wrap; the AS holds nothing else', async () => {
    const w = await world();
    const second = await addDevice(w);
    const id = crypto.randomUUID();
    const wraps = { [w.first.record.key_id]: wrap(), [second.dev.record.key_id]: wrap() };
    const ciphertext = b64uEncode(randomBytes(200));
    const res = await post(w.token, { mandate_id: id, mandate_version: 1, ciphertext, device_keys: wraps });
    expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
    const mine = (await (await prepared(second.token)).json()).prepared;
    expect(mine).toHaveLength(1);
    expect([mine[0].ciphertext, mine[0].device_key]).toEqual([ciphertext, wraps[second.dev.record.key_id]]);
    expect(JSON.stringify(mine)).not.toContain(wraps[w.first.record.key_id].ct);
    const { rows } = await sql<Record<string, unknown>>`select * from mandate_bodies where mandate_id = ${id}`.execute(getDb());
    expect(Object.keys(rows[0]).sort()).toEqual(['ciphertext', 'device_keys', 'expires_at', 'mandate_id', 'mandate_version', 'stored_at', 'submitted_by_key_id', 'user_id']);
    // not another account's, not a legacy credential's
    const other = await world('peek');
    expect((await (await prepared(other.token)).json()).prepared).toEqual([]);
    expect((await preparedRoute.GET(req('/x', { method: 'GET', headers: { 'x-api-key': w.actor.apiKey } }))).status).toBe(401);
  });

  it('refuses plaintext members, a wrap set that is not exactly the active devices, malformed wraps, and a second body for a version', async () => {
    const w = await world();
    const second = await addDevice(w);
    const all = { [w.first.record.key_id]: wrap(), [second.dev.record.key_id]: wrap() };
    const base = (o: Record<string, unknown> = {}) => ({ mandate_id: crypto.randomUUID(), mandate_version: 1, ciphertext: b64uEncode(randomBytes(40)), device_keys: all, ...o });
    expect((await post(w.token, base({ scope: { domains: ['a.example'] } }))).status).toBe(400);
    expect((await post(w.token, base({ intent: 'pay the invoices' }))).status).toBe(400);
    expect(await errCode(await post(w.token, base({ ciphertext: 'not base64url: hello' })))).toBe('MALFORMED');
    expect(await errCode(await post(w.token, base({ device_keys: { [w.first.record.key_id]: wrap() } })))).toBe('DEVICE_KEYS_INVALID');
    expect(await errCode(await post(w.token, base({ device_keys: { ...all, [b64uEncode(randomBytes(32))]: wrap() } })))).toBe('DEVICE_KEYS_INVALID');
    expect(await errCode(await post(w.token, base({ device_keys: { ...all, [w.first.record.key_id]: { ...wrap(), plain: 'x' } } })))).toBe('MALFORMED');
    expect(await errCode(await post(w.token, base({ mandate_version: 2 })))).toBe('GRANT_VERSION_REFUSED');
    const ok = base();
    expect((await post(w.token, ok)).status).toBe(201);
    expect(await errCode(await post(w.token, ok))).toBe('PREPARED_EXISTS');
  });

  it('a grant moves the body from prepared to granted; expiry, revoke and a newer version delete it', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    const wraps = { [w.first.record.key_id]: wrap() };
    expect((await post(w.token, { mandate_id: s.mandateId, mandate_version: 1, ciphertext: b64uEncode(randomBytes(30)), device_keys: wraps })).status).toBe(201);
    expect((await (await prepared(w.token)).json()).prepared.map((p: { mandate_id: string }) => p.mandate_id)).toContain(s.mandateId);
    expect((await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s))).status).toBe(201);
    expect((await (await prepared(w.token)).json()).prepared.map((p: { mandate_id: string }) => p.mandate_id)).not.toContain(s.mandateId);
    const b = (await (await bodies(w.token, s.mandateId)).json()).bodies;
    expect([b.length, b[0].granted, b[0].expires_at]).toEqual([1, true, s.expiresAt]);
    // a newer version replaces the older body
    const s2 = { ...s, expiresAt: s.expiresAt + 600 };
    expect((await post(w.token, { mandate_id: s.mandateId, mandate_version: 2, ciphertext: b64uEncode(randomBytes(30)), device_keys: wraps })).status).toBe(201);
    expect((await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s2, { op: 'change', version: 2 }))).status).toBe(201);
    expect((await (await bodies(w.token, s.mandateId)).json()).bodies.map((x: { mandate_version: number }) => x.mandate_version)).toEqual([2]);
    // expiry on the application clock
    await sql`update sessions set expires_at = ${s2.expiresAt + 100000} where user_id = ${w.actor.user.id}`.execute(getDb()); // the clock moves, the session stays
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() });
    vi.setSystemTime((s2.expiresAt + 1) * 1000);
    expect((await (await bodies(w.token, s.mandateId)).json()).bodies).toEqual([]);
    expect(await rowCount('mandate_bodies', 'mandate_id', s.mandateId)).toBe(0);
  });

  it('a prepared body that no device grants is deleted after seven days', async () => {
    const w = await world();
    const id = crypto.randomUUID();
    expect((await post(w.token, { mandate_id: id, mandate_version: 1, ciphertext: b64uEncode(randomBytes(30)), device_keys: { [w.first.record.key_id]: wrap() } })).status).toBe(201);
    await sql`update sessions set expires_at = ${nowSec() + 10 * 24 * 3600} where user_id = ${w.actor.user.id}`.execute(getDb());
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() });
    vi.setSystemTime(Date.now() + 7 * 24 * 3600 * 1000 + 5000);
    expect((await (await prepared(w.token)).json()).prepared).toEqual([]);
    expect(await rowCount('mandate_bodies', 'mandate_id', id)).toBe(0);
  });

  it('a device added later gets a wrap from an existing device; a wrap is never replaced', async () => {
    const w = await world();
    const id = crypto.randomUUID();
    const first = wrap();
    expect((await post(w.token, { mandate_id: id, mandate_version: 1, ciphertext: b64uEncode(randomBytes(30)), device_keys: { [w.first.record.key_id]: first } })).status).toBe(201);
    const late = await addDevice(w);
    const mine = (await (await prepared(late.token)).json()).prepared;
    expect(mine[0].device_key).toBeNull();
    const add = (token: string, keys: unknown) => bodyRoute.POST(req('/x', { body: { mandate_version: 1, device_keys: keys }, headers: bearer(token) }), ctx(id));
    const w2 = wrap();
    expect((await add(w.token, { [late.dev.record.key_id]: w2 })).status).toBe(201);
    expect((await (await prepared(late.token)).json()).prepared[0].device_key).toEqual(w2);
    expect(await errCode(await add(w.token, { [w.first.record.key_id]: wrap() }))).toBe('WRAP_EXISTS');
    expect(await errCode(await add(w.token, { [b64uEncode(randomBytes(32))]: wrap() }))).toBe('DEVICE_KEYS_INVALID');
    const other = await world('rewrap-other');
    expect(await errCode(await bodyRoute.POST(req('/x', { body: { mandate_version: 1, device_keys: { [other.first.record.key_id]: wrap() } }, headers: bearer(other.token) }), ctx(id)))).toBe('BODY_NOT_FOUND');
  });
});

describe('receipts', () => {
  async function receipt(w: World, dev: Device, s: Spec, profile: Profile, o: { grantHash?: string; version?: number; head?: { seq: number; hash: string } } = {}) {
    const env = await signedGrant(w, profile, s);
    const head = o.head ?? (await headNow(w));
    const r = buildReceipt({ mandate_id: s.mandateId, mandate_version: o.version ?? 1, grant_hash: o.grantHash ?? (await grantHash(env.grant)), key_id: dev.record.key_id, chain_seq: head.seq, chain_head: head.hash, received_at: nowSec() });
    return { env, receipt: r, sig: await signObject(r, dev.seed) };
  }
  const postR = (token: string, id: string, body: unknown) => receiptsRoute.POST(req('/x', { body, headers: bearer(token) }), ctx(id));
  const getR = (token: string, id: string) => receiptsRoute.GET(req('/x', { method: 'GET', headers: bearer(token) }), ctx(id));

  it('stores the receiving gateway\'s receipt for the stored grant and serves it to the owner\'s other device', async () => {
    const w = await world();
    const gw = await addDevice(w);
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    const r = await receipt(w, gw.dev, s, profile);
    expect(await errCode(await postR(gw.token, s.mandateId, { receipt: r.receipt, sig: r.sig }))).toBe('GRANT_NOT_FOUND');
    expect((await postGrant(w.token, s.mandateId, r.env)).status).toBe(201);
    const ok = await postR(gw.token, s.mandateId, { receipt: r.receipt, sig: r.sig });
    expect(ok.status, JSON.stringify(await ok.clone().json())).toBe(201);
    expect((await postR(gw.token, s.mandateId, { receipt: r.receipt, sig: r.sig })).status).toBe(200);
    const seen = (await (await getR(w.token, s.mandateId)).json()).receipts;
    expect(seen.map((x: { key_id: string }) => x.key_id)).toEqual([gw.dev.record.key_id]);
    expect(seen[0].receipt).toEqual(JSON.parse(JSON.stringify(r.receipt)));
  });

  it('refuses a receipt for another grant, one signed by another key, a bad signature, and a different second receipt', async () => {
    const w = await world();
    const gw = await addDevice(w);
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    const r = await receipt(w, gw.dev, s, profile);
    expect((await postGrant(w.token, s.mandateId, r.env)).status).toBe(201);
    const wrongHash = await receipt(w, gw.dev, s, profile, { grantHash: 'sha256:' + 'c'.repeat(64) });
    expect(await errCode(await postR(gw.token, s.mandateId, { receipt: wrongHash.receipt, sig: wrongHash.sig }))).toBe('GRANT_MISMATCH');
    // the first device's session cannot store the second device's receipt
    expect(await errCode(await postR(w.token, s.mandateId, { receipt: r.receipt, sig: r.sig }))).toBe('DEVICE_MISMATCH');
    expect(await errCode(await postR(gw.token, s.mandateId, { receipt: r.receipt, sig: (r.sig[0] === 'A' ? 'B' : 'A') + r.sig.slice(1) }))).toBe('BAD_SIGNATURE');
    expect((await postR(gw.token, s.mandateId, { receipt: r.receipt, sig: r.sig })).status).toBe(201);
    const again = await receipt(w, gw.dev, s, profile, { grantHash: await grantHash(r.env.grant) });
    again.receipt.received_at += 1;
    const sig2 = await signObject(again.receipt, gw.dev.seed);
    const res = await postR(gw.token, s.mandateId, { receipt: again.receipt, sig: sig2 });
    expect([res.status, await errCode(res)]).toEqual([409, 'RECEIPT_EXISTS']);
    expect(await errCode(await postR(gw.token, s.mandateId, { receipt: { ...r.receipt, mandate_version: 2 }, sig: r.sig }))).toBe('GRANT_NOT_FOUND');
  });
});


// ── review round ────────────────────────────────────────────────────────────────────────────────

const wrapOf = () => ({ ct: b64uEncode(randomBytes(48)), enc: b64uEncode(randomBytes(32)) });
const postBody = (w: World, id: string, version = 1) =>
  preparedRoute.POST(req('/api/mandates/prepared', { body: { mandate_id: id, mandate_version: version, ciphertext: b64uEncode(randomBytes(30)), device_keys: { [w.first.record.key_id]: wrapOf() } }, headers: bearer(w.token) }));
const bodyRows = (id: string) => rowCount('mandate_bodies', 'mandate_id', id);

describe('a change may change any member (4.4)', () => {
  it('bounds under a new authorization that replaces the old: version 1 works until version 2 is issued, then only version 2', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    await grantAndIssue(w, profile, s);
    const s2 = spec(w, { mandateId: s.mandateId, bounds: { charge_max: 20 }, replaces: s.authorizationId });
    const stored = await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s2, { op: 'change', version: 2 }));
    expect(stored.status, JSON.stringify(await stored.clone().json())).toBe(201);
    expect((await ticketFor(w, profile, s.authorizationId)).status).toBe(201); // v1 still stands
    const m = await issue(w, mandateBody(w, profile, s2, { mandate_version: 2 }));
    expect(m.status, JSON.stringify(await m.clone().json())).toBe(201);
    expect((await ticketFor(w, profile, s2.authorizationId, 15)).status).toBe(201);
    const old = await ticketFor(w, profile, s.authorizationId);
    expect([old.status, await errCode(old)]).toEqual([403, 'MANDATE_REVOKED']); // v1 ended when v2 was issued
    const { rows } = await sql<{ replaces: string | null }>`select replaces from authorizations where authorization_id = ${s2.authorizationId}`.execute(getDb());
    expect(rows[0].replaces).toBe(s.authorizationId);
  });

  it('refuses at storage what could never be issued: new content under the same authorization, or a new one that does not replace the old', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    await grantAndIssue(w, profile, s);
    const sameAuthz = await postGrant(w.token, s.mandateId, await signedGrant(w, profile, { ...s, bounds: { charge_max: 20 } }, { op: 'change', version: 2 }));
    expect([sameAuthz.status, await errCode(sameAuthz)]).toEqual([409, 'CHANGE_NOT_ISSUABLE']);
    const noReplaces = await postGrant(w.token, s.mandateId, await signedGrant(w, profile, spec(w, { mandateId: s.mandateId, bounds: { charge_max: 20 } }), { op: 'change', version: 2 }));
    expect([noReplaces.status, await errCode(noReplaces)]).toEqual([409, 'CHANGE_NOT_ISSUABLE']);
    const wrongReplaces = await postGrant(w.token, s.mandateId, await signedGrant(w, profile, spec(w, { mandateId: s.mandateId, bounds: { charge_max: 20 }, replaces: mintAuthorizationId() }), { op: 'change', version: 2 }));
    expect([wrongReplaces.status, await errCode(wrongReplaces)]).toEqual([409, 'CHANGE_NOT_ISSUABLE']);
    const sameAuthzOtherReplaces = await postGrant(w.token, s.mandateId, await signedGrant(w, profile, { ...s, replaces: mintAuthorizationId() }, { op: 'change', version: 2 }));
    expect([sameAuthzOtherReplaces.status, await errCode(sameAuthzOtherReplaces)]).toEqual([409, 'CHANGE_NOT_ISSUABLE']);
    expect(await rowCount('mandate_grants', 'mandate_id', s.mandateId)).toBe(1); // nothing of the three is kept
    // approvers, expiry and the like keep the authorization and issue as before
    const s2 = { ...s, expiresAt: s.expiresAt + 300 };
    expect((await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s2, { op: 'change', version: 2 }))).status).toBe(201);
    expect((await issue(w, mandateBody(w, profile, s2, { mandate_version: 2 }))).status).toBe(201);
  });

  it('replaces is covered by the grant: the request must say what the grant says', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const old = spec(w);
    await grantAndIssue(w, profile, old);
    const a = spec(w); // the grant says null, the request names a replaces
    expect((await postGrant(w.token, a.mandateId, await signedGrant(w, profile, a))).status).toBe(201);
    const r1 = await issue(w, mandateBody(w, profile, a, { replaces: old.authorizationId }));
    expect([r1.status, (await r1.json()).errors[0].reason]).toEqual([403, 'GRANT_MISMATCH']);
    const b = spec(w, { replaces: old.authorizationId }); // the grant names it, the request does not
    expect((await postGrant(w.token, b.mandateId, await signedGrant(w, profile, b))).status).toBe(201);
    const r2 = await issue(w, { ...mandateBody(w, profile, b), replaces: undefined });
    expect([r2.status, (await r2.json()).errors[0].reason]).toEqual([403, 'GRANT_MISMATCH']);
    expect((await issue(w, mandateBody(w, profile, b))).status).toBe(201);
  });
});

describe('the guards do not depend on the flag for an account that has or had a chain', () => {
  const reset = async (w: World) => {
    setIdentityResetAvailableForTests(true);
    const cookie = `hap-session=${await createSession(w.actor.user.id, 'email-link')}`;
    expect((await resetRoute.POST(req('/api/identity/reset', { headers: { cookie } }))).status).toBe(201);
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() });
    vi.setSystemTime(Date.now() + (RESET_DELAY_SECONDS + 1) * 1000);
    expect(await applyDueResets(w.actor.user.id)).toBe(1);
  };

  it('a server-made mandate for an account whose root DID was given up is refused, flag on or off', async () => {
    const w = await world('reset-account');
    const profile = await newProfile(w.actor.user.id, PERTX);
    await reset(w);
    const { rows } = await sql<{ did: string; root_did: string | null }>`select did, root_did from users where id = ${w.actor.user.id}`.execute(getDb());
    expect(rows[0].root_did).toBeNull();
    const s = spec(w);
    const cookie = `hap-session=${await createSession(w.actor.user.id, 'email-link')}`;
    for (const flag of ['on', '']) {
      process.env.SUVEREN_DEVICE_KEYS = flag;
      const res = await mandateRoute.POST(req('/api/as/mandate', { headers: { cookie }, body: { ...mandateBody(w, profile, s), did: rows[0].did, mandate_id: undefined, mandate_version: undefined, expires_at: undefined, ttl: 3600 } }));
      expect([res.status, await errCode(res), flag]).toEqual([403, 'MANDATE_GRANT_REQUIRED', flag]);
    }
    expect(await rowCount('authorizations', 'authorization_id', s.authorizationId)).toBe(0);
  });

  it('with the flag off a seeded mandate of a chain account gets no ticket', async () => {
    const w = await world('flagoff-ticket');
    const profile = await newProfile(w.actor.user.id, PERTX);
    const now = nowSec();
    const bounds = { profile: profile.id, charge_max: 100 };
    const boundsHash = computeBoundsHash(bounds, profile);
    const authz = mintAuthorizationId();
    await createAuthorization({ authorizationId: authz, boundsHash, contextHash: 'sha256:ctx', gateContentHashes: { intent: 'sha256:intent' }, profileId: profile.id, bounds, requiredDomains: [w.actor.user.id], deferredCommitmentDomains: [], createdAt: now, createdBy: w.actor.user.id, groupId: w.actor.group.id, commitmentMode: 'automatic', version: 1 });
    await addAttestedDomain(authz, w.actor.user.id);
    await publishAuthzAttestation({ authorizationId: authz, domain: w.actor.user.id, blob: await buildVerifyingMandateBlob(profile, boundsHash, 'sha256:ctx', now + 3600, { ownerDid: w.root.did, version: '0.8' }), expiresAt: now + 3600, publishedAt: now });
    process.env.SUVEREN_DEVICE_KEYS = '';
    const t = await ticketFor(w, profile, authz);
    expect([t.status, await errCode(t)]).toEqual([403, 'MANDATE_GRANT_REQUIRED']);
  });
});

describe('the sealed body goes on every path that ends a mandate', () => {
  /** A granted and issued mandate with a body, in `groupId`. */
  async function withBody(w: World, profile: Profile, groupId = w.actor.group.id) {
    const s = spec(w, { groupId });
    expect((await postBody(w, s.mandateId)).status).toBe(201);
    await grantAndIssue(w, profile, s);
    expect(await bodyRows(s.mandateId)).toBe(1);
    return s;
  }

  it('the revoke route, a device revoke, deleting the authorization', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const a = await withBody(w, profile);
    // An account with a device chain revokes through this route with a device session (an API key is refused).
    const res = await revokeRoute.POST(req(`/api/authorizations/${a.authorizationId}/revoke`, { headers: { authorization: `Bearer ${w.token}` }, body: {} }), { params: { id: a.authorizationId } });
    expect(res.status).toBe(201);
    expect(await bodyRows(a.mandateId)).toBe(0);
    const b = await withBody(w, profile);
    await deleteAuthorization(b.authorizationId, w.actor.user.id);
    expect(await bodyRows(b.mandateId)).toBe(0);
  });

  it('a new root DID taking effect', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const a = await withBody(w, profile);
    setIdentityResetAvailableForTests(true);
    const cookie = `hap-session=${await createSession(w.actor.user.id, 'email-link')}`;
    expect((await resetRoute.POST(req('/api/identity/reset', { headers: { cookie } }))).status).toBe(201);
    expect(await bodyRows(a.mandateId)).toBe(1); // not before it takes effect
    // the clock jumps 72 hours: keep the body from simply expiring, so the reset itself is what deletes it
    await sql`update mandate_bodies set expires_at = ${nowSec() + 30 * 24 * 3600} where mandate_id = ${a.mandateId}`.execute(getDb());
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() });
    vi.setSystemTime(Date.now() + (RESET_DELAY_SECONDS + 1) * 1000);
    expect(await applyDueResets(w.actor.user.id)).toBe(1);
    expect(await bodyRows(a.mandateId)).toBe(0);
  });

  it('leaving or being disabled (member side effects), removing the membership, and deleting the account', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const mkTeam = async () => {
      const { group } = await createGroup(`Team ${Math.random().toString(36).slice(2, 6)}`, w.actor.user.id);
      await setProfileConfig(group.id, profile.id, { approvers: [w.actor.user.id], grantors: [w.actor.user.id], approvals: 1 });
      return group;
    };
    const g1 = await mkTeam();
    const g2 = await mkTeam();
    const a = await withBody(w, profile, g1.id);
    const b = await withBody(w, profile, g2.id);
    await removeMember(g1.id, w.actor.user.id); // only that team's mandate loses its body
    expect([await bodyRows(a.mandateId), await bodyRows(b.mandateId)]).toEqual([0, 1]);
    const c = await withBody(w, profile, g2.id);
    await applyMemberSideEffects(g2.id, w.actor.user.id);
    expect([await bodyRows(b.mandateId), await bodyRows(c.mandateId)]).toEqual([0, 0]);
    const d = spec(w, { groupId: g2.id });
    expect((await postBody(w, d.mandateId)).status).toBe(201);
    expect(await deleteUser(w.actor.user.id)).toBe(true);
    expect(await bodyRows(d.mandateId)).toBe(0);
    expect(await rowCount('mandate_grants', 'mandate_id', b.mandateId)).toBe(0);
  });

  it('the expiry sweep also runs where chains are read (applyDueResets)', async () => {
    const w = await world();
    const id = crypto.randomUUID();
    expect((await postBody(w, id)).status).toBe(201);
    await sql`update mandate_bodies set expires_at = ${nowSec() - 5} where mandate_id = ${id}`.execute(getDb());
    expect(await bodyRows(id)).toBe(1);
    await applyDueResets(w.actor.user.id);
    expect(await bodyRows(id)).toBe(0);
  });
});

describe('what is refused at storage', () => {
  it('an expiry beyond the profile\'s max TTL, and a profile hash that is not the AS\'s', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const far = spec(w, { expiresAt: nowSec() + 10 * 365 * 24 * 3600 });
    const r = await postGrant(w.token, far.mandateId, await signedGrant(w, profile, far));
    expect([r.status, await errCode(r)]).toEqual([422, 'EXPIRES_BEYOND_MAX']);
    const s = spec(w);
    const bad = await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s, { add: { profile_hash: 'sha256:' + 'd'.repeat(64) } }));
    expect([bad.status, await errCode(bad)]).toEqual([409, 'PROFILE_HASH_MISMATCH']);
    expect(await rowCount('mandate_grants', 'mandate_id', far.mandateId) + (await rowCount('mandate_grants', 'mandate_id', s.mandateId))).toBe(0);
  });
});

describe('a body may come after its grant, within a window', () => {
  it('grant then body: accepted, lives to the signed expiry, never listed as prepared; after the window refused', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    expect((await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s))).status).toBe(201);
    expect((await postBody(w, s.mandateId)).status).toBe(201);
    const row = (await sql<{ expires_at: string }>`select expires_at from mandate_bodies where mandate_id = ${s.mandateId}`.execute(getDb())).rows[0];
    expect(Number(row.expires_at)).toBe(s.expiresAt);
    const listed = (await (await preparedRoute.GET(req('/x', { method: 'GET', headers: bearer(w.token) }))).json()).prepared;
    expect(listed.map((p: { mandate_id: string }) => p.mandate_id)).not.toContain(s.mandateId);
    expect(await errCode(await postBody(w, s.mandateId))).toBe('PREPARED_EXISTS');
    const late = spec(w);
    expect((await postGrant(w.token, late.mandateId, await signedGrant(w, profile, late))).status).toBe(201);
    await sql`update mandate_grants set stored_at = stored_at - 700 where mandate_id = ${late.mandateId}`.execute(getDb());
    const res = await postBody(w, late.mandateId);
    expect([res.status, await errCode(res)]).toEqual([409, 'GRANT_VERSION_REFUSED']);
    expect(await bodyRows(late.mandateId)).toBe(0);
  });
});

describe('receipts of a revoked mandate', () => {
  it('are refused', async () => {
    const w = await world();
    const gw = await addDevice(w);
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    const env = await signedGrant(w, profile, s);
    expect((await postGrant(w.token, s.mandateId, env)).status).toBe(201);
    expect((await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s, { op: 'revoke', version: 1 }))).status).toBe(201);
    const head = await headNow(w);
    const r = buildReceipt({ mandate_id: s.mandateId, mandate_version: 1, grant_hash: await grantHash(env.grant), key_id: gw.dev.record.key_id, chain_seq: head.seq, chain_head: head.hash, received_at: nowSec() });
    const res = await receiptsRoute.POST(req('/x', { body: { receipt: r, sig: await signObject(r, gw.dev.seed) }, headers: bearer(gw.token) }), ctx(s.mandateId));
    expect([res.status, await errCode(res)]).toEqual([409, 'MANDATE_REVOKED']);
  });
});

describe('a gateway session (bearer) on the issue, ticket and proposal routes of a chain account', () => {
  const asBearer = (w: World) => bearer(w.token);

  it('issues, tickets and files a proposal under a granted mandate', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const auto = spec(w);
    expect((await postGrant(w.token, auto.mandateId, await signedGrant(w, profile, auto))).status).toBe(201);
    const m = await mandateRoute.POST(req('/api/as/mandate', { headers: asBearer(w), body: mandateBody(w, profile, auto) }));
    expect(m.status, JSON.stringify(await m.clone().json())).toBe(201);
    const t = await ticketRoute.POST(req('/api/as/ticket', { headers: asBearer(w), body: { authorizationId: auto.authorizationId, profileId: profile.id, action: 'pay__charge', actionType: 'charge', executionContext: { charge_amount: 5 }, idempotencyKey: 'bearer-1' } }));
    expect(t.status, JSON.stringify(await t.clone().json())).toBe(201);

    const rev = spec(w, { mode: 'review' });
    await grantAndIssue(w, profile, rev);
    const hash = computeProposalContentHash({ amount: 5 });
    const prop = await proposalsRoute.POST(req('/api/proposals', { headers: asBearer(w), body: {
      authorization_id: rev.authorizationId, profile_id: profile.id, tool: 'pay__charge', action: 'pay__charge', actionType: 'charge', execution_context: {}, pending_domains: ['owner'],
      content: { v: 1, alg: 'HPKE-X25519-HKDF-SHA256-AES256GCM', ciphertext: b64uEncode(randomBytes(40)), hash, keys: { [w.actor.user.id]: wrapOf() }, encrypted_keys: { [w.root.did]: wrapOf() }, readers: [w.root.did], unreadable: [] },
      proposalContentHash: hash,
    } }));
    expect(prop.status, JSON.stringify(await prop.clone().json())).toBe(201);
  });

  it('a grant for another team (group id) does not carry a request for this one', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const { group } = await createGroup(`Team ${Math.random().toString(36).slice(2, 6)}`, w.actor.user.id);
    await setProfileConfig(group.id, profile.id, { approvers: [w.actor.user.id], grantors: [w.actor.user.id], approvals: 1 });
    const s = spec(w); // granted for the personal group
    expect((await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s))).status).toBe(201);
    const res = await mandateRoute.POST(req('/api/as/mandate', { headers: asBearer(w), body: mandateBody(w, profile, s, { group_id: group.id }) }));
    expect([res.status, (await res.json()).errors[0].reason]).toEqual([403, 'GRANT_MISMATCH']);
    expect(await rowCount('authorizations', 'authorization_id', s.authorizationId)).toBe(0);
  });
});

describe('grant field keys are computed on first use', () => {
  it('and name the members of the contract', async () => {
    const { grantFieldKeys } = await import('../lib/device-keys/mandate-grants');
    expect([...grantFieldKeys()]).toEqual([
      'above_cap_approvals', 'above_cap_approvers', 'above_cap_caps', 'authorization_id', 'bounds_hash', 'chain_dids', 'commitment_mode',
      'disclose_fields', 'execution_context_hash', 'expires_at', 'gate_content_hashes', 'group_id', 'intent_disclosure_hash', 'profile_hash',
      'profile_id', 'replaces', 'scope_hash', 'subjects_disclosed', 'version',
    ]);
  });
});

describe('review round: revoke reaches the authorization that was issued, and a blob needs its issuance', () => {
  it('a device revoke after a change that was stored but not issued ends the authorization that is live', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    await grantAndIssue(w, profile, s);
    const s2 = spec(w, { mandateId: s.mandateId, bounds: { charge_max: 20 }, replaces: s.authorizationId });
    expect((await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s2, { op: 'change', version: 2 }))).status).toBe(201);
    expect((await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s2, { op: 'revoke', version: 2 }))).status).toBe(201);
    expect(await rowCount('authorization_revocations', 'authorization_id', s.authorizationId)).toBe(1); // the live one, not only the grant's own
    const t = await ticketFor(w, profile, s.authorizationId);
    expect([t.status, await errCode(t)]).toEqual([403, 'MANDATE_REVOKED']);
  });

  it('a mandate blob with a valid AS signature and a stored matching grant, but never issued through the route, gets no ticket', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    const now = nowSec();
    const bounds = { profile: profile.id, ...s.bounds };
    const boundsHash = computeBoundsHash(bounds, profile);
    const fields = { ...fieldsOf(w, profile, s), execution_context_hash: 'sha256:ec' };
    expect((await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s, { fields }))).status).toBe(201);
    await createAuthorization({ authorizationId: s.authorizationId, boundsHash, contextHash: 'sha256:ctx', gateContentHashes: { intent: 'sha256:intent' }, profileId: profile.id, bounds, requiredDomains: [w.actor.user.id], deferredCommitmentDomains: [], createdAt: now, createdBy: w.actor.user.id, groupId: w.actor.group.id, commitmentMode: 'automatic', version: 1 });
    await addAttestedDomain(s.authorizationId, w.actor.user.id);
    await publishAuthzAttestation({ authorizationId: s.authorizationId, domain: w.actor.user.id, blob: await buildVerifyingMandateBlob(profile, boundsHash, 'sha256:ctx', s.expiresAt, { ownerDid: w.root.did, version: '0.8', mandateId: s.mandateId }), expiresAt: s.expiresAt, publishedAt: now });
    const t = await ticketFor(w, profile, s.authorizationId);
    expect([t.status, (await t.json()).errors[0].reason]).toEqual([403, 'NOT_ISSUED']);
  });
});

describe('review round 2', () => {
  it('a version issued later ends every older authorization of the mandate, even one with no issuance row, and an older version gets nothing', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    await grantAndIssue(w, profile, s);
    // the issuance row of version 1 is lost (a crash after publishing): the grant still names its authorization
    await sql`delete from mandate_issuances where mandate_id = ${s.mandateId}`.execute(getDb());
    const s2 = spec(w, { mandateId: s.mandateId, bounds: { charge_max: 20 }, replaces: s.authorizationId });
    expect((await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s2, { op: 'change', version: 2 }))).status).toBe(201);
    expect((await issue(w, mandateBody(w, profile, s2, { mandate_version: 2 }))).status).toBe(201);
    expect(await rowCount('authorization_revocations', 'authorization_id', s.authorizationId)).toBe(1);
    // the race: the old authorization is live again (its tombstone is gone); the guard still refuses it
    await sql`delete from authorization_revocations where authorization_id = ${s.authorizationId}`.execute(getDb());
    const now = nowSec();
    const bounds = { profile: profile.id, ...s.bounds };
    const boundsHash = computeBoundsHash(bounds, profile);
    await createAuthorization({ authorizationId: s.authorizationId, boundsHash, contextHash: 'sha256:ctx', gateContentHashes: { intent: 'sha256:intent' }, profileId: profile.id, bounds, requiredDomains: [w.actor.user.id], deferredCommitmentDomains: [], createdAt: now, createdBy: w.actor.user.id, groupId: w.actor.group.id, commitmentMode: 'automatic', version: 1 });
    await addAttestedDomain(s.authorizationId, w.actor.user.id);
    await sql`insert into mandate_issuances (mandate_id, mandate_version, user_id, authorization_id, issued_at) values (${s.mandateId}, 1, ${w.actor.user.id}, ${s.authorizationId}, ${now})`.execute(getDb());
    await publishAuthzAttestation({ authorizationId: s.authorizationId, domain: w.actor.user.id, blob: await buildVerifyingMandateBlob(profile, boundsHash, 'sha256:ctx', s.expiresAt, { ownerDid: w.root.did, version: '0.8', mandateId: s.mandateId }), expiresAt: s.expiresAt, publishedAt: now });
    const t = await ticketFor(w, profile, s.authorizationId);
    expect([t.status, (await t.json()).errors[0].reason]).toEqual([403, 'SUPERSEDED']);
  });

  it('a change of mode, or of carrying above-cap approvers, names a new authorization; under it the mandate issues', async () => {
    const w = await world();
    const bob = await world('mode-bob');
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w, { mode: 'review' });
    await grantAndIssue(w, profile, s);
    const above = { mode: 'review_above_cap' as const, caps: { charge_max: 5 }, approvers: [bob.root.did], approvals: 1 };
    const same = await postGrant(w.token, s.mandateId, await signedGrant(w, profile, { ...s, ...above }, { op: 'change', version: 2 }));
    expect([same.status, await errCode(same)]).toEqual([409, 'CHANGE_NOT_ISSUABLE']);
    const auto = await postGrant(w.token, s.mandateId, await signedGrant(w, profile, { ...s, mode: 'automatic' }, { op: 'change', version: 2 }));
    expect([auto.status, await errCode(auto)]).toEqual([409, 'CHANGE_NOT_ISSUABLE']);
    const s2 = spec(w, { mandateId: s.mandateId, replaces: s.authorizationId, ...above });
    expect((await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s2, { op: 'change', version: 2 }))).status).toBe(201);
    const m = await issue(w, mandateBody(w, profile, s2, { mandate_version: 2 }));
    expect(m.status, JSON.stringify(await m.clone().json())).toBe(201);
    expect(decodeMandateBlob((await m.json()).blob).payload.commitment_mode).toBe('review_above_cap');
  });

  it('a revoke that lands while the mandate is being issued ends the new authorization before it goes live', async () => {
    const { endIfRevokedMeanwhile } = await import('../lib/device-keys/mandate-grants');
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    expect((await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s))).status).toBe(201);
    expect(await endIfRevokedMeanwhile({ mandateId: s.mandateId, authorizationId: s.authorizationId, userId: w.actor.user.id })).toBe(false);
    expect(await rowCount('authorization_revocations', 'authorization_id', s.authorizationId)).toBe(0);
    expect((await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s, { op: 'revoke', version: 1 }))).status).toBe(201);
    await sql`delete from authorization_revocations where authorization_id = ${s.authorizationId}`.execute(getDb()); // the revoke came before the authorization existed
    expect(await endIfRevokedMeanwhile({ mandateId: s.mandateId, authorizationId: s.authorizationId, userId: w.actor.user.id })).toBe(true);
    expect(await rowCount('authorization_revocations', 'authorization_id', s.authorizationId)).toBe(1);
  });

  it('a failing body deletion cannot leave a legacy revoke half done: nothing is written and the call can be repeated', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const s = spec(w);
    await grantAndIssue(w, profile, s);
    const call = () => revokeRoute.POST(req(`/api/authorizations/${s.authorizationId}/revoke`, { headers: { authorization: `Bearer ${w.token}` }, body: {} }), { params: { id: s.authorizationId } });
    await sql`alter table mandate_bodies rename to mandate_bodies_gone`.execute(getDb());
    try {
      const failed = await call().catch(() => null);
      expect(failed === null || failed.status === 500).toBe(true);
    } finally {
      await sql`alter table mandate_bodies_gone rename to mandate_bodies`.execute(getDb());
    }
    expect(await rowCount('authorization_revocations', 'authorization_id', s.authorizationId)).toBe(0);
    expect((await call()).status).toBe(201);
  });

  it('says plainly that an expiry is already in the past', async () => {
    const w = await world();
    const profile = await newProfile(w.actor.user.id, PERTX);
    const past = spec(w, { expiresAt: nowSec() - 60 });
    const g = await postGrant(w.token, past.mandateId, await signedGrant(w, profile, past));
    expect([g.status, await errCode(g)]).toEqual([409, 'MANDATE_EXPIRED']);
    expect((await g.json()).errors[0].message).toContain('already in the past');
    const s = spec(w);
    expect((await postGrant(w.token, s.mandateId, await signedGrant(w, profile, s))).status).toBe(201);
    const r = await issue(w, mandateBody(w, profile, s, { expires_at: nowSec() - 60 }));
    expect([r.status, (await r.json()).errors[0].message]).toEqual([422, expect.stringContaining('already in the past')]);
  });
});
