/**
 * Device keys: a new root DID without the recovery code
 * against a
 * real Postgres through the real route handlers. The application clock is moved with
 * fake Date (setTimeout and friends stay real).
 *
 * Cancels are real: signed with the device key (and its check) as hap-core 0.15.0's
 * `suveren-identity-cancel`, verified by the real verifier. The request route itself stays closed
 * in production (GATEWAY_RESET_ALARM_EXISTS is false); these tests open it with a test seam.
 */
import { computeProposalContentHash } from '@humanagencyp/hap-core';
import { setGroupLimits } from '../lib/limits-store';
import { describe, it, expect, afterEach, vi } from 'vitest';
import type { BoundDef } from './store-contract/harness';
import { NextRequest } from 'next/server';
import { webcrypto } from 'node:crypto';
import { sql } from 'kysely';
import { asBeforeTheChain } from './helpers/device-chain';
import {
  b64uEncode,
  buildEntry,
  buildSignin,
  deriveRootKey,
  ecdsaRawToDer,
  ed25519PublicKey,
  entryHash,
  keyIdOf,
  randomBytes,
  signEntry,
  signObject,
  buildIdentityCancel,
  objectHash,
  type ChainEntry,
  type CheckKey,
  type DeviceRecord,
} from '@humanagencyp/hap-core/device-keys';

process.env.SUVEREN_DEVICE_KEYS = 'on';

const chainRoute = await import('../app/api/devices/chain/route');
const challengeRoute = await import('../app/api/devices/challenge/route');
const sessionRoute = await import('../app/api/devices/session/route');
const enrolRoute = await import('../app/api/enrolment-codes/route');
const authSessionRoute = await import('../app/api/auth/session/route');
const resetRoute = await import('../app/api/identity/reset/route');
const cancelRoute = await import('../app/api/identity/reset/cancel/route');
const overrideRoute = await import('../app/api/admin/identity-resets/[id]/override/route');
const confirmRoute = await import('../app/api/admin/identity-resets/[id]/override/confirm/route');
const { registerUser, generateApiKey, getUserByDid, getUserById } = await import('../lib/users');
const { createSession } = await import('../lib/session');
const { getDb } = await import('../lib/db');
const { createGroup, addMemberDirect, disableMember } = await import('../lib/groups-store');
const { setDeviceEventMailSenderForTests, resetDeviceEventMailLimitForTests } = await import('../lib/device-keys/device-event-mail');
const mails: Array<{ to: string; subject: string; text: string }> = [];
setDeviceEventMailSenderForTests(async (to, m) => { mails.push({ to: to.email, ...m }); });
const { setIdentityResetNoticeSink } = await import('../lib/device-keys/device-notices');
const { setIdentityResetAvailableForTests } = await import('../lib/device-keys/identity-cancel');
const { getPublicKeyHex } = await import('../lib/keys');
const { applyDueResets, cancelReset, mandateOwnerIdentityEnded, RESET_DELAY_SECONDS } = await import('../lib/device-keys/identity-reset');
const mandateRoute = await import('../app/api/as/mandate/route');
const pubkeysRoute = await import('../app/api/groups/[id]/profile-config/[profileId]/approvers/pubkeys/route');
const { newActor, newProfile, grant, propose: proposeVia, approve: approveVia, reject: rejectVia, resolve: resolveVia, ticket: ticketVia } = await import('./store-contract/harness');
const proposalApproveRoute = await import('../app/api/proposals/[id]/approve/route');
const proposalRejectRoute = await import('../app/api/proposals/[id]/reject/route');
const userPubkeyRoute = await import('../app/api/users/[userId]/pubkey/route');
const proposalsRoute = await import('../app/api/proposals/route');
const proposalByIdRoute = await import('../app/api/proposals/[id]/route');
const adminTransferRoute = await import('../app/api/groups/[id]/admin-transfer/route');
const confirmIdentityRoute = await import('../app/api/groups/[id]/members/[userId]/confirm-identity/route');
const supportConfirmRoute = await import('../app/api/admin/groups/[id]/members/[userId]/identity-confirmation/route');
const supportConfirmConfirmRoute = await import('../app/api/admin/groups/[id]/members/[userId]/identity-confirmation/confirm/route');
const { identityCode } = await import('@humanagencyp/hap-core/device-keys');
const ticketRoute = await import('../app/api/as/ticket/route');
const { mintAuthorizationId, createAuthorization, addAttestedDomain, publishAuthzAttestation } = await import('../lib/authz-store');
const { buildVerifyingMandateBlob } = await import('./helpers/mandate-blob');
const { setProfileConfig } = await import('../lib/profile-config-store');
const { setPubkey } = await import('../lib/pubkey-store');
const { computeProfileHash, computeBoundsHash, computeExecutionContextHash, decodeMandateBlob } = await import('@humanagencyp/hap-core');
const { eligibleApproverIds, confirmMemberRootDid } = await import('../lib/device-keys/approver-confirmation');

// ── key material ─────────────────────────────────────────────────────────────

interface Device {
  seed: Uint8Array;
  record: DeviceRecord;
  checkPriv: webcrypto.CryptoKey | null;
}

async function platformCheckKey(): Promise<{ check: CheckKey; priv: webcrypto.CryptoKey }> {
  const kp = (await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])) as webcrypto.CryptoKeyPair;
  const raw = new Uint8Array(await webcrypto.subtle.exportKey('raw', kp.publicKey));
  return { check: { type: 'platform', pub: b64uEncode(raw) }, priv: kp.privateKey };
}

async function newDevice(opts: { check?: boolean; kind?: 'gateway' | 'approve-app'; label?: string } = {}): Promise<Device> {
  const seed = randomBytes(32);
  const signPub = await ed25519PublicKey(seed);
  const readPub = randomBytes(32);
  let check: CheckKey | null = null;
  let checkPriv: webcrypto.CryptoKey | null = null;
  if (opts.check !== false) {
    const c = await platformCheckKey();
    check = c.check;
    checkPriv = c.priv;
  }
  const record: DeviceRecord = {
    key_id: await keyIdOf(signPub),
    sign_pub: b64uEncode(signPub),
    read_pub: b64uEncode(readPub),
    kind: opts.kind ?? 'gateway',
    label: opts.label ?? `Computer ${Math.random().toString(36).slice(2, 6)}`,
    keystore: 'platform',
    check,
  };
  return { seed, record, checkPriv };
}

/** A platform check: ECDSA P-256 over the 32 digest bytes of the entry hash, DER. */
async function checkOver(priv: webcrypto.CryptoKey, hash: string): Promise<{ signature: string }> {
  const digest = Buffer.from(hash.slice('sha256:'.length), 'hex');
  const raw = new Uint8Array(await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, priv, digest));
  return { signature: b64uEncode(ecdsaRawToDer(raw)) };
}

async function newRoot() {
  return deriveRootKey(randomBytes(16));
}

type Root = Awaited<ReturnType<typeof newRoot>>;

async function genesisEntry(root: Root, first: Device): Promise<ChainEntry> {
  const e = buildEntry({ root_did: root.did, seq: 0, prev: null, op: 'genesis', created_at: 1794000000, signer: 'root', device: first.record });
  const h = await entryHash(e);
  e.sigs = [await signEntry(e, 'root', root.privateSeed), await signEntry(e, first.record.key_id, first.seed)];
  if (first.checkPriv) e.checks = [{ by: first.record.key_id, check: await checkOver(first.checkPriv, h) }];
  return e;
}

/** An `add` of `joiner` by `admitter`, each with its signature and check. */
async function addEntry(root: Root, prev: ChainEntry, admitter: Device, joiner: Device, opts: { admitterCheck?: 'own' | 'none' | Device } = {}): Promise<ChainEntry> {
  const e = buildEntry({
    root_did: root.did, seq: prev.seq + 1, prev: await entryHash(prev), op: 'add', created_at: 1794000100,
    signer: admitter.record.key_id, device: joiner.record,
  });
  const h = await entryHash(e);
  e.sigs = [await signEntry(e, admitter.record.key_id, admitter.seed), await signEntry(e, joiner.record.key_id, joiner.seed)];
  const checks: ChainEntry['checks'] = [];
  const mode = opts.admitterCheck ?? 'own';
  if (mode === 'own') checks.push({ by: admitter.record.key_id, check: await checkOver(admitter.checkPriv!, h) });
  else if (mode !== 'none') checks.push({ by: admitter.record.key_id, check: await checkOver(mode.checkPriv!, h) });
  if (joiner.checkPriv) checks.push({ by: joiner.record.key_id, check: await checkOver(joiner.checkPriv, h) });
  e.checks = checks;
  return e;
}

async function removeEntry(root: Root, prev: ChainEntry, signer: Device, target: Device, withCheck: boolean): Promise<ChainEntry> {
  const e = buildEntry({
    root_did: root.did, seq: prev.seq + 1, prev: await entryHash(prev), op: 'remove', created_at: 1794000200,
    signer: signer.record.key_id, target: target.record.key_id,
  });
  const h = await entryHash(e);
  e.sigs = [await signEntry(e, signer.record.key_id, signer.seed)];
  e.checks = withCheck && signer.record.key_id !== target.record.key_id ? [{ by: signer.record.key_id, check: await checkOver(signer.checkPriv!, h) }] : [];
  return e;
}

// ── HTTP helpers ─────────────────────────────────────────────────────────────

function req(url: string, init: { method?: string; body?: unknown; headers?: Record<string, string> } = {}): NextRequest {
  return new NextRequest(`http://localhost${url}`, {
    method: init.method ?? 'POST',
    headers: { 'content-type': 'application/json', ...(init.headers ?? {}) },
    body: init.body === undefined ? undefined : JSON.stringify(init.body),
  });
}

async function errCode(res: Response): Promise<string> {
  const b = await res.json();
  return b.errors?.[0]?.code;
}

async function newAccount() {
  const { user } = await registerUser('Alice Example', `a${Math.random().toString(36).slice(2)}@example.com`);
  return user;
}

async function emailLinkCookie(userId: string): Promise<string> {
  return `hap-session=${await createSession(userId, 'email-link')}`;
}

async function enrolmentCode(userId: string): Promise<string> {
  const res = await enrolRoute.POST(req('/api/enrolment-codes', { headers: { cookie: await emailLinkCookie(userId) } }));
  expect(res.status).toBe(201);
  return (await res.json()).code;
}

async function postEntry(entry: unknown, extra: Record<string, unknown> = {}, token?: string): Promise<Response> {
  return chainRoute.POST(req('/api/devices/chain', {
    body: { entry, ...extra },
    headers: token ? { authorization: `Bearer ${token}` } : {},
  }));
}

/** A fresh account with a one-entry chain whose first device is a computer with Touch ID. */
async function enrolled() {
  const user = await newAccount();
  const root = await newRoot();
  const first = await newDevice();
  const g = await genesisEntry(root, first);
  const res = await postEntry(g, { enrolment_code: await enrolmentCode(user.id) });
  expect(res.status).toBe(201);
  return { user, root, first, g };
}

async function signInAs(root: Root, dev: Device, head: { seq: number; hash: string }, tweak: (s: Record<string, unknown>) => void | Promise<void> = () => {}): Promise<Response> {
  // A caller address of its own: the per-caller challenge limit is shared by every test file of a run.
  const ch = await challengeRoute.POST(req('/api/devices/challenge', {
    body: { key_id: dev.record.key_id }, headers: { 'x-forwarded-for': `10.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}` },
  }));
  expect(ch.status).toBe(200);
  const { nonce, aud } = await ch.json();
  const signin = buildSignin({
    aud, root_did: root.did, key_id: dev.record.key_id, nonce,
    chain_seq: head.seq, chain_head: head.hash, issued_at: Math.floor(Date.now() / 1000),
  }) as unknown as Record<string, unknown>;
  await tweak(signin);
  const sig = await signObject(signin, dev.seed);
  return sessionRoute.POST(req('/api/devices/session', { body: { signin, sig } }));
}

async function headOf(entry: ChainEntry) {
  return { seq: entry.seq, hash: await entryHash(entry) };
}


/** A root-signed `add` of `joiner` (no granting device involved). */
async function rootAddEntry(root: Root, prev: ChainEntry, joiner: Device): Promise<ChainEntry> {
  const e = buildEntry({
    root_did: root.did, seq: prev.seq + 1, prev: await entryHash(prev), op: 'add', created_at: 1794000410,
    signer: 'root', device: joiner.record,
  });
  const h = await entryHash(e);
  e.sigs = [await signEntry(e, 'root', root.privateSeed), await signEntry(e, joiner.record.key_id, joiner.seed)];
  if (joiner.checkPriv) e.checks = [{ by: joiner.record.key_id, check: await checkOver(joiner.checkPriv, h) }];
  return e;
}


async function deviceRow(keyId: string) {
  const { rows } = await sql<{ removed_seq: number | null }>`select removed_seq from devices where key_id = ${keyId}`.execute(getDb());
  return rows[0];
}

async function sessionCount(keyId: string): Promise<number> {
  const { rows } = await sql<{ n: string }>`select count(*)::text as n from sessions where device_key_id = ${keyId}`.execute(getDb());
  return Number(rows[0].n);
}

const HOUR = 3600;
const DAY = 24 * HOUR;

async function postEntryRaw(entry: unknown, extra: Record<string, unknown> = {}, headers: Record<string, string> = {}): Promise<Response> {
  return chainRoute.POST(req('/api/devices/chain', { body: { entry, ...extra }, headers }));
}

/** A root-signed entry as the recovery hand-off appends it (the chain route no longer takes one). */
async function viaEmailLink(entry: unknown, userId: string): Promise<Response> {
  try {
    const { head } = await (await import('../lib/device-keys/chain-store')).appendEntry(entry, { emailLink: { userId } });
    return Response.json({ head }, { status: 201 });
  } catch (e) {
    return (await import('../lib/device-keys/errors')).deviceErrorResponse(e);
  }
}

/** Seconds of the application clock. */
const nowSec = () => Math.floor(Date.now() / 1000);

// The gate is open for these tests (the default is closed: see 'the request is not available yet').
setIdentityResetAvailableForTests(true);

afterEach(() => {
  vi.useRealTimers();
  process.env.SUVEREN_DEVICE_KEYS = 'on';
});

/** Move the application clock forward by `seconds` (only Date is faked). */
function advance(seconds: number): void {
  vi.useFakeTimers({ toFake: ['Date'], now: Date.now() });
  vi.setSystemTime(Date.now() + seconds * 1000);
}

const events: Array<Record<string, unknown>> = [];
setIdentityResetNoticeSink((n) => { events.push(n as unknown as Record<string, unknown>); });

async function requestNew(userId: string, headers: Record<string, string> = {}): Promise<Response> {
  return resetRoute.POST(req('/api/identity/reset', { headers: { cookie: await emailLinkCookie(userId), ...headers } }));
}

async function tokenOf(root: Root, dev: Device, head: { seq: number; hash: string }): Promise<string> {
  const res = await signInAs(root, dev, head);
  expect(res.status).toBe(200);
  return (await res.json()).token;
}

async function userIdOfRoot(root: Root): Promise<string> {
  const { rows } = await sql<{ id: string }>`select id from users where root_did = ${root.did}`.execute(getDb());
  if (!rows[0]) throw new Error('no account for this root');
  return rows[0].id;
}

let cancelCaller = 0;

interface CancelOpts {
  /** override pieces of the signed object */
  aud?: string; issuedAt?: number; objectRequestId?: string; chainSeq?: number; chainHead?: string; rootDid?: string;
  /** the key that actually signs (default: the device named in the object) */
  signWith?: Device;
  /** the check: 'own' (default when the device has one), 'none', 'other' (a check by another device's check key) */
  check?: 'own' | 'none' | 'other';
  otherCheck?: Device;
  headers?: Record<string, string>;
}

/** The signed cancel object and its envelope, built the way a device would. */
async function signedCancel(requestId: string, root: Root, dev: Device, o: CancelOpts = {}) {
  const userId = await userIdOfRoot(root).catch(() => null);
  const { rows } = userId
    ? await sql<{ seq: number; entry_hash: string }>`select seq, entry_hash from device_chain_entries where user_id = ${userId} order by seq desc limit 1`.execute(getDb())
    : { rows: [] as Array<{ seq: number; entry_hash: string }> };
  const cancel = buildIdentityCancel({
    aud: o.aud ?? await getPublicKeyHex(),
    root_did: o.rootDid ?? root.did,
    key_id: dev.record.key_id,
    request_id: o.objectRequestId ?? requestId,
    chain_seq: o.chainSeq ?? rows[0]?.seq ?? 0,
    chain_head: o.chainHead ?? rows[0]?.entry_hash ?? 'sha256:' + '0'.repeat(64),
    issued_at: o.issuedAt ?? nowSec(),
  });
  const sig = await signObject(cancel, (o.signWith ?? dev).seed);
  const mode = o.check ?? 'own';
  let check: { signature: string } | undefined;
  if (mode === 'own' && dev.checkPriv) check = await checkOver(dev.checkPriv, await objectHash(cancel));
  if (mode === 'other') check = await checkOver((o.otherCheck ?? dev).checkPriv!, await objectHash(cancel));
  return { cancel, sig, ...(check ? { check } : {}) };
}

/** A cancel with NO session: the signed object is the authentication. */
async function cancelWith(requestId: string, dev: Device, root: Root, o: CancelOpts = {}, extra: Record<string, unknown> = {}): Promise<Response> {
  cancelCaller += 1;
  return cancelRoute.POST(req('/api/identity/reset/cancel', {
    body: { request_id: requestId, ...(await signedCancel(requestId, root, dev, o)), ...extra },
    headers: { 'x-forwarded-for': `10.9.${Math.floor(cancelCaller / 250)}.${cancelCaller % 250}`, ...(o.headers ?? {}) },
  }));
}

async function resetRow(id: string) {
  const { rows } = await sql<Record<string, any>>`select * from identity_resets where id = ${id}`.execute(getDb());
  return rows[0];
}

async function userRow(id: string) {
  const { rows } = await sql<{ did: string; previous_did: string | null; root_did: string | null }>`select did, previous_did, root_did from users where id = ${id}`.execute(getDb());
  return rows[0];
}

async function liveEntries(userId: string): Promise<number> {
  const { rows } = await sql<{ n: string }>`select count(*)::text as n from device_chain_entries where user_id = ${userId}`.execute(getDb());
  return Number(rows[0].n);
}

async function historyEntries(userId: string): Promise<number> {
  const { rows } = await sql<{ n: string }>`select count(*)::text as n from device_chain_history where user_id = ${userId}`.execute(getDb());
  return Number(rows[0].n);
}

async function adminAccount() {
  const u = await newAccount();
  return { user: u, key: await generateApiKey(u.id) }; // the key is only here to show an API key is refused
}

type Hdr = Record<string, string>;
type Admin = { user: { id: string } };
const ovUrl = (id: string) => `/api/admin/identity-resets/${id}/override`;

/**
 * A fresh `browser` dashboard session of the admin, opened with a passkey (administrators act only after a passkey
 * sign-in, lib/admin-passkey.ts); created at call time: the clock moves in these tests.
 */
async function browserCookie(admin: Admin | null): Promise<Hdr> {
  return admin ? { cookie: `hap-session=${await createSession(admin.user.id, 'browser', 'passkey')}` } : {};
}

/** Step 1: admin 1 proposes. */
async function propose(id: string, admin: Admin | null, body: unknown, headers: Hdr = {}): Promise<Response> {
  return overrideRoute.POST(req(ovUrl(id), { body, headers: { ...(await browserCookie(admin)), ...headers } }), { params: Promise.resolve({ id }) });
}
/** Step 2: admin 2 confirms, in their own session. */
async function confirm(id: string, admin: Admin | null, headers: Hdr = {}): Promise<Response> {
  return confirmRoute.POST(req(`${ovUrl(id)}/confirm`, { headers: { ...(await browserCookie(admin)), ...headers } }), { params: Promise.resolve({ id }) });
}
async function withdraw(id: string, admin: Admin | null, headers: Hdr = {}): Promise<Response> {
  return overrideRoute.DELETE(req(ovUrl(id), { method: 'DELETE', headers: { ...(await browserCookie(admin)), ...headers } }), { params: Promise.resolve({ id }) });
}

/**
 * A chain account's mandate stands on a device grant. These tests are about the new root DID, not about grants, and
 * they start from a mandate issued the way a released gateway issues one, so the "before" steps run as before the chain existed (its root DID emptied for the call).
 */
async function legacy<T>(userId: string, fn: () => Promise<T>): Promise<T> {
  return asBeforeTheChain(userId, fn);
}

describe('the flag', () => {
  it('is off: every route of step 16 answers 404 and nothing is written', async () => {
    const { user } = await enrolled();
    process.env.SUVEREN_DEVICE_KEYS = 'off';
    expect((await requestNew(user.id)).status).toBe(404);
    expect((await resetRoute.GET(req('/api/identity/reset', { method: 'GET' }))).status).toBe(404);
    expect((await cancelRoute.POST(req('/api/identity/reset/cancel', { body: {} }))).status).toBe(404);
    expect((await propose('x', null, {})).status).toBe(404);
    expect((await confirm('x', null)).status).toBe(404);
    expect((await withdraw('x', null)).status).toBe(404);
    const { rows } = await sql<{ n: string }>`select count(*)::text as n from identity_resets where user_id = ${user.id}`.execute(getDb());
    expect(rows[0].n).toBe('0');
  });
});

describe('request a new root DID', () => {
  it('an email-link session alone starts it; effective after 72 hours; every device is told', async () => {
    const { user, root, first, g } = await enrolled();
    const second = await newDevice();
    const a = await addEntry(root, g, first, second);
    const tok = await tokenOf(root, first, await headOf(g));
    expect((await postEntry(a, {}, tok)).status).toBe(201);
    events.length = 0;

    const t0 = nowSec();
    const res = await requestNew(user.id);
    expect(res.status).toBe(201);
    const { request } = await res.json();
    expect(request.state).toBe('open');
    expect(request.effective_at - request.requested_at).toBe(72 * HOUR);
    expect(Math.abs(request.requested_at - t0)).toBeLessThan(5);
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ userId: user.id, kind: 'requested', resetId: request.id, effectiveAt: request.effective_at, accountEmail: user.email });
    // The person hears of it by email too, with when it takes effect and how to cancel.
    const reqMails = mails.filter((m) => m.subject === 'Suveren - someone asked for a new identity for your account');
    expect(reqMails).toHaveLength(1);
    expect(reqMails[0].to).toBe(user.email);
    expect(reqMails[0].text).toContain('cancel the request');
    expect([...(events[0].recipientKeyIds as string[])].sort()).toEqual([first.record.key_id, second.record.key_id].sort());
    // nothing else changed
    expect((await userRow(user.id)).root_did).toBe(root.did);
    expect(await liveEntries(user.id)).toBe(2);
  });

  it('is refused without an email-link session: no cookie, device session, account-key session, expired link', async () => {
    const { user, root, first, g } = await enrolled();
    const token = await tokenOf(root, first, await headOf(g));
    const apiKey = await generateApiKey(user.id);
    const login = await authSessionRoute.POST(new NextRequest('http://localhost/api/auth/session', { method: 'POST', headers: { 'x-api-key': apiKey } }));
    const browserCookie = /hap-session=[^;]+/.exec(login.headers.get('set-cookie') ?? '')![0];
    const bare = await resetRoute.POST(req('/api/identity/reset'));
    expect([bare.status, await errCode(bare)]).toEqual([401, 'EMAIL_LINK_SESSION_REQUIRED']);
    const dev = await resetRoute.POST(req('/api/identity/reset', { headers: { authorization: `Bearer ${token}` } }));
    expect([dev.status, await errCode(dev)]).toEqual([401, 'EMAIL_LINK_SESSION_REQUIRED']);
    const br = await resetRoute.POST(req('/api/identity/reset', { headers: { cookie: browserCookie } }));
    expect([br.status, await errCode(br)]).toEqual([401, 'EMAIL_LINK_SESSION_REQUIRED']);
    const cookie = await emailLinkCookie(user.id);
    await sql`update sessions set expires_at = 1 where token = ${cookie.slice('hap-session='.length)}`.execute(getDb());
    const old = await resetRoute.POST(req('/api/identity/reset', { headers: { cookie } }));
    expect([old.status, await errCode(old)]).toEqual([401, 'EMAIL_LINK_SESSION_REQUIRED']);
    const { rows } = await sql<{ n: string }>`select count(*)::text as n from identity_resets where user_id = ${user.id}`.execute(getDb());
    expect(rows[0].n).toBe('0');
  });

  it('refuses a cross-site post that carries the cookie, and writes nothing', async () => {
    const { user } = await enrolled();
    for (const headers of [{ 'sec-fetch-site': 'cross-site' }, { origin: 'https://evil.example' }] as Array<Record<string, string>>) {
      const res = await requestNew(user.id, headers);
      expect([res.status, await errCode(res)]).toEqual([403, 'CROSS_SITE']);
    }
    const { rows } = await sql<{ n: string }>`select count(*)::text as n from identity_resets where user_id = ${user.id}`.execute(getDb());
    expect(rows[0].n).toBe('0');
    expect((await requestNew(user.id, { 'sec-fetch-site': 'same-origin' })).status).toBe(201);
  });

  it('needs a chain to replace: an account without one gets 409 NO_CHAIN', async () => {
    const user = await newAccount();
    const res = await requestNew(user.id);
    expect([res.status, await errCode(res)]).toEqual([409, 'NO_CHAIN']);
  });

  it('one open request per account: the second gets 409 RESET_OPEN, also when two arrive together', async () => {
    const a = await enrolled();
    expect((await requestNew(a.user.id)).status).toBe(201);
    const again = await requestNew(a.user.id);
    expect([again.status, await errCode(again.clone())]).toEqual([409, 'RESET_OPEN']);
    expect((await again.json()).errors[0].request_id).toBe((await sql<{ id: string }>`select id from identity_resets where user_id = ${a.user.id}`.execute(getDb())).rows[0].id);

    const b = await enrolled();
    const both = await Promise.all([requestNew(b.user.id), requestNew(b.user.id)]);
    expect(both.map((r) => r.status).sort()).toEqual([201, 409]);
    const loser = both.find((r) => r.status === 409)!;
    expect(await errCode(loser)).toBe('RESET_OPEN');
    const { rows } = await sql<{ n: string }>`select count(*)::text as n from identity_resets where user_id = ${b.user.id} and state = 'open'`.execute(getDb());
    expect(rows[0].n).toBe('1');
  });

  it('the status route shows only the session\'s own account', async () => {
    const a = await enrolled();
    const b = await enrolled();
    await requestNew(a.user.id);
    const mine = await resetRoute.GET(req('/api/identity/reset', { method: 'GET', headers: { cookie: await emailLinkCookie(a.user.id) } }));
    expect((await mine.json()).request).toMatchObject({ state: 'open' });
    const theirs = await resetRoute.GET(req('/api/identity/reset', { method: 'GET', headers: { cookie: await emailLinkCookie(b.user.id) } }));
    expect((await theirs.json()).request).toBeNull();
    const anon = await resetRoute.GET(req('/api/identity/reset', { method: 'GET' }));
    expect(anon.status).toBe(401);
  });
});

describe('a request whose account is gone', () => {
  it('deleteUser removes the account\'s requests with it', async () => {
    const { deleteUser } = await import('../lib/users');
    const { user } = await enrolled();
    const { request } = await (await requestNew(user.id)).json();
    expect((await resetRow(request.id)).state).toBe('open');
    expect(await deleteUser(user.id)).toBe(true);
    expect(await resetRow(request.id)).toBeUndefined();
  });

  it('the foreign key (migration 032): a request for no account is refused, and an account row deleted directly takes its requests', async () => {
    const t = Math.floor(Date.now() / 1000);
    await expect(sql`
      insert into identity_resets (id, user_id, state, requested_at, effective_at, old_root_did, old_head_seq, old_head_hash)
      values (${'rst-x-' + crypto.randomUUID()}, ${'usr-none-' + crypto.randomUUID()}, 'open', ${t}, ${t}, 'did:key:x', 0, 'x')
    `.execute(getDb())).rejects.toThrow(/identity_resets_user_fk/);
    const { user } = await enrolled();
    const { request } = await (await requestNew(user.id)).json();
    await sql`delete from users where id = ${user.id}`.execute(getDb());
    expect(await resetRow(request.id)).toBeUndefined();
  });

  it('an orphaned open request does not stop the account-wide sweep: it is closed, the others still apply', async () => {
    const { user } = await enrolled();
    const { request } = await (await requestNew(user.id)).json();
    const orphanId = `rst-orphan-${crypto.randomUUID()}`;
    const t = Math.floor(Date.now() / 1000);
    // Since migration 032 a foreign key keeps such a row out; this one is written past it (replica mode skips the
    // check), the way a row could exist from before the key: the sweep must still not stop on it.
    await getDb().transaction().execute(async (trx) => {
      await sql`set local session_replication_role = replica`.execute(trx);
      await sql`
        insert into identity_resets (id, user_id, state, requested_at, effective_at, old_root_did, old_head_seq, old_head_hash)
        values (${orphanId}, ${'usr-gone-' + crypto.randomUUID()}, 'open', ${t}, ${t}, 'did:key:gone', 0, 'gone')
      `.execute(trx);
    });
    advance(RESET_DELAY_SECONDS + 1);
    expect(await applyDueResets()).toBeGreaterThanOrEqual(1);
    expect((await resetRow(request.id)).state).toBe('applied');
    expect((await resetRow(orphanId)).state).toBe('cancelled');
    await expect(applyDueResets()).resolves.toBeTypeOf('number'); // the orphan is not met again: no throw
    expect((await resetRow(orphanId)).state).toBe('cancelled');
  });
});

describe('it takes effect after 72 hours', () => {
  it('not a second early; then a new empty chain state, the old chain as history, sessions ended', async () => {
    const { user, root, first, g } = await enrolled();
    const second = await newDevice();
    const a = await addEntry(root, g, first, second);
    const tok = await tokenOf(root, first, await headOf(g));
    expect((await postEntry(a, {}, tok)).status).toBe(201);
    const tok2 = await tokenOf(root, second, await headOf(a));
    const before = await userRow(user.id);
    const { request } = await (await requestNew(user.id)).json();

    advance(RESET_DELAY_SECONDS - 5);
    expect(await applyDueResets()).toBe(0);
    expect((await userRow(user.id)).root_did).toBe(root.did);
    expect(await liveEntries(user.id)).toBe(2);
    expect((await resetRow(request.id)).state).toBe('open');

    events.length = 0;
    mails.length = 0; resetDeviceEventMailLimitForTests();
    advance(5);
    expect(await applyDueResets(user.id)).toBe(1);
    expect(mails.filter((m) => m.subject === 'Suveren - your account has a new identity')).toHaveLength(1);
    expect(await applyDueResets(user.id)).toBe(0); // idempotent
    const after = await userRow(user.id);
    expect(after.root_did).toBeNull();
    expect(after.previous_did).toBe(before.did);
    expect(after.did).not.toBe(before.did);
    expect(await getUserByDid(before.did)).toBeUndefined(); // a mandate naming the old DID no longer finds the account
    expect((await getUserById(user.id))?.did).toBe(after.did);
    expect((await getUserById(user.id))?.email).toBe(user.email); // the account stays
    expect(await liveEntries(user.id)).toBe(0);
    expect(await historyEntries(user.id)).toBe(2);
    expect((await resetRow(request.id)).state).toBe('applied');
    expect(await sessionCount(first.record.key_id) + (await sessionCount(second.record.key_id))).toBe(0);
    expect((await deviceRow(first.record.key_id)).removed_seq).not.toBeNull();
    expect((await deviceRow(second.record.key_id)).removed_seq).not.toBeNull();
    // the old bearer tokens are dead, the old chain is not served any more
    const gone = await chainRoute.GET(req(`/api/devices/chain?did=${encodeURIComponent(root.did)}`, { method: 'GET', headers: { authorization: `Bearer ${tok2}` } }));
    expect(gone.status).toBe(401);
    const chainGet = await chainRoute.GET(req(`/api/devices/chain?did=${encodeURIComponent(root.did)}`, { method: 'GET', headers: { cookie: await emailLinkCookie(user.id) } }));
    expect([chainGet.status, await errCode(chainGet)]).toEqual([404, 'NO_CHAIN']);
    expect(events.map((e) => e.kind)).toEqual(['applied']);
    expect([...(events[0].recipientKeyIds as string[])].sort()).toEqual([first.record.key_id, second.record.key_id].sort());
  });

  it('lazily: a sign-in of an old device after the delay applies it and is refused; an enrolment code then works', async () => {
    const { user, root, first, g } = await enrolled();
    const head = await headOf(g);
    await requestNew(user.id);
    advance(RESET_DELAY_SECONDS + 1);
    const signin = await signInAs(root, first, head);
    expect(signin.status).toBe(401);
    expect(await errCode(signin)).toBe('NOT_ACTIVE');
    expect((await userRow(user.id)).root_did).toBeNull();

    // a code issued now is for the new, empty state
    const code = await enrolmentCode(user.id);
    const newRoot2 = await newRoot();
    const fresh = await newDevice();
    const res = await postEntry(await genesisEntry(newRoot2, fresh), { enrolment_code: code });
    expect(res.status).toBe(201);
    const u = await userRow(user.id);
    expect(u.root_did).toBe(newRoot2.did);
    expect(u.did).toBe(newRoot2.did);
    // the old device cannot come back, with its old key, on the new chain
    expect((await signInAs(root, first, head)).status).toBe(401);
  });

  it('lazily: reading the old chain after the delay applies it and finds no chain', async () => {
    const { user, root } = await enrolled();
    await requestNew(user.id);
    advance(RESET_DELAY_SECONDS + 1);
    const cookie = await emailLinkCookie(user.id);
    const res = await chainRoute.GET(req(`/api/devices/chain?did=${encodeURIComponent(root.did)}`, { method: 'GET', headers: { cookie } }));
    expect([res.status, await errCode(res)]).toEqual([404, 'NO_CHAIN']);
    expect((await userRow(user.id)).root_did).toBeNull();
    expect(await historyEntries(user.id)).toBe(1);
  });

  it('a new genesis needs fresh keys: the old device key is refused as KEY_REUSED, the root may be new', async () => {
    const { user, root, first, g } = await enrolled();
    await requestNew(user.id);
    advance(RESET_DELAY_SECONDS + 1);
    await applyDueResets();
    const reuse = await postEntry(await genesisEntry(await newRoot(), first), { enrolment_code: await enrolmentCode(user.id) });
    expect([reuse.status, await errCode(reuse)]).toEqual([409, 'KEY_REUSED']);
    expect((await userRow(user.id)).root_did).toBeNull();
    expect(await liveEntries(user.id)).toBe(0);
    expect(await historyEntries(user.id)).toBe(1); // the old chain stays history
    // the root DID itself is retired: a new genesis may not name it again, even with fresh keys, and the code is not used up
    const code2 = await enrolmentCode(user.id);
    const again = await postEntry(await genesisEntry(root, await newDevice()), { enrolment_code: code2 });
    expect([again.status, await errCode(again)]).toEqual([409, 'ROOT_DID_RETIRED']);
    expect((await postEntry(await genesisEntry(await newRoot(), await newDevice()), { enrolment_code: code2 })).status).toBe(201);
  });

  it('a mandate granted after the reset took effect is not "ended" by it (the time bound of mandateOwnerIdentityEnded)', async () => {
    const { user, root } = await enrolled();
    await resetTakesEffect(user.id);
    const applied = (await sql<{ applied_at: number }>`select applied_at from identity_resets where user_id = ${user.id}`.execute(getDb())).rows[0].applied_at;
    expect(await mandateOwnerIdentityEnded(user.id, root.did, applied - 10)).toBe(true);
    expect(await mandateOwnerIdentityEnded(user.id, root.did, applied)).toBe(true);
    expect(await mandateOwnerIdentityEnded(user.id, root.did, applied + 1)).toBe(false);
    expect(await mandateOwnerIdentityEnded(user.id, 'did:key:other', applied - 10)).toBe(false);
  });

  it('a request that was cancelled never takes effect', async () => {
    const { user, root, first, g } = await enrolled();
    const tok = await tokenOf(root, first, await headOf(g));
    const { request } = await (await requestNew(user.id)).json();
    expect((await cancelWith(request.id, first, root)).status).toBe(200);
    advance(RESET_DELAY_SECONDS + 10);
    expect(await applyDueResets()).toBe(0);
    expect((await userRow(user.id)).root_did).toBe(root.did);
  });

  it('two jobs at once take it effect exactly once', async () => {
    const { user } = await enrolled();
    await requestNew(user.id);
    advance(RESET_DELAY_SECONDS + 1);
    events.length = 0;
    const counts = await Promise.all([applyDueResets(user.id), applyDueResets(user.id), applyDueResets()]);
    // the global job may also apply requests of other tests' accounts; this account's request is applied once
    expect(events.filter((e) => e.userId === user.id && e.kind === 'applied')).toHaveLength(1);
    expect(counts.reduce((x, y) => x + y, 0)).toBeGreaterThanOrEqual(1);
    expect(await historyEntries(user.id)).toBe(1);
  });

  it('a root-signed entry (code AND email link) closes the open request, so it cannot wipe the recovered chain later', async () => {
    const { user, root, g } = await enrolled();
    const { request } = await (await requestNew(user.id)).json();
    events.length = 0;
    const joiner = await newDevice();
    const res = await viaEmailLink(await rootAddEntry(root, g, joiner), user.id);
    expect(res.status).toBe(201);
    const row = await resetRow(request.id);
    expect(row.state).toBe('cancelled');
    expect(row.cancelled_by_key_id).toBeNull(); // not a device's cancel
    expect(events.filter((e) => e.kind === 'cancelled' && e.resetId === request.id)).toHaveLength(1); // every device is told
    advance(RESET_DELAY_SECONDS + 1);
    expect(await applyDueResets(user.id)).toBe(0);
    expect((await userRow(user.id)).root_did).toBe(root.did);
  });

  it('a chain append and the take-effect together leave one consistent state', async () => {
    const { user, root, g } = await enrolled();
    await requestNew(user.id);
    const e = await rootAddEntry(root, g, await newDevice());
    advance(RESET_DELAY_SECONDS + 1);
    const [append] = await Promise.all([viaEmailLink(e, user.id), applyDueResets(user.id)]);
    const u = await userRow(user.id);
    expect(u.root_did).toBeNull();
    expect(await liveEntries(user.id)).toBe(0);
    // Both start together. The append applies a due request itself before it reads the chain, and the apply
    // takes the account row lock first, so the append can never win: it always sees the chain gone. (A true
    // "append wins, then apply" cannot happen after the delay; before it the apply does nothing.)
    // Refused, and nothing half-stored in either table.
    expect([append.status, await errCode(append)]).toEqual([409, 'NO_CHAIN']);
    expect(await historyEntries(user.id)).toBe(1);
  });
});

describe('cancel (real signatures, hap-core 0.15.0)', () => {
  const post = (body: unknown, headers: Hdr = {}) => cancelRoute.POST(req('/api/identity/reset/cancel', { body, headers }));

  it('request ids are base64url of at least 16 bytes', async () => {
    const { user } = await enrolled();
    const { request } = await (await requestNew(user.id)).json();
    expect(request.id).toMatch(/^[A-Za-z0-9_-]{22,}$/);
  });

  it('any active device of the old chain cancels WITHOUT a session, with its signature and its check; every device is told', async () => {
    const { user, root, first, g } = await enrolled();
    const second = await newDevice();
    const a = await addEntry(root, g, first, second);
    expect((await postEntry(a, {}, await tokenOf(root, first, await headOf(g)))).status).toBe(201);
    const { request } = await (await requestNew(user.id)).json();
    events.length = 0;
    // no Authorization header, no cookie: the signed cancel is the authentication
    const res = await cancelWith(request.id, second, root);
    expect(res.status, JSON.stringify(await res.clone().json())).toBe(200);
    expect((await res.json()).request.state).toBe('cancelled');
    const row = await resetRow(request.id);
    expect([row.state, row.cancelled_by_key_id]).toEqual(['cancelled', second.record.key_id]);
    expect(events.map((e) => e.kind)).toEqual(['cancelled']);
    expect(events[0].recipientKeyIds as string[]).toHaveLength(2);
    expect((await requestNew(user.id)).status).toBe(201);
  });

  it('a device without a check key cancels with its signature alone; a check it cannot have is refused', async () => {
    const user = await newAccount();
    const root = await newRoot();
    const plain = await newDevice({ check: false });
    expect((await postEntry(await genesisEntry(root, plain), { enrolment_code: await enrolmentCode(user.id) })).status).toBe(201);
    const { request } = await (await requestNew(user.id)).json();
    const withCheck = await newDevice();
    const extra = await cancelWith(request.id, plain, root, { check: 'other', otherCheck: withCheck });
    expect([extra.status, await errCode(extra)]).toEqual([400, 'MALFORMED']);
    expect((await resetRow(request.id)).state).toBe('open');
    expect((await cancelWith(request.id, plain, root)).status).toBe(200);
  });

  it('each defect of the signed cancel is refused with its own code and the request stays open', async () => {
    const { user, root, first, g } = await enrolled();
    const stranger = await newDevice();
    const { request } = await (await requestNew(user.id)).json();
    advance(0); // a frozen clock: the window edges below are exact
    const head = await headOf(g);
    const refused = async (name: string, o: CancelOpts, status: number, code: string, dev: Device = first, r: Root = root) => {
      const res = await cancelWith(request.id, dev, r, o);
      expect([name, res.status, await errCode(res)]).toEqual([name, status, code]);
      expect((await resetRow(request.id)).state).toBe('open');
    };
    await refused('no check although the device has one', { check: 'none' }, 400, 'CHECK_REQUIRED');
    await refused('a check by another device\'s check key', { check: 'other', otherCheck: stranger }, 400, 'CHECK_REQUIRED');
    await refused('signed by another key', { signWith: stranger }, 400, 'BAD_SIGNATURE');
    await refused('for another Authority Server (aud)', { aud: 'ab'.repeat(32) }, 400, 'BAD_AUD');
    await refused('another request id inside the object', { objectRequestId: 'A'.repeat(22) }, 400, 'REQUEST_MISMATCH');
    await refused('issued 301 s ago', { issuedAt: nowSec() - 301 }, 400, 'STALE');
    await refused('issued 301 s ahead', { issuedAt: nowSec() + 301 }, 400, 'STALE');
    await refused('another root DID', { rootDid: (await newRoot()).did }, 400, 'WRONG_ROOT');
    await refused('a head that is not the chain\'s', { chainSeq: head.seq, chainHead: 'sha256:' + 'ab'.repeat(32) }, 400, 'FORK');
    await refused('a head the AS has not reached', { chainSeq: head.seq + 5 }, 400, 'CHAIN_AHEAD');
    await refused('a key that is not in the chain', {}, 400, 'NOT_ACTIVE', stranger);
    // and what is allowed: the edges of the window
    expect((await cancelWith(request.id, first, root, { issuedAt: nowSec() - 299 })).status).toBe(200);
  });

  it('the object cannot be replayed: not on the same request, not on another one', async () => {
    const { user, root, first } = await enrolled();
    const { request } = await (await requestNew(user.id)).json();
    const signed = await signedCancel(request.id, root, first);
    const send = (id: string) => post({ request_id: id, ...signed });
    expect((await send(request.id)).status).toBe(200);
    const again = await send(request.id);
    expect([again.status, await errCode(again)]).toEqual([409, 'RESET_NOT_OPEN']);
    const next = await (await requestNew(user.id)).json();
    const other = await send(next.request.id);
    expect([other.status, await errCode(other)]).toEqual([400, 'REQUEST_MISMATCH']);
    expect((await resetRow(next.request.id)).state).toBe('open');
  });

  it('a session or cookie does not replace the signature; a missing cancel is refused', async () => {
    const { user, root, first, g } = await enrolled();
    const token = await tokenOf(root, first, await headOf(g));
    const { request } = await (await requestNew(user.id)).json();
    for (const headers of [{ authorization: `Bearer ${token}` }, { cookie: await emailLinkCookie(user.id) }] as Hdr[]) {
      const res = await post({ request_id: request.id }, headers);
      expect([res.status, await errCode(res)]).toEqual([400, 'MALFORMED']);
    }
    const ghost = b64uEncode(new Uint8Array(randomBytes(16)));
    const unknown = await post({ request_id: ghost, ...(await signedCancel(ghost, root, first)) });
    expect([unknown.status, await errCode(unknown)]).toEqual([404, 'RESET_NOT_FOUND']);
    const garbage = await post({ request_id: request.id, cancel: { typ: 'x' }, sig: 'x' });
    expect([garbage.status, await errCode(garbage)]).toEqual([400, 'MALFORMED']);
    expect((await resetRow(request.id)).state).toBe('open');
  });

  it('a key of another account cannot cancel this account\'s request', async () => {
    const a = await enrolled();
    const b = await enrolled();
    const { request } = await (await requestNew(a.user.id)).json();
    const res = await cancelWith(request.id, b.first, b.root);
    expect([res.status, await errCode(res)]).toEqual([400, 'WRONG_ROOT']);
    expect((await resetRow(request.id)).state).toBe('open');
  });

  it('a removed device cannot cancel', async () => {
    const { user, root, first, g } = await enrolled();
    const second = await newDevice();
    const a = await addEntry(root, g, first, second);
    const tok1 = await tokenOf(root, first, await headOf(g));
    expect((await postEntry(a, {}, tok1)).status).toBe(201);
    const rm = await removeEntry(root, a, first, second, true);
    expect((await postEntry(rm, {}, tok1)).status).toBe(201);
    const { request } = await (await requestNew(user.id)).json();
    const res = await cancelWith(request.id, second, root);
    expect([res.status, await errCode(res)]).toEqual([400, 'NOT_ACTIVE']);
    expect((await resetRow(request.id)).state).toBe('open');
  });

  it('junk from one caller never blocks a validly signed cancel: not from another caller, and not from the same one when the junk had no valid shape', async () => {
    const { user, root, first } = await enrolled();
    const { request } = await (await requestNew(user.id)).json();
    const attacker = { 'x-forwarded-for': '203.0.113.7' };
    // junk with no valid shape: no state read, nothing counted, however much of it
    for (let i = 0; i < 40; i += 1) {
      const r = await cancelRoute.POST(req('/api/identity/reset/cancel', { body: { request_id: request.id, cancel: {}, sig: 'x' }, headers: attacker }));
      expect(r.status).toBe(400);
    }
    // valid-shaped attempts that fail (signed by another key): counted per caller, 20 a minute, then that caller waits
    // The limit counts in fixed 60-second windows (lib/rate-limit.ts): 22 signed attempts in a slow full run could cross a
    // minute boundary and start a new count, so the clock is held at the start of one window for the counted part.
    const stranger = await newDevice();
    const codes: number[] = [];
    let limited: Response;
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      vi.setSystemTime(Math.floor(Date.now() / 60_000) * 60_000 + 1_000);
      for (let i = 0; i < 22; i += 1) {
        codes.push((await cancelWith(request.id, first, root, { signWith: stranger, headers: attacker })).status);
      }
      limited = await cancelWith(request.id, first, root, { headers: attacker });
    } finally {
      vi.useRealTimers();
    }
    expect(codes.slice(0, 20).every((c) => c === 400)).toBe(true);
    expect(codes.slice(20)).toEqual([429, 429]);
    expect([limited.status, await errCode(limited)]).toEqual([429, 'RATE_LIMITED']);
    expect((await resetRow(request.id)).state).toBe('open');
    // the person's own device, from another address, with a valid signature: never limited by that junk
    const real = await cancelWith(request.id, first, root, { headers: { 'x-forwarded-for': '198.51.100.9' } });
    expect(real.status, JSON.stringify(await real.clone().json())).toBe(200);
    expect((await resetRow(request.id)).state).toBe('cancelled');
  });

  it('a successful cancel is not counted against its caller', async () => {
    const { user, root, first } = await enrolled();
    const same = { 'x-forwarded-for': '192.0.2.44' };
    for (let i = 0; i < 25; i += 1) {
      const { request } = await (await requestNew(user.id)).json();
      expect((await cancelWith(request.id, first, root, { headers: same })).status).toBe(200);
    }
  });

  it('at the moment it is due the cancel is refused (the request has taken effect)', async () => {
    const { user, root, first } = await enrolled();
    const { request } = await (await requestNew(user.id)).json();
    const signed = await signedCancel(request.id, root, first);
    advance(RESET_DELAY_SECONDS);
    await expect(cancelReset(request.id, signed)).rejects.toMatchObject({ code: 'RESET_NOT_OPEN', status: 409 });
    expect((await resetRow(request.id)).state).toBe('applied');
    const viaRoute = await cancelWith(request.id, first, root);
    expect([viaRoute.status, await errCode(viaRoute)]).toEqual([409, 'RESET_NOT_OPEN']);
  });

  it('two cancels together: one wins, the other is refused RESET_NOT_OPEN', async () => {
    const { user, root, first, g } = await enrolled();
    const second = await newDevice();
    const a = await addEntry(root, g, first, second);
    expect((await postEntry(a, {}, await tokenOf(root, first, await headOf(g)))).status).toBe(201);
    const { request } = await (await requestNew(user.id)).json();
    const rs = await Promise.all([cancelWith(request.id, first, root), cancelWith(request.id, second, root)]);
    expect(rs.map((r) => r.status).sort()).toEqual([200, 409]);
    expect(await errCode(rs.find((r) => r.status === 409)!)).toBe('RESET_NOT_OPEN');
  });
});

describe('the request is not available yet (fail closed), and devices can see a pending one', () => {
  it('with the gate closed, POST /api/identity/reset answers 501 RESET_NOT_AVAILABLE and writes nothing', async () => {
    const { user } = await enrolled();
    setIdentityResetAvailableForTests(null); // the production default: closed until the verifier and the gateway alarm exist
    try {
      const res = await requestNew(user.id);
      expect([res.status, await errCode(res)]).toEqual([501, 'RESET_NOT_AVAILABLE']);
    } finally {
      setIdentityResetAvailableForTests(true);
    }
    const { rows } = await sql<{ n: string }>`select count(*)::text as n from identity_resets where user_id = ${user.id}`.execute(getDb());
    expect(rows[0].n).toBe('0');
  });

  it('the gate has three parts, all must be true before the request can open: a flipped constant must change this test on purpose', async () => {
    const gate = await import('../lib/device-keys/identity-cancel');
    expect([gate.CANCEL_VERIFIER_WIRED, gate.GATEWAY_RESET_ALARM_EXISTS, gate.STAFF_STEPS_STRONG_AUTH]).toEqual([true, false, false]);
    setIdentityResetAvailableForTests(null);
    try { expect(gate.identityResetAvailable()).toBe(false); } finally { setIdentityResetAvailableForTests(true); }
  });

  it('the sign-in answer and GET /api/devices/chain of a device session carry pending_identity_reset while one is open', async () => {
    const { user, root, first, g } = await enrolled();
    const head = await headOf(g);
    const plain = await signInAs(root, first, head);
    expect((await plain.json()).pending_identity_reset).toBeUndefined();
    const { request } = await (await requestNew(user.id)).json();
    const signin = await signInAs(root, first, head);
    const body = await signin.json();
    expect(body.pending_identity_reset).toEqual({ id: request.id, effective_at: request.effective_at });
    const chain = await chainRoute.GET(req(`/api/devices/chain?did=${encodeURIComponent(root.did)}`, { method: 'GET', headers: { authorization: `Bearer ${body.token}` } }));
    expect((await chain.json()).pending_identity_reset).toEqual({ id: request.id, effective_at: request.effective_at });
    // another account's device sees nothing
    const other = await enrolled();
    const otherBody = await (await signInAs(other.root, other.first, await headOf(other.g))).json();
    expect(otherBody.pending_identity_reset).toBeUndefined();
    // a caller without a device session (an email-link cookie) does not get it on the chain answer
    const viaCookie = await chainRoute.GET(req(`/api/devices/chain?did=${encodeURIComponent(root.did)}`, { method: 'GET', headers: { cookie: await emailLinkCookie(user.id) } }));
    expect((await viaCookie.json()).pending_identity_reset).toBeUndefined();
  });
});

describe('the override (support, personal account): two steps, two different admins', () => {
  /** An account with a chain, `cancels` cancelled requests, and one more request open after `ageDays`. */
  async function loop(opts: { cancels?: number; ageDays?: number } = {}) {
    const acc = await enrolled();
    for (let i = 0; i < (opts.cancels ?? 2); i += 1) {
      const { request } = await (await requestNew(acc.user.id)).json();
      expect((await cancelWith(request.id, acc.first, acc.root)).status).toBe(200);
      advance(HOUR);
    }
    advance(((opts.ageDays ?? 8) * DAY));
    const { request } = await (await requestNew(acc.user.id)).json();
    return { ...acc, request };
  }
  const attestation = () => ({ held_at: nowSec() - HOUR, summary: 'Video call, identity compared with the customer record.' });
  const expectRefused = async (res: Response, status: number, code: string, check?: string) => {
    const b = await res.clone().json();
    expect([res.status, b.errors?.[0]?.code]).toEqual([status, code]);
    if (check) expect(b.errors[0].check).toBe(check);
  };
  async function admins() {
    const admin1 = await adminAccount();
    const admin2 = await adminAccount();
    const outsider = await adminAccount();
    process.env.ADMIN_USER_IDS = `${admin1.user.id},${admin2.user.id}`;
    return { admin1, admin2, outsider };
  }

  it('a proposal alone changes nothing: a device can still cancel; the confirmation by the second admin makes it effective', async () => {
    const { admin1, admin2 } = await admins();
    const l = await loop();
    events.length = 0;
    const p = await propose(l.request.id, admin1, { call_attestation: attestation() });
    expect(p.status).toBe(202);
    expect((await p.json()).request).toMatchObject({ state: 'open', overridden: false });
    expect((await resetRow(l.request.id)).override).toBeNull();
    expect(events).toEqual([]);
    // still pending: a second proposal is refused, and a device of the old chain can still cancel
    await expectRefused(await propose(l.request.id, admin2, { call_attestation: attestation() }), 409, 'OVERRIDE_PENDING');

    const c = await confirm(l.request.id, admin2);
    expect(c.status).toBe(200);
    expect((await c.json()).request).toMatchObject({ state: 'open', overridden: true });
    const row = await resetRow(l.request.id);
    expect(row.override.approved_by).toEqual([admin1.user.id, admin2.user.id]);
    expect(row.override.call_attestation.summary).toContain('Video call');
    expect(row.override_proposal).toBeNull();
    expect(events.map((e) => e.kind)).toEqual(['overridden']);

    await expectRefused(await cancelWith(l.request.id, l.first, l.root), 403, 'CANCEL_OVERRIDDEN');
    expect((await resetRow(l.request.id)).state).toBe('open');
    await expectRefused(await propose(l.request.id, admin1, { call_attestation: attestation() }), 409, 'ALREADY_OVERRIDDEN');
    // the delay still runs: effective at the original time
    expect(row.effective_at).toBe(l.request.effective_at);
    expect(await applyDueResets(l.user.id)).toBe(0);
    advance(RESET_DELAY_SECONDS + 1);
    expect(await applyDueResets(l.user.id)).toBe(1);
    expect((await userRow(l.user.id)).root_did).toBeNull();
  });

  it('while only proposed, a device can still cancel (and the proposal dies with the request)', async () => {
    const { admin1 } = await admins();
    const l = await loop();
    expect((await propose(l.request.id, admin1, { call_attestation: attestation() })).status).toBe(202);
    expect((await cancelWith(l.request.id, l.first, l.root)).status).toBe(200);
    expect((await resetRow(l.request.id)).state).toBe('cancelled');
  });

  it('the confirmation must come from a different admin: not the proposer, not a non-admin, not nobody', async () => {
    const { admin1, admin2, outsider } = await admins();
    const l = await loop();
    const id = l.request.id;
    await expectRefused(await confirm(id, admin2), 409, 'NO_PENDING_OVERRIDE');
    expect((await propose(id, admin1, { call_attestation: attestation() })).status).toBe(202);
    await expectRefused(await confirm(id, admin1), 403, 'SECOND_ADMIN_REQUIRED');
    expect((await confirm(id, null)).status).toBe(401);
    expect((await confirm(id, outsider)).status).toBe(403); // a browser session of a non-admin
    expect((await resetRow(id)).override).toBeNull();
    expect((await confirm(id, admin2)).status).toBe(200);
  });

  it('either admin withdraws a pending proposal; a non-admin cannot; nothing pending gives NO_PENDING_OVERRIDE', async () => {
    const { admin1, admin2, outsider } = await admins();
    const l = await loop();
    const id = l.request.id;
    await expectRefused(await withdraw(id, admin1), 409, 'NO_PENDING_OVERRIDE');
    expect((await propose(id, admin1, { call_attestation: attestation() })).status).toBe(202);
    expect((await withdraw(id, outsider)).status).toBe(403);
    expect((await withdraw(id, null)).status).toBe(401);
    expect((await withdraw(id, admin2)).status).toBe(200); // the other admin
    expect((await resetRow(id)).override_proposal).toBeNull();
    await expectRefused(await confirm(id, admin2), 409, 'NO_PENDING_OVERRIDE');
    expect((await propose(id, admin1, { call_attestation: attestation() })).status).toBe(202);
    expect((await withdraw(id, admin1)).status).toBe(200); // the proposer
    expect((await resetRow(id)).override).toBeNull();
  });

  it('each step takes a browser dashboard session of an admin and nothing else: not an email-link session, an API key, a device session, an expired one', async () => {
    const { admin1, admin2 } = await admins();
    const l = await loop();
    const id = l.request.id;
    const good = { call_attestation: attestation() };
    const token = await tokenOf(l.root, l.first, await headOf(l.g));
    const bad: Array<[string, Hdr]> = [
      ['email-link cookie of an admin', { cookie: await emailLinkCookie(admin1.user.id) }],
      ['API key of an admin', { 'x-api-key': admin1.key }],
      ['device session', { authorization: `Bearer ${token}` }],
      ['no session', {}],
    ];
    const expired = await createSession(admin1.user.id, 'browser');
    await sql`update sessions set expires_at = 1 where token = ${expired}`.execute(getDb());
    bad.push(['expired browser session', { cookie: `hap-session=${expired}` }]);
    for (const [name, headers] of bad) {
      for (const res of [
        await propose(id, null, good, headers),
        await confirm(id, null, headers),
        await withdraw(id, null, headers),
      ]) {
        const b = await res.clone().json();
        expect([name, res.status, b.errors?.[0]?.code]).toEqual([name, 401, 'BROWSER_SESSION_REQUIRED']);
      }
    }
    // A browser session the admin opened with the API key: an administrator, but not signed in with a passkey.
    const keyOpened = { cookie: `hap-session=${await createSession(admin1.user.id, 'browser', 'apikey')}` };
    for (const res of [await propose(id, null, good, keyOpened), await confirm(id, null, keyOpened), await withdraw(id, null, keyOpened)]) {
      expect([res.status, (await res.clone().json()).errors?.[0]?.code]).toEqual([403, 'ADMIN_SIGNIN_REQUIRED']);
    }
    expect((await resetRow(id)).override_proposal).toBeNull();
    // and the browser session of the same admin works
    expect((await propose(id, admin1, good)).status).toBe(202);
    expect((await confirm(id, admin2)).status).toBe(200);
  });

  it('the data checks count only the CURRENT loop: cancellations and age of an earlier identity do not carry over', async () => {
    const { admin1 } = await admins();
    const acc = await enrolled();
    // the old identity: two cancelled requests, then a third that takes effect
    for (let i = 0; i < 2; i += 1) {
      const { request } = await (await requestNew(acc.user.id)).json();
      expect((await cancelWith(request.id, acc.first, acc.root)).status).toBe(200);
    }
    await requestNew(acc.user.id);
    advance(RESET_DELAY_SECONDS + 1);
    expect(await applyDueResets(acc.user.id)).toBe(1);
    // months later the person has a NEW identity, and a stranger with the email asks once
    advance(120 * DAY);
    const chain2 = await giveChain(acc.user.id);
    const { request } = await (await requestNew(acc.user.id)).json();
    await expectRefused(await propose(request.id, admin1, { call_attestation: attestation() }), 403, 'OVERRIDE_CHECK_FAILED', 'earlier_cancellations');
    // two cancellations in the new loop do not make seven days: age counts from the first request of the NEW loop
    const newRoot2 = (await sql<{ root_did: string }>`select root_did from users where id = ${acc.user.id}`.execute(getDb())).rows[0].root_did;
    expect(newRoot2).toBeTruthy();
    expect((await cancelWith(request.id, chain2.first, chain2.root)).status).toBe(200);
    advance(HOUR);
    const second = await (await requestNew(acc.user.id)).json();
    expect((await cancelWith(second.request.id, chain2.first, chain2.root)).status).toBe(200);
    advance(HOUR);
    const third = await (await requestNew(acc.user.id)).json();
    await expectRefused(await propose(third.request.id, admin1, { call_attestation: attestation() }), 403, 'OVERRIDE_CHECK_FAILED', 'seven_days');
  });

  it('refuses each unmet check with its own code, at the proposal, and changes nothing', async () => {
    const { admin1, admin2, outsider } = await admins();
    const good = { call_attestation: attestation() };
    const l = await loop();
    const id = l.request.id;
    expect((await propose(id, null, good)).status).toBe(401);
    expect((await propose(id, outsider, good)).status).toBe(403);
    await expectRefused(await propose(id, admin1, {}), 400, 'MALFORMED');
    await expectRefused(await propose(id, admin1, { call_attestation: { held_at: nowSec(), summary: '  ' } }), 400, 'MALFORMED');
    await expectRefused(await propose(id, admin1, { call_attestation: { held_at: nowSec() - 31 * DAY, summary: 'old' } }), 403, 'OVERRIDE_CHECK_FAILED', 'call');
    await expectRefused(await propose(id, admin1, { call_attestation: { held_at: nowSec() + DAY, summary: 'future' } }), 403, 'OVERRIDE_CHECK_FAILED', 'call');
    await expectRefused(await propose(id, admin1, good, { 'sec-fetch-site': 'cross-site' }), 403, 'CROSS_SITE');
    await expectRefused(await propose('no-such-request', admin1, good), 404, 'RESET_NOT_FOUND');
    // confirm and withdraw are cookie-authorised writes too
    expect((await propose(id, admin1, good)).status).toBe(202);
    await expectRefused(await confirm(id, admin2, { 'sec-fetch-site': 'cross-site' }), 403, 'CROSS_SITE');
    await expectRefused(await withdraw(id, admin1, { origin: 'https://evil.example' }), 403, 'CROSS_SITE');
    expect((await withdraw(id, admin1)).status).toBe(200);
    expect((await resetRow(id)).override_proposal).toBeNull();

    const one = await loop({ cancels: 1 });
    await expectRefused(await propose(one.request.id, admin1, good), 403, 'OVERRIDE_CHECK_FAILED', 'earlier_cancellations');
    const young = await loop({ cancels: 2, ageDays: 0 });
    await expectRefused(await propose(young.request.id, admin1, good), 403, 'OVERRIDE_CHECK_FAILED', 'seven_days');
    // the account itself is an admin
    const selfAdmin = await loop();
    const selfKey = { user: selfAdmin.user };
    process.env.ADMIN_USER_IDS = `${admin1.user.id},${selfAdmin.user.id}`;
    await expectRefused(await propose(selfAdmin.request.id, selfKey, good), 403, 'ADMIN_IS_ACCOUNT');
    expect((await propose(selfAdmin.request.id, admin1, good)).status).toBe(202);
    await expectRefused(await confirm(selfAdmin.request.id, selfKey), 403, 'ADMIN_IS_ACCOUNT');
    for (const x of [one, young]) expect((await resetRow(x.request.id)).override_proposal).toBeNull();
    expect((await resetRow(selfAdmin.request.id)).override).toBeNull();
  });

  it('the checks run again at the confirmation (the account joined a team in between; the request ran out)', async () => {
    const { admin1, admin2 } = await admins();
    const l = await loop();
    expect((await propose(l.request.id, admin1, { call_attestation: attestation() })).status).toBe(202);
    const teamAdmin = await newAccount();
    const { group } = await createGroup('Team step 16 late', teamAdmin.id);
    await addMemberDirect(group.id, l.user.id);
    await expectRefused(await confirm(l.request.id, admin2), 501, 'TEAM_OVERRIDE_NOT_AVAILABLE');
    expect((await resetRow(l.request.id)).override).toBeNull();

    const m = await loop();
    expect((await propose(m.request.id, admin1, { call_attestation: attestation() })).status).toBe(202);
    advance(RESET_DELAY_SECONDS + 1);
    await applyDueResets();
    await expectRefused(await confirm(m.request.id, admin2), 409, 'RESET_NOT_OPEN');
  });

  it('only cancellations by a device count: a request closed by the recovery code does not', async () => {
    const { admin1 } = await admins();
    const acc = await enrolled();
    const cookie = await emailLinkCookie(acc.user.id);
    let prev = acc.g;
    for (let i = 0; i < 2; i += 1) {
      await requestNew(acc.user.id);
      const e = await rootAddEntry(acc.root, prev, await newDevice());
      expect((await viaEmailLink(e, acc.user.id)).status).toBe(201);
      prev = e;
    }
    advance(8 * DAY);
    const { request } = await (await requestNew(acc.user.id)).json();
    await expectRefused(await propose(request.id, admin1, { call_attestation: attestation() }), 403, 'OVERRIDE_CHECK_FAILED', 'earlier_cancellations');
  });

  it('a team account is refused: its override is the team admin\'s, which is not built', async () => {
    const { admin1 } = await admins();
    const l = await loop();
    const teamAdmin = await newAccount();
    const { group } = await createGroup('Team step 16', teamAdmin.id);
    await addMemberDirect(group.id, l.user.id);
    await expectRefused(await propose(l.request.id, admin1, { call_attestation: attestation() }), 501, 'TEAM_OVERRIDE_NOT_AVAILABLE');
    expect((await resetRow(l.request.id)).override_proposal).toBeNull();
  });
});

describe('DEC-35: a team member with a new root DID is no approver until the team admin confirms again', () => {
  it('takes the member out of the approver list when the request takes effect; only the team admin brings them back, for the current root DID', async () => {
    const teamAdmin = await newAccount();
    const { group } = await createGroup('Team step 16 approvers', teamAdmin.id);
    const member = await enrolled();
    const other = await newAccount();
    await addMemberDirect(group.id, member.user.id);
    await addMemberDirect(group.id, other.id);
    const all = [member.user.id, other.id];
    expect(await eligibleApproverIds(group.id, all)).toEqual(all);

    await requestNew(member.user.id);
    expect(await eligibleApproverIds(group.id, all)).toEqual(all); // still the old identity until it takes effect
    advance(RESET_DELAY_SECONDS + 1);
    await applyDueResets(member.user.id);
    expect(await eligibleApproverIds(group.id, all)).toEqual([other.id]);

    // not before a new root DID exists, not by anyone but the admin, not the admin for themselves
    await expect(confirmMemberRootDid(group.id, member.user.id, teamAdmin.id)).rejects.toMatchObject({ code: 'NO_ROOT_DID' });
    const root2 = await newRoot();
    expect((await postEntry(await genesisEntry(root2, await newDevice()), { enrolment_code: await enrolmentCode(member.user.id) })).status).toBe(201);
    expect(await eligibleApproverIds(group.id, all)).toEqual([other.id]); // a new root DID alone is not enough
    await expect(confirmMemberRootDid(group.id, member.user.id, other.id)).rejects.toMatchObject({ code: 'ADMIN_REQUIRED' });
    await expect(confirmMemberRootDid(group.id, member.user.id, member.user.id)).rejects.toMatchObject({ code: 'ADMIN_REQUIRED' });
    await expect(confirmMemberRootDid(group.id, teamAdmin.id, teamAdmin.id)).rejects.toMatchObject({ code: 'ADMIN_IS_MEMBER' });
    expect(await eligibleApproverIds(group.id, all)).toEqual([other.id]);

    await confirmMemberRootDid(group.id, member.user.id, teamAdmin.id);
    expect(await eligibleApproverIds(group.id, all)).toEqual(all);
    // the confirmation is for that root DID: a second new root DID needs a second confirmation
    await requestNew(member.user.id);
    advance(RESET_DELAY_SECONDS + 1);
    await applyDueResets(member.user.id);
    expect(await eligibleApproverIds(group.id, all)).toEqual([other.id]);
  });

  it('a member who never changed identity is not affected', async () => {
    const teamAdmin = await newAccount();
    const { group } = await createGroup('Team step 16 plain', teamAdmin.id);
    const m = await enrolled();
    await addMemberDirect(group.id, m.user.id);
    expect(await eligibleApproverIds(group.id, [m.user.id])).toEqual([m.user.id]);
  });
});

// ── through the real routes: no mocks, real users, groups, profiles ──────────

/** A chain for an existing account: an enrolment code from its email link, then a genesis. */
async function giveChain(userId: string) {
  const root = await newRoot();
  const first = await newDevice();
  const g = await genesisEntry(root, first);
  const res = await postEntry(g, { enrolment_code: await enrolmentCode(userId) });
  expect(res.status).toBe(201);
  return { root, first, g };
}

/** The account's request for a new root DID, taken effect. */
async function resetTakesEffect(userId: string): Promise<void> {
  expect((await requestNew(userId)).status).toBe(201);
  advance(RESET_DELAY_SECONDS + 1);
  expect(await applyDueResets(userId)).toBe(1);
}

function mandateBodyFor(profile: Awaited<ReturnType<typeof newProfile>>, groupId: string, did: string, bounds: Record<string, number>) {
  return {
    authorization_id: mintAuthorizationId(), profile_id: profile.id, profile_hash: computeProfileHash(profile),
    supported_versions: ['0.8', '0.7'], group_id: groupId, bounds: { profile: profile.id, ...bounds },
    scope_hash: 'sha256:ctx', domain: 'owner', did, gate_content_hashes: { intent: 'sha256:intent' },
    execution_context_hash: computeExecutionContextHash(profile), ttl: 3600, commitment_mode: 'automatic',
  };
}

describe('through the real /api/as/mandate and approvers routes', () => {
  // C0: a per-transaction bound alone governs no action type; the profile also counts charges.
  const charge: Record<string, BoundDef> = { charge_max: { kind: 'per_transaction', of: 'charge_amount' }, charge_count_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] } };

  function mandateBody(profile: Awaited<ReturnType<typeof newProfile>>, groupId: string, did: string, bounds: Record<string, number>, extra: Record<string, unknown> = {}) {
    return {
      authorization_id: mintAuthorizationId(),
      profile_id: profile.id,
      profile_hash: computeProfileHash(profile),
      supported_versions: ['0.8', '0.7'],
      group_id: groupId,
      bounds: { profile: profile.id, ...bounds },
      scope_hash: 'sha256:ctx',
      domain: 'owner',
      did,
      gate_content_hashes: { intent: 'sha256:intent' },
      execution_context_hash: computeExecutionContextHash(profile),
      ttl: 3600,
      commitment_mode: 'automatic',
      ...extra,
    };
  }

  function mandateReq(apiKey: string, body: unknown): Promise<Response> {
    return mandateRoute.POST(new NextRequest('http://localhost/api/as/mandate', {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey }, body: JSON.stringify(body),
    }));
  }

  it('after the new root DID took effect, a mandate request naming the old DID is refused DID_MISMATCH; the account key is withdrawn; an email link alone gets no mandate made for it', async () => {
    const alice = await newActor('alice-reset');
    const profile = await newProfile(alice.user.id, charge);
    const { root } = await giveChain(alice.user.id);
    const before = await legacy(alice.user.id, () => mandateReq(alice.apiKey, mandateBody(profile, alice.group.id, root.did, { charge_max: 10 })));
    expect([before.status, decodeMandateBlob((await before.json()).blob).payload.version]).toEqual([201, '0.8']);

    await resetTakesEffect(alice.user.id);
    // the account key no longer signs anything: the old gateway session is gone too
    const keyRefused = await mandateReq(alice.apiKey, mandateBody(profile, alice.group.id, root.did, { charge_max: 10 }));
    expect(keyRefused.status).toBe(401);
    // the person comes back through the email link
    const cookie = `hap-session=${await createSession(alice.user.id, 'email-link')}`;
    const post = (did: string) => mandateRoute.POST(new NextRequest('http://localhost/api/as/mandate', {
      method: 'POST', headers: { 'Content-Type': 'application/json', cookie }, body: JSON.stringify(mandateBody(profile, alice.group.id, did, { charge_max: 10 })),
    }));
    const stale = await post(root.did);
    expect([stale.status, await errCode(stale)]).toEqual([403, 'DID_MISMATCH']);
    const now = (await userRow(alice.user.id)).did;
    expect(now).not.toBe(root.did);
    // An account that gave up its root DID has no chain until a new set-up, and an email link alone
    // does not make a mandate for it (no server-made mandates for an account with a device identity).
    const refused = await post(now);
    expect([refused.status, await errCode(refused)]).toEqual([403, 'MANDATE_GRANT_REQUIRED']);
  });

  it('the old mandates get no ticket after the new root DID took effect, and the old identity ends everywhere', async () => {
    const alice = await newActor('alice-tickets');
    const profile = await newProfile(alice.user.id, charge);
    const { root } = await giveChain(alice.user.id);
    alice.user.did = root.did;
    const authz = await legacy(alice.user.id, () => grant(alice, profile, { bounds: { charge_max: 100 }, ttl: 80000 }));
    const ticketVia = async (headers: Record<string, string>) => ticketRoute.POST(new NextRequest('http://localhost/api/as/ticket', {
      method: 'POST', headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify({ authorizationId: authz, profileId: profile.id, action: 'pay__charge', actionType: 'charge', executionContext: { charge_amount: 5 }, idempotencyKey: 'k' + Math.random() }),
    }));
    const before = await legacy(alice.user.id, () => ticketVia({ 'x-api-key': alice.apiKey }));
    expect(before.status, JSON.stringify(await before.clone().json())).toBe(201);
    // a browser session, a gateway-style session, and a pending proposal under a review-mode mandate
    const browser = await createSession(alice.user.id, 'browser');
    const reviewAuthz = await legacy(alice.user.id, () => grant(alice, profile, { bounds: { charge_max: 100 }, ttl: 80000, commitmentMode: 'review' }));
    const proposed = await legacy(alice.user.id, () => proposeVia(alice, reviewAuthz, profile));
    expect(proposed.status, JSON.stringify(proposed.body)).toBe(201);
    const proposalId = proposed.body.id ?? proposed.body.proposal?.id ?? proposed.body.proposal_id;
    expect(proposalId).toBeTruthy();
    expect((await sql<{ status: string }>`select status from proposals where id = ${proposalId}`.execute(getDb())).rows[0].status).toBe('pending');
    // Retention: the proposal holds encrypted content (as a chain gateway sends it) and the account has a dashboard passkey.
    await sql`update proposals set content_ciphertext = 'Y2lwaGVy', content_keys = '{"x":{"ct":"a","enc":"b"}}'::jsonb, content_device_keys = '{"k":{"ct":"a","enc":"b"}}'::jsonb, content_context = 'Y3R4' where id = ${proposalId}`.execute(getDb());
    await sql`insert into passkeys (credential_id, user_id, kind, origin, public_key, sign_count, registered_by_key_id, created_at) values ('cred-reset', ${alice.user.id}, 'dashboard', 'https://suveren.ai', 'pk', 0, 'some-key', ${nowSec()})`.execute(getDb());

    await resetTakesEffect(alice.user.id);
    // ... and both end in the reset's transaction (L4, L8).
    const content = (await sql<{ c: string | null; k: unknown; d: unknown; x: string | null }>`select content_ciphertext as c, content_keys as k, content_device_keys as d, content_context as x from proposals where id = ${proposalId}`.execute(getDb())).rows[0];
    expect(content).toEqual({ c: null, k: null, d: null, x: null });
    expect((await sql<{ n: string }>`select count(*)::text as n from passkeys where user_id = ${alice.user.id}`.execute(getDb())).rows[0].n).toBe('0');
    // every session of the account is gone, the API key too
    const { rows: left } = await sql<{ n: string }>`select count(*)::text as n from sessions where user_id = ${alice.user.id}`.execute(getDb());
    expect(left[0].n).toBe('0');
    expect(browser).toBeTruthy();
    expect((await sql<{ status: string }>`select status from proposals where id = ${proposalId}`.execute(getDb())).rows[0].status).toBe('rejected');
    expect((await sql<{ n: string }>`select count(*)::text as n from authorization_revocations where authorization_id = ${reviewAuthz}`.execute(getDb())).rows[0].n).toBe('1');
    const viaKey = await ticketVia({ 'x-api-key': alice.apiKey });
    expect(viaKey.status).toBe(401);
    // the person (or whoever reads the email) opens an email link: the old mandate is still refused
    const viaLink = await ticketVia({ cookie: `hap-session=${await createSession(alice.user.id, 'email-link')}` });
    const body = await viaLink.json();
    expect(viaLink.status, JSON.stringify(body)).toBeGreaterThanOrEqual(400);
    expect(JSON.stringify(body).toLowerCase()).toContain('revoked');
    // and after a NEW chain
    await giveChain(alice.user.id);
    const viaLink2 = await ticketVia({ cookie: `hap-session=${await createSession(alice.user.id, 'email-link')}` });
    expect(viaLink2.status).toBeGreaterThanOrEqual(400);
    const { rows: rev } = await sql<{ n: string }>`select count(*)::text as n from authorization_revocations where authorization_id = ${authz}`.execute(getDb());
    expect(rev[0].n).toBe('1');
  });

  it('the mandate route signs the team\'s approvers: a member with a new root DID drops out until the team admin confirms again', async () => {
    const owner = await newActor('owner');
    const bob = await newActor('bob');
    const carol = await newActor('carol');
    const profile = await newProfile(owner.user.id, charge);
    const { group } = await createGroup('Team approvers route', owner.user.id);
    await addMemberDirect(group.id, bob.user.id);
    await addMemberDirect(group.id, carol.user.id);
    await setProfileConfig(group.id, profile.id, {
      approvers: [bob.user.id, carol.user.id], grantors: [owner.user.id], approvals: 1,
      caps: { charge_max: { value: 5, kind: 'approval' } },
    });
    const bobChain = await giveChain(bob.user.id);
    const approversOf = async () => {
      const res = await mandateReq(owner.apiKey, mandateBody(profile, group.id, (await userRow(owner.user.id)).did, { charge_max: 10 }));
      expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
      const payload = decodeMandateBlob((await res.json()).blob).payload as unknown as { above_cap_approvers?: string[] };
      return [...(payload.above_cap_approvers ?? [])].sort();
    };
    const dids = async () => ({ bob: (await userRow(bob.user.id)).did, carol: (await userRow(carol.user.id)).did });

    let d = await dids();
    expect(d.bob).toBe(bobChain.root.did);
    expect(await approversOf()).toEqual([d.bob, d.carol].sort());

    await resetTakesEffect(bob.user.id);
    d = await dids();
    expect(await approversOf()).toEqual([d.carol]); // bob's placeholder DID is not signed in

    // a new root DID alone does not bring bob back
    const bobNew = await giveChain(bob.user.id);
    d = await dids();
    expect(d.bob).toBe(bobNew.root.did);
    expect(await approversOf()).toEqual([d.carol]);

    await confirmMemberRootDid(group.id, bob.user.id, owner.user.id);
    expect(await approversOf()).toEqual([d.bob, d.carol].sort());
  });

  it('the 0.7 mandate path signs the team\'s approvers through the same filter', async () => {
    const owner = await newActor('owner07');
    const bob = await newActor('bob07');
    const carol = await newActor('carol07');
    const profile = await newProfile(owner.user.id, charge);
    const { group } = await createGroup('Team approvers 0.7', owner.user.id);
    await addMemberDirect(group.id, bob.user.id);
    await addMemberDirect(group.id, carol.user.id);
    await setProfileConfig(group.id, profile.id, {
      approvers: [bob.user.id, carol.user.id], grantors: [owner.user.id], approvals: 1,
      caps: { charge_max: { value: 5, kind: 'approval' } },
    });
    await giveChain(bob.user.id);
    const approversOf = async () => {
      const res = await mandateReq(owner.apiKey, mandateBody(profile, group.id, (await userRow(owner.user.id)).did, { charge_max: 10 }, { supported_versions: ['0.7'] }));
      expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
      const payload = decodeMandateBlob((await res.json()).blob).payload as unknown as { version: string; above_cap_approvers?: string[] };
      expect(payload.version).toBe('0.7');
      return [...(payload.above_cap_approvers ?? [])].sort();
    };
    expect(await approversOf()).toEqual([bob.user.id, carol.user.id].sort());
    await resetTakesEffect(bob.user.id);
    expect(await approversOf()).toEqual([carol.user.id]);
    await giveChain(bob.user.id);
    expect(await approversOf()).toEqual([carol.user.id]);
    await confirmMemberRootDid(group.id, bob.user.id, owner.user.id);
    expect(await approversOf()).toEqual([bob.user.id, carol.user.id].sort());
  });

  it('the approvers pubkeys route lists no key for an approver who has not been confirmed again', async () => {
    const owner = await newActor('owner2');
    const bob = await newActor('bob2');
    const carol = await newActor('carol2');
    const { group } = await createGroup('Team pubkeys route', owner.user.id);
    await addMemberDirect(group.id, bob.user.id);
    await addMemberDirect(group.id, carol.user.id);
    const profileId = 'email@0.8';
    await setProfileConfig(group.id, profileId, { approvers: [bob.user.id, carol.user.id], grantors: [owner.user.id] });
    await setPubkey(bob.user.id, 'pk-bob');
    await setPubkey(carol.user.id, 'pk-carol');
    await giveChain(bob.user.id);
    const keys = async () => {
      const res = await pubkeysRoute.GET(
        new NextRequest(`http://localhost/api/groups/${group.id}/profile-config/${profileId}/approvers/pubkeys`, { method: 'GET', headers: { 'X-API-Key': owner.apiKey } }),
        { params: Promise.resolve({ id: group.id, profileId }) },
      );
      expect(res.status).toBe(200);
      return (await res.json()).pubkeys as Record<string, string>;
    };
    expect(await keys()).toEqual({ [bob.user.id]: 'pk-bob', [carol.user.id]: 'pk-carol' });
    await resetTakesEffect(bob.user.id);
    expect(await keys()).toEqual({ [carol.user.id]: 'pk-carol' });
    await giveChain(bob.user.id);
    expect(await keys()).toEqual({ [carol.user.id]: 'pk-carol' });
    await confirmMemberRootDid(group.id, bob.user.id, owner.user.id);
    expect(await keys()).toEqual({ [bob.user.id]: 'pk-bob', [carol.user.id]: 'pk-carol' });
  });
});

// ── after #134: the ticket route and the proposal routes ─────────────────────

describe('the ticket and proposal routes after a new root DID', () => {
  const perTx: Record<string, BoundDef> = { charge_max: { kind: 'per_transaction', of: 'charge_amount' }, charge_count_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] } };

  /** A team of owner, bob and carol; the owner grants under a team config with caps and two approvals. */
  async function team(approvals = 2) {
    const owner = await newActor('t-owner');
    const bob = await newActor('t-bob');
    const carol = await newActor('t-carol');
    const profile = await newProfile(owner.user.id, perTx);
    const { group } = await createGroup(`Team ${Math.random().toString(36).slice(2, 6)}`, owner.user.id);
    await addMemberDirect(group.id, bob.user.id);
    await addMemberDirect(group.id, carol.user.id);
    await setProfileConfig(group.id, profile.id, {
      approvers: [bob.user.id, carol.user.id], grantors: [owner.user.id], approvals,
      caps: { charge_max: { value: 5, kind: 'approval' } },
    });
    return { owner, bob, carol, profile, group };
  }
  const flag = (userId: string, on: boolean) => sql`
    update group_members set reconfirm_required = ${on}, confirmed_root_did = null where user_id = ${userId}
  `.execute(getDb());
  const code = (r: { body: any }) => r.body?.errors?.[0]?.code ?? r.body?.code;

  it('0.7 ticket: the approvers and the "approval impossible" count leave out a member awaiting re-confirmation', async () => {
    const t = await team(2);
    const authz = await grant(t.owner, t.profile, { bounds: { charge_max: 10 }, groupId: t.group.id });
    const over = () => ticketVia(t.owner, { authorizationId: authz, profile: t.profile, executionContext: { charge_amount: 10 } });
    const first = await over();
    expect([first.status, code(first)]).toEqual([409, 'APPROVAL_REQUIRED']);
    expect([...first.body.errors[0].approvers].sort()).toEqual([t.bob.user.id, t.carol.user.id].sort());
    await flag(t.bob.user.id, true);
    const blocked = await over();
    expect([blocked.status, code(blocked)]).toEqual([403, 'APPROVAL_IMPOSSIBLE']);
    // production still issues 0.7: Carol remains but two approvals are needed: the mandate has to be given again, in the approved words
    expect(blocked.body.errors[0].message).toBe('The people who may approve this have changed since the mandate was given. Nothing ran. Give the mandate again so it names the current approvers.');
    await flag(t.bob.user.id, false);
    expect(code(await over())).toBe('APPROVAL_REQUIRED');
    // none remain: the other sentence, verbatim
    await flag(t.bob.user.id, true);
    await flag(t.carol.user.id, true);
    const none = await over();
    expect(none.body.errors[0].message).toBe("Nobody who is still in the team can approve this. The team admin adds an approver in the team's settings.");
    await flag(t.bob.user.id, false);
    await flag(t.carol.user.id, false);
  });

  it('0.8 ticket: a signed approver awaiting re-confirmation does not count either', async () => {
    const t = await team(2);
    const body = mandateBodyFor(t.profile, t.group.id, (await userRow(t.owner.user.id)).did, { charge_max: 10 });
    const res = await mandateRoute.POST(new NextRequest('http://localhost/api/as/mandate', {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-API-Key': t.owner.apiKey }, body: JSON.stringify(body),
    }));
    expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
    const authz = body.authorization_id;
    const over = () => ticketVia(t.owner, { authorizationId: authz, profile: t.profile, executionContext: { charge_amount: 10 } });
    // the mandate must be attested before tickets: the owner is the only required domain here
    const first = await over();
    expect([first.status, code(first)]).toEqual([409, 'APPROVAL_REQUIRED']);
    await flag(t.bob.user.id, true);
    const blocked = await over();
    expect([blocked.status, code(blocked)]).toEqual([403, 'APPROVAL_IMPOSSIBLE']);
    // Carol remains but the mandate signs two approvals: the mandate has to be given again (not "nobody is left")
    const msg = (r: { body: any }) => String(r.body?.errors?.[0]?.message ?? '');
    expect(msg(blocked)).toContain('Give the mandate again so it names the current approvers');
    expect(msg(blocked)).not.toContain('Nobody who is still in the team');
    await flag(t.bob.user.id, false);
    expect(code(await over())).toBe('APPROVAL_REQUIRED');
    // none remain: the other sentence
    await disableMember(t.group.id, t.bob.user.id, t.owner.user.id);
    await disableMember(t.group.id, t.carol.user.id, t.owner.user.id);
    const none = await over();
    expect([none.status, code(none)]).toEqual([403, 'APPROVAL_IMPOSSIBLE']);
    expect(msg(none)).toContain('Nobody who is still in the team can approve this');
  });

  /** Files a v0.8 above-cap proposal of the team's owner under the mandate, naming the signed approvers' DIDs as readers (as a gateway does). */
  async function fileAboveCap(t: Awaited<ReturnType<typeof team>>, authorizationId: string) {
    const dids = [t.bob.user.did, t.carol.user.did];
    const owner = (await userRow(t.owner.user.id)).did;
    const hash = computeProposalContentHash({ amount: 1 });
    const wrap = () => ({ ct: Buffer.alloc(48, 1).toString('base64url'), enc: Buffer.alloc(32, 2).toString('base64url') });
    const res = await proposalsRoute.POST(new NextRequest('http://localhost/api/proposals', {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-API-Key': t.owner.apiKey },
      body: JSON.stringify({
        authorization_id: authorizationId, profile_id: t.profile.id, tool: 'pay__charge', action: 'pay__charge', actionType: 'charge',
        execution_context: { charge_amount: 10 }, pending_domains: [], pending_approvers: dids, proposalContentHash: hash,
        content: { v: 1, alg: 'HPKE-X25519-HKDF-SHA256-AES256GCM', ciphertext: Buffer.alloc(40, 3).toString('base64url'), hash,
          keys: {}, encrypted_keys: Object.fromEntries([owner, ...dids].map((d) => [d, wrap()])), readers: [owner, ...dids], unreadable: [] },
      }),
    }));
    return { status: res.status, body: await res.json() as { proposal?: { pendingApprovers?: string[] }; errors?: Array<{ code?: string; message?: string }> } };
  }
  async function v08Mandate(t: Awaited<ReturnType<typeof team>>) {
    const body = mandateBodyFor(t.profile, t.group.id, (await userRow(t.owner.user.id)).did, { charge_max: 10 });
    const res = await mandateRoute.POST(new NextRequest('http://localhost/api/as/mandate', {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-API-Key': t.owner.apiKey }, body: JSON.stringify(body),
    }));
    expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
    return body.authorization_id as string;
  }

  it('0.8 filing, "Cora can still approve": one signed approval and one approver left: filed to the one who remains; the one who left never counts', async () => {
    const t = await team(1);
    const authz = await v08Mandate(t);
    await disableMember(t.group.id, t.bob.user.id, t.owner.user.id);
    const r = await fileAboveCap(t, authz);
    expect(r.status, JSON.stringify(r.body)).toBe(201);
    expect(r.body.proposal?.pendingApprovers).toEqual([t.carol.user.id]);
  });

  it('0.8 filing: fewer approvers remain than the mandate signs (two needed, one left): refused "Give the mandate again", nothing filed', async () => {
    const t = await team(2);
    const authz = await v08Mandate(t);
    expect((await fileAboveCap(t, authz)).status).toBe(201);   // everybody there: filed
    await disableMember(t.group.id, t.bob.user.id, t.owner.user.id);
    const before = (await sql<{ n: string }>`select count(*)::text as n from proposals`.execute(getDb())).rows[0].n;
    const r = await fileAboveCap(t, authz);
    expect(r.status, JSON.stringify(r.body)).toBe(400);
    expect(r.body.errors?.[0]?.code).toBe('PROPOSAL_APPROVERS_INVALID');
    expect(r.body.errors?.[0]?.message).toContain('Give the mandate again');
    expect((await sql<{ n: string }>`select count(*)::text as n from proposals`.execute(getDb())).rows[0].n).toBe(before);
  });

  it('0.7 ticket, the team-ceiling path (an above-cap record with no signed caps): the same filter on its approvers', async () => {
    const t = await team(2);
    const now = nowSec();
    // Security review A3-7: this path is for a limit that comes from the group's ceiling (stricter than the mandate's own);
    // the mandate's own exhausted bound is that bound's refusal. So the 10 is the team's ceiling here, the mandate says 50.
    await setGroupLimits(t.group.id, { [t.profile.id]: { charge_max: 10 } });
    const bounds = { profile: t.profile.id, charge_max: 50 };
    const boundsHash = computeBoundsHash(bounds, t.profile);
    const authz = mintAuthorizationId();
    await createAuthorization({
      authorizationId: authz, boundsHash, contextHash: 'sha256:ctx', gateContentHashes: { intent: 'sha256:intent' },
      profileId: t.profile.id, bounds, requiredDomains: [t.owner.user.id], deferredCommitmentDomains: [],
      createdAt: now, createdBy: t.owner.user.id, groupId: t.group.id, commitmentMode: 'automatic', aboveCap: true, version: 1,
    });
    await addAttestedDomain(authz, t.owner.user.id);
    await publishAuthzAttestation({
      authorizationId: authz, domain: t.owner.user.id,
      blob: await buildVerifyingMandateBlob(t.profile, boundsHash, 'sha256:ctx', now + 3600, { ownerDid: t.owner.user.did, version: '0.7' }),
      expiresAt: now + 3600, publishedAt: now,
    });
    const over = () => ticketVia(t.owner, { authorizationId: authz, profile: t.profile, executionContext: { charge_amount: 20 } });
    const first = await over();
    expect([first.status, code(first)]).toEqual([409, 'APPROVAL_REQUIRED']);
    expect([...first.body.errors[0].approvers].sort()).toEqual([t.bob.user.id, t.carol.user.id].sort());
    await flag(t.bob.user.id, true);
    const blocked = await over();
    expect([blocked.status, code(blocked)]).toEqual([403, 'APPROVAL_IMPOSSIBLE']);
  });

  it('POST /api/proposals: pending_approvers leaves out a member awaiting re-confirmation; with none left it is refused', async () => {
    const t = await team(1);
    const authz = await grant(t.owner, t.profile, { bounds: { charge_max: 10 }, groupId: t.group.id });
    const make = (ids: string[]) => proposeVia(t.owner, authz, t.profile, { pending_approvers: ids, execution_context: { charge_amount: 10 } });
    await flag(t.bob.user.id, true);
    const one = await make([t.bob.user.id, t.carol.user.id]);
    expect(one.status, JSON.stringify(one.body)).toBe(201);
    const { rows } = await sql<{ pending_approvers: string[] }>`select pending_approvers from proposals where id = ${one.body.id ?? one.body.proposal?.id}`.execute(getDb());
    expect(rows[0].pending_approvers).toEqual([t.carol.user.id]);
    const none = await make([t.bob.user.id]);
    expect([none.status, code(none)]).toEqual([403, 'APPROVAL_IMPOSSIBLE']);
    await flag(t.bob.user.id, false);
    const both = await make([t.bob.user.id, t.carol.user.id]);
    const { rows: r2 } = await sql<{ pending_approvers: string[] }>`select pending_approvers from proposals where id = ${both.body.id ?? both.body.proposal?.id}`.execute(getDb());
    expect([...r2[0].pending_approvers].sort()).toEqual([t.bob.user.id, t.carol.user.id].sort());
  });

  it('approve, reject and resolve: a member awaiting re-confirmation cannot decide (APPROVER_RECONFIRMATION_REQUIRED); after confirmation they can', async () => {
    const t = await team(1);
    const authz = await grant(t.owner, t.profile, { bounds: { charge_max: 10 }, groupId: t.group.id });
    const p = await proposeVia(t.owner, authz, t.profile, { pending_approvers: [t.bob.user.id, t.carol.user.id], pending_domains: [t.owner.user.id], execution_context: { charge_amount: 10 } });
    expect(p.status, JSON.stringify(p.body)).toBe(201);
    const id = p.body.id ?? p.body.proposal?.id;
    await flag(t.bob.user.id, true);
    for (const r of [await approveVia(t.bob, id), await rejectVia(t.bob, id, 'no')]) {
      expect([r.status, code(r)]).toEqual([403, 'APPROVER_RECONFIRMATION_REQUIRED']);
    }
    // resolve: the owner's domain, a member awaiting re-confirmation
    await flag(t.owner.user.id, true);
    const res = await resolveVia(t.owner, id, 'commit', t.owner.user.id);
    expect([res.status, code(res)]).toEqual([403, 'APPROVER_RECONFIRMATION_REQUIRED']);
    await flag(t.owner.user.id, false);
    expect((await sql<{ status: string }>`select status from proposals where id = ${id}`.execute(getDb())).rows[0].status).toBe('pending');
    // the others still decide; once bob is confirmed he does too
    await flag(t.bob.user.id, false);
    const ok = await rejectVia(t.bob, id, 'no');
    expect(ok.status, JSON.stringify(ok.body)).toBeLessThan(300);
  });

  it('GET /api/users/:id/pubkey: no key for a member awaiting re-confirmation, except to themselves', async () => {
    const t = await team(1);
    await setPubkey(t.bob.user.id, 'pk-bob');
    const get = (as: { apiKey: string }, id: string) => userPubkeyRoute.GET(
      new NextRequest(`http://localhost/api/users/${id}/pubkey`, { method: 'GET', headers: { 'X-API-Key': as.apiKey } }),
      { params: Promise.resolve({ userId: id }) },
    );
    expect((await get(t.owner, t.bob.user.id)).status).toBe(200);
    await flag(t.bob.user.id, true);
    const refused = await get(t.owner, t.bob.user.id);
    expect([refused.status, (await refused.json()).code]).toEqual([409, 'APPROVER_RECONFIRMATION_REQUIRED']);
    expect((await get(t.bob, t.bob.user.id)).status).toBe(200); // their own lookup
    await flag(t.bob.user.id, false);
    expect((await get(t.owner, t.bob.user.id)).status).toBe(200);
  });

  it('a pending proposal where the reset account is only an approver: after take-effect that account cannot decide it, also with a new chain, until confirmed', async () => {
    const t = await team(1);
    await giveChain(t.bob.user.id);
    expect((await requestNew(t.bob.user.id)).status).toBe(201);
    // the proposal must outlive the wait: made late, under a mandate that is still valid at the due moment
    advance(50 * HOUR);
    const authz = await grant(t.owner, t.profile, { bounds: { charge_max: 10 }, groupId: t.group.id, ttl: 80000 });
    const p = await proposeVia(t.owner, authz, t.profile, { pending_approvers: [t.bob.user.id, t.carol.user.id], pending_domains: [t.owner.user.id], execution_context: { charge_amount: 10 } });
    expect(p.status, JSON.stringify(p.body)).toBe(201);
    const id = p.body.id ?? p.body.proposal?.id;
    advance(RESET_DELAY_SECONDS - 50 * HOUR + 1);
    expect(await applyDueResets(t.bob.user.id)).toBe(1);
    // the proposal of the OWNER is untouched by the reset of an approver
    expect((await sql<{ status: string }>`select status from proposals where id = ${id}`.execute(getDb())).rows[0].status).toBe('pending');
    // the reset account is dropped from the approver list; carol is left, so the proposal does not hang
    const { rows: left } = await sql<{ pending_approvers: string[]; status: string }>`select pending_approvers, status from proposals where id = ${id}`.execute(getDb());
    expect([left[0].status, left[0].pending_approvers]).toEqual(['pending', [t.carol.user.id]]);
    const viaCookie = async (route: typeof proposalApproveRoute | typeof proposalRejectRoute) => route.POST(
      new NextRequest(`http://localhost/api/proposals/${id}/${route === proposalApproveRoute ? 'approve' : 'reject'}`, {
        method: 'POST', headers: { 'Content-Type': 'application/json', cookie: `hap-session=${await createSession(t.bob.user.id, 'email-link')}` }, body: '{}',
      }),
      { params: Promise.resolve({ id }) },
    );
    for (const route of [proposalApproveRoute, proposalRejectRoute]) {
      const r = await viaCookie(route);
      expect(r.status).toBe(403); // no longer a required approver
    }
    await giveChain(t.bob.user.id);
    expect((await viaCookie(proposalApproveRoute)).status).toBe(403);
    // carol, not reset, still decides
    expect((await rejectVia(t.carol, id, 'no')).status).toBeLessThan(300);
  });

  it('a pending proposal whose only approver is the reset account is rejected at take-effect, so it does not hang', async () => {
    const t = await team(1);
    await giveChain(t.bob.user.id);
    expect((await requestNew(t.bob.user.id)).status).toBe(201);
    advance(50 * HOUR);
    const authz = await grant(t.owner, t.profile, { bounds: { charge_max: 10 }, groupId: t.group.id, ttl: 80000 });
    const p = await proposeVia(t.owner, authz, t.profile, { pending_approvers: [t.bob.user.id], pending_domains: [t.owner.user.id], execution_context: { charge_amount: 10 } });
    expect(p.status, JSON.stringify(p.body)).toBe(201);
    const id = p.body.id ?? p.body.proposal?.id;
    advance(RESET_DELAY_SECONDS - 50 * HOUR + 1);
    expect(await applyDueResets(t.bob.user.id)).toBe(1);
    const { rows } = await sql<{ status: string; pending_approvers: string[] }>`select status, pending_approvers from proposals where id = ${id}`.execute(getDb());
    expect([rows[0].status, rows[0].pending_approvers]).toEqual(['rejected', []]);
  });

  it('an approver awaiting re-confirmation reads no proposal as an approver (GET /api/proposals/:id and ?approver=me)', async () => {
    const t = await team(1);
    const authz = await grant(t.owner, t.profile, { bounds: { charge_max: 10 }, groupId: t.group.id });
    const p = await proposeVia(t.owner, authz, t.profile, { pending_approvers: [t.bob.user.id, t.carol.user.id], pending_domains: [t.owner.user.id], execution_context: { charge_amount: 10 } });
    const id = p.body.id ?? p.body.proposal?.id;
    const readOne = (as: { apiKey: string }) => proposalByIdRoute.GET(
      new NextRequest(`http://localhost/api/proposals/${id}`, { method: 'GET', headers: { 'X-API-Key': as.apiKey } }), { params: Promise.resolve({ id }) },
    );
    const list = (as: { apiKey: string }) => proposalsRoute.GET(
      new NextRequest('http://localhost/api/proposals?approver=me', { method: 'GET', headers: { 'X-API-Key': as.apiKey } }),
    );
    expect((await readOne(t.bob)).status).toBe(200);
    await flag(t.bob.user.id, true);
    const one = await readOne(t.bob);
    expect([one.status, await errCode(one)]).toEqual([403, 'APPROVER_RECONFIRMATION_REQUIRED']);
    // the owner and the other approver read it as before
    expect((await readOne(t.owner)).status).toBe(200);
    expect((await readOne(t.carol)).status).toBe(200);
    const proposals = await list(t.bob);
    expect([proposals.status, await errCode(proposals)]).toEqual([403, 'APPROVER_RECONFIRMATION_REQUIRED']);
    await flag(t.bob.user.id, false);
    expect((await list(t.bob)).status).toBe(200);
  });

  it('a person who left the team (disabled, or no member row) is told they are no longer a member, never "You took a new identity"; a member awaiting re-confirmation still is', async () => {
    const t = await team(1);
    const authz = await grant(t.owner, t.profile, { bounds: { charge_max: 10 }, groupId: t.group.id });
    const p = await proposeVia(t.owner, authz, t.profile, { pending_approvers: [t.bob.user.id, t.carol.user.id], pending_domains: [t.owner.user.id], execution_context: { charge_amount: 10 } });
    const id = p.body.id ?? p.body.proposal?.id;
    // a team that has a signed member list: only an active member can decide (the old rule holds elsewhere)
    await sql`
      insert into team_member_lists (team_id, version, list_hash, list, sigs, stored_by, stored_at)
      values (${t.group.id}, 1, ${'sha256:' + 'ab'.repeat(32)}, ${JSON.stringify({ v: 1 })}::jsonb, '[]'::jsonb, ${t.owner.user.id}, 0)
    `.execute(getDb());
    try {
      const list = (as: { apiKey: string }) => proposalByIdRoute.GET(
        new NextRequest(`http://localhost/api/proposals/${id}`, { method: 'GET', headers: { 'X-API-Key': as.apiKey } }), { params: Promise.resolve({ id }) },
      );
      const messageOf = async (r: Response) => ((await r.json()) as { errors?: Array<{ message?: string }> }).errors?.[0]?.message ?? '';
      // awaiting a re-confirmation (new identity): the old sentence
      await flag(t.bob.user.id, true);
      const awaiting = await list(t.bob);
      expect([awaiting.status, await messageOf(awaiting.clone())]).toEqual([403, expect.stringContaining('You took a new identity')]);
      await flag(t.bob.user.id, false);
      // removed from the team: the reason is that, whatever else holds
      await disableMember(t.group.id, t.bob.user.id, t.owner.user.id);
      const left = await list(t.bob);
      expect([left.status, await errCode(left.clone())]).toEqual([403, 'APPROVER_RECONFIRMATION_REQUIRED']);
      const text = await messageOf(left);
      expect(text).toContain('no longer an active member');
      expect(text).not.toContain('new identity');
      // the same, in both states at once: leaving is the reason that counts
      await flag(t.bob.user.id, true);
      expect(await messageOf(await list(t.bob))).toContain('no longer an active member');
    } finally {
      await sql`delete from team_member_lists where team_id = ${t.group.id}`.execute(getDb());
    }
  });

  it('the owner of an old mandate is refused even if its revocation row were missing (OWNER_IDENTITY_CHANGED)', async () => {
    const alice = await newActor('alice-did-check');
    const profile = await newProfile(alice.user.id, perTx);
    const { root } = await giveChain(alice.user.id);
    alice.user.did = root.did;
    // A mandate that outlives the 72-hour wait (the route caps a grant at 24 hours, so it is seeded as in v08-switch.test.ts).
    const now = nowSec();
    const bounds = { profile: profile.id, charge_max: 100 };
    const boundsHash = computeBoundsHash(bounds, profile);
    const authz = mintAuthorizationId();
    await createAuthorization({
      authorizationId: authz, boundsHash, contextHash: 'sha256:ctx', gateContentHashes: { intent: 'sha256:intent' },
      profileId: profile.id, bounds, requiredDomains: [alice.user.id], deferredCommitmentDomains: [],
      createdAt: now, createdBy: alice.user.id, groupId: alice.group.id, commitmentMode: 'automatic', version: 1,
    });
    await addAttestedDomain(authz, alice.user.id);
    await publishAuthzAttestation({
      authorizationId: authz, domain: alice.user.id,
      blob: await buildVerifyingMandateBlob(profile, boundsHash, 'sha256:ctx', now + 10 * DAY, { ownerDid: root.did, version: '0.7' }),
      expiresAt: now + 10 * DAY, publishedAt: now,
    });
    const post = async (headers: Record<string, string>) => ticketRoute.POST(new NextRequest('http://localhost/api/as/ticket', {
      method: 'POST', headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify({ authorizationId: authz, profileId: profile.id, action: 'pay__charge', actionType: 'charge', executionContext: { charge_amount: 5 }, idempotencyKey: 'k' + Math.random() }),
    }));
    expect((await legacy(alice.user.id, () => post({ 'x-api-key': alice.apiKey }))).status).toBe(201); // before: the mandate works

    await resetTakesEffect(alice.user.id);
    const link = async () => ({ cookie: `hap-session=${await createSession(alice.user.id, 'email-link')}` });
    const revoked = await post(await link());
    expect([revoked.status, await errCode(revoked)]).toEqual([403, 'MANDATE_REVOKED']);
    // the revocation row is gone: the second line holds
    await sql`delete from authorization_revocations where authorization_id = ${authz}`.execute(getDb());
    const refused = await post(await link());
    expect([refused.status, await errCode(refused)]).toEqual([403, 'OWNER_IDENTITY_CHANGED']);
    await giveChain(alice.user.id);
    // With a chain again, an email-link session alone changes nothing: refused before the mandate is read.
    expect(await errCode(await post(await link()))).toBe('EMAIL_LINK_READ_ONLY');
    // A session that may write meets the same second line.
    expect(await errCode(await post({ cookie: `hap-session=${await createSession(alice.user.id, 'browser')}` }))).toBe('OWNER_IDENTITY_CHANGED');
  });
});

// ── A team admin who replaced their own root DID ─────────────────────

describe('DEC-62: a team admin with a new root DID is re-confirmed', () => {
  /** A team whose admin took a new root DID (taken effect, new chain), with a member who could become admin. */
  async function adminReset() {
    const adm = await newActor('d62-admin');
    const m2 = await newActor('d62-member');
    const other = await newActor('d62-other');
    const { group } = await createGroup('Team DEC-62', adm.user.id);
    await addMemberDirect(group.id, m2.user.id);
    await addMemberDirect(group.id, other.user.id);
    await giveChain(adm.user.id);
    await resetTakesEffect(adm.user.id);
    const fresh = await giveChain(adm.user.id); // the new root DID
    return { adm, m2, other, group, fresh };
  }
  const asBrowser = async (userId: string, extra: Record<string, string> = {}) => ({ cookie: `hap-session=${await createSession(userId, 'browser')}`, ...extra });
  const identityCodeOf = async (userId: string) => identityCode((await userRow(userId)).root_did!);
  const confirmIdentity = (groupId: string, memberId: string, headers: Record<string, string>, body: unknown) => confirmIdentityRoute.POST(
    req(`/api/groups/${groupId}/members/${memberId}/confirm-identity`, { body, headers }), { params: Promise.resolve({ id: groupId, userId: memberId }) },
  );
  const transfer = async (groupId: string, fromUserId: string, toUserId: string) => adminTransferRoute.POST(
    req(`/api/groups/${groupId}/admin-transfer`, { body: { newAdminUserId: toUserId }, headers: await asBrowser(fromUserId) }), { params: Promise.resolve({ id: groupId }) },
  );

  it('A: the admin hands the role over DURING the wait, the new admin confirms the old one by the identity code, and the old admin is an approver again', async () => {
    const adm = await newActor('d62a-admin');
    const m2 = await newActor('d62a-member');
    const other = await newActor('d62a-other');
    const { group } = await createGroup('Team DEC-62 A', adm.user.id);
    await addMemberDirect(group.id, m2.user.id);
    await addMemberDirect(group.id, other.user.id);
    await giveChain(adm.user.id);
    expect((await requestNew(adm.user.id)).status).toBe(201);
    // not yet flagged: the admin may still hand the role over, through the existing route
    expect((await transfer(group.id, adm.user.id, m2.user.id)).status).toBe(200);
    advance(RESET_DELAY_SECONDS + 1);
    expect(await applyDueResets(adm.user.id)).toBe(1);
    await giveChain(adm.user.id);
    const t = { adm, m2, other, group };
    const all = [adm.user.id, other.user.id];
    expect(await eligibleApproverIds(group.id, all)).toEqual([other.user.id]);
    const code = await identityCodeOf(adm.user.id);
    // refused: wrong code, a code of someone else, no session of the right kind, cross-site, the old admin
    const wrong = await confirmIdentity(t.group.id, t.adm.user.id, await asBrowser(t.m2.user.id), { identity_code: '0000 0000 0000 0000 0000 0000' });
    expect([wrong.status, await errCode(wrong)]).toEqual([403, 'IDENTITY_CODE_MISMATCH']);
    const otherCode = await identityCodeOf(t.other.user.id);
    expect(await errCode(await confirmIdentity(t.group.id, t.adm.user.id, await asBrowser(t.m2.user.id), { identity_code: otherCode }))).toBe('IDENTITY_CODE_MISMATCH');
    expect(await errCode(await confirmIdentity(t.group.id, t.adm.user.id, await asBrowser(t.m2.user.id), {}))).toBe('MALFORMED');
    for (const [name, headers] of [
      ['email-link cookie', { cookie: await emailLinkCookie(t.m2.user.id) }],
      ['API key', { 'x-api-key': t.m2.apiKey }],
      ['no session', {}],
    ] as Array<[string, Record<string, string>]>) {
      const r = await confirmIdentity(t.group.id, t.adm.user.id, headers, { identity_code: code });
      expect([name, r.status, await errCode(r)]).toEqual([name, 401, 'BROWSER_SESSION_REQUIRED']);
    }
    const cross = await confirmIdentity(t.group.id, t.adm.user.id, await asBrowser(t.m2.user.id, { 'sec-fetch-site': 'cross-site' }), { identity_code: code });
    expect([cross.status, await errCode(cross)]).toEqual([403, 'CROSS_SITE']);
    const oldAdmin = await confirmIdentity(t.group.id, t.adm.user.id, await asBrowser(t.adm.user.id), { identity_code: code });
    expect([oldAdmin.status, await errCode(oldAdmin)]).toEqual([403, 'ADMIN_REQUIRED']);
    expect(await eligibleApproverIds(t.group.id, all)).toEqual([t.other.user.id]);

    // the new admin confirms
    const ok = await confirmIdentity(t.group.id, t.adm.user.id, await asBrowser(t.m2.user.id), { identity_code: code });
    expect(ok.status, JSON.stringify(await ok.clone().json())).toBe(200);
    expect(await eligibleApproverIds(t.group.id, all)).toEqual(all);
    // and the old admin is an approver again where it counts: the mandate route signs them in
    const profile = await newProfile(t.m2.user.id, { charge_max: { kind: 'per_transaction', of: 'charge_amount' }, charge_count_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] } });
    await setProfileConfig(t.group.id, profile.id, { approvers: [t.adm.user.id, t.other.user.id], grantors: [t.m2.user.id], approvals: 1, caps: { charge_max: { value: 5, kind: 'approval' } } });
    const res = await mandateRoute.POST(new NextRequest('http://localhost/api/as/mandate', {
      method: 'POST', headers: { 'Content-Type': 'application/json', 'X-API-Key': t.m2.apiKey },
      body: JSON.stringify(mandateBodyFor(profile, t.group.id, (await userRow(t.m2.user.id)).did, { charge_max: 10 })),
    }));
    expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
    const approvers = (decodeMandateBlob((await res.json()).blob).payload as unknown as { above_cap_approvers: string[] }).above_cap_approvers;
    expect([...approvers].sort()).toEqual([(await userRow(t.adm.user.id)).did, (await userRow(t.other.user.id)).did].sort());
  });


  it('the old admin, awaiting re-confirmation, cannot hand the role over (403 APPROVER_RECONFIRMATION_REQUIRED); with the flag off nothing changes', async () => {
    const t = await adminReset();
    const code = await identityCodeOf(t.adm.user.id);
    // nobody but the admin confirms, and the admin cannot confirm themselves
    const self = await confirmIdentity(t.group.id, t.adm.user.id, await asBrowser(t.adm.user.id), { identity_code: code });
    expect([self.status, await errCode(self)]).toEqual([403, 'ADMIN_IS_MEMBER']);
    const early = await confirmIdentity(t.group.id, t.adm.user.id, await asBrowser(t.m2.user.id), { identity_code: code });
    expect([early.status, await errCode(early)]).toEqual([403, 'ADMIN_REQUIRED']);
    // the transfer is refused while the admin awaits re-confirmation
    const refused = await transfer(t.group.id, t.adm.user.id, t.m2.user.id);
    expect([refused.status, (await refused.json()).code]).toEqual([403, 'APPROVER_RECONFIRMATION_REQUIRED']);
    expect((await sql<{ created_by: string }>`select created_by from groups where id = ${t.group.id}`.execute(getDb())).rows[0].created_by).toBe(t.adm.user.id);
    // a team admin who awaits nothing hands over as before
    const calm = await newActor('d62-calm-transfer');
    const mm = await newActor('d62-calm-member');
    const { group: g } = await createGroup('Team calm', calm.user.id);
    await addMemberDirect(g.id, mm.user.id);
    expect((await transfer(g.id, calm.user.id, mm.user.id)).status).toBe(200);
    // flag off: the check does not run at all, not even for a flagged admin
    process.env.SUVEREN_DEVICE_KEYS = 'off';
    expect((await transfer(t.group.id, t.adm.user.id, t.m2.user.id)).status).toBe(200);
    expect((await sql<{ created_by: string }>`select created_by from groups where id = ${t.group.id}`.execute(getDb())).rows[0].created_by).toBe(t.m2.user.id);
  });

  it('A: the confirmation holds for that root DID only: a member with no root DID yet cannot be confirmed', async () => {
    const adm = await newActor('d62-noroot-admin');
    const m2 = await newActor('d62-noroot-member');
    const { group } = await createGroup('Team DEC-62 noroot', adm.user.id);
    await addMemberDirect(group.id, m2.user.id);
    await giveChain(m2.user.id);
    await resetTakesEffect(m2.user.id);
    const r = await confirmIdentity(group.id, m2.user.id, await asBrowser(adm.user.id), { identity_code: '0000 0000 0000 0000 0000 0000' });
    expect([r.status, await errCode(r)]).toEqual([409, 'NO_ROOT_DID']);
  });

  it('an admin who awaits re-confirmation themselves confirms nobody', async () => {
    const adm = await newActor('d62-r2-admin');
    const mem = await newActor('d62-r2-member');
    const { group } = await createGroup('Team DEC-62 r2', adm.user.id);
    await addMemberDirect(group.id, mem.user.id);
    await giveChain(adm.user.id);
    await giveChain(mem.user.id);
    expect((await requestNew(adm.user.id)).status).toBe(201);
    expect((await requestNew(mem.user.id)).status).toBe(201);
    advance(RESET_DELAY_SECONDS + 1);
    expect(await applyDueResets()).toBeGreaterThanOrEqual(2);
    await giveChain(adm.user.id);
    await giveChain(mem.user.id);
    expect(await eligibleApproverIds(group.id, [adm.user.id, mem.user.id])).toEqual([]);
    const code = await identityCodeOf(mem.user.id);
    const r = await confirmIdentity(group.id, mem.user.id, await asBrowser(adm.user.id), { identity_code: code });
    expect([r.status, await errCode(r)]).toEqual([403, 'APPROVER_RECONFIRMATION_REQUIRED']);
    expect(await eligibleApproverIds(group.id, [adm.user.id, mem.user.id])).toEqual([]);
  });

  describe('C: Suveren support confirms in two steps by two different staff admins', () => {
    const base = (groupId: string, userId: string) => `/api/admin/groups/${groupId}/members/${userId}/identity-confirmation`;
    const ctx = (groupId: string, userId: string) => ({ params: Promise.resolve({ id: groupId, userId }) });
    const propose2 = (groupId: string, userId: string, headers: Record<string, string>, body: unknown = { call_attestation: { held_at: nowSec() - HOUR, summary: 'Video call, identity compared with the customer record.' } }) =>
      supportConfirmRoute.POST(req(base(groupId, userId), { body, headers }), ctx(groupId, userId));
    const confirm2 = (groupId: string, userId: string, headers: Record<string, string>) =>
      supportConfirmConfirmRoute.POST(req(`${base(groupId, userId)}/confirm`, { headers }), ctx(groupId, userId));
    const withdraw2 = (groupId: string, userId: string, headers: Record<string, string>) =>
      supportConfirmRoute.DELETE(req(base(groupId, userId), { method: 'DELETE', headers }), ctx(groupId, userId));
    async function staff() {
      const s1 = await newAccount();
      const s2 = await newAccount();
      const nobody = await newAccount();
      process.env.ADMIN_USER_IDS = `${s1.id},${s2.id}`;
      return { s1, s2, nobody };
    }
    const refusedWith = async (res: Response, status: number, code: string) => expect([res.status, await errCode(res.clone())]).toEqual([status, code]);
    // A staff admin's browser session opened with a passkey (administrators act only after a passkey sign-in).
    const asStaff = async (userId: string, extra: Record<string, string> = {}) => ({ cookie: `hap-session=${await createSession(userId, 'browser', 'passkey')}`, ...extra });

    it('propose, then a DIFFERENT admin confirms: the team admin is an approver again; both names are stored; every wrong session is refused', async () => {
      const t = await adminReset();
      const { s1, s2, nobody } = await staff();
      const all = [t.adm.user.id, t.other.user.id];
      expect(await eligibleApproverIds(t.group.id, all)).toEqual([t.other.user.id]);

      // sessions of the wrong kind, at every step
      const key1 = await generateApiKey(s1.id);
      const token = (await (await signInAs(t.fresh.root, t.fresh.first, { seq: 0, hash: (await sql<{ entry_hash: string }>`select entry_hash from device_chain_entries where user_id = ${t.adm.user.id} and seq = 0`.execute(getDb())).rows[0].entry_hash })).json()).token;
      const wrong: Array<[string, Record<string, string>]> = [
        ['email-link session of a staff admin', { cookie: await emailLinkCookie(s1.id) }],
        ['API key of a staff admin', { 'x-api-key': key1 }],
        ['device session', { authorization: `Bearer ${token}` }],
        ['no session', {}],
      ];
      for (const [name, headers] of wrong) {
        for (const r of [await propose2(t.group.id, t.adm.user.id, headers), await confirm2(t.group.id, t.adm.user.id, headers), await withdraw2(t.group.id, t.adm.user.id, headers)]) {
          expect([name, r.status, await errCode(r.clone())]).toEqual([name, 401, 'BROWSER_SESSION_REQUIRED']);
        }
      }
      await refusedWith(await propose2(t.group.id, t.adm.user.id, await asStaff(nobody.id)), 403, 'ADMIN_REQUIRED');
      // a staff admin's browser session opened with the API key: not signed in with a passkey
      for (const r of [
        await propose2(t.group.id, t.adm.user.id, await asBrowser(s1.id)),
        await confirm2(t.group.id, t.adm.user.id, await asBrowser(s2.id)),
        await withdraw2(t.group.id, t.adm.user.id, await asBrowser(s1.id)),
      ]) await refusedWith(r, 403, 'ADMIN_SIGNIN_REQUIRED');
      for (const r of [
        await propose2(t.group.id, t.adm.user.id, await asStaff(s1.id, { 'sec-fetch-site': 'cross-site' })),
        await confirm2(t.group.id, t.adm.user.id, await asStaff(s2.id, { origin: 'https://evil.example' })),
        await withdraw2(t.group.id, t.adm.user.id, await asStaff(s1.id, { 'sec-fetch-site': 'cross-site' })),
      ]) await refusedWith(r, 403, 'CROSS_SITE');
      expect((await sql<{ n: string }>`select count(*)::text as n from member_confirmation_requests`.execute(getDb())).rows[0].n).toBe('0');

      // step 1: pending, changes nothing
      await refusedWith(await confirm2(t.group.id, t.adm.user.id, await asStaff(s2.id)), 409, 'NO_PENDING_CONFIRMATION');
      const p = await propose2(t.group.id, t.adm.user.id, await asStaff(s1.id));
      expect(p.status, JSON.stringify(await p.clone().json())).toBe(202);
      expect(await eligibleApproverIds(t.group.id, all)).toEqual([t.other.user.id]);
      await refusedWith(await propose2(t.group.id, t.adm.user.id, await asStaff(s2.id)), 409, 'CONFIRMATION_PENDING');
      // the same admin cannot confirm their own proposal
      await refusedWith(await confirm2(t.group.id, t.adm.user.id, await asStaff(s1.id)), 403, 'SECOND_ADMIN_REQUIRED');
      expect(await eligibleApproverIds(t.group.id, all)).toEqual([t.other.user.id]);
      // step 2
      const c = await confirm2(t.group.id, t.adm.user.id, await asStaff(s2.id));
      expect(c.status, JSON.stringify(await c.clone().json())).toBe(200);
      expect(await eligibleApproverIds(t.group.id, all)).toEqual(all);
      const { rows } = await sql<Record<string, any>>`select * from member_confirmation_requests where user_id = ${t.adm.user.id}`.execute(getDb());
      expect([rows[0].state, rows[0].proposed_by, rows[0].confirmed_by]).toEqual(['confirmed', s1.id, s2.id]);
      // nothing left to confirm
      await refusedWith(await propose2(t.group.id, t.adm.user.id, await asStaff(s1.id)), 409, 'NOT_AWAITING');
    });

    it('either staff admin withdraws a pending proposal; a withdrawn one cannot be confirmed', async () => {
      const t = await adminReset();
      const { s1, s2 } = await staff();
      await refusedWith(await withdraw2(t.group.id, t.adm.user.id, await asStaff(s1.id)), 409, 'NO_PENDING_CONFIRMATION');
      expect((await propose2(t.group.id, t.adm.user.id, await asStaff(s1.id))).status).toBe(202);
      expect((await withdraw2(t.group.id, t.adm.user.id, await asStaff(s2.id))).status).toBe(200);
      await refusedWith(await confirm2(t.group.id, t.adm.user.id, await asStaff(s2.id)), 409, 'NO_PENDING_CONFIRMATION');
      expect((await propose2(t.group.id, t.adm.user.id, await asStaff(s2.id))).status).toBe(202);
      expect((await withdraw2(t.group.id, t.adm.user.id, await asStaff(s2.id))).status).toBe(200); // the proposer
      expect(await eligibleApproverIds(t.group.id, [t.adm.user.id])).toEqual([]);
    });

    it('refuses each unmet check with its own code: not the team admin, not awaiting, no root DID, a staff admin who is the member, a bad attestation, the root DID changed', async () => {
      const t = await adminReset();
      const { s1, s2 } = await staff();
      // a member who is not the team admin is confirmed by the team admin
      await sql`update group_members set reconfirm_required = true, confirmed_root_did = null where user_id = ${t.other.user.id}`.execute(getDb());
      await refusedWith(await propose2(t.group.id, t.other.user.id, await asStaff(s1.id)), 409, 'TEAM_ADMIN_CONFIRMS');
      // bad attestations
      await refusedWith(await propose2(t.group.id, t.adm.user.id, await asStaff(s1.id), {}), 400, 'MALFORMED');
      await refusedWith(await propose2(t.group.id, t.adm.user.id, await asStaff(s1.id), { call_attestation: { held_at: nowSec(), summary: ' ' } }), 400, 'MALFORMED');
      await refusedWith(await propose2(t.group.id, t.adm.user.id, await asStaff(s1.id), { call_attestation: { held_at: nowSec() - 31 * DAY, summary: 'old' } }), 403, 'CONFIRMATION_CHECK_FAILED');
      // a staff admin who is the account itself
      process.env.ADMIN_USER_IDS = `${s1.id},${s2.id},${t.adm.user.id}`;
      await refusedWith(await propose2(t.group.id, t.adm.user.id, await asStaff(t.adm.user.id)), 403, 'ADMIN_IS_ACCOUNT');
      process.env.ADMIN_USER_IDS = `${s1.id},${s2.id}`;
      // the root DID changes between the two steps
      expect((await propose2(t.group.id, t.adm.user.id, await asStaff(s1.id))).status).toBe(202);
      const was = (await userRow(t.adm.user.id)).root_did;
      await sql`update users set root_did = ${'did:key:z6MkOther' + 'x'.repeat(30)} where id = ${t.adm.user.id}`.execute(getDb());
      await refusedWith(await confirm2(t.group.id, t.adm.user.id, await asStaff(s2.id)), 409, 'ROOT_CHANGED');
      await sql`update users set root_did = ${was} where id = ${t.adm.user.id}`.execute(getDb());
      // no root DID yet (the new chain not made)
      const bare = await newActor('d62-bare');
      const { group: g2 } = await createGroup('Team DEC-62 bare', bare.user.id);
      await giveChain(bare.user.id);
      await resetTakesEffect(bare.user.id);
      await refusedWith(await propose2(g2.id, bare.user.id, await asStaff(s1.id)), 409, 'NO_ROOT_DID');
      // not awaiting: a team admin who never changed identity
      const calm = await newActor('d62-calm');
      const { group: g3 } = await createGroup('Team DEC-62 calm', calm.user.id);
      await refusedWith(await propose2(g3.id, calm.user.id, await asStaff(s1.id)), 409, 'NOT_AWAITING');
    });

    it('is off with the flag off', async () => {
      process.env.SUVEREN_DEVICE_KEYS = 'off';
      expect((await propose2('g', 'u', {})).status).toBe(404);
      expect((await confirm2('g', 'u', {})).status).toBe(404);
      expect((await withdraw2('g', 'u', {})).status).toBe(404);
      expect((await confirmIdentity('g', 'u', {}, {})).status).toBe(404);
    });
  });
});
