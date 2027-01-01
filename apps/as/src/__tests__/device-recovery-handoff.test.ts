/**
 * The recovery hand-off, AS side, against a
 * real Postgres through the real route handlers. The contract is the gateway's
 * `device-recovery-contract.ts`: lookup, stage, authorise (page + form), redeem.
 *
 * Every refusal is tested for what it must leave behind: nothing appended, the staged entry still
 * usable by the right person, or spent where it must be spent.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { webcrypto, createHash, randomBytes as nodeRandom } from 'node:crypto';
import { sql } from 'kysely';
import {
  b64uEncode,
  buildEntry,
  deriveRootKey,
  ecdsaRawToDer,
  ed25519PublicKey,
  entryHash,
  keyIdOf,
  randomBytes,
  signEntry,
  signObject,
  type ChainEntry,
  type CheckKey,
  type DeviceRecord,
} from '@humanagencyp/hap-core/device-keys';

process.env.SUVEREN_DEVICE_KEYS = 'on';

const chainRoute = await import('../app/api/devices/chain/route');
const enrolRoute = await import('../app/api/enrolment-codes/route');
const authSessionRoute = await import('../app/api/auth/session/route');
const lookupRoute = await import('../app/api/devices/recovery/chain/route');
const stageRoute = await import('../app/api/devices/recovery/handoffs/route');
const authorizeRoute = await import('../app/api/devices/recovery/authorize/route');
const redeemRoute = await import('../app/api/devices/recovery/redeem/route');
const resetRoute = await import('../app/api/identity/reset/route');
const { setIdentityResetAvailableForTests } = await import('../lib/device-keys/identity-cancel');
const { applyDueResets } = await import('../lib/device-keys/identity-reset');
const recoverPage = await import('../app/recover/route');
const linkPage = await import('../app/recover/link/route');
const linkRoute = await import('../app/api/devices/recovery/link/route');
const appPage = await import('../app/recover/app/route');
const { appendEntry } = await import('../lib/device-keys/chain-store');
const { setDeviceEventMailSenderForTests, resetDeviceEventMailLimitForTests } = await import('../lib/device-keys/device-event-mail');
const deviceMails: Array<{ subject: string; text: string }> = [];
setDeviceEventMailSenderForTests(async (_to, m) => { deviceMails.push(m); });
const { escapeHtml: escapeHtmlForTest } = await import('../lib/device-keys/page-shell');
const { deviceErrorResponse } = await import('../lib/device-keys/errors');
const { registerUser, generateApiKey } = await import('../lib/users');
const { createSession } = await import('../lib/session');
const { getDb } = await import('../lib/db');
const { getPublicKeyHex } = await import('../lib/keys');
const { setRootSignedNoticeSink, setStagedRecoveryNoticeSink } = await import('../lib/device-keys/device-notices');
const { confirmCodeOf, recoveryCsrfToken, stateHashOf, setRecoveryMailer, recoveryMailText, startedText, startedOnLine, RECOVERY_WARNING, HANDOFF_TTL, RECOVERY_COOKIE } = await import('../lib/device-keys/recovery');
import type { RecoveryMail } from '../lib/device-keys/recovery';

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

/** A root-signed entry appended as the hand-off's last step does it (the chain route takes none): used to SET UP chains here. */
async function viaEmailLink(entry: unknown, userId: string): Promise<Response> {
  try {
    const { head } = await appendEntry(entry, { emailLink: { userId } });
    return Response.json({ head }, { status: 201 });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}

// ── HTTP helpers ─────────────────────────────────────────────────────────────

const ORIGIN = 'http://localhost';

/** A caller address of its own: the per-caller limits are shared by every test file of a run. */
function ip(): string {
  return `10.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}`;
}

function jreq(url: string, body: unknown, headers: Record<string, string> = {}, raw = false): NextRequest {
  return new NextRequest(`${ORIGIN}${url}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-forwarded-for': ip(), ...headers },
    body: raw ? (body as string) : JSON.stringify(body),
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

/** A generic email-link session of the account (older, or opened any other way): it must NEVER carry a recovery. */
async function emailLinkToken(userId: string): Promise<string> {
  return createSession(userId, 'email-link');
}

async function enrolled(firstLabel?: string) {
  const user = await newAccount();
  const root = await newRoot();
  const first = await newDevice({ label: firstLabel });
  const g = await genesisEntry(root, first);
  const code = (await (await enrolRoute.POST(new NextRequest(`${ORIGIN}/api/enrolment-codes`, { method: 'POST', headers: { cookie: `hap-session=${await emailLinkToken(user.id)}`, 'content-type': 'application/json' } }))).json()).code;
  const res = await chainRoute.POST(jreq('/api/devices/chain', { entry: g, enrolment_code: code }));
  expect(res.status).toBe(201);
  return { user, root, first, g };
}

async function resetEntry(root: Root, prev: ChainEntry, joiner: Device, signWith: Root = root): Promise<ChainEntry> {
  const e = buildEntry({
    root_did: root.did, seq: prev.seq + 1, prev: await entryHash(prev), op: 'reset', created_at: 1794000400,
    signer: 'root', device: joiner.record,
  });
  const h = await entryHash(e);
  e.sigs = [await signEntry(e, 'root', signWith.privateSeed), await signEntry(e, joiner.record.key_id, joiner.seed)];
  if (joiner.checkPriv) e.checks = [{ by: joiner.record.key_id, check: await checkOver(joiner.checkPriv, h) }];
  return e;
}

async function rotateEntry(root: Root, prev: ChainEntry, granter: Device, newer: Root): Promise<ChainEntry> {
  const e = buildEntry({
    root_did: root.did, seq: prev.seq + 1, prev: await entryHash(prev), op: 'rotate-root', created_at: 1794000420,
    signer: 'root', new_root: b64uEncode(newer.publicKey),
  });
  const h = await entryHash(e);
  e.sigs = [await signEntry(e, 'root', root.privateSeed), await signEntry(e, granter.record.key_id, granter.seed)];
  e.checks = [{ by: granter.record.key_id, check: await checkOver(granter.checkPriv!, h) }];
  return e;
}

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

/** A root-signed `set` that gives `target` the check key `check` (made by a computer that had none at set-up). */
async function rootSetEntry(root: Root, prev: ChainEntry, target: Device, check: { check: CheckKey | null; priv: webcrypto.CryptoKey | null }): Promise<ChainEntry> {
  const e = buildEntry({
    root_did: root.did, seq: prev.seq + 1, prev: await entryHash(prev), op: 'set', created_at: 1794000430,
    signer: 'root', target: target.record.key_id, check: check.check,
  });
  const h = await entryHash(e);
  e.sigs = [await signEntry(e, 'root', root.privateSeed)];
  if (check.priv) e.checks = [{ by: target.record.key_id, check: await checkOver(check.priv, h) }];
  return e;
}

/** The root-signed `reset` made by a gateway that holds `root`, on top of `prev`. */
async function freshReset(root: Root, prev: ChainEntry, label = 'New computer') {
  const dev = await newDevice({ label });
  const entry = await resetEntry(root, prev, dev);
  return { dev, entry, hash: await entryHash(entry) };
}

// PKCE as the gateway does it.
function pkce() {
  const verifier = nodeRandom(32).toString('base64url');
  return { verifier, challenge: createHash('sha256').update(verifier, 'ascii').digest('base64url') };
}

async function lookupBody(root: Root, tweak: (l: Record<string, unknown>) => void = () => {}, signWith: Root = root) {
  const lookup: Record<string, unknown> = {
    typ: 'suveren-recovery-lookup', v: 1, aud: await getPublicKeyHex(), root_pub: b64uEncode(root.publicKey), issued_at: Math.floor(Date.now() / 1000),
  };
  tweak(lookup);
  return { lookup, sig: await signObject(lookup, signWith.privateSeed) };
}

const STATE = 'abcdefghijklmnopqrstuvwxyz012345-_ABCDEFGHIJ';
const PORT = 41234;

const mails: RecoveryMail[] = [];
let mailFails = false;
setRecoveryMailer((m) => { if (mailFails) throw new Error('smtp down'); mails.push(m); });
const stagedNotices: Array<Record<string, unknown>> = [];
setStagedRecoveryNoticeSink((n) => { stagedNotices.push(n as unknown as Record<string, unknown>); });

async function stage(entry: ChainEntry, extra: Record<string, unknown> = {}): Promise<Response> {
  return stageRoute.POST(jreq('/api/devices/recovery/handoffs', {
    entry, code_challenge: pkce().challenge, port: PORT, state_hash: stateHashOf(STATE), ...extra,
  }));
}

/** Stage it as the gateway does; the mailed link is read from the mail the account got. */
async function staged(entry: ChainEntry) {
  const p = pkce();
  const res = await stage(entry, { code_challenge: p.challenge });
  expect(res.status).toBe(201);
  const link = mails.filter((m) => m.kind === 'link').pop() as Extract<RecoveryMail, { kind: 'link' }>;
  const linkToken = new URL(link.url).searchParams.get('token')!;
  return { ...(await res.json()) as { handoff_id: string; expires_at: number }, ...p, linkToken, link };
}

function linkPost(token: string, headers: Record<string, string> = {}): NextRequest {
  const f = new URLSearchParams({ token });
  return new NextRequest(`${ORIGIN}/api/devices/recovery/link`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: ORIGIN, 'x-forwarded-for': ip(), ...headers },
    body: f.toString(),
  });
}

/** The person clicks the mailed link and its button: the value of the `hap-recovery` cookie that comes back. */
async function linkSession(linkToken: string): Promise<string> {
  const res = await linkRoute.POST(linkPost(linkToken));
  expect(res.status).toBe(200);
  const m = new RegExp(`${RECOVERY_COOKIE}=([^;]+)`).exec(res.headers.get('set-cookie') ?? '');
  expect(m).toBeTruthy();
  return m![1];
}

async function signedIn(entry: ChainEntry) {
  const h = await staged(entry);
  return { ...h, session: await linkSession(h.linkToken) };
}

function pageReq(handoff: string, session?: string, port: string | number = PORT, state = STATE): NextRequest {
  const q = new URLSearchParams({ handoff, port: String(port), state });
  return new NextRequest(`${ORIGIN}/recover?${q.toString()}`, { headers: session ? { cookie: `${RECOVERY_COOKIE}=${session}` } : {} });
}

function formReq(fields: Record<string, string | undefined>, cookie?: string, headers: Record<string, string> = {}): NextRequest {
  const f = new URLSearchParams();
  for (const [k, v] of Object.entries(fields)) if (v !== undefined) f.set(k, v);
  return new NextRequest(`${ORIGIN}/api/devices/recovery/authorize`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: ORIGIN, 'x-forwarded-for': ip(), ...(cookie ? { cookie } : {}), ...headers },
    body: f.toString(),
  });
}

async function press(handoff: string, session: string, over: Record<string, string | undefined> = {}, headers: Record<string, string> = {}): Promise<Response> {
  return authorizeRoute.POST(formReq(
    { handoff, port: String(PORT), state: STATE, csrf: recoveryCsrfToken(session, handoff), ...over },
    `${RECOVERY_COOKIE}=${session}`, headers,
  ));
}

function location(res: Response): URL {
  expect(res.status).toBe(302);
  return new URL(res.headers.get('location')!);
}

async function redeem(code: string, verifier: string, ipAddr = ip()): Promise<Response> {
  return redeemRoute.POST(jreq('/api/devices/recovery/redeem', { code, code_verifier: verifier }, { 'x-forwarded-for': ipAddr }));
}

async function chainLength(userId: string): Promise<number> {
  const { rows } = await sql<{ n: string }>`select count(*)::text as n from device_chain_entries where user_id = ${userId}`.execute(getDb());
  return Number(rows[0].n);
}

async function handoffRows(userId: string) {
  const { rows } = await sql<Record<string, unknown>>`select * from recovery_handoffs where user_id = ${userId} order by created_at, id_hash`.execute(getDb());
  return rows;
}

/** The stored rotate-root entry of the account with this root DID (the head after a rotation). */
async function handoffRowsOf(rootDid: string): Promise<{ rot: ChainEntry }> {
  const { rows } = await sql<{ entry: ChainEntry }>`
    select e.entry from device_chain_entries e join users u on u.id = e.user_id where u.root_did = ${rootDid} order by e.seq desc limit 1
  `.execute(getDb());
  return { rot: rows[0].entry };
}

async function statusesOf(userId: string): Promise<string[]> {
  return (await handoffRows(userId)).map((r) => r.status as string).sort();
}

async function activeDeviceIds(userId: string): Promise<string[]> {
  const { rows } = await sql<{ key_id: string }>`select key_id from devices where user_id = ${userId} and removed_seq is null order by key_id`.execute(getDb());
  return rows.map((r) => r.key_id);
}

const notices: Array<Record<string, unknown>> = [];
setRootSignedNoticeSink((n) => { notices.push(n as unknown as Record<string, unknown>); });
afterEach(() => { notices.length = 0; mails.length = 0; stagedNotices.length = 0; mailFails = false; deviceMails.length = 0; resetDeviceEventMailLimitForTests(); });

// ── 1. lookup ────────────────────────────────────────────────────────────────

/**
 * The limiter is a fixed window (rate-limit.ts: bucket = floor(now / window)). A burst that
 * straddles a minute boundary lands in two buckets and never reaches the limit, so a test that
 * counts requests must hold the clock still for the burst.
 */
function pinClock(at: number = Date.now()) {
  const spy = vi.spyOn(Date, 'now').mockReturnValue(at);
  return { restore: () => spy.mockRestore() };
}

describe('recovery lookup: POST /api/devices/recovery/chain', () => {
  it('answers the chain to a request signed by the root key in force', async () => {
    const { user, root, g } = await enrolled();
    const res = await lookupRoute.POST(jreq('/api/devices/recovery/chain', await lookupBody(root)));
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.root_did).toBe(root.did);
    expect(body.entries).toHaveLength(1);
    expect(body.head).toEqual({ seq: 0, hash: await entryHash(g) });
    expect('pending_identity_reset' in body).toBe(false); // omitted, never null
    expect(await chainLength(user.id)).toBe(1);
  });

  it('answers a signed request ONCE: the same bytes again are a replay, a fresh one works', async () => {
    const { root } = await enrolled();
    const body = await lookupBody(root);
    expect((await lookupRoute.POST(jreq('/api/devices/recovery/chain', body))).status).toBe(200);
    const again = await lookupRoute.POST(jreq('/api/devices/recovery/chain', body));
    expect([again.status, await errCode(again)]).toEqual([404, 'NO_CHAIN']);
    // Based on the first request's time, not the clock: read twice, the clock may cross a second and give the same bytes.
    const fresh = await lookupBody(root, (l) => { l.issued_at = (body.lookup.issued_at as number) - 1; });
    expect((await lookupRoute.POST(jreq('/api/devices/recovery/chain', fresh))).status).toBe(200);
  });

  it('is the SAME 404 NO_CHAIN for every failure: no oracle', async () => {
    const { root } = await enrolled();
    const stranger = await newRoot(); // a key with no chain at all, validly signed
    const aud = await getPublicKeyHex();
    // The cases sit 301 s off the clock, one second past the 300 s the route allows. Read
    // unpinned, the route's clock can tick a second after `now` was taken and turn +301 into
    // an accepted 300; so the test and the route read one held clock.
    const pin = pinClock();
    try {
      const now = Math.floor(Date.now() / 1000);
      const cases: Array<[string, unknown]> = [
        ['unknown key, valid signature', await lookupBody(stranger)],
        ['wrong aud', await lookupBody(root, (l) => { l.aud = '00'.repeat(32); })],
        ['aud of another case', await lookupBody(root, (l) => { l.aud = aud.toUpperCase(); })],
        ['stale (-301 s)', await lookupBody(root, (l) => { l.issued_at = now - 301; })],
        ['from the future (+301 s)', await lookupBody(root, (l) => { l.issued_at = now + 301; })],
        ['wrong typ', await lookupBody(root, (l) => { l.typ = 'suveren-device-signin'; })],
        ['wrong version', await lookupBody(root, (l) => { l.v = 2; })],
        ['extra member', await lookupBody(root, (l) => { l.extra = 1; })],
        ['non-integer issued_at', await lookupBody(root, (l) => { l.issued_at = now + 0.5; })],
        ['signed by another key', await lookupBody(root, () => {}, stranger)],
        ['root_pub of another key, signature of this', { ...(await lookupBody(root)), lookup: (await lookupBody(stranger, (l) => { l.issued_at = now - 2; })).lookup }],
        ['bad root_pub length', await lookupBody(root, (l) => { l.root_pub = 'AAAA'; })],
        ['empty object', {}],
        ['no signature', { lookup: (await lookupBody(root)).lookup }],
      ];
      const answers: string[] = [];
      for (const [name, body] of cases) {
        const res = await lookupRoute.POST(jreq('/api/devices/recovery/chain', body));
        expect([name, res.status]).toEqual([name, 404]);
        answers.push(JSON.stringify(await res.json()));
      }
      for (const raw of ['not json', '[]', 'null']) {
        const res = await lookupRoute.POST(jreq('/api/devices/recovery/chain', raw, {}, true));
        expect([raw, res.status]).toEqual([raw, 404]);
        answers.push(JSON.stringify(await res.json()));
      }
      expect(new Set(answers).size).toBe(1);
      expect(JSON.parse(answers[0]).errors[0].code).toBe('NO_CHAIN');
    } finally {
      pin.restore();
    }
  });

  it('only the root key IN FORCE: after a rotate-root the new key finds the chain and the old one finds nothing', async () => {
    const { user, root, first, g } = await enrolled();
    const newer = await newRoot();
    const rot = await rotateEntry(root, g, first, newer);
    const ok = await viaEmailLink(rot, user.id);
    expect(ok.status).toBe(201);

    const old = await lookupRoute.POST(jreq('/api/devices/recovery/chain', await lookupBody(root)));
    expect(old.status).toBe(404);
    expect(await errCode(old)).toBe('NO_CHAIN');
    const now = await lookupRoute.POST(jreq('/api/devices/recovery/chain', await lookupBody(newer)));
    expect(now.status).toBe(200);
    const body = await now.json();
    expect(body.root_did).toBe(root.did); // the identity does not change
    expect(body.entries).toHaveLength(2);
    expect(body.head.seq).toBe(1);
  });

  it('a suspended account gives the same 404', async () => {
    const { user, root } = await enrolled();
    await sql`update users set status = 'suspended' where id = ${user.id}`.execute(getDb());
    const res = await lookupRoute.POST(jreq('/api/devices/recovery/chain', await lookupBody(root)));
    expect(res.status).toBe(404);
    expect(await errCode(res)).toBe('NO_CHAIN');
  });

  it('ROOT_KEY_TAKEN: no account can take another account\'s root key as its own, so a lookup never has two answers', async () => {
    const a = await enrolled();
    const b = await enrolled();
    const post = (entry: ChainEntry) => viaEmailLink(entry, b.user.id);
    // b rotates to a's FIRST root key
    const toFirst = await rotateEntry(b.root, b.g, b.first, a.root);
    const r1 = await post(toFirst);
    expect([r1.status, await errCode(r1)]).toEqual([409, 'ROOT_KEY_TAKEN']);
    // the handoff refuses it before the button too
    const s1 = await stage(toFirst);
    expect([s1.status, await errCode(s1)]).toEqual([409, 'ROOT_KEY_TAKEN']);
    expect(await chainLength(b.user.id)).toBe(1);
    // a rotates; then b cannot take a's NEW key either
    const aNew = await newRoot();
    expect((await viaEmailLink(await rotateEntry(a.root, a.g, a.first, aNew), a.user.id)).status).toBe(201);
    const toRotated = await rotateEntry(b.root, b.g, b.first, aNew);
    expect(await errCode(await post(toRotated))).toBe('ROOT_KEY_TAKEN');
    expect(await errCode(await stage(toRotated))).toBe('ROOT_KEY_TAKEN');
    // a fresh key is fine, and the lookup of a's key in force still has one answer
    expect((await post(await rotateEntry(b.root, b.g, b.first, await newRoot()))).status).toBe(201);
    expect((await lookupRoute.POST(jreq('/api/devices/recovery/chain', await lookupBody(aNew)))).status).toBe(200);
  });

  it('ROOT_KEY_TAKEN: a new identity cannot start on a key that is another account\'s rotated root', async () => {
    const a = await enrolled();
    const aNew = await newRoot();
    expect((await viaEmailLink(await rotateEntry(a.root, a.g, a.first, aNew), a.user.id)).status).toBe(201);
    const victim = await newAccount();
    const dev = await newDevice();
    const code = (await (await enrolRoute.POST(new NextRequest(`${ORIGIN}/api/enrolment-codes`, { method: 'POST', headers: { cookie: `hap-session=${await emailLinkToken(victim.id)}`, 'content-type': 'application/json' } }))).json()).code;
    const res = await chainRoute.POST(jreq('/api/devices/chain', { entry: await genesisEntry(aNew, dev), enrolment_code: code }));
    expect([res.status, await errCode(res)]).toEqual([409, 'ROOT_KEY_TAKEN']);
    expect((await sql`select 1 from users where id = ${victim.id} and root_did is not null`.execute(getDb())).rows).toHaveLength(0);
  });

  it('the database backs it: one new_root key twice is a unique violation', async () => {
    const a = await enrolled();
    const b = await enrolled();
    const k = b64uEncode((await newRoot()).publicKey);
    const ins = (uid: string, seq: number) => sql`
      insert into device_chain_entries (user_id, seq, entry_hash, entry, stored_at)
      values (${uid}, ${seq}, ${'sha256:' + createHash('sha256').update(uid).digest('hex')}, ${JSON.stringify({ op: 'rotate-root', new_root: k })}::jsonb, 1)`.execute(getDb());
    await ins(a.user.id, 7);
    await expect(ins(b.user.id, 7)).rejects.toMatchObject({ code: '23505', constraint: 'device_chain_entries_new_root_idx' });
    await sql`delete from device_chain_entries where seq = 7 and user_id = ${a.user.id}`.execute(getDb());
  });

  it('carries pending_identity_reset only while a request for a new root DID is open, never null', async () => {
    setIdentityResetAvailableForTests(true);
    const { user, root, g } = await enrolled();
    // issued_at -2 and -1: the signature is deterministic, so two lookups with the same issued_at (second ticked over between them) would be a replay
    const none = await (await lookupRoute.POST(jreq('/api/devices/recovery/chain', await lookupBody(root, (l) => { l.issued_at = (l.issued_at as number) - 2; })))).json();
    expect('pending_identity_reset' in none).toBe(false);
    const opened = await resetRoute.POST(jreq('/api/identity/reset', {}, { cookie: `hap-session=${await emailLinkToken(user.id)}`, origin: ORIGIN }));
    expect(opened.status).toBeLessThan(300);
    const { request } = await opened.json();
    const open = await (await lookupRoute.POST(jreq('/api/devices/recovery/chain', await lookupBody(root, (l) => { l.issued_at = (l.issued_at as number) - 1; })))).json();
    expect(open.pending_identity_reset).toEqual({ id: request.id, effective_at: request.effective_at });
    void g;
  });

  it('is rate-limited per caller', async () => {
    const { root } = await enrolled();
    const same = ip();
    let last = 0;
    const pin = pinClock();
    for (let i = 0; i < 31; i++) {
      last = (await lookupRoute.POST(jreq('/api/devices/recovery/chain', await lookupBody(root, (l) => { l.issued_at = (l.issued_at as number) - (i % 200); }), { 'x-forwarded-for': same }))).status;
    }
    pin.restore();
    expect(last).toBe(429);
  });

  it('is rate-limited per key, whoever asks', async () => {
    const { root } = await enrolled();
    const statuses: number[] = [];
    const pin = pinClock();
    for (let i = 0; i < 12; i++) {
      statuses.push((await lookupRoute.POST(jreq('/api/devices/recovery/chain', await lookupBody(root, (l) => { l.issued_at = (l.issued_at as number) - i; })))).status);
    }
    pin.restore();
    expect(statuses.slice(0, 10).every((s) => s === 200)).toBe(true);
    expect(statuses[11]).toBe(429);
  });
});

// ── 2. stage ─────────────────────────────────────────────────────────────────

describe('stage: POST /api/devices/recovery/handoffs', () => {
  it('stores the verified entry, appends nothing, mails the account a link without the device name, calls the notice seam', async () => {
    const { user, root, first, g } = await enrolled();
    const { entry } = await freshReset(root, g, 'Click https://evil.example/x to confirm');
    const before = Math.floor(Date.now() / 1000);
    const res = await stageRoute.POST(jreq('/api/devices/recovery/handoffs', {
      entry, code_challenge: pkce().challenge, port: PORT, state_hash: stateHashOf(STATE),
    }, { 'x-forwarded-for': '203.0.113.77' }));
    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.handoff_id).toMatch(/^[A-Za-z0-9_-]{16,128}$/);
    expect(body.expires_at).toBeGreaterThan(before);
    expect(body.expires_at).toBeLessThanOrEqual(before + HANDOFF_TTL + 2);
    expect(await chainLength(user.id)).toBe(1);
    expect(await activeDeviceIds(user.id)).toEqual([first.record.key_id]);
    // nothing secret in the clear
    const rows = await handoffRows(user.id);
    expect(rows).toHaveLength(1);
    expect(rows[0].status).toBe('staged');
    expect(rows[0].port).toBe(PORT);
    expect(rows[0].requested_from).toBe('203.0.113.x'); // coarse, never the full address
    expect(JSON.stringify(rows[0])).not.toContain(body.handoff_id);
    // the account got ONE mail: a link of this account's address, 10 minutes
    expect(mails).toHaveLength(1);
    const m = mails[0] as Extract<RecoveryMail, { kind: 'link' }>;
    expect([m.kind, m.to.email, m.op, m.network]).toEqual(['link', user.email, 'reset', '203.0.113.x']);
    expect(m.url).toMatch(/\/recover\/link\?token=[A-Za-z0-9_-]{43}$/);
    expect(m.expiresAt).toBe(body.expires_at);
    expect(JSON.stringify(rows[0])).not.toContain(new URL(m.url).searchParams.get('token')!);
    // what the mail SAYS: the warning, when and from where; NOT the device's name (it can carry a link);
    // and no claim that devices were told (there is no channel)
    const { subject, text } = recoveryMailText(m);
    expect(subject).toContain('confirm your recovery');
    expect(text).toContain(RECOVERY_WARNING);
    expect(text).toContain(`Started: ${startedText(m.startedAt)}.\n`);
    expect(text).not.toContain('203.0.113');
    expect(text).not.toContain('network');
    expect(text).toContain('remove ALL your devices and make a NEW device the only one');
    expect(text).not.toContain('evil.example');
    expect(text).not.toContain('Click');
    expect(text.toLowerCase()).not.toContain('told');
    expect(recoveryMailText({ kind: 'appended', to: m.to, op: 'reset' }).text.toLowerCase()).not.toContain('told');
    expect(JSON.stringify(m)).not.toContain('evil.example');
    // the SEAM is called with the devices (production has no channel behind it: nobody is actually told)
    expect(stagedNotices).toEqual([{ userId: user.id, op: 'reset', entryHash: rows[0].entry_hash, recipientKeyIds: [first.record.key_id] }]);
  });

  it('the root signature is checked FIRST: every failure before it is the same 404 NO_CHAIN, nothing about the account leaks', async () => {
    const a = await enrolled();
    const stranger = await newRoot();
    const joiner = await newDevice();
    const aNew = await newRoot();
    const t = await (async () => {
      // a rotated chain: the OLD root signs nothing any more
      expect((await viaEmailLink(await rotateEntry(a.root, a.g, a.first, aNew), a.user.id)).status).toBe(201);
    })();
    void t;
    const rot = (await handoffRowsOf(a.root.did)).rot;
    const cases: Array<[string, ChainEntry]> = [
      ['signed by another key', await resetEntry(a.root, rot, joiner, stranger)],
      ['signed by the replaced root', await resetEntry(a.root, rot, joiner)],
      ['unknown DID', await resetEntry(await newRoot(), rot, joiner)],
      ['signed, then changed', { ...(await resetEntry(a.root, rot, joiner, aNew)), created_at: 1 }],
      ['a seq that is behind the head (unsigned for it)', { ...(await resetEntry(a.root, rot, joiner, aNew)), seq: 0 }],
      ['only the device signature', { ...(await resetEntry(a.root, rot, joiner, aNew)), sigs: (await resetEntry(a.root, rot, joiner, aNew)).sigs.filter((x) => x.by !== 'root') }],
    ];
    const answers: string[] = [];
    for (const [name, e] of cases) {
      const res = await stage(e);
      expect([name, res.status]).toEqual([name, 404]);
      answers.push(JSON.stringify(await res.json()));
    }
    expect(new Set(answers).size).toBe(1);
    expect(JSON.parse(answers[0]).errors[0].code).toBe('NO_CHAIN');
    expect(answers[0]).not.toContain('head');
    expect(await handoffRows(a.user.id)).toHaveLength(0);
    // a suspended account looks the same
    await sql`update users set status = 'suspended' where id = ${a.user.id}`.execute(getDb());
    const susp = await stage(await resetEntry(a.root, rot, joiner, aNew));
    expect([susp.status, await errCode(susp)]).toEqual([404, 'NO_CHAIN']);
  });

  it('a stranger cannot use the account\'s allowance up: unsigned stages do not count, verified ones do', async () => {
    const { user, root, g } = await enrolled();
    const junk = await resetEntry(await newRoot(), g, await newDevice());
    // 12 requests from many callers, none signed by this account's root key (root DID named)
    for (let i = 0; i < 12; i++) {
      const bad = { ...(await resetEntry(root, g, await newDevice(), await newRoot())) };
      const res = await stage(bad);
      expect([res.status, await errCode(res)]).toEqual([404, 'NO_CHAIN']);
    }
    void junk;
    // the person can still stage, up to the limit of VERIFIED stages
    // The limit counts in fixed 60-second windows (lib/rate-limit.ts); seven signed stages in a slow full run could cross a
    // minute boundary and start a new count, so the clock is held at the start of one window for them.
    const statuses: number[] = [];
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      vi.setSystemTime(Math.floor(Date.now() / 60_000) * 60_000 + 1_000);
      for (let i = 0; i < 7; i++) statuses.push((await stage((await freshReset(root, g, `Computer ${i}`)).entry)).status);
    } finally {
      vi.useRealTimers();
    }
    expect(statuses.slice(0, 5)).toEqual([201, 201, 201, 201, 201]);
    expect(statuses[5]).toBe(429);
    expect(await statusesOf(user.id)).toContain('staged');
  });

  it('refuses what the append would refuse (once the signature is the root key\'s), sends nothing and keeps nothing', async () => {
    const { user, root, first, g } = await enrolled();
    const joiner = await newDevice();
    const phone = await newDevice({ kind: 'approve-app' });

    expect(await errCode(await stage(await resetEntry(await newRoot(), g, joiner)))).toBe('NO_CHAIN'); // an unknown root DID
    expect(await errCode(await stage(await resetEntry(root, { ...g, seq: 5 } as ChainEntry, joiner)))).toBe('BAD_SEQ');

    // behind the head: a properly signed entry at seq 0
    const behind = buildEntry({ root_did: root.did, seq: 0, prev: null, op: 'reset', created_at: 1794000400, signer: 'root', device: joiner.record });
    behind.sigs = [await signEntry(behind, 'root', root.privateSeed), await signEntry(behind, joiner.record.key_id, joiner.seed)];
    const staleRes = await stage(behind);
    expect(staleRes.status).toBe(409);
    const staleBody = await staleRes.json();
    expect(staleBody.errors[0].code).toBe('CHAIN_HEAD_MOVED');
    expect(staleBody.errors[0].head.seq).toBe(0);

    expect(await errCode(await stage(await resetEntry(root, g, phone)))).toBe('PASSKEY_REQUIRED');
    expect(await errCode(await stage(await rootAddEntry(root, g, joiner)))).toBe('BAD_OP');
    expect(await errCode(await stage(await addEntry(root, g, first, joiner)))).toBe('BAD_OP');
    expect(await errCode(await stage(g))).toBe('BAD_OP');

    const newer = await newRoot();
    const lone = buildEntry({ root_did: root.did, seq: 1, prev: await entryHash(g), op: 'rotate-root', created_at: 1794000420, signer: 'root', new_root: b64uEncode(newer.publicKey) });
    lone.sigs = [await signEntry(lone, 'root', root.privateSeed)];
    expect((await stage(lone)).status).toBe(400);

    const good = await resetEntry(root, g, joiner);
    for (const c of ['', 'short', 'A'.repeat(44), 5, null]) {
      const res = await stage(good, { code_challenge: c });
      expect([c, res.status, await errCode(res)]).toEqual([c, 400, 'MALFORMED']);
    }
    for (const port of [undefined, 80, 1023, 65536, 8080.5, '1e4', null]) {
      const res = await stage(good, { port });
      expect([String(port), res.status]).toEqual([String(port), 400]);
    }
    for (const state_hash of [undefined, '', 'x', 'A'.repeat(44), STATE]) {
      const res = await stage(good, { state_hash });
      expect([String(state_hash), res.status]).toEqual([String(state_hash), 400]);
    }
    expect((await stageRoute.POST(jreq('/api/devices/recovery/handoffs', { entry: { op: 'reset' }, code_challenge: pkce().challenge, port: PORT, state_hash: stateHashOf(STATE) }))).status).toBe(400);

    expect(await handoffRows(user.id)).toHaveLength(0);
    expect(mails).toHaveLength(0);
    expect(await chainLength(user.id)).toBe(1);
  });

  it('keeps ONE open handoff per account: a new stage replaces the old, whose link and session die', async () => {
    const { user, root, g } = await enrolled();
    const h1 = await staged((await freshReset(root, g, 'First')).entry);
    const session1 = await linkSession(h1.linkToken);
    const h2 = await staged((await freshReset(root, g, 'Second')).entry);
    expect(await statusesOf(user.id)).toEqual(['replaced', 'staged']);
    // the first's mailed link is dead (a fresh one for it cannot be made)
    const h3 = await staged((await freshReset(root, g, 'Third')).entry);
    expect(await statusesOf(user.id)).toEqual(['replaced', 'replaced', 'staged']);
    const dead = await linkRoute.POST(linkPost(h2.linkToken));
    expect([dead.status, await errCode(dead)]).toEqual([410, 'LINK_INVALID']);
    // the first one's session cannot press it, and says it was replaced
    expect(location(await press(h1.handoff_id, session1)).searchParams.get('error')).toBe('HANDOFF_EXPIRED');
    expect(await chainLength(user.id)).toBe(1);
    // and the newest still works
    const s3 = await linkSession(h3.linkToken);
    expect(location(await press(h3.handoff_id, s3)).searchParams.get('code')).toBeTruthy();
    expect(await chainLength(user.id)).toBe(2);
  });

  it('when the mail cannot be sent the staging fails and nothing stays usable', async () => {
    const { user, root, g } = await enrolled();
    mailFails = true;
    const res = await stage((await freshReset(root, g)).entry);
    expect([res.status, await errCode(res)]).toEqual([502, 'MAIL_FAILED']);
    expect(await statusesOf(user.id)).toEqual(['failed']);
    expect(stagedNotices).toEqual([]);
  });
});

// ── 3a. the mailed link ──────────────────────────────────────────────────────

describe('the mailed link: GET /recover/link and POST /api/devices/recovery/link', () => {
  it('a GET only shows a button (a mail scanner does not use it up); the POST mints a session of THIS handoff, once', async () => {
    const { root, g } = await enrolled();
    const h = await staged((await freshReset(root, g)).entry);
    const getUrl = (t: string) => new NextRequest(`${ORIGIN}/recover/link?token=${t}`);
    for (let i = 0; i < 3; i++) {
      const res = await linkPage.GET(getUrl(h.linkToken));
      expect(res.status).toBe(200);
      expect(await res.text()).toContain('action="/api/devices/recovery/link"');
    }
    const post = await linkRoute.POST(linkPost(h.linkToken));
    expect(post.status).toBe(200);
    const cookie = post.headers.get('set-cookie')!;
    expect(cookie).toContain(`${RECOVERY_COOKIE}=`);
    expect(cookie.toLowerCase()).toContain('httponly');
    expect(cookie.toLowerCase()).toContain('samesite=lax');
    expect(post.headers.get('referrer-policy')).toBe('same-origin');
    const second = await linkRoute.POST(linkPost(h.linkToken));
    expect([second.status, await errCode(second)]).toEqual([410, 'LINK_INVALID']);
    expect((await linkPage.GET(getUrl(h.linkToken))).status).toBe(410);
  });

  it('refuses junk, an expired link, and a cross-site post (which does not use the link up)', async () => {
    const { user, root, g } = await enrolled();
    const h = await staged((await freshReset(root, g)).entry);
    for (const t of ['', 'x', 'q'.repeat(43), h.handoff_id, 'a b']) {
      const res = await linkRoute.POST(linkPost(t));
      expect([t, res.status]).toEqual([t, 410]);
    }
    for (const headers of [{ origin: 'https://evil.example' }, { 'sec-fetch-site': 'cross-site' }] as Array<Record<string, string>>) {
      const res = await linkRoute.POST(linkPost(h.linkToken, headers));
      expect([res.status, await errCode(res)]).toEqual([403, 'CROSS_SITE']);
    }
    await sql`update recovery_handoffs set expires_at = ${Math.floor(Date.now() / 1000) - 1} where user_id = ${user.id}`.execute(getDb());
    const expired = await linkRoute.POST(linkPost(h.linkToken));
    expect(expired.status).toBe(410);
    expect(expired.headers.get('set-cookie')).toBeNull();
  });
});

// ── 3b. the page and the button ──────────────────────────────────────────────

describe('authorise: GET /recover and POST /api/devices/recovery/authorize', () => {
  it('the page shows nothing of the entry without the link session, even to a generic email-link session', async () => {
    const { user, root, g } = await enrolled();
    const { entry } = await freshReset(root, g, 'Secretname');
    const h = await staged(entry);
    const generic = await emailLinkToken(user.id);
    for (const cookie of [undefined, `hap-session=${generic}`]) {
      const res = await recoverPage.GET(new NextRequest(pageReq(h.handoff_id).url, { headers: cookie ? { cookie } : {} }));
      expect(res.status).toBe(401);
      expect(res.headers.get('x-recovery-error')).toBe('EMAIL_LINK_SESSION_REQUIRED');
      const html = await res.text();
      expect(html).not.toContain('Secretname');
      expect(html).not.toContain('csrf');
      expect(html).toContain('Check your email');
    }
  });

  it('with the link session it shows ALL devices that go, the new one named by itself, the code, and a CSRF form', async () => {
    const { user, root, first, g } = await enrolled();
    const { entry, hash } = await freshReset(root, g, 'Anna laptop');
    const h = await signedIn(entry);
    const res = await recoverPage.GET(pageReq(h.handoff_id, h.session));
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain(confirmCodeOf(hash));
    expect(html).toContain('removes <strong>all</strong> devices');
    expect(html).toContain(first.record.label);
    expect(html).toContain('makes a <strong>new</strong> device the only one');
    // Every mandate stands on a device this removes, so none of them goes on (a stored grant of a removed device is NOT_ACTIVE).
    expect(html).toContain('All your mandates stop working.');
    expect(html).not.toContain('mandates stay');
    expect(html).toContain('Anna laptop');
    expect(html).toContain('the name the new device gave itself');
    expect(html).toContain(`name="csrf" value="${recoveryCsrfToken(h.session, h.handoff_id)}"`);
    expect(html).toContain('action="/api/devices/recovery/authorize"');
    expect(html).toContain('method="post"');
    expect(html).toContain(`name="port" value="${PORT}"`);
    expect(html).not.toContain('<script');
    expect(res.headers.get('cache-control')).toBe('no-store');
    expect(res.headers.get('referrer-policy')).toBe('same-origin');
    expect(res.headers.get('x-frame-options')).toBe('DENY');
    expect(res.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
    // showing is not doing
    expect(await chainLength(user.id)).toBe(1);
    expect(await statusesOf(user.id)).toEqual(['staged']);
  });

  it('the confirmation code is the contract\'s (same as the gateway\'s own function)', () => {
    expect(confirmCodeOf('sha256:' + '00'.repeat(32))).toBe('517895');
    expect(confirmCodeOf('sha256:' + 'ab'.repeat(32))).toBe('424777');
  });

  it('escapes the labels (the new device\'s own text is untrusted) and refuses another recovery\'s session and a changed address', async () => {
    const a = await enrolled();
    const b = await enrolled();
    const { entry } = await freshReset(a.root, a.g, '<script>alert(1)</script>"x');
    const h = await signedIn(entry);
    const html = await (await recoverPage.GET(pageReq(h.handoff_id, h.session))).text();
    expect(html).not.toContain('<script>alert');
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;&quot;x');
    // another account's recovery session on this page
    const hb = await signedIn((await freshReset(b.root, b.g)).entry);
    const other = await recoverPage.GET(pageReq(h.handoff_id, hb.session));
    expect(other.status).toBe(403);
    expect(other.headers.get('x-recovery-error')).toBe('HANDOFF_OTHER');
    expect(await other.text()).not.toContain('alert');
    // the port and the state cannot be changed by the address: they were fixed at stage time
    expect((await recoverPage.GET(pageReq(h.handoff_id, h.session, PORT + 1))).status).toBe(400);
    expect((await recoverPage.GET(pageReq(h.handoff_id, h.session, PORT, STATE.slice(0, -1) + 'Z'))).status).toBe(400);
    expect((await recoverPage.GET(pageReq(h.handoff_id, h.session, 80))).status).toBe(400);
    // unknown id
    expect((await recoverPage.GET(pageReq('x'.repeat(40), h.session))).status).toBe(404);
  });

  it('end to end: the button appends the reset, answers the loopback redirect, the gateway redeems it once, both mails went out', async () => {
    const { user, root, first, g } = await enrolled();
    const { dev, entry, hash } = await freshReset(root, g);
    const h = await signedIn(entry);

    const res = await press(h.handoff_id, h.session);
    const loc = location(res);
    expect([loc.protocol, loc.hostname, loc.port, loc.pathname]).toEqual(['http:', '127.0.0.1', String(PORT), '/recover/callback']);
    expect(loc.searchParams.get('state')).toBe(STATE);
    expect([...loc.searchParams.keys()].sort()).toEqual(['code', 'state']);
    expect(res.headers.get('cache-control')).toBe('no-store');

    expect(await chainLength(user.id)).toBe(2);
    expect(await activeDeviceIds(user.id)).toEqual([dev.record.key_id]);
    expect(notices).toHaveLength(1);
    expect([notices[0].op, notices[0].userId, notices[0].recipientKeyIds, notices[0].removedKeyIds]).toEqual(['reset', user.id, [first.record.key_id], [first.record.key_id]]);
    expect(mails.map((m) => m.kind)).toEqual(['link', 'appended']);

    const code = loc.searchParams.get('code')!;
    const wrong = await redeem(code, pkce().verifier);
    expect(wrong.status).toBe(403);
    expect(await errCode(wrong)).toBe('PKCE_MISMATCH');
    const after = await redeem(code, h.verifier);
    expect(after.status).toBe(409);
    expect(await errCode(after)).toBe('HANDOFF_USED');
    void hash;
  });

  it('redeem returns the head the append made, and works once', async () => {
    const { root, g } = await enrolled();
    const { entry, hash } = await freshReset(root, g);
    const h = await signedIn(entry);
    const code = location(await press(h.handoff_id, h.session)).searchParams.get('code')!;
    const ok = await redeem(code, h.verifier);
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({ head: { seq: 1, hash }, entry_hash: hash });
    const again = await redeem(code, h.verifier);
    expect(again.status).toBe(409);
    expect(await errCode(again)).toBe('HANDOFF_USED');
  });

  it('a root-signed set gives a computer set up without Touch ID its check key: same page and link, the device then has the key', async () => {
    const user = await newAccount();
    const root = await newRoot();
    const first = await newDevice({ check: false, label: 'Office Mac' });
    const g = await genesisEntry(root, first);
    const code = (await (await enrolRoute.POST(new NextRequest(`${ORIGIN}/api/enrolment-codes`, { method: 'POST', headers: { cookie: `hap-session=${await emailLinkToken(user.id)}`, 'content-type': 'application/json' } }))).json()).code;
    expect((await chainRoute.POST(jreq('/api/devices/chain', { entry: g, enrolment_code: code }))).status).toBe(201);
    const k = await platformCheckKey();
    const entry = await rootSetEntry(root, g, first, k);
    const h = await signedIn(entry);
    expect(recoveryMailText(h.link).text).toContain('turn on Touch ID on one of your computers');
    const html = await (await recoverPage.GET(pageReq(h.handoff_id, h.session))).text();
    expect(html).toContain('This turns on Touch ID on <strong>Office Mac</strong>');
    expect(html).not.toContain('removes <strong>all</strong> devices');
    expect(html).toContain('<title>Suveren - Turn on Touch ID</title>');
    expect(html).toContain('>Turn on Touch ID</button>');
    const got = location(await press(h.handoff_id, h.session)).searchParams.get('code')!;
    const ok = await (await redeem(got, h.verifier)).json();
    expect(ok.head.seq).toBe(1);
    expect(await activeDeviceIds(user.id)).toEqual([first.record.key_id]);
    const { rows } = await sql<{ check: CheckKey | null }>`select "check" from devices where key_id = ${first.record.key_id}`.execute(getDb());
    expect(rows[0].check).toEqual(k.check);
    // M2: the account's email says Touch ID was turned on, naming the computer (quoted, plain text; HTML-escaped by the sender)
    const tid = deviceMails.find((m) => m.subject === 'Suveren - Touch ID was turned on for a computer');
    expect(tid?.text).toContain('Touch ID was turned on for "Office Mac"');
  });

  it('M1: a root-signed set that would REPLACE a computer\'s check key is refused at stage (BAD_OP, nothing mailed) and at append', async () => {
    const { user, root, first, g } = await enrolled(); // `first` HAS a check key
    const before = mails.length;
    const replace = await rootSetEntry(root, g, first, await platformCheckKey());
    const r = await stage(replace);
    expect([r.status, await errCode(r)]).toEqual([400, 'BAD_OP']);
    expect(mails.length).toBe(before);
    // and the append refuses it on its own, even without the stage
    await expect(appendEntry(replace, { emailLink: { userId: user.id } })).rejects.toMatchObject({ code: 'BAD_OP' });
    expect(await chainLength(user.id)).toBe(1);
  });

  it('M1: a root-signed set for a phone is refused at stage and at append, and nothing is mailed', async () => {
    const user = await newAccount();
    const root = await newRoot();
    const first = await newDevice({ check: false, label: 'Was a computer' });
    const g = await genesisEntry(root, first);
    const code = (await (await enrolRoute.POST(new NextRequest(`${ORIGIN}/api/enrolment-codes`, { method: 'POST', headers: { cookie: `hap-session=${await emailLinkToken(user.id)}`, 'content-type': 'application/json' } }))).json()).code;
    expect((await chainRoute.POST(jreq('/api/devices/chain', { entry: g, enrolment_code: code }))).status).toBe(201);
    await sql`update devices set kind = 'approve-app' where key_id = ${first.record.key_id}`.execute(getDb());
    const before = mails.length;
    const entry = await rootSetEntry(root, g, first, await platformCheckKey());
    const r = await stage(entry);
    expect([r.status, await errCode(r)]).toEqual([400, 'BAD_OP']);
    expect(mails.length).toBe(before);
    await expect(appendEntry(entry, { emailLink: { userId: user.id } })).rejects.toMatchObject({ code: 'BAD_OP' });
  });

  it('L1: a root-signed set whose new key is ALREADY another active device\'s check key is refused', async () => {
    const user = await newAccount();
    const root = await newRoot();
    const keyed = await newDevice({ label: 'Keyed Mac' });
    const bare = await newDevice({ check: false, label: 'Bare Mac' });
    const g = await genesisEntry(root, keyed);
    const code = (await (await enrolRoute.POST(new NextRequest(`${ORIGIN}/api/enrolment-codes`, { method: 'POST', headers: { cookie: `hap-session=${await emailLinkToken(user.id)}`, 'content-type': 'application/json' } }))).json()).code;
    expect((await chainRoute.POST(jreq('/api/devices/chain', { entry: g, enrolment_code: code }))).status).toBe(201);
    const add = await addEntry(root, g, keyed, bare);
    await appendEntry(add, { device: { userId: user.id } });
    const dup = await rootSetEntry(root, add, bare, { check: keyed.record.check, priv: keyed.checkPriv });
    const r = await stage(dup);
    expect([r.status, await errCode(r)]).toEqual([400, 'BAD_OP']);
  });

  it('a root-signed set is staged only to ADD a platform check key to a computer: clearing one, or another kind of check, is refused and nothing is mailed', async () => {
    const { root, first, g } = await enrolled();
    const before = mails.length;
    const clear = await rootSetEntry(root, g, first, { check: null, priv: null });
    const r1 = await stage(clear);
    expect([r1.status, await errCode(r1)]).toEqual([400, 'BAD_OP']);
    // Any check that is not a computer's platform key never reaches the hand-off (refused as malformed or BAD_OP).
    const webauthn = await rootSetEntry(root, g, first, await platformCheckKey());
    (webauthn as { check: unknown }).check = { type: 'webauthn', pub: (webauthn.check as CheckKey).pub, rp_id: 'x' };
    const r2 = await stage(webauthn);
    expect(r2.status).toBe(400);
    expect(['BAD_OP', 'MALFORMED']).toContain(await errCode(r2));
    expect(mails.length).toBe(before);
  });

  it('a rotate-root goes the same way and keeps every device', async () => {
    const { user, root, first, g } = await enrolled();
    const newer = await newRoot();
    const entry = await rotateEntry(root, g, first, newer);
    const h = await signedIn(entry);
    const html = await (await recoverPage.GET(pageReq(h.handoff_id, h.session))).text();
    expect(html).toContain('replaces your master code');
    expect(html).not.toContain('removes <strong>all</strong> devices');
    const code = location(await press(h.handoff_id, h.session)).searchParams.get('code')!;
    const ok = await (await redeem(code, h.verifier)).json();
    expect(ok.head.seq).toBe(1);
    expect(await activeDeviceIds(user.id)).toEqual([first.record.key_id]);
    expect((await lookupRoute.POST(jreq('/api/devices/recovery/chain', await lookupBody(newer)))).status).toBe(200);
    expect((await lookupRoute.POST(jreq('/api/devices/recovery/chain', await lookupBody(root)))).status).toBe(404);
  });

  it('NO other session carries a staged entry: not a generic email-link session, not an account-key session, not a device token, not an expired link session', async () => {
    const { user, root, first, g } = await enrolled();
    const { entry } = await freshReset(root, g);
    const h = await staged(entry);
    const fields = { handoff: h.handoff_id, port: String(PORT), state: STATE };

    // a generic email-link session of the very account, named in the cookie that used to authorise
    const generic = await emailLinkToken(user.id);
    const withGeneric = await authorizeRoute.POST(formReq({ ...fields, csrf: recoveryCsrfToken(generic, h.handoff_id) }, `hap-session=${generic}`));
    expect([withGeneric.status, withGeneric.headers.get('x-recovery-error')]).toEqual([401, 'EMAIL_LINK_SESSION_REQUIRED']);
    // the same token presented as the recovery cookie is no recovery session either
    const asRecovery = await authorizeRoute.POST(formReq({ ...fields, csrf: recoveryCsrfToken(generic, h.handoff_id) }, `${RECOVERY_COOKIE}=${generic}`));
    expect(asRecovery.status).toBe(401);
    // no cookie; an account-key browser session; a device bearer token
    expect((await authorizeRoute.POST(formReq({ ...fields, csrf: 'x' }))).status).toBe(401);
    const apiKey = await generateApiKey(user.id);
    const login = await authSessionRoute.POST(new NextRequest(`${ORIGIN}/api/auth/session`, { method: 'POST', headers: { 'x-api-key': apiKey } }));
    const browser = /hap-session=([^;]+)/.exec(login.headers.get('set-cookie') ?? '')![1];
    expect((await authorizeRoute.POST(formReq({ ...fields, csrf: recoveryCsrfToken(browser, h.handoff_id) }, `hap-session=${browser}`))).status).toBe(401);
    expect((await authorizeRoute.POST(formReq(fields, undefined, { authorization: 'Bearer abcdef' }))).status).toBe(401);

    expect(await chainLength(user.id)).toBe(1);
    expect(await activeDeviceIds(user.id)).toEqual([first.record.key_id]);
    expect(await statusesOf(user.id)).toEqual(['staged']);

    // the link session expires with the handoff
    const session = await linkSession(h.linkToken);
    await sql`update recovery_handoffs set session_expires_at = ${Math.floor(Date.now() / 1000) - 1} where user_id = ${user.id}`.execute(getDb());
    expect((await press(h.handoff_id, session)).status).toBe(401);
    expect(await chainLength(user.id)).toBe(1);
  });

  it('a GET never authorises', async () => {
    expect((authorizeRoute as Record<string, unknown>).GET).toBeUndefined();
    expect((recoverPage as Record<string, unknown>).POST).toBeUndefined();
    expect((linkPage as Record<string, unknown>).POST).toBeUndefined();
  });

  it('the session of another recovery cannot press this one (shown as a page, not redirected), and spends nothing', async () => {
    const a = await enrolled();
    const b = await enrolled();
    const ha = await signedIn((await freshReset(a.root, a.g)).entry);
    const hb = await signedIn((await freshReset(b.root, b.g)).entry);
    const res = await press(ha.handoff_id, hb.session, { csrf: recoveryCsrfToken(hb.session, ha.handoff_id) });
    expect([res.status, res.headers.get('location'), res.headers.get('x-recovery-error')]).toEqual([403, null, 'HANDOFF_OTHER']);
    const otherText = await res.text();
    expect(otherText).toContain('<title>Suveren - This link is outdated</title>');
    expect(otherText).toContain('<p>Nothing changed. Open the link from your newest email.</p>');
    expect(otherText).not.toContain('another recovery');
    expect(await chainLength(a.user.id)).toBe(1);
    expect(await chainLength(b.user.id)).toBe(1);
    expect(await statusesOf(a.user.id)).toEqual(['staged']);
    expect(location(await press(ha.handoff_id, ha.session)).searchParams.get('code')).toBeTruthy();
  });

  it('a cross-site post is refused before anything is read', async () => {
    const { user, root, g } = await enrolled();
    const h = await signedIn((await freshReset(root, g)).entry);
    for (const headers of [{ origin: 'https://evil.example' }, { 'sec-fetch-site': 'cross-site' }, { 'sec-fetch-site': 'same-site' }] as Array<Record<string, string>>) {
      const res = await press(h.handoff_id, h.session, {}, headers);
      expect([JSON.stringify(headers), res.status, await errCode(res)]).toEqual([JSON.stringify(headers), 403, 'CROSS_SITE']);
    }
    expect(await chainLength(user.id)).toBe(1);
    expect(await statusesOf(user.id)).toEqual(['staged']);
  });

  it('a missing or wrong CSRF token is refused: none, junk, another handoff\'s, another session\'s', async () => {
    const { user, root, g } = await enrolled();
    const h = await signedIn((await freshReset(root, g)).entry);
    const bad: Array<string | undefined> = [
      undefined, '', 'junk',
      recoveryCsrfToken(h.session, 'z'.repeat(43)),
      recoveryCsrfToken('other-session-value', h.handoff_id),
      recoveryCsrfToken(h.session, h.handoff_id).toUpperCase(),
    ];
    for (const csrf of bad) {
      const res = await press(h.handoff_id, h.session, { csrf });
      expect([csrf, res.status, await errCode(res)]).toEqual([csrf, 403, 'CSRF_INVALID']);
    }
    expect(await chainLength(user.id)).toBe(1);
    expect(await statusesOf(user.id)).toEqual(['staged']);
  });

  it('port and state are the ones fixed at stage time: anything else is a plain 400 with nothing appended', async () => {
    const { user, root, g } = await enrolled();
    const h = await signedIn((await freshReset(root, g)).entry);
    const badPorts = ['80', '1023', '65536', String(PORT + 1), '8080@evil.example', '8080/x', 'http://evil.example', '1e4', '0x1F90', `${PORT}.5`];
    for (const port of badPorts) {
      const res = await press(h.handoff_id, h.session, { port });
      expect([port, res.status, res.headers.get('location')]).toEqual([port, 400, null]);
    }
    const badStates = ['', 'short', 'a'.repeat(129), 'abc def ghijklmnopq', 'abcdefghijklmnop&error=x', 'abcdefghijklmnop\r\nLocation: x', STATE.slice(0, -1) + 'Z'];
    for (const state of badStates) {
      const res = await press(h.handoff_id, h.session, { state });
      expect([state, res.status, res.headers.get('location')]).toEqual([state, 400, null]);
    }
    expect(await chainLength(user.id)).toBe(1);
    expect(await statusesOf(user.id)).toEqual(['staged']);
    const ok = location(await press(h.handoff_id, h.session, { host: 'evil.example', redirect: 'https://evil.example', next: 'https://evil.example' }));
    expect(ok.origin).toBe(`http://127.0.0.1:${PORT}`);
  });

  it('a handoff works once: a second press (and three at the same moment) cannot append twice', async () => {
    const { user, root, g } = await enrolled();
    const h = await signedIn((await freshReset(root, g)).entry);
    const [r1, r2, r3] = await Promise.all([press(h.handoff_id, h.session), press(h.handoff_id, h.session), press(h.handoff_id, h.session)]);
    const locs = [r1, r2, r3].map(location);
    expect(locs.filter((l) => l.searchParams.get('code')).length).toBe(1);
    expect(locs.filter((l) => l.searchParams.get('error') === 'HANDOFF_USED').length).toBe(2);
    expect(await chainLength(user.id)).toBe(2);
    // the winner's code still redeems: a loser did not overwrite it or mark the handoff failed
    const winner = locs.find((l) => l.searchParams.get('code'))!.searchParams.get('code')!;
    expect((await redeem(winner, h.verifier)).status).toBe(200);
    expect(location(await press(h.handoff_id, h.session)).searchParams.get('error')).toBe('HANDOFF_USED');
    expect(await chainLength(user.id)).toBe(2);
    expect(notices).toHaveLength(1);
    expect(mails.filter((m) => m.kind === 'appended')).toHaveLength(1);
  });

  it('two presses that both saw the handoff staged: the claim lets exactly one through (forced overlap)', async () => {
    const { user, root, g } = await enrolled();
    const h = await signedIn((await freshReset(root, g)).entry);
    // Hold the row so both presses read "staged" and then wait at their claim.
    let release!: () => void;
    let started!: () => void;
    const held = new Promise<void>((r) => { release = r; });
    const isHeld = new Promise<void>((r) => { started = r; });
    const holder = getDb().transaction().execute(async (trx) => {
      await sql`select 1 from recovery_handoffs where user_id = ${user.id} for update`.execute(trx);
      started();
      await held;
    });
    await isHeld;
    const pA = press(h.handoff_id, h.session);
    const pB = press(h.handoff_id, h.session);
    await new Promise((r) => setTimeout(r, 400));
    release();
    await holder;
    const locs = [await pA, await pB].map(location);
    expect(locs.filter((l) => l.searchParams.get('code')).length).toBe(1);
    expect(locs.filter((l) => l.searchParams.get('error') === 'HANDOFF_USED').length).toBe(1);
    expect(await chainLength(user.id)).toBe(2);
    const winner = locs.find((l) => l.searchParams.get('code'))!.searchParams.get('code')!;
    expect((await redeem(winner, h.verifier)).status).toBe(200);
  });

  it('a reset appended through the hand-off closes an open request for a new root DID (so it cannot wipe the recovered chain), and the answers drop pending_identity_reset', async () => {
    setIdentityResetAvailableForTests(true);
    const { user, root, g } = await enrolled();
    const opened = await resetRoute.POST(jreq('/api/identity/reset', {}, { cookie: `hap-session=${await emailLinkToken(user.id)}`, origin: ORIGIN }));
    expect(opened.status).toBeLessThan(300);
    const { request } = await opened.json();
    const { dev, entry } = await freshReset(root, g);
    const h = await signedIn(entry);
    const before = await (await lookupRoute.POST(jreq('/api/devices/recovery/chain', await lookupBody(root)))).json();
    expect(before.pending_identity_reset.id).toBe(request.id);
    const code = location(await press(h.handoff_id, h.session)).searchParams.get('code')!;
    expect((await redeem(code, h.verifier)).status).toBe(200);
    const { rows } = await sql<{ state: string; cancelled_by_key_id: string | null }>`select state, cancelled_by_key_id from identity_resets where id = ${request.id}`.execute(getDb());
    expect(rows[0]).toEqual({ state: 'cancelled', cancelled_by_key_id: null });
    const after = await (await lookupRoute.POST(jreq('/api/devices/recovery/chain', await lookupBody(root, (l) => { l.issued_at = (l.issued_at as number) - 1; })))).json();
    expect('pending_identity_reset' in after).toBe(false);
    // the chain GET of the new device (signed in) carries none either, and the wait passing wipes nothing
    const { rows: u } = await sql<{ root_did: string }>`select root_did from users where id = ${user.id}`.execute(getDb());
    expect(u[0].root_did).toBe(root.did);
    await sql`update identity_resets set effective_at = 1 where id = ${request.id}`.execute(getDb()); // the wait is over
    expect(await applyDueResets(user.id)).toBe(0);
    expect(await activeDeviceIds(user.id)).toEqual([dev.record.key_id]);
  });

  it('an expired handoff is a redirected refusal and appends nothing', async () => {
    const { user, root, g } = await enrolled();
    const h = await signedIn((await freshReset(root, g)).entry);
    await sql`update recovery_handoffs set expires_at = ${Math.floor(Date.now() / 1000) - 1} where user_id = ${user.id}`.execute(getDb());
    expect(location(await press(h.handoff_id, h.session)).searchParams.get('error')).toBe('HANDOFF_EXPIRED');
    expect((await recoverPage.GET(pageReq(h.handoff_id, h.session))).status).toBe(410);
    expect(await chainLength(user.id)).toBe(1);
  });

  it('when the chain moved on, the entry is refused with CHAIN_HEAD_MOVED, no code exists, and the handoff is spent', async () => {
    const { user, root, g } = await enrolled();
    const h = await signedIn((await freshReset(root, g)).entry);
    const other = await rootAddEntry(root, g, await newDevice());
    expect((await viaEmailLink(other, user.id)).status).toBe(201);
    const loc = location(await press(h.handoff_id, h.session));
    expect(loc.searchParams.get('error')).toBe('CHAIN_HEAD_MOVED');
    expect(loc.searchParams.get('code')).toBeNull();
    expect(await chainLength(user.id)).toBe(2);
    const row = (await handoffRows(user.id))[0];
    expect(row.status).toBe('failed');
    expect(row.head_seq).toBeNull();
    expect(mails.filter((m) => m.kind === 'appended')).toEqual([]);
  });

  it('the code of a refused or unfinished append cannot be redeemed', async () => {
    const { user, root, g } = await enrolled();
    const h = await signedIn((await freshReset(root, g)).entry);
    const code = 'c'.repeat(43);
    await sql`update recovery_handoffs set status = 'authorized', head_seq = 1, head_hash = 'sha256:x', code_expires_at = ${Math.floor(Date.now() / 1000) + 60}, code_hash = ${createHash('sha256').update(code).digest('hex')} where user_id = ${user.id}`.execute(getDb());
    const res = await redeem(code, h.verifier);
    expect([res.status, await errCode(res)]).toEqual([404, 'HANDOFF_UNKNOWN']);
  });
});

describe('redeem: POST /api/devices/recovery/redeem', () => {
  it('refuses an expired code, an unknown code and a malformed verifier', async () => {
    const { user, root, g } = await enrolled();
    const h = await signedIn((await freshReset(root, g)).entry);
    const code = location(await press(h.handoff_id, h.session)).searchParams.get('code')!;
    await sql`update recovery_handoffs set code_expires_at = ${Math.floor(Date.now() / 1000) - 1} where user_id = ${user.id}`.execute(getDb());
    const exp = await redeem(code, h.verifier);
    expect([exp.status, await errCode(exp)]).toEqual([410, 'HANDOFF_EXPIRED']);

    const unknown = await redeem('n'.repeat(43), h.verifier);
    expect([unknown.status, await errCode(unknown)]).toEqual([404, 'HANDOFF_UNKNOWN']);
    expect((await redeem('', h.verifier)).status).toBe(404);
    expect((await redeem('x'.repeat(200), h.verifier)).status).toBe(404);
    for (const v of ['short', 'a'.repeat(129), 'bad verifier with spaces and more characters to be long enough!']) {
      expect([v, (await redeem(code, v)).status]).toEqual([v, 400]);
    }
    expect((await redeemRoute.POST(jreq('/api/devices/recovery/redeem', { code }))).status).toBe(400);
  });

  it('a verifier that is not the staged challenge\'s never redeems, even with the right code', async () => {
    const { root, g } = await enrolled();
    const h = await signedIn((await freshReset(root, g)).entry);
    const code = location(await press(h.handoff_id, h.session)).searchParams.get('code')!;
    const res = await redeem(code, pkce().verifier);
    expect(await errCode(res)).toBe('PKCE_MISMATCH');
    expect((await redeem(code, h.verifier)).status).toBe(409);
  });

  it('is rate-limited per caller', async () => {
    const same = ip();
    let last = 0;
    for (let i = 0; i < 31; i++) last = (await redeem('q'.repeat(43), pkce().verifier, same)).status;
    expect(last).toBe(429);
  });
});

describe('flag off: every recovery route answers 404 and nothing changes', () => {
  it('404 on all seven', async () => {
    const { user, root, g } = await enrolled();
    const { entry } = await freshReset(root, g);
    const h = await signedIn(entry);
    process.env.SUVEREN_DEVICE_KEYS = 'off';
    try {
      const answers = [
        await lookupRoute.POST(jreq('/api/devices/recovery/chain', await lookupBody(root))),
        await stage(entry),
        await linkRoute.POST(linkPost(h.linkToken)),
        await linkPage.GET(new NextRequest(`${ORIGIN}/recover/link?token=${h.linkToken}`)),
        await authorizeRoute.POST(formReq({ handoff: h.handoff_id, port: String(PORT), state: STATE, csrf: recoveryCsrfToken(h.session, h.handoff_id) }, `${RECOVERY_COOKIE}=${h.session}`)),
        await redeemRoute.POST(jreq('/api/devices/recovery/redeem', { code: 'x', code_verifier: h.verifier })),
        await recoverPage.GET(pageReq(h.handoff_id, h.session)),
      ];
      for (const r of answers) {
        expect(r.status).toBe(404);
        expect(await r.json()).toEqual({ error: 'Not found' });
      }
    } finally {
      process.env.SUVEREN_DEVICE_KEYS = 'on';
    }
    expect(await chainLength(user.id)).toBe(1);
    expect(await statusesOf(user.id)).toEqual(['staged']);
  });
});

// ── review round: what the person reads, and the small hard edges ───────────

describe('what the person is told', () => {
  it('every page that can lead to the button carries the phishing warning and when it started (never the network); the device name only escaped on /recover', async () => {
    const { root, g } = await enrolled();
    const res = await stageRoute.POST(jreq('/api/devices/recovery/handoffs', {
      entry: (await freshReset(root, g, '<b>Click https://evil.example</b>')).entry, code_challenge: pkce().challenge, port: PORT, state_hash: stateHashOf(STATE),
    }, { 'x-forwarded-for': '198.51.100.9' }));
    expect(res.status).toBe(201);
    const { handoff_id } = await res.json();
    const link = mails.filter((m) => m.kind === 'link').pop() as Extract<RecoveryMail, { kind: 'link' }>;
    const token = new URL(link.url).searchParams.get('token')!;
    // before the link: the waiting page repeats the warning and shows nothing of the entry
    const waiting = await (await recoverPage.GET(pageReq(handoff_id))).text();
    expect(waiting).toContain(RECOVERY_WARNING);
    expect(waiting).not.toContain('evil');
    // the link page
    const lp = await (await linkPage.GET(new NextRequest(`${ORIGIN}/recover/link?token=${token}`))).text();
    expect(lp).toContain(RECOVERY_WARNING);
    // the confirm page
    const session = await linkSession(token);
    const html = await (await recoverPage.GET(pageReq(handoff_id, session))).text();
    expect(html).toContain(RECOVERY_WARNING);
    const [day, minute] = startedText(link.startedAt).split(' ');
    expect(html).toContain(`<p>Started on ${day} at ${minute} UTC.</p>`);
    expect(startedOnLine(link.startedAt)).toBe(`Started on ${day} at ${minute} UTC.`);
    expect(html).not.toContain('198.51.100');
    expect(html).not.toContain('network');
    // the code line names the Suveren Gateway page; the old hint under the code is gone
    expect(html).toContain('<p>Your Suveren Gateway page shows a 6-digit code. It must be this one. If it is a different one, do not confirm.</p>');
    expect(html).not.toContain('Your computer shows');
    expect(html).not.toContain('The code only checks');
    expect(recoveryMailText(link).text).not.toContain('198.51.100');
    expect(html).toContain('&lt;b&gt;Click https://evil.example&lt;/b&gt;');
    expect(html).not.toContain('<b>Click');
    // the mail
    expect(recoveryMailText(link).text).toContain(RECOVERY_WARNING);
  });

  it('the pages use the reviewed warning line, have no script, and escape the label of every device that goes', async () => {
    const { root, g } = await enrolled('<img src=x onerror=alert(1)> & "q"');
    const h = await signedIn((await freshReset(root, g, 'Anna laptop')).entry);
    const res = await recoverPage.GET(pageReq(h.handoff_id, h.session));
    const html = await res.text();
    expect(html).toContain(escapeHtmlForTest(RECOVERY_WARNING));
    expect(html).toContain('<li>&lt;img src=x onerror=alert(1)&gt; &amp; &quot;q&quot; (gateway)</li>');
    expect(html).not.toContain('<img');
    expect(html).not.toContain('<script');
    expect(html).toContain('<title>Suveren - Recover your account</title>');
    expect(html).toContain('<h1>Recover your account</h1>');
    expect(html).toContain('>Recover your account</button>');
    expect(html).not.toContain('Confirm the recovery');
    const csp = res.headers.get('content-security-policy')!;
    expect(csp).toContain("script-src 'none'");
    expect(csp).toContain("default-src 'none'");
    expect(csp).not.toContain('unsafe-inline');
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("form-action 'self' http://127.0.0.1:*");
    expect(res.headers.get('x-frame-options')).toBe('DENY');
    expect(res.headers.get('referrer-policy')).toBe('same-origin');
    expect(res.headers.get('cache-control')).toBe('no-store');
    // the style sheet is the one the CSP names
    const css = /<style>([\s\S]*?)<\/style>/.exec(html)![1];
    expect(csp).toContain(`'sha256-${createHash('sha256').update(css, 'utf8').digest('base64')}'`);
  });

  it('the mailed link page: warning line, one button, no script; a dead link says nothing changed', async () => {
    const { root, g } = await enrolled();
    const h = await staged((await freshReset(root, g)).entry);
    const res = await linkPage.GET(new NextRequest(`${ORIGIN}/recover/link?token=${h.linkToken}`));
    const html = await res.text();
    expect(html).toContain('Someone who has your master code asked to recover your account. Nothing has changed yet.');
    expect(html).toContain(escapeHtmlForTest(RECOVERY_WARNING));
    expect(html).toContain('Continue</button>');
    expect(html).not.toContain('<script');
    expect(res.headers.get('content-security-policy')).toContain("script-src 'none'");
    const dead = await linkPage.GET(new NextRequest(`${ORIGIN}/recover/link?token=${'q'.repeat(43)}`));
    expect(dead.status).toBe(410);
    expect(await dead.text()).toContain('Nothing changed. Start again on your computer.');
    // after the button
    const post = await linkRoute.POST(linkPost(h.linkToken));
    const after = await post.text();
    expect(after).toContain('<title>Suveren - Go back to the Suveren Gateway page</title>');
    expect(after).toContain('<p>Go back to the Suveren Gateway page in this browser. It goes on by itself. Nothing has changed yet.</p>');
    expect(after).not.toContain('Now go back to your computer');
  });

  it('the waiting page, the expired page and the page of another recovery speak plainly', async () => {
    const { user, root, g } = await enrolled();
    const h = await staged((await freshReset(root, g)).entry);
    const wait = await recoverPage.GET(pageReq(h.handoff_id));
    expect(wait.status).toBe(401);
    const wt = await wait.text();
    expect(wt).toContain('Check your email');
    expect(wt).toContain('This page reloads by itself');
    expect(wt).toContain('http-equiv="refresh"');
    expect(wt).toContain(escapeHtmlForTest(RECOVERY_WARNING));
    // the page of another recovery
    const other = await enrolled();
    const ho = await signedIn((await freshReset(other.root, other.g)).entry);
    const wrong = await recoverPage.GET(pageReq(h.handoff_id, ho.session));
    expect(wrong.status).toBe(403);
    const wrongText = await wrong.text();
    expect(wrongText).toContain('<title>Suveren - This link is outdated</title>');
    expect(wrongText).toContain('<p>Nothing changed. Open the link from your newest email.</p>');
    expect(wrongText).not.toContain('another recovery');
    // expired
    await sql`update recovery_handoffs set expires_at = ${Math.floor(Date.now() / 1000) - 1} where user_id = ${user.id}`.execute(getDb());
    const exp = await recoverPage.GET(pageReq(h.handoff_id));
    expect(exp.status).toBe(410);
    expect(await exp.text()).toContain('This recovery has run out');
  });

  it('a replaced recovery says only what the AS knows; a failed append says it did not go through, not "already used"', async () => {
    const { user, root, g } = await enrolled();
    const h1 = await signedIn((await freshReset(root, g, 'First')).entry);
    await staged((await freshReset(root, g, 'Second')).entry);
    const replaced = await recoverPage.GET(pageReq(h1.handoff_id, h1.session));
    expect(replaced.status).toBe(410);
    const rt = await replaced.text();
    expect(rt).toContain('A newer recovery was started for your account. If you did not start it, do not continue with it, and replace your master code. Nothing changed.');
    expect(rt).not.toContain('on your computer');

    const { rows } = await sql<{ id_hash: string }>`select id_hash from recovery_handoffs where user_id = ${user.id} and status = 'staged'`.execute(getDb());
    await sql`update recovery_handoffs set status = 'failed' where id_hash = ${rows[0].id_hash}`.execute(getDb());
    const h2 = (await handoffRows(user.id)).find((r) => r.status === 'failed')!;
    expect(h2).toBeTruthy();
    // a failed one, seen with its own session
    const hf = await signedIn((await freshReset(root, g, 'Third')).entry);
    await sql`update recovery_handoffs set status = 'failed' where user_id = ${user.id} and status = 'staged'`.execute(getDb());
    const failed = await recoverPage.GET(pageReq(hf.handoff_id, hf.session));
    expect(failed.status).toBe(409);
    const ft = await failed.text();
    expect(ft).toContain('This recovery did not go through');
    expect(ft).not.toContain('This recovery was already used');
    // a used one still says so
    const hu = await signedIn((await freshReset(root, g, 'Fourth')).entry);
    location(await press(hu.handoff_id, hu.session));
    expect(await (await recoverPage.GET(pageReq(hu.handoff_id, hu.session))).text()).toContain('This recovery was already used');
  });
});

describe('hard edges', () => {
  it('four stages at the same moment leave ONE open handoff', async () => {
    const { user, root, g } = await enrolled();
    const entries = await Promise.all([1, 2, 3, 4].map(async (i) => (await freshReset(root, g, `Computer ${i}`)).entry));
    const results = await Promise.all(entries.map((e) => stage(e)));
    expect(results.map((r) => r.status)).toEqual([201, 201, 201, 201]);
    expect(await statusesOf(user.id)).toEqual(['replaced', 'replaced', 'replaced', 'staged']);
  });

  it('the database allows one open handoff per account on its own', async () => {
    const { user, root, g } = await enrolled();
    await staged((await freshReset(root, g)).entry);
    await expect(sql`
      insert into recovery_handoffs (id_hash, user_id, entry, entry_hash, code_challenge, port, state_hash, created_at, expires_at)
      values ('x1', ${user.id}, '{}'::jsonb, 'h', 'c', 4000, 's', 1, 9999999999)`.execute(getDb())).rejects.toMatchObject({ code: '23505' });
  });

  it('over https the cookie is __Host- prefixed (Secure, path /) and the routes read that one', async () => {
    vi.stubEnv('NODE_ENV', 'production');
    try {
      const { root, g } = await enrolled();
      const h = await staged((await freshReset(root, g)).entry);
      const res = await linkRoute.POST(linkPost(h.linkToken));
      expect(res.status).toBe(200);
      const c = res.headers.get('set-cookie')!;
      expect(c).toContain('__Host-hap-recovery=');
      expect(c.toLowerCase()).toContain('secure');
      expect(c).toContain('Path=/');
      expect(c.toLowerCase()).not.toContain('domain');
      const value = /__Host-hap-recovery=([^;]+)/.exec(c)![1];
      const page = await recoverPage.GET(new NextRequest(pageReq(h.handoff_id).url, { headers: { cookie: `__Host-hap-recovery=${value}` } }));
      expect(page.status).toBe(200);
      // the plain name is not a session in production
      const plain = await recoverPage.GET(new NextRequest(pageReq(h.handoff_id).url, { headers: { cookie: `hap-recovery=${value}` } }));
      expect(plain.status).toBe(401);
      const pressed = await authorizeRoute.POST(formReq(
        { handoff: h.handoff_id, port: String(PORT), state: STATE, csrf: recoveryCsrfToken(value, h.handoff_id) }, `__Host-hap-recovery=${value}`,
      ));
      expect(location(pressed).searchParams.get('code')).toBeTruthy();
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it('an account suspended after the link was opened cannot be recovered: refused at the button, nothing appended', async () => {
    const { user, root, g } = await enrolled();
    const h = await signedIn((await freshReset(root, g)).entry);
    await sql`update users set status = 'suspended' where id = ${user.id}`.execute(getDb());
    const loc = location(await press(h.handoff_id, h.session));
    expect(loc.searchParams.get('error')).toBe('ACCOUNT_SUSPENDED');
    expect(await chainLength(user.id)).toBe(1);
    expect(await statusesOf(user.id)).toEqual(['staged']); // not claimed: it was refused before
  });

  it('if marking the handoff appended fails after the entry is stored, the person still gets the code (no 500) and redeem answers from the chain', async () => {
    const { user, root, g } = await enrolled();
    const { dev, entry, hash } = await freshReset(root, g);
    const h = await signedIn(entry);
    await sql`create or replace function test_block_appended() returns trigger as $$ begin if new.status = 'appended' then raise exception 'blocked for the test'; end if; return new; end $$ language plpgsql`.execute(getDb());
    await sql`create trigger test_block_appended before update on recovery_handoffs for each row execute function test_block_appended()`.execute(getDb());
    try {
      const loc = location(await press(h.handoff_id, h.session));
      expect(loc.searchParams.get('error')).toBeNull();
      const code = loc.searchParams.get('code')!;
      expect(await chainLength(user.id)).toBe(2);
      expect(await activeDeviceIds(user.id)).toEqual([dev.record.key_id]);
      expect((await handoffRows(user.id))[0].status).toBe('authorized');
      const ok = await redeem(code, h.verifier);
      expect(ok.status).toBe(200);
      expect(await ok.json()).toEqual({ head: { seq: 1, hash }, entry_hash: hash });
    } finally {
      await sql`drop trigger test_block_appended on recovery_handoffs`.execute(getDb());
    }
  });

  it('a new root DID that is due takes effect before the stage reads the chain: the stage then finds no chain', async () => {
    setIdentityResetAvailableForTests(true);
    const { user, root, g } = await enrolled();
    const opened = await resetRoute.POST(jreq('/api/identity/reset', {}, { cookie: `hap-session=${await emailLinkToken(user.id)}`, origin: ORIGIN }));
    const { request } = await opened.json();
    await sql`update identity_resets set effective_at = 1 where id = ${request.id}`.execute(getDb());
    const res = await stage((await freshReset(root, g)).entry);
    expect([res.status, await errCode(res)]).toEqual([404, 'NO_CHAIN']);
    expect((await sql<{ root_did: string | null }>`select root_did from users where id = ${user.id}`.execute(getDb())).rows[0].root_did).toBeNull();
  });
});

// ─── the phone (`return: "app"`) ───────────────────────────────────────

describe('a phone replaces the recovery code: stage with return "app", confirm on the mailed link page', () => {
  /**
   * An account whose chain holds a phone (kind approve-app, with a check). The phone's `add` is written straight into the
   * stored chain: admitting a phone needs the pairing mailbox and its passkey registration (device-phone-d1.test.ts covers
   * that); here only the chain matters, which stage and append verify from the genesis on.
   */
  async function withPhone() {
    const base = await enrolled();
    const phone = await newDevice({ kind: 'approve-app', label: 'My iPhone' });
    const add = await rootAddEntry(base.root, base.g, phone);
    await sql`
      insert into device_chain_entries (user_id, seq, entry_hash, entry, stored_at)
      values (${base.user.id}, ${add.seq}, ${await entryHash(add)}, ${JSON.stringify(add)}::jsonb, ${Math.floor(Date.now() / 1000)})
    `.execute(getDb());
    return { ...base, phone, add };
  }

  async function stageApp(entry: ChainEntry, extra: Record<string, unknown> = {}): Promise<Response> {
    return stageRoute.POST(jreq('/api/devices/recovery/handoffs', { entry, return: 'app', ...extra }));
  }

  function appPress(session: string | undefined, csrf: string | undefined, headers: Record<string, string> = {}): Promise<Response> {
    return authorizeRoute.POST(formReq({ mode: 'app', csrf }, session ? `${RECOVERY_COOKIE}=${session}` : undefined, headers));
  }

  const idHashOf = (id: string) => createHash('sha256').update(id, 'utf8').digest('hex');

  function appReq(session?: string): NextRequest {
    return new NextRequest(`${ORIGIN}/recover/app`, { headers: session ? { cookie: `${RECOVERY_COOKIE}=${session}` } : {} });
  }

  /** Stage a phone's rotate-root, use the mailed link up; the session and the handoff. */
  async function appSession() {
    const w = await withPhone();
    const res = await stageApp(await rotateEntry(w.root, w.add, w.phone, await newRoot()));
    expect(res.status).toBe(201);
    const { handoff_id } = await res.json() as { handoff_id: string };
    const token = new URL((mails.filter((m) => m.kind === 'link').pop() as Extract<RecoveryMail, { kind: 'link' }>).url).searchParams.get('token')!;
    const session = new RegExp(`${RECOVERY_COOKIE}=([^;]+)`).exec((await linkRoute.POST(linkPost(token))).headers.get('set-cookie') ?? '')![1];
    return { ...w, handoff_id, session, csrf: recoveryCsrfToken(session, idHashOf(handoff_id)) };
  }

  it('statuses that say what happened, with X-Recovery-Error: 410 ran out, 403 suspended (L3); the page without a session says to open the link', async () => {
    const a = await appSession();
    await sql`update recovery_handoffs set expires_at = ${Math.floor(Date.now() / 1000) - 1} where id_hash = ${idHashOf(a.handoff_id)}`.execute(getDb());
    const expired = await appPress(a.session, a.csrf);
    expect(expired.status).toBe(410);
    expect(expired.headers.get('X-Recovery-Error')).toBe('HANDOFF_EXPIRED');
    expect(await chainLength(a.user.id)).toBe(2);

    const b = await appSession();
    await sql`update users set status = 'suspended' where id = ${b.user.id}`.execute(getDb());
    const suspended = await appPress(b.session, b.csrf);
    expect(suspended.status).toBe(403);
    expect(suspended.headers.get('X-Recovery-Error')).toBe('ACCOUNT_SUSPENDED');
    expect(await chainLength(b.user.id)).toBe(2);

    const none = await appPage.GET(appReq());
    expect(none.status).toBe(401);
    expect(none.headers.get('X-Recovery-Error')).toBe('EMAIL_LINK_SESSION_REQUIRED');
  });

  it('a session whose recovery is not staged any more gets a page that says so, never the form', async () => {
    const a = await appSession();
    await sql`update recovery_handoffs set expires_at = ${Math.floor(Date.now() / 1000) - 1} where id_hash = ${idHashOf(a.handoff_id)}`.execute(getDb());
    const p = await appPage.GET(appReq(a.session));
    expect(p.status).toBe(410);
    expect(await p.text()).not.toContain('name="mode"');
  });

  it('end to end: no port, no state, no PKCE; the mail says "on your phone"; the link button shows the confirm form at once; confirming appends, answers a page, keeps every device', async () => {
    const { user, root, phone, add } = await withPhone();
    const newer = await newRoot();
    const entry = await rotateEntry(root, add, phone, newer);
    const res = await stageApp(entry);
    expect(res.status).toBe(201);
    const { handoff_id } = await res.json() as { handoff_id: string };
    const link = mails.filter((m) => m.kind === 'link').pop() as Extract<RecoveryMail, { kind: 'link' }>;
    expect(link.app).toBe(true);
    expect(recoveryMailText(link).text).toContain('open this link on your phone');
    const token = new URL(link.url).searchParams.get('token')!;

    // GET only shows a button, in the phone's words.
    const getHtml = await (await linkPage.GET(new NextRequest(`${ORIGIN}/recover/link?token=${token}`))).text();
    expect(getHtml).toContain('The next page asks you to confirm');
    expect(await chainLength(user.id)).toBe(2);

    // The button: the cookie, and a 303 to the confirm page (a GET, so a reload shows it again instead of posting twice).
    const posted = await linkRoute.POST(linkPost(token));
    expect(posted.status).toBe(303);
    // Relative: the browser keeps its own scheme and host (a TLS-terminating proxy in front sees http inside).
    expect(posted.headers.get('location')).toBe('/recover/app');
    const session = new RegExp(`${RECOVERY_COOKIE}=([^;]+)`).exec(posted.headers.get('set-cookie') ?? '')![1];
    const page = await appPage.GET(appReq(session));
    expect(page.status).toBe(200);
    const html = await page.text();
    expect(html).toContain('replaces your master code');
    expect(html).toContain('Your phone shows a 6-digit code');
    expect(html).toContain('<title>Suveren - Replace your master code</title>');
    expect(html).toContain('>Replace your master code</button>');
    expect(html).not.toContain('network');
    expect(html).toContain(confirmCodeOf(await entryHash(entry)));
    expect(html).toContain('name="mode" value="app"');
    expect(html).not.toContain('name="handoff"');
    // A reload shows the same form; nothing changed.
    expect(await (await appPage.GET(appReq(session))).text()).toContain('name="mode" value="app"');
    expect(await chainLength(user.id)).toBe(2);

    const done = await appPress(session, recoveryCsrfToken(session, idHashOf(handoff_id)));
    expect(done.status).toBe(200);
    expect(await done.text()).toContain('Go back to the Suveren app');
    expect(await chainLength(user.id)).toBe(3);
    expect(await activeDeviceIds(user.id)).toContain(phone.record.key_id);
    expect(mails.map((m) => m.kind)).toEqual(['link', 'appended']);
    // The new root is in force: the old code finds nothing.
    expect((await lookupRoute.POST(jreq('/api/devices/recovery/chain', await lookupBody(newer)))).status).toBe(200);
    expect((await lookupRoute.POST(jreq('/api/devices/recovery/chain', await lookupBody(root)))).status).toBe(404);
    // A second press (double tap, reload, a retry after a lost answer) appends nothing more and says what is true: done.
    const again = await appPress(session, recoveryCsrfToken(session, idHashOf(handoff_id)));
    expect(again.status).toBe(200);
    expect(await again.text()).toContain('Go back to the Suveren app');
    expect(await chainLength(user.id)).toBe(3);
    // The confirm page, reloaded after it went through, says done too.
    expect(await (await appPage.GET(appReq(session))).text()).toContain('Go back to the Suveren app');
  });

  it('only a rotate-root, and only one a PHONE co-signs: a reset, or a rotate-root by a computer, is refused (BAD_OP) and nothing is mailed', async () => {
    const { root, first, g, phone, add } = await withPhone();
    void g;
    const byComputer = await rotateEntry(root, add, first, await newRoot());
    const r1 = await stageApp(byComputer);
    expect(r1.status).toBe(400);
    expect(await errCode(r1)).toBe('BAD_OP');
    const reset = await resetEntry(root, add, await newDevice());
    const r2 = await stageApp(reset);
    expect(r2.status).toBe(400);
    expect(await errCode(r2)).toBe('BAD_OP');
    expect(mails).toHaveLength(0);
    void phone;
  });

  it('a junk return value is refused', async () => {
    const { root, phone, add } = await withPhone();
    const r = await stageApp(await rotateEntry(root, add, phone, await newRoot()), { return: 'loopback' });
    expect(r.status).toBe(400);
    expect(await errCode(r)).toBe('MALFORMED');
  });

  it('the phone\'s form refuses: no link session, a computer\'s link session, a wrong CSRF token, a cross-site post; nothing is appended', async () => {
    const { user, root, phone, add } = await withPhone();
    const res = await stageApp(await rotateEntry(root, add, phone, await newRoot()));
    const { handoff_id } = await res.json() as { handoff_id: string };
    const token = new URL((mails.filter((m) => m.kind === 'link').pop() as Extract<RecoveryMail, { kind: 'link' }>).url).searchParams.get('token')!;
    const session = new RegExp(`${RECOVERY_COOKIE}=([^;]+)`).exec((await linkRoute.POST(linkPost(token))).headers.get('set-cookie') ?? '')![1];
    const good = recoveryCsrfToken(session, idHashOf(handoff_id));
    void handoff_id;

    expect((await appPress(undefined, good)).status).toBe(401);
    expect((await appPress(session, 'x'.repeat(64))).status).toBe(403);
    expect((await appPress(session, recoveryCsrfToken(session, handoff_id))).status).toBe(403); // the token of the id, not of its hash
    expect((await appPress(session, good, { origin: 'https://evil.example' })).status).toBe(403);
    expect(await chainLength(user.id)).toBe(2);

    // A computer's recovery session never presses a phone's form (HANDOFF_OTHER), and the computer's form never confirms a phone's handoff.
    const pc = await enrolled();
    const pcH = await signedIn(await rotateEntry(pc.root, pc.g, pc.first, await newRoot()));
    const other = await appPress(pcH.session, recoveryCsrfToken(pcH.session, idHashOf(pcH.handoff_id)));
    expect(other.status).toBe(403);
    expect(await chainLength(pc.user.id)).toBe(1);
    const viaComputerForm = await press(handoff_id, session, { port: '0', state: STATE });
    expect(viaComputerForm.status).toBe(400);
    expect(await chainLength(user.id)).toBe(2);
  });

  it('a computer\'s handoff keeps its two-tab flow: the link button still says to go back to the Suveren Gateway page', async () => {
    const pc = await enrolled();
    const h = await staged(await rotateEntry(pc.root, pc.g, pc.first, await newRoot()));
    const html = await (await linkRoute.POST(linkPost(h.linkToken))).text();
    expect(html).toContain('Go back to the Suveren Gateway page');
    expect(html).not.toContain('name="mode"');
    // the computer's confirm page of a master-code replacement names what happens
    const r = await signedIn(await rotateEntry(pc.root, pc.g, pc.first, await newRoot()));
    const confirm = await (await recoverPage.GET(pageReq(r.handoff_id, r.session))).text();
    expect(confirm).toContain('<title>Suveren - Replace your master code</title>');
    expect(confirm).toContain('>Replace your master code</button>');
    expect(confirm).toContain('Your Suveren Gateway page shows a 6-digit code.');
  });
});
