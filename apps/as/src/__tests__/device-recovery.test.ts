/**
 * Device keys, build step 7 (AS side) and Connect (device-keys plan 6.2 "Who may
 * append which entry", 10, 20.18), against a real Postgres through the real
 * route handlers.
 *
 * Root-signed entries (`reset`, `rotate-root`, `signer: "root"`) are stored only
 * with an email-link session of the account (DEC-15). Connect: an enrolment code
 * bound to the gateway's key, reached with PKCE (RFC 7636) through the browser.
 */
import { describe, it, expect, beforeAll, afterAll, afterEach } from 'vitest';
import { NextRequest, NextResponse } from 'next/server';
import { webcrypto, createHash } from 'node:crypto';
import { sql } from 'kysely';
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
const authorizeRoute = await import('../app/api/connect/authorize/route');
const tokenRoute = await import('../app/api/connect/token/route');
const { appendEntry } = await import('../lib/device-keys/chain-store');
const { deviceErrorResponse } = await import('../lib/device-keys/errors');
const { registerUser, generateApiKey } = await import('../lib/users');
const { createSession } = await import('../lib/session');
const { getDb } = await import('../lib/db');
const { setRootSignedNoticeSink } = await import('../lib/device-keys/device-notices');
const { connectCsrfToken, CONNECT_REDIRECT_PATH, CONNECT_SESSION_KIND } = await import('../lib/device-keys/connect');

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



/**
 * A root-signed entry as the recovery hand-off ends up appending it: `appendEntry` with the email-link
 * proof of the account. `POST /api/devices/chain` no longer takes such an entry (ROOT_ENTRY_VIA_HANDOFF);
 * the hand-off route tests cover the path in front of this call.
 */
async function viaEmailLink(entry: unknown, userId: string): Promise<Response> {
  try {
    const { head } = await appendEntry(entry, { emailLink: { userId } });
    return NextResponse.json({ head }, { status: 201 });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}

// ── root-signed entries ──────────────────────────────────────────────────────

/** A root-signed `reset` admitting `joiner`; the joiner signs and checks too. */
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

/** A `rotate-root`: signed by the root key in force and by a granting device with its check. */
async function rotateEntry(root: Root, prev: ChainEntry, granter: Device, newRoot: Root): Promise<ChainEntry> {
  const e = buildEntry({
    root_did: root.did, seq: prev.seq + 1, prev: await entryHash(prev), op: 'rotate-root', created_at: 1794000420,
    signer: 'root', new_root: b64uEncode(newRoot.publicKey),
  });
  const h = await entryHash(e);
  e.sigs = [await signEntry(e, 'root', root.privateSeed), await signEntry(e, granter.record.key_id, granter.seed)];
  e.checks = [{ by: granter.record.key_id, check: await checkOver(granter.checkPriv!, h) }];
  return e;
}

async function chainLength(root: Root): Promise<number> {
  const res = await chainRoute.GET(req(`/api/devices/chain?did=${encodeURIComponent(root.did)}`, {
    method: 'GET', headers: { cookie: await emailLinkCookie((await userIdOfRoot(root))) },
  }));
  return (await res.json()).entries.length;
}

async function userIdOfRoot(root: Root): Promise<string> {
  const { rows } = await sql<{ id: string }>`select id from users where root_did = ${root.did}`.execute(getDb());
  return rows[0].id;
}

async function deviceRow(keyId: string) {
  const { rows } = await sql<{ removed_seq: number | null }>`select removed_seq from devices where key_id = ${keyId}`.execute(getDb());
  return rows[0];
}

async function sessionCount(keyId: string): Promise<number> {
  const { rows } = await sql<{ n: string }>`select count(*)::text as n from sessions where device_key_id = ${keyId}`.execute(getDb());
  return Number(rows[0].n);
}

const { setDeviceEventMailSenderForTests, resetDeviceEventMailLimitForTests } = await import('../lib/device-keys/device-event-mail');
const mails: Array<{ to: string; subject: string; text: string }> = [];
setDeviceEventMailSenderForTests(async (to, m) => { mails.push({ to: to.email, ...m }); });
afterEach(() => { mails.length = 0; resetDeviceEventMailLimitForTests(); });
const notices: Array<Record<string, unknown>> = [];
setRootSignedNoticeSink((n) => { notices.push(n as unknown as Record<string, unknown>); });
afterEach(() => { notices.length = 0; });

describe('step 7: root-signed entries need an email-link session', () => {
  it('a reset signed by the root key, with an email-link session and no device, removes every old device and ends their sessions', async () => {
    const { user, root, first, g } = await enrolled();
    const second = await newDevice();
    const a = await addEntry(root, g, first, second);
    const tok1 = (await (await signInAs(root, first, await headOf(g))).json()).token;
    expect((await postEntry(a, {}, tok1)).status).toBe(201);
    const tok2 = (await (await signInAs(root, second, await headOf(a))).json()).token;
    expect(tok2).toBeTruthy();
    expect(await sessionCount(first.record.key_id)).toBe(1);

    const fresh = await newDevice({ label: 'New computer' });
    const r = await resetEntry(root, a, fresh);
    // No device session at all: everything was lost. Only the email link and the code.
    mails.length = 0;
    const ok = await viaEmailLink(r, user.id);
    expect(ok.status).toBe(201);
    expect((await ok.json()).head).toEqual(await headOf(r));
    // One mail to the account: the reset, naming the new device; no code in it.
    expect(mails).toHaveLength(1);
    expect(mails[0].to).toBe(user.email);
    expect(mails[0].subject).toBe('Suveren - your devices were replaced with your master code');
    expect(mails[0].text).toContain('"New computer" is now your device');

    expect((await deviceRow(first.record.key_id)).removed_seq).toBe(2);
    expect((await deviceRow(second.record.key_id)).removed_seq).toBe(2);
    expect((await deviceRow(fresh.record.key_id)).removed_seq).toBeNull();
    expect(await sessionCount(first.record.key_id)).toBe(0);
    expect(await sessionCount(second.record.key_id)).toBe(0);

    const old = await signInAs(root, first, await headOf(r));
    expect(old.status).toBe(401);
    expect(await errCode(old)).toBe('NOT_ACTIVE');
    expect((await signInAs(root, fresh, await headOf(r))).status).toBe(200);

    expect(notices).toHaveLength(1);
    expect([notices[0].userId, notices[0].op, notices[0].seq, notices[0].entryHash]).toEqual([user.id, 'reset', 2, (await headOf(r)).hash]);
    expect([...(notices[0].recipientKeyIds as string[])].sort()).toEqual([first.record.key_id, second.record.key_id].sort());
    expect([...(notices[0].removedKeyIds as string[])].sort()).toEqual([first.record.key_id, second.record.key_id].sort());
  });

  it('POST /api/devices/chain takes NO root-signed entry, whatever session comes with it: it goes through the hand-off', async () => {
    const { user, root, first, g } = await enrolled();
    const apiKey = await generateApiKey(user.id);
    const login = await authSessionRoute.POST(new NextRequest('http://localhost/api/auth/session', { method: 'POST', headers: { 'x-api-key': apiKey } }));
    const browserCookie = /hap-session=[^;]+/.exec(login.headers.get('set-cookie') ?? '')![0];
    const token = (await (await signInAs(root, first, await headOf(g))).json()).token;
    const joiner = await newDevice();
    const entries = [await resetEntry(root, g, joiner), await rootAddEntry(root, g, joiner), await rotateEntry(root, g, first, await newRoot())];
    const sessions: Array<Record<string, string>> = [
      {}, { authorization: `Bearer ${token}` }, { cookie: browserCookie }, { cookie: await emailLinkCookie(user.id) },
      { cookie: await emailLinkCookie(user.id), authorization: `Bearer ${token}`, origin: 'http://localhost', 'sec-fetch-site': 'same-origin' },
    ];
    for (const r of entries) {
      for (const headers of sessions) {
        const res = await chainRoute.POST(req('/api/devices/chain', { body: { entry: r }, headers }));
        expect([r.op, res.status, await errCode(res)]).toEqual([r.op, 403, 'ROOT_ENTRY_VIA_HANDOFF']);
      }
    }
    expect(await chainLength(root)).toBe(1);
    expect(notices).toEqual([]);
  });

  it('the email link of another account does not carry the entry', async () => {
    const a = await enrolled();
    const b = await enrolled();
    const r = await resetEntry(a.root, a.g, await newDevice());
    const res = await viaEmailLink(r, b.user.id);
    expect(res.status).toBeGreaterThanOrEqual(400);
    expect(await errCode(res)).toBe('WRONG_ROOT');
    expect(await chainLength(a.root)).toBe(1);
    expect(await chainLength(b.root)).toBe(1);

    const noChain = await newAccount();
    const res2 = await viaEmailLink(r, noChain.id);
    expect(await errCode(res2)).toBe('NO_CHAIN');
  });

  it('with the email link but without a valid root signature it is refused and nothing is stored', async () => {
    const { user, root, g } = await enrolled();
    const stranger = await newRoot();
    const r = await resetEntry(root, g, await newDevice(), stranger);
    const res = await viaEmailLink(r, user.id);
    expect(res.status).toBe(400);
    expect(await errCode(res)).toBe('NOT_AUTHORISED');
    expect(await chainLength(root)).toBe(1);
    expect(notices).toEqual([]);
  });

  it('a root-signed add (the computers stay) is stored with the email link and notifies the existing devices', async () => {
    const { user, root, first, g } = await enrolled();
    const joiner = await newDevice();
    const e = await rootAddEntry(root, g, joiner);
    const res = await viaEmailLink(e, user.id);
    expect(res.status).toBe(201);
    expect((await deviceRow(first.record.key_id)).removed_seq).toBeNull();
    expect((await deviceRow(joiner.record.key_id)).removed_seq).toBeNull();
    expect(notices.map((n) => [n.op, n.recipientKeyIds, n.removedKeyIds])).toEqual([['add', [first.record.key_id], []]]);
  });

  it('a stale root-signed entry gets 409 CHAIN_HEAD_MOVED', async () => {
    const { user, root, g } = await enrolled();
    const cookie = await emailLinkCookie(user.id);
    const e1 = await rootAddEntry(root, g, await newDevice());
    const e2 = await rootAddEntry(root, g, await newDevice());
    expect((await viaEmailLink(e1, user.id)).status).toBe(201);
    const res = await viaEmailLink(e2, user.id);
    expect(res.status).toBe(409);
    expect(await errCode(res)).toBe('CHAIN_HEAD_MOVED');
  });

  it('an email-link session alone does not append a device-signed entry', async () => {
    const { user, root, first, g } = await enrolled();
    const joiner = await newDevice();
    const e = await addEntry(root, g, first, joiner);
    const res = await viaEmailLink(e, user.id);
    expect(res.status).toBe(401);
    expect(await errCode(res)).toBe('DEVICE_SESSION_REQUIRED');
  });

  it('rotate-root: with the email link the new code signs a reset and the old code is refused', async () => {
    const { user, root, first, g } = await enrolled();
    const newer = await newRoot();
    const rot = await rotateEntry(root, g, first, newer);
    expect(await errCode(await postEntry(rot))).toBe('ROOT_ENTRY_VIA_HANDOFF');
    mails.length = 0;
    const rotated = await viaEmailLink(rot, user.id);
    expect(rotated.status).toBe(201);
    expect(notices.map((n) => n.op)).toEqual(['rotate-root']);
    expect(mails).toHaveLength(1);
    expect(mails[0].to).toBe(user.email);
    expect(mails[0].subject).toBe('Suveren - your master code was replaced');

    const oldCodeReset = await resetEntry(root, rot, await newDevice());
    const refused = await viaEmailLink(oldCodeReset, user.id);
    expect(refused.status).toBe(400);
    expect(await errCode(refused)).toBe('NOT_AUTHORISED');

    const fresh = await newDevice();
    const newCodeReset = buildEntry({
      root_did: root.did, seq: 2, prev: await entryHash(rot), op: 'reset', created_at: 1794000500, signer: 'root', device: fresh.record,
    });
    const h = await entryHash(newCodeReset);
    newCodeReset.sigs = [await signEntry(newCodeReset, 'root', newer.privateSeed), await signEntry(newCodeReset, fresh.record.key_id, fresh.seed)];
    newCodeReset.checks = [{ by: fresh.record.key_id, check: await checkOver(fresh.checkPriv!, h) }];
    const ok = await viaEmailLink(newCodeReset, user.id);
    expect(ok.status).toBe(201);
    expect((await deviceRow(first.record.key_id)).removed_seq).toBe(2);
  });

  it('rotate-root without a granting device is refused even with the email link', async () => {
    const { user, root, first, g } = await enrolled();
    const newer = await newRoot();
    const e = buildEntry({
      root_did: root.did, seq: 1, prev: await entryHash(g), op: 'rotate-root', created_at: 1794000420, signer: 'root', new_root: b64uEncode(newer.publicKey),
    });
    e.sigs = [await signEntry(e, 'root', root.privateSeed)];
    void first;
    const res = await viaEmailLink(e, user.id);
    expect(res.status).toBe(400);
    expect(await errCode(res)).toBe('NOT_AUTHORISED');
    expect(await chainLength(root)).toBe(1);
  });

  it('answers 404 while the flag is off', async () => {
    const { user, root, g } = await enrolled();
    const r = await resetEntry(root, g, await newDevice());
    process.env.SUVEREN_DEVICE_KEYS = '';
    try {
      const res = await postEntry(r);
      expect(res.status).toBe(404);
      void user;
    } finally {
      process.env.SUVEREN_DEVICE_KEYS = 'on';
    }
  });
});

// ── Connect (20.18) ──────────────────────────────────────────────────────────

function pkce() {
  const verifier = b64uEncode(randomBytes(32));
  const challenge = b64uEncode(new Uint8Array(createHash('sha256').update(verifier, 'ascii').digest()));
  return { verifier, challenge };
}

function formReq(url: string, fields: Record<string, string>, headers: Record<string, string> = {}): NextRequest {
  return new NextRequest(`http://localhost${url}`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', ...headers },
    body: new URLSearchParams(fields).toString(),
  });
}

async function connectAuthorize(userId: string, over: Record<string, string> = {}, headers: Record<string, string> = {}, kind: 'connect-signin' | 'email-link' | 'browser' = 'connect-signin') {
  const p = pkce();
  const stored = { port: '53682', state: b64uEncode(randomBytes(16)), code_challenge: p.challenge };
  let token: string;
  if (kind === 'connect-signin') {
    // A session and the sign-in row the Connect email sign-in leaves (that sign-in is tested in connect-signin.test.ts).
    token = `connect-${Math.random().toString(36).slice(2)}${Date.now()}`;
    const now = Math.floor(Date.now() / 1000);
    await sql`insert into sessions (token, user_id, kind, created_at, expires_at) values (${token}, ${userId}, ${CONNECT_SESSION_KIND}, ${now}, ${now + 600})`.execute(getDb());
    const rnd = () => b64uEncode(randomBytes(16));
    await sql`
      insert into connect_signins (id, cookie_hash, link_hash, email, code, port, state, code_challenge, link_expires_at, request_expires_at, used_at, user_id, session_hash, created_at)
      values (${rnd()}, ${rnd()}, ${rnd()}, 'x@example.com', '000000', ${Number(stored.port)}, ${stored.state}, ${stored.code_challenge}, ${now + 600}, ${now + 900}, ${now}, ${userId}, ${createHash('sha256').update(token).digest('hex')}, ${now})
    `.execute(getDb());
  } else {
    token = await createSession(userId, kind);
  }
  // The form may differ from what the sign-in stored; authorize then refuses (PARAMS_MISMATCH).
  const fields = { ...stored, csrf: connectCsrfToken(token), ...over };
  const res = await authorizeRoute.POST(formReq('/api/connect/authorize', fields, { cookie: `hap-connect-session=${token}`, ...headers }));
  return { res, p, fields, token };
}

function codeFrom(res: Response): string {
  const loc = res.headers.get('location')!;
  return new URL(loc).searchParams.get('code')!;
}

async function redeem(body: Record<string, unknown>): Promise<Response> {
  return tokenRoute.POST(req('/api/connect/token', { body }));
}

async function connected(gateway: Device) {
  const user = await newAccount();
  const { res, p, fields } = await connectAuthorize(user.id);
  expect(res.status).toBe(302);
  const out = await redeem({ code: codeFrom(res), code_verifier: p.verifier, gateway_key: gateway.record.sign_pub });
  expect(out.status).toBe(201);
  return { user, state: fields.state, redeemed: await out.json() };
}

describe('Connect: authorize', () => {
  it('answers a plain 302 to the loopback redirect built from the port, with code and state', async () => {
    const user = await newAccount();
    const { res, fields } = await connectAuthorize(user.id);
    expect(res.status).toBe(302);
    const loc = new URL(res.headers.get('location')!);
    expect(`${loc.protocol}//${loc.host}${loc.pathname}`).toBe(`http://127.0.0.1:53682${CONNECT_REDIRECT_PATH}`);
    expect(loc.searchParams.get('state')).toBe(fields.state);
    expect(loc.searchParams.get('code')!.length).toBeGreaterThan(30);
  });

  it('uses only the stored port, state and challenge: a form that differs goes back to the STORED loopback with PARAMS_MISMATCH, never to a supplied host', async () => {
    const user = await newAccount();
    const cases: Record<string, string>[] = [
      { port: 'http://evil.example' }, { port: '80' }, { port: '8080/x' }, { port: '8080@evil.example' }, { port: '' }, { port: '1e4' }, { port: '53683' },
      { state: 'short' }, { state: 'x'.repeat(16) + '&evil=1' }, { code_challenge: 'plain-verifier-not-hashed' }, { code_challenge: pkce().challenge },
    ];
    for (const over of cases) {
      const { res } = await connectAuthorize(user.id, over);
      expect(res.status, JSON.stringify(over)).toBe(302);
      const loc = new URL(res.headers.get('location')!);
      expect(loc.host).toBe('127.0.0.1:53682');
      expect(loc.searchParams.get('error')).toBe('PARAMS_MISMATCH');
      expect(loc.searchParams.get('code')).toBeNull();
      // The state in the redirect is the stored one, never the form's.
      expect(loc.searchParams.get('state')).toMatch(/^[A-Za-z0-9_-]{16,128}$/);
      if (over.state) expect(loc.searchParams.get('state')).not.toBe(over.state);
    }
  });

  it('needs a session of the Connect sign-in: none, an account-key session, and a cross-site post are refused', async () => {
    const user = await newAccount();
    const noSession = await authorizeRoute.POST(formReq('/api/connect/authorize', { port: '53682', state: 'a'.repeat(20), code_challenge: pkce().challenge, csrf: 'x' }));
    expect(noSession.status).toBe(401);
    const browser = await connectAuthorize(user.id, {}, {}, 'browser');
    expect(browser.res.status).toBe(401);
    expect(await errCode(browser.res)).toBe('CONNECT_SIGNIN_REQUIRED');
    expect((await connectAuthorize(user.id, {}, { 'sec-fetch-site': 'cross-site' })).res.status).toBe(403);
    expect((await connectAuthorize(user.id, {}, { origin: 'http://evil.example' })).res.status).toBe(403);
  });

  it('needs the CSRF token of that session', async () => {
    const user = await newAccount();
    expect(await errCode((await connectAuthorize(user.id, { csrf: 'guess' })).res)).toBe('CSRF_INVALID');
    expect(await errCode((await connectAuthorize(user.id, { csrf: '' })).res)).toBe('CSRF_INVALID');
    // another session's token
    const other = connectCsrfToken(await createSession(user.id, 'email-link'));
    expect(await errCode((await connectAuthorize(user.id, { csrf: other })).res)).toBe('CSRF_INVALID');
  });

  it('a GET never connects (the route has no GET)', async () => {
    expect((authorizeRoute as Record<string, unknown>).GET).toBeUndefined();
  });

  it('an account that has a chain gets no code', async () => {
    const { user } = await enrolled();
    const { res } = await connectAuthorize(user.id);
    // RFC 6749 4.1.2.1: the refusal goes back to the gateway's loopback with the code and the state.
    expect(res.status).toBe(302);
    const loc = new URL(res.headers.get('location')!);
    expect(loc.host).toBe('127.0.0.1:53682');
    expect(loc.searchParams.get('error')).toBe('CHAIN_EXISTS');
    expect(loc.searchParams.get('code')).toBeNull();
  });

  it('answers 404 while the flag is off', async () => {
    process.env.SUVEREN_DEVICE_KEYS = '';
    try {
      const user = await newAccount();
      expect((await connectAuthorize(user.id)).res.status).toBe(404);
      expect((await redeem({})).status).toBe(404);
    } finally {
      process.env.SUVEREN_DEVICE_KEYS = 'on';
    }
  });
});

describe('Connect: redeem and genesis', () => {
  it('gives the enrolment code bound to the gateway key and the account; the genesis by that key is stored', async () => {
    const gw = await newDevice();
    const { user, redeemed } = await connected(gw);
    expect(redeemed.account).toEqual({ id: user.id, name: user.name, email: user.email }); // DEC-93: the answer names the account id
    const root = await newRoot();
    const res = await postEntry(await genesisEntry(root, gw), { enrolment_code: redeemed.enrolment_code });
    expect(res.status).toBe(201);
    expect(await userIdOfRoot(root)).toBe(user.id);
  });

  it('a genesis by another key is refused, and the code is still good for the right key', async () => {
    const gw = await newDevice();
    const { redeemed } = await connected(gw);
    const root = await newRoot();
    const other = await genesisEntry(root, await newDevice());
    const refused = await postEntry(other, { enrolment_code: redeemed.enrolment_code });
    expect(refused.status).toBe(403);
    expect(await errCode(refused)).toBe('ENROLMENT_KEY_MISMATCH');
    expect((await postEntry(await genesisEntry(root, gw), { enrolment_code: redeemed.enrolment_code })).status).toBe(201);
  });

  it('a code from /api/enrolment-codes stays unbound (phones, 20.18 does not change them)', async () => {
    const user = await newAccount();
    const root = await newRoot();
    expect((await postEntry(await genesisEntry(root, await newDevice()), { enrolment_code: await enrolmentCode(user.id) })).status).toBe(201);
  });

  it('the authorisation code works once', async () => {
    const user = await newAccount();
    const gw = await newDevice();
    const { res, p } = await connectAuthorize(user.id);
    const code = codeFrom(res);
    expect((await redeem({ code, code_verifier: p.verifier, gateway_key: gw.record.sign_pub })).status).toBe(201);
    const again = await redeem({ code, code_verifier: p.verifier, gateway_key: gw.record.sign_pub });
    expect(again.status).toBe(409);
    expect(await errCode(again)).toBe('CONNECT_CODE_USED');
  });

  it('a wrong PKCE verifier is refused and uses the code up', async () => {
    const user = await newAccount();
    const gw = await newDevice();
    const { res, p } = await connectAuthorize(user.id);
    const code = codeFrom(res);
    const wrong = await redeem({ code, code_verifier: pkce().verifier, gateway_key: gw.record.sign_pub });
    expect(wrong.status).toBe(403);
    expect(await errCode(wrong)).toBe('PKCE_MISMATCH');
    expect(await errCode(await redeem({ code, code_verifier: p.verifier, gateway_key: gw.record.sign_pub }))).toBe('CONNECT_CODE_USED');
  });

  it('an unknown code and an expired code are refused', async () => {
    const user = await newAccount();
    const gw = await newDevice();
    const p = pkce();
    expect(await errCode(await redeem({ code: 'nope', code_verifier: p.verifier, gateway_key: gw.record.sign_pub }))).toBe('CONNECT_CODE_INVALID');
    const { res, p: p2 } = await connectAuthorize(user.id);
    await sql`update connect_codes set expires_at = 1 where user_id = ${user.id}`.execute(getDb());
    expect(await errCode(await redeem({ code: codeFrom(res), code_verifier: p2.verifier, gateway_key: gw.record.sign_pub }))).toBe('CONNECT_CODE_EXPIRED');
  });

  it('refuses a malformed verifier or gateway key', async () => {
    const user = await newAccount();
    const { res, p } = await connectAuthorize(user.id);
    const code = codeFrom(res);
    expect((await redeem({ code, code_verifier: 'short', gateway_key: (await newDevice()).record.sign_pub })).status).toBe(400);
    expect((await redeem({ code, code_verifier: p.verifier, gateway_key: 'not-a-key' })).status).toBe(400);
  });

  it('refuses when the account got a chain between authorize and redeem', async () => {
    const user = await newAccount();
    const { res, p } = await connectAuthorize(user.id);
    expect((await postEntry(await genesisEntry(await newRoot(), await newDevice()), { enrolment_code: await enrolmentCode(user.id) })).status).toBe(201);
    const out = await redeem({ code: codeFrom(res), code_verifier: p.verifier, gateway_key: (await newDevice()).record.sign_pub });
    expect(out.status).toBe(409);
    expect(await errCode(out)).toBe('CHAIN_EXISTS');
  });
});

describe('review probes', () => {
  it('P1 an email link of account A with a device session of account B cannot reset B (WRONG_ROOT)', async () => {
    const a = await enrolled();
    const b = await enrolled();
    const tokB = (await (await signInAs(b.root, b.first, await headOf(b.g))).json()).token;
    const r = await resetEntry(b.root, b.g, await newDevice());
    // the email-link proof of A used on B's entry (what the hand-off would do for a mixed-up session)
    const res = await viaEmailLink(r, a.user.id);
    expect(await errCode(res)).toBe('WRONG_ROOT');
    void tokB;
    expect(await chainLength(b.root)).toBe(1);
  });

  it('P2 an email link of B with a device session of A cannot append B\'s device-signed add (WRONG_ROOT)', async () => {
    const a = await enrolled();
    const b = await enrolled();
    const tokA = (await (await signInAs(a.root, a.first, await headOf(a.g))).json()).token;
    const e = await addEntry(b.root, b.g, b.first, await newDevice());
    const res = await chainRoute.POST(req('/api/devices/chain', { body: { entry: e }, headers: { cookie: await emailLinkCookie(b.user.id), authorization: `Bearer ${tokA}` } }));
    expect(await errCode(res)).toBe('WRONG_ROOT');
    expect(await chainLength(b.root)).toBe(1);
  });

  it('P3 a reset and a device add at the same time: exactly one is stored, the other is refused (409, or 401 once the reset ended the device session)', async () => {
    for (let i = 0; i < 3; i++) {
      const { user, root, first, g } = await enrolled();
      const tok = (await (await signInAs(root, first, await headOf(g))).json()).token;
      const add = await addEntry(root, g, first, await newDevice());
      const r = await resetEntry(root, g, await newDevice());
      const [x, y] = await Promise.all([
        postEntry(add, {}, tok),
        viaEmailLink(r, user.id),
      ]);
      expect([x.status, y.status].filter((c) => c === 201)).toHaveLength(1);
      expect([409, 401, 201]).toContain(x.status);
      expect(y.status === 201 || y.status === 409).toBe(true);
      const { rows } = await sql<{ n: string }>`select count(*)::text n from devices where user_id = ${user.id} and removed_seq is null`.execute(getDb());
      expect(Number(rows[0].n)).toBe(x.status === 201 ? 2 : 1);
    }
  });

  it('P4 an email-link cookie authorises nothing on the chain route, from any origin: a root-signed entry is refused outright', async () => {
    const { user, root, g } = await enrolled();
    const r = await resetEntry(root, g, await newDevice());
    const cookie = await emailLinkCookie(user.id);
    const attempts: Array<Record<string, string>> = [
      { origin: 'https://evil.example', 'sec-fetch-site': 'cross-site' },
      { 'sec-fetch-site': 'same-site' },
      { origin: 'http://localhost', 'sec-fetch-site': 'same-origin' },
      {},
    ];
    for (const hdr of attempts) {
      const res = await chainRoute.POST(new NextRequest('http://localhost/api/devices/chain', {
        method: 'POST', headers: { 'content-type': 'text/plain', cookie, ...hdr }, body: JSON.stringify({ entry: r }),
      }));
      expect([JSON.stringify(hdr), res.status, await errCode(res)]).toEqual([JSON.stringify(hdr), 403, 'ROOT_ENTRY_VIA_HANDOFF']);
    }
    expect(await chainLength(root)).toBe(1);
  });

  it('P4b a bearer-only request is not subject to the origin check', async () => {
    const { root, first, g } = await enrolled();
    const tok = (await (await signInAs(root, first, await headOf(g))).json()).token;
    const a = await addEntry(root, g, first, await newDevice());
    const res = await chainRoute.POST(req('/api/devices/chain', { body: { entry: a }, headers: { authorization: `Bearer ${tok}`, origin: 'https://approve.suveren.ai', 'sec-fetch-site': 'same-site' } }));
    expect(res.status).toBe(201);
  });

  it('P6 a key removed by a reset cannot be added again (KEY_REUSED)', async () => {
    const { user, root, first, g } = await enrolled();
    const r = await resetEntry(root, g, await newDevice());
    const cookie = await emailLinkCookie(user.id);
    expect((await viaEmailLink(r, user.id)).status).toBe(201);
    const res = await viaEmailLink(await rootAddEntry(root, r, first), user.id);
    expect(await errCode(res)).toBe('KEY_REUSED');
  });

  it('P7 a sign-in racing a reset leaves no session row for the removed device', async () => {
    for (let i = 0; i < 5; i++) {
      const { user, root, first, g } = await enrolled();
      const r = await resetEntry(root, g, await newDevice());
      const [s, x] = await Promise.all([
        signInAs(root, first, await headOf(g)),
        viaEmailLink(r, user.id),
      ]);
      expect(x.status).toBe(201);
      expect([200, 401]).toContain(s.status);
      expect(await sessionCount(first.record.key_id)).toBe(0);
    }
  });

  it('P7b a sign-in whose device was removed after the chain check is refused at the insert', async () => {
    const { user, root, first, g } = await enrolled();
    // The device row is gone from the active set (as a reset leaves it) while the nonce and chain check still pass.
    const ch = await challengeRoute.POST(req('/api/devices/challenge', { body: { key_id: first.record.key_id }, headers: { 'x-forwarded-for': '10.9.9.9' } }));
    const { nonce, aud } = await ch.json();
    const signin = buildSignin({ aud, root_did: root.did, key_id: first.record.key_id, nonce, chain_seq: 0, chain_head: (await headOf(g)).hash, issued_at: Math.floor(Date.now() / 1000) }) as unknown as Record<string, unknown>;
    const sig = await signObject(signin, first.seed);
    const { signIn } = await import('../lib/device-keys/device-session');
    // Remove the device between the checks and the insert: hook the nonce update.
    await sql`create or replace function zz_remove() returns trigger language plpgsql as $$ begin update devices set removed_seq = 1 where key_id = new.key_id; return new; end $$`.execute(getDb());
    await sql`create trigger zz_remove_t after update on device_challenges for each row execute function zz_remove()`.execute(getDb());
    try {
      await expect(signIn({ signin, sig })).rejects.toMatchObject({ code: 'NOT_ACTIVE' });
    } finally {
      await sql`drop trigger zz_remove_t on device_challenges`.execute(getDb());
      await sql`drop function zz_remove()`.execute(getDb());
    }
    expect(await sessionCount(first.record.key_id)).toBe(0);
    void user;
  });

  it('P8 no session at all is 401 DEVICE_SESSION_REQUIRED before the body is looked at', async () => {
    const res = await chainRoute.POST(req('/api/devices/chain', { body: {} }));
    expect(res.status).toBe(401);
    expect(await errCode(res)).toBe('DEVICE_SESSION_REQUIRED');
  });
});

describe('Connect: login CSRF guard', () => {
  it('an email-link session (opened from a bare GET) cannot press Connect; only a Connect sign-in session can', async () => {
    const user = await newAccount();
    const viaEmail = await connectAuthorize(user.id, {}, {}, 'email-link');
    expect(viaEmail.res.status).toBe(401);
    expect(await errCode(viaEmail.res)).toBe('CONNECT_SIGNIN_REQUIRED');
    expect((await connectAuthorize(user.id)).res.status).toBe(302);
  });
});

beforeAll(() => { process.env.SUVEREN_DEVICE_KEYS = 'on'; });
afterAll(() => { delete process.env.SUVEREN_DEVICE_KEYS; setRootSignedNoticeSink(null); });
