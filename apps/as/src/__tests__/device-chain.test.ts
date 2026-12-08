/**
 * Device keys, build steps 3 and 4 (device-keys plan 6.1, 6.2, 3.2, 3.3, 4.1),
 * against a real Postgres through the real route handlers.
 *
 * Step 3: genesis with an enrolment code; the refusals of 3.3; add with a
 * computer's check; 409 on a second append at the same seq.
 * Step 4: sign-in by device key and its refusals; a device session is never
 * accepted by an existing route.
 */
import { describe, it, expect, beforeAll, beforeEach, afterAll } from 'vitest';
import { NextRequest } from 'next/server';
import { webcrypto } from 'node:crypto';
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
const ticketRoute = await import('../app/api/as/ticket/route');
const proposalsRoute = await import('../app/api/proposals/route');
const authSessionRoute = await import('../app/api/auth/session/route');
const { registerUser, generateApiKey, getUserById } = await import('../lib/users');
const { createSession, validateSession } = await import('../lib/session');
const { getPublicKeyHex } = await import('../lib/keys');
const { getDb } = await import('../lib/db');
const { CHALLENGE_LIMIT_PER_KEY } = await import('../lib/device-keys/device-session');
const { setDeviceEventMailSenderForTests, resetDeviceEventMailLimitForTests } = await import('../lib/device-keys/device-event-mail');
const mails: Array<{ to: string; subject: string; text: string }> = [];
setDeviceEventMailSenderForTests(async (to, m) => { mails.push({ to: to.email, ...m }); });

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
  const ch = await challengeRoute.POST(req('/api/devices/challenge', { body: { key_id: dev.record.key_id } }));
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

// ── tests ────────────────────────────────────────────────────────────────────

describe('flag', () => {
  it('every device-key route answers 404 while SUVEREN_DEVICE_KEYS is not on', async () => {
    process.env.SUVEREN_DEVICE_KEYS = '';
    try {
      expect((await chainRoute.POST(req('/api/devices/chain', { body: {} }))).status).toBe(404);
      expect((await chainRoute.GET(req('/api/devices/chain?did=x', { method: 'GET' }))).status).toBe(404);
      expect((await challengeRoute.POST(req('/api/devices/challenge', { body: {} }))).status).toBe(404);
      expect((await sessionRoute.POST(req('/api/devices/session', { body: {} }))).status).toBe(404);
      expect((await sessionRoute.DELETE(req('/api/devices/session', { method: 'DELETE' }))).status).toBe(404);
      expect((await enrolRoute.POST(req('/api/enrolment-codes'))).status).toBe(404);
    } finally {
      process.env.SUVEREN_DEVICE_KEYS = 'on';
    }
  });
});

describe('enrolment codes', () => {
  it('only an email-link session gets one; an account-key session and a gateway session do not', async () => {
    const user = await newAccount();
    const apiKey = await generateApiKey(user.id);
    for (const gateway of [false, true]) {
      const login = await authSessionRoute.POST(new NextRequest('http://localhost/api/auth/session', {
        method: 'POST',
        headers: { 'x-api-key': apiKey, ...(gateway ? { 'x-suveren-gateway-version': '0.44.1' } : {}) },
      }));
      const cookie = /hap-session=[^;]+/.exec(login.headers.get('set-cookie') ?? '')![0];
      const res = await enrolRoute.POST(req('/api/enrolment-codes', { headers: { cookie } }));
      expect(res.status).toBe(401);
      expect(await errCode(res)).toBe('EMAIL_LINK_SESSION_REQUIRED');
    }
    const ok = await enrolRoute.POST(req('/api/enrolment-codes', { headers: { cookie: await emailLinkCookie(user.id) } }));
    expect(ok.status).toBe(201);
  });

  it('an email-link session is an ordinary dashboard session everywhere else', async () => {
    const user = await newAccount();
    const token = await createSession(user.id, 'email-link');
    expect((await validateSession(token))?.userId).toBe(user.id);
  });
});

describe('step 3: genesis', () => {
  it('is stored with a valid enrolment code; the account DID becomes the root DID', async () => {
    const user = await newAccount();
    const oldDid = user.did;
    const root = await newRoot();
    const first = await newDevice();
    const g = await genesisEntry(root, first);
    const res = await postEntry(g, { enrolment_code: await enrolmentCode(user.id) });
    expect(res.status).toBe(201);
    expect((await res.json()).head).toEqual(await headOf(g));

    const after = await getUserById(user.id);
    expect(after!.did).toBe(root.did);
    expect(after!.previousDid).toBe(oldDid);

    const got = await chainRoute.GET(req(`/api/devices/chain?did=${encodeURIComponent(root.did)}`, {
      method: 'GET', headers: { cookie: await emailLinkCookie(user.id) },
    }));
    expect(got.status).toBe(200);
    const body = await got.json();
    expect(body.root_did).toBe(root.did);
    expect(body.entries).toEqual([g]);
  });

  it('is refused without a code, with an unknown code, with a used code and with an expired code', async () => {
    const user = await newAccount();
    const root = await newRoot();
    const first = await newDevice();
    const g = await genesisEntry(root, first);
    expect(await errCode(await postEntry(g))).toBe('ENROLMENT_CODE_INVALID');
    expect(await errCode(await postEntry(g, { enrolment_code: 'not-a-code' }))).toBe('ENROLMENT_CODE_INVALID');

    const code = await enrolmentCode(user.id);
    await sql`update enrolment_codes set expires_at = 1 where user_id = ${user.id}`.execute(getDb());
    expect(await errCode(await postEntry(g, { enrolment_code: code }))).toBe('ENROLMENT_CODE_EXPIRED');

    const code2 = await enrolmentCode(user.id);
    expect((await postEntry(g, { enrolment_code: code2 })).status).toBe(201);
    const root2 = await newRoot();
    const g2 = await genesisEntry(root2, await newDevice());
    const again = await postEntry(g2, { enrolment_code: code2 });
    expect(again.status).toBe(409);
    expect(await errCode(again)).toBe('ENROLMENT_CODE_USED');
  });

  it('a second genesis for an account with a chain is refused, and no new code is issued', async () => {
    const { user } = await enrolled();
    const res = await enrolRoute.POST(req('/api/enrolment-codes', { headers: { cookie: await emailLinkCookie(user.id) } }));
    expect(await errCode(res)).toBe('CHAIN_EXISTS');
  });

  it('a phone as first device is refused: phone-first setup is off (DEC-83)', async () => {
    const user = await newAccount();
    const root = await newRoot();
    const g = await genesisEntry(root, await newDevice({ kind: 'approve-app' }));
    expect(await errCode(await postEntry(g, { enrolment_code: await enrolmentCode(user.id) }))).toBe('PHONE_GENESIS_OFF');
  });

  it('a genesis without the device signature is refused (NO_POSSESSION) and does not use up the code', async () => {
    const user = await newAccount();
    const root = await newRoot();
    const first = await newDevice();
    const g = await genesisEntry(root, first);
    g.sigs = g.sigs.filter((s) => s.by === 'root');
    const code = await enrolmentCode(user.id);
    expect(await errCode(await postEntry(g, { enrolment_code: code }))).toBe('NO_POSSESSION');
    expect((await postEntry(await genesisEntry(root, first), { enrolment_code: code })).status).toBe(201);
  });
});

describe('step 4: sign-in by device key', () => {
  it('a valid sign-in gets a bearer token for one hour, with the user and the head', async () => {
    const { user, root, first, g } = await enrolled();
    const res = await signInAs(root, first, await headOf(g));
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.user.id).toBe(user.id);
    expect(body.user.did).toBe(root.did);
    expect(body.head).toEqual(await headOf(g));
    const now = Math.floor(Date.now() / 1000);
    expect(body.expires_at).toBeGreaterThan(now + 3500);
    expect(body.expires_at).toBeLessThanOrEqual(now + 3600);
    expect(res.headers.get('set-cookie')).toBeNull();
  });

  it('refuses a replayed nonce, an expired nonce, a nonce for another key, a wrong aud and a stale head', async () => {
    const { root, first, g } = await enrolled();
    const head = await headOf(g);

    // replayed
    const ch = await challengeRoute.POST(req('/api/devices/challenge', { body: { key_id: first.record.key_id } }));
    const { nonce, aud } = await ch.json();
    const signin = buildSignin({ aud, root_did: root.did, key_id: first.record.key_id, nonce, chain_seq: 0, chain_head: head.hash, issued_at: Math.floor(Date.now() / 1000) });
    const sig = await signObject(signin, first.seed);
    expect((await sessionRoute.POST(req('/api/devices/session', { body: { signin, sig } }))).status).toBe(200);
    const replay = await sessionRoute.POST(req('/api/devices/session', { body: { signin, sig } }));
    expect(replay.status).toBe(401);
    expect(await errCode(replay)).toBe('BAD_NONCE');

    // expired
    const expired = await signInAs(root, first, head, async () => {
      await sql`update device_challenges set expires_at = 1 where key_id = ${first.record.key_id} and used_at is null`.execute(getDb());
    });
    expect(expired.status).toBe(401);
    expect(await errCode(expired)).toBe('BAD_NONCE');

    // a nonce issued for another key
    const other = await newDevice();
    const ch2 = await challengeRoute.POST(req('/api/devices/challenge', { body: { key_id: other.record.key_id } }));
    const n2 = (await ch2.json()).nonce;
    const s2 = buildSignin({ aud, root_did: root.did, key_id: first.record.key_id, nonce: n2, chain_seq: 0, chain_head: head.hash, issued_at: Math.floor(Date.now() / 1000) });
    const r2 = await sessionRoute.POST(req('/api/devices/session', { body: { signin: s2, sig: await signObject(s2, first.seed) } }));
    expect(await errCode(r2)).toBe('BAD_NONCE');

    // wrong aud
    const wrongAud = await signInAs(root, first, head, (s) => { s.aud = 'ab'.repeat(32); });
    expect(wrongAud.status).toBe(401);
    expect(await errCode(wrongAud)).toBe('BAD_AUD');

    // stale head: names seq 0 with a hash the AS does not have
    const stale = await signInAs(root, first, { seq: 0, hash: 'sha256:' + '0'.repeat(64) });
    expect(stale.status).toBe(401);
    expect(await errCode(stale)).toBe('FORK');

  });

  it('refuses a signature that does not verify and a key that is not in the chain', async () => {
    const { root, first, g } = await enrolled();
    const ch = await challengeRoute.POST(req('/api/devices/challenge', { body: { key_id: first.record.key_id } }));
    const { nonce, aud } = await ch.json();
    const signin = buildSignin({ aud, root_did: root.did, key_id: first.record.key_id, nonce, chain_seq: 0, chain_head: (await headOf(g)).hash, issued_at: Math.floor(Date.now() / 1000) });
    const stranger = await newDevice();
    const res = await sessionRoute.POST(req('/api/devices/session', { body: { signin, sig: await signObject(signin, stranger.seed) } }));
    expect(await errCode(res)).toBe('BAD_SIGNATURE');

    const unknown = await signInAs(root, stranger, await headOf(g));
    expect(unknown.status).toBe(401);
    expect(await errCode(unknown)).toBe('NOT_ACTIVE');
  });

  it('a gateway device session is accepted by the ticket and proposal routes (step 12); the same token as a cookie is not', async () => {
    const { root, first, g } = await enrolled();
    const { token } = await (await signInAs(root, first, await headOf(g))).json();
    const auth = { authorization: `Bearer ${token}` };
    // Authenticated: the empty bodies are refused for what they lack, not for who sends them.
    expect((await ticketRoute.POST(req('/api/as/ticket', { body: {}, headers: auth }))).status).not.toBe(401);
    expect((await proposalsRoute.POST(req('/api/proposals', { body: {}, headers: auth }))).status).toBe(400);
    // (This test account has no workspace, so the list answers 500 for any caller; the point is that it is not 401.)
    expect((await proposalsRoute.GET(req('/api/proposals', { method: 'GET', headers: auth }))).status).not.toBe(401);
    // …and not when the device token is sent as the dashboard cookie.
    const asCookie = { cookie: `hap-session=${token}` };
    expect(await validateSession(token)).toBeNull();
    expect((await proposalsRoute.GET(req('/api/proposals', { method: 'GET', headers: asCookie }))).status).toBe(401);
    expect((await ticketRoute.POST(req('/api/as/ticket', { body: {}, headers: asCookie }))).status).toBe(401);
  });

  it('DELETE ends the session', async () => {
    const { root, first, g } = await enrolled();
    const { token } = await (await signInAs(root, first, await headOf(g))).json();
    const auth = { authorization: `Bearer ${token}` };
    expect((await sessionRoute.DELETE(req('/api/devices/session', { method: 'DELETE', headers: auth }))).status).toBe(200);
    expect((await sessionRoute.DELETE(req('/api/devices/session', { method: 'DELETE', headers: auth }))).status).toBe(401);
  });

  it('the challenge is rate-limited per key id', async () => {
    const dev = await newDevice();
    let last = 200;
    for (let i = 0; i < CHALLENGE_LIMIT_PER_KEY + 1; i++) {
      last = (await challengeRoute.POST(req('/api/devices/challenge', { body: { key_id: dev.record.key_id }, headers: { 'x-forwarded-for': `10.0.0.${i}` } }))).status;
    }
    expect(last).toBe(429);
  });
});

describe('step 3: appending entries', () => {
  let ctx: Awaited<ReturnType<typeof enrolled>>;
  let token: string;

  beforeEach(async () => {
    ctx = await enrolled();
    token = (await (await signInAs(ctx.root, ctx.first, await headOf(ctx.g))).json()).token;
  });

  it('an add by a computer with a valid check is stored (DEC-47), and the new computer can sign in', async () => {
    const second = await newDevice();
    const a = await addEntry(ctx.root, ctx.g, ctx.first, second);
    const res = await postEntry(a, {}, token);
    expect(res.status).toBe(201);
    expect((await res.json()).head).toEqual(await headOf(a));
    expect((await signInAs(ctx.root, second, await headOf(a))).status).toBe(200);
  });

  it('an add needs a device session of that identity', async () => {
    const a = await addEntry(ctx.root, ctx.g, ctx.first, await newDevice());
    expect(await errCode(await postEntry(a))).toBe('DEVICE_SESSION_REQUIRED');
    const other = await enrolled();
    const otherToken = (await (await signInAs(other.root, other.first, await headOf(other.g))).json()).token;
    // The other identity's session appends to its own chain: the entry names another root DID.
    expect(await errCode(await postEntry(a, {}, otherToken))).toBe('WRONG_ROOT');
  });

  it('refuses a wrong prev (BAD_PREV)', async () => {
    const a = await addEntry(ctx.root, ctx.g, ctx.first, await newDevice());
    a.prev = 'sha256:' + '1'.repeat(64);
    expect(await errCode(await postEntry(a, {}, token))).toBe('BAD_PREV');
  });

  it('refuses a reused key (KEY_REUSED)', async () => {
    // A new device that carries the reading key of a device already in the chain.
    const reused = await newDevice();
    reused.record = { ...reused.record, read_pub: ctx.first.record.read_pub };
    const a = await addEntry(ctx.root, ctx.g, ctx.first, reused);
    expect(await errCode(await postEntry(a, {}, token))).toBe('KEY_REUSED');
  });

  it("refuses a key that is another identity's device (KEY_REUSED)", async () => {
    const other = await enrolled();
    const a = await addEntry(ctx.root, ctx.g, ctx.first, other.first);
    const res = await postEntry(a, {}, token);
    expect(res.status).toBe(409);
    expect(await errCode(res)).toBe('KEY_REUSED');
  });

  it('refuses a missing device signature (NO_POSSESSION)', async () => {
    const joiner = await newDevice();
    const a = await addEntry(ctx.root, ctx.g, ctx.first, joiner);
    a.sigs = a.sigs.filter((s) => s.by !== joiner.record.key_id);
    expect(await errCode(await postEntry(a, {}, token))).toBe('NO_POSSESSION');
  });

  it("refuses a device signature without the signer's check (CHECK_REQUIRED)", async () => {
    const a = await addEntry(ctx.root, ctx.g, ctx.first, await newDevice(), { admitterCheck: 'none' });
    expect(await errCode(await postEntry(a, {}, token))).toBe('CHECK_REQUIRED');
  });

  it("refuses a check by another key than the signer's check key (CHECK_REQUIRED)", async () => {
    const stranger = await newDevice();
    const a = await addEntry(ctx.root, ctx.g, ctx.first, await newDevice(), { admitterCheck: stranger });
    expect(await errCode(await postEntry(a, {}, token))).toBe('CHECK_REQUIRED');
  });

  it('refuses leaving no granting device (NO_GRANTING_DEVICE)', async () => {
    const noCheck = await newDevice({ check: false });
    const a = await addEntry(ctx.root, ctx.g, ctx.first, noCheck);
    expect((await postEntry(a, {}, token)).status).toBe(201);
    const r = await removeEntry(ctx.root, a, ctx.first, ctx.first, false);
    expect(await errCode(await postEntry(r, {}, token))).toBe('NO_GRANTING_DEVICE');
  });

  it('one label names one active device: an add with the same label (case, spaces, NFC) is LABEL_TAKEN; free again once that device is removed', async () => {
    const same = await newDevice({ label: `  ${ctx.first.record.label.toUpperCase()} ` });
    const res = await postEntry(await addEntry(ctx.root, ctx.g, ctx.first, same), {}, token);
    expect(res.status).toBe(409);
    expect(await errCode(res)).toBe('LABEL_TAKEN');
    // Case-insensitive on a non-ASCII letter (a label that is not NFC is refused by the chain format before this check).
    const a = await addEntry(ctx.root, ctx.g, ctx.first, await newDevice({ label: 'Caf\u00e9' }));
    expect((await postEntry(a, {}, token)).status).toBe(201);
    const decomposed = await newDevice({ label: 'CAF\u00c9' });
    const b = await addEntry(ctx.root, a, ctx.first, decomposed);
    expect(await errCode(await postEntry(b, {}, token))).toBe('LABEL_TAKEN');
    // A label is free again once its device is no longer active.
    const other = await newDevice();
    const c = await addEntry(ctx.root, a, ctx.first, other);
    expect((await postEntry(c, {}, token)).status).toBe(201);
    const r = await removeEntry(ctx.root, c, ctx.first, other, true);
    expect((await postEntry(r, {}, token)).status).toBe(201);
    const reuse = await newDevice({ label: other.record.label });
    expect((await postEntry(await addEntry(ctx.root, r, ctx.first, reuse), {}, token)).status).toBe(201);
  });

  it('a second append at the same seq gets 409 CHAIN_HEAD_MOVED with the current head', async () => {
    const a1 = await addEntry(ctx.root, ctx.g, ctx.first, await newDevice());
    const a2 = await addEntry(ctx.root, ctx.g, ctx.first, await newDevice());
    expect((await postEntry(a1, {}, token)).status).toBe(201);
    const res = await postEntry(a2, {}, token);
    expect(res.status).toBe(409);
    const body = await res.json();
    expect(body.errors[0].code).toBe('CHAIN_HEAD_MOVED');
    expect(body.errors[0].head).toEqual(await headOf(a1));
  });

  it('two appends at the same seq at the same time: one is stored, the other gets 409', async () => {
    const a1 = await addEntry(ctx.root, ctx.g, ctx.first, await newDevice());
    const a2 = await addEntry(ctx.root, ctx.g, ctx.first, await newDevice());
    const [r1, r2] = await Promise.all([postEntry(a1, {}, token), postEntry(a2, {}, token)]);
    expect([r1.status, r2.status].sort()).toEqual([201, 409]);
  });

  it('an entry signed by the recovery code is not taken on this route: it goes through the recovery hand-off', async () => {
    const e = buildEntry({ root_did: ctx.root.did, seq: 1, prev: await entryHash(ctx.g), op: 'add', created_at: 1794000300, signer: 'root', device: (await newDevice()).record });
    e.sigs = [await signEntry(e, 'root', ctx.root.privateSeed)];
    expect(await errCode(await postEntry(e, {}, token))).toBe('ROOT_ENTRY_VIA_HANDOFF');
  });

  it('a removed device can no longer sign in, and its session ends at once', async () => {
    const second = await newDevice();
    const a = await addEntry(ctx.root, ctx.g, ctx.first, second);
    expect((await postEntry(a, {}, token)).status).toBe(201);
    const secondToken = (await (await signInAs(ctx.root, second, await headOf(a))).json()).token;

    const r = await removeEntry(ctx.root, a, ctx.first, second, true);
    expect((await postEntry(r, {}, token)).status).toBe(201);

    const del = await sessionRoute.DELETE(req('/api/devices/session', { method: 'DELETE', headers: { authorization: `Bearer ${secondToken}` } }));
    expect(del.status).toBe(401);
    const again = await signInAs(ctx.root, second, await headOf(r));
    expect(again.status).toBe(401);
    expect(await errCode(again)).toBe('NOT_ACTIVE');
  });
});

describe('the AS key the sign-in names', () => {
  it('is the key GET /api/as/pubkey serves', async () => {
    const ch = await challengeRoute.POST(req('/api/devices/challenge', { body: { key_id: (await newDevice()).record.key_id } }));
    expect((await ch.json()).aud).toBe(await getPublicKeyHex());
  });
});

beforeAll(() => { process.env.SUVEREN_DEVICE_KEYS = 'on'; });
afterAll(() => { delete process.env.SUVEREN_DEVICE_KEYS; });

describe('device-event emails (plan 20.17: every add and remove is announced by email)', () => {
  beforeEach(() => { mails.length = 0; resetDeviceEventMailLimitForTests(); });

  it('genesis sends none; an add sends exactly one mail to the account with the name and kind; a remove sends one with the name', async () => {
    const ctx = await enrolled();
    expect(mails).toEqual([]);
    const token = (await (await signInAs(ctx.root, ctx.first, await headOf(ctx.g))).json()).token;
    const second = await newDevice({ label: 'Office Mac' });
    const a = await addEntry(ctx.root, ctx.g, ctx.first, second);
    expect((await postEntry(a, {}, token)).status).toBe(201);
    expect(mails).toHaveLength(1);
    expect(mails[0].to).toBe(ctx.user.email);
    expect(mails[0].subject).toBe('Suveren - a device was added to your account');
    expect(mails[0].text).toContain('"Office Mac" (computer) was added');
    expect(mails[0].text).toContain('If this was not you');

    mails.length = 0;
    const r = await removeEntry(ctx.root, a, ctx.first, second, true);
    expect((await postEntry(r, {}, token)).status).toBe(201);
    expect(mails).toHaveLength(1);
    expect(mails[0].to).toBe(ctx.user.email);
    expect(mails[0].subject).toBe('Suveren - a device was removed from your account');
    expect(mails[0].text).toContain('"Office Mac" (computer) was removed');
  });

  it('a refused entry sends no mail', async () => {
    const ctx = await enrolled();
    const second = await newDevice();
    const a = await addEntry(ctx.root, ctx.g, ctx.first, second);
    // No device session: refused before anything is stored, so nothing is announced.
    expect((await postEntry(a)).status).toBe(401);
    expect(mails).toEqual([]);
  });
});
