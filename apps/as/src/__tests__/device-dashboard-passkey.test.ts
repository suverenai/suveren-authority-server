/**
 * Dashboard sign-in by passkey. Real routes, real Postgres, real
 * chains, a real P-256 passkey (helpers/phone.ts) and real platform checks; nothing mocked.
 *
 * Registration: a `browser` session starts it and sends the browser's passkey; a granting device approves it with
 * its check. Sign-in: a single-use challenge, the assertion at the dashboard address, a `browser` session.
 * Refused: an email-link session or an account key starting it, an approval without a check or with a check over
 * another object, another device or account, sign-in before the approval, at another address, a replayed challenge,
 * after the approving device was removed. And an email-link session of a chain account cannot change team settings.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import type { NextRequest } from 'next/server';
import {
  b64uEncode, objectHash, signObject, type ChainEntry,
} from '@humanagencyp/hap-core/device-keys';
import { newDevice, newRoot, genesisEntry, addEntry, removeEntry, headOf, req, errCode, signInAs, type Device, type Root } from './helpers/device-chain';
import { newPasskey, registration, assertion, type Passkey } from './helpers/phone';
import { newActor, type Actor } from './store-contract/harness';
import { assertionOf, newSigninKey, registrationOf, type Alg } from './helpers/signin-passkeys';

process.env.SUVEREN_DEVICE_KEYS = 'on';
const DASH = 'https://suveren.ai';
const DASH_RP = 'suveren.ai';
const prevDash = process.env.SUVEREN_DASHBOARD_ORIGIN;
const prevApp = process.env.SUVEREN_APP_ORIGIN;
beforeAll(() => {
  process.env.SUVEREN_DASHBOARD_ORIGIN = DASH;
  process.env.SUVEREN_APP_ORIGIN = 'https://approve.suveren.ai';
});
afterAll(() => {
  if (prevDash === undefined) delete process.env.SUVEREN_DASHBOARD_ORIGIN; else process.env.SUVEREN_DASHBOARD_ORIGIN = prevDash;
  if (prevApp === undefined) delete process.env.SUVEREN_APP_ORIGIN; else process.env.SUVEREN_APP_ORIGIN = prevApp;
  process.env.SUVEREN_DEVICE_KEYS = 'on';
});

const chainRoute = await import('../app/api/devices/chain/route');
const challengeRoute = await import('../app/api/devices/challenge/route');
const sessionRoute = await import('../app/api/devices/session/route');
const enrolRoute = await import('../app/api/enrolment-codes/route');
const optionsRoute = await import('../app/api/passkeys/register/options/route');
const credentialRoute = await import('../app/api/passkeys/register/credential/route');
const registerRoute = await import('../app/api/passkeys/register/route');
const pendingRoute = await import('../app/api/passkeys/register/pending/route');
const loginOptionsRoute = await import('../app/api/passkeys/login/options/route');
const loginRoute = await import('../app/api/passkeys/login/route');
const groupsRoute = await import('../app/api/groups/route');
const groupsMeRoute = await import('../app/api/groups/me/route');
const profilesRoute = await import('../app/api/profiles/route');
const generateKeyRoute = await import('../app/api/auth/generate-key/route');
const disclosureRoute = await import('../app/api/users/me/identity-disclosure/route');
const revokeRoute = await import('../app/api/authorizations/[id]/revoke/route');
const { PASSKEY_TEXTS } = await import('../lib/device-keys/passkey-texts');
const { createSession, validateSession } = await import('../lib/session');
const { userHandleOf } = await import('../lib/device-keys/dashboard-passkeys');
const { getDb } = await import('../lib/db');
const { sql } = await import('kysely');

interface Person { actor: Actor; root: Root; first: Device; tip: ChainEntry; bearer: Record<string, string>; browser: Record<string, string> }

async function personWithChain(name: string): Promise<Person> {
  const actor = await newActor(name);
  const root = await newRoot();
  const first = await newDevice();
  const g = await genesisEntry(root, first);
  const code = await enrolRoute.POST(req('/api/enrolment-codes', { headers: { cookie: `hap-session=${await createSession(actor.user.id, 'email-link')}` } }));
  expect(code.status).toBe(201);
  const posted = await chainRoute.POST(req('/api/devices/chain', { body: { entry: g, enrolment_code: (await code.json()).code } }));
  expect(posted.status).toBe(201);
  const token = await signInAs({ challenge: challengeRoute, session: sessionRoute }, root, first, await headOf(g));
  return { actor, root, first, tip: g, bearer: { authorization: `Bearer ${token}` }, browser: { cookie: `hap-session=${await createSession(actor.user.id, 'browser')}` } };
}

async function addDevice(p: Person, opts: { check?: boolean } = {}): Promise<{ dev: Device; bearer: Record<string, string> }> {
  const dev = await newDevice(opts);
  const entry = await addEntry(p.root, p.tip, p.first, dev);
  const res = await chainRoute.POST(req('/api/devices/chain', { body: { entry }, headers: p.bearer }));
  expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
  p.tip = entry;
  const token = await signInAs({ challenge: challengeRoute, session: sessionRoute }, p.root, dev, await headOf(entry));
  return { dev, bearer: { authorization: `Bearer ${token}` } };
}

type Post = (r: NextRequest) => Promise<Response>;
const fakeIp = () => `10.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}`;
const post = (route: { POST: Post }, url: string, body?: unknown, headers: Record<string, string> = {}) => route.POST(req(url, { body, headers }));

/** Steps 1 and 2: the dashboard starts a request and sends the browser's passkey. */
async function pendingPasskey(p: Person, o: { origin?: string; rpId?: string; challenge?: string } = {}) {
  const opt = await post(optionsRoute, '/api/passkeys/register/options', undefined, p.browser);
  expect(opt.status, JSON.stringify(await opt.clone().json())).toBe(201);
  const options = await opt.json();
  expect(options.publicKey.rp.id).toBe(DASH_RP);
  expect(options.publicKey.authenticatorSelection.userVerification).toBe('required');
  expect(JSON.stringify(options)).not.toContain(p.actor.user.id); // the user handle is a hash, not the account id
  const pk = await newPasskey();
  const reg = registration(pk, 'unused', { origin: o.origin ?? DASH, rpId: o.rpId ?? DASH_RP, challenge: o.challenge ?? options.publicKey.challenge });
  const res = await post(credentialRoute, '/api/passkeys/register/credential', { request_id: options.request_id, registration: reg }, p.browser);
  return { res, pk, requestId: options.request_id as string, credId: reg.cred_id };
}

/** Step 3: what a granting device signs. */
async function registerObject(p: Person, dev: Device, requestId: string, credId: string, extra: Record<string, unknown> = {}) {
  const head = await headOf(p.tip);
  return {
    typ: 'suveren-passkey-register', v: 1, root_did: p.root.did, key_id: dev.record.key_id, chain_seq: head.seq, chain_head: head.hash,
    request_id: requestId, cred_id: credId, rp_id: DASH_RP, issued_at: Math.floor(Date.now() / 1000), ...extra,
  };
}
async function approve(p: Person, dev: Device, bearer: Record<string, string>, requestId: string, credId: string, o: { check?: 'none' | 'other'; extra?: Record<string, unknown> } = {}) {
  const register = await registerObject(p, dev, requestId, credId, o.extra);
  const sig = await signObject(register as never, dev.seed);
  const { checkOver } = await import('./helpers/device-chain');
  const hash = o.check === 'other' ? await objectHash({ ...register, request_id: 'x' } as never) : await objectHash(register as never);
  const check = o.check === 'none' ? undefined : await checkOver(dev.checkPriv!, hash);
  return post(registerRoute, '/api/passkeys/register', { register, sig, ...(check ? { check } : {}) }, bearer);
}

async function signInWith(pk: Passkey, credId: string, userId: string, o: { origin?: string; reuse?: string; extraClient?: Record<string, unknown>; handle?: string } = {}) {
  let challenge = o.reuse;
  if (!challenge) {
    const r = await post(loginOptionsRoute, '/api/passkeys/login/options', undefined, { 'x-forwarded-for': fakeIp() });
    expect(r.status).toBe(200);
    const body = await r.json();
    expect(body.rpId).toBe(DASH_RP);
    challenge = body.challenge as string;
  }
  const hash = 'sha256:' + Buffer.from(challenge!, 'base64url').toString('hex');
  const a = await assertion(pk, hash, { rpId: DASH_RP, origin: o.origin ?? DASH, extraClient: o.extraClient });
  const res = await post(loginRoute, '/api/passkeys/login', {
    challenge, cred_id: credId, authenticator_data: a.authenticatorData, client_data_json: a.clientDataJSON, signature: a.signature,
    user_handle: o.handle ?? userHandleOf(userId),
  });
  return { res, challenge: challenge! };
}

describe('dashboard passkey: register with a granting device, then sign in', () => {
  it('the whole way: start, the browser\'s passkey, a device approves with its check, the passkey signs in to a browser session', async () => {
    const p = await personWithChain('dash-ok');
    const { res, pk, requestId, credId } = await pendingPasskey(p);
    expect(res.status, JSON.stringify(await res.clone().json())).toBe(200);
    expect(await res.json()).toMatchObject({ request_id: requestId, cred_id: credId, rp_id: DASH_RP });

    // Not yet approved: the passkey cannot sign in.
    expect((await signInWith(pk, credId, p.actor.user.id)).res.status).toBe(401);

    const ok = await approve(p, p.first, p.bearer, requestId, credId);
    expect(ok.status, JSON.stringify(await ok.clone().json())).toBe(201);
    expect(await ok.json()).toEqual({ registered: true, cred_id: credId });

    const { res: login, challenge } = await signInWith(pk, credId, p.actor.user.id);
    expect(login.status, JSON.stringify(await login.clone().json())).toBe(200);
    expect((await login.json()).user.id).toBe(p.actor.user.id);
    const cookie = login.headers.get('set-cookie') ?? '';
    const token = /hap-session=([^;]+)/.exec(cookie)?.[1];
    expect(token).toBeTruthy();
    expect(cookie.toLowerCase()).toContain('httponly');
    expect(cookie.toLowerCase()).toContain('samesite=strict');
    const session = await validateSession(token!);
    expect(session).toMatchObject({ userId: p.actor.user.id, kind: 'browser' });

    // The challenge is single-use.
    const again = await signInWith(pk, credId, p.actor.user.id, { reuse: challenge });
    expect(again.res.status).toBe(401);
    expect(await errCode(again.res)).toBe('PASSKEY_SIGNIN_REFUSED');

    // The same request cannot be approved twice.
    const twice = await approve(p, p.first, p.bearer, requestId, credId);
    expect(twice.status).toBe(409);
    expect(await errCode(twice)).toBe('PASSKEY_REQUEST_USED');
  });

  it('a phone (webauthn check) may approve too; a device without a check key may not', async () => {
    const p = await personWithChain('dash-nocheck');
    const plain = await addDevice(p, { check: false });
    const a = await pendingPasskey(p);
    const r = await approve(p, plain.dev, plain.bearer, a.requestId, a.credId, { check: 'none' });
    expect(r.status).toBe(403);
    expect(await errCode(r)).toBe('CHECK_REQUIRED');
  });

  it('starting is refused for an email-link session, an account key and a device session; and for an account without a chain', async () => {
    const p = await personWithChain('dash-sessions');
    const emailLink = await post(optionsRoute, '/api/passkeys/register/options', undefined, { cookie: `hap-session=${await createSession(p.actor.user.id, 'email-link')}` });
    expect(emailLink.status).toBe(401);
    expect(await errCode(emailLink)).toBe('BROWSER_SESSION_REQUIRED');
    const apiKey = await post(optionsRoute, '/api/passkeys/register/options', undefined, { 'x-api-key': p.actor.apiKey });
    expect(apiKey.status).toBe(401);
    const device = await post(optionsRoute, '/api/passkeys/register/options', undefined, p.bearer);
    expect(device.status).toBe(401);

    const noChain = await newActor('dash-nochain');
    const r = await post(optionsRoute, '/api/passkeys/register/options', undefined, { cookie: `hap-session=${await createSession(noChain.user.id, 'browser')}` });
    expect(r.status).toBe(409);
    expect(await errCode(r)).toBe('NO_DEVICE_CHAIN');

    const crossSite = await post(optionsRoute, '/api/passkeys/register/options', undefined, { ...p.browser, 'sec-fetch-site': 'cross-site' });
    expect(crossSite.status).toBe(403);
    expect(await errCode(crossSite)).toBe('CROSS_SITE');
  });

  it('the browser\'s passkey must be made at the dashboard address and for this request', async () => {
    const p = await personWithChain('dash-reg');
    const app = await pendingPasskey(p, { origin: 'https://approve.suveren.ai', rpId: 'approve.suveren.ai' });
    expect(app.res.status).toBe(400);
    expect(await errCode(app.res)).toBe('PASSKEY_REQUIRED');
    const lookAlike = await pendingPasskey(p, { origin: 'https://suveren-ai.example' });
    expect(lookAlike.res.status).toBe(400);
    const otherChallenge = await pendingPasskey(p, { challenge: b64uEncode(new Uint8Array(32)) });
    expect(otherChallenge.res.status).toBe(400);
    expect(await errCode(otherChallenge.res)).toBe('PASSKEY_INVALID');
  });

  it('the approval is refused without a check, with a check over another object, signed by another device than the session, and from another account', async () => {
    const p = await personWithChain('dash-approve');
    const other = await addDevice(p);
    const { requestId, credId } = await pendingPasskey(p);

    const none = await approve(p, p.first, p.bearer, requestId, credId, { check: 'none' });
    expect(none.status).toBe(403);
    expect(await errCode(none)).toBe('CHECK_REQUIRED');
    const wrong = await approve(p, p.first, p.bearer, requestId, credId, { check: 'other' });
    expect(wrong.status).toBe(403);
    expect(await errCode(wrong)).toBe('CHECK_REQUIRED');
    // Signed by the first device, sent in the other device's session.
    const swapped = await approve(p, p.first, other.bearer, requestId, credId);
    expect(swapped.status).toBe(403);
    expect(await errCode(swapped)).toBe('NOT_AUTHORISED');
    // A wrong credential id or address.
    const cred = await approve(p, p.first, p.bearer, requestId, credId, { extra: { cred_id: b64uEncode(new Uint8Array(32)) } });
    expect(cred.status).toBe(409);
    expect(await errCode(cred)).toBe('PASSKEY_MISMATCH');
    const rp = await approve(p, p.first, p.bearer, requestId, credId, { extra: { rp_id: 'approve.suveren.ai' } });
    expect(rp.status).toBe(409);
    // A stale head.
    const stale = await approve(p, p.first, p.bearer, requestId, credId, { extra: { chain_seq: 0, chain_head: 'sha256:' + '00'.repeat(32) } });
    expect(stale.status).toBe(409);
    expect(await errCode(stale)).toBe('FORK');

    // Someone else's device: the request is not theirs.
    const stranger = await personWithChain('dash-stranger');
    const foreign = await approve(stranger, stranger.first, stranger.bearer, requestId, credId);
    expect(foreign.status).toBe(404);

    // Without a device session at all.
    const register = await registerObject(p, p.first, requestId, credId);
    const bare = await post(registerRoute, '/api/passkeys/register', { register, sig: await signObject(register as never, p.first.seed) });
    expect(bare.status).toBe(401);
    expect(await errCode(bare)).toBe('DEVICE_SESSION_REQUIRED');

    // After all that, the right approval still works.
    expect((await approve(p, p.first, p.bearer, requestId, credId)).status).toBe(201);
  });

  it('sign-in is refused at another address, and after the approving device was removed from the chain', async () => {
    const p = await personWithChain('dash-remove');
    const second = await addDevice(p);
    const { pk, requestId, credId } = await pendingPasskey(p);
    expect((await approve(p, second.dev, second.bearer, requestId, credId)).status).toBe(201);
    expect((await signInWith(pk, credId, p.actor.user.id, { origin: 'https://approve.suveren.ai' })).res.status).toBe(401);
    expect((await signInWith(pk, credId, p.actor.user.id, { extraClient: { crossOrigin: true } })).res.status).toBe(401);
    expect((await signInWith(pk, credId, p.actor.user.id)).res.status).toBe(200);

    const rm = await removeEntry(p.root, p.tip, p.first, second.dev);
    const res = await chainRoute.POST(req('/api/devices/chain', { body: { entry: rm }, headers: p.bearer }));
    expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
    p.tip = rm;
    const after = await signInWith(pk, credId, p.actor.user.id);
    expect(after.res.status).toBe(401);
    expect(await errCode(after.res)).toBe('PASSKEY_SIGNIN_REFUSED');
    // The passkey row went in the remove's transaction ...
    const left = await sql<{ n: string }>`select count(*)::text as n from passkeys where credential_id = ${credId}`.execute(getDb());
    expect(left.rows[0].n).toBe('0');
    // ... and adding the same device key again is refused, so nothing comes back.
    const again = await addEntry(p.root, p.tip, p.first, second.dev);
    const readd = await chainRoute.POST(req('/api/devices/chain', { body: { entry: again }, headers: p.bearer }));
    expect(readd.status).toBeGreaterThanOrEqual(400);
    expect((await signInWith(pk, credId, p.actor.user.id)).res.status).toBe(401);
  });

  it('the account is the one the assertion\'s user handle names: another handle is refused (L5)', async () => {
    const p = await personWithChain('dash-handle');
    const { pk, requestId, credId } = await pendingPasskey(p);
    expect((await approve(p, p.first, p.bearer, requestId, credId)).status).toBe(201);
    const other = await newActor('dash-handle-other');
    expect((await signInWith(pk, credId, p.actor.user.id, { handle: userHandleOf(other.user.id) })).res.status).toBe(401);
    expect((await signInWith(pk, credId, p.actor.user.id)).res.status).toBe(200);
  });

  it('sign-in challenges are limited per caller address (L6)', async () => {
    const ip = fakeIp();
    const statuses: number[] = [];
    for (let i = 0; i < 31; i++) statuses.push((await post(loginOptionsRoute, '/api/passkeys/login/options', undefined, { 'x-forwarded-for': ip })).status);
    expect(statuses.slice(0, 30).every((x) => x === 200)).toBe(true);
    expect(statuses[30]).toBe(429);
    expect((await post(loginOptionsRoute, '/api/passkeys/login/options', undefined, { 'x-forwarded-for': fakeIp() })).status).toBe(200);
  });

  it('an unknown credential and a malformed body are refused', async () => {
    const pk = await newPasskey();
    expect((await signInWith(pk, b64uEncode(pk.credId), 'nobody')).res.status).toBe(401);
    const bad = await post(loginRoute, '/api/passkeys/login', { challenge: 'x' });
    expect(bad.status).toBe(400);
  });
});

describe('the device side: which passkey requests wait for this account\'s devices', () => {
  const pending = (headers: Record<string, string>) => pendingRoute.GET(req('/api/passkeys/register/pending', { headers }));

  it('a device lists only its own account\'s requests whose passkey the browser made, with the code the dashboard shows; gone after the approval', async () => {
    const p = await personWithChain('dash-pending');
    const other = await personWithChain('dash-pending-other');
    // Started but no passkey yet: not listed (nothing to approve).
    const started = await post(optionsRoute, '/api/passkeys/register/options', undefined, p.browser);
    expect(started.status).toBe(201);
    expect((await (await pending(p.bearer)).json()).pending).toEqual([]);

    const a = await pendingPasskey(p);
    const shown = await a.res.json();
    expect(shown.code).toMatch(/^[0-9]{6}$/);
    await pendingPasskey(other);

    const res = await pending(p.bearer);
    expect(res.status).toBe(200);
    const list = (await res.json()).pending;
    expect(list).toHaveLength(1);
    expect(list[0]).toMatchObject({ request_id: a.requestId, cred_id: a.credId, rp_id: DASH_RP, code: shown.code, account: { email: p.actor.user.email } });
    expect(list[0].expires_at).toBeGreaterThan(Math.floor(Date.now() / 1000));

    const ok = await approve(p, p.first, p.bearer, a.requestId, a.credId);
    expect(ok.status).toBe(201);
    expect((await (await pending(p.bearer)).json()).pending).toEqual([]);
  });

  it('only a device session lists them: a browser session, an email-link session and no session are refused', async () => {
    const p = await personWithChain('dash-pending-who');
    await pendingPasskey(p);
    expect((await pending(p.browser)).status).toBe(401);
    expect((await pending({ cookie: `hap-session=${await createSession(p.actor.user.id, 'email-link')}` })).status).toBe(401);
    expect((await pending({})).status).toBe(401);
  });
});

describe('an email-link session of an account with a device chain changes nothing (plan 6.4 point 4, DEC-15)', () => {
  it('every dashboard write is refused with EMAIL_LINK_READ_ONLY and the DRAFT text; a read still works', async () => {
    const p = await personWithChain('dash-readonly');
    const cookie = { cookie: `hap-session=${await createSession(p.actor.user.id, 'email-link')}` };
    const writes: Array<[string, Response]> = [
      ['POST /api/groups', await post(groupsRoute, '/api/groups', { name: 'X' }, cookie)],
      ['POST /api/profiles', await post(profilesRoute, '/api/profiles', { profile: { id: 'x@1' } }, cookie)],
      ['POST /api/auth/generate-key', await post(generateKeyRoute, '/api/auth/generate-key', undefined, cookie)],
      ['PUT /api/users/me/identity-disclosure', await disclosureRoute.PUT(req('/api/users/me/identity-disclosure', { method: 'PUT', body: { always: true }, headers: cookie }))],
      ['POST /api/authorizations/:id/revoke', await revokeRoute.POST(req('/api/authorizations/a1/revoke', { body: {}, headers: cookie }), { params: { id: 'a1' } })],
    ];
    for (const [what, res] of writes) {
      expect(res.status, what).toBe(403);
      const body = await res.clone().json();
      expect(body.errors?.[0]?.code, what).toBe('EMAIL_LINK_READ_ONLY');
      expect(body.errors?.[0]?.message, what).toBe(PASSKEY_TEXTS.emailLinkReadOnly);
    }
    const read = await groupsMeRoute.GET(req('/api/groups/me', { method: 'GET', headers: cookie }));
    expect(read.status).toBe(200);
    // The same account's browser session still writes.
    expect((await post(profilesRoute, '/api/profiles', { profile: { id: 'x@1' } }, p.browser)).status).not.toBe(403);
  });

  it('without a chain, an email-link session still gets its API key at first sign-in (today\'s onboarding)', async () => {
    const { registerUser } = await import('../lib/users');
    const { user } = await registerUser('Fresh', `fresh-${Date.now()}@contract.test`);
    const res = await post(generateKeyRoute, '/api/auth/generate-key', undefined, { cookie: `hap-session=${await createSession(user.id, 'email-link')}` });
    expect(res.status, JSON.stringify(await res.clone().json())).toBe(200);
  });

  it('creating a team from an email-link session is refused; from a browser session it works', async () => {
    const p = await personWithChain('dash-team');
    const viaLink = await post(groupsRoute, '/api/groups', { name: 'Team A' }, { cookie: `hap-session=${await createSession(p.actor.user.id, 'email-link')}` });
    expect(viaLink.status).toBe(403);
    expect(await errCode(viaLink)).toBe('EMAIL_LINK_READ_ONLY');
    const viaBrowser = await post(groupsRoute, '/api/groups', { name: 'Team A' }, p.browser);
    expect(viaBrowser.status).toBe(201);
  });

  it('an account without a chain keeps today\'s behaviour (an email-link session may create a team)', async () => {
    const a = await newActor('dash-team-nochain');
    const res = await post(groupsRoute, '/api/groups', { name: 'Team B' }, { cookie: `hap-session=${await createSession(a.user.id, 'email-link')}` });
    expect(res.status).toBe(201);
  });
});

describe('http on localhost in a built AS (NODE_ENV inlined as production)', () => {
  it('is refused by default, allowed with SUVEREN_ALLOW_HTTP_LOCAL_ORIGINS=1, never where SUVEREN_DEPLOYMENT=production', async () => {
    const { parseAppOrigin } = await import('../lib/device-keys/app-origin');
    const env = process.env as Record<string, string | undefined>;
    const saved = { n: env.NODE_ENV, a: env.SUVEREN_ALLOW_HTTP_LOCAL_ORIGINS, v: env.SUVEREN_DEPLOYMENT };
    env.NODE_ENV = 'production';
    try {
      expect(parseAppOrigin('http://localhost:4100')).toBeNull();
      env.SUVEREN_ALLOW_HTTP_LOCAL_ORIGINS = '1';
      expect(parseAppOrigin('http://localhost:4100')).toEqual({ origin: 'http://localhost:4100', rpId: 'localhost' });
      expect(parseAppOrigin('http://suveren.ai')).toBeNull(); // only localhost
      env.SUVEREN_DEPLOYMENT = 'production';
      expect(parseAppOrigin('http://localhost:4100')).toBeNull();
    } finally {
      env.NODE_ENV = saved.n;
      if (saved.a === undefined) delete env.SUVEREN_ALLOW_HTTP_LOCAL_ORIGINS; else env.SUVEREN_ALLOW_HTTP_LOCAL_ORIGINS = saved.a;
      if (saved.v === undefined) delete env.SUVEREN_DEPLOYMENT; else env.SUVEREN_DEPLOYMENT = saved.v;
    }
  });
});

describe('switch off', () => {
  it('every passkey route answers 404, and an email-link session of a chain account changes team settings as before', async () => {
    const p = await personWithChain('dash-off');
    process.env.SUVEREN_DEVICE_KEYS = 'off';
    try {
      for (const [route, url] of [[optionsRoute, '/api/passkeys/register/options'], [credentialRoute, '/api/passkeys/register/credential'], [registerRoute, '/api/passkeys/register'], [loginRoute, '/api/passkeys/login']] as const) {
        expect((await post(route as { POST: Post }, url, {}, p.browser)).status).toBe(404);
      }
      expect((await loginOptionsRoute.POST(req('/api/passkeys/login/options'))).status).toBe(404);
      expect((await pendingRoute.GET(req('/api/passkeys/register/pending', { headers: p.bearer }))).status).toBe(404);
      const res = await post(groupsRoute, '/api/groups', { name: 'Team C' }, { cookie: `hap-session=${await createSession(p.actor.user.id, 'email-link')}` });
      expect(res.status).toBe(201);
    } finally {
      process.env.SUVEREN_DEVICE_KEYS = 'on';
    }
  });
});

describe('dashboard passkey of every sign-in algorithm (Windows Hello often makes RS256)', () => {
  for (const alg of ['ES256', 'RS256', 'EdDSA'] as Alg[]) {
    it(`${alg}: offered, made, approved by a device, signs in; a signature by another key does not`, async () => {
      const p = await personWithChain(`dash-${alg.toLowerCase()}`);
      const opt = await post(optionsRoute, '/api/passkeys/register/options', undefined, p.browser);
      expect(opt.status).toBe(201);
      const options = await opt.json();
      expect(options.publicKey.pubKeyCredParams).toEqual([
        { type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }, { type: 'public-key', alg: -8 },
      ]);
      const k = newSigninKey(alg);
      const reg = registrationOf(k, { origin: DASH, rpId: DASH_RP, challenge: options.publicKey.challenge });
      const res = await post(credentialRoute, '/api/passkeys/register/credential', { request_id: options.request_id, registration: reg }, p.browser);
      expect(res.status, JSON.stringify(await res.clone().json())).toBe(200);
      const ok = await approve(p, p.first, p.bearer, options.request_id, reg.cred_id);
      expect(ok.status, JSON.stringify(await ok.clone().json())).toBe(201);

      const signIn = async (signWith?: ReturnType<typeof newSigninKey>) => {
        const r = await post(loginOptionsRoute, '/api/passkeys/login/options', undefined, { 'x-forwarded-for': fakeIp() });
        const { challenge } = await r.json();
        return post(loginRoute, '/api/passkeys/login', {
          challenge, cred_id: reg.cred_id, ...assertionOf(k, challenge, { rpId: DASH_RP, origin: DASH, signWith }), user_handle: userHandleOf(p.actor.user.id),
        });
      };
      const wrong = await signIn(newSigninKey(alg));
      expect([wrong.status, await errCode(wrong)]).toEqual([401, 'PASSKEY_SIGNIN_REFUSED']);
      const login = await signIn();
      expect(login.status, JSON.stringify(await login.clone().json())).toBe(200);
      expect((await login.json()).user.id).toBe(p.actor.user.id);
    });
  }
});
