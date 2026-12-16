/**
 * API key retirement per account (switch SUVEREN_API_KEY_RETIRE, only with
 * SUVEREN_DEVICE_KEYS=on). Real routes, real Postgres, real chains and a real passkey; nothing mocked.
 *
 * On: approving the first dashboard passkey marks the account (sticky) and ends the browser and gateway sessions the
 * key opened; then the key opens nothing (session route 401 API_KEY_RETIRED, X-API-Key routes 401, key-opened
 * sessions refused), a device Bearer and the passkey still work; an email-link session may start a passkey request.
 * Off: everything is as before.
 */
import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from 'vitest';
import type { NextRequest } from 'next/server';
import { objectHash, signObject, type ChainEntry } from '@humanagencyp/hap-core/device-keys';
import { newDevice, newRoot, genesisEntry, addEntry, removeEntry, headOf, req, errCode, signInAs, type Device, type Root } from './helpers/device-chain';
import { newPasskey, registration, assertion, type Passkey } from './helpers/phone';
import { newActor, type Actor } from './store-contract/harness';

process.env.SUVEREN_DEVICE_KEYS = 'on';
const DASH = 'https://suveren.ai';
const DASH_RP = 'suveren.ai';
const prev = { dash: process.env.SUVEREN_DASHBOARD_ORIGIN, app: process.env.SUVEREN_APP_ORIGIN, retire: process.env.SUVEREN_API_KEY_RETIRE };
beforeAll(() => {
  process.env.SUVEREN_DASHBOARD_ORIGIN = DASH;
  process.env.SUVEREN_APP_ORIGIN = 'https://approve.suveren.ai';
});
afterAll(() => {
  if (prev.dash === undefined) delete process.env.SUVEREN_DASHBOARD_ORIGIN; else process.env.SUVEREN_DASHBOARD_ORIGIN = prev.dash;
  if (prev.app === undefined) delete process.env.SUVEREN_APP_ORIGIN; else process.env.SUVEREN_APP_ORIGIN = prev.app;
  if (prev.retire === undefined) delete process.env.SUVEREN_API_KEY_RETIRE; else process.env.SUVEREN_API_KEY_RETIRE = prev.retire;
});
afterEach(() => { vi.unstubAllEnvs(); });

const retireOn = () => { process.env.SUVEREN_API_KEY_RETIRE = 'on'; };
const retireOff = () => { delete process.env.SUVEREN_API_KEY_RETIRE; };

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
const generateKeyRoute = await import('../app/api/auth/generate-key/route');
const groupsRoute = await import('../app/api/groups/route');
const authSessionRoute = await import('../app/api/auth/session/route');
const { resolveAuth } = await import('../lib/auth');
const { validateConfig, _resetValidatedForTests } = await import('../lib/config');
const { backfillApiKeyRetire } = await import('../../scripts/backfill-api-key-retire');
const { RETIRED_KEY_TEXT } = await import('../lib/device-keys/passkey-texts');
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


async function retiredAccount(name: string) {
  retireOn();
  const p = await personWithChain(name);
  const a = await pendingPasskey(p);
  expect(a.res.status).toBe(200);
  const ok = await approve(p, p.first, p.bearer, a.requestId, a.credId);
  expect(ok.status, JSON.stringify(await ok.clone().json())).toBe(201);
  return { p, ...a };
}
const retiredAt = async (userId: string) => (await sql<{ v: string | null }>`select api_key_retired_at::text as v from users where id = ${userId}`.execute(getDb())).rows[0].v;
const sessionPost = (key: string, gateway: boolean) =>
  authSessionRoute.POST(req('/api/auth/session', { method: 'POST', headers: { 'x-api-key': key, ...(gateway ? { 'x-suveren-gateway-version': '0.47.0' } : {}) } }));
const cookieOf = (res: Response) => /hap-session=([^;]+)/.exec(res.headers.get('set-cookie') ?? '')?.[1];
const authReq = (headers: Record<string, string>) => req('/api/proposals', { method: 'GET', headers });

describe('API key retirement: switch on', () => {
  it('a chain account without a dashboard passkey: the key still signs in and authenticates', async () => {
    retireOn();
    const p = await personWithChain('ret-nopasskey');
    expect(await retiredAt(p.actor.user.id)).toBeNull();
    const s = await sessionPost(p.actor.apiKey, false);
    expect(s.status).toBe(200);
    expect(await validateSession(cookieOf(s)!)).toMatchObject({ userId: p.actor.user.id });
    expect((await resolveAuth(authReq({ 'x-api-key': p.actor.apiKey })))?.authMode).toBe('apikey');
  });

  it('approving the first dashboard passkey marks the account and ends the sessions the key opened', async () => {
    retireOn();
    const p = await personWithChain('ret-mark');
    const keyBrowser = cookieOf(await sessionPost(p.actor.apiKey, false))!;
    const keyGateway = cookieOf(await sessionPost(p.actor.apiKey, true))!;
    const emailLink = await createSession(p.actor.user.id, 'email-link');
    const a = await pendingPasskey(p);
    expect(await retiredAt(p.actor.user.id)).toBeNull(); // nothing is marked until a device approves
    expect((await approve(p, p.first, p.bearer, a.requestId, a.credId)).status).toBe(201);
    expect(Number(await retiredAt(p.actor.user.id))).toBeGreaterThan(0);
    expect(await validateSession(keyBrowser)).toBeNull();
    expect(await validateSession(keyGateway)).toBeNull();
    expect(await validateSession(emailLink)).toMatchObject({ userId: p.actor.user.id, kind: 'email-link' });
    const left = await sql<{ n: string }>`select count(*)::text as n from sessions where user_id = ${p.actor.user.id} and kind in ('browser','gateway') and opened_by = 'apikey'`.execute(getDb());
    expect(left.rows[0].n).toBe('0');
  });

  it('a retired key: session route 401 API_KEY_RETIRED (browser and gateway), X-API-Key routes 401, key-opened sessions refused', async () => {
    const { p, pk, credId } = await retiredAccount('ret-enforce');
    for (const gateway of [false, true]) {
      const s = await sessionPost(p.actor.apiKey, gateway);
      expect(s.status).toBe(401);
      expect(await s.json()).toEqual({ error: RETIRED_KEY_TEXT, code: 'API_KEY_RETIRED' });
      expect(s.headers.get('set-cookie')).toBeNull();
    }
    expect(await resolveAuth(authReq({ 'x-api-key': p.actor.apiKey }))).toBeNull();
    // A key-opened session made after the mark (or left over) is refused, and so is one of unknown origin.
    const late = await createSession(p.actor.user.id, 'browser'); // opened_by 'apikey'
    expect(await validateSession(late)).toBeNull();
    expect(await resolveAuth(authReq({ cookie: `hap-session=${late}` }))).toBeNull();
    const unknown = await createSession(p.actor.user.id, 'browser');
    await sql`update sessions set opened_by = null where token = ${unknown}`.execute(getDb());
    expect(await validateSession(unknown)).toBeNull();
    // The browser-session routes refuse it too (they read the table themselves).
    const opt = await post(optionsRoute, '/api/passkeys/register/options', undefined, { cookie: `hap-session=${late}` });
    expect(opt.status).toBe(401);
    // The passkey signs in; the session it opens stands.
    const { res: login } = await signInWith(pk, credId, p.actor.user.id);
    expect(login.status).toBe(200);
    const token = cookieOf(login)!;
    expect(await validateSession(token)).toMatchObject({ userId: p.actor.user.id, kind: 'browser' });
    expect((await resolveAuth(authReq({ cookie: `hap-session=${token}` })))?.authMode).toBe('session');
  });

  it('a retired key together with a valid device Bearer still authenticates as the device', async () => {
    const { p } = await retiredAccount('ret-bearer');
    const auth = await resolveAuth(authReq({ 'x-api-key': p.actor.apiKey, ...p.bearer }));
    expect(auth?.authMode).toBe('device');
    expect(auth?.userId).toBe(p.actor.user.id);
  });

  it('removing the approving device does not bring the key back', async () => {
    retireOn();
    const p = await personWithChain('ret-sticky');
    const second = await addDevice(p);
    const a = await pendingPasskey(p);
    expect((await approve(p, second.dev, second.bearer, a.requestId, a.credId)).status).toBe(201);
    const rm = await removeEntry(p.root, p.tip, p.first, second.dev);
    expect((await chainRoute.POST(req('/api/devices/chain', { body: { entry: rm }, headers: p.bearer }))).status).toBe(201);
    p.tip = rm;
    const left = await sql<{ n: string }>`select count(*)::text as n from passkeys where user_id = ${p.actor.user.id} and kind = 'dashboard'`.execute(getDb());
    expect(left.rows[0].n).toBe('0');
    expect(Number(await retiredAt(p.actor.user.id))).toBeGreaterThan(0);
    expect((await sessionPost(p.actor.apiKey, false)).status).toBe(401);
  });

  it('a refused approval marks nothing and keeps the key sessions (same transaction)', async () => {
    retireOn();
    const p = await personWithChain('ret-refused');
    const keyBrowser = cookieOf(await sessionPost(p.actor.apiKey, false))!;
    const a = await pendingPasskey(p);
    const bad = await approve(p, p.first, p.bearer, a.requestId, a.credId, { check: 'other' });
    expect(bad.status).toBe(403);
    expect(await retiredAt(p.actor.user.id)).toBeNull();
    expect(await validateSession(keyBrowser)).not.toBeNull();
    expect((await sessionPost(p.actor.apiKey, false)).status).toBe(200);
  });

  it('a second passkey keeps the first mark (set once)', async () => {
    const { p, pk, credId } = await retiredAccount('ret-once');
    const first = await retiredAt(p.actor.user.id);
    // The key-opened browser session is gone; the person works from a passkey session.
    p.browser = { cookie: `hap-session=${cookieOf((await signInWith(pk, credId, p.actor.user.id)).res)}` };
    const b = await pendingPasskey(p);
    expect((await approve(p, p.first, p.bearer, b.requestId, b.credId)).status).toBe(201);
    expect(await retiredAt(p.actor.user.id)).toBe(first);
  });

  it('a chain-less account and a suspended-or-unknown key are unchanged', async () => {
    retireOn();
    const plain = await newActor('ret-chainless');
    expect((await sessionPost(plain.apiKey, false)).status).toBe(200);
    expect((await resolveAuth(authReq({ 'x-api-key': plain.apiKey })))?.authMode).toBe('apikey');
    const unknown = await sessionPost('not-a-key', false);
    expect(unknown.status).toBe(401);
    expect(await unknown.json()).toEqual({ error: 'Invalid API key' });
  });

  it('an email-link session of a chain account may start and send a passkey request; nothing signs in until a device approves', async () => {
    retireOn();
    const p = await personWithChain('ret-emaillink');
    const mail = { cookie: `hap-session=${await createSession(p.actor.user.id, 'email-link')}` };
    const opt = await post(optionsRoute, '/api/passkeys/register/options', undefined, mail);
    expect(opt.status, JSON.stringify(await opt.clone().json())).toBe(201);
    const options = await opt.json();
    const pk = await newPasskey();
    const reg = registration(pk, 'unused', { origin: DASH, rpId: DASH_RP, challenge: options.publicKey.challenge });
    const cred = await post(credentialRoute, '/api/passkeys/register/credential', { request_id: options.request_id, registration: reg }, mail);
    expect(cred.status, JSON.stringify(await cred.clone().json())).toBe(200);
    expect((await signInWith(pk, reg.cred_id, p.actor.user.id)).res.status).toBe(401);
    const stored = await sql<{ n: string }>`select count(*)::text as n from passkeys where credential_id = ${reg.cred_id}`.execute(getDb());
    expect(stored.rows[0].n).toBe('0');
    expect(await retiredAt(p.actor.user.id)).toBeNull();
    // Approval is unchanged: the device approves, and only then the passkey signs in.
    expect((await approve(p, p.first, p.bearer, options.request_id, reg.cred_id)).status).toBe(201);
    expect((await signInWith(pk, reg.cred_id, p.actor.user.id)).res.status).toBe(200);
  });

  it('every other email-link write stays refused (generate-key is 410 now; enrolment of a passkey is the only new door)', async () => {
    retireOn();
    const p = await personWithChain('ret-emaillink-other');
    const mail = { cookie: `hap-session=${await createSession(p.actor.user.id, 'email-link')}` };
    const gk = await post(generateKeyRoute, '/api/auth/generate-key', undefined, mail);
    expect(gk.status).toBe(410);
    expect(await gk.json()).toEqual({ error: RETIRED_KEY_TEXT });
    // An account key and a device session still cannot start a passkey request.
    expect((await post(optionsRoute, '/api/passkeys/register/options', undefined, { 'x-api-key': p.actor.apiKey })).status).toBe(401);
    expect((await post(optionsRoute, '/api/passkeys/register/options', undefined, p.bearer)).status).toBe(401);
    // Team settings stay closed to an email-link session with the key retired (the e2e step17 spec runs with retire off).
    const team = await post(groupsRoute as unknown as { POST: Post }, '/api/groups', { name: 'From the email link' }, mail);
    expect(team.status).toBe(403);
    expect(await errCode(team)).toBe('EMAIL_LINK_READ_ONLY');
  });

  it('SUVEREN_API_KEY_RETIRE alone, without device keys, does nothing', async () => {
    retireOn();
    const { p } = await retiredAccount('ret-needs-dk');
    process.env.SUVEREN_DEVICE_KEYS = 'off';
    try {
      expect((await resolveAuth(authReq({ 'x-api-key': p.actor.apiKey })))?.authMode).toBe('apikey');
    } finally {
      process.env.SUVEREN_DEVICE_KEYS = 'on';
    }
  });
});

describe('API key retirement: switch off is unchanged', () => {
  it('approving a passkey marks nothing, ends nothing, and the key keeps working', async () => {
    retireOff();
    const p = await personWithChain('off-approve');
    const keyBrowser = cookieOf(await sessionPost(p.actor.apiKey, false))!;
    const a = await pendingPasskey(p);
    expect((await approve(p, p.first, p.bearer, a.requestId, a.credId)).status).toBe(201);
    expect(await retiredAt(p.actor.user.id)).toBeNull();
    expect(await validateSession(keyBrowser)).not.toBeNull();
    const s = await sessionPost(p.actor.apiKey, true);
    expect(s.status).toBe(200);
    expect((await s.json()).user.id).toBe(p.actor.user.id);
    expect((await resolveAuth(authReq({ 'x-api-key': p.actor.apiKey })))?.authMode).toBe('apikey');
  });

  it('even an account that carries the mark is not refused', async () => {
    retireOff();
    const p = await personWithChain('off-marked');
    await sql`update users set api_key_retired_at = 1 where id = ${p.actor.user.id}`.execute(getDb());
    expect((await sessionPost(p.actor.apiKey, false)).status).toBe(200);
    expect((await resolveAuth(authReq({ 'x-api-key': p.actor.apiKey })))?.authMode).toBe('apikey');
    const old = await createSession(p.actor.user.id, 'browser');
    await sql`update sessions set opened_by = null where token = ${old}`.execute(getDb());
    expect(await validateSession(old)).not.toBeNull();
  });

  it('an email-link session still cannot start a passkey request; generate-key is not 410', async () => {
    retireOff();
    const p = await personWithChain('off-emaillink');
    const mail = { cookie: `hap-session=${await createSession(p.actor.user.id, 'email-link')}` };
    const opt = await post(optionsRoute, '/api/passkeys/register/options', undefined, mail);
    expect(opt.status).toBe(401);
    expect(await errCode(opt)).toBe('BROWSER_SESSION_REQUIRED');
    const gk = await post(generateKeyRoute, '/api/auth/generate-key', undefined, mail);
    expect(gk.status).not.toBe(410);
  });
});

describe('API key retirement: session origin and config', () => {
  it('records how each session was opened', async () => {
    retireOff();
    const p = await personWithChain('origin');
    const origin = async (t: string) => (await sql<{ o: string | null }>`select opened_by as o from sessions where token = ${t}`.execute(getDb())).rows[0].o;
    expect(await origin(cookieOf(await sessionPost(p.actor.apiKey, false))!)).toBe('apikey');
    expect(await origin(cookieOf(await sessionPost(p.actor.apiKey, true))!)).toBe('apikey');
    expect(await origin(await createSession(p.actor.user.id, 'email-link'))).toBe('email-link');
    const a = await pendingPasskey(p);
    expect((await approve(p, p.first, p.bearer, a.requestId, a.credId)).status).toBe(201);
    const { res } = await signInWith(a.pk, a.credId, p.actor.user.id);
    expect(await origin(cookieOf(res)!)).toBe('passkey');
  });

  it('a bad SUVEREN_API_KEY_RETIRE value stops the server at start (production config)', () => {
    vi.stubEnv('NODE_ENV', 'production');
    vi.stubEnv('SP_PRIVATE_KEY', 'aa'.repeat(32));
    // This file's profile source is deliberately unusable (store-contract/env.ts), which the start check refuses.
    vi.stubEnv('SUVEREN_PROFILE_SOURCE', 'bundled');
    vi.stubEnv('SUVEREN_API_KEY_RETIRE', 'yes');
    _resetValidatedForTests();
    expect(() => validateConfig()).toThrow(/SUVEREN_API_KEY_RETIRE must be "on" or "off"/);
    vi.stubEnv('SUVEREN_API_KEY_RETIRE', 'on');
    _resetValidatedForTests();
    expect(() => validateConfig()).not.toThrow();
    _resetValidatedForTests();
  });

  it('SUVEREN_TEAM_CONFIG_SIGNED: only unset, empty, "on" and "off" start; anything else stops the server', () => {
    vi.stubEnv('NODE_ENV', 'production');
    vi.stubEnv('SP_PRIVATE_KEY', 'aa'.repeat(32));
    vi.stubEnv('SUVEREN_PROFILE_SOURCE', 'bundled');
    for (const bad of ['true', '1', 'yes', 'ON', 'Off', ' on']) {
      vi.stubEnv('SUVEREN_TEAM_CONFIG_SIGNED', bad);
      _resetValidatedForTests();
      expect(() => validateConfig(), bad).toThrow(/SUVEREN_TEAM_CONFIG_SIGNED must be "on" or "off"/);
    }
    for (const good of ['', 'on', 'off']) {
      vi.stubEnv('SUVEREN_TEAM_CONFIG_SIGNED', good);
      _resetValidatedForTests();
      expect(() => validateConfig(), good).not.toThrow();
    }
    vi.unstubAllEnvs();
    _resetValidatedForTests();
  });

  it('SUVEREN_TEAM_CONFIG_SIGNED on the hosted server (VERCEL_ENV set): a bad value only warns, the server starts', () => {
    vi.stubEnv('NODE_ENV', 'production');
    vi.stubEnv('SP_PRIVATE_KEY', 'aa'.repeat(32));
    vi.stubEnv('SUVEREN_PROFILE_SOURCE', 'bundled');
    vi.stubEnv('VERCEL_ENV', 'production');
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      vi.stubEnv('SUVEREN_TEAM_CONFIG_SIGNED', 'true');
      _resetValidatedForTests();
      expect(() => validateConfig()).not.toThrow();
      expect(warn.mock.calls.flat().join(' ')).toMatch(/SUVEREN_TEAM_CONFIG_SIGNED must be "on" or "off" \(got "true"\)/);
    } finally {
      warn.mockRestore();
    }
    // Without VERCEL_ENV the same value stops the server (the test above).
    vi.stubEnv('VERCEL_ENV', '');
    _resetValidatedForTests();
    expect(() => validateConfig()).toThrow(/SUVEREN_TEAM_CONFIG_SIGNED must be/);
    vi.unstubAllEnvs();
    _resetValidatedForTests();
  });
});

describe('API key retirement: backfill script', () => {
  it('dry-run counts and writes nothing; --apply marks accounts with a chain and a dashboard passkey and nobody else', async () => {
    retireOff();
    const withBoth = await personWithChain('bf-both');
    const keyBrowser = cookieOf(await sessionPost(withBoth.actor.apiKey, false))!;
    const a = await pendingPasskey(withBoth);
    expect((await approve(withBoth, withBoth.first, withBoth.bearer, a.requestId, a.credId)).status).toBe(201);
    const chainOnly = await personWithChain('bf-chain');
    const plain = await newActor('bf-plain');

    const dry = await backfillApiKeyRetire(false);
    expect(dry.eligible).toBeGreaterThanOrEqual(1);
    expect(dry.marked).toBe(0);
    expect(await retiredAt(withBoth.actor.user.id)).toBeNull();

    const done = await backfillApiKeyRetire(true);
    expect(done.marked).toBe(dry.eligible);
    expect(Number(await retiredAt(withBoth.actor.user.id))).toBeGreaterThan(0);
    expect(await retiredAt(chainOnly.actor.user.id)).toBeNull();
    expect(await retiredAt(plain.user.id)).toBeNull();
    expect(await validateSession(keyBrowser)).toBeNull();
    expect((await backfillApiKeyRetire(false)).eligible).toBe(0);
  });
});
