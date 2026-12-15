/**
 * Passkey algorithms (lib/device-keys/passkey-keys.ts). A dashboard or administrator sign-in passkey may be ES256,
 * RS256 (what Windows Hello often makes) or EdDSA; a device's check key (the phone's passkey) stays ES256 only,
 * because it signs protocol objects that hap-core `verifyCheck` reads as ES256.
 *
 * Real keys (Node crypto), real route handlers, real Postgres (a throwaway database), the real `suveren-as` command;
 * nothing mocked.
 */
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { constants, createHash, generateKeyPairSync, sign } from 'node:crypto';
import { createThrowawayDb, dropThrowawayDb, queryDb } from './helpers/throwaway-db';
import { ALGS, assertionOf, coseMap, newSigninKey, registrationOf, type Alg, type SigninKey } from './helpers/signin-passkeys';
import {
  CHECK_KEY_ALGS, EDDSA, ES256, RS256, SIGN_IN_ALGS, CoseKeyError, coseToKey, signInPubKeyCredParams, verifySignInAssertion,
} from '../lib/device-keys/passkey-keys';
import { parseRegistration } from '../lib/device-keys/passkey-registration';
import { DeviceRouteError } from '../lib/device-keys/errors';

const DASH = 'https://as.acme.example';
const DASH_RP = 'as.acme.example';
const ALG_ID: Record<Alg, number> = { ES256: -7, RS256: -257, EdDSA: -8 };
const sha = (b: Uint8Array | string) => createHash('sha256').update(b).digest();
const b64u = (b: Uint8Array) => Buffer.from(b).toString('base64url');
const raw = (s: string | undefined) => Buffer.from(s!, 'base64url');

// ─── keys and signatures, without a server ─────────────────────────────────────────

describe('passkey keys: what is offered and what is read', () => {
  it('a sign-in passkey is offered ES256, then RS256, then EdDSA; a check key is ES256 only', () => {
    expect(signInPubKeyCredParams()).toEqual([
      { type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }, { type: 'public-key', alg: -8 },
    ]);
    expect(SIGN_IN_ALGS).toEqual([ES256, RS256, EDDSA]);
    expect(CHECK_KEY_ALGS).toEqual([ES256]);
  });

  for (const alg of ALGS) {
    it(`${alg}: the COSE key is read, and only where ${alg} is allowed`, () => {
      const k = newSigninKey(alg);
      expect(coseToKey(k.cose, SIGN_IN_ALGS).alg).toBe(ALG_ID[alg]);
      if (alg === 'ES256') expect(coseToKey(k.cose, CHECK_KEY_ALGS).point).toHaveLength(65);
      else expect(() => coseToKey(k.cose, CHECK_KEY_ALGS)).toThrow(CoseKeyError);
    });
  }

  it('malformed keys are refused', () => {
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ format: 'jwk' });
    const ec = generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ format: 'jwk' });
    const ed = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' });
    const small = generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey.export({ format: 'jwk' });
    const yOff = Buffer.from(raw(ec.y)); yOff[31] ^= 1;
    const cases: Array<[string, Buffer]> = [
      ['RSA 1024-bit modulus', coseMap([[1, 3], [3, -257], [-1, raw(small.n)], [-2, raw(small.e)]])],
      ['RSA even exponent', coseMap([[1, 3], [3, -257], [-1, raw(rsa.n)], [-2, Buffer.from([1, 0, 0])]])],
      ['RSA exponent 1', coseMap([[1, 3], [3, -257], [-1, raw(rsa.n)], [-2, Buffer.from([1])]])],
      ['RSA modulus with a leading zero byte', coseMap([[1, 3], [3, -257], [-1, Buffer.concat([Buffer.from([0]), raw(rsa.n)])], [-2, raw(rsa.e)]])],
      ['RSA with an extra member', coseMap([[1, 3], [3, -257], [-1, raw(rsa.n)], [-2, raw(rsa.e)], [-3, Buffer.from([1])]])],
      ['RSA key named EC2', coseMap([[1, 2], [3, -257], [-1, raw(rsa.n)], [-2, raw(rsa.e)]])],
      ['PS256 (RSA-PSS), not offered', coseMap([[1, 3], [3, -37], [-1, raw(rsa.n)], [-2, raw(rsa.e)]])],
      ['ES384, not offered', coseMap([[1, 2], [3, -35], [-1, 2], [-2, Buffer.alloc(48, 1)], [-3, Buffer.alloc(48, 1)]])],
      ['EC2 point not on the curve', coseMap([[1, 2], [3, -7], [-1, 1], [-2, raw(ec.x)], [-3, yOff]])],
      ['EC2 named P-384', coseMap([[1, 2], [3, -7], [-1, 2], [-2, raw(ec.x)], [-3, raw(ec.y)]])],
      ['EC2 key named ES256 but RSA type', coseMap([[1, 3], [3, -7], [-1, 1], [-2, raw(ec.x)], [-3, raw(ec.y)]])],
      ['Ed448 named EdDSA', coseMap([[1, 1], [3, -8], [-1, 7], [-2, Buffer.alloc(57, 1)]])],
      ['Ed25519 key of 31 bytes', coseMap([[1, 1], [3, -8], [-1, 6], [-2, raw(ed.x).subarray(1)]])],
      ['no algorithm', coseMap([[1, 1], [-1, 6], [-2, raw(ed.x)]])],
      ['bytes after the key', Buffer.concat([coseMap([[1, 1], [3, -8], [-1, 6], [-2, raw(ed.x)]]), Buffer.from([0])])],
      ['not CBOR', Buffer.from([0xff, 0x00])],
    ];
    for (const [name, cose] of cases) expect(() => coseToKey(cose, SIGN_IN_ALGS), name).toThrow(CoseKeyError);
  });
});

describe('a sign-in assertion of every algorithm', () => {
  const challenge = sha('one sign-in');
  const verifyAs = (k: SigninKey, a: ReturnType<typeof assertionOf>, o: { challenge?: Buffer; rpId?: string } = {}) => verifySignInAssertion({
    cose: k.cose, rpId: o.rpId ?? DASH_RP, challenge: o.challenge ?? challenge,
    authenticatorData: raw(a.authenticator_data), clientDataJSON: raw(a.client_data_json), signature: raw(a.signature),
  });

  for (const alg of ALGS) {
    it(`${alg}: verifies; another key, challenge, relying party, flags or type does not`, () => {
      const k = newSigninKey(alg);
      const other = newSigninKey(alg);
      const ok = assertionOf(k, b64u(challenge), { rpId: DASH_RP, origin: DASH });
      expect(verifyAs(k, ok)).toBe(true);
      expect(verifyAs(k, assertionOf(k, b64u(challenge), { rpId: DASH_RP, origin: DASH, signWith: other })), 'signed by another key').toBe(false);
      expect(verifyAs(other, ok), 'verified against another key').toBe(false);
      expect(verifyAs(k, ok, { challenge: sha('another') }), 'another challenge').toBe(false);
      expect(verifyAs(k, ok, { rpId: 'evil.example' }), 'another relying party').toBe(false);
      expect(verifyAs(k, assertionOf(k, b64u(challenge), { rpId: DASH_RP, origin: DASH, flags: 0x01 })), 'no user verification').toBe(false);
      expect(verifyAs(k, assertionOf(k, b64u(challenge), { rpId: DASH_RP, origin: DASH, flags: 0x04 })), 'no user presence').toBe(false);
      expect(verifyAs(k, assertionOf(k, b64u(challenge), { rpId: DASH_RP, origin: DASH, type: 'webauthn.create' })), 'webauthn.create').toBe(false);
      const flipped = raw(ok.signature); flipped[flipped.length - 1] ^= 1;
      expect(verifyAs(k, { ...ok, signature: b64u(flipped) }), 'a changed signature').toBe(false);
    });
  }

  it('RS256: an RSA-PSS signature is not RSASSA-PKCS1-v1_5 and is refused', () => {
    const k = newSigninKey('RS256');
    const a = assertionOf(k, b64u(challenge), { rpId: DASH_RP, origin: DASH });
    const data = Buffer.concat([raw(a.authenticator_data), sha(raw(a.client_data_json))]);
    const pss = sign('sha256', data, { key: k.privateKey, padding: constants.RSA_PKCS1_PSS_PADDING });
    expect(verifyAs(k, { ...a, signature: b64u(pss) })).toBe(false);
  });

  it('ES256: a raw r || s signature (not DER) is refused', () => {
    const k = newSigninKey('ES256');
    const a = assertionOf(k, b64u(challenge), { rpId: DASH_RP, origin: DASH });
    const data = Buffer.concat([raw(a.authenticator_data), sha(raw(a.client_data_json))]);
    const p1363 = sign('sha256', data, { key: k.privateKey, dsaEncoding: 'ieee-p1363' });
    expect(verifyAs(k, { ...a, signature: b64u(p1363) })).toBe(false);
  });

  it('a key of one algorithm with a signature of another is refused', () => {
    const rsa = newSigninKey('RS256');
    const ec = newSigninKey('ES256');
    const a = assertionOf(rsa, b64u(challenge), { rpId: DASH_RP, origin: DASH, signWith: ec });
    expect(verifyAs(rsa, a)).toBe(false);
  });
});

describe('a phone\'s passkey (a device check key) stays ES256', () => {
  const APP = { origin: 'https://approve.acme.example', rpId: 'approve.acme.example' };
  for (const alg of ['RS256', 'EdDSA'] as Alg[]) {
    it(`${alg}: refused as a phone's registration; accepted as a sign-in passkey`, () => {
      const k = newSigninKey(alg);
      const reg = registrationOf(k, { ...APP, challenge: 'x' });
      let err: unknown;
      try { parseRegistration(reg, APP); } catch (e) { err = e; }
      expect(err).toBeInstanceOf(DeviceRouteError);
      expect((err as DeviceRouteError).code).toBe('PASSKEY_INVALID');
      expect((err as DeviceRouteError).message).toContain('the key is not an ES256 P-256 key');
      const parsed = parseRegistration(reg, APP, SIGN_IN_ALGS);
      expect(parsed.alg).toBe(ALG_ID[alg]);
      expect(parsed.point).toBeNull();
    });
  }
  it('the key in the authenticator data and the named pub must be the same key, of the same algorithm', () => {
    const k = newSigninKey('RS256');
    const other = newSigninKey('RS256');
    const ec = newSigninKey('ES256');
    for (const pub of [b64u(other.cose), b64u(ec.cose)]) {
      let err: unknown;
      try { parseRegistration(registrationOf(k, { ...APP, challenge: 'x', pub }), APP, SIGN_IN_ALGS); } catch (e) { err = e; }
      expect((err as DeviceRouteError).code).toBe('PASSKEY_INVALID');
    }
  });
});

// ─── the administrator bootstrap, through the routes ───────────────────────────────

const saved = { ...process.env };
function restoreEnv() {
  for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k];
  Object.assign(process.env, saved);
}
function capture() {
  const out: string[] = [];
  const err: string[] = [];
  return { io: { out: (l: string) => out.push(l), err: (l: string) => err.push(l) }, out, err };
}
function req(method: string, path: string, auth: { cookie?: string; apiKey?: string; headers?: Record<string, string> } = {}, body?: unknown) {
  const headers: Record<string, string> = { 'content-type': 'application/json', ...(auth.headers ?? {}) };
  if (auth.cookie) headers.cookie = `hap-session=${auth.cookie}`;
  if (auth.apiKey) headers['x-api-key'] = auth.apiKey;
  return new NextRequest(`http://localhost${path}`, { method, headers, body: method === 'GET' ? undefined : JSON.stringify(body ?? {}) });
}
const fakeIp = () => `10.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}`;
const codeOf = async (res: Response) => {
  const b = await res.clone().json();
  return b.code ?? b.errors?.[0]?.code;
};

describe('self-hosted: an administrator\'s first passkey of every algorithm, then sign-in', () => {
  let url: string;
  let m: Awaited<ReturnType<typeof load>>;

  async function load() {
    return {
      cli: await import('../selfhost/cli'),
      db: await import('../lib/db'),
      gate: await import('../lib/admin-passkey'),
      dash: await import('../lib/device-keys/dashboard-passkeys'),
      sessionRoute: await import('../app/api/auth/session/route'),
      optionsRoute: await import('../app/api/admin/passkey/options/route'),
      credentialRoute: await import('../app/api/admin/passkey/credential/route'),
      loginOptionsRoute: await import('../app/api/passkeys/login/options/route'),
      loginRoute: await import('../app/api/passkeys/login/route'),
      membersRoute: await import('../app/api/admin/members/route'),
    };
  }

  beforeAll(async () => {
    url = await createThrowawayDb('pkalg');
    vi.resetModules();
    await (await import('../lib/db')).closeDb();
    restoreEnv();
    Object.assign(process.env, {
      SUVEREN_DB_URL: url, SUVEREN_DEVICE_KEYS: 'on', SUVEREN_DASHBOARD_ORIGIN: DASH, SUVEREN_APP_ORIGIN: 'https://approve.acme.example',
      EMAIL_TRANSPORT: 'none', SUVEREN_EDITION: 'self-hosted', SUVEREN_ISSUER_NAME: 'Acme GmbH',
    });
    delete process.env.ADMIN_USER_IDS;
    m = await load();
    expect(await m.cli.runCli(['migrate'], capture().io)).toBe(0);
  }, 60_000);
  afterAll(async () => {
    await m.db.closeDb();
    restoreEnv();
    await dropThrowawayDb(url);
  });

  async function newAdmin(email: string) {
    const c = capture();
    expect(await m.cli.runCli(['create-admin', '--email', email], c.io), c.err.join('\n')).toBe(0);
    return {
      id: c.out.find((l) => l.startsWith('  User id:'))!.split(/\s+/).pop()!,
      apiKey: c.out.find((l) => l.startsWith('  API key:'))!.split(/\s+/).pop()!,
    };
  }
  async function keySignIn(apiKey: string) {
    const res = await m.sessionRoute.POST(req('POST', '/api/auth/session', { apiKey }));
    expect(res.status).toBe(200);
    return res.headers.get('set-cookie')!.match(/hap-session=([^;]+)/)![1];
  }
  async function options(cookie: string) {
    const o = await m.optionsRoute.POST(req('POST', '/api/admin/passkey/options', { cookie }));
    expect(o.status).toBe(201);
    return o.json();
  }
  async function signIn(k: SigninKey, userId: string, o: { signWith?: SigninKey } = {}) {
    const lo = await m.loginOptionsRoute.POST(req('POST', '/api/passkeys/login/options', { headers: { 'x-forwarded-for': fakeIp() } }));
    const { challenge } = await lo.json();
    const res = await m.loginRoute.POST(req('POST', '/api/passkeys/login', {}, {
      challenge, cred_id: b64u(k.credId), ...assertionOf(k, challenge, { rpId: DASH_RP, origin: DASH, signWith: o.signWith }),
      user_handle: m.dash.userHandleOf(userId),
    }));
    return { res, cookie: res.status === 200 ? res.headers.get('set-cookie')!.match(/hap-session=([^;]+)/)![1] : '' };
  }

  for (const alg of ALGS) {
    it(`${alg}: the key-opened session registers it, it signs in, and that session acts as administrator`, async () => {
      const admin = await newAdmin(`${alg.toLowerCase()}@acme.example`);
      const cookie = await keySignIn(admin.apiKey);
      const opts = await options(cookie);
      expect(opts.publicKey.pubKeyCredParams).toEqual([
        { type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }, { type: 'public-key', alg: -8 },
      ]);
      const k = newSigninKey(alg);
      const res = await m.credentialRoute.POST(req('POST', '/api/admin/passkey/credential', { cookie }, {
        request_id: opts.request_id, registration: registrationOf(k, { origin: DASH, rpId: DASH_RP, challenge: opts.publicKey.challenge }),
      }));
      expect(res.status, JSON.stringify(await res.clone().json())).toBe(200);
      expect(await queryDb(url, `select kind, public_key from passkeys where user_id = $1`, [admin.id])).toEqual([{ kind: 'admin', public_key: b64u(k.cose) }]);

      // A signature by another key of the same algorithm does not sign in.
      const wrong = await signIn(k, admin.id, { signWith: newSigninKey(alg) });
      expect([wrong.res.status, await codeOf(wrong.res)]).toEqual([401, 'PASSKEY_SIGNIN_REFUSED']);

      const login = await signIn(k, admin.id);
      expect(login.res.status, JSON.stringify(await login.res.clone().json())).toBe(200);
      expect(await queryDb(url, `select kind, opened_by from sessions where token = $1`, [login.cookie])).toEqual([{ kind: 'browser', opened_by: 'passkey' }]);
      expect(await m.gate.adminGate(admin.id, 'passkey')).toBe('ok');
      const add = await m.membersRoute.POST(req('POST', '/api/admin/members', { cookie: login.cookie }, { name: 'N', email: `n-${alg.toLowerCase()}@acme.example` }));
      expect(add.status, JSON.stringify(await add.clone().json())).toBe(201);
    });
  }

  it('refused registrations: a key outside the offer, a weak RSA key, a pub that is not the key in the authenticator data', async () => {
    const admin = await newAdmin('refused@acme.example');
    const cookie = await keySignIn(admin.apiKey);
    const rsa1024 = generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey.export({ format: 'jwk' });
    const ps256 = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ format: 'jwk' });
    const base = newSigninKey('RS256');
    const cases: Array<[string, (challenge: string) => ReturnType<typeof registrationOf>]> = [
      ['RSA 1024', (challenge) => {
        const cose = coseMap([[1, 3], [3, -257], [-1, raw(rsa1024.n)], [-2, raw(rsa1024.e)]]);
        return registrationOf(base, { origin: DASH, rpId: DASH_RP, challenge, coseInData: cose, pub: b64u(cose) });
      }],
      ['PS256', (challenge) => {
        const cose = coseMap([[1, 3], [3, -37], [-1, raw(ps256.n)], [-2, raw(ps256.e)]]);
        return registrationOf(base, { origin: DASH, rpId: DASH_RP, challenge, coseInData: cose, pub: b64u(cose) });
      }],
      ['pub of another RS256 key', (challenge) => registrationOf(base, { origin: DASH, rpId: DASH_RP, challenge, pub: b64u(newSigninKey('RS256').cose) })],
      ['pub of an ES256 key', (challenge) => registrationOf(base, { origin: DASH, rpId: DASH_RP, challenge, pub: b64u(newSigninKey('ES256').cose) })],
      ['no user verification', (challenge) => registrationOf(base, { origin: DASH, rpId: DASH_RP, challenge, flags: 0x41 })],
    ];
    for (const [name, make] of cases) {
      const opts = await options(cookie);
      const res = await m.credentialRoute.POST(req('POST', '/api/admin/passkey/credential', { cookie }, { request_id: opts.request_id, registration: make(opts.publicKey.challenge) }));
      expect([name, res.status, await codeOf(res)]).toEqual([name, 400, 'PASSKEY_INVALID']);
    }
    expect(await queryDb(url, `select count(*)::int n from passkeys where user_id = $1`, [admin.id])).toEqual([{ n: 0 }]);
  });
});
