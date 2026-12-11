/**
 * An administrator's passkey, registered and used to sign in, in a real browser (Chrome and Microsoft Edge), with the
 * Chromium DevTools virtual authenticator (WebAuthn.addVirtualAuthenticator: CTAP2, internal transport, resident keys,
 * user verification). The CI job `passkey-windows` runs it on a Windows runner.
 *
 *   ES256   the dashboard's own creation options, unchanged: the authenticator picks the first algorithm offered.
 *   RS256   (what Windows Hello often makes) and EdDSA: the options the page receives are narrowed to that one
 *           algorithm, so the browser's authenticator makes such a key and the server stores and verifies it.
 *   RS256 added: an RSA key made here is registered with the server, then given to the virtual authenticator as a
 *           PKCS#8 key (WebAuthn.addCredential); the browser signs in with it.
 *
 * Each sign-in is then shown to be a passkey sign-in: the administrator adds a member (only a passkey-opened session
 * may). What this does NOT show: the Windows Hello dialog (PIN, face, fingerprint) and its TPM, a phone by QR code,
 * a real security key. The virtual authenticator stands in for all of them.
 *
 * Locally: a Postgres database of its own, then
 *   npm run build && npm run build:runtime
 *   SUVEREN_DB_URL=postgres://... PASSKEY_BROWSERS=chrome npx playwright test -c playwright.passkey.config.ts
 */
import { test, expect, type Page, type CDPSession } from '@playwright/test';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { suverenAs } from './env';
import { coseMap, registrationOf, type SigninKey } from '../src/__tests__/helpers/signin-passkeys';

const ES256 = -7;
const RS256 = -257;
const EDDSA = -8;

function newAdmin(tag: string): { id: string; apiKey: string } {
  const email = `${tag}-${randomBytes(4).toString('hex')}@check.example`;
  const out = suverenAs('create-admin', '--email', email).split(/\r?\n/);
  return {
    id: out.find((l) => l.startsWith('  User id:'))!.split(/\s+/).pop()!,
    apiKey: out.find((l) => l.startsWith('  API key:'))!.split(/\s+/).pop()!,
  };
}

async function virtualAuthenticator(page: Page): Promise<{ cdp: CDPSession; authenticatorId: string }> {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return { cdp, authenticatorId };
}

/** The first sign-in with the API key, on the login page, as a person does it. It leads to the administrator pages. */
async function keySignIn(page: Page, apiKey: string): Promise<void> {
  await page.goto('/login');
  await page.getByText('Sign in with an API key instead').click();
  await page.locator('#apiKey').fill(apiKey);
  await page.locator('form button[type="submit"]').click();
  await page.waitForURL('**/admin/users');
}

/** The COSE algorithm of a COSE_Key (base64url): the value of map key 3. A small reader; the server reads it in full. */
function coseAlg(b64u: string): number {
  const b = Buffer.from(b64u, 'base64url');
  let p = 1; // after the map head (at most 5 members: one byte)
  const int = (): number => {
    const major = b[p] >> 5;
    const info = b[p] & 31;
    let v: number;
    if (info < 24) { v = info; p += 1; } else if (info === 24) { v = b[p + 1]; p += 2; } else if (info === 25) { v = b.readUInt16BE(p + 1); p += 3; } else throw new Error('cbor');
    return major === 1 ? -1 - v : v;
  };
  const skip = (): void => {
    const major = b[p] >> 5;
    const n = int();
    if (major === 2 || major === 3) p += n;
  };
  for (let i = 0; i < (b[0] & 31); i++) {
    const k = int();
    if (k === 3) return int();
    skip();
  }
  throw new Error('no alg in the COSE key');
}

/** Only an administrator signed in with a passkey may add a member (lib/admin-passkey.ts). */
async function expectPasskeySession(page: Page): Promise<void> {
  await expect(page.getByRole('heading', { name: 'Users' })).toBeVisible();
  await expect(page.getByTestId('admin-passkey-signin')).toHaveCount(0);
  const status = await page.evaluate(async (email) => {
    const r = await fetch('/api/admin/members', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ name: 'New', email }) });
    return r.status;
  }, `member-${randomBytes(4).toString('hex')}@check.example`);
  expect(status).toBe(201);
}

/** Register a passkey on the administrator page, then sign in with it on the same page. Returns the algorithm made. */
async function registerAndSignIn(page: Page): Promise<number> {
  await expect(page.getByTestId('admin-passkey-register')).toBeVisible();
  const stored = page.waitForResponse((r) => r.url().endsWith('/api/admin/passkey/credential'));
  await page.getByTestId('admin-passkey-register').getByRole('button').click();
  const res = await stored;
  expect(res.status(), await res.text()).toBe(200);
  const alg = coseAlg(res.request().postDataJSON().registration.pub);
  await expect(page.getByTestId('admin-passkey-signin')).toBeVisible();
  const signedIn = page.waitForResponse((r) => r.url().endsWith('/api/passkeys/login'));
  await page.getByTestId('passkey-signin').getByRole('button').click();
  expect((await signedIn).status()).toBe(200);
  await page.waitForURL('**/admin/users');
  await expectPasskeySession(page);
  return alg;
}

/** Offer the browser exactly one algorithm (the server offers ES256, RS256, EdDSA in that order). */
async function offerOnly(page: Page, alg: number): Promise<void> {
  await page.route('**/api/admin/passkey/options', async (route) => {
    const res = await route.fetch();
    const json = await res.json();
    json.publicKey.pubKeyCredParams = [{ type: 'public-key', alg }];
    await route.fulfill({ response: res, json });
  });
}

test('the offer: ES256, RS256, EdDSA; the browser makes an ES256 passkey and signs in with it', async ({ page }) => {
  const admin = newAdmin('es256');
  await virtualAuthenticator(page);
  await keySignIn(page, admin.apiKey);
  const offered = page.waitForResponse((r) => r.url().endsWith('/api/admin/passkey/options'));
  const made = registerAndSignIn(page);
  expect((await (await offered).json()).publicKey.pubKeyCredParams.map((p: { alg: number }) => p.alg)).toEqual([ES256, RS256, EDDSA]);
  expect(await made).toBe(ES256);
});

test('RS256 (Windows Hello): the browser makes an RS256 passkey; the server stores it and signs in with it', async ({ page }) => {
  const admin = newAdmin('rs256');
  await virtualAuthenticator(page);
  await keySignIn(page, admin.apiKey);
  await offerOnly(page, RS256);
  expect(await registerAndSignIn(page)).toBe(RS256);
});

test('EdDSA: the browser makes an Ed25519 passkey; the server stores it and signs in with it', async ({ page }) => {
  const admin = newAdmin('eddsa');
  await virtualAuthenticator(page);
  await keySignIn(page, admin.apiKey);
  await offerOnly(page, EDDSA);
  expect(await registerAndSignIn(page)).toBe(EDDSA);
});

test('RS256 added to the authenticator as a PKCS#8 key (WebAuthn.addCredential) signs in', async ({ page }) => {
  const admin = newAdmin('rs256-added');
  const { cdp, authenticatorId } = await virtualAuthenticator(page);
  await keySignIn(page, admin.apiKey);
  await expect(page.getByTestId('admin-passkey-register')).toBeVisible();

  // The registration an RSA authenticator would send, made here with a key of our own and sent from the page.
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048, publicExponent: 65537 });
  const j = publicKey.export({ format: 'jwk' });
  const key = {
    alg: 'RS256', credId: randomBytes(32), privateKey,
    cose: coseMap([[1, 3], [3, RS256], [-1, Buffer.from(j.n!, 'base64url')], [-2, Buffer.from(j.e!, 'base64url')]]),
    sign: () => { throw new Error('the browser signs'); },
  } satisfies SigninKey;
  const answer = await page.evaluate(async () => {
    const o = await fetch('/api/admin/passkey/options', { method: 'POST' });
    return { status: o.status, body: await o.json() };
  });
  expect(answer.status).toBe(201);
  const opts = answer.body;
  const registration = registrationOf(key, { origin: new URL(page.url()).origin, rpId: opts.publicKey.rp.id, challenge: opts.publicKey.challenge });
  const stored = await page.evaluate(async (body) => {
    const r = await fetch('/api/admin/passkey/credential', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    return { status: r.status, text: await r.text() };
  }, { request_id: opts.request_id, registration });
  expect(stored.status, stored.text).toBe(200);

  await cdp.send('WebAuthn.addCredential', {
    authenticatorId,
    credential: {
      credentialId: key.credId.toString('base64'),
      isResidentCredential: true,
      rpId: opts.publicKey.rp.id,
      privateKey: (privateKey.export({ type: 'pkcs8', format: 'der' }) as Buffer).toString('base64'),
      userHandle: Buffer.from(opts.publicKey.user.id, 'base64url').toString('base64'),
      signCount: 0,
    },
  });
  await page.reload();
  await expect(page.getByTestId('admin-passkey-signin')).toBeVisible();
  const signedIn = page.waitForResponse((r) => r.url().endsWith('/api/passkeys/login'));
  await page.getByTestId('passkey-signin').getByRole('button').click();
  const res = await signedIn;
  // Only the status: the page moves on to the administrator pages at once, and the body may be gone by then.
  expect(res.status()).toBe(200);
  expect(res.request().postDataJSON().cred_id).toBe(key.credId.toString('base64url'));
  await page.waitForURL('**/admin/users');
  await expectPasskeySession(page);
});
