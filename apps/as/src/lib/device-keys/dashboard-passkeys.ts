/**
 * Dashboard sign-in by passkey. Only with SUVEREN_DEVICE_KEYS=on
 * (the routes answer 404 otherwise).
 *
 * The dashboard's passkey is a credential of the dashboard's own address (`SUVEREN_DASHBOARD_ORIGIN`), separate
 * from the phone app's (`SUVEREN_APP_ORIGIN`), so a script flaw on one address does not reach the other.
 *
 * Registration needs a granting device. Three steps:
 *   1. `startRegistration`: a `browser` dashboard session (never an email-link session, an account key or a
 *      device session) of an account WITH a device chain asks for a request. The AS stores a request id and a
 *      random challenge (10 minutes) and answers the WebAuthn creation options.
 *   2. `submitCredential`: the same browser session sends what the browser made. It is verified like the
 *      phone's registration (passkey-registration.ts `parseRegistration`, against the dashboard address: type,
 *      origin, not cross-origin, relying party, UP+UV+AT, credential id and key) and its challenge must be
 *      the stored one. The key may be ES256, RS256 (what Windows Hello often makes) or EdDSA (passkey-keys.ts
 *      `SIGN_IN_ALGS`): this passkey only signs in, it never signs a protocol object. It is kept on the request. Nothing can sign in with it yet.
 *   3. `approveRegistration`: a granting device of the same account (a computer with its Touch ID or Windows
 *      Hello check, or a phone with its passkey) signs `suveren-passkey-register` naming the request
 *      id, the credential id, the relying party and its chain head, with its check over exactly that object.
 *      The unlock password is never accepted. Only then is the passkey stored (`passkeys`, kind 'dashboard').
 *
 * Sign-in (`loginOptions`, `login`): a single-use challenge (2 minutes); the assertion is verified by passkey-keys.ts
 * `verifySignInAssertion` (relying party, UP+UV, `webauthn.get`, challenge, an ES256, RS256 or EdDSA signature), and
 * the origin is checked here. The passkey signs in only while the device that approved it is active in the
 * account's verified chain: a `reset` (new devices) or removing that device ends it. The answer is an
 * ordinary `browser` dashboard session (24 hours, `opened_by` 'passkey'). Sign-in also accepts an administrator's own
 * passkey (kind 'admin', lib/admin-passkey.ts): no device approved it, so it signs in only while the account is an
 * administrator.
 *
 * The device side: a device lists the waiting requests (`pendingRegistrations`, GET /api/passkeys/register/pending)
 * and shows each with the short code the dashboard shows (`registrationCode`); the person compares the code and
 * approves with the device's check. "Sign in with another device" beyond what the browser offers: none in v1.
 * `sign_count` is stored and not checked: synced passkeys report 0.
 */
import { createHash, randomBytes } from 'node:crypto';
import { sql } from 'kysely';
import {
  b64uDecode, b64uEncode, checkKeyAt, checkKeysEqual, checkNamedHead, isActive, objectHash, signedBytes,
  validateCheckProof, verifyCheck, verifyEd25519, type CheckKey,
} from '@humanagencyp/hap-core/device-keys';
import { SIGN_IN_ALGS, signInPubKeyCredParams, verifySignInAssertion } from './passkey-keys';
import { getDb } from '../db';
import { getUserById } from '../users';
import { verifiedStateOf } from './chain-store';
import { parseAppOrigin, type AppAddress } from './app-origin';
import { parseRegistration } from './passkey-registration';
import { refuse } from './errors';
import { apiKeyRetireEnabled } from './flag';
import { isServerAdmin } from '../server-admins';

export const PASSKEY_REGISTER_TYP = 'suveren-passkey-register';
export const REGISTRATION_TTL = 10 * 60;
export const LOGIN_CHALLENGE_TTL = 2 * 60;
export const REGISTER_MAX_SKEW = 300;
/** Open registration requests per account, and dashboard passkeys per account. */
export const MAX_OPEN_REGISTRATIONS = 5;
export const MAX_DASHBOARD_PASSKEYS = 10;

const REGISTER_MEMBERS = ['chain_head', 'chain_seq', 'cred_id', 'issued_at', 'key_id', 'request_id', 'root_did', 'rp_id', 'typ', 'v'];

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

/** The dashboard's own address, from `SUVEREN_DASHBOARD_ORIGIN` (same rules as the app address), or null. */
export function dashboardAddress(): AppAddress | null {
  return parseAppOrigin(process.env.SUVEREN_DASHBOARD_ORIGIN);
}

export function requireDashboardAddress(): AppAddress {
  const a = dashboardAddress();
  if (!a) refuse(503, 'DASHBOARD_ORIGIN_NOT_CONFIGURED', 'this Authority Server was not told the dashboard address, so it offers no dashboard passkey');
  // Two passkeys on two addresses. The same origin for both would make them one.
  const app = parseAppOrigin(process.env.SUVEREN_APP_ORIGIN);
  if (app && app.origin === a.origin) refuse(503, 'DASHBOARD_ORIGIN_NOT_CONFIGURED', 'the dashboard address must differ from the phone app address');
  return a;
}

const b64uRandom = (n: number) => b64uEncode(new Uint8Array(randomBytes(n)));

/** The WebAuthn user handle of an account: opaque, a hash of the account id, never the email. */
export function userHandleOf(userId: string): string {
  return b64uEncode(new Uint8Array(createHash('sha256').update(`suveren-dashboard-user\0${userId}`).digest()));
}

/**
 * The short code the dashboard shows beside a waiting passkey request, and every device shows on its approval
 * screen, so the person sees they approve the passkey they just made (6 digits from the request id; not a secret,
 * the request id already names the request).
 */
export function registrationCode(requestId: string): string {
  const n = createHash('sha256').update(`suveren-passkey-code\0${requestId}`).digest().readUInt32BE(0) % 1_000_000;
  return String(n).padStart(6, '0');
}

// ─── registration ────────────────────────────────────────────────────────────────

export interface CreationOptions {
  request_id: string;
  expires_at: number;
  publicKey: {
    challenge: string;
    rp: { id: string; name: string };
    user: { id: string; name: string; displayName: string };
    pubKeyCredParams: Array<{ type: 'public-key'; alg: number }>;
    authenticatorSelection: { residentKey: 'required'; userVerification: 'required' };
    attestation: 'none';
    timeout: number;
    excludeCredentials: Array<{ type: 'public-key'; id: string }>;
  };
}

/** Step 1. `userId` comes from a `browser` session (the route checks that). */
export async function startRegistration(userId: string): Promise<CreationOptions> {
  const address = requireDashboardAddress();
  const user = await getUserById(userId);
  if (!user) refuse(401, 'BROWSER_SESSION_REQUIRED', 'sign in to the dashboard');
  if (!(await verifiedStateOf(userId))) refuse(409, 'NO_DEVICE_CHAIN', 'a dashboard passkey is approved by one of your devices; set up a device first');
  const now = nowSec();
  const { rows: open } = await sql<{ n: string }>`
    select count(*)::text as n from passkey_registrations where user_id = ${userId} and approved_at is null and expires_at > ${now}
  `.execute(getDb());
  if (Number(open[0]?.n ?? 0) >= MAX_OPEN_REGISTRATIONS) refuse(429, 'TOO_MANY_REQUESTS', `at most ${MAX_OPEN_REGISTRATIONS} passkey requests can wait at once; finish or let one expire`);
  const requestId = b64uRandom(16);
  const challenge = b64uRandom(32);
  await sql`
    insert into passkey_registrations (request_id, user_id, challenge, created_at, expires_at)
    values (${requestId}, ${userId}, ${challenge}, ${now}, ${now + REGISTRATION_TTL})
  `.execute(getDb());
  // Housekeeping: requests that ended a day ago.
  await sql`delete from passkey_registrations where approved_at is null and expires_at < ${now - 86400}`.execute(getDb());
  const { rows: existing } = await sql<{ credential_id: string }>`
    select credential_id from passkeys where user_id = ${userId} and kind = 'dashboard'
  `.execute(getDb());
  return {
    request_id: requestId,
    expires_at: now + REGISTRATION_TTL,
    publicKey: {
      challenge,
      rp: { id: address.rpId, name: 'Suveren' },
      // The user handle is opaque: a hash of the account id, never the email.
      user: { id: userHandleOf(userId), name: user.email, displayName: user.name },
      // ES256 first; RS256 for Windows Hello; EdDSA. A sign-in passkey only (passkey-keys.ts).
      pubKeyCredParams: signInPubKeyCredParams(),
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
      attestation: 'none',
      timeout: REGISTRATION_TTL * 1000,
      excludeCredentials: existing.map((r) => ({ type: 'public-key' as const, id: r.credential_id })),
    },
  };
}

interface RegistrationRow {
  request_id: string; user_id: string; challenge: string; cred_id: string | null; public_key: string | null;
  sign_count: string | number; created_at: number; expires_at: number; credential_at: number | null; approved_at: number | null;
}

async function openRequest(requestId: unknown, userId: string): Promise<RegistrationRow> {
  if (typeof requestId !== 'string' || !/^[A-Za-z0-9_-]{22}$/.test(requestId)) refuse(400, 'MALFORMED', 'request_id must be 16 bytes, base64url');
  const { rows } = await sql<RegistrationRow>`select * from passkey_registrations where request_id = ${requestId}`.execute(getDb());
  const row = rows[0];
  // Another account's request reads as no request at all.
  if (!row || row.user_id !== userId) refuse(404, 'NOT_FOUND', 'no such passkey request');
  if (row.approved_at !== null) refuse(409, 'PASSKEY_REQUEST_USED', 'this passkey request was approved already');
  if (row.expires_at <= nowSec()) refuse(410, 'PASSKEY_REQUEST_EXPIRED', 'this passkey request expired; start again');
  return row;
}

/** Step 2. The browser's registration for request `requestId`. Returns what the device approves (for the QR). */
export async function submitCredential(userId: string, requestId: unknown, registration: unknown): Promise<{ request_id: string; cred_id: string; rp_id: string; expires_at: number; code: string }> {
  const address = requireDashboardAddress();
  const row = await openRequest(requestId, userId);
  if (row.cred_id !== null) refuse(409, 'PASSKEY_REQUEST_USED', 'this request already holds a passkey; start again for another');
  const parsed = parseRegistration(registration, address, SIGN_IN_ALGS);
  if (parsed.challenge !== row.challenge) refuse(400, 'PASSKEY_INVALID', 'passkey registration refused: the passkey was not made for this request');
  const { rows: taken } = await sql<{ n: string }>`
    select count(*)::text as n from passkeys where user_id = ${userId} and credential_id = ${parsed.reg.cred_id}
  `.execute(getDb());
  if (Number(taken[0]?.n ?? 0) > 0) refuse(409, 'PASSKEY_TAKEN', 'this passkey is registered already');
  const { rows } = await sql<{ request_id: string }>`
    update passkey_registrations set cred_id = ${parsed.reg.cred_id}, public_key = ${parsed.reg.pub}, sign_count = ${parsed.signCount}, credential_at = ${nowSec()}
    where request_id = ${row.request_id} and cred_id is null returning request_id
  `.execute(getDb());
  if (!rows[0]) refuse(409, 'PASSKEY_REQUEST_USED', 'this request already holds a passkey; start again for another');
  return { request_id: row.request_id, cred_id: parsed.reg.cred_id, rp_id: address.rpId, expires_at: row.expires_at, code: registrationCode(row.request_id) };
}

export interface PendingRegistration {
  request_id: string; cred_id: string; rp_id: string; code: string;
  /** When the dashboard asked (epoch seconds), when the browser made the passkey, and when the request runs out. */
  created_at: number; credential_at: number; expires_at: number;
  /** The account the passkey is for, as the AS knows it (a device of this account only ever sees its own). */
  account: { email: string; name: string };
}

/**
 * For a device of the account (gateway or phone session): the passkey requests that wait for a granting device's
 * approval, i.e. the browser has made the passkey (step 2 done), nothing approved yet, not expired. Newest first.
 */
export async function pendingRegistrations(userId: string): Promise<PendingRegistration[]> {
  const address = requireDashboardAddress();
  const user = await getUserById(userId);
  if (!user) return [];
  const now = nowSec();
  const { rows } = await sql<RegistrationRow>`
    select * from passkey_registrations
    where user_id = ${userId} and approved_at is null and cred_id is not null and expires_at > ${now}
    order by credential_at desc limit ${MAX_OPEN_REGISTRATIONS}
  `.execute(getDb());
  return rows.map((r) => ({
    request_id: r.request_id, cred_id: r.cred_id!, rp_id: address.rpId, code: registrationCode(r.request_id),
    created_at: Number(r.created_at), credential_at: Number(r.credential_at ?? r.created_at), expires_at: Number(r.expires_at),
    account: { email: user.email, name: user.name },
  }));
}

export interface PasskeyRegister {
  typ: typeof PASSKEY_REGISTER_TYP; v: 1;
  root_did: string; key_id: string; chain_seq: number; chain_head: string;
  request_id: string; cred_id: string; rp_id: string; issued_at: number;
}

/** Shape only (exact members, types). */
export function validatePasskeyRegister(o: unknown): PasskeyRegister {
  if (typeof o !== 'object' || o === null || Array.isArray(o)) refuse(400, 'MALFORMED', 'register must be an object');
  const keys = Object.keys(o).sort();
  if (keys.length !== REGISTER_MEMBERS.length || keys.some((k, i) => k !== REGISTER_MEMBERS[i])) refuse(400, 'MALFORMED', 'register: members must be exactly ' + REGISTER_MEMBERS.join(', '));
  const r = o as Record<string, unknown>;
  if (r.typ !== PASSKEY_REGISTER_TYP || r.v !== 1) refuse(400, 'MALFORMED', 'register: typ or v');
  for (const k of ['root_did', 'key_id', 'chain_head', 'request_id', 'cred_id', 'rp_id']) if (typeof r[k] !== 'string' || (r[k] as string).length === 0) refuse(400, 'MALFORMED', `register: ${k} must be a string`);
  for (const k of ['chain_seq', 'issued_at']) if (typeof r[k] !== 'number' || !Number.isSafeInteger(r[k]) || (r[k] as number) < 0) refuse(400, 'MALFORMED', `register: ${k} must be an integer`);
  if (!/^sha256:[0-9a-f]{64}$/.test(r.chain_head as string)) refuse(400, 'MALFORMED', 'register: chain_head is not a sha256 hash string');
  return r as unknown as PasskeyRegister;
}

/**
 * Step 3. `caller` is the device session; `env` is `{ register, sig, check }`. The device must be the one that
 * signed, of the same account, active and granting at the named head, with its check over exactly this object.
 */
export async function approveRegistration(caller: { userId: string; keyId: string }, env: Record<string, unknown>): Promise<{ cred_id: string; registered_by_key_id: string }> {
  const address = requireDashboardAddress();
  const reg = validatePasskeyRegister(env.register);
  if (typeof env.sig !== 'string') refuse(400, 'MALFORMED', 'sig must be a string');
  if (env.check === undefined || env.check === null) refuse(403, 'CHECK_REQUIRED', 'registering a dashboard passkey needs the device\'s check (Touch ID, Windows Hello or Face ID)');
  if (reg.key_id !== caller.keyId) refuse(403, 'NOT_AUTHORISED', 'the request is signed by another device than the session\'s');
  const row = await openRequest(reg.request_id, caller.userId);
  if (row.cred_id === null || row.public_key === null) refuse(409, 'PASSKEY_NOT_READY', 'the dashboard has not sent the passkey for this request yet');
  if (reg.cred_id !== row.cred_id) refuse(409, 'PASSKEY_MISMATCH', 'the request names another passkey than the dashboard made');
  if (reg.rp_id !== address.rpId) refuse(409, 'PASSKEY_MISMATCH', 'the request names another address than the dashboard\'s');
  const now = nowSec();
  if (Math.abs(now - reg.issued_at) > REGISTER_MAX_SKEW) refuse(400, 'STALE', 'issued_at is more than 5 minutes off');

  const verified = await verifiedStateOf(caller.userId);
  if (!verified) refuse(403, 'NOT_ACTIVE', 'this account has no device chain');
  const chain = verified.state;
  if (reg.root_did !== chain.root_did) refuse(403, 'WRONG_ROOT', 'the request names another identity');
  if (!isActive(chain, reg.key_id)) refuse(403, 'NOT_ACTIVE', 'this device is not active in the chain');
  const dev = chain.devices[reg.key_id];
  let sigOk = false;
  try {
    sigOk = await verifyEd25519(b64uDecode(dev.sign_pub), signedBytes(reg as unknown as Record<string, unknown>), b64uDecode(env.sig));
  } catch {
    sigOk = false;
  }
  if (!sigOk) refuse(403, 'BAD_SIGNATURE', 'the signature does not verify');
  try {
    checkNamedHead(chain, reg.chain_seq, reg.chain_head);
  } catch (e) {
    const code = (e as { code?: string }).code ?? 'FORK';
    refuse(409, code, (e as Error).message);
  }
  if (dev.added_seq > reg.chain_seq) refuse(403, 'NOT_ACTIVE', 'the device was not admitted at the named head');
  if (!dev.check) refuse(403, 'CHECK_REQUIRED', 'only a device with a check key may approve a dashboard passkey');
  if (!checkKeysEqual(checkKeyAt(chain, reg.key_id, reg.chain_seq), dev.check)) refuse(403, 'CHECK_REQUIRED', 'the check key changed since the named head');
  let proof;
  try {
    proof = validateCheckProof(dev.check.type, env.check);
  } catch {
    refuse(403, 'CHECK_REQUIRED', 'malformed check');
  }
  if (!(await verifyCheck(dev.check as CheckKey, await objectHash(reg as unknown as Record<string, unknown>), proof))) refuse(403, 'CHECK_REQUIRED', 'the check does not verify');

  return getDb().transaction().execute(async (trx) => {
    await sql`select id from users where id = ${caller.userId} for update`.execute(trx);
    const { rows: count } = await sql<{ n: string }>`select count(*)::text as n from passkeys where user_id = ${caller.userId} and kind = 'dashboard'`.execute(trx);
    if (Number(count[0]?.n ?? 0) >= MAX_DASHBOARD_PASSKEYS) refuse(409, 'TOO_MANY_PASSKEYS', `at most ${MAX_DASHBOARD_PASSKEYS} dashboard passkeys per account`);
    const { rows: used } = await sql<{ request_id: string }>`
      update passkey_registrations set approved_at = ${now} where request_id = ${row.request_id} and approved_at is null returning request_id
    `.execute(trx);
    if (!used[0]) refuse(409, 'PASSKEY_REQUEST_USED', 'this passkey request was approved already');
    try {
      await sql`
        insert into passkeys (credential_id, user_id, kind, origin, public_key, sign_count, registered_by_key_id, created_at)
        values (${row.cred_id}, ${caller.userId}, 'dashboard', ${address.origin}, ${row.public_key}, ${Number(row.sign_count)}, ${reg.key_id}, ${now})
      `.execute(trx);
    } catch (e) {
      if ((e as { code?: string }).code === '23505') refuse(409, 'PASSKEY_TAKEN', 'this passkey is registered already');
      throw e;
    }
    // API key retirement (switch on): the account now has a chain AND a dashboard passkey. Mark it once
    // (sticky), and end the browser and gateway sessions the key opened, in this same transaction.
    if (apiKeyRetireEnabled()) {
      await sql`update users set api_key_retired_at = ${now} where id = ${caller.userId} and api_key_retired_at is null`.execute(trx);
      await sql`
        delete from sessions where user_id = ${caller.userId} and kind in ('browser', 'gateway') and (opened_by = 'apikey' or opened_by is null)
      `.execute(trx);
    }
    return { cred_id: row.cred_id!, registered_by_key_id: reg.key_id };
  });
}

// ─── sign-in ─────────────────────────────────────────────────────────────────────

export async function loginOptions(): Promise<{ challenge: string; rpId: string; userVerification: 'required'; timeout: number; expires_at: number }> {
  const address = requireDashboardAddress();
  const challenge = b64uRandom(32);
  const now = nowSec();
  await sql`insert into passkey_login_challenges (challenge, expires_at) values (${challenge}, ${now + LOGIN_CHALLENGE_TTL})`.execute(getDb());
  await sql`delete from passkey_login_challenges where expires_at < ${now - 3600}`.execute(getDb());
  return { challenge, rpId: address.rpId, userVerification: 'required', timeout: LOGIN_CHALLENGE_TTL * 1000, expires_at: now + LOGIN_CHALLENGE_TTL };
}

const LOGIN_MEMBERS = ['authenticator_data', 'challenge', 'client_data_json', 'cred_id', 'signature', 'user_handle'];
const refused = (message = 'this passkey cannot sign in here'): never => refuse(401, 'PASSKEY_SIGNIN_REFUSED', message);

/** Verify a sign-in assertion (`user_handle` is the assertion's `userHandle`, base64url). Returns the account id; the route opens the `browser` session. */
export async function login(body: Record<string, unknown>): Promise<{ userId: string }> {
  const address = requireDashboardAddress();
  const keys = Object.keys(body).sort();
  if (keys.length !== LOGIN_MEMBERS.length || keys.some((k, i) => k !== LOGIN_MEMBERS[i])) refuse(400, 'MALFORMED', 'members must be exactly ' + LOGIN_MEMBERS.join(', '));
  for (const k of LOGIN_MEMBERS) if (typeof body[k] !== 'string' || !/^[A-Za-z0-9_-]{1,4096}$/.test(body[k] as string)) refuse(400, 'MALFORMED', `${k} must be base64url`);
  const challenge = body.challenge as string;

  // Single use, whatever happens next.
  const { rows: ch } = await sql<{ challenge: string }>`
    delete from passkey_login_challenges where challenge = ${challenge} and expires_at > ${nowSec()} returning challenge
  `.execute(getDb());
  if (!ch[0]) refused('the sign-in challenge is unknown, used or expired; try again');
  const challengeBytes = b64uDecode(challenge);
  if (challengeBytes.length !== 32) refused('the sign-in challenge is unknown, used or expired; try again');

  // The account is the one the assertion's user handle names (credential ids are unique per account only, 030).
  // Kind 'admin': an administrator's own passkey (lib/admin-passkey.ts), made on the admin dashboard, no device behind it.
  const { rows } = await sql<{ user_id: string; kind: string; public_key: string; registered_by_key_id: string | null }>`
    select user_id, kind, public_key, registered_by_key_id from passkeys where credential_id = ${body.cred_id as string} and kind in ('dashboard', 'admin')
  `.execute(getDb());
  const found = rows.find((r) => userHandleOf(r.user_id) === body.user_handle);
  if (!found) return refused();
  const pk = found;

  let client: Record<string, unknown>;
  try {
    client = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(b64uDecode(body.client_data_json as string)));
  } catch {
    return refused('the sign-in could not be read');
  }
  if (typeof client !== 'object' || client === null) refused('the sign-in could not be read');
  // verifySignInAssertion binds the relying party, not the origin; the origin is checked here.
  if (client.origin !== address.origin || client.crossOrigin === true || client.topOrigin !== undefined) refused('the passkey was not used at the dashboard address');

  const ok = verifySignInAssertion({
    cose: b64uDecode(pk.public_key), rpId: address.rpId, challenge: challengeBytes,
    authenticatorData: b64uDecode(body.authenticator_data as string), clientDataJSON: b64uDecode(body.client_data_json as string),
    signature: b64uDecode(body.signature as string),
  });
  if (!ok) refused();

  const user = await getUserById(pk.user_id);
  if (!user || user.status === 'suspended') refused();
  if (pk.kind === 'admin') {
    // An administrator's passkey signs in only while the account is an administrator.
    if (!(await isServerAdmin(pk.user_id))) refused();
  } else {
    // The passkey lives as long as the device that approved it is active in the account's verified chain.
    const verified = await verifiedStateOf(pk.user_id);
    if (!verified || !pk.registered_by_key_id || !isActive(verified.state, pk.registered_by_key_id)) refused('the device that approved this passkey is no longer one of your devices; register the passkey again');
  }

  const authData = b64uDecode(body.authenticator_data as string);
  const signCount = authData.length >= 37 ? ((authData[33] << 24) >>> 0) + (authData[34] << 16) + (authData[35] << 8) + authData[36] : 0;
  await sql`update passkeys set sign_count = ${signCount} where user_id = ${pk.user_id} and credential_id = ${body.cred_id as string}`.execute(getDb());
  return { userId: pk.user_id };
}

