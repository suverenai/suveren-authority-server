/**
 * Connect (device-keys plan 20.18, DEC-56): a gateway gets an enrolment code
 * for its account through the system browser, never from a copied account key.
 * RFC 8252 (loopback redirect) with PKCE S256 (RFC 7636).
 *
 * AS side, in two steps:
 * 1. `authorizeConnect` (browser, POST + CSRF, Connect sign-in session; see CONNECT_SESSION_KIND): makes a
 *    short-lived authorisation code tied to the PKCE challenge and returns the
 *    redirect the browser follows (a plain 302). The redirect is built here
 *    from a port number only, never from a URL the caller sends.
 * 2. `redeemConnectCode` (the gateway, over HTTPS, no cookie): code + PKCE
 *    verifier + the gateway's public key → an enrolment code bound to that
 *    key, and the account (name, email) for the gateway to show.
 * `appendGenesis` then refuses a genesis whose first device is another key.
 *
 * The email sign-in for a signed-out person is in connect-signin.ts; the pages
 * (/connect, /connect/signin) are in connect-page.ts. NOT built here: the
 * "followed by an `add`" variant of 20.18 point 5.
 */
import { createHash, randomBytes, timingSafeEqual } from 'crypto';
import { sql } from 'kysely';
import { b64uBytes, b64uEncode, keyIdOf } from '@humanagencyp/hap-core/device-keys';
import { NextRequest } from 'next/server';
import { getDb } from '../db';
import { getUserById, type User } from '../users';
import { hashEnrolmentCode } from './chain-store';
import { applyDueResets } from './identity-reset';
import { ENROLMENT_CODE_TTL } from './enrolment';
import { refuse } from './errors';

/** Authorisation code lifetime. Proposed number: 20.18 says only "short-lived". */
export const CONNECT_CODE_TTL = 60; // seconds
/** The fixed path of the loopback redirect. Placeholder: 20.18 says "<fixed path>" without naming it. */
export const CONNECT_REDIRECT_PATH = '/connect/callback';

/**
 * GUARD against shipping Connect by accident (login CSRF).
 *
 * /api/auth/welcome and /api/auth/verify-email open an 'email-link' session from
 * a bare GET. An attacker could send a victim their own link; the victim would
 * then press Connect inside the attacker's account and enrol the victim's
 * gateway there. 20.18 closes this with an email sign-in bound to the browser
 * that asked (cookie + code). That sign-in is connect-signin.ts: the only code
 * that may insert a session with this kind. /api/connect/authorize accepts only
 * a session of this kind. An 'email-link' session is refused here.
 */
export const CONNECT_SESSION_KIND = 'connect-signin';
/**
 * The cookie of that session. NOT `hap-session`: a Connect sign-in neither works as
 * a dashboard session nor overwrites the person's own dashboard cookie. Only the
 * Connect routes and /api/connect/authorize read this name; validateSession
 * (lib/session.ts) refuses the kind outright.
 */
export const CONNECT_SESSION_COOKIE = 'hap-connect-session';
/** The cookie that binds a sign-in request to the browser that asked (connect-signin.ts). */
export const CONNECT_BIND_COOKIE = 'hap-connect-bind';

/**
 * Over HTTPS both cookies carry the `__Host-` prefix: the browser then stores them only with
 * Secure, Path=/ and no Domain, so a sibling subdomain cannot plant or overwrite them. Over plain
 * http (localhost in development and tests) a prefixed cookie cannot be stored, so the bare name
 * is used there, and ONLY there: on an HTTPS server the bare name is ignored.
 *
 * HTTPS is decided by the server's own configuration, never by a request header:
 *   1. SUVEREN_PUBLIC_URL set (every self-hosted server, validateConfig requires it): its scheme.
 *      An address that does not parse counts as HTTPS (the prefixed name).
 *   2. Hosted on Vercel (VERCEL set): always HTTPS.
 *   3. Otherwise (local development and tests): the scheme of the request's own URL.
 */
export function isSecureRequest(request: NextRequest): boolean {
  const publicUrl = process.env.SUVEREN_PUBLIC_URL;
  if (publicUrl) {
    try {
      return new URL(publicUrl).protocol !== 'http:';
    } catch {
      return true;
    }
  }
  if (process.env.VERCEL) return true;
  return request.nextUrl.protocol === 'https:';
}

export function connectCookieName(base: string, request: NextRequest): string {
  return isSecureRequest(request) ? `__Host-${base}` : base;
}

/** The names a logout clears: both, whatever the request was. */
export const CONNECT_COOKIE_NAMES = [CONNECT_SESSION_COOKIE, CONNECT_BIND_COOKIE].flatMap((n) => [n, `__Host-${n}`]);

/** The user of a session made by the browser-bound Connect sign-in, or null. */
export async function connectSessionUser(request: NextRequest): Promise<User | null> {
  const token = request.cookies.get(connectCookieName(CONNECT_SESSION_COOKIE, request))?.value;
  if (!token) return null;
  const { rows } = await sql<{ user_id: string; expires_at: number }>`
    select user_id, expires_at from sessions where token = ${token} and kind = ${CONNECT_SESSION_KIND}
  `.execute(getDb());
  const row = rows[0];
  if (!row || row.expires_at <= nowSec()) return null;
  const user = await getUserById(row.user_id);
  if (!user || user.status === 'suspended') return null;
  return user;
}

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

function sha256Hex(s: string): string {
  return createHash('sha256').update(s, 'utf8').digest('hex');
}

/**
 * The CSRF token of the Connect form: derived from the session token, which
 * only the browser's cookie and the server know. Rendered into the page by
 * the server; a cross-site page can neither read it nor compute it.
 */
export function connectCsrfToken(sessionToken: string): string {
  return sha256Hex(`suveren-connect-csrf:${sessionToken}`);
}

export function csrfMatches(sessionToken: string, presented: unknown): boolean {
  if (typeof presented !== 'string') return false;
  const a = Buffer.from(connectCsrfToken(sessionToken));
  const b = Buffer.from(presented);
  return a.length === b.length && timingSafeEqual(a, b);
}

/** Validate the loopback port and the state. Returns the port as a number. */
export function checkPortAndState(port: unknown, state: unknown): { port: number; state: string } {
  const n = typeof port === 'string' && /^\d{1,5}$/.test(port) ? Number(port) : port;
  if (typeof n !== 'number' || !Number.isInteger(n) || n < 1024 || n > 65535) {
    refuse(400, 'MALFORMED', 'port must be a number from 1024 to 65535');
  }
  if (typeof state !== 'string' || !/^[A-Za-z0-9_-]{16,128}$/.test(state)) {
    refuse(400, 'MALFORMED', 'state must be 16 to 128 characters, base64url');
  }
  return { port: n, state };
}

/** The loopback redirect, built from a port number only. */
export function connectRedirect(port: unknown, state: unknown, code: string): string {
  const p = checkPortAndState(port, state);
  const params = new URLSearchParams({ code, state: p.state });
  return `http://127.0.0.1:${p.port}${CONNECT_REDIRECT_PATH}?${params.toString()}`;
}

/**
 * The loopback redirect for a refusal (RFC 6749 section 4.1.2.1): `error=<code>`
 * and the state, so the gateway shows the reason instead of waiting. Same
 * builder rules as connectRedirect: a port number only, and the code must be
 * one of our upper-case refusal codes. Returns null if port or state are not
 * valid (then there is nowhere safe to redirect to).
 */
export function connectErrorRedirect(port: unknown, state: unknown, code: string): string | null {
  if (!/^[A-Z][A-Z0-9_]{1,63}$/.test(code)) return null;
  try {
    const p = checkPortAndState(port, state);
    const params = new URLSearchParams({ error: code, state: p.state });
    return `http://127.0.0.1:${p.port}${CONNECT_REDIRECT_PATH}?${params.toString()}`;
  } catch {
    return null;
  }
}

export function checkChallenge(challenge: unknown): string {
  // S256 only: base64url of a 32-byte SHA-256.
  try {
    b64uBytes(challenge, 32, 'code_challenge');
  } catch {
    refuse(400, 'MALFORMED', 'code_challenge must be a base64url SHA-256 (PKCE S256)');
  }
  return challenge as string;
}

/** Step 1. The caller has already checked the session, the CSRF token and the origin. */
export async function authorizeConnect(
  userId: string,
  input: { port: unknown; state: unknown; code_challenge: unknown },
): Promise<{ redirect: string }> {
  const challenge = checkChallenge(input.code_challenge);
  await applyDueResets(userId); // a due new root DID takes effect before the chain is looked at
  const { rows } = await sql<{ root_did: string | null }>`select root_did from users where id = ${userId}`.execute(getDb());
  // 20.18 point 6: an account with a chain gets no enrolment code.
  if (rows[0]?.root_did) {
    refuse(409, 'CHAIN_EXISTS', 'this account already has a device chain; add this computer from a device you already have');
  }
  const code = b64uEncode(new Uint8Array(randomBytes(32)));
  // Validate port and state before storing anything.
  const redirect = connectRedirect(input.port, input.state, code);
  await sql`
    insert into connect_codes (code_hash, user_id, code_challenge, expires_at)
    values (${sha256Hex(code)}, ${userId}, ${challenge}, ${nowSec() + CONNECT_CODE_TTL})
  `.execute(getDb());
  return { redirect };
}

export interface ConnectRedeemed {
  enrolment_code: string;
  expires_at: number;
  /** `id` is the account's user id: a gateway set up without an account key binds its vault to it (DEC-93). */
  account: { id: string; name: string; email: string };
}

/** Step 2. No session: the code and the PKCE verifier are the authorisation. */
export async function redeemConnectCode(input: Record<string, unknown>): Promise<ConnectRedeemed> {
  if (typeof input.code !== 'string' || input.code.length === 0 || input.code.length > 128) {
    refuse(403, 'CONNECT_CODE_INVALID', 'connect code missing or malformed');
  }
  const verifier = input.code_verifier;
  if (typeof verifier !== 'string' || !/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)) {
    refuse(400, 'MALFORMED', 'code_verifier must be 43 to 128 characters (RFC 7636)');
  }
  let signPub: Uint8Array;
  try {
    signPub = b64uBytes(input.gateway_key, 32, 'gateway_key');
  } catch {
    return refuse(400, 'MALFORMED', 'gateway_key must be the gateway signing public key, 32 bytes, base64url');
  }
  const boundKeyId = await keyIdOf(signPub);
  const codeHash = sha256Hex(input.code);
  const challenge = b64uEncode(new Uint8Array(createHash('sha256').update(verifier, 'ascii').digest()));

  const { outcome, redeemed } = await getDb().transaction().execute(async (trx) => {
    // Lock order is users, then the code (identity-reset.ts applyOne takes the same order).
    const { rows: peek } = await sql<{ user_id: string }>`select user_id from connect_codes where code_hash = ${codeHash}`.execute(trx);
    if (peek[0]) await sql`select id from users where id = ${peek[0].user_id} for update`.execute(trx);
    const { rows } = await sql<{ user_id: string; code_challenge: string; expires_at: number; used_at: number | null }>`
      select user_id, code_challenge, expires_at, used_at from connect_codes where code_hash = ${codeHash} for update
    `.execute(trx);
    const row = rows[0];
    if (!row) return { outcome: 'CONNECT_CODE_INVALID', redeemed: null };
    // Any attempt uses the code up (RFC 7636 guidance): a wrong verifier does not allow a second guess.
    await sql`update connect_codes set used_at = ${nowSec()} where code_hash = ${codeHash} and used_at is null`.execute(trx);
    if (row.used_at !== null) return { outcome: 'CONNECT_CODE_USED', redeemed: null };
    if (row.expires_at <= nowSec()) return { outcome: 'CONNECT_CODE_EXPIRED', redeemed: null };
    const a = Buffer.from(row.code_challenge);
    const b = Buffer.from(challenge);
    if (a.length !== b.length || !timingSafeEqual(a, b)) return { outcome: 'PKCE_MISMATCH', redeemed: null };

    const { rows: users } = await sql<{ root_did: string | null; status: string }>`
      select root_did, status from users where id = ${row.user_id} for update
    `.execute(trx);
    if (!users[0]) return { outcome: 'CONNECT_CODE_INVALID', redeemed: null };
    if (users[0].status === 'suspended') return { outcome: 'ACCOUNT_SUSPENDED', redeemed: null };
    if (users[0].root_did) return { outcome: 'CHAIN_EXISTS', redeemed: null };

    const enrolment = b64uEncode(new Uint8Array(randomBytes(16)));
    const expiresAt = nowSec() + ENROLMENT_CODE_TTL;
    await sql`
      insert into enrolment_codes (code_hash, user_id, expires_at, bound_key_id)
      values (${hashEnrolmentCode(enrolment)}, ${row.user_id}, ${expiresAt}, ${boundKeyId})
    `.execute(trx);
    return { outcome: 'OK', redeemed: { userId: row.user_id, enrolment, expiresAt } };
  });

  if (!redeemed) {
    const status = outcome === 'CHAIN_EXISTS' ? 409 : outcome === 'CONNECT_CODE_USED' ? 409 : 403;
    refuse(status, outcome, `connect refused: ${outcome}`);
  }
  const user = await getUserById(redeemed.userId);
  if (!user) refuse(403, 'CONNECT_CODE_INVALID', 'account not found');
  return {
    enrolment_code: redeemed.enrolment,
    expires_at: redeemed.expiresAt,
    account: { id: user.id, name: user.name, email: user.email },
  };
}
