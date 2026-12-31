/**
 * Email sign-in for Connect. The only code that creates a session of kind
 * CONNECT_SESSION_KIND (connect.ts).
 *
 * Why it is built like this. The email link must work only in the browser that
 * asked. Otherwise someone starts Connect on their own computer with the
 * victim's address, and the victim's click on a genuine email signs in the
 * attacker's page (login CSRF). So: `start` sets an HttpOnly cookie in the
 * asking browser (only its SHA-256 is stored); the link and the code complete
 * the sign-in only with that cookie.
 *
 * LIMITS AND WHAT IS HARD. `rateLimit` (lib/rate-limit.ts) FAILS OPEN on a database error, so it is used only
 * for the per-caller limits (a soft brake). Everything that stops guessing or mail-bombing is in SQL
 * and fails closed (a database error refuses): the per-request try counter (one UPDATE), the
 * per-address counters in `connect_signin_events` (a true sliding 24 h window, taken under an
 * advisory lock; tries are written BEFORE the comparison), and the one-use row lock of a completion.
 * Per address and day: 10 mails (5 per hour), 20 code tries, and after 3 wrong code tries the code
 * path is locked for the address until a link (or a right code) completes a sign-in. The link path
 * is never locked by this: it is a 256-bit secret.
 *
 * CONTRACT for the /connect pages (all routes: POST, JSON in, JSON out, same
 * origin only, 404 while SUVEREN_DEVICE_KEYS is off; every refusal is
 * `{ approved: false, errors: [{ code, message, ... }] }`)
 *
 *  POST /api/connect/signin/start
 *    in   { email, port, state, code_challenge }   (port/state/challenge as /api/connect/authorize)
 *    out  200 { message: "We sent you a link", link_expires_in: 600, request_expires_in: 900, code_length: 6 }
 *         + Set-Cookie hap-connect-bind (HttpOnly, SameSite=Lax, 15 min). Same answer for
 *         an address with and without an account.
 *    refusals MALFORMED 400, CROSS_SITE 403, RATE_LIMITED 429 (retry_after), MAIL_NOT_SENT 502
 *         RATE_LIMITED means NO email was sent (the per-address mail limit or the per-caller limit). The page says
 *         so; that is safe: the limit counts mails to an address whether or not it has an account.
 *
 *  POST /api/connect/signin/link        (the page the emailed link opens, /connect/signin#t=<token>: the
 *                                       page reads the fragment in JS, so the token is in no log or Referer; changes nothing)
 *    in   { token }
 *    out  200 { bound: true }                    this browser asked: show a "Sign in" button
 *         200 { bound: false, code: "123456" }   another browser/device: "Type this code on your computer"
 *    refusals LINK_INVALID 404, REQUEST_USED 409, REQUEST_EXPIRED 410, LINK_EXPIRED 410
 *
 *  POST /api/connect/signin/complete    (the "Sign in" button, or the code field on the waiting page)
 *    in   { token }  or  { code: "123456" }, plus optional { name, invite_code } used only when this
 *         creates a new account (name: 1 to 80 characters, REQUIRED for a new account: without it NAME_REQUIRED 400, nothing used up, send again with it;
 *         invite_code: an unknown address with no valid invite code goes on the waitlist and gets
 *         APPROVAL_REQUIRED 403 (today's registration rules); a known address needs neither)
 *    out  200 { signed_in: true, csrf, port, state, code_challenge, account: { name, email } }
 *         + Set-Cookie hap-connect-session (connect-signin session, 15 min; NOT hap-session: it
 *         is no dashboard session and never replaces the person's own cookie). Over HTTPS both Connect
 *         cookies are named __Host-hap-connect-bind / __Host-hap-connect-session (Secure, Path=/); the
 *         browser handles that, the page does nothing. A bad name (not text, over 80) or invite_code
 *         is MALFORMED 400 BEFORE anything is used up; so is INVITE_INVALID: the same request can be retried. The page then renders the
 *         "Connect the gateway on this computer?" form: POST /api/connect/authorize, form
 *         fields port, state, code_challenge, csrf.
 *    refusals MALFORMED 400, CROSS_SITE 403, RATE_LIMITED 429,
 *             BROWSER_MISMATCH 403 (link opened where the request was not made; show the code via /link),
 *             NO_REQUEST 403 (code typed without a request from this browser), LINK_INVALID 404,
 *             REQUEST_USED 409, REQUEST_EXPIRED 410, LINK_EXPIRED 410,
 *             CODE_INVALID 403 (attempts_left), CODE_ATTEMPTS_EXCEEDED 429,
 *             NAME_REQUIRED 400, REGISTRATION_CLOSED 403, REGISTRATION_DECLINED 403, WAITLISTED 403, APPROVAL_REQUIRED 403,
 *             INVITE_INVALID 403, ACCOUNT_SUSPENDED 403
 *
 *    SELF-HOSTED ONLY: `code` may also be the one-time code the administrator made for the account of this address
 *         (lib/member-signin-code.ts). Same field, same counters, same answers; it is used up with the session.
 *
 *    PAGE RULE: for an address with no account the page asks for the name AND the invite code BEFORE the first
 *    /complete (it cannot know whether the address has an account; ask once, send both). Without an invite code
 *    the first /complete puts the address on the waitlist (APPROVAL_REQUIRED) and the next one is WAITLISTED.
 *    NAME_REQUIRED / INVITE_INVALID change nothing: ask again and resend. After a right CODE with one of these,
 *    resending the same code costs no try.
 *
 *  POST /api/connect/signin/status      (the waiting page, polls; changes nothing; body {} or the page's
 *                                       { port, state, code_challenge } — the Connect request it shows)
 *    out  200 { stage: "none" }                                   no live request from this browser
 *         200 { stage: "done" }                                   THIS request (the one the page names, or the
 *                                                                 sign-in's own when the page names none) was authorized
 *         200 { stage: "again", csrf, account, request_expires_at }
 *                                                                 the browser is still signed in for Connect, but the
 *                                                                 page shows a NEWER request than the sign-in's: one
 *                                                                 click — the page first POSTs /continue
 *                                                                 (below), then the authorize form
 *         200 { stage: "waiting", email, link_expires_at, request_expires_at, attempts_left }
 *         200 { stage: "waitlisted", email, active }                this browser proved the address (code or link) and
 *                                                                 its sign-in ended on the waiting list (APPROVAL_REQUIRED
 *                                                                 or WAITLISTED): that request is over. active: the
 *                                                                 address has an active account now (an admin approved
 *                                                                 it); the page then offers one button that sends a new
 *                                                                 code (/start again). Told only to the browser that proved it.
 *         200 { stage: "signed_in", csrf, port, state, code_challenge, account, request_expires_at }
 *
 *  POST /api/connect/signin/continue    (the one-click Connect for a newer request, stage "again")
 *    in   { port, state, code_challenge, csrf }   csrf of the live Connect session
 *    out  200 { signed_in: true, csrf, port, state, code_challenge, account }   the sign-in row now stores
 *         THIS request (authorized_at cleared): /api/connect/authorize then uses it, once, as always.
 *    refusals MALFORMED 400, CROSS_SITE 403, CSRF_INVALID 403, CONNECT_SIGNIN_REQUIRED 401 (no live
 *             signed-in Connect session for this browser), ALREADY_AUTHORIZED 409 (that request was already
 *             authorized), RATE_LIMITED 429
 *
 *  POST /api/connect/authorize          (as before; form post, plain 302)
 *    success 302 http://127.0.0.1:<port>/connect/callback?code=..&state=..
 *    a refusal that happens after the checks of session, origin and CSRF (CHAIN_EXISTS, MALFORMED
 *    challenge) is a 302 to .../connect/callback?error=<CODE>&state=.. (RFC 6749 4.1.2.1), so the
 *    gateway shows the reason. Refusals before those checks stay JSON (nothing to trust yet).
 *    Authorize uses the port, state and challenge STORED with this session's sign-in, once: a form that
 *    differs is a 302 to the stored loopback with error=PARAMS_MISMATCH (nothing used up); a second
 *    authorize with the same session is error=ALREADY_AUTHORIZED. A session without a sign-in row is
 *    401 CONNECT_SIGNIN_REQUIRED. Dashboard logout (/api/auth/logout) ends the Connect session, the row
 *    and both cookies.
 */
import { createHash, randomBytes, randomInt, randomUUID, timingSafeEqual } from 'crypto';
import { sql } from 'kysely';
import { b64uEncode } from '@humanagencyp/hap-core/device-keys';
import { NextRequest, NextResponse } from 'next/server';
import { getDb, type Executor } from '../db';
import { callerKey, rateLimit } from '../rate-limit';
import { ALLOW_REGISTRATION, isOneCompany } from '../config';
import { generateKeyBearingDid, getUserByEmailCaseInsensitive, getUserById, type User } from '../users';
import { provisionWorkspace } from '../company-team';
import { consumeMemberSigninCode, memberCodeMatches } from '../member-signin-code';
import { addToWaitlistIfAbsent, getWaitlistEntry, tryConsumeInviteCode } from '../registration-store';
import { sendConnectSigninEmail } from '../email';
import { isPlainEmailAddress } from '../email/outgoing';
import {
  checkChallenge,
  checkPortAndState,
  connectCookieName,
  connectCsrfToken,
  csrfMatches,
  isSecureRequest,
  CONNECT_BIND_COOKIE,
  CONNECT_SESSION_COOKIE,
  CONNECT_SESSION_KIND,
} from './connect';
import { refuseCrossSite } from './enrolment';
import { DeviceRouteError, jsonBody, refuse } from './errors';

export { CONNECT_BIND_COOKIE };
export const LINK_TTL = 10 * 60; // seconds
export const REQUEST_TTL = 15 * 60; // seconds
export const SESSION_TTL = 15 * 60; // seconds
export const MAX_CODE_ATTEMPTS = 5; // per request

/** Proposed numbers: 20.18 says only "rate-limited". */
export const MAILS_PER_ADDRESS_PER_HOUR = 5;
export const MAILS_PER_ADDRESS_PER_DAY = 10;
export const MAILS_PER_CALLER = 20; // per hour, soft (rateLimit fails open)
export const CODE_TRIES_PER_ADDRESS_PER_DAY = 20;
/** Wrong code tries per address and day before the code path is locked for it until a link is used. */
export const CODE_FAILS_PER_ADDRESS_PER_DAY = 3;
export const SIGNIN_CALLS_PER_CALLER = 60; // per minute, link/complete/status, soft

const HOUR = 3600;
const DAY = 86400;
const MAX_NAME = 80;

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

function sha256Hex(s: string): string {
  return createHash('sha256').update(s, 'utf8').digest('hex');
}

function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

function randomToken(): string {
  return b64uEncode(new Uint8Array(randomBytes(32)));
}

/** Lower-case, trimmed; refuses what is not an address. Says nothing about whether it has an account. */
export function normaliseEmail(input: unknown): string {
  if (typeof input !== 'string') return refuse(400, 'MALFORMED', 'email must be an email address');
  const e = input.trim().toLowerCase();
  if (!isPlainEmailAddress(e)) {
    return refuse(400, 'MALFORMED', 'email must be an email address');
  }
  return e;
}

interface SigninRow {
  id: string;
  cookie_hash: string;
  link_hash: string;
  email: string;
  code: string;
  attempts: number;
  port: number;
  state: string;
  code_challenge: string;
  link_expires_at: number;
  request_expires_at: number;
  used_at: number | null;
  user_id: string | null;
  session_hash: string | null;
  authorized_at: number | null;
  code_verified_at: number | null;
  waitlisted_at: number | null;
}

export async function callerLimit(scope: string, caller: string, limit: number, windowSeconds: number): Promise<void> {
  const r = await rateLimit(`connect-signin:${scope}:ip:${caller}`, limit, windowSeconds);
  if (!r.ok) refuse(429, 'RATE_LIMITED', 'too many attempts', { retry_after: r.retryAfter });
}

// ── per-address counters: SQL, sliding window, fail closed ───────────────────

interface Budget {
  kind: 'mail' | 'code_try' | 'code_fail';
  windows: { seconds: number; limit: number }[];
}

/**
 * Take one unit of each budget for the address, all or nothing, under an advisory lock so parallel
 * callers cannot overshoot. Counts the rows of the last `seconds` (a sliding window: no boundary to
 * double at). Returns the count of each kind AFTER this take, or the seconds until the oldest row
 * leaves the window. A database error throws: nothing is allowed.
 */
async function takeBudgets(
  address: string,
  budgets: Budget[],
): Promise<{ ok: true; after: Record<string, number> } | { ok: false; retryAfter: number }> {
  const addressHash = sha256Hex(address);
  return getDb().transaction().execute(async (trx) => {
    await sql`select pg_advisory_xact_lock(hashtext(${'connect-signin:' + addressHash}))`.execute(trx);
    const now = nowSec();
    const after: Record<string, number> = {};
    for (const b of budgets) {
      for (const w of b.windows) {
        const { rows } = await sql<{ n: string; oldest: string | null }>`
          select count(*)::text n, min(at)::text oldest from connect_signin_events
          where address_hash = ${addressHash} and kind = ${b.kind} and at > ${now - w.seconds}
        `.execute(trx);
        const n = Number(rows[0].n);
        if (n >= w.limit) return { ok: false as const, retryAfter: Math.max(1, Number(rows[0].oldest ?? now) + w.seconds - now) };
        after[b.kind] = Math.max(after[b.kind] ?? 0, n + 1);
      }
    }
    for (const b of budgets) {
      await sql`insert into connect_signin_events (address_hash, kind, at) values (${addressHash}, ${b.kind}, ${now})`.execute(trx);
    }
    return { ok: true as const, after };
  });
}

/**
 * This browser proved the address (the right code or the link, with its own cookie) and the sign-in ended on the
 * waiting list. The request is over: /status answers "waitlisted" for it from now on, never "waiting".
 */
async function markWaitlisted(id: string): Promise<void> {
  await sql`update connect_signins set waitlisted_at = ${nowSec()} where id = ${id} and used_at is null`.execute(getDb());
}

/** A link or a right code completed a sign-in for the address: its wrong-try lock ends. */
async function clearCodeFails(address: string): Promise<void> {
  await sql`delete from connect_signin_events where address_hash = ${sha256Hex(address)} and kind = 'code_fail'`.execute(getDb());
}

// ── start ────────────────────────────────────────────────────────────────────

/**
 * Make the request, send the email. Returns the cookie secret the route sets.
 * Does the same work whether or not the address has an account: it never looks
 * the address up (nothing is created, nothing is revealed).
 */
export async function startConnectSignin(
  input: { email: unknown; port: unknown; state: unknown; code_challenge: unknown },
  caller: string,
): Promise<{ bindSecret: string }> {
  await callerLimit('start', caller, MAILS_PER_CALLER, HOUR);
  const email = normaliseEmail(input.email);
  const { port, state } = checkPortAndState(input.port, input.state);
  const challenge = checkChallenge(input.code_challenge);
  const taken = await takeBudgets(email, [
    { kind: 'mail', windows: [{ seconds: HOUR, limit: MAILS_PER_ADDRESS_PER_HOUR }, { seconds: DAY, limit: MAILS_PER_ADDRESS_PER_DAY }] },
  ]);
  if (!taken.ok) refuse(429, 'RATE_LIMITED', 'too many sign-in emails for this address', { retry_after: taken.retryAfter });

  const bindSecret = randomToken();
  const linkToken = randomToken();
  const code = String(randomInt(0, 1_000_000)).padStart(6, '0');
  const now = nowSec();
  const id = randomUUID();

  // Housekeeping: rows long past their end.
  await sql`delete from connect_signins where request_expires_at < ${now - HOUR}`.execute(getDb());
  await sql`delete from connect_signin_events where at < ${now - 2 * DAY}`.execute(getDb());
  await sql`
    insert into connect_signins
      (id, cookie_hash, link_hash, email, code, port, state, code_challenge, link_expires_at, request_expires_at, created_at)
    values
      (${id}, ${sha256Hex(bindSecret)}, ${sha256Hex(linkToken)}, ${email}, ${code}, ${port}, ${state}, ${challenge},
       ${now + LINK_TTL}, ${now + REQUEST_TTL}, ${now})
  `.execute(getDb());

  try {
    await sendConnectSigninEmail({ email }, linkToken, code);
  } catch (err) {
    console.error('[connect-signin] email send failed:', err);
    await sql`delete from connect_signins where id = ${id}`.execute(getDb());
    refuse(502, 'MAIL_NOT_SENT', 'we could not send the email right now; try again in a moment');
  }
  return { bindSecret };
}

// ── link (read only) ─────────────────────────────────────────────────────────

async function rowByLink(token: unknown): Promise<SigninRow> {
  if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(token)) return refuse(404, 'LINK_INVALID', 'this link is not valid');
  const { rows } = await sql<SigninRow>`select * from connect_signins where link_hash = ${sha256Hex(token)}`.execute(getDb());
  if (!rows[0]) return refuse(404, 'LINK_INVALID', 'this link is not valid');
  return rows[0];
}

async function rowByBind(bind: string | undefined): Promise<SigninRow | null> {
  if (!bind) return null;
  const { rows } = await sql<SigninRow>`select * from connect_signins where cookie_hash = ${sha256Hex(bind)}`.execute(getDb());
  return rows[0] ?? null;
}

function checkLive(row: SigninRow): void {
  if (row.used_at !== null) refuse(409, 'REQUEST_USED', 'this sign-in was already used');
  const now = nowSec();
  if (row.request_expires_at <= now) refuse(410, 'REQUEST_EXPIRED', 'this sign-in request has expired; start again');
  if (row.link_expires_at <= now) refuse(410, 'LINK_EXPIRED', 'this link has expired; start again');
}

function holdsCookie(row: SigninRow, bind: string | undefined): boolean {
  return !!bind && safeEqual(row.cookie_hash, sha256Hex(bind));
}

/**
 * What the page behind the emailed link shows. Changes nothing, so a mail
 * scanner that opens the link uses nothing up. In the browser that asked: sign
 * in. Anywhere else: the code to type on the computer.
 */
export async function inspectConnectLink(token: unknown, bind: string | undefined): Promise<{ bound: boolean; code?: string }> {
  const row = await rowByLink(token);
  checkLive(row);
  return holdsCookie(row, bind) ? { bound: true } : { bound: false, code: row.code };
}

// ── complete ─────────────────────────────────────────────────────────────────

export interface ConnectSignedIn {
  sessionToken: string;
  sessionExpiresAt: number;
  csrf: string;
  port: number;
  state: string;
  code_challenge: string;
  account: { name: string; email: string };
}

/**
 * True: Connect follows today's registration and waitlist rules.
 * (False — no account is created before the link is used, and no registration gate — is kept for tests via `opts`.)
 *
 * false (the first build of Connect): an unknown address gets its account when the link is
 *   used, unless ALLOW_REGISTRATION is off (REGISTRATION_CLOSED) or the address is on the
 *   waitlist as 'rejected' (REGISTRATION_DECLINED).
 * true: the same rules as /api/auth/register and /api/auth/verify-email today:
 *   1. ALLOW_REGISTRATION off: refused (REGISTRATION_CLOSED).
 *   2. Any waitlist entry, whatever its state (pending, approved, rejected), refuses
 *      (WAITLISTED), as register does with "already registered, we'll be in touch".
 *   3. A valid invite code (`invite_code` in /complete) creates the account at once, as
 *      verify-email does; the use is taken in one statement that checks the limits.
 *   4. No invite code: the address goes on the waitlist (addToWaitlist, as verify-email does after
 *      the click) and the sign-in is refused (APPROVAL_REQUIRED). No account is created.
 */
export const CONNECT_SIGNUP_FOLLOWS_REGISTRATION_GATE = true;

export interface NewAccountInput {
  name?: unknown;
  invite_code?: unknown;
}

/** Input the person can correct is refused BEFORE anything is used up. */
function checkNewAccountInput(input: NewAccountInput): { name: string | undefined; invite: string | undefined } {
  let name: string | undefined;
  if (input.name !== undefined && input.name !== null) {
    if (typeof input.name !== 'string') return refuse(400, 'MALFORMED', 'name must be text');
    const n = input.name.trim();
    if (n.length > MAX_NAME) return refuse(400, 'MALFORMED', `name must be at most ${MAX_NAME} characters`);
    name = n || undefined;
  }
  let invite: string | undefined;
  if (input.invite_code !== undefined && input.invite_code !== null && input.invite_code !== '') {
    if (typeof input.invite_code !== 'string' || input.invite_code.length > 64) return refuse(400, 'MALFORMED', 'invite_code must be text');
    invite = input.invite_code;
  }
  return { name, invite };
}

/**
 * The account for this address, inside the completion's transaction. Looks the address up
 * case-insensitively and never makes a second account for it. A new account and its personal
 * workspace are made in this transaction, so a refusal later leaves neither. `waitlist` means: the
 * gate wants approval; the caller records the address after the rollback.
 */
async function accountIn(
  trx: Executor,
  email: string,
  name: string | undefined,
  invite: string | undefined,
  followGate: boolean,
): Promise<{ user: User } | { waitlist: true }> {
  const existing = await getUserByEmailCaseInsensitive(email, trx);
  if (existing) return { user: existing };
  if (!ALLOW_REGISTRATION) refuse(403, 'REGISTRATION_CLOSED', 'this server does not create accounts');
  const waitlisted = await getWaitlistEntry(email);
  if (followGate) {
    if (waitlisted) refuse(403, 'WAITLISTED', 'this address is already registered; we will be in touch');
  } else if (waitlisted?.status === 'rejected') {
    refuse(403, 'REGISTRATION_DECLINED', 'this address was declined');
  }
  // The name of a new account is asked once, after the click. Nothing is used up: the page
  // asks and sends the same request again with `name`.
  if (!name) refuse(400, 'NAME_REQUIRED', 'tell us your name to create the account');
  if (followGate && !invite) return { waitlist: true };
  const displayName = name;
  const id = randomUUID();
  const did = await generateKeyBearingDid();
  const createdAt = Date.now();
  const { rows } = await sql<{ id: string }>`
    insert into users (id, name, email, api_key_hash, did, status, created_at)
    values (${id}, ${displayName}, ${email}, '', ${did}, 'active', ${createdAt})
    on conflict (email) do nothing returning id
  `.execute(trx);
  if (rows.length === 0) {
    // Another completion made the account first (it committed, or this insert would still be waiting).
    const winner = await getUserByEmailCaseInsensitive(email, trx);
    if (winner) return { user: winner };
    return refuse(409, 'REQUEST_USED', 'please try again');
  }
  await provisionWorkspace(id, displayName, trx);
  if (followGate && invite && !(await tryConsumeInviteCode(invite, email, trx))) {
    refuse(403, 'INVITE_INVALID', 'invalid or expired invite code');
  }
  const user: User = { id, name: displayName, email, apiKeyHash: '', did, status: 'active', createdAt };
  return { user };
}

/**
 * The code path's guessing defence, all under the address's advisory lock, in SQL, failing closed:
 *  - locked (3 wrong tries in 24 h for the address, or 20 tries, or this request's 5): refused, even
 *    for the right code;
 *  - a WRONG code is recorded (a try and a fail for the address, a try for the request) in the same
 *    lock, so parallel guesses are serialised and cannot exceed the limits;
 *  - a RIGHT code records nothing and marks the request `code_verified_at`. A correctable refusal
 *    that follows (NAME_REQUIRED, INVITE_INVALID, ...) is therefore not a try, and the retry with
 *    the name or the invite, sending the same code, skips the budget.
 */
async function checkCode(row: SigninRow, code: string): Promise<'email' | 'member'> {
  const emailMatch = safeEqual(row.code, code);
  // Self-hosted only: the one-time code the administrator made for the account of this address
  // (lib/member-signin-code.ts). Both lookups run whether or not the address has an account.
  const memberMatch = !emailMatch && isOneCompany && (await memberCodeOfAddress(row.email, code));
  const match = emailMatch || memberMatch;
  const via = emailMatch ? 'email' as const : 'member' as const;
  if (match && row.code_verified_at !== null) return via; // verified before: the retry costs nothing
  const addressHash = sha256Hex(row.email);
  const out = await getDb().transaction().execute(async (trx) => {
    await sql`select pg_advisory_xact_lock(hashtext(${'connect-signin:' + addressHash}))`.execute(trx);
    const now = nowSec();
    const count = async (kind: string) => {
      const { rows } = await sql<{ n: string; oldest: string | null }>`
        select count(*)::text n, min(at)::text oldest from connect_signin_events
        where address_hash = ${addressHash} and kind = ${kind} and at > ${now - DAY}
      `.execute(trx);
      return { n: Number(rows[0].n), retryAfter: Math.max(1, Number(rows[0].oldest ?? now) + DAY - now) };
    };
    const fails = await count('code_fail');
    const tries = await count('code_try');
    const { rows: fresh } = await sql<{ attempts: number; used_at: number | null }>`
      select attempts, used_at from connect_signins where id = ${row.id} for update
    `.execute(trx);
    if (!fresh[0] || fresh[0].used_at !== null) return { kind: 'used' as const };
    if (fails.n >= CODE_FAILS_PER_ADDRESS_PER_DAY) return { kind: 'locked' as const, retryAfter: fails.retryAfter, address: true };
    if (tries.n >= CODE_TRIES_PER_ADDRESS_PER_DAY) return { kind: 'locked' as const, retryAfter: tries.retryAfter, address: true };
    if (fresh[0].attempts >= MAX_CODE_ATTEMPTS) return { kind: 'locked' as const, retryAfter: 0, address: false };
    if (match) {
      await sql`update connect_signins set code_verified_at = ${now} where id = ${row.id}`.execute(trx);
      return { kind: 'ok' as const };
    }
    await sql`update connect_signins set attempts = attempts + 1 where id = ${row.id}`.execute(trx);
    await sql`insert into connect_signin_events (address_hash, kind, at) values (${addressHash}, 'code_try', ${now}), (${addressHash}, 'code_fail', ${now})`.execute(trx);
    return {
      kind: 'wrong' as const,
      left: Math.max(0, Math.min(MAX_CODE_ATTEMPTS - (fresh[0].attempts + 1), CODE_FAILS_PER_ADDRESS_PER_DAY - (fails.n + 1))),
    };
  });
  if (out.kind === 'used') refuse(409, 'REQUEST_USED', 'this sign-in was already used');
  if (out.kind === 'locked') {
    refuse(429, 'CODE_ATTEMPTS_EXCEEDED', out.address ? 'too many wrong codes for this address; use the link in the email' : 'too many wrong codes; start again', out.retryAfter ? { retry_after: out.retryAfter } : {});
  }
  if (out.kind === 'wrong') refuse(403, 'CODE_INVALID', 'that code is not right', { attempts_left: out.left });
  return via;
}

/** Self-hosted: is `code` the administrator's open one-time code for the account of this address? */
async function memberCodeOfAddress(email: string, code: string): Promise<boolean> {
  const user = await getUserByEmailCaseInsensitive(email);
  return memberCodeMatches(user?.id ?? '', code);
}

/**
 * Complete by the link token or by the code. Only with the cookie of the
 * browser that asked. One use. The session of kind 'connect-signin' is made
 * only here. The request is marked used only when the session is made: a refusal the
 * person can correct (bad invite code, bad name) leaves it usable.
 */
export async function completeConnectSignin(
  input: { token?: unknown; code?: unknown } & NewAccountInput,
  bind: string | undefined,
  caller: string,
  opts: { followRegistrationGate?: boolean } = {},
): Promise<ConnectSignedIn> {
  await callerLimit('complete', caller, SIGNIN_CALLS_PER_CALLER, 60);
  const { name, invite } = checkNewAccountInput(input);
  let row: SigninRow;
  let via: 'link' | 'email' | 'member' = 'link';
  if (input.token !== undefined) {
    row = await rowByLink(input.token);
    // Login CSRF: a link opened where the request was not made signs nobody in, and uses nothing up.
    if (!holdsCookie(row, bind)) refuse(403, 'BROWSER_MISMATCH', 'this link was not opened in the browser that asked; type the code on that computer');
    checkLive(row);
  } else {
    if (typeof input.code !== 'string' || !/^\d{6}$/.test(input.code)) return refuse(400, 'MALFORMED', 'code must be 6 digits');
    const found = await rowByBind(bind);
    if (!found) return refuse(403, 'NO_REQUEST', 'no sign-in was started in this browser');
    row = found;
    checkLive(row);
    via = await checkCode(row, input.code);
  }

  const followGate = opts.followRegistrationGate ?? CONNECT_SIGNUP_FOLLOWS_REGISTRATION_GATE;
  const out = await getDb().transaction().execute(async (trx) => {
    // One use: the row is locked, and a loser of a race sees it used.
    const { rows } = await sql<SigninRow>`select * from connect_signins where id = ${row.id} for update`.execute(trx);
    const locked = rows[0];
    if (!locked || locked.used_at !== null) return refuse(409, 'REQUEST_USED', 'this sign-in was already used');
    checkLive(locked);
    const acct = await accountIn(trx, locked.email, name, invite, followGate);
    if ('waitlist' in acct) return { waitlist: true as const, email: locked.email, name };
    if (acct.user.status === 'suspended') refuse(403, 'ACCOUNT_SUSPENDED', 'this account is suspended');
    // The administrator's code is used up here, in the same transaction as the session: one use, even in a race.
    if (via === 'member' && !(await consumeMemberSigninCode(acct.user.id, input.code as string, trx))) {
      refuse(409, 'REQUEST_USED', 'this code was already used');
    }
    const sessionToken = randomUUID();
    const now = nowSec();
    await sql`
      insert into sessions (token, user_id, kind, created_at, expires_at)
      values (${sessionToken}, ${acct.user.id}, ${CONNECT_SESSION_KIND}, ${now}, ${now + SESSION_TTL})
    `.execute(trx);
    await sql`
      update connect_signins set used_at = ${now}, user_id = ${acct.user.id}, session_hash = ${sha256Hex(sessionToken)}
      where id = ${locked.id}
    `.execute(trx);
    return {
      waitlist: false as const,
      signedIn: {
        sessionToken,
        sessionExpiresAt: now + SESSION_TTL,
        csrf: connectCsrfToken(sessionToken),
        port: locked.port,
        state: locked.state,
        code_challenge: locked.code_challenge,
        account: { name: acct.user.name, email: acct.user.email },
      } satisfies ConnectSignedIn,
    };
  }).catch(async (e: unknown) => {
    // The address is on the waiting list already (any state): this request ends here, as APPROVAL_REQUIRED does.
    if (e instanceof DeviceRouteError && e.code === 'WAITLISTED') await markWaitlisted(row.id);
    throw e;
  });
  if (out.waitlist) {
    // The gate wants approval: record the address (as verify-email does after the click) and refuse.
    // One statement: if the address got an entry meanwhile (a parallel completion, /register), it is WAITLISTED.
    const added = await addToWaitlistIfAbsent(out.email, out.name!);
    await markWaitlisted(row.id);
    if (!added) refuse(403, 'WAITLISTED', 'this address is already registered; we will be in touch');
    refuse(403, 'APPROVAL_REQUIRED', 'your address is on the waiting list; we will be in touch');
  }
  await clearCodeFails(row.email);
  return out.signedIn;
}

// ── authorize is bound to the sign-in ────────────────────────────────────────

export type AuthorizeBinding =
  | { ok: true; input: { port: string; state: string; code_challenge: string } }
  | { ok: false; code: string; port: number; state: string }
  | { ok: false; code: 'CONNECT_SIGNIN_REQUIRED'; port?: undefined; state?: undefined };

/**
 * /api/connect/authorize may use only what this session's sign-in stored (port, state, PKCE
 * challenge), and only once. A form that differs is refused, and so is a second authorize with the
 * same session. A refusal carries the STORED port and state (validated at start), never the form's.
 */
export async function claimConnectAuthorization(
  sessionToken: string,
  form: { port: unknown; state: unknown; code_challenge: unknown },
): Promise<AuthorizeBinding> {
  const { rows } = await sql<SigninRow>`select * from connect_signins where session_hash = ${sha256Hex(sessionToken)}`.execute(getDb());
  const row = rows[0];
  if (!row) return { ok: false, code: 'CONNECT_SIGNIN_REQUIRED' };
  const same =
    String(form.port) === String(row.port) && form.state === row.state && form.code_challenge === row.code_challenge;
  if (!same) return { ok: false, code: 'PARAMS_MISMATCH', port: row.port, state: row.state };
  const claimed = await sql`
    update connect_signins set authorized_at = ${nowSec()} where id = ${row.id} and authorized_at is null returning id
  `.execute(getDb());
  if (claimed.rows.length === 0) return { ok: false, code: 'ALREADY_AUTHORIZED', port: row.port, state: row.state };
  return { ok: true, input: { port: String(row.port), state: row.state, code_challenge: row.code_challenge } };
}

/** End a browser's Connect sign-in (dashboard logout): the session and the request row. */
export async function endConnectSignin(sessionToken: string | undefined, bind: string | undefined): Promise<void> {
  if (sessionToken) {
    await sql`delete from connect_signins where session_hash = ${sha256Hex(sessionToken)}`.execute(getDb());
    await sql`delete from sessions where token = ${sessionToken} and kind = ${CONNECT_SESSION_KIND}`.execute(getDb());
  }
  if (bind) {
    await sql`delete from connect_signins where cookie_hash = ${sha256Hex(bind)}`.execute(getDb());
  }
}

// ── status (read only) ───────────────────────────────────────────────────────

export type ConnectSigninStatus =
  | { stage: 'none' }
  | { stage: 'done' }
  | { stage: 'again'; csrf: string; account: { name: string; email: string }; request_expires_at: number }
  | { stage: 'waiting'; email: string; link_expires_at: number; request_expires_at: number; attempts_left: number }
  | { stage: 'waitlisted'; email: string; active: boolean }
  | {
      stage: 'signed_in';
      csrf: string;
      port: number;
      state: string;
      code_challenge: string;
      account: { name: string; email: string };
      request_expires_at: number;
    };

/** The Connect request a page names, when it names a valid one; anything else is no request. */
function requestOf(input: { port?: unknown; state?: unknown; code_challenge?: unknown } | undefined):
  { port: number; state: string; code_challenge: string } | null {
  if (!input || input.port === undefined || input.state === undefined || input.code_challenge === undefined) return null;
  try {
    const { port, state } = checkPortAndState(input.port, input.state);
    return { port, state, code_challenge: checkChallenge(input.code_challenge) };
  } catch {
    return null;
  }
}

function sameRequest(row: SigninRow, r: { port: number; state: string; code_challenge: string }): boolean {
  return Number(row.port) === r.port && row.state === r.state && row.code_challenge === r.code_challenge;
}

/**
 * The live, signed-in Connect session behind this browser's sign-in row, or null. Every one of: the row of the
 * bind cookie, used, holding THIS session, the session of kind connect-signin and not run out, its user not suspended.
 */
async function liveSignedIn(bind: string | undefined, sessionToken: string | undefined):
  Promise<{ row: SigninRow; user: User; sessionExpiresAt: number } | null> {
  const row = await rowByBind(bind);
  if (!row || row.used_at === null) return null;
  if (!row.user_id || !row.session_hash || !sessionToken || !safeEqual(row.session_hash, sha256Hex(sessionToken))) return null;
  const { rows } = await sql<{ expires_at: number }>`
    select expires_at from sessions where token = ${sessionToken} and kind = ${CONNECT_SESSION_KIND} and user_id = ${row.user_id}
  `.execute(getDb());
  if (!rows[0] || Number(rows[0].expires_at) <= nowSec()) return null;
  const user = await getUserById(row.user_id);
  if (!user || user.status === 'suspended') return null;
  return { row, user, sessionExpiresAt: Number(rows[0].expires_at) };
}

/**
 * For the waiting page and a reload. `sessionToken` is the Connect session cookie, if any. `current` is the
 * Connect request the page shows (its port, state and challenge from the gateway's link), if it names one.
 *
 * Why `current`: the bind cookie and the session outlive one Connect (15 minutes). A second Connect from a
 * gateway in the same browser carries a NEW state and challenge; answering from the stored row alone said
 * "done" for the earlier request and never offered the new one, so the gateway waited for good. Now "done"
 * is only ever about the request the page shows; a newer one gets "again" (one click).
 */
export async function connectSigninStatus(
  bind: string | undefined,
  sessionToken: string | undefined,
  current?: { port?: unknown; state?: unknown; code_challenge?: unknown },
): Promise<ConnectSigninStatus> {
  const asked = requestOf(current);
  const live = await liveSignedIn(bind, sessionToken);
  if (live && asked && !sameRequest(live.row, asked)) {
    return {
      stage: 'again',
      csrf: connectCsrfToken(sessionToken!),
      account: { name: live.user.name, email: live.user.email },
      request_expires_at: live.sessionExpiresAt,
    };
  }
  const row = await rowByBind(bind);
  if (!row || row.request_expires_at <= nowSec()) return { stage: 'none' };
  if (row.used_at === null && row.waitlisted_at !== null) {
    // This browser proved the address and its sign-in ended on the waiting list: never "waiting" again. Whether
    // the address now has an active account is told only here, to the browser that proved it.
    const user = await getUserByEmailCaseInsensitive(row.email);
    return { stage: 'waitlisted', email: row.email, active: !!user && user.status !== 'suspended' };
  }
  if (row.used_at === null) {
    if (row.link_expires_at <= nowSec() || row.attempts >= MAX_CODE_ATTEMPTS) return { stage: 'none' };
    return {
      stage: 'waiting',
      email: row.email,
      link_expires_at: row.link_expires_at,
      request_expires_at: row.request_expires_at,
      attempts_left: MAX_CODE_ATTEMPTS - row.attempts,
    };
  }
  if (!row.user_id || !row.session_hash || !sessionToken || !safeEqual(row.session_hash, sha256Hex(sessionToken))) return { stage: 'none' };
  const { rows } = await sql<{ expires_at: number }>`
    select expires_at from sessions where token = ${sessionToken} and kind = ${CONNECT_SESSION_KIND} and user_id = ${row.user_id}
  `.execute(getDb());
  if (!rows[0] || rows[0].expires_at <= nowSec()) return { stage: 'none' };
  const user = await getUserById(row.user_id);
  if (!user || user.status === 'suspended') return { stage: 'none' };
  if (row.authorized_at !== null) return { stage: 'done' };
  return {
    stage: 'signed_in',
    csrf: connectCsrfToken(sessionToken),
    port: row.port,
    state: row.state,
    code_challenge: row.code_challenge,
    account: { name: user.name, email: user.email },
    request_expires_at: row.request_expires_at,
  };
}

/**
 * One click for a newer Connect request (status "again"): the browser is still signed in for Connect
 * (same bind cookie, same live session) and its gateway started a new request. The sign-in row is re-bound to
 * THAT request (its port, state and challenge, validated as at start) with authorized_at cleared, so
 * /api/connect/authorize keeps every rule it had: it uses only what the row stores, and only once.
 * Needs the session's CSRF token: a cross-site page cannot re-bind a victim's sign-in.
 */
export async function continueConnectSignin(
  input: { port?: unknown; state?: unknown; code_challenge?: unknown; csrf?: unknown },
  bind: string | undefined,
  sessionToken: string | undefined,
  caller: string,
): Promise<ConnectSignedIn> {
  await callerLimit('continue', caller, SIGNIN_CALLS_PER_CALLER, 60);
  if (!sessionToken || !csrfMatches(sessionToken, input.csrf)) refuse(403, 'CSRF_INVALID', 'the Connect form is missing its token');
  const { port, state } = checkPortAndState(input.port, input.state);
  const code_challenge = checkChallenge(input.code_challenge);
  const live = await liveSignedIn(bind, sessionToken);
  if (!live) return refuse(401, 'CONNECT_SIGNIN_REQUIRED', 'sign in for Connect first');
  const asked = { port, state, code_challenge };
  if (sameRequest(live.row, asked)) {
    if (live.row.authorized_at !== null) refuse(409, 'ALREADY_AUTHORIZED', 'this Connect request was already authorized');
  } else {
    const moved = await sql`
      update connect_signins
         set port = ${port}, state = ${state}, code_challenge = ${code_challenge}, authorized_at = null,
             request_expires_at = ${live.sessionExpiresAt}
       where id = ${live.row.id} and session_hash = ${sha256Hex(sessionToken!)}
       returning id
    `.execute(getDb());
    if (moved.rows.length === 0) refuse(401, 'CONNECT_SIGNIN_REQUIRED', 'sign in for Connect first');
  }
  return {
    sessionToken: sessionToken!,
    sessionExpiresAt: live.sessionExpiresAt,
    csrf: connectCsrfToken(sessionToken!),
    port,
    state,
    code_challenge,
    account: { name: live.user.name, email: live.user.email },
  };
}

// ── http helpers shared by the routes ────────────────────────────────────────

/**
 * Every sign-in route is a same-origin JSON POST. What stops a foreign page from triggering a start or a
 * complete in the victim's browser (the login CSRF this file exists to stop) is `refuseCrossSite`: the
 * Origin and Sec-Fetch-Site headers a browser sends on every cross-site POST. The JSON content type is
 * required as a second line (a plain cross-site form cannot send it without a CORS preflight, and this
 * server answers no preflight), not as the defence itself. A client that sends neither header is not a
 * browser acting for a victim.
 */
export async function signinBody(request: NextRequest): Promise<{ body: Record<string, unknown>; caller: string }> {
  refuseCrossSite(request);
  const type = request.headers.get('content-type') ?? '';
  if (!/^application\/json\s*(;|$)/i.test(type)) refuse(400, 'MALFORMED', 'send application/json');
  return { body: await jsonBody(request), caller: callerKey(request) };
}

export function bindCookieOf(request: NextRequest): string | undefined {
  const v = request.cookies.get(connectCookieName(CONNECT_BIND_COOKIE, request))?.value;
  return v && v.length <= 128 ? v : undefined;
}

export function sessionCookieOf(request: NextRequest): string | undefined {
  return request.cookies.get(connectCookieName(CONNECT_SESSION_COOKIE, request))?.value;
}

export function noStore<T>(res: NextResponse<T>): NextResponse<T> {
  res.headers.set('Cache-Control', 'no-store');
  return res;
}

function cookieAttrs(request: NextRequest, maxAge: number) {
  // Over HTTPS Secure; the __Host- name (connect.ts) then also pins Path=/ and no Domain. A server given its address
  // (SUVEREN_PUBLIC_URL) follows that address, as the name does: http://localhost there is plain http, and a Secure cookie
  // from plain http is dropped by Safari (WebKit), so Connect never got past the email step there. Without a configured
  // address, production stays Secure (the request's own scheme cannot be trusted behind a proxy).
  const secure = isSecureRequest(request) || (process.env.NODE_ENV === 'production' && !process.env.SUVEREN_PUBLIC_URL);
  return { httpOnly: true, secure, sameSite: 'lax' as const, path: '/', maxAge };
}

export function setBindCookie(res: NextResponse, request: NextRequest, secret: string): void {
  res.cookies.set(connectCookieName(CONNECT_BIND_COOKIE, request), secret, cookieAttrs(request, REQUEST_TTL));
}

export function setSessionCookie(res: NextResponse, request: NextRequest, token: string): void {
  res.cookies.set(connectCookieName(CONNECT_SESSION_COOKIE, request), token, cookieAttrs(request, SESSION_TTL));
}
