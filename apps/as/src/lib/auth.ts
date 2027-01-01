/**
 * Auth Resolution — called in route handlers (not edge middleware).
 *
 * Priority: session cookie → X-API-Key → (only with SUVEREN_DEVICE_KEYS=on) device
 * session bearer token. All resolve to a REGISTERED user
 * record, so every authenticated identity is one this AS issued.
 *
 * There is deliberately no "external token" path. An `x-github-token`
 * header used to mint a synthetic user from the token's first 8 characters
 * without validating the token against any provider — i.e. any string in that
 * header authenticated as a stable identity, which could then attest and
 * collect receipts. It was removed; unknown headers now yield null.
 * Returns the authenticated user, or null when nothing authenticates.
 */

import { NextRequest, NextResponse } from 'next/server';
import { validateSession, type SessionOpenedBy } from './session';
import { getUserByApiKey, getUserById, type User } from './users';
import { sql } from 'kysely';
import { getDb } from './db';
import { deviceKeysEnabled, apiKeyRetireEnabled } from './device-keys/flag';
import { resolveDeviceAuth, touchPhoneSession } from './device-keys/device-session';
import { DeviceRouteError } from './device-keys/errors';
import { crossSiteText, ownOrigins } from './device-keys/enrolment';
import { PASSKEY_TEXTS } from './device-keys/passkey-texts';
import { isServerAdmin } from './server-admins';
import { ADMIN_PASSKEY } from './member-texts';

export interface AuthResult {
  userId: string;
  user: User;
  did: string;
  authMode: 'session' | 'apikey' | 'device';
  /** Set only for authMode 'device': the signing key of the signed-in device. */
  deviceKeyId?: string;
  /** Set only for authMode 'device': 'gateway' (a computer) or 'approve-app' (a phone). */
  deviceKind?: 'gateway' | 'approve-app';
  /** Set only for authMode 'device': the bearer token (to refresh a phone's idle clock after an allowed write). */
  deviceToken?: string;
  /** Set only for authMode 'session': the cookie session's kind ('browser', 'email-link' or 'gateway'). */
  sessionKind?: string;
  /** Set only for authMode 'session': how the cookie session was opened (null: made before migration 037). */
  openedBy?: SessionOpenedBy | null;
}

export async function resolveAuth(request: NextRequest): Promise<AuthResult | null> {
  // 1. Session cookie
  const sessionToken = request.cookies.get('hap-session')?.value;
  if (sessionToken) {
    const session = await validateSession(sessionToken);
    if (session) {
      const user = await getUserById(session.userId);
      // A suspended account is refused on the session path too, not only for
      // API keys: gateway sessions last 30 days and must not outlive a suspension.
      if (user && user.status !== 'suspended') {
        return { userId: user.id, user, did: user.did, authMode: 'session', sessionKind: session.kind, openedBy: session.openedBy ?? null };
      }
    }
  }

  // 2. API key
  const apiKey = request.headers.get('x-api-key');
  if (apiKey) {
    const user = await getUserByApiKey(apiKey);
    if (user) {
      if (user.status === 'suspended') return null;
      // A retired key (switch on) does not authenticate; fall through to the device Bearer path below.
      if (!(apiKeyRetireEnabled() && user.apiKeyRetiredAt !== undefined)) {
        return { userId: user.id, user, did: user.did, authMode: 'apikey' };
      }
    }
  }

  // 3. Device session: `Authorization: Bearer`, only
  // while SUVEREN_DEVICE_KEYS=on. With the flag off this branch is not reached
  // and the function behaves exactly as before. A cookie or API key that
  // authenticated has already returned above, so a request carrying both is
  // still the legacy identity.
  if (deviceKeysEnabled()) {
    let device: Awaited<ReturnType<typeof resolveDeviceAuth>>;
    try {
      device = await resolveDeviceAuth(request);
    } catch (e) {
      // A phone session past its limit (a write, or any call after the idle hour): the same answer the device routes give (401 SESSION_EXPIRED).
      if (e instanceof DeviceRouteError && e.code === 'SESSION_EXPIRED') throw new AuthError(e.message, 'SESSION_EXPIRED');
      throw e;
    }
    if (device) {
      const { rows } = await sql<{ kind: string }>`select kind from devices where key_id = ${device.keyId}`.execute(getDb());
      const kind = rows[0]?.kind;
      if (kind === 'gateway' || kind === 'approve-app') {
        return { userId: device.userId, user: device.user, did: device.user.did, authMode: 'device', deviceKeyId: device.keyId, deviceKind: kind, deviceToken: device.token };
      }
    }
  }

  // No other path. An unvalidated external-provider token is not an identity —
  // see the file header. Fail closed.
  return null;
}

export async function requireAuth(request: NextRequest): Promise<AuthResult> {
  const auth = await resolveAuth(request);
  if (!auth) {
    throw new AuthError('Authentication required');
  }
  if (auth.authMode === 'device' && auth.deviceKind === 'approve-app') {
    const url = new URL(request.url);
    if (!approveAppMayCall(request.method, url.pathname)) {
      throw new AuthError('A phone session can read and decide proposals only.', 'DEVICE_KIND_NOT_ALLOWED');
    }
    // An allowed write counts as use for the phone's idle clock; a refused one does not.
    if (auth.deviceToken && request.method !== 'GET' && request.method !== 'HEAD') await touchPhoneSession(auth.deviceToken);
  }
  await refuseEmailLinkWrite(auth, request.method);
  refuseCrossSiteCookieWrite(auth, request);
  return auth;
}

/**
 * Security review A6-5: a write authorised by the dashboard cookie must come from this server's own pages. The cookie is
 * SameSite=strict, which stops other sites but not a page on the same site (a sibling subdomain such as the phone-app host,
 * or script injected there), and a `text/plain` POST needs no preflight. The same test the admin and enrolment routes apply
 * (`refuseCrossSite`): a browser's `Sec-Fetch-Site` other than same-origin, or an `Origin` that is not one of ours, is refused.
 * A program sends neither (the e2e suite, a script), so it passes; a gateway's own session (kind 'gateway') is exempt; the phone app sends no cookie
 * (bearer token, `credentials: 'omit'`) and the API key and bearer paths are not touched. Reads are not touched.
 */
export function refuseCrossSiteCookieWrite(auth: Pick<AuthResult, 'authMode' | 'sessionKind'>, request: NextRequest): void {
  if (auth.authMode !== 'session') return;
  // A gateway's session (kind 'gateway', opened only with the API key and the gateway's version header, kept in the gateway's
  // vault, never in a browser) is not the same-site attack: the gateway page's own requests reach the AS through the control
  // plane's proxy with the page's Origin (http://localhost:<port>) and that cookie swapped in. Left alone, as before.
  if (auth.sessionKind === 'gateway') return;
  const method = request.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') return;
  const site = request.headers.get('sec-fetch-site');
  const origin = request.headers.get('origin');
  if ((site && site !== 'same-origin') || (origin && !ownOrigins(request).includes(origin))) {
    throw new AuthError(crossSiteText(), 'CROSS_SITE');
  }
}

/**
 * Device keys: an email-link session alone changes nothing. With the switch on,
 * a write (anything but GET/HEAD) from an email-link dashboard session of an account WITH a device chain is refused
 * (`EMAIL_LINK_READ_ONLY`). Accounts without a chain, and the switch off, are unchanged. Gateways never hold an
 * email-link session (only /api/auth/welcome and /api/auth/verify-email open one), so no gateway call changes. The
 * three exceptions (enrolment code, identity reset, recovery) check their email-link session themselves and
 * never pass through here.
 */
export async function refuseEmailLinkWrite(auth: Pick<AuthResult, 'authMode' | 'sessionKind' | 'userId'>, method: string): Promise<void> {
  if (!deviceKeysEnabled() || auth.authMode !== 'session' || auth.sessionKind !== 'email-link' || method === 'GET' || method === 'HEAD') return;
  if (await emailLinkMayNotWrite(auth.userId)) throw new AuthError(PASSKEY_TEXTS.emailLinkReadOnly, 'EMAIL_LINK_READ_ONLY');
}

/** True when the account has a device chain (so its email-link session only reads). */
export async function emailLinkMayNotWrite(userId: string): Promise<boolean> {
  const { rows } = await sql<{ one: number }>`select 1 as one from device_chain_entries where user_id = ${userId} limit 1`.execute(getDb());
  return rows.length > 0;
}

export class AuthError extends Error {
  constructor(message: string, readonly code?: string) {
    super(message);
    this.name = 'AuthError';
  }
}

/**
 * What a phone session (`approve-app`) may do: read proposals, and approve,
 * reject, resolve or withdraw one, and pass a proposal's content key on to another device of the same person (`wraps`,
 * device keys; the route itself refuses a wrap for anyone else's device). Everything else is refused (default deny):
 * a phone never submits, creates or revokes a mandate, changes a key, or
 * reads anything beyond proposals, one authorization by id (`GET /api/mandates`), its own person's authorizations
 * (`GET /api/mandates/mine`, device keys on), the pairing mailbox (`/api/devices/pairings`, exactly those)
 * a computer's change requests (`/api/devices/confirmations`, read and answer), and, for the shared pages, its own
 * tickets (`/api/tickets/mine`) and one of its own authorizations' summary (`/api/authorizations/:id`).
 * Gateway sessions are not limited here.
 */
export function approveAppMayCall(method: string, pathname: string): boolean {
  if (method === 'GET') {
    // The pairing mailbox: the id is the capability; a phone that admits a computer polls it.
    return /^\/api\/proposals(\/[^/]+)?\/?$/.test(pathname)
      || /^\/api\/devices\/pairings\/[^/]+\/?$/.test(pathname)
      // A computer's change request waiting for this phone.
      || /^\/api\/devices\/confirmations(\/[^/]+)?\/?$/.test(pathname)
      // One authorization by id (`?authorization_id=`), already limited to the caller's own person by getAuthorizationForCaller.
      // Not the sub-routes (`pending`, `:id/body`, ...).
      || /^\/api\/mandates\/?$/.test(pathname)
      // The caller's OWN authorizations (the list the gateway reads), so the phone can end one of its person's mandates
      // The route lists only the caller's own (getUserAuthorizationIds); device keys on only.
      || (deviceKeysEnabled() && /^\/api\/mandates\/mine\/?$/.test(pathname))
      // The shared pages (one UI for all devices), read-only and each limited to the caller by its
      // route: the caller's own tickets; one authorization's summary and usage (its creator or an active member of its group
      // only). Not the sub-routes (`/api/authorizations/:id/intent`, `/revoke`, ...).
      || /^\/api\/tickets\/mine\/?$/.test(pathname)
      || /^\/api\/authorizations\/[^/]+\/?$/.test(pathname);
  }
  if (method === 'POST') {
    return /^\/api\/proposals\/[^/]+\/(approve|reject|resolve|withdraw|wraps)\/?$/.test(pathname)
      // Pairing: open a mailbox as the admitting phone, send a message, store a joining phone's passkey.
      || /^\/api\/devices\/pairings\/?$/.test(pathname)
      || /^\/api\/devices\/pairings\/[^/]+\/(messages|passkey)\/?$/.test(pathname)
      // The phone's signed answer to a computer's change request.
      || /^\/api\/devices\/confirmations\/[^/]+\/answer\/?$/.test(pathname);
  }
  return false;
}

/** The answer for an AuthError: 401, or 403 with its code when the identity is fine but the session kind is not allowed here. */
export function authErrorResponse(error: AuthError): NextResponse {
  if (error.code === 'SESSION_EXPIRED') {
    return NextResponse.json({ approved: false, errors: [{ code: error.code, message: error.message }], error: error.message }, { status: 401 });
  }
  if (error.code) {
    return NextResponse.json({ approved: false, errors: [{ code: error.code, message: error.message }], error: error.message }, { status: 403 });
  }
  return unauthorizedResponse();
}

/**
 * The answer of the routes that turn every AuthError into a 401: still 401, with the same body, except the
 * email-link refusal (`403 EMAIL_LINK_READ_ONLY`, switch on only), so no other caller's status changes. A phone session past
 * its idle hour keeps its 401 and carries its code (`SESSION_EXPIRED`), as on every other route; only a phone ever gets it.
 */
export function authErrorOr401(error: AuthError, message?: string): NextResponse {
  return error.code === 'EMAIL_LINK_READ_ONLY' || error.code === 'CROSS_SITE' || error.code === 'SESSION_EXPIRED' ? authErrorResponse(error) : unauthorizedResponse(message);
}

export function unauthorizedResponse(message = 'Authentication required'): NextResponse {
  return NextResponse.json({ error: message }, { status: 401 });
}

export function forbiddenResponse(message: string): NextResponse {
  return NextResponse.json({ error: message }, { status: 403 });
}

export async function requireAdmin(request: NextRequest): Promise<AuthResult> {
  const auth = await requireAuth(request);
  // A device session is a gateway or a phone acting for the person, never the
  // operator: admin routes accept the dashboard cookie and the API key only.
  if (auth.authMode === 'device') {
    throw new AuthError('Admin access required');
  }
  // ADMIN_USER_IDS; self-hosted also the administrators granted in the database (lib/server-admins.ts).
  if (!(await isServerAdmin(auth.userId))) {
    throw new AuthError('Admin access required');
  }
  return auth;
}

/**
 * The administrator in person: `requireAdmin` AND a `browser` dashboard session opened with a passkey
 * (`opened_by` 'passkey', api/passkeys/login). Owner decision 2026-12-11, both editions (lib/admin-passkey.ts).
 * Refused with 403 ADMIN_SIGNIN_REQUIRED: the API key header, a browser session opened with the API key (before or after
 * the account has a passkey), an email-link session (whoever reads the administrator's mail), a session from before
 * migration 037 (origin unknown), a device session and a gateway's session. A passkey needs the person's own device,
 * so no program holding the key (an AI agent among them) reaches these actions.
 */
export async function requireAdminInPerson(request: NextRequest): Promise<AuthResult> {
  const auth = await requireAdmin(request);
  if (auth.authMode !== 'session' || auth.sessionKind !== 'browser' || auth.openedBy !== 'passkey') {
    throw new AuthError(ADMIN_IN_PERSON_TEXT, 'ADMIN_SIGNIN_REQUIRED');
  }
  return auth;
}

export const ADMIN_IN_PERSON_TEXT = ADMIN_PASSKEY.inPerson;
