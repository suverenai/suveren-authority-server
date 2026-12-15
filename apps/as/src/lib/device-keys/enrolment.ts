/**
 * One-time enrolment codes for `genesis`.
 *
 * 128 random bits, 10 minutes, one use; only the SHA-256 is stored.
 *
 * Issued only to a dashboard session that came from an email link
 * (sessions.kind = 'email-link', set by /api/auth/welcome and
 * /api/auth/verify-email). Not to a gateway session, and not to a session
 * opened with the account key: whoever holds the account key must not be able
 * to give the account a new root DID. Connect, which binds the code to
 * the gateway's key, is in connect.ts.
 */
import { randomBytes } from 'crypto';
import { sql } from 'kysely';
import { NextRequest } from 'next/server';
import { b64uEncode } from '@humanagencyp/hap-core/device-keys';
import { getDb } from '../db';
import { getUserById, type User } from '../users';
import { hashEnrolmentCode } from './chain-store';
import { refuse } from './errors';
import { SITE_URL, isProductSite } from '../config';
import { applyDueResets } from './identity-reset';

export const ENROLMENT_CODE_TTL = 10 * 60; // seconds

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

/** The user of an email-link dashboard session, or null. */
export async function emailLinkSessionUser(request: NextRequest): Promise<User | null> {
  const token = request.cookies.get('hap-session')?.value;
  if (!token) return null;
  const { rows } = await sql<{ user_id: string; expires_at: number }>`
    select user_id, expires_at from sessions where token = ${token} and kind = 'email-link'
  `.execute(getDb());
  const row = rows[0];
  if (!row || row.expires_at <= nowSec()) return null;
  const user = await getUserById(row.user_id);
  if (!user || user.status === 'suspended') return null;
  return user;
}

export async function issueEnrolmentCode(userId: string): Promise<{ code: string; expires_at: number }> {
  await applyDueResets(userId); // after a new root DID took effect the account has no chain and may enrol again
  const { rows } = await sql<{ root_did: string | null }>`select root_did from users where id = ${userId}`.execute(getDb());
  if (rows[0]?.root_did) refuse(409, 'CHAIN_EXISTS', 'this account already has a device chain');
  const code = b64uEncode(new Uint8Array(randomBytes(16)));
  const expiresAt = nowSec() + ENROLMENT_CODE_TTL;
  await sql`
    insert into enrolment_codes (code_hash, user_id, expires_at) values (${hashEnrolmentCode(code)}, ${userId}, ${expiresAt})
  `.execute(getDb());
  return { code, expires_at: expiresAt };
}

/**
 * Refuse a request a browser sent from another origin. Used wherever a cookie
 * (not a bearer token) is what authorises a write: a cookie is sent along with
 * a cross-site form post, a bearer token is not. Requests without these headers
 * (a program, not a browser) pass: they cannot be steered by a web page.
 */
export function refuseCrossSite(request: NextRequest): void {
  const site = request.headers.get('sec-fetch-site');
  if (site && site !== 'same-origin') refuse(403, 'CROSS_SITE', crossSiteText());
  const origin = request.headers.get('origin');
  if (origin && !ownOrigins(request).includes(origin)) refuse(403, 'CROSS_SITE', crossSiteText());
}

/**
 * The CROSS_SITE refusal text. The account holder sees it as is on the passkey page. Suveren's product site
 * (SUVEREN_PRODUCT_SITE=on): unchanged. A company's server (approved 2026-12-10): names the one address that works, because a proxy set-up that differs from
 * SUVEREN_PUBLIC_URL is the likely cause there.
 */
export function crossSiteText(): string {
  return !isProductSite
    ? `Request refused. Open this page at ${SITE_URL} and try again. If it happens again, contact your administrator.`
    : 'this must be sent from suveren.ai itself';
}

/**
 * The origins this Authority Server's own pages are served from: the one the request reached, and the operator's configured
 * public address (SITE_URL). Behind a TLS-terminating reverse proxy (a self-hosted install, a dev lane behind Tailscale) Next
 * sees `http://host` while the browser's Origin is `https://host`; the configured address is what the pages really live at.
 * Never derived from request headers such as X-Forwarded-Proto/Host: a client could send those.
 */
export function ownOrigins(request: NextRequest): string[] {
  const out = [request.nextUrl.origin];
  try {
    const configured = new URL(SITE_URL).origin;
    if (configured !== 'null' && !out.includes(configured)) out.push(configured);
  } catch { /* an unparseable SITE_URL adds nothing */ }
  return out;
}
