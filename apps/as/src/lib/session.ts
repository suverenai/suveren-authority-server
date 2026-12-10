/**
 * Session Store — Postgres (`sessions` table). See docs/data-model.md.
 *
 * TTL: 24 hours for browser sessions (the dashboard).
 *
 * Gateway sessions (sign-in from a Suveren Gateway with the API key) last 30
 * days. The gateway never stores the API key, so it cannot sign in again by
 * itself; a 24 h session left it looking signed in while every ticket request
 * failed. 30 days, revocable: each gateway session is tagged kind='gateway'
 * so suspension, deletion or a key change ends them all
 * (revokeGatewaySessions). When one ends, the gateway locks itself and says
 * why — it never keeps running on a dead session.
 *
 * Expiry is decided from the APPLICATION clock (Date.now()), never SQL now() —
 * see store-contract/README.md, "Rules the Postgres implementation must
 * respect".
 */

import { randomUUID } from 'crypto';
import { sql } from 'kysely';
import { getDb } from './db';
import { apiKeyRetireEnabled } from './device-keys/flag';

const SESSION_TTL = 24 * 60 * 60; // 24 hours in seconds
export const GATEWAY_SESSION_TTL = 30 * 24 * 60 * 60; // 30 days in seconds

export interface Session {
  userId: string;
  createdAt: number;
  expiresAt: number;
  /** The cookie session's kind ('browser', 'email-link' or 'gateway'); set by validateSession. */
  kind?: string;
  /** How the cookie session was opened; null for a session made before migration 037. Set by validateSession. */
  openedBy?: SessionOpenedBy | null;
}

/** How a cookie session was opened (sessions.opened_by, migration 037). */
export type SessionOpenedBy = 'apikey' | 'passkey' | 'email-link';

async function storeSession(userId: string, ttl: number, kind: 'browser' | 'gateway' | 'email-link', openedBy: SessionOpenedBy): Promise<{ token: string; session: Session }> {
  const token = randomUUID();
  const now = Math.floor(Date.now() / 1000);
  const session: Session = { userId, createdAt: now, expiresAt: now + ttl };

  await sql`
    insert into sessions (token, user_id, kind, created_at, expires_at, opened_by)
    values (${token}, ${userId}, ${kind}, ${session.createdAt}, ${session.expiresAt}, ${openedBy})
  `.execute(getDb());

  return { token, session };
}

/**
 * A dashboard session. `kind` 'email-link' marks a session opened from an
 * email link (welcome, verify-email), so the device-key routes can tell it
 * from one opened with the account key (lib/device-keys/enrolment.ts). Both
 * behave the same everywhere else.
 */
export async function createSession(userId: string, kind: 'browser' | 'email-link' = 'browser', openedBy: SessionOpenedBy = kind === 'email-link' ? 'email-link' : 'apikey'): Promise<string> {
  return (await storeSession(userId, SESSION_TTL, kind, openedBy)).token;
}

/** A 30-day session for a Suveren Gateway, listed under the user for revocation. */
export async function createGatewaySession(userId: string): Promise<{ token: string; expiresAt: number }> {
  // A gateway session is only ever opened with the account key (api/auth/session).
  const { token, session } = await storeSession(userId, GATEWAY_SESSION_TTL, 'gateway', 'apikey');
  return { token, expiresAt: session.expiresAt };
}

/**
 * End every gateway session of a user. Called on suspension, deletion and any
 * API-key change, so no gateway keeps acting for an account that changed.
 */
export async function revokeGatewaySessions(userId: string): Promise<number> {
  const { rows } = await sql<{ token: string }>`
    delete from sessions where user_id = ${userId} and kind = 'gateway' returning token
  `.execute(getDb());
  return rows.length;
}

/**
 * A cookie session (browser, email-link or gateway). A device session
 * (kind 'device', a bearer token from /api/devices/session) and a Connect
 * sign-in session (kind 'connect-signin', cookie hap-connect-session) are
 * never valid here: it is accepted only by the device-key routes
 * (lib/device-keys/device-session.ts → resolveDeviceAuth).
 */
export async function validateSession(token: string): Promise<Session | null> {
  const { rows } = await sql<{ user_id: string; created_at: number; expires_at: number; kind: string; opened_by: string | null }>`
    select user_id, created_at, expires_at, kind, opened_by from sessions where token = ${token} and kind not in ('device', 'connect-signin')
  `.execute(getDb());
  const row = rows[0];
  if (!row) return null;

  if (row.expires_at <= Math.floor(Date.now() / 1000)) {
    await sql`delete from sessions where token = ${token}`.execute(getDb());
    return null;
  }

  if (await keyOpenedSessionRefused(row.user_id, row.kind, row.opened_by)) return null;

  const openedBy = row.opened_by === 'apikey' || row.opened_by === 'passkey' || row.opened_by === 'email-link' ? row.opened_by : null;
  return { userId: row.user_id, createdAt: row.created_at, expiresAt: row.expires_at, kind: row.kind, openedBy };
}

/**
 * API key retirement (switch on): a retired account's key-opened browser or gateway session is refused, and so is
 * one whose origin is unknown (opened_by null, made before migration 037). Passkey and email-link sessions stand.
 * Fail closed: a missing account counts as refused. Switch off: never refuses (exactly as before).
 */
export async function keyOpenedSessionRefused(userId: string, kind: string, openedBy: string | null): Promise<boolean> {
  if (!apiKeyRetireEnabled()) return false;
  if (openedBy === 'passkey' || openedBy === 'email-link') return false;
  if (openedBy === null && kind !== 'browser' && kind !== 'gateway') return false;
  const { rows } = await sql<{ api_key_retired_at: number | string | null }>`select api_key_retired_at from users where id = ${userId}`.execute(getDb());
  if (!rows[0]) return true;
  return rows[0].api_key_retired_at != null;
}

export async function deleteSession(token: string): Promise<void> {
  await sql`delete from sessions where token = ${token}`.execute(getDb());
}
