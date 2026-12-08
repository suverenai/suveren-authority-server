/**
 * The admin of the override routes (review of step 16, MEDIUM 3): a `browser` dashboard
 * session (cookie kind 'browser') of a user in ADMIN_USER_IDS, nothing else. An
 * email-link session (anyone who reads the admin's mail), an account key (a script) and a
 * device session are all refused. lib/auth.ts is left as it is.
 */
import { sql } from 'kysely';
import { NextRequest } from 'next/server';
import { getDb } from '../db';
import { getUserById } from '../users';
import { refuse } from './errors';
import { keyOpenedSessionRefused } from '../session';

/** The user of a `browser` dashboard session, nothing else (no email-link session, no API key, no device session). */
export async function requireBrowserSession(request: NextRequest, opts: { allowEmailLink?: boolean } = {}): Promise<string> {
  const token = request.cookies.get('hap-session')?.value;
  if (!token) refuse(401, 'BROWSER_SESSION_REQUIRED', 'sign in to the dashboard');
  const { rows } = await sql<{ user_id: string; expires_at: number; kind: string; opened_by: string | null }>`
    select user_id, expires_at, kind, opened_by from sessions where token = ${token}
  `.execute(getDb());
  const row = rows[0];
  // `allowEmailLink` (dashboard passkey registration, switch SUVEREN_API_KEY_RETIRE on only): an email-link session may
  // also start a passkey request. Nothing is stored that can sign in until a granting device approves.
  if (!row || (row.kind !== 'browser' && !(opts.allowEmailLink && row.kind === 'email-link')) || row.expires_at <= Math.floor(Date.now() / 1000)) {
    refuse(401, 'BROWSER_SESSION_REQUIRED', 'sign in to the dashboard');
  }
  const user = await getUserById(row.user_id);
  if (!user || user.status === 'suspended') refuse(401, 'BROWSER_SESSION_REQUIRED', 'sign in to the dashboard');
  // A retired account's key-opened session never gets here (validateSession's rule, same function).
  if (await keyOpenedSessionRefused(row.user_id, row.kind, row.opened_by)) refuse(401, 'BROWSER_SESSION_REQUIRED', 'sign in to the dashboard');
  return user.id;
}

export async function requireBrowserAdmin(request: NextRequest): Promise<string> {
  const userId = await requireBrowserSession(request);
  const adminIds = (process.env.ADMIN_USER_IDS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  if (!adminIds.includes(userId)) refuse(403, 'ADMIN_REQUIRED', 'admin access required');
  return userId;
}
