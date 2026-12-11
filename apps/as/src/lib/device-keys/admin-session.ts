/**
 * The admin of the override routes (a review finding): a `browser` dashboard
 * session (cookie kind 'browser') of a server administrator (lib/server-admins.ts), opened with a passkey
 * (owner decision 2026-12-11, lib/admin-passkey.ts), nothing else. An email-link session (anyone who reads the admin's
 * mail), an account key (a script), a browser session opened with the account key and a device session are all
 * refused.
 */
import { sql } from 'kysely';
import { NextRequest } from 'next/server';
import { getDb } from '../db';
import { getUserById } from '../users';
import { refuse } from './errors';
import { keyOpenedSessionRefused } from '../session';
import { isServerAdmin } from '../server-admins';
import { ADMIN_PASSKEY } from '../member-texts';

/** The user of a `browser` dashboard session, nothing else (no email-link session, no API key, no device session). */
export async function requireBrowserSession(request: NextRequest, opts: { allowEmailLink?: boolean } = {}): Promise<string> {
  return (await browserSession(request, opts)).userId;
}

async function browserSession(request: NextRequest, opts: { allowEmailLink?: boolean }): Promise<{ userId: string; openedBy: string | null }> {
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
  return { userId: user.id, openedBy: row.opened_by };
}

export async function requireBrowserAdmin(request: NextRequest): Promise<string> {
  const { userId, openedBy } = await browserSession(request, {});
  if (!(await isServerAdmin(userId))) refuse(403, 'ADMIN_REQUIRED', 'admin access required');
  if (openedBy !== 'passkey') refuse(403, 'ADMIN_SIGNIN_REQUIRED', ADMIN_PASSKEY.inPerson);
  return userId;
}
