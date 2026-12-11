/**
 * Self-hosted: a one-time sign-in code the administrator hands to a team member (owner decision 2026-12-11).
 *
 * Why. Connecting a gateway needs the Connect sign-in (lib/device-keys/connect-signin.ts): the person types their
 * email address on the Connect page and gets a link and a 6-digit code by email. A self-hosted server may have no
 * email (EMAIL_TRANSPORT=none). The dashboard login link the admin can copy today (`send-login`) opens a dashboard
 * session only; Connect refuses that session (connect.ts, CONNECT_SESSION_KIND). So without email nobody could
 * connect a gateway.
 *
 * What. The administrator makes a code for one account (admin dashboard, or `suveren-as create-user`). The member
 * starts Connect as always, types their email address, and types this code where the emailed code goes. Nothing
 * else changes in Connect: the request is still bound to the browser that asked, the wrong tries are counted by the
 * same SQL counters (3 wrong per address per day, 5 per request), and the session made is the same.
 *
 *  - 6 digits, so it fits the Connect page's code field. Its guessing defence is the Connect counters above.
 *  - Bound to exactly one account: only a SHA-256 of `<account id>:<code>` is stored, and it is checked only for the
 *    account whose address the Connect request names.
 *  - One use: the row is deleted in the transaction that makes the Connect session.
 *  - 24 hours. One open code per account; a new one replaces it. The admin sees that a code is open (not the code)
 *    and can cancel it.
 *  - Making a code ends the address's wrong-try lock, so a stranger's wrong guesses cannot shut a member out.
 *  - One company only. A multi-company server never makes or accepts one (the Connect check runs only with SUVEREN_MULTI_COMPANY off).
 *
 * The code is returned once, to the admin route or the command that made it. No other code path reads it back.
 */
import { createHash, randomInt, timingSafeEqual } from 'crypto';
import { sql } from 'kysely';
import { getDb, type Executor } from './db';
import { isOneCompany } from './config';

export const MEMBER_CODE_TTL = 24 * 60 * 60; // seconds

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

function codeHash(userId: string, code: string): string {
  return createHash('sha256').update(`${userId}:${code}`, 'utf8').digest('hex');
}

function addressHash(email: string): string {
  return createHash('sha256').update(email.trim().toLowerCase(), 'utf8').digest('hex');
}

export interface OpenMemberCode {
  createdAt: number;
  expiresAt: number;
  createdBy: string | null;
}

/**
 * Make a new code for the account, replacing any open one. Returns the code: the one and only time it exists in
 * plain text. `createdBy`: the administrator's account id, or null for the `suveren-as` command.
 */
export async function issueMemberSigninCode(
  userId: string,
  createdBy: string | null,
): Promise<{ code: string; expiresAt: number }> {
  if (!isOneCompany) throw new Error('member sign-in codes exist only on a self-hosted server');
  const code = String(randomInt(0, 1_000_000)).padStart(6, '0');
  const now = nowSec();
  const expiresAt = now + MEMBER_CODE_TTL;
  await getDb().transaction().execute(async (trx) => {
    const { rows } = await sql<{ email: string }>`select email from users where id = ${userId}`.execute(trx);
    if (!rows[0]) throw new Error('no such account');
    await sql`
      insert into member_signin_codes (user_id, code_hash, created_by, created_at, expires_at)
      values (${userId}, ${codeHash(userId, code)}, ${createdBy}, ${now}, ${expiresAt})
      on conflict (user_id) do update
        set code_hash = excluded.code_hash, created_by = excluded.created_by,
            created_at = excluded.created_at, expires_at = excluded.expires_at
    `.execute(trx);
    // The administrator vouches for this person now: wrong guesses by anyone else no longer lock the address.
    await sql`delete from connect_signin_events where address_hash = ${addressHash(rows[0].email)} and kind = 'code_fail'`.execute(trx);
  });
  return { code, expiresAt };
}

/** Cancel the account's open code. True when there was one. */
export async function revokeMemberSigninCode(userId: string): Promise<boolean> {
  const { rows } = await sql<{ user_id: string }>`delete from member_signin_codes where user_id = ${userId} returning user_id`.execute(getDb());
  return rows.length > 0;
}

/** The open (unexpired) codes by account id: when made, until when, by whom. Never the code. */
export async function openMemberSigninCodes(): Promise<Map<string, OpenMemberCode>> {
  const { rows } = await sql<{ user_id: string; created_at: string; expires_at: string; created_by: string | null }>`
    select user_id, created_at, expires_at, created_by from member_signin_codes where expires_at > ${nowSec()}
  `.execute(getDb());
  return new Map(rows.map((r) => [r.user_id, { createdAt: Number(r.created_at), expiresAt: Number(r.expires_at), createdBy: r.created_by }]));
}

/** Is `code` the open, unexpired code of account `userId`? Reads only; changes nothing. Always false on a multi-company server. */
export async function memberCodeMatches(userId: string, code: string, db: Executor = getDb()): Promise<boolean> {
  if (!isOneCompany) return false;
  const { rows } = await sql<{ code_hash: string }>`
    select code_hash from member_signin_codes where user_id = ${userId} and expires_at > ${nowSec()}
  `.execute(db);
  if (!rows[0]) return false;
  const a = Buffer.from(rows[0].code_hash);
  const b = Buffer.from(codeHash(userId, code));
  return a.length === b.length && timingSafeEqual(a, b);
}

/**
 * Use the code up, inside the transaction that makes the Connect session. True when this call used it; false when it
 * was used, cancelled, replaced or ran out meanwhile (the caller then refuses and the transaction rolls back).
 */
export async function consumeMemberSigninCode(userId: string, code: string, trx: Executor): Promise<boolean> {
  const { rows } = await sql<{ user_id: string }>`
    delete from member_signin_codes
     where user_id = ${userId} and code_hash = ${codeHash(userId, code)} and expires_at > ${nowSec()}
    returning user_id
  `.execute(trx);
  return rows.length > 0;
}
