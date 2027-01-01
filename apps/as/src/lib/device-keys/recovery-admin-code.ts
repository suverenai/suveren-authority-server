/**
 * Self-hosted without email: the administrator's one-time code for ONE waiting change made with the master code.
 *
 * Why. A root-signed entry (`reset`, `rotate-root`, `set`) is staged by the gateway and appended only after the single-use
 * link mailed to the account was opened (recovery.ts). On a server whose mail reaches nobody that means no recovery, no
 * new master code, no Touch ID key. Here the administrator confirms the person instead, as for the one-time sign-in code
 * (lib/member-signin-code.ts).
 *
 * What. The entry waits as always. The administrator sees whose account it is, which kind of change, and when it was asked
 * (admin dashboard, or `suveren-as recovery-code` on the server), makes a code for it and hands it to the person. The person
 * types it on the /recover page their own gateway opened. That mints exactly the session the mailed link would have minted:
 * bound to this one hand-off, in this browser. Everything after it (the confirm page, CSRF, the claim, the append) is the same.
 *
 *  - Replaces the EMAIL proof only. The root signature is verified at the stage and again at the append. The administrator
 *    never holds the hand-off id (the server stores only its hash), so a code alone opens nothing, and the entry cannot be changed.
 *  - Only where `recoveryByAdminCode()`: one company AND a transport that reaches nobody (`none`, `console`), both read from
 *    the server's own settings. A request cannot choose it. SMTP or Brevo that fails is NOT "without email": the stage is
 *    refused there (MAIL_FAILED) and no code helps.
 *  - 8 digits, not 6: the pages already show a 6-digit number to compare, and the two must not be confused.
 *  - Stored as an HMAC under a key derived from the signing key: reading the database does not give the code.
 *  - The administrator compares a 6-digit number (recovery.ts confirmCodeOf) with the one the person reads from their own gateway
 *    page: of two people who started a change for the same account, only the one who asked has it. Six digits can be ground by
 *    whoever builds the entry and heard the number, so an entry that replaced another one in its 10 minutes says so to them.
 *  - Bound to one staged entry: the hash covers the hand-off. An entry replaced by a newer one leaves its code worthless.
 *  - One use; it ends with the hand-off (at most 10 minutes); MAX_TRIES typed codes per hand-off, counted in the database
 *    before the comparison, so a database error refuses. A new code gives no new tries.
 *  - Made, used, and given up after MAX_TRIES wrong codes: all in the administrator log (server_admin_events). The code itself is returned once and never logged.
 */
import { createHash, createHmac, randomBytes, randomInt, timingSafeEqual } from 'crypto';
import { sql } from 'kysely';
import { getDb, type Executor } from '../db';
import { isOneCompany } from '../config';
import { emailDeliversToRecipient } from '../email';
import { getPrivateKeyBytes } from '../keys';
import { logAdminEvent } from '../server-admins';

export type RecoveryKind = 'reset' | 'rotate-root' | 'set';
export const MAX_TRIES = 5;

/** Whether this server confirms a change made with the master code by the administrator's code instead of an email link. */
export function recoveryByAdminCode(): boolean {
  return isOneCompany && !emailDeliversToRecipient();
}

const nowSec = (): number => Math.floor(Date.now() / 1000);
const sha = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex');
/**
 * Keyed (HMAC), not a plain hash: 8 digits are tried through in seconds, and the key is not in the database. The key is derived
 * from the server's signing key, for this one use.
 */
async function codeHash(idHash: string, code: string): Promise<string> {
  const key = createHmac('sha256', await getPrivateKeyBytes()).update('suveren-recovery-admin-code-v1', 'utf8').digest();
  return createHmac('sha256', key).update(`${idHash}:${code}`, 'utf8').digest('hex');
}

export interface WaitingRecovery {
  userId: string;
  name: string;
  email: string;
  kind: RecoveryKind;
  /** A recovery whose new computer brings its own check key: it can give mandates at once. */
  givesMandates: boolean;
  startedAt: number;
  expiresAt: number;
  /** Names the staged entry for the "make a code" request: the code is for what the administrator saw, or refused. */
  entryHash: string;
  codeMade: boolean;
  /** Another entry of this account was still waiting when this one came: the person started twice, or somebody else did. Stays as long as this one waits. */
  replacedAnother: boolean;
}

/** The changes that wait for a code. Never the device's name (free text of whoever staged the entry), never the hand-off's hash. */
export async function waitingRecoveries(userId?: string): Promise<WaitingRecovery[]> {
  if (!recoveryByAdminCode()) return [];
  const { rows } = await sql<{ user_id: string; name: string; email: string; op: RecoveryKind; gives: boolean; created_at: string; expires_at: string; entry_hash: string; made: boolean; again: boolean }>`
    select h.user_id, u.name, u.email, h.entry->>'op' as op, coalesce(jsonb_typeof(h.entry->'device'->'check'), 'null') <> 'null' as gives, h.created_at, h.expires_at, h.entry_hash, (c.handoff_id_hash is not null) as made,
           exists (select 1 from recovery_handoffs o where o.user_id = h.user_id and o.status = 'replaced' and o.id_hash <> h.id_hash and o.expires_at > h.created_at) as again
      from recovery_handoffs h join users u on u.id = h.user_id
      left join recovery_admin_codes c on c.handoff_id_hash = h.id_hash
     where h.status = 'staged' and h.link_used_at is null and h.expires_at > ${nowSec()} and h.code_tries < ${MAX_TRIES}
       and coalesce(u.status, 'active') <> 'suspended'
       ${userId === undefined ? sql`` : sql`and h.user_id = ${userId}`}
     order by h.created_at
  `.execute(getDb());
  return rows.map((r) => ({
    userId: r.user_id, name: r.name, email: r.email, kind: r.op, givesMandates: r.gives, startedAt: Number(r.created_at), expiresAt: Number(r.expires_at),
    entryHash: r.entry_hash, codeMade: r.made, replacedAnother: r.again,
  }));
}

/**
 * Make the code for the account's waiting entry `entryHash`; null when that entry does not wait (any more). The one and only
 * time the code exists in plain text. `by`: the administrator's account id, or null for the `suveren-as` command.
 */
export async function issueRecoveryCode(userId: string, entryHash: string, by: string | null): Promise<{ code: string; expiresAt: number; kind: RecoveryKind } | null> {
  if (!recoveryByAdminCode()) return null;
  const code = String(randomInt(0, 100_000_000)).padStart(8, '0');
  const now = nowSec();
  // Read before the transaction, so no file or key work runs under the row lock.
  const { rows: staged } = await sql<{ id_hash: string }>`
    select id_hash from recovery_handoffs where user_id = ${userId} and entry_hash = ${entryHash} and status = 'staged'
  `.execute(getDb());
  if (!staged[0]) return null;
  const hash = await codeHash(staged[0].id_hash, code);
  return getDb().transaction().execute(async (trx) => {
    const { rows } = await sql<{ id_hash: string; expires_at: string; op: RecoveryKind; email: string }>`
      select h.id_hash, h.expires_at, h.entry->>'op' as op, u.email
        from recovery_handoffs h join users u on u.id = h.user_id
       where h.id_hash = ${staged[0].id_hash} and h.status = 'staged' and h.link_used_at is null
         and h.expires_at > ${now} and h.code_tries < ${MAX_TRIES} and coalesce(u.status, 'active') <> 'suspended'
       for update of h
    `.execute(trx);
    const h = rows[0];
    if (!h) return null;
    const expiresAt = Number(h.expires_at);
    await sql`
      insert into recovery_admin_codes (handoff_id_hash, code_hash, created_by, created_at, expires_at)
      values (${h.id_hash}, ${hash}, ${by}, ${now}, ${expiresAt})
      on conflict (handoff_id_hash) do update
        set code_hash = excluded.code_hash, created_by = excluded.created_by, created_at = excluded.created_at, expires_at = excluded.expires_at
    `.execute(trx);
    await logAdminEvent(trx, 'recovery-code', userId, h.email, by, h.op);
    return { code, expiresAt, kind: h.op };
  });
}

export type UseCodeResult =
  | { ok: true; session: string; expiresAt: number }
  /** `wrong`: typed wrong, or no code was made yet. `gone`: used, replaced, ran out or too many tries: only a new start helps. */
  | { ok: false; why: 'wrong' | 'gone' };

/** The 8 digits, with the blanks or dashes a person may type between them; null when it is no code at all. */
export function readTypedCode(typed: unknown): string | null {
  if (typeof typed !== 'string' || typed.length > 32) return null;
  const digits = typed.replace(/[\s-]/g, '');
  return /^\d{8}$/.test(digits) ? digits : null;
}

/**
 * The code typed on the page of hand-off `handoffId` (the raw id: only the browser the gateway opened, or the phone, has it).
 * Right: the hand-off's session, the same one the mailed link mints (recovery.ts consumeLink). The try is counted under the
 * row lock, and the transaction commits on a wrong code too: parallel tries cannot slip past the limit.
 */
export async function redeemRecoveryCode(handoffId: string, typed: unknown, want: { app: boolean }): Promise<UseCodeResult> {
  if (!recoveryByAdminCode()) return { ok: false, why: 'gone' };
  const idHash = sha(handoffId);
  const now = nowSec();
  const code = readTypedCode(typed);
  const typedHash = code ? await codeHash(idHash, code) : null;
  return getDb().transaction().execute(async (trx: Executor): Promise<UseCodeResult> => {
    const { rows } = await sql<{ user_id: string; expires_at: string; code_tries: number; op: RecoveryKind; email: string }>`
      select h.user_id, h.expires_at, h.code_tries, h.entry->>'op' as op, u.email
        from recovery_handoffs h join users u on u.id = h.user_id
       where h.id_hash = ${idHash} and h.status = 'staged' and h.link_used_at is null and h.expires_at > ${now}
         and (h.port = 0) = ${want.app}::boolean and coalesce(u.status, 'active') <> 'suspended'
       for update of h
    `.execute(trx);
    const h = rows[0];
    if (!h || h.code_tries >= MAX_TRIES) return { ok: false, why: 'gone' };
    // Not a code at all (empty, letters, too short): no guess, so no try is spent.
    if (!typedHash) return { ok: false, why: 'wrong' };
    await sql`update recovery_handoffs set code_tries = code_tries + 1 where id_hash = ${idHash}`.execute(trx);
    const { rows: made } = await sql<{ code_hash: string; created_by: string | null }>`
      select code_hash, created_by from recovery_admin_codes where handoff_id_hash = ${idHash} and expires_at > ${now}
    `.execute(trx);
    const a = Buffer.from(typedHash);
    const b = Buffer.from(made[0]?.code_hash ?? '');
    if (a.length !== b.length || !timingSafeEqual(a, b)) {
      if (h.code_tries + 1 < MAX_TRIES) return { ok: false, why: 'wrong' };
      // Somebody who holds the master code may be guessing: the administrator sees it.
      await logAdminEvent(trx, 'recovery-code-failed', h.user_id, h.email, null, h.op);
      return { ok: false, why: 'gone' };
    }
    const session = randomBytes(32).toString('base64url');
    await sql`delete from recovery_admin_codes where handoff_id_hash = ${idHash}`.execute(trx);
    await sql`
      update recovery_handoffs set link_used_at = ${now}, session_hash = ${sha(session)}, session_expires_at = expires_at where id_hash = ${idHash}
    `.execute(trx);
    await logAdminEvent(trx, 'recovery-code-used', h.user_id, h.email, made[0].created_by, h.op);
    return { ok: true, session, expiresAt: Number(h.expires_at) };
  });
}

/** Whether the hand-off still takes a code (the code page shows its field), or only a new start helps. */
export async function takesRecoveryCode(handoffId: string): Promise<boolean> {
  const { rows } = await sql<{ one: number }>`
    select 1 as one from recovery_handoffs
     where id_hash = ${sha(handoffId)} and status = 'staged' and link_used_at is null and expires_at > ${nowSec()} and code_tries < ${MAX_TRIES}
  `.execute(getDb());
  return rows.length === 1;
}
