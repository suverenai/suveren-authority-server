/**
 * Who is an administrator of this server (owner decision 2026-12-11).
 *
 * suveren.ai (master): the accounts in ADMIN_USER_IDS, exactly as before. Nothing else is read.
 * Self-hosted: an account is an administrator when EITHER
 *   - its id is in ADMIN_USER_IDS (the server setting; the emergency route: it holds whatever the database says), OR
 *   - it has a row in `server_admins` (granted on the admin dashboard or by `suveren-as create-user --admin`).
 * Nothing is copied between the two. An install that only has ADMIN_USER_IDS keeps working unchanged.
 *
 * Grants and removals happen under one advisory lock and are logged in `server_admin_events` (who, whom, when).
 * The last administrator cannot be removed or suspended: after the change at least one ACTIVE account must still be
 * an administrator, counting both sources. An account that is an administrator through ADMIN_USER_IDS cannot lose that
 * on the dashboard; only the server setting can.
 */
import { sql } from 'kysely';
import { getDb, type Executor } from './db';
import { isOneCompany } from './config';

const LOCK_KEY = 'suveren:server-admins';

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

/** The ids in ADMIN_USER_IDS, read on every call (the setting can change with a restart only, but tests set it). */
export function envAdminIds(): string[] {
  return (process.env.ADMIN_USER_IDS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
}

/** Self-hosted: the ids with a `server_admins` row. Master: none (the table is never read there). */
async function dbAdminIds(db: Executor = getDb()): Promise<string[]> {
  if (!isOneCompany) return [];
  const { rows } = await sql<{ user_id: string }>`select user_id from server_admins`.execute(db);
  return rows.map((r) => r.user_id);
}

export async function isServerAdmin(userId: string): Promise<boolean> {
  if (envAdminIds().includes(userId)) return true;
  if (!isOneCompany) return false;
  const { rows } = await sql<{ one: number }>`select 1 as one from server_admins where user_id = ${userId}`.execute(getDb());
  return rows.length > 0;
}

export interface AdminSources {
  /** In ADMIN_USER_IDS. */
  env: Set<string>;
  /** Granted in the database (self-hosted only). */
  db: Set<string>;
}

/** Both sources, for the Users page and the admin layout. */
export async function adminSources(): Promise<AdminSources> {
  return { env: new Set(envAdminIds()), db: new Set(await dbAdminIds()) };
}

export function isAdminIn(s: AdminSources, userId: string): boolean {
  return s.env.has(userId) || s.db.has(userId);
}

export type AdminChangeRefusal = 'NOT_FOUND' | 'LAST_ADMIN' | 'SET_ON_SERVER';

async function lock(trx: Executor): Promise<void> {
  await sql`select pg_advisory_xact_lock(hashtextextended(${LOCK_KEY}, 0))`.execute(trx);
}

/** Active accounts that are administrators by either source, other than `exceptUserId`. */
async function otherActiveAdmins(trx: Executor, exceptUserId: string): Promise<number> {
  const ids = [...new Set([...envAdminIds(), ...(await dbAdminIds(trx))])].filter((id) => id !== exceptUserId);
  if (ids.length === 0) return 0;
  const { rows } = await sql<{ n: number }>`
    select count(*)::int as n from users where id in (${sql.join(ids)}) and coalesce(status, 'active') <> 'suspended'
  `.execute(trx);
  return rows[0]?.n ?? 0;
}

async function emailOf(trx: Executor, userId: string | null): Promise<string | null> {
  if (!userId) return null;
  const { rows } = await sql<{ email: string }>`select email from users where id = ${userId}`.execute(trx);
  return rows[0]?.email ?? null;
}

/** What the administrator log records: rights granted or removed (044), a passkey registered or reset (045), a new API key (046), a code made or used for a change with the master code (049; `detail` = its kind). */
export type AdminEventAction = 'grant' | 'remove' | 'passkey-add' | 'passkey-reset' | 'key-rotate' | 'recovery-code' | 'recovery-code-used' | 'recovery-code-failed';

/** One line in `server_admin_events`. Self-hosted only (suveren.ai never writes the table). */
export async function logAdminEvent(trx: Executor, action: AdminEventAction, userId: string, userEmail: string, by: string | null, detail: string | null = null): Promise<void> {
  if (!isOneCompany) return;
  await log(trx, action, userId, userEmail, by, detail);
}

async function log(trx: Executor, action: AdminEventAction, userId: string, userEmail: string, by: string | null, detail: string | null = null): Promise<void> {
  await sql`
    insert into server_admin_events (action, user_id, user_email, by_user_id, by_email, at, detail)
    values (${action}, ${userId}, ${userEmail}, ${by}, ${await emailOf(trx, by)}, ${nowSec()}, ${detail})
  `.execute(trx);
}

function inTransaction<T>(db: Executor | undefined, fn: (trx: Executor) => Promise<T>): Promise<T> {
  if (db && (db as { isTransaction?: boolean }).isTransaction) return fn(db);
  return getDb().transaction().execute(fn);
}

/**
 * Self-hosted: make `userId` an administrator (a `server_admins` row and a log line). `by`: the administrator's id, or
 * null for the `suveren-as` command. Granting an account that already has the row changes nothing and logs nothing.
 */
export async function grantServerAdmin(
  userId: string,
  by: string | null,
  db?: Executor,
): Promise<{ ok: true; changed: boolean } | { ok: false; refusal: AdminChangeRefusal }> {
  if (!isOneCompany) throw new Error('administrator rights are stored in the database on a self-hosted server only');
  return inTransaction(db, async (trx) => {
    await lock(trx);
    const email = await emailOf(trx, userId);
    if (email === null) return { ok: false as const, refusal: 'NOT_FOUND' as const };
    const { rows } = await sql<{ user_id: string }>`
      insert into server_admins (user_id, granted_by, granted_at) values (${userId}, ${by}, ${nowSec()})
      on conflict (user_id) do nothing returning user_id
    `.execute(trx);
    if (rows.length === 0) return { ok: true as const, changed: false };
    await log(trx, 'grant', userId, email, by);
    return { ok: true as const, changed: true };
  });
}

/**
 * Self-hosted: take the database role away. Refused when the account is an administrator through ADMIN_USER_IDS
 * (SET_ON_SERVER: only the server setting can change that) or when no other active administrator would remain
 * (LAST_ADMIN).
 */
export async function removeServerAdmin(
  userId: string,
  by: string,
): Promise<{ ok: true; changed: boolean } | { ok: false; refusal: AdminChangeRefusal }> {
  if (!isOneCompany) throw new Error('administrator rights are stored in the database on a self-hosted server only');
  return inTransaction(undefined, async (trx) => {
    await lock(trx);
    const email = await emailOf(trx, userId);
    if (email === null) return { ok: false as const, refusal: 'NOT_FOUND' as const };
    if (envAdminIds().includes(userId)) return { ok: false as const, refusal: 'SET_ON_SERVER' as const };
    const { rows: has } = await sql<{ one: number }>`select 1 as one from server_admins where user_id = ${userId}`.execute(trx);
    if (has.length === 0) return { ok: true as const, changed: false };
    if ((await otherActiveAdmins(trx, userId)) === 0) return { ok: false as const, refusal: 'LAST_ADMIN' as const };
    await sql`delete from server_admins where user_id = ${userId}`.execute(trx);
    await log(trx, 'remove', userId, email, by);
    return { ok: true as const, changed: true };
  });
}

/**
 * Self-hosted, before a suspension or a deletion: refuse (false) when the account is an administrator and no other
 * active administrator would remain; otherwise mark it suspended in the same locked transaction (true), so two such
 * changes at once cannot both pass. The caller then runs its usual suspension or deletion. Master: true, nothing done.
 */
export async function takeOutOfServiceUnlessLastAdmin(userId: string): Promise<boolean> {
  if (!isOneCompany) return true;
  return getDb().transaction().execute(async (trx) => {
    await lock(trx);
    const admin = envAdminIds().includes(userId) || (await dbAdminIds(trx)).includes(userId);
    if (admin && (await otherActiveAdmins(trx, userId)) === 0) return false;
    await sql`update users set status = 'suspended' where id = ${userId}`.execute(trx);
    return true;
  });
}

export interface AdminEvent {
  action: AdminEventAction;
  userEmail: string;
  byEmail: string | null;
  at: number;
  /** The kind of change a recovery code was for; null otherwise. */
  detail: string | null;
}

/** The latest grants and removals, newest first. Self-hosted only (master: none). */
export async function recentAdminEvents(limit = 50): Promise<AdminEvent[]> {
  if (!isOneCompany) return [];
  const { rows } = await sql<{ action: AdminEventAction; user_email: string; by_email: string | null; by_user_id: string | null; at: string; detail: string | null }>`
    select action, user_email, by_email, by_user_id, at, detail from server_admin_events order by at desc, id desc limit ${limit}
  `.execute(getDb());
  return rows.map((r) => ({ action: r.action, userEmail: r.user_email, byEmail: r.by_email, at: Number(r.at), detail: r.detail }));
}
