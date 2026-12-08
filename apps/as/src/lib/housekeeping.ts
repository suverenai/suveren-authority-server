/**
 * Deletions the privacy page promises for data that has no other owner (privacy page, "How long we keep it").
 *
 *   - `rate_limit_buckets`: the key holds the caller's IP address. A row is useless once its window is over
 *     (`expires_at`, one extra window of slack), so it is deleted then.
 *   - `pending_registrations` and `resend_cooldowns`: name, email and phone of a registration whose email was
 *     never confirmed, and an email address. Both are unusable after `expires_at` (24 h / 5 min).
 *   - `waitlist_entries`: a registration that was rejected is deleted {@link REJECTED_KEEP_DAYS} days after the
 *     rejection (`rejected_at`; rows from before that column use `email_verified_at`, never later). One that
 *     nobody decided is deleted {@link UNDECIDED_KEEP_DAYS} days after the address was confirmed. An approved
 *     one led to an account and stays: the account is the engagement as far as this server can see, and its
 *     data is erased with the account.
 *
 * There is no scheduler on this AS (every other expiry is applied lazily too), so {@link maybeSweepExpired} is
 * called from the public rate-limited paths and from registration: at most once a minute per process, one
 * bounded step each. A failure is logged and never fails the request that triggered it.
 *
 * Times are the application clock: seconds for the rate-limit table, milliseconds for the registration tables
 * (as each table stores them).
 */
import { sql } from 'kysely';
import { getDb } from './db';

const DAY_MS = 24 * 60 * 60 * 1000;
export const REJECTED_KEEP_DAYS = 90;
export const UNDECIDED_KEEP_DAYS = 365;
/** How many rate-limit rows one step deletes at most, so the request that triggers the sweep stays fast. */
export const SWEEP_BATCH = 10_000;
export const SWEEP_INTERVAL_SECONDS = 60;

/** Delete expired rate-limit rows (the caller's IP is in `key`). Returns how many. */
export async function deleteExpiredRateLimitBuckets(nowSec: number = Math.floor(Date.now() / 1000)): Promise<number> {
  const { rows } = await sql`
    delete from rate_limit_buckets where ctid in (
      select ctid from rate_limit_buckets where expires_at < ${nowSec} limit ${SWEEP_BATCH}
    ) returning 1
  `.execute(getDb());
  return rows.length;
}

/** Delete expired unconfirmed registrations and resend cooldowns, and waitlist entries past their keep time. */
export async function deleteExpiredRegistrations(nowMs: number = Date.now()): Promise<{ pending: number; cooldowns: number; waitlist: number }> {
  const db = getDb();
  const pending = await sql`delete from pending_registrations where expires_at < ${nowMs} returning 1`.execute(db);
  const cooldowns = await sql`delete from resend_cooldowns where expires_at < ${nowMs} returning 1`.execute(db);
  const waitlist = await sql`
    delete from waitlist_entries
    where (status = 'rejected' and coalesce(rejected_at, email_verified_at) < ${nowMs - REJECTED_KEEP_DAYS * DAY_MS})
       or (status = 'pending' and email_verified_at < ${nowMs - UNDECIDED_KEEP_DAYS * DAY_MS})
    returning 1
  `.execute(db);
  return { pending: pending.rows.length, cooldowns: cooldowns.rows.length, waitlist: waitlist.rows.length };
}

const LAST_SWEEP = Symbol.for('suveren.as.housekeeping.lastSweep');
type G = typeof globalThis & { [LAST_SWEEP]?: number };

/** The lazy sweep: at most once per {@link SWEEP_INTERVAL_SECONDS} per process; awaited (a serverless function may stop once it answered). */
export async function maybeSweepExpired(): Promise<void> {
  const g = globalThis as G;
  const now = Math.floor(Date.now() / 1000);
  if (g[LAST_SWEEP] !== undefined && now - g[LAST_SWEEP]! < SWEEP_INTERVAL_SECONDS && g[LAST_SWEEP]! <= now) return;
  g[LAST_SWEEP] = now;
  try {
    await deleteExpiredRateLimitBuckets(now);
    await deleteExpiredRegistrations(now * 1000);
  } catch (e) {
    g[LAST_SWEEP] = undefined;
    console.error('[housekeeping] sweep failed:', e);
  }
}

/** Tests: forget when the last lazy sweep ran. */
export function resetSweepClock(): void {
  (globalThis as G)[LAST_SWEEP] = undefined;
}
