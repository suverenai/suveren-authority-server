/**
 * The deletions the privacy page promises ("How long we keep it"): caller IPs in the rate-limit table,
 * unconfirmed registrations, rejected registrations after 90 days, undecided ones after 12 months.
 * Real Postgres, real stores; nothing mocked.
 */
import { describe, it, expect, beforeEach } from 'vitest';
import { sql } from 'kysely';
import { getDb } from '../lib/db';
import { rateLimit } from '../lib/rate-limit';
import {
  createPendingRegistration,
  startResendCooldown,
  addToWaitlist,
  getWaitlistEntry,
  updateWaitlistEntry,
} from '../lib/registration-store';
import {
  deleteExpiredRateLimitBuckets,
  deleteExpiredRegistrations,
  maybeSweepExpired,
  resetSweepClock,
  REJECTED_KEEP_DAYS,
  UNDECIDED_KEEP_DAYS,
} from '../lib/housekeeping';

const DAY_MS = 24 * 60 * 60 * 1000;
const count = async (table: string, where = sql`true`) =>
  Number((await sql<{ n: string }>`select count(*) as n from ${sql.table(table)} where ${where}`.execute(getDb())).rows[0].n);

beforeEach(async () => {
  resetSweepClock();
  await sql`delete from rate_limit_buckets`.execute(getDb());
  await sql`delete from pending_registrations`.execute(getDb());
  await sql`delete from resend_cooldowns`.execute(getDb());
  await sql`delete from waitlist_entries where email like '%@retention.test'`.execute(getDb());
});

describe('rate-limit rows (they hold caller IPs)', () => {
  it('deletes expired rows and keeps live ones', async () => {
    await rateLimit('test:203.0.113.1', 5, 60); // live: expires in the future
    const past = Math.floor(Date.now() / 1000) - 10;
    await sql`insert into rate_limit_buckets (key, bucket, count, expires_at) values ('test:198.51.100.2', 1, 3, ${past})`.execute(getDb());
    expect(await count('rate_limit_buckets')).toBe(2);

    expect(await deleteExpiredRateLimitBuckets()).toBe(1);
    expect(await count('rate_limit_buckets', sql`key = 'test:198.51.100.2'`)).toBe(0);
    expect(await count('rate_limit_buckets', sql`key = 'test:203.0.113.1'`)).toBe(1);
  });

  it('the lazy sweep runs from a real rateLimit call, and throttling is unchanged', async () => {
    const past = Math.floor(Date.now() / 1000) - 10;
    await sql`insert into rate_limit_buckets (key, bucket, count, expires_at) values ('old:192.0.2.1', 1, 3, ${past})`.execute(getDb());
    const first = await rateLimit('lazy:192.0.2.9', 2, 60);
    expect(first.ok).toBe(true);
    expect(await count('rate_limit_buckets', sql`key = 'old:192.0.2.1'`)).toBe(0);
    expect((await rateLimit('lazy:192.0.2.9', 2, 60)).ok).toBe(true);
    expect((await rateLimit('lazy:192.0.2.9', 2, 60)).ok).toBe(false);
  });

  it('the lazy sweep runs at most once a minute per process', async () => {
    await maybeSweepExpired();
    const past = Math.floor(Date.now() / 1000) - 10;
    await sql`insert into rate_limit_buckets (key, bucket, count, expires_at) values ('later:192.0.2.1', 1, 1, ${past})`.execute(getDb());
    await maybeSweepExpired();
    expect(await count('rate_limit_buckets', sql`key = 'later:192.0.2.1'`)).toBe(1);
    resetSweepClock();
    await maybeSweepExpired();
    expect(await count('rate_limit_buckets', sql`key = 'later:192.0.2.1'`)).toBe(0);
  });
});

describe('registrations', () => {
  it('deletes an unconfirmed registration and a resend cooldown once expired, keeps live ones', async () => {
    await createPendingRegistration('live@retention.test', 'Live');
    await createPendingRegistration('dead@retention.test', 'Dead');
    await sql`update pending_registrations set expires_at = ${Date.now() - 1000} where email = 'dead@retention.test'`.execute(getDb());
    await startResendCooldown('live@retention.test');
    await startResendCooldown('dead@retention.test');
    await sql`update resend_cooldowns set expires_at = ${Date.now() - 1000} where email = 'dead@retention.test'`.execute(getDb());

    const r = await deleteExpiredRegistrations();
    expect(r.pending).toBe(1);
    expect(r.cooldowns).toBe(1);
    expect(await count('pending_registrations', sql`email = 'live@retention.test'`)).toBe(1);
    expect(await count('pending_registrations', sql`email = 'dead@retention.test'`)).toBe(0);
    expect(await count('resend_cooldowns', sql`email = 'live@retention.test'`)).toBe(1);
  });

  it('rejecting records the time; a rejected entry is deleted after 90 days, not before', async () => {
    await addToWaitlist('rej@retention.test', 'Rej');
    await updateWaitlistEntry('rej@retention.test', { status: 'rejected' });
    const row = (await sql<{ rejected_at: string }>`select rejected_at from waitlist_entries where email = 'rej@retention.test'`.execute(getDb())).rows[0];
    const rejectedAt = Number(row.rejected_at);
    expect(Math.abs(rejectedAt - Date.now())).toBeLessThan(10_000);

    await deleteExpiredRegistrations(rejectedAt + (REJECTED_KEEP_DAYS - 1) * DAY_MS);
    expect(await getWaitlistEntry('rej@retention.test')).not.toBeNull();
    await deleteExpiredRegistrations(rejectedAt + REJECTED_KEEP_DAYS * DAY_MS + 1);
    expect(await getWaitlistEntry('rej@retention.test')).toBeNull();
  });

  it('counts the 90 days from the rejection, not from the sign-up', async () => {
    const old = Date.now() - 200 * DAY_MS;
    await sql`insert into waitlist_entries (email, name, email_verified_at, status) values ('late@retention.test', 'Late', ${old}, 'pending')`.execute(getDb());
    await updateWaitlistEntry('late@retention.test', { status: 'rejected' }); // rejected today
    await deleteExpiredRegistrations();
    expect(await getWaitlistEntry('late@retention.test')).not.toBeNull();
  });

  it('a row rejected before the column existed (no rejected_at) falls back to the sign-up time', async () => {
    const old = Date.now() - (REJECTED_KEEP_DAYS + 1) * DAY_MS;
    await sql`insert into waitlist_entries (email, name, email_verified_at, status) values ('legacy@retention.test', 'Legacy', ${old}, 'rejected')`.execute(getDb());
    await deleteExpiredRegistrations();
    expect(await getWaitlistEntry('legacy@retention.test')).toBeNull();
  });

  it('an undecided entry is deleted after 12 months; an approved one is never deleted by time', async () => {
    const old = Date.now() - (UNDECIDED_KEEP_DAYS + 1) * DAY_MS;
    const young = Date.now() - (UNDECIDED_KEEP_DAYS - 30) * DAY_MS;
    await sql`insert into waitlist_entries (email, name, email_verified_at, status) values
      ('oldp@retention.test', 'A', ${old}, 'pending'),
      ('youngp@retention.test', 'B', ${young}, 'pending'),
      ('oldapp@retention.test', 'C', ${old}, 'approved')`.execute(getDb());
    await deleteExpiredRegistrations();
    expect(await getWaitlistEntry('oldp@retention.test')).toBeNull();
    expect(await getWaitlistEntry('youngp@retention.test')).not.toBeNull();
    expect(await getWaitlistEntry('oldapp@retention.test')).not.toBeNull();
  });

  it('un-rejecting clears the rejection time', async () => {
    await addToWaitlist('back@retention.test', 'Back');
    await updateWaitlistEntry('back@retention.test', { status: 'rejected' });
    await updateWaitlistEntry('back@retention.test', { status: 'pending' });
    const row = (await sql<{ rejected_at: string | null }>`select rejected_at from waitlist_entries where email = 'back@retention.test'`.execute(getDb())).rows[0];
    expect(row.rejected_at).toBeNull();
  });
});
