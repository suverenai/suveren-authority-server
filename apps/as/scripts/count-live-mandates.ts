/**
 * Live-mandate census — read-only reporting (v0.7 wire-switch Phase 1, brief
 * item 8).
 *
 * Prints, per user (createdBy) and profile, how many mandates in this AS's
 * store are currently LIVE: not revoked, and carrying at least one
 * non-expired signed attestation blob. This mirrors the exact liveness test
 * `getPendingAuthorizationsForDomain` already uses elsewhere in this
 * codebase (authz-store.ts) — "live" is never row-existence alone, it is
 * revocation-checked AND expiry-checked against the real clock.
 *
 * This script makes NO writes. It only calls the existing, already-tested
 * read functions in lib/authz-store.ts and lib/users.ts — the same functions
 * every route in this app uses — so there is no separate query logic here to
 * get wrong.
 *
 * Connects via SUVEREN_DB_URL (lib/db.ts's connectionStringFromEnv — note:
 * this is the real env var name this app reads; it is NOT literally
 * "DATABASE_URL"). Loads .env.local the same way every other script in this
 * directory does, via @next/env.
 *
 * DO NOT point this at the production database. It only reads, but
 * `getAllAuthorizations()` is documented in authz-store.ts as "never call on
 * a request path" — it is a full table scan, intended for maintenance/audit
 * scripts like this one, run against a dev/staging DB, not prod traffic.
 *
 * Usage:
 *
 *   # .env.local (or any .env loaded by @next/env) must set SUVEREN_DB_URL
 *   # to a LOCAL or STAGING Postgres connection string — never production.
 *   npx tsx scripts/count-live-mandates.ts
 *
 * Output: one line per (user, profile) with a live mandate count, then a
 * total. Exits 0 always (a store with zero mandates is not an error).
 */

import { getAllAuthorizations, getAuthzAttestations, getAuthzRevocation, type AuthorizationRecord } from '../src/lib/authz-store';
import { getUserById } from '../src/lib/users';
import { closeDb } from '../src/lib/db';

export interface LiveMandateRow {
  userId: string;
  userLabel: string;
  profileId: string;
  liveCount: number;
}

/**
 * Pure core logic: given every authorization record, returns live-mandate
 * counts grouped by (createdBy, profileId). Exported so this can be unit
 * tested without a real DB (inject records + stub liveness lookups).
 */
export async function countLiveMandates(
  records: AuthorizationRecord[],
  isLive: (id: string) => Promise<boolean>,
  resolveUserLabel: (userId: string) => Promise<string>,
): Promise<LiveMandateRow[]> {
  const counts = new Map<string, { userId: string; profileId: string; liveCount: number }>();

  for (const record of records) {
    if (!(await isLive(record.authorizationId))) continue;
    const key = `${record.createdBy}\u0000${record.profileId}`;
    const existing = counts.get(key);
    if (existing) {
      existing.liveCount++;
    } else {
      counts.set(key, { userId: record.createdBy, profileId: record.profileId, liveCount: 1 });
    }
  }

  const labelCache = new Map<string, string>();
  const rows: LiveMandateRow[] = [];
  for (const { userId, profileId, liveCount } of counts.values()) {
    let userLabel = labelCache.get(userId);
    if (userLabel === undefined) {
      userLabel = await resolveUserLabel(userId);
      labelCache.set(userId, userLabel);
    }
    rows.push({ userId, userLabel, profileId, liveCount });
  }

  rows.sort((a, b) => a.userLabel.localeCompare(b.userLabel) || a.profileId.localeCompare(b.profileId));
  return rows;
}

/** A mandate is live iff it is not revoked and has at least one non-expired attestation. */
async function isLiveMandate(authorizationId: string): Promise<boolean> {
  const revocation = await getAuthzRevocation(authorizationId);
  if (revocation) return false;
  const live = await getAuthzAttestations(authorizationId);
  return live.length > 0;
}

async function resolveUserLabel(userId: string): Promise<string> {
  const user = await getUserById(userId);
  return user ? `${user.name} <${user.email}> (${userId})` : `${userId} (user record not found)`;
}

// ─── CLI shim ──────────────────────────────────────────────────────────────

function isDirectInvocation(): boolean {
  if (!process.argv[1]) return false;
  const basename = process.argv[1].split('/').pop() ?? '';
  return basename === 'count-live-mandates.ts';
}

async function cli() {
  const { loadEnvConfig } = await import('@next/env');
  loadEnvConfig(process.cwd());

  console.log('━'.repeat(72));
  console.log('  Live mandate census (read-only — no writes)');
  console.log('━'.repeat(72));
  console.log('  Point SUVEREN_DB_URL at a LOCAL or STAGING database only.');
  console.log('  This script performs a full table scan — never run it against production.');
  console.log('');

  const all = await getAllAuthorizations();
  console.log(`  Scanned ${all.length} authorization record(s) total.`);
  console.log('');

  const rows = await countLiveMandates(all, isLiveMandate, resolveUserLabel);

  if (rows.length === 0) {
    console.log('  No live mandates found.');
  } else {
    console.log('  User                                                      Profile                                              Live');
    console.log('  ' + '─'.repeat(118));
    for (const row of rows) {
      console.log(`  ${row.userLabel.padEnd(58)} ${row.profileId.padEnd(52)} ${String(row.liveCount).padStart(4)}`);
    }
  }

  const total = rows.reduce((sum, r) => sum + r.liveCount, 0);
  console.log('');
  console.log(`  TOTAL live mandates: ${total}`);
  console.log('━'.repeat(72));
}

if (isDirectInvocation()) {
  cli()
    .catch((err) => {
      console.error('count-live-mandates failed:', err);
      process.exitCode = 1;
    })
    .finally(() => closeDb());
}
