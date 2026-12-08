/**
 * Per-ceremony identity cutover — one-time legacy keyspace purge.
 *
 * The v0.6 identity release moves authorization identity from content
 * fingerprints (frame keys `${boundsHash}:${userId}`) to per-ceremony ids
 * (`authz_<uuid>`). The new stack writes ONLY the new keyspace and no
 * production code reads the old one — the old keys are inert dead weight,
 * and any grants recorded under them are invisible to the new stack (by
 * design: clean-slate rollout, grants are re-created after deploy).
 *
 * PURGES (legacy fingerprint keyspace + transient workflow state):
 *   frame:*               frame metadata (fingerprint identity)
 *   att:sha256:*          legacy attestation blobs (`att:<frameHash>:<domain>`;
 *                         new blobs are `att:authz_<uuid>:<domain>` — untouched)
 *   log:*                 legacy execution log keyed by frameHash
 *   user-attestations:*   per-user frame index
 *   revoked:*             legacy fingerprint revocations
 *   proposal:*            review-mode proposals (transient; old ones carry
 *   proposals-by-domain:*   frameHash and are unreadable by the new stack)
 *   proposals-by-authz:*
 *
 * PRESERVES — most importantly RECEIPTS. Every issued receipt is a signed,
 * self-contained proof and public `/r/<id>` links must keep verifying:
 *   receipt:*  receipt-index:*  receipt-idem:*  attestation:*  (receipt
 *   per-grant index — `attestation:<id>` → receiptIds)
 * plus the entire new identity keyspace (authz:*, att:authz_*, rev:*, fp:*,
 * user:<uid>:authz) and all identity/group/profile/session state (user:*,
 * group*, profile*, session:*, login:*, reg:*, user-pubkey:*, …).
 * A hard guard refuses to delete any receipt-related or new-keyspace key
 * even if a pattern above were ever edited to match one.
 *
 * Usage:
 *
 *   # First time: pull Vercel KV credentials into .env.local
 *   vercel env pull .env.local
 *
 *   # Dry run (lists what WOULD be deleted, makes no changes)
 *   tsx scripts/purge-legacy-identity.ts
 *
 *   # Actually delete
 *   tsx scripts/purge-legacy-identity.ts --confirm
 *
 * Idempotent: re-running on already-purged state reports zeros and exits 0.
 * Prints the target Upstash host (never the token) before running.
 */

/**
 * RETIRED by the Redis → Postgres move (work-plan step 3): the legacy
 * fingerprint keyspace this script purged never existed in Postgres — it was
 * dead weight even on Redis (see the file header) and nothing carried it
 * forward. `cli()` below now refuses to run rather than pretending to
 * connect to a store that no longer backs this server. `runPurge`/
 * `isGuarded` are kept as pure, injectable-`PurgeRedis` logic so the safety
 * invariant they encode stays under test (purge-legacy-identity.test.ts) —
 * it is a record of what the invariant was, not a runnable tool anymore.
 */

/** Minimal Redis surface — lets tests inject an in-memory fake. */
export interface PurgeRedis {
  scan: (
    cursor: string,
    opts: { match: string; count?: number },
  ) => Promise<[string, string[]]>;
  del: (key: string) => Promise<number>;
}

// ─── Key patterns ──────────────────────────────────────────────────────────

const PURGE_PATTERNS = [
  // Legacy fingerprint identity
  'frame:*',
  'att:sha256:*',
  'log:*',
  'user-attestations:*',
  'revoked:*',
  // Transient review-mode workflow state (old records carry frameHash)
  'proposal:*',
  'proposals-by-domain:*',
  'proposals-by-authz:*',
] as const;

/**
 * Hard guard: keys that must NEVER be deleted, whatever the patterns say.
 * Receipts are signed history (public /r/<id> proofs); attestation:* is the
 * receipts-per-grant index; the rest is the new identity keyspace.
 */
const GUARD_PREFIXES = [
  'receipt:',
  'receipt-index:',
  'receipt-idem:',
  'attestation:',
  'authz:',
  'att:authz_',
  'rev:',
  'fp:',
] as const;

export function isGuarded(key: string): boolean {
  return GUARD_PREFIXES.some((p) => key.startsWith(p));
}

// ─── Core purge (exported for testing) ─────────────────────────────────────

export interface PurgeOptions {
  redis: PurgeRedis;
  dryRun: boolean;
  log?: (line: string) => void;
}

export interface PurgeResult {
  totalScanned: number;
  totalDeleted: number;
  guardedSkipped: number;
}

export async function runPurge(opts: PurgeOptions): Promise<PurgeResult> {
  const { redis, dryRun } = opts;
  const log = opts.log ?? ((line: string) => console.log(line));

  log('Scanning legacy identity keys');
  log('─'.repeat(60));

  let totalScanned = 0;
  let totalDeleted = 0;
  let guardedSkipped = 0;

  for (const pattern of PURGE_PATTERNS) {
    let cursor = '0';
    let scanned = 0;
    let deleted = 0;

    do {
      const [nextCursor, keys] = await redis.scan(cursor, { match: pattern, count: 100 });
      cursor = nextCursor;
      for (const key of keys) {
        if (isGuarded(key)) {
          guardedSkipped++;
          log(`  !! GUARDED, skipping: ${key}`);
          continue;
        }
        scanned++;
        if (!dryRun) {
          await redis.del(key);
          deleted++;
        }
      }
    } while (cursor !== '0');

    totalScanned += scanned;
    totalDeleted += deleted;

    const verb = dryRun ? 'would delete' : 'deleted';
    const num = dryRun ? scanned : deleted;
    log(`  ${pattern.padEnd(28)} ${num.toString().padStart(6)} ${verb}`);
  }

  log('─'.repeat(60));
  const totalVerb = dryRun ? 'would delete' : 'deleted';
  log(`  TOTAL${''.padStart(23)} ${(dryRun ? totalScanned : totalDeleted).toString().padStart(6)} ${totalVerb}`);
  if (guardedSkipped > 0) {
    log(`  ${guardedSkipped} guarded key(s) skipped — review the patterns before re-running!`);
  }
  log('');

  return { totalScanned, totalDeleted, guardedSkipped };
}

// ─── CLI shim ──────────────────────────────────────────────────────────────

function isDirectInvocation(): boolean {
  if (!process.argv[1]) return false;
  const basename = process.argv[1].split('/').pop() ?? '';
  return basename === 'purge-legacy-identity.ts';
}

async function cli() {
  const { loadEnvConfig } = await import('@next/env');
  loadEnvConfig(process.cwd());

  const confirm = process.argv.slice(2).includes('--confirm');
  const dryRun = !confirm;

  console.log('━'.repeat(60));
  console.log('  suveren-as per-ceremony identity cutover — legacy purge');
  console.log('━'.repeat(60));
  console.log(dryRun
    ? '  Mode: DRY RUN — no changes will be made\n  Pass --confirm to actually delete.'
    : '  Mode: CONFIRMED — keys will be deleted');

  console.error('  RETIRED: the Authority Server no longer runs on Redis (work-plan step 3).');
  console.error('  This script purged a legacy Redis keyspace that was never carried forward');
  console.error('  into Postgres — there is nothing left for it to do. See docs/data-model.md.');
  process.exit(1);
}

if (isDirectInvocation()) {
  cli().catch((err) => {
    console.error('Purge script failed:', err);
    process.exit(1);
  });
}
