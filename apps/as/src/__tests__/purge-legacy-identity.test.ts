/**
 * Purge-script safety — pins the ONE invariant that matters for the identity
 * cutover purge: legacy fingerprint keys die, receipts and the new keyspace
 * survive. A public /r/<id> link must verify identically before and after.
 */
import { describe, it, expect } from 'vitest';
import { runPurge, isGuarded, type PurgeRedis } from '../../scripts/purge-legacy-identity';

/** Glob→RegExp for the '*'-only patterns the script uses. */
function globToRe(pattern: string): RegExp {
  return new RegExp('^' + pattern.split('*').map(s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('.*') + '$');
}

function fakeRedis(store: Set<string>): PurgeRedis {
  return {
    async scan(_cursor, opts) {
      const re = globToRe(opts.match);
      return ['0', [...store].filter(k => re.test(k))];
    },
    async del(key) {
      return store.delete(key) ? 1 : 0;
    },
  };
}

const LEGACY_KEYS = [
  'frame:sha256:aaa:user-1',
  'att:sha256:aaa:user-1:owner',
  'log:sha256:aaa:user-1:owner:1700000000',
  'user-attestations:user-1',
  'revoked:sha256:aaa:user-1',
  'proposal:prop-1',
  'proposals-by-domain:email',
  'proposals-by-authz:authz_11111111-2222-3333-4444-555555555555',
];

const SURVIVOR_KEYS = [
  // Receipts — signed history; public /r/<id> proofs
  'receipt:rcpt-1',
  'receipt-index:group:group-1:2026-07-03',
  'receipt-index:user:user-1:2026-07-03',
  'receipt-idem:authz_11111111-2222-3333-4444-555555555555::key-1',
  'attestation:authz_11111111-2222-3333-4444-555555555555',
  'attestation:sha256:aaa:user-1', // old-grant receipt index — receipts stay listable
  // New identity keyspace
  'authz:authz_11111111-2222-3333-4444-555555555555',
  'authz:authz_11111111-2222-3333-4444-555555555555:domains',
  'att:authz_11111111-2222-3333-4444-555555555555:owner',
  'rev:authz_11111111-2222-3333-4444-555555555555',
  'fp:sha256:aaa:group-1',
  'user:user-1:authz',
  // Identity / group / session state
  'user:user-1',
  'group:group-1',
  'group-members:group-1',
  'personal-group-by-user:user-1',
  'session:tok-1',
  'login:owner@example.com',
  'user-pubkey:user-1',
  'profile:email@0.4',
  'reg:waitlist',
];

describe('purge-legacy-identity', () => {
  it('deletes exactly the legacy keyspace; receipts and the new keyspace survive', async () => {
    const store = new Set([...LEGACY_KEYS, ...SURVIVOR_KEYS]);
    const result = await runPurge({ redis: fakeRedis(store), dryRun: false, log: () => {} });

    expect(result.totalDeleted).toBe(LEGACY_KEYS.length);
    for (const key of LEGACY_KEYS) expect(store.has(key)).toBe(false);
    for (const key of SURVIVOR_KEYS) expect(store.has(key)).toBe(true);
  });

  it('dry run deletes nothing', async () => {
    const store = new Set([...LEGACY_KEYS, ...SURVIVOR_KEYS]);
    const result = await runPurge({ redis: fakeRedis(store), dryRun: true, log: () => {} });

    expect(result.totalScanned).toBe(LEGACY_KEYS.length);
    expect(result.totalDeleted).toBe(0);
    expect(store.size).toBe(LEGACY_KEYS.length + SURVIVOR_KEYS.length);
  });

  it('is idempotent — a second run reports zeros', async () => {
    const store = new Set([...LEGACY_KEYS, ...SURVIVOR_KEYS]);
    await runPurge({ redis: fakeRedis(store), dryRun: false, log: () => {} });
    const second = await runPurge({ redis: fakeRedis(store), dryRun: false, log: () => {} });
    expect(second.totalScanned).toBe(0);
    expect(second.totalDeleted).toBe(0);
  });

  it('the hard guard refuses receipt/new-keyspace keys even if a pattern matched them', async () => {
    // Simulate a future pattern edit gone wrong: a fake scan that returns a
    // receipt key for every pattern. The guard must skip it.
    const store = new Set(['receipt:rcpt-1', ...LEGACY_KEYS]);
    const treacherous: PurgeRedis = {
      async scan(_cursor, opts) {
        const re = globToRe(opts.match);
        return ['0', ['receipt:rcpt-1', ...[...store].filter(k => re.test(k))]];
      },
      async del(key) {
        return store.delete(key) ? 1 : 0;
      },
    };
    const result = await runPurge({ redis: treacherous, dryRun: false, log: () => {} });
    expect(store.has('receipt:rcpt-1')).toBe(true);
    expect(result.guardedSkipped).toBeGreaterThan(0);
  });

  it('isGuarded covers every prefix the receipt path and new keyspace use', () => {
    for (const key of SURVIVOR_KEYS.slice(0, 12)) {
      // Everything receipt-related or new-keyspace must be guarded; broader
      // identity/group keys are protected by pattern selection instead.
      if (/^(receipt|attestation:|authz:|att:authz_|rev:|fp:)/.test(key)) {
        expect(isGuarded(key), key).toBe(true);
      }
    }
    expect(isGuarded('frame:sha256:aaa:user-1')).toBe(false);
    expect(isGuarded('att:sha256:aaa:user-1:owner')).toBe(false);
  });
});
