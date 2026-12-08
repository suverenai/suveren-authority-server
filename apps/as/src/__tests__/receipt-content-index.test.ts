/**
 * Content index — finding a receipt without its id.
 *
 * Every existing lookup needs the receipt id, which most consequential actions
 * cannot carry: a released build was built before its receipt existed, a
 * content-addressed artifact would change identity if the id were added, and a
 * forwarded email has usually lost the footer. This index is what makes those
 * receipts reachable at all. See doc/receipt-lookup-by-content.md.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { signPayload } from '../lib/keys';
import {
  storeReceipt,
  getReceiptsByContentHash,
  type ExecutionReceipt,
} from '../lib/receipts-store';

const ARTIFACT = 'sha256:1111111111111111111111111111111111111111111111111111111111111111';
const OTHER = 'sha256:2222222222222222222222222222222222222222222222222222222222222222';

function receipt(id: string, over: Partial<ExecutionReceipt> = {}): Omit<ExecutionReceipt, 'signature'> {
  return {
    id,
    groupId: 'grp-idx', userId: 'user-idx',
    attestationHash: 'sha256:deadbeef',
    profileId: 'github.com/humanagencyprotocol/hap-profiles/deploy@0.7',
    path: 'deploy@0.7',
    action: 'deploy-github__release',
    actionType: 'release',
    executionContext: { action_type: 'release' },
    cumulativeState: { daily: { amount: 0, count: 1 }, monthly: { amount: 0, count: 1 } },
    limits: {} as ExecutionReceipt['limits'],
    timestamp: 1_785_000_000,
    contentHash: ARTIFACT,
    contentBinding: { version: '1', kind: 'text' },
    ...over,
  };
}

async function store(base: Omit<ExecutionReceipt, 'signature'>) {
  await storeReceipt({ ...base, signature: await signPayload(base) });
}

beforeAll(async () => {
  // The original release.
  await store(receipt('rel-1', { timestamp: 1_785_000_000 }));
  // A ROLLBACK: the same artifact promoted again a week later. Same content,
  // a second receipt — the case that makes a single-result API wrong.
  await store(receipt('rel-2', { timestamp: 1_785_600_000 }));
  // An unrelated release, to prove the index does not over-match.
  await store(receipt('rel-3', { contentHash: OTHER }));
  // A receipt with NO content binding — must not be findable this way.
  await store(receipt('rel-4', { contentHash: undefined, contentBinding: undefined }));
});

describe('getReceiptsByContentHash', () => {
  it('finds the receipt that binds this content', async () => {
    const found = await getReceiptsByContentHash(ARTIFACT);
    expect(found.map(r => r.id)).toContain('rel-1');
  });

  it('returns EVERY receipt over that content — a rollback is a second release', async () => {
    const found = await getReceiptsByContentHash(ARTIFACT);
    expect(found.map(r => r.id).sort()).toEqual(['rel-1', 'rel-2']);
  });

  it('orders newest first, so a rollback does not read as the original', async () => {
    const found = await getReceiptsByContentHash(ARTIFACT);
    expect(found[0].id).toBe('rel-2');
    expect(found[0].timestamp).toBeGreaterThan(found[1].timestamp);
  });

  it('does not over-match — a different artifact is a different result', async () => {
    expect((await getReceiptsByContentHash(OTHER)).map(r => r.id)).toEqual(['rel-3']);
  });

  it('returns nothing for content no receipt binds', async () => {
    expect(await getReceiptsByContentHash('sha256:' + '9'.repeat(64))).toEqual([]);
  });

  it('never indexes a receipt that bound no content', async () => {
    const all = await Promise.all(
      [ARTIFACT, OTHER, 'sha256:' + '9'.repeat(64)].map(h => getReceiptsByContentHash(h)),
    );
    expect(all.flat().map(r => r.id)).not.toContain('rel-4');
  });

  it('the found receipt still carries what a verifier needs', async () => {
    const [newest] = await getReceiptsByContentHash(ARTIFACT);
    expect(newest.contentHash).toBe(ARTIFACT);
    expect(newest.contentBinding).toEqual({ version: '1', kind: 'text' });
    expect(newest.signature).toBeTruthy();
  });
});
