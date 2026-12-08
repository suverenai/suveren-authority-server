/**
 * Receipts history paging — the walk behind /api/receipts/mine.
 *
 * Regression for the "receipts gone" bug: the list endpoint defaulted to
 * today-only, so any receipt from a prior UTC day was invisible. The walk
 * returns pages of receipts (newest first) plus a `nextBefore` cursor for
 * "Load older".
 *
 * Postgres move (work-plan step 3): paging is keyset pagination on
 * `("timestamp", id)` — a total order, since `id` is unique — WHILE real rows
 * remain. The old day-bucketed window walk had a real gap: a single day (or
 * 30-day window) holding more receipts than the page `limit` was silently
 * truncated, and the walk still advanced a full window on the next call, so
 * anything past `limit` within an overflowing window was skipped, never
 * revisited. Keyset pagination can't skip or duplicate a row at a page
 * boundary regardless of how many receipts share a page — see the coverage
 * test below.
 *
 * Once real rows run out, `nextBefore` is still non-null until
 * MAX_HISTORY_DAYS (hap-e2e's test/receipt-content-binding.test.ts asserts
 * this — the wire contract, unchanged from the day-window walk's behaviour:
 * "Load older" stays present until the retention floor, not just until the
 * data happens to run out) — see the "walks to the floor" test below.
 *
 * Each test uses a unique userId so the shared receipts table stays isolated
 * without a reset.
 */
import { describe, it, expect } from 'vitest';
import { storeReceipt, getUserReceiptPage, type ExecutionReceipt } from '../lib/receipts-store';

const DAY = 86_400;

function receiptAt(userId: string, id: string, daysAgo: number): ExecutionReceipt {
  return {
    id,
    groupId: 'g1',
    userId,
    attestationHash: 'sha256:abc',
    profileId: 'records@0.4',
    path: 'records',
    action: 'records__create_record',
    actionType: 'write',
    executionContext: {},
    cumulativeState: { daily: { amount: 0, count: 1 }, monthly: { amount: 0, count: 1 } },
    limits: {} as ExecutionReceipt['limits'],
    timestamp: Math.floor(Date.now() / 1000) - daysAgo * DAY,
    signature: 'sig',
  };
}

describe('getUserReceiptPage — history walk', () => {
  it('returns prior-day receipts, not just today (the bug)', async () => {
    const u = 'paging-default';
    await storeReceipt(receiptAt(u, 'today', 0));
    await storeReceipt(receiptAt(u, 'yesterday', 1));
    await storeReceipt(receiptAt(u, 'day20', 20));

    const page = await getUserReceiptPage(u, { limit: 200 });
    const ids = page.receipts.map(r => r.id);
    expect(ids).toContain('today');
    expect(ids).toContain('yesterday'); // previously hidden — only "today" showed
    expect(ids).toContain('day20');
  });

  it('very old receipts are reachable too — there is no day-window floor', async () => {
    const u = 'paging-older';
    await storeReceipt(receiptAt(u, 'recent', 2));
    await storeReceipt(receiptAt(u, 'old900', 900)); // well past the old 730-day floor

    const page = await getUserReceiptPage(u, { limit: 200 });
    expect(page.receipts.map(r => r.id)).toEqual(expect.arrayContaining(['recent', 'old900']));
  });

  it('a page smaller than the receipt count pages correctly, with no gap at the boundary', async () => {
    const u = 'paging-small-page';
    await storeReceipt(receiptAt(u, 'a', 0));
    await storeReceipt(receiptAt(u, 'b', 1));
    await storeReceipt(receiptAt(u, 'c', 2));

    const first = await getUserReceiptPage(u, { limit: 2 });
    expect(first.receipts).toHaveLength(2);
    expect(first.nextBefore).toBeTruthy(); // real data remains — a precise row cursor

    const second = await getUserReceiptPage(u, { before: first.nextBefore!, limit: 2 });
    expect(second.receipts).toHaveLength(1);
    // Real data is now exhausted, but the wire contract keeps offering a
    // cursor until MAX_HISTORY_DAYS (see the "walks to the floor" test) —
    // not null the instant data runs out.
    expect(typeof second.nextBefore).toBe('string');

    expect([...first.receipts, ...second.receipts].map(r => r.id).sort()).toEqual(['a', 'b', 'c']);
  });

  it('once real data is exhausted, the cursor walk still terminates at MAX_HISTORY_DAYS (nextBefore → null)', async () => {
    const u = 'paging-floor-tail';
    await storeReceipt(receiptAt(u, 'only', 0));

    let cursor: string | null | undefined;
    let steps = 0;
    let sawTheReceipt = false;
    do {
      const page = await getUserReceiptPage(u, { before: cursor ?? undefined, limit: 50 });
      if (page.receipts.some(r => r.id === 'only')) sawTheReceipt = true;
      cursor = page.nextBefore;
      steps++;
    } while (cursor && steps < 40);

    expect(sawTheReceipt).toBe(true);
    expect(cursor).toBeNull();
  });

  /**
   * The bug the day-window walk had: N receipts sharing one bucket (day, or
   * 30-day window) with N > limit meant only `limit` of them were ever
   * returned — the rest were silently gone, since the next page started
   * counting from the NEXT bucket, not from where this one left off.
   * Reproduced here with every receipt at the exact same timestamp (the
   * tightest possible bucket) and a page limit smaller than the receipt
   * count: keyset pagination must still return every receipt exactly once,
   * across as many pages as it takes, with none skipped or duplicated.
   */
  it('more receipts than the page limit, all sharing one instant: none skipped, none duplicated across pages', async () => {
    const u = 'paging-overflow';
    const now = Math.floor(Date.now() / 1000);
    const total = 25;
    const limit = 7;
    const expectedIds = Array.from({ length: total }, (_, i) => `overflow-${String(i).padStart(2, '0')}`);
    for (const id of expectedIds) {
      await storeReceipt({ ...receiptAt(u, id, 0), timestamp: now });
    }

    const seen: string[] = [];
    let before: string | undefined;
    let pagesWithData = 0;
    let steps = 0;
    // Real data spans ceil(25/7) = 4 pages; once exhausted, the walk keeps
    // returning floor-cursor pages (see the dedicated floor-tail test above)
    // until MAX_HISTORY_DAYS — cap the loop generously above that, not at
    // the real-data page count, so this test isn't coupled to the tail length.
    do {
      const page = await getUserReceiptPage(u, { before, limit });
      if (page.receipts.length > 0) pagesWithData++;
      seen.push(...page.receipts.map(r => r.id));
      before = page.nextBefore ?? undefined;
      steps++;
    } while (before && steps < 60);

    expect(pagesWithData).toBe(Math.ceil(total / limit));
    expect(seen).toHaveLength(total); // no duplicates
    expect(seen.sort()).toEqual(expectedIds.sort()); // no skips
  });
});
