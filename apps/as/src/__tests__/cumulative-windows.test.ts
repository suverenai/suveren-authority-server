/**
 * M4 — windowed cumulative consumption.
 *
 * Verifies the v0.5 window model directly against the store, with receipts at
 * controlled timestamps (an API call can't backdate a receipt, so this is the
 * only place the aging-out / calendar-month behaviour can be proven):
 *   - daily   → rolling trailing 24h  (closes the midnight cliff)
 *   - weekly  → rolling trailing 7 days
 *   - monthly → calendar month, anchored to the 1st at 00:00 UTC
 *
 * IMPORTANT — this test exercises the MULTI-DAY RETRIEVAL, not just the
 * timestamp filter. storeReceipt indexes a receipt by its own timestamp's UTC
 * date, so a receipt with a timestamp days in the past lands in a *prior-day*
 * index bucket. getWindowedConsumption must therefore walk back across day
 * buckets to find it. A bug that only read "today's" bucket would make the
 * weekly/monthly counts come up short and fail these tests.
 *
 * Runs against the in-memory store (no Redis env in test); each case uses a
 * distinct groupId for isolation, since the in-memory store is process-global.
 */
import { describe, it, expect } from 'vitest';
import { storeReceipt, getWindowedConsumption, type ExecutionReceipt } from '../lib/receipts-store';

const PROFILE = 'github.com/humanagencyprotocol/hap-profiles/charge@0.4';
const HOUR = 3600;
const DAY = 86_400;

let seq = 0;
async function store(groupId: string, tsSec: number, amount: number, actionType = 'charge') {
  const r: ExecutionReceipt = {
    id: `r-${groupId}-${seq++}`,
    groupId,
    userId: 'u1',
    attestationHash: 'sha256:att',
    profileId: PROFILE,
    path: 'charge',
    action: 'charge',
    actionType,
    executionContext: { amount, currency: 'USD', action_type: actionType },
    cumulativeState: { daily: { amount: 0, count: 0 }, monthly: { amount: 0, count: 0 } },
    limits: {},
    timestamp: tsSec,
    signature: 'sig',
  };
  await storeReceipt(r);
}

/** UTC date bucket a timestamp is indexed under (mirrors storeReceipt). */
function bucketOf(tsSec: number): string {
  return new Date(tsSec * 1000).toISOString().slice(0, 10);
}

describe('M4 — rolling daily window (closes the midnight cliff)', () => {
  it('counts only receipts within the trailing 24h, even across day buckets', async () => {
    const g = 'g-daily';
    const now = Math.floor(Date.now() / 1000);
    await store(g, now, 10); // now
    await store(g, now - HOUR, 20); // 1h ago — inside (may be in yesterday's bucket near midnight)
    await store(g, now - 25 * HOUR, 100); // 25h ago — prior bucket AND aged out of the 24h window

    const w = await getWindowedConsumption(g, PROFILE, 'charge', now);
    expect(w.daily.count).toBe(2); // not 3
    expect(w.daily.sums.amount).toBe(30); // 10 + 20, NOT 130 — the 25h-ago charge dropped off
  });
});

describe('M4 — rolling weekly window (genuine cross-day retrieval)', () => {
  it('retrieves receipts from prior day buckets and counts only the trailing 7 days', async () => {
    const g = 'g-weekly';
    const now = Math.floor(Date.now() / 1000);
    const tNow = now - 2 * HOUR; // 2h ago   — today's bucket
    const t3d = now - 3 * DAY; //   3d ago   — a prior-day bucket, inside the 7d window
    const t8d = now - 8 * DAY; //   8d ago   — a prior-day bucket, outside the 7d window

    await store(g, tNow, 5);
    await store(g, t3d, 7);
    await store(g, t8d, 9);

    // Guard: the 3-day-old receipt really is in a different day bucket than now.
    // If it weren't, the test wouldn't prove the multi-day walk.
    expect(bucketOf(t3d)).not.toBe(bucketOf(tNow));

    const w = await getWindowedConsumption(g, PROFILE, 'charge', now);
    expect(w.daily.count).toBe(1); // only the 2h-ago one
    // weekly.count === 2 ONLY if the walk reached back into the 3-day-ago
    // bucket. A "today-only" retrieval bug would yield 1 here.
    expect(w.weekly.count).toBe(2); // 2h + 3d
    expect(w.weekly.sums.amount).toBe(12); // 5 + 7, not 21 (the 8d-ago one excluded)
  });
});

describe('M4 — calendar month window (UTC)', () => {
  it('counts receipts in the current UTC calendar month, excludes the previous month', async () => {
    const g = 'g-monthly';
    const now = Math.floor(Date.now() / 1000);
    const d = new Date(now * 1000);
    const monthStart = Math.floor(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1) / 1000);

    await store(g, now, 3); // now — this month
    await store(g, monthStart + 1, 100); // just after the 1st — this month (usually a prior-day bucket)
    await store(g, monthStart - 1, 500); // just before the 1st — previous month

    const w = await getWindowedConsumption(g, PROFILE, 'charge', now);
    expect(w.monthly.count).toBe(2); // now + monthStart+1; the previous-month charge excluded
    expect(w.monthly.sums.amount).toBe(103); // 3 + 100, NOT 603
  });
});

describe('M4 — partitioned by actionType', () => {
  it('does not mix consumption across action types', async () => {
    const g = 'g-actiontype';
    const now = Math.floor(Date.now() / 1000);
    await store(g, now, 10, 'charge');
    await store(g, now - HOUR, 20, 'refund');

    const charge = await getWindowedConsumption(g, PROFILE, 'charge', now);
    const refund = await getWindowedConsumption(g, PROFILE, 'refund', now);
    expect(charge.daily.count).toBe(1);
    expect(charge.daily.sums.amount).toBe(10);
    expect(refund.daily.count).toBe(1);
    expect(refund.daily.sums.amount).toBe(20);
  });
});
