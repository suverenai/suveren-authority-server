/**
 * SEAM 3 — cumulative bounds are enforced at ticket time, atomically.
 *
 * The most important seam of the move. The receipt route reads windowed
 * consumption (getWindowedConsumption), checks every bound, then stores the
 * ticket (storeReceipt). Postgres must keep "check + insert" atomic per
 * (group, profile, actionType): N parallel ticket requests against a cap that
 * allows N−1 → exactly one refused, and consumption equals the cap exactly.
 *
 * WHAT THE PARALLEL CASES PROVE TODAY: in the in-memory fallback there is no
 * I/O between the consumption read and the insert (signing is synchronous), so
 * the critical section cannot interleave and the parallel tests pass without
 * any lock. They prove the contract only once the store does real I/O — i.e.
 * against Postgres, where they are the acceptance test of the Postgres
 * move ("N parallel tickets vs cap N-1 → exactly one refused"). (On Redis
 * today the same section is NOT atomic — there are network round-trips between
 * read and write.)
 *
 * Windows (receipts-store): daily = rolling 24h, weekly = rolling 7d,
 * monthly = calendar month from the 1st 00:00 UTC. In daily and weekly a
 * receipt counts while it is LESS than a window old, so one exactly a window
 * old does not (protocol.md, window semantics); in monthly the first second of
 * the month counts. Prior consumption is
 * seeded with storeReceipt at explicit timestamps (an API call cannot backdate
 * a ticket) and then enforced through the real route.
 */
import { describe, it, expect } from 'vitest';
import type { AgentProfile } from '@humanagencyp/hap-core';
import { newActor, newProfile, grant, ticket, code, nowSec, type Actor, type BoundDef } from './harness';
import {
  storeReceipt,
  createReceiptId,
  getWindowedConsumption,
  getAttestationReceipts,
  type ExecutionReceipt,
} from '../../lib/receipts-store';

const DAY = 86_400;
const WEEK = 7 * DAY;

function startOfUtcMonth(sec: number): number {
  const d = new Date(sec * 1000);
  return Math.floor(Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1) / 1000);
}

async function setup(bounds: Record<string, BoundDef>, values: Record<string, number>, actionTypes = ['charge', 'refund']) {
  const alice = await newActor('alice');
  const profile = await newProfile(alice.user.id, bounds, actionTypes);
  const authorizationId = await grant(alice, profile, { bounds: values });
  return { alice, profile, authorizationId };
}

/** Seed a prior ticket for (actor's group, profile, actionType) at an explicit time. */
async function seed(
  actor: Actor,
  profile: AgentProfile,
  timestamp: number,
  executionContext: Record<string, number | string> = {},
  actionType = 'charge',
): Promise<ExecutionReceipt> {
  const r: ExecutionReceipt = {
    id: createReceiptId(),
    groupId: actor.group.id,
    userId: actor.user.id,
    authorizationId: `authz_00000000-0000-4000-8000-${String(timestamp).padStart(12, '0').slice(-12)}`,
    profileId: profile.id,
    path: profile.id,
    action: 'pay__charge',
    actionType,
    executionContext,
    cumulativeState: { daily: { amount: 0, count: 0 }, monthly: { amount: 0, count: 0 } },
    limits: {},
    timestamp,
    signature: 'seeded',
  };
  await storeReceipt(r);
  return r;
}

const COUNT_DAILY: Record<string, BoundDef> = {
  charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] },
};
const SUM_DAILY: Record<string, BoundDef> = {
  amount_daily_max: { kind: 'cumulative_sum', of: 'amount', window: 'daily', appliesTo: ['charge'] },
};

// ─── Parallel: the atomicity acceptance test ──────────────────────────────────

describe('parallel tickets against a cap that allows N−1', () => {
  const N = 10;

  it('cumulative_count: exactly one refused, consumption = cap', async () => {
    const { alice, profile, authorizationId } = await setup(COUNT_DAILY, { charge_daily_max: N - 1 });
    const rs = await Promise.all(Array.from({ length: N }, () => ticket(alice, { authorizationId, profile })));
    expect(rs.filter(r => r.status === 201)).toHaveLength(N - 1);
    const refused = rs.filter(r => r.status !== 201);
    expect(refused).toHaveLength(1);
    expect(refused[0].status).toBe(403);
    expect(code(refused[0])).toBe('CUMULATIVE_LIMIT_EXCEEDED');
    const w = await getWindowedConsumption(alice.group.id, profile.id, 'charge');
    expect(w.daily.count).toBe(N - 1);
    expect(await getAttestationReceipts(authorizationId)).toHaveLength(N - 1);
  });

  it('cumulative_sum: exactly one refused, summed consumption = cap', async () => {
    const { alice, profile, authorizationId } = await setup(SUM_DAILY, { amount_daily_max: 10 * (N - 1) });
    const rs = await Promise.all(
      Array.from({ length: N }, () => ticket(alice, { authorizationId, profile, executionContext: { amount: 10 } })),
    );
    expect(rs.filter(r => r.status === 201)).toHaveLength(N - 1);
    expect(rs.filter(r => r.status === 403 && code(r) === 'CUMULATIVE_LIMIT_EXCEEDED')).toHaveLength(1);
    const w = await getWindowedConsumption(alice.group.id, profile.id, 'charge');
    expect(w.daily.sums.amount).toBe(10 * (N - 1));
    expect(w.daily.count).toBe(N - 1);
  });

  it('two grants in the SAME group share one budget: parallel tickets across both stay within the group ceiling', async () => {
    // Cumulative state is partitioned by (group, profile, actionType), NOT by
    // authorization: each grant's bound is checked against the whole group's
    // consumption. So the atomic section (lock) must cover that partition — a
    // per-authorization lock would let two grants each admit 5 in parallel.
    const alice = await newActor('alice');
    const profile = await newProfile(alice.user.id, COUNT_DAILY);
    const a1 = await grant(alice, profile, { bounds: { charge_daily_max: 5 } });
    const a2 = await grant(alice, profile, { bounds: { charge_daily_max: 5 } });
    const rs = await Promise.all(
      Array.from({ length: 8 }, (_, i) => ticket(alice, { authorizationId: i % 2 ? a1 : a2, profile })),
    );
    expect(rs.filter(r => r.status === 201)).toHaveLength(5);
    expect(rs.filter(r => r.status === 403)).toHaveLength(3);
    expect((await getWindowedConsumption(alice.group.id, profile.id, 'charge')).daily.count).toBe(5);
  });
});

// ─── Sequential refusals ──────────────────────────────────────────────────────

describe('sequential enforcement', () => {
  it('count cap 3: three tickets, then every further request is refused and consumes nothing', async () => {
    const { alice, profile, authorizationId } = await setup(COUNT_DAILY, { charge_daily_max: 3 });
    for (let i = 0; i < 3; i++) expect((await ticket(alice, { authorizationId, profile })).status).toBe(201);
    for (let i = 0; i < 3; i++) {
      const r = await ticket(alice, { authorizationId, profile });
      expect(r.status).toBe(403);
      expect(code(r)).toBe('CUMULATIVE_LIMIT_EXCEEDED');
    }
    expect((await getWindowedConsumption(alice.group.id, profile.id, 'charge')).daily.count).toBe(3);
  });

  it('sum cap 25: an amount that would cross the cap is refused, a smaller one that fits is not', async () => {
    const { alice, profile, authorizationId } = await setup(SUM_DAILY, { amount_daily_max: 25 });
    const t = (amount: number) => ticket(alice, { authorizationId, profile, executionContext: { amount } });
    expect((await t(10)).status).toBe(201);
    expect((await t(10)).status).toBe(201);
    const over = await t(10);
    expect(over.status).toBe(403);
    expect(over.body.errors[0]).toMatchObject({ code: 'CUMULATIVE_LIMIT_EXCEEDED', expected: 25, actual: 30 });
    expect((await t(5)).status).toBe(201);
    expect((await t(1)).status).toBe(403);
    expect((await getWindowedConsumption(alice.group.id, profile.id, 'charge')).daily.sums.amount).toBe(25);
  });

  it('a string-typed amount is summed as a number, not concatenated or ignored', async () => {
    const { alice, profile, authorizationId } = await setup(SUM_DAILY, { amount_daily_max: 15 });
    expect((await ticket(alice, { authorizationId, profile, executionContext: { amount: 10 } })).status).toBe(201);
    const r = await ticket(alice, { authorizationId, profile, executionContext: { amount: '10' } });
    expect(r.status).toBe(403);
  });

  it('consumption is partitioned by actionType: refunds do not use up the charge budget', async () => {
    const { alice, profile, authorizationId } = await setup(COUNT_DAILY, { charge_daily_max: 1 });
    await seed(alice, profile, nowSec() - 60, {}, 'refund');
    await seed(alice, profile, nowSec() - 60, {}, 'refund');
    expect((await ticket(alice, { authorizationId, profile })).status).toBe(201);
    expect((await ticket(alice, { authorizationId, profile })).status).toBe(403);
  });

  it('consumption is partitioned by group: another tenant using the same profile does not consume this budget', async () => {
    const { alice, profile, authorizationId } = await setup(COUNT_DAILY, { charge_daily_max: 2 });
    const bob = await newActor('bob');
    const bobGrant = await grant(bob, profile, { bounds: { charge_daily_max: 50 } });
    for (let i = 0; i < 5; i++) expect((await ticket(bob, { authorizationId: bobGrant, profile })).status).toBe(201);
    expect((await ticket(alice, { authorizationId, profile })).status).toBe(201);
    expect((await ticket(alice, { authorizationId, profile })).status).toBe(201);
    expect((await ticket(alice, { authorizationId, profile })).status).toBe(403);
    expect((await getWindowedConsumption(alice.group.id, profile.id, 'charge')).daily.count).toBe(2);
    expect((await getWindowedConsumption(bob.group.id, profile.id, 'charge')).daily.count).toBe(5);
  });

  it('REFUSES an actionType outside the profile registry before reading consumption (422)', async () => {
    const { alice, profile, authorizationId } = await setup(COUNT_DAILY, { charge_daily_max: 3 });
    const r = await ticket(alice, { authorizationId, profile, actionType: 'wire' });
    expect(r.status).toBe(422);
    expect(code(r)).toBe('INVALID_ACTION_TYPE');
    expect((await getWindowedConsumption(alice.group.id, profile.id, 'wire')).daily.count).toBe(0);
  });
});

// ─── Windows through the route ────────────────────────────────────────────────

describe('windows at ticket time: just outside does not count, just inside does', () => {
  const MARGIN = 120; // seconds of slack for the time the request itself takes

  it('daily (rolling 24h)', async () => {
    const { alice, profile, authorizationId } = await setup(COUNT_DAILY, { charge_daily_max: 2 });
    const now = nowSec();
    await seed(alice, profile, now - DAY - MARGIN); // outside
    await seed(alice, profile, now - DAY + MARGIN); // inside
    expect((await ticket(alice, { authorizationId, profile })).status).toBe(201);
    expect(code(await ticket(alice, { authorizationId, profile }))).toBe('CUMULATIVE_LIMIT_EXCEEDED');
  });

  it('daily sum: an old large amount does not count, a recent one does', async () => {
    const { alice, profile, authorizationId } = await setup(SUM_DAILY, { amount_daily_max: 100 });
    const now = nowSec();
    await seed(alice, profile, now - DAY - MARGIN, { amount: 1000 });
    await seed(alice, profile, now - DAY + MARGIN, { amount: 60 });
    expect((await ticket(alice, { authorizationId, profile, executionContext: { amount: 40 } })).status).toBe(201);
    expect((await ticket(alice, { authorizationId, profile, executionContext: { amount: 1 } })).status).toBe(403);
  });

  it('weekly (rolling 7 days)', async () => {
    const { alice, profile, authorizationId } = await setup(
      { charge_weekly_max: { kind: 'cumulative_count', window: 'weekly', appliesTo: ['charge'] } },
      { charge_weekly_max: 2 },
    );
    const now = nowSec();
    await seed(alice, profile, now - WEEK - MARGIN);
    await seed(alice, profile, now - WEEK + MARGIN);
    expect((await ticket(alice, { authorizationId, profile })).status).toBe(201);
    expect(code(await ticket(alice, { authorizationId, profile }))).toBe('CUMULATIVE_LIMIT_EXCEEDED');
  });

  it('monthly (calendar month, UTC)', async () => {
    const { alice, profile, authorizationId } = await setup(
      { charge_monthly_max: { kind: 'cumulative_count', window: 'monthly', appliesTo: ['charge'] } },
      { charge_monthly_max: 2 },
    );
    const som = startOfUtcMonth(nowSec());
    await seed(alice, profile, som - 1); // last second of the previous month
    await seed(alice, profile, som); // first second of this month
    expect((await ticket(alice, { authorizationId, profile })).status).toBe(201);
    expect(code(await ticket(alice, { authorizationId, profile }))).toBe('CUMULATIVE_LIMIT_EXCEEDED');
  });
});

// ─── Windows at the store, with an injected clock ─────────────────────────────

describe('getWindowedConsumption boundaries (explicit nowSec)', () => {
  // A fixed instant in the past: 2026-03-01T00:30:00Z. Everything seeded for
  // these tests is at or before it, in a fresh group.
  const NOW = Math.floor(Date.UTC(2026, 2, 1, 0, 30, 0) / 1000);
  const SOM = Math.floor(Date.UTC(2026, 2, 1) / 1000);

  it('a receipt one second less than a window old counts; one exactly a window old does not (daily, weekly)', async () => {
    const actor = await newActor('w');
    const profile = await newProfile(actor.user.id, COUNT_DAILY);
    await seed(actor, profile, NOW - DAY + 1, { amount: 1 });
    await seed(actor, profile, NOW - DAY, { amount: 10 });
    await seed(actor, profile, NOW - DAY - 1, { amount: 100 });
    await seed(actor, profile, NOW - WEEK + 1, { amount: 1000 });
    await seed(actor, profile, NOW - WEEK, { amount: 10000 });
    await seed(actor, profile, NOW - WEEK - 1, { amount: 100000 });
    const w = await getWindowedConsumption(actor.group.id, profile.id, 'charge', NOW);
    expect(w.daily).toEqual({ count: 1, sums: { amount: 1 } });
    expect(w.weekly).toEqual({ count: 4, sums: { amount: 1111 } });
  });

  it('monthly is anchored to the 1st 00:00 UTC, not a rolling 30 days', async () => {
    const actor = await newActor('m');
    const profile = await newProfile(actor.user.id, COUNT_DAILY);
    await seed(actor, profile, SOM, { amount: 7 });
    await seed(actor, profile, SOM - 1, { amount: 70 }); // 30 min + 1 s before NOW: in daily, not monthly
    const w = await getWindowedConsumption(actor.group.id, profile.id, 'charge', NOW);
    expect(w.monthly).toEqual({ count: 1, sums: { amount: 7 } });
    expect(w.daily).toEqual({ count: 2, sums: { amount: 77 } });
  });

  it('non-numeric execution fields are counted but not summed', async () => {
    const actor = await newActor('n');
    const profile = await newProfile(actor.user.id, COUNT_DAILY);
    await seed(actor, profile, NOW - 60, { amount: 5, currency: 'EUR' });
    const w = await getWindowedConsumption(actor.group.id, profile.id, 'charge', NOW);
    expect(w.daily).toEqual({ count: 1, sums: { amount: 5 } });
  });

  it('an empty partition reads as zero, not as an error', async () => {
    const actor = await newActor('e');
    const w = await getWindowedConsumption(actor.group.id, 'community/none/p', 'charge', NOW);
    expect(w).toEqual({
      daily: { count: 0, sums: {} },
      weekly: { count: 0, sums: {} },
      monthly: { count: 0, sums: {} },
    });
  });
});
