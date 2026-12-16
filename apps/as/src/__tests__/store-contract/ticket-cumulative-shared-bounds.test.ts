/**
 * A cumulative bound counts every action type it governs.
 *
 * protocol.md (0.8), Bounds Schema rule 7 and Cumulative Tracking rule 4: a
 * bound counts the action types its `appliesTo` names, and every action type of
 * the profile when it declares none. Tickets of different action types
 * therefore spend one shared budget, and the atomic section (lock, read, check,
 * insert) has to cover that budget — not one action type's slice of it.
 *
 * Through the real ticket route against Postgres; nothing is mocked.
 */
import { describe, it, expect } from 'vitest';
import type { AgentProfile } from '@humanagencyp/hap-core';
import { newActor, newProfile, grant, ticket, code, nowSec, type Actor, type BoundDef } from './harness';
import {
  storeReceipt,
  createReceiptId,
  getWindowedConsumption,
  type ExecutionReceipt,
} from '../../lib/receipts-store';

async function seed(actor: Actor, profile: AgentProfile, actionType: string, executionContext: Record<string, number> = {}) {
  const r: ExecutionReceipt = {
    id: createReceiptId(),
    groupId: actor.group.id,
    userId: actor.user.id,
    authorizationId: 'authz_00000000-0000-4000-8000-000000000001',
    profileId: profile.id,
    path: profile.id,
    action: `tool__${actionType}`,
    actionType,
    executionContext,
    cumulativeState: { daily: { amount: 0, count: 0 }, monthly: { amount: 0, count: 0 } },
    limits: {},
    timestamp: nowSec() - 60,
    signature: 'seeded',
  };
  await storeReceipt(r);
}

async function setup(bounds: Record<string, BoundDef>, values: Record<string, number>, actionTypes: string[]) {
  const alice = await newActor('alice');
  const profile = await newProfile(alice.user.id, bounds, actionTypes);
  const authorizationId = await grant(alice, profile, { bounds: values });
  return { alice, profile, authorizationId };
}

const SHARED_COUNT: Record<string, BoundDef> = {
  daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['a', 'b'] },
};

describe('a bound with appliesTo [a, b] counts both', () => {
  it('limit 3: two of a and one of b use it up, whichever type asks next', async () => {
    const { alice, profile, authorizationId } = await setup(SHARED_COUNT, { daily_max: 3 }, ['a', 'b', 'c']);
    expect((await ticket(alice, { authorizationId, profile, actionType: 'a' })).status).toBe(201);
    expect((await ticket(alice, { authorizationId, profile, actionType: 'b' })).status).toBe(201);
    expect((await ticket(alice, { authorizationId, profile, actionType: 'a' })).status).toBe(201);
    for (const actionType of ['a', 'b']) {
      const r = await ticket(alice, { authorizationId, profile, actionType });
      expect(r.status).toBe(403);
      expect(code(r)).toBe('CUMULATIVE_LIMIT_EXCEEDED');
    }
  });

  it('prior tickets of the other action type count (seeded history)', async () => {
    const { alice, profile, authorizationId } = await setup(SHARED_COUNT, { daily_max: 2 }, ['a', 'b']);
    await seed(alice, profile, 'b');
    await seed(alice, profile, 'b');
    expect((await ticket(alice, { authorizationId, profile, actionType: 'a' })).status).toBe(403);
  });

  it('the ticket still reports its own action type bucket in cumulativeState', async () => {
    const { alice, profile, authorizationId } = await setup(SHARED_COUNT, { daily_max: 5 }, ['a', 'b']);
    await seed(alice, profile, 'b');
    const r = await ticket(alice, { authorizationId, profile, actionType: 'a' });
    expect(r.status).toBe(201);
    const state = (r.body.receipt ?? r.body.ticket ?? r.body).cumulativeState;
    expect(state.daily.count).toBe(1);
  });
});

describe('a bound without appliesTo counts all action types', () => {
  const SUM_ALL: Record<string, BoundDef> = {
    amount_daily_max: { kind: 'cumulative_sum', of: 'amount', window: 'daily' },
  };

  it('sum limit 25 over a, b, c: 10 + 10 across two types leave room for 5 only', async () => {
    const { alice, profile, authorizationId } = await setup(SUM_ALL, { amount_daily_max: 25 }, ['a', 'b', 'c']);
    const t = (actionType: string, amount: number) =>
      ticket(alice, { authorizationId, profile, actionType, executionContext: { amount } });
    expect((await t('a', 10)).status).toBe(201);
    expect((await t('b', 10)).status).toBe(201);
    const over = await t('c', 10);
    expect(over.status).toBe(403);
    expect(code(over)).toBe('CUMULATIVE_LIMIT_EXCEEDED');
    expect((await t('c', 5)).status).toBe(201);
  });

  it('consumption read with a null scope covers every action type of the profile and only that profile', async () => {
    const { alice, profile } = await setup(SUM_ALL, { amount_daily_max: 25 }, ['a', 'b']);
    const other = await newProfile(alice.user.id, SUM_ALL, ['a', 'b']);
    await seed(alice, profile, 'a', { amount: 1 });
    await seed(alice, profile, 'b', { amount: 2 });
    await seed(alice, other, 'a', { amount: 100 });
    expect((await getWindowedConsumption(alice.group.id, profile.id, null)).daily.sums.amount).toBe(3);
    expect((await getWindowedConsumption(alice.group.id, profile.id, ['a'])).daily.sums.amount).toBe(1);
    expect((await getWindowedConsumption(alice.group.id, profile.id, [])).daily.count).toBe(0);
  });
});

describe('a bound with appliesTo [a] ignores b', () => {
  const ONLY_A: Record<string, BoundDef> = {
    a_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['a'] },
    b_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['b'] },
  };

  it('tickets and history of b neither consume nor are blocked by the bound', async () => {
    const { alice, profile, authorizationId } = await setup(ONLY_A, { a_daily_max: 1, b_daily_max: 50 }, ['a', 'b']);
    await seed(alice, profile, 'b');
    await seed(alice, profile, 'b');
    for (let i = 0; i < 3; i++) {
      const r = await ticket(alice, { authorizationId, profile, actionType: 'b' });
      expect(r.status).toBe(201);
    }
    expect((await ticket(alice, { authorizationId, profile, actionType: 'a' })).status).toBe(201);
    expect((await ticket(alice, { authorizationId, profile, actionType: 'a' })).status).toBe(403);
    expect((await ticket(alice, { authorizationId, profile, actionType: 'b' })).status).toBe(201);
  });
});

describe('concurrent tickets of different action types against one shared bound', () => {
  it('limit 5, ten parallel requests alternating a and b: exactly five pass, consumption = 5', async () => {
    const { alice, profile, authorizationId } = await setup(SHARED_COUNT, { daily_max: 5 }, ['a', 'b']);
    const rs = await Promise.all(
      Array.from({ length: 10 }, (_, i) => ticket(alice, { authorizationId, profile, actionType: i % 2 ? 'a' : 'b' })),
    );
    expect(rs.filter(r => r.status === 201)).toHaveLength(5);
    expect(rs.filter(r => r.status === 403 && code(r) === 'CUMULATIVE_LIMIT_EXCEEDED')).toHaveLength(5);
    expect((await getWindowedConsumption(alice.group.id, profile.id, ['a', 'b'])).daily.count).toBe(5);
  });

  it('one slot left, one request of a and one of b at once: only one passes', async () => {
    for (let round = 0; round < 5; round++) {
      const { alice, profile, authorizationId } = await setup(SHARED_COUNT, { daily_max: 3 }, ['a', 'b']);
      await seed(alice, profile, 'a');
      await seed(alice, profile, 'b');
      const rs = await Promise.all([
        ticket(alice, { authorizationId, profile, actionType: 'a' }),
        ticket(alice, { authorizationId, profile, actionType: 'b' }),
      ]);
      expect(rs.filter(r => r.status === 201)).toHaveLength(1);
      expect((await getWindowedConsumption(alice.group.id, profile.id, null)).daily.count).toBe(3);
    }
  });
});
