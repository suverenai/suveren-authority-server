/**
 * SEAM 3 — the exact edge of each cumulative window (protocol.md, window semantics).
 *
 * daily / weekly are rolling: a ticket counts while `now − timestamp` is LESS than 86 400 / 604 800 s, so one exactly
 * a window old no longer counts. monthly is the calendar month (UTC): its first second counts.
 *
 * The clock (Date only) is frozen, so each case lands exactly on its second against the real Postgres, and every
 * reader of consumption is asked about the same instant: the ticket route, the check when a proposal is filed, a
 * mandate's usage and the dashboard's figures.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import type { AgentProfile, ProfileBoundsField } from '@humanagencyp/hap-core';
import { newActor, newProfile, grant, ticket, propose, code, type Actor, type BoundDef } from './harness';
import * as receipts from '../../lib/receipts-store';
import { storeReceipt, createReceiptId, getCumulativeStateByBound } from '../../lib/receipts-store';
import { getAuthorization } from '../../lib/authz-store';
import { cumulativeUsageFor } from '../../lib/proposal-room';

const DAY = 86_400;
const WEEK = 7 * DAY;
const NOW = Math.floor(Date.now() / 1000);
const startOfUtcMonth = (() => {
  const d = new Date(NOW * 1000);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), 1) / 1000;
})();

beforeEach(() => { vi.useFakeTimers({ toFake: ['Date'], now: NOW * 1000 + 400 }); });
afterEach(() => { vi.restoreAllMocks(); vi.useRealTimers(); });

async function seed(actor: Actor, profile: AgentProfile, timestamp: number, amount: number): Promise<void> {
  await storeReceipt({
    id: createReceiptId(), groupId: actor.group.id, userId: actor.user.id, authorizationId: 'authz_00000000-0000-4000-8000-000000000001',
    profileId: profile.id, path: profile.id, action: 'pay__charge', actionType: 'charge', executionContext: { amount },
    cumulativeState: { daily: { amount: 0, count: 0 }, monthly: { amount: 0, count: 0 } }, limits: {}, timestamp, signature: 'seeded',
  });
}

type Window = 'daily' | 'weekly' | 'monthly';

/** One prior ticket of 60 at `timestamp`, a sum limit of 100 on `window`; what every reader says about it. */
async function readers(window: Window, timestamp: number) {
  const field = `amount_${window}_max`;
  const bounds: Record<string, BoundDef> = { [field]: { kind: 'cumulative_sum', of: 'amount', window, appliesTo: ['charge'] } };
  const alice = await newActor('edge');
  const profile = await newProfile(alice.user.id, bounds);
  const authorizationId = await grant(alice, profile, { bounds: { [field]: 100 } });
  await seed(alice, profile, timestamp, 60);

  const usage = (await cumulativeUsageFor((await getAuthorization(authorizationId))!)).find((u) => u.field === field)!.used;
  const fields = profile.boundsSchema!.fields as unknown as Record<string, ProfileBoundsField>;
  const dashboard = (await getCumulativeStateByBound(alice.group.id, profile.id, fields))[field][`${window}_amount`];
  // 60 + 50 is over the limit of 100 exactly when the prior ticket counts.
  const filed = await propose(alice, authorizationId, profile, { actionType: 'charge', tool_args: { amount: 50 }, execution_context: { amount: 50 } });
  const drawn = await ticket(alice, { authorizationId, profile, executionContext: { amount: 50 } });
  return { usage, dashboard, filed, drawn };
}

const COUNTS = { daily: NOW - DAY + 1, weekly: NOW - WEEK + 1, monthly: startOfUtcMonth } as const;

describe.each([
  ['daily', 'one second less than a day old', COUNTS.daily],
  ['weekly', 'one second less than a week old', COUNTS.weekly],
  ['monthly', 'in the first second of the month', COUNTS.monthly],
] as const)('%s: a ticket %s counts', (window, _text, timestamp) => {
  it('for the ticket, the proposal, the usage and the dashboard', async () => {
    const r = await readers(window, timestamp);
    expect(r.usage).toBe(60);
    expect(r.dashboard).toBe(60);
    expect(r.filed.status, JSON.stringify(r.filed.body)).toBe(403);
    expect(r.drawn.status).toBe(403);
    expect(code(r.drawn)).toBe('CUMULATIVE_LIMIT_EXCEEDED');
  });
});

describe.each([
  ['daily', 'exactly a day old', NOW - DAY],
  ['daily', 'one second more than a day old', NOW - DAY - 1],
  ['weekly', 'exactly a week old', NOW - WEEK],
  ['weekly', 'one second more than a week old', NOW - WEEK - 1],
  ['monthly', 'from the last second of the month before', startOfUtcMonth - 1],
] as const)('%s: a ticket %s does not count', (window, _text, timestamp) => {
  it('for the ticket, the proposal, the usage and the dashboard; the signed totals leave it out', async () => {
    const r = await readers(window, timestamp);
    expect(r.usage).toBe(0);
    expect(r.dashboard).toBe(0);
    expect(r.filed.status, JSON.stringify(r.filed.body)).toBe(201);
    expect(r.drawn.status, JSON.stringify(r.drawn.body)).toBe(201);
    expect(r.drawn.body.ticket.timestamp).toBe(NOW);
    expect(r.drawn.body.ticket.cumulativeState[window]).toEqual({ amount: 50, count: 1 });
  });
});

describe('one instant per ticket', () => {
  it('a ticket is stamped with the second its windows were read at, even when the clock moves on before signing', async () => {
    const alice = await newActor('instant');
    const profile = await newProfile(alice.user.id, { charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] } });
    const authorizationId = await grant(alice, profile, { bounds: { charge_daily_max: 3 } });
    const real = receipts.getWindowedConsumption;
    const readAt: (number | undefined)[] = [];
    vi.spyOn(receipts, 'getWindowedConsumption').mockImplementation(async (g, p, a, at, trx) => {
      readAt.push(at);
      const w = await real(g, p, a, at, trx);
      vi.setSystemTime(Date.now() + 5_000);
      return w;
    });
    const r = await ticket(alice, { authorizationId, profile });
    expect(r.status, JSON.stringify(r.body)).toBe(201);
    expect(readAt.length).toBeGreaterThan(0);
    expect(new Set(readAt)).toEqual(new Set([NOW]));
    expect(r.body.ticket.timestamp).toBe(NOW);
  });
});
