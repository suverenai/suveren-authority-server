import { describe, expect, it } from 'vitest';
import { buildCumulativeState, type WindowedConsumption } from '../lib/receipts-store';

const windowed: WindowedConsumption = {
  daily: { count: 1, sums: { amount: 10 } },
  weekly: { count: 4, sums: { amount: 40 } },
  monthly: { count: 9, sums: { amount: 90 } },
};

const count = (window: string) => ({ type: 'number', boundType: { kind: 'cumulative_count', window } });

describe("a ticket's cumulativeState carries weekly only when the profile has a weekly bound (protocol 0.7/0.8, Cumulative State)", () => {
  it('a profile with daily and monthly bounds: exactly daily and monthly, as before', () => {
    const s = buildCumulativeState(windowed, null, 0, { post_daily_max: count('daily'), post_monthly_max: count('monthly') });
    expect(s).toEqual({ daily: { amount: 0, count: 2 }, monthly: { amount: 0, count: 10 } });
    expect('weekly' in s).toBe(false);
  });

  it('a weekly bound adds weekly: the last 7 days plus this call', () => {
    const s = buildCumulativeState(windowed, null, 0, { post_daily_max: count('daily'), post_weekly_max: count('weekly') });
    expect(s.weekly).toEqual({ amount: 0, count: 5 });
    expect(Object.keys(s)).toEqual(['daily', 'weekly', 'monthly']);
  });

  it('a weekly sum adds the summed field', () => {
    const s = buildCumulativeState(windowed, 'amount', 7, {
      amount_weekly_max: { type: 'number', boundType: { kind: 'cumulative_sum', of: 'amount', window: 'weekly' } },
    });
    expect(s.weekly).toEqual({ amount: 47, count: 5 });
    expect(s.daily).toEqual({ amount: 17, count: 2 });
  });

  it('the window is read from boundType, never from the name', () => {
    const s = buildCumulativeState(windowed, null, 0, { weekly_cap: count('daily') });
    expect('weekly' in s).toBe(false);
  });
});
