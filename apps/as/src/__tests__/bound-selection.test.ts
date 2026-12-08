/**
 * Bound selection — which limits apply to which action.
 *
 * This is the rule that silently dropped calendar's `booking_daily_max` for as
 * long as it shipped: the bound is named after the domain concept ("booking")
 * while the manifest labelled the action "write", so the name-based match
 * failed and the limit was skipped with no error, no log, and no signal. A user
 * could set "maximum 3 bookings per day" and the agent could book thirty.
 *
 * Previously this logic was inline in the receipt route and reachable only via
 * a full end-to-end run, which is why nothing caught it.
 */
import { describe, it, expect } from 'vitest';
import { selectBound, type BoundSelectionField } from '../lib/bound-selection';

const count = (extra: Partial<BoundSelectionField> = {}): BoundSelectionField => ({
  boundType: { kind: 'cumulative_count' },
  ...extra,
});
const sum: BoundSelectionField = { boundType: { kind: 'cumulative_sum' } };

describe('selectBound — declared appliesTo is authoritative', () => {
  it('applies when the action is listed', () => {
    expect(selectBound('anything_daily_max', count({ appliesTo: ['write'] }), 'write').applies).toBe(true);
  });

  it('does not apply when the action is not listed', () => {
    expect(selectBound('anything_daily_max', count({ appliesTo: ['delete'] }), 'write').applies).toBe(false);
  });

  it('a domain-named bound works once declared — the calendar fix', () => {
    // The whole point: with appliesTo, the NAME stops mattering.
    expect(selectBound('booking_daily_max', count({ appliesTo: ['write'] }), 'write').applies).toBe(true);
  });

  it('never warns when the profile declared its intent', () => {
    expect(selectBound('booking_daily_max', count({ appliesTo: ['delete'] }), 'write').warning).toBeUndefined();
  });

  it('applies when the action type is unknown (fails closed)', () => {
    for (const actionType of [undefined, 'unknown']) {
      expect(selectBound('x_daily_max', count({ appliesTo: ['write'] }), actionType).applies).toBe(true);
    }
  });
});

describe('selectBound — name-convention fallback', () => {
  const cases: Array<[string, string, boolean, string]> = [
    // field,                        actionType, applies, why
    ['write_daily_max', 'write', true, 'prefix matches the action'],
    ['delete_daily_max', 'delete', true, 'prefix matches the action'],
    ['delete_daily_max', 'write', false, 'a delete limit must not block writes'],
    ['write_daily_max', 'delete', false, 'a write limit must not block deletes'],
    ['send_daily_max', 'send', true, 'email send limit — the one that worked'],
    ['read_daily_max', 'send', false, 'a read limit must never count sends'],
    ['post_monthly_max', 'post', true, 'monthly windows strip the same way'],
    ['post_weekly_max', 'post', true, 'weekly too, though no profile uses it'],
    ['transaction_count_daily_max', 'charge', true, 'transaction_* spans every action'],
    ['transaction_count_daily_max', 'refund', true, 'transaction_* spans every action'],
    ['booking_daily_max', 'write', false, 'THE BUG: calendar limit silently skipped'],
    ['booking_daily_max', 'booking', true, 'and how the manifest fix makes it apply'],
    ['some_limit', 'write', true, 'no window suffix ⇒ names no action ⇒ enforced'],
  ];

  for (const [field, actionType, applies, why] of cases) {
    it(`${field} + "${actionType}" → ${applies ? 'applies' : 'skipped'} (${why})`, () => {
      expect(selectBound(field, count(), actionType).applies).toBe(applies);
    });
  }

  it('warns — with the exact fix — whenever it skips a bound', () => {
    const { applies, warning } = selectBound('booking_daily_max', count(), 'write', 'calendar@0.4');

    expect(applies).toBe(false);
    expect(warning).toBeTruthy();
    // The warning has to be actionable: name the bound, both action types, and
    // the annotation that resolves it. This is the signal whose absence let the
    // calendar limit stay broken.
    expect(warning).toContain('booking_daily_max');
    expect(warning).toContain('calendar@0.4');
    expect(warning).toContain('"booking"');
    expect(warning).toContain('"write"');
    expect(warning).toContain('appliesTo: ["write"]');
  });

  it('sum bounds are never filtered by name — they are governed by their `of` field', () => {
    // amount_daily_max must apply to a charge even though "amount" is not an
    // action type. Filtering sums by name would disable every money bound.
    expect(selectBound('amount_daily_max', sum, 'charge').applies).toBe(true);
    expect(selectBound('spend_monthly_max', sum, 'purchase').applies).toBe(true);
  });

  it('an unknown action type enforces everything', () => {
    for (const actionType of [undefined, 'unknown']) {
      expect(selectBound('delete_daily_max', count(), actionType).applies).toBe(true);
    }
  });
});
