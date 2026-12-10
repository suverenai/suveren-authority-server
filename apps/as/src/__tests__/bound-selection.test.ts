/**
 * Bound selection — which limits apply to which action.
 *
 * The rule is read from the profile only (protocol.md → Bounds Schema, rules 3
 * and 7): `appliesTo` names the action types a cumulative bound governs, and a
 * bound without it governs every action type. The bound's name is never read.
 *
 * The name-based guess this replaces skipped calendar's `booking_daily_max`
 * for every `write`: a user could set "maximum 3 bookings per day" and the
 * agent could book thirty. The cases below pin that a bound is never dropped
 * because of its name.
 */
import { describe, it, expect } from 'vitest';
import { selectBound, type BoundSelectionField } from '../lib/bound-selection';

const count = (extra: Partial<BoundSelectionField> = {}): BoundSelectionField => ({
  boundType: { kind: 'cumulative_count' },
  ...extra,
});
const sum = (extra: Partial<BoundSelectionField> = {}): BoundSelectionField => ({
  boundType: { kind: 'cumulative_sum' },
  ...extra,
});

describe('selectBound — declared appliesTo is authoritative', () => {
  it('applies when the action is listed', () => {
    expect(selectBound(count({ appliesTo: ['write'] }), 'write').applies).toBe(true);
  });

  it('does not apply when the action is not listed', () => {
    expect(selectBound(count({ appliesTo: ['delete'] }), 'write').applies).toBe(false);
  });

  it('an empty list governs no action type', () => {
    expect(selectBound(count({ appliesTo: [] }), 'write').applies).toBe(false);
  });

  it('applies when the action type is unknown (fails closed)', () => {
    for (const actionType of [undefined, 'unknown']) {
      expect(selectBound(count({ appliesTo: ['write'] }), actionType).applies).toBe(true);
    }
  });

  it('a sum bound with appliesTo is filtered the same way', () => {
    expect(selectBound(sum({ appliesTo: ['charge'] }), 'charge').applies).toBe(true);
    expect(selectBound(sum({ appliesTo: ['charge'] }), 'refund').applies).toBe(false);
  });
});

describe('selectBound — no appliesTo: the bound governs every action type', () => {
  // The action types the old name-based guess skipped. Each one is now governed.
  const actionTypes = ['write', 'delete', 'send', 'read', 'booking', 'charge', 'refund', 'release', 'post'];

  for (const actionType of actionTypes) {
    it(`a count bound governs "${actionType}"`, () => {
      expect(selectBound(count(), actionType).applies).toBe(true);
    });
    it(`a sum bound governs "${actionType}"`, () => {
      expect(selectBound(sum(), actionType).applies).toBe(true);
    });
  }

  it('also when the action type is unknown', () => {
    for (const actionType of [undefined, 'unknown']) {
      expect(selectBound(count(), actionType).applies).toBe(true);
      expect(selectBound(sum(), actionType).applies).toBe(true);
    }
  });

  it('a bound without a boundType is passed on to its own check', () => {
    // checkBound refuses it (PROFILE_BOUND_UNCONFIGURED); selection must not hide it.
    expect(selectBound({}, 'write').applies).toBe(true);
  });
});
