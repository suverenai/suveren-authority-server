import { describe, it, expect } from 'vitest';
import { additionText, profileAdditions, type ComparableProfile } from '@/lib/profile-additions';

/** A made-up area: the rule reads the profile's own declarations, never a profile's or a field's name. */
function area(over: { ttlMax?: number; actionTypes?: string[] | null; fields?: Record<string, unknown>; scope?: Record<string, unknown> } = {}): ComparableProfile {
  const actionTypes = over.actionTypes === undefined ? ['lend'] : over.actionTypes;
  return {
    ttl: { max: over.ttlMax ?? 86400 * 30 },
    boundsSchema: {
      ...(actionTypes ? { actionTypes } : {}),
      fields: over.fields ?? { lend_count: { type: 'number', boundType: { kind: 'cumulative_count', window: 'daily' } } },
    },
    scopeSchema: { fields: over.scope ?? {} },
  } as ComparableProfile;
}
const pick = (values: string[]) => ({ size: { type: 'string', displayName: 'Size', boundType: { kind: 'enum', values } } });

describe('what a new version allows beyond the old one', () => {
  it('nothing when the versions say the same, or the new one allows less', () => {
    expect(profileAdditions(area(), area())).toEqual([]);
    expect(profileAdditions(area({ actionTypes: ['lend', 'sell'] }), area({ ttlMax: 3600 }))).toEqual([]);
    expect(profileAdditions(area({ fields: pick(['l', 's']) }), area({ fields: pick(['s']) }))).toEqual([]);
  });

  it('a longer maximum duration', () => {
    expect(profileAdditions(area(), area({ ttlMax: 86400 * 365 }))).toEqual([{ kind: 'duration', from: 86400 * 30, to: 86400 * 365 }]);
  });

  it('a new action type under an existing limit', () => {
    expect(profileAdditions(area(), area({ actionTypes: ['lend', 'sell'] }))).toEqual([{ kind: 'action', value: 'sell' }]);
  });

  it('an action type that was refused before because no limit governed it, and is governed now', () => {
    const fields = (appliesTo: string[]) => ({ lend_count: { type: 'number', appliesTo, boundType: { kind: 'cumulative_count', window: 'daily' } } });
    const both = ['lend', 'sell'];
    expect(profileAdditions(area({ actionTypes: both, fields: fields(['lend']) }), area({ actionTypes: both, fields: fields(both) }))).toEqual([{ kind: 'action', value: 'sell' }]);
  });

  it('a version without a list of action types never limited them, so a later list adds nothing', () => {
    expect(profileAdditions(area({ actionTypes: null }), area({ actionTypes: ['lend', 'sell'] }))).toEqual([]);
  });

  it('a new choice under an existing limit or scope field', () => {
    expect(profileAdditions(area({ fields: pick(['s']) }), area({ fields: pick(['l', 's']) }))).toEqual([{ kind: 'choice', field: 'size', label: 'Size', value: 'l' }]);
    expect(profileAdditions(area({ scope: { place: { type: 'string', enum: ['a'] } } }), area({ scope: { place: { type: 'string', enum: ['a', 'b'] } } })))
      .toEqual([{ kind: 'choice', field: 'place', label: 'place', value: 'b' }]);
  });

  it('a higher maximum of an existing limit, or none any more', () => {
    const max = (maximum?: number) => area({ fields: { days: { type: 'number', maximum } } });
    expect(profileAdditions(max(10), max(20))).toEqual([{ kind: 'maximum', field: 'days', label: 'days', from: 10, to: 20 }]);
    expect(profileAdditions(max(10), max())).toEqual([{ kind: 'maximum', field: 'days', label: 'days', from: 10, to: null }]);
  });

  it('says each in plain words', () => {
    const say = (a: ComparableProfile, b: ComparableProfile) => profileAdditions(a, b).map((x) => additionText(x, '0.1'));
    expect(say(area(), area({ ttlMax: 86400 * 365, actionTypes: ['lend', 'sell'] }))).toEqual([
      'a mandate can last up to 365 days (30 days in 0.1)',
      'a new kind of action: "sell"',
    ]);
    expect(say(area({ fields: pick(['s']) }), area({ fields: pick(['l', 's']) }))).toEqual(['a new choice for Size: "l"']);
  });
});
