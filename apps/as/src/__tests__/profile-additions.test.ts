import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { additionText, additionTexts, profileAdditions, type ComparableProfile } from '@/lib/profile-additions';
import { carry } from '@/lib/profile-config-copy';
import { compareVersionsDesc, profileKeyOf } from '@/lib/profile-versions';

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
    expect(say(area({ fields: pick(['s']) }), area({ fields: pick(['l', 's']) }))).toEqual(['a new choice for "Size": "l"']);
  });
});

const BASE = {
  id: 'x/garden@0.1', version: '0.1', name: 'Garden', description: 'd',
  commitment_modes: ['review'], ownerSignature: { required: true },
  boundsSchema: {
    actionTypes: ['water', 'cut'], keyOrder: ['profile', 'daily_max', 'access'],
    fields: {
      profile: { type: 'string', required: true },
      daily_max: { type: 'number', required: true, unit: 'count', displayName: 'Per day', description: 'x', maximum: 10, appliesTo: ['water', 'cut'], boundType: { kind: 'cumulative_count', window: 'monthly' } },
      size_max: { type: 'number', required: false, boundType: { kind: 'per_transaction', of: 'size', requiredFor: ['water'] } },
      access: { type: 'string', required: true, boundType: { kind: 'enum', values: ['all', 'some', 'none'] } },
      hint: { type: 'string', required: false, enforced: false, boundType: { kind: 'enum', values: ['yes', 'no'] } },
    },
  },
  scopeSchema: { keyOrder: ['place'], fields: { place: { type: 'string', enum: ['bed', 'lawn'], constraint: { type: 'string', requiredFor: ['water'] } } }, atLeastOne: [{ fields: ['place'] }] },
  executionContextSchema: { fields: { place: { source: 'declared', required: true, constraint: { type: 'string' } } } },
  content_binding: { version: '2', kind: 'jcs', fields: ['a'], required_fields: ['a'], appliesTo: ['water'] },
  requiredGates: ['bounds', 'intent'], retention_minimum: 100, ttl: { default: 60, max: 600 },
};
type Draft = Record<string, any>;
const changed = (f: (d: Draft) => void): Draft => { const d = structuredClone(BASE) as Draft; f(d); return d; };
const bounds = (d: Draft) => d.boundsSchema.fields;

describe('equal or narrower: carried over', () => {
  it.each<[string, (d: Draft) => void]>([
    ['only words, prefills and order', (d) => { Object.assign(d, { id: 'x/garden@0.2', version: '0.2', name: 'N', description: 'e', whatsNew: 'w' }); Object.assign(bounds(d).daily_max, { displayName: 'P', description: 'y', default: 3, toolsDescription: 't' }); d.ttl.default = 30; d.boundsSchema.keyOrder.reverse(); }],
    ['a shorter maximum duration', (d) => { d.ttl.max = 599; }],
    ['fewer action types, choices and modes', (d) => { d.boundsSchema.actionTypes = ['water']; bounds(d).access.boundType.values = ['some', 'none']; d.scopeSchema.fields.place.enum = ['bed']; }],
    ['a lower maximum, and a first one', (d) => { bounds(d).daily_max.maximum = 9; bounds(d).size_max.maximum = 5; }],
    ['a limit now required, for more actions', (d) => { bounds(d).size_max.required = true; bounds(d).size_max.boundType.requiredFor = ['water', 'cut']; }],
    ['a limit that counts every action', (d) => { delete bounds(d).daily_max.appliesTo; }],
    ['a new scope field that must be filled in, a further rule, a further gate, more content bound', (d) => { d.scopeSchema.fields.when = { type: 'string', required: true }; d.scopeSchema.atLeastOne.push({ fields: ['when'] }); d.scopeSchema.fields.place.constraint.requiredFor.push('cut'); d.requiredGates.push('commitment'); d.content_binding.fields.push('b'); d.executionContextSchema.fields.when = { source: 'declared' }; }],
    ['a limit gone that was declared not enforced', (d) => { delete bounds(d).hint; }],
  ])('%s', (_w, f) => { expect(profileAdditions(BASE, changed(f))).toEqual([]); });
});

describe('everything else waits for the admin', () => {
  it.each<[string, (d: Draft) => void, Draft]>([
    ['no maximum duration any more', (d) => { delete d.ttl.max; }, { kind: 'duration', from: 600, to: null }],
    ['a limit gone', (d) => { delete bounds(d).daily_max; }, { kind: 'limit_gone', field: 'daily_max', label: 'Per day' }],
    ['a limit that can be left empty', (d) => { bounds(d).daily_max.required = false; }, { kind: 'limit_optional', field: 'daily_max' }],
    ['a limit that skips an action another limit still allows', (d) => { bounds(d).daily_max.appliesTo = ['water']; bounds(d).size_max.boundType.requiredFor = ['water', 'cut']; }, { kind: 'limit_skips', value: 'cut' }],
    ['a limit no longer required for an action', (d) => { bounds(d).size_max.boundType.requiredFor = []; }, { kind: 'limit_skips', field: 'size_max', value: 'water' }],
    ['another window', (d) => { bounds(d).daily_max.boundType.window = 'daily'; }, { kind: 'rule', field: 'daily_max' }],
    ['another unit', (d) => { bounds(d).daily_max.unit = 'EUR'; }, { kind: 'rule', field: 'daily_max' }],
    ['a limit only the gateway enforces', (d) => { bounds(d).daily_max.enforcedBy = 'gatekeeper'; }, { kind: 'rule', field: 'daily_max' }],
    ['a limit declared not enforced', (d) => { bounds(d).daily_max.enforced = false; }, { kind: 'rule', field: 'daily_max' }],
    ['the choices in another order', (d) => { bounds(d).access.boundType.values.reverse(); }, { kind: 'rule', field: 'access' }],
    ['the choices of a switch gone', (d) => { delete bounds(d).access.boundType.values; }, { kind: 'choice', field: 'access', value: null }],
    ['the choices of a scope field gone', (d) => { delete d.scopeSchema.fields.place.enum; }, { kind: 'choice', field: 'place', value: null }],
    ['a scope field gone', (d) => { d.scopeSchema.fields = {}; }, { kind: 'limit_gone', field: 'place' }],
    ['a new scope field that can be left empty: it may open something the older version did not have', (d) => { d.scopeSchema.fields.source = { type: 'string', required: false, displayName: 'Sources' }; }, { kind: 'scope_new', field: 'source', label: 'Sources' }],
    ['a scope rule gone', (d) => { delete d.scopeSchema.atLeastOne; }, { kind: 'rule', field: 'scopeSchema.atLeastOne' }],
    ['a further mode', (d) => { d.commitment_modes.push('automatic'); }, { kind: 'mode', value: 'automatic' }],
    ['no list of modes any more', (d) => { delete d.commitment_modes; }, { kind: 'mode', value: 'automatic' }],
    ['the own signature not needed', (d) => { d.ownerSignature.required = false; }, { kind: 'signature' }],
    ['the own signature not mentioned', (d) => { delete d.ownerSignature; }, { kind: 'signature' }],
    ['the list of action types gone', (d) => { delete d.boundsSchema.actionTypes; }, { kind: 'rule', field: 'boundsSchema.actionTypes' }],
    ['a value of the call no longer checked', (d) => { d.executionContextSchema.fields = {}; }, { kind: 'rule', field: 'executionContextSchema.place' }],
    ['less content bound', (d) => { d.content_binding.fields = []; }, { kind: 'rule', field: 'content_binding' }],
    ['a gate gone', (d) => { d.requiredGates = ['bounds']; }, { kind: 'rule', field: 'requiredGates' }],
    ['a shorter record', (d) => { d.retention_minimum = 99; }, { kind: 'rule', field: 'retention_minimum' }],
    ['a key nobody knows, at the top', (d) => { d.free_pass = true; }, { kind: 'rule', field: 'free_pass' }],
    ['a key nobody knows, in a limit', (d) => { bounds(d).daily_max.grace = 3; }, { kind: 'rule', field: 'daily_max' }],
    ['a key nobody knows, in a kind of limit', (d) => { bounds(d).daily_max.boundType.grace = 3; }, { kind: 'rule', field: 'daily_max' }],
    ['a key nobody knows, in the duration', (d) => { d.ttl.grace = 3; }, { kind: 'rule', field: 'ttl.grace' }],
  ])('%s', (_w, f, want) => {
    const got = profileAdditions(BASE, changed(f));
    expect(got).toContainEqual(expect.objectContaining(want));
    for (const a of got) expect(additionText(a, '0.1')).not.toMatch(/undefined|null|NaN/);
  });

  it('versions from before v0.7 name parts differently: renamed is not changed, and their scope choices are compared', () => {
    const old = changed((d) => { d.contextSchema = d.scopeSchema; delete d.scopeSchema; d.requiredGates = ['bounds', 'decision_owner']; d.receipt_lookup = true; });
    const now = changed((d) => { d.requiredGates = ['bounds', 'mandate_owner']; d.ticket_lookup = true; });
    expect(profileAdditions(old, now)).toEqual([]);
    now.scopeSchema.fields.place.enum.push('roof');
    expect(profileAdditions(old, now)).toEqual([{ kind: 'choice', field: 'place', label: 'place', value: 'roof' }]);
  });
});

describe('in words', () => {
  it('one field says one thing, the most important one; the parts that have no field say one sentence together', () => {
    const now = changed((d) => { bounds(d).daily_max.required = false; bounds(d).daily_max.unit = 'EUR'; bounds(d).daily_max.maximum = 20; d.retention_minimum = 1; d.content_binding.fields = []; d.ttl.max = 86400; });
    expect(additionTexts(profileAdditions(BASE, now), '0.1').sort()).toEqual([
      '"Per day" can be left empty',
      'a mandate can last up to 1 day (10 minutes in 0.1)',
      'another rule of this area changed',
    ]);
  });
  it('several new choices of one field are one sentence', () => {
    expect(additionTexts(profileAdditions(BASE, changed((d) => { d.scopeSchema.fields.place.enum.push('roof', 'wall'); })), '0.1')).toEqual(['new choices for "place": "roof", "wall"']);
  });
  it('a choice only in one of the two lists of a switch is seen', () => {
    const older = changed((d) => { bounds(d).access.enum = ['all', 'some', 'none']; bounds(d).access.boundType.values = ['some', 'none']; });
    const newer = changed((d) => { bounds(d).access.enum = ['some', 'none']; bounds(d).access.boundType.values = ['all', 'some', 'none']; });
    expect(profileAdditions(older, newer)).toEqual([{ kind: 'choice', field: 'access', label: 'access', value: 'all' }]);
  });
});

/**
 * Every step between two published versions that used to be carried over silently and now waits for the admin, read from the
 * catalog this server ships (bundled-profiles). A new version that changes this list changes what teams have to confirm.
 */
describe('the published catalog', () => {
  const dir = join(import.meta.dirname, '..', '..', 'bundled-profiles');
  const byArea = new Map<string, Array<{ version: string } & Record<string, unknown>>>();
  for (const [id, file] of Object.entries((JSON.parse(readFileSync(join(dir, 'index.json'), 'utf8')) as { profiles: Record<string, string> }).profiles)) {
    const profile = JSON.parse(readFileSync(join(dir, file), 'utf8'));
    if (!profile.boundsSchema) continue;
    const area = profileKeyOf(id).split('/').pop()!;
    byArea.set(area, [...(byArea.get(area) ?? []), profile].sort((a, b) => compareVersionsDesc(b.version, a.version)));
  }
  const say = (area: string, from: string, to: string) => {
    const at = (v: string) => byArea.get(area)!.find((p) => p.version === v)!;
    return profileAdditions(at(from), at(to)).map((a) => additionText(a, from));
  };

  it('delegation 0.5 to 0.6: the fixed list of areas became any area', () => {
    expect(say('delegation', '0.5', '0.6')).toEqual(['any value is possible for "Profiles the agent may propose mandates for"']);
  });
  it('email 0.8 to 0.9: documents can be attached', () => {
    expect(say('email', '0.8', '0.9')).toEqual(['a new setting: "Allowed attachment sources"']);
  });
  it('the whole list', () => {
    const waits: string[] = [];
    for (const [area, versions] of byArea) {
      versions.forEach((older, i) => versions.slice(i + 1).forEach((newer) => {
        const plan = carry({ approvers: ['u'] }, older, newer, ['u']);
        if ('waits' in plan && !plan.waits.newFields) waits.push(`${area} ${older.version} > ${newer.version}`);
      }));
    }
    expect(waits.sort()).toMatchInlineSnapshot(`
      [
        "delegation 0.4 > 0.6",
        "delegation 0.5 > 0.6",
        "deploy 0.7 > 0.10",
        "deploy 0.7 > 0.11",
        "deploy 0.7 > 0.12",
        "deploy 0.7 > 0.13",
        "deploy 0.8 > 0.10",
        "deploy 0.8 > 0.11",
        "deploy 0.8 > 0.12",
        "deploy 0.8 > 0.13",
        "deploy 0.9 > 0.10",
        "deploy 0.9 > 0.11",
        "deploy 0.9 > 0.12",
        "deploy 0.9 > 0.13",
        "email 0.4 > 0.5",
        "email 0.4 > 0.6",
        "email 0.5 > 0.6",
        "email 0.7 > 0.10",
        "email 0.7 > 0.9",
        "email 0.8 > 0.10",
        "email 0.8 > 0.9",
        "publish 0.4 > 0.8",
        "publish 0.5 > 0.8",
        "publish 0.6 > 0.8",
        "publish 0.7 > 0.8",
        "records 0.4 > 0.5",
        "records 0.4 > 0.6",
      ]
    `);
  });
});
