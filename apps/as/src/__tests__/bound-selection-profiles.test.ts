/**
 * Bound selection over every real profile: what changed when the field-name
 * fallback was removed, and what did not.
 *
 * `oldSelectBound` below is the rule as it was before (frozen copy): a count
 * bound without `appliesTo` named `<x>_daily|weekly|monthly_max` applied only
 * to action type `x` (or to every type when `x` started with "transaction").
 * The new rule reads absence as "every action type".
 *
 * Checked for every cumulative bound of every profile, against every action
 * type any profile names:
 *   1. A profile the Authority Server accepts a new mandate under (hap-core
 *      `validateProfile` passes) selects exactly as before — tickets under
 *      current mandates are unchanged.
 *   2. Where the answer changed, it changed in one direction only: a bound
 *      that was skipped now applies. Nothing that applied is dropped.
 *   3. The profile versions that change are exactly the known ones whose
 *      count bounds lack `appliesTo` (content/0.8/review.md → D4, marked †),
 *      minus charge@0.4 and purchase@0.4, whose `transaction_count_*` bound
 *      already applied to every action type.
 *
 * Profiles: the AS's bundled copy always; also the directory named by
 * HAP_PROFILES_DIR when set (a hap-profiles checkout — what the hosted
 * Authority Server loads from `main`).
 */
import { describe, it, expect } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { validateProfile, type AgentProfile } from '@humanagencyp/hap-core';
import { selectBound, type BoundSelectionField } from '../lib/bound-selection';

function oldSelectBound(fieldName: string, fieldDef: BoundSelectionField, actionType: string | undefined): boolean {
  const known = !!actionType && actionType !== 'unknown';
  if (fieldDef.appliesTo) return known ? fieldDef.appliesTo.includes(actionType!) : true;
  if (fieldDef.boundType?.kind !== 'cumulative_count' || !known) return true;
  const prefix = fieldName.replace(/_(?:daily|monthly|weekly)_max$/, '');
  const matches = prefix === actionType || prefix.startsWith('transaction');
  return !(prefix !== fieldName && !matches);
}

/** The versions whose selection changes (D4 † minus the two `transaction_count_*` profiles). */
const KNOWN_CHANGED = new Set([
  'calendar@0.4', 'customers@0.4', 'customers@0.5', 'deploy@0.6', 'deploy@0.7', 'deploy@0.8',
  'email@0.4', 'email@0.5', 'publish@0.4', 'records@0.4',
]);

function loadDir(dir: string): AgentProfile[] {
  const index = JSON.parse(readFileSync(join(dir, 'index.json'), 'utf8')) as { profiles: Record<string, string> };
  return Object.values(index.profiles).map((rel) => JSON.parse(readFileSync(join(dir, rel), 'utf8')) as AgentProfile);
}

const short = (id: string) => id.split('/').pop()!;

const dirs: Array<[string, string]> = [['bundled', join(process.cwd(), 'bundled-profiles')]];
if (process.env.HAP_PROFILES_DIR) dirs.push(['HAP_PROFILES_DIR', process.env.HAP_PROFILES_DIR]);

for (const [label, dir] of dirs) {
  describe(`bound selection over every profile (${label})`, () => {
    it('the directory exists', () => {
      expect(existsSync(join(dir, 'index.json'))).toBe(true);
    });

    const profiles = existsSync(join(dir, 'index.json')) ? loadDir(dir) : [];

    // Every action type any profile names: registries, appliesTo members, and the
    // names the old rule derived from field names.
    const actionTypes = new Set<string>();
    for (const p of profiles) {
      for (const at of (p.boundsSchema as { actionTypes?: string[] } | undefined)?.actionTypes ?? []) actionTypes.add(at);
      for (const [name, def] of Object.entries(p.boundsSchema?.fields ?? {})) {
        for (const at of (def as BoundSelectionField).appliesTo ?? []) actionTypes.add(at);
        const prefix = name.replace(/_(?:daily|monthly|weekly)_max$/, '');
        if (prefix !== name) actionTypes.add(prefix);
      }
    }
    const candidates: Array<string | undefined> = [...actionTypes, 'unknown', undefined];

    const changed = new Set<string>();
    const dropped: string[] = [];
    const changedInValid: string[] = [];
    for (const p of profiles) {
      const valid = validateProfile(p).length === 0;
      for (const [name, raw] of Object.entries(p.boundsSchema?.fields ?? {})) {
        const def = raw as BoundSelectionField;
        const kind = def.boundType?.kind;
        if (kind !== 'cumulative_count' && kind !== 'cumulative_sum') continue;
        for (const at of candidates) {
          const before = oldSelectBound(name, def, at);
          const after = selectBound(def, at).applies;
          if (before === after) continue;
          changed.add(short(p.id));
          if (before && !after) dropped.push(`${short(p.id)} ${name} ${at}`);
          if (valid) changedInValid.push(`${short(p.id)} ${name} ${at}`);
        }
      }
    }

    it('reads at least one profile', () => {
      expect(profiles.length).toBeGreaterThan(0);
    });

    it('every profile a new mandate can name selects exactly as before', () => {
      expect(changedInValid).toEqual([]);
    });

    it('nothing that applied before is dropped', () => {
      expect(dropped).toEqual([]);
    });

    it('only the known old versions change', () => {
      expect([...changed].filter((id) => !KNOWN_CHANGED.has(id))).toEqual([]);
    });
  });
}
