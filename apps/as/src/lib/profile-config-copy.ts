/**
 * "Copy settings from version X" — pure helpers for the team Profiles tab.
 *
 * A new profile version is a new profile id, and team settings
 * (`profile-config-store`) are enforced per EXACT id. Nothing here changes
 * that: these helpers only compute a PRE-FILL for the edit form. The admin
 * reviews it and saves through the normal PUT; until then nothing is stored.
 *
 * No imports beyond profile-versions — safe in client components.
 */

import { compareVersionsDesc, profileKeyOf, versionOf } from './profile-versions';

export type CapKind = 'hard' | 'approval';

export interface CopyableCapConfig {
  value: number | string;
  kind: CapKind;
}

export interface CopyableConfig {
  approvers: string[];
  grantors?: string[] | 'all';
  approvals?: number;
  caps?: Record<string, CopyableCapConfig>;
}

/** A config counts as "settings" when it names anyone: an approver, or someone who may give (`grantors`, `'all'` included;
 *  absent grantors fall back to the approvers). Not `areaIsOn`: settings that name an approver but nobody who may give are
 *  still the team's latest word, and skipping them would bring older ones back. */
export function hasTeamSettings(config: CopyableConfig | null | undefined): boolean {
  if (!config) return false;
  return config.approvers.length > 0 || config.grantors === 'all' || (config.grantors?.length ?? 0) > 0;
}

/**
 * The profile id to offer "Copy settings from" for `targetId`, or null.
 *
 * Null when the target already has settings, or when no OLDER version of the
 * same profile (same id up to the last `@`) has settings. Otherwise the
 * nearest older configured version — 0.10 is newer than 0.9. These are the
 * team's settings: nothing older ever replaces them.
 */
export function pickCopySource(
  targetId: string,
  configs: Readonly<Record<string, CopyableConfig | null | undefined>>,
): string | null {
  if (hasTeamSettings(configs[targetId])) return null;
  const key = profileKeyOf(targetId);
  const targetVersion = versionOf(targetId);
  if (!targetVersion) return null;

  let best: string | null = null;
  for (const [id, cfg] of Object.entries(configs)) {
    if (id === targetId || profileKeyOf(id) !== key) continue;
    const v = versionOf(id);
    if (!v || !hasTeamSettings(cfg)) continue;
    // compareVersionsDesc(a, b) > 0 ⇔ a is older than b.
    if (compareVersionsDesc(v, targetVersion) <= 0) continue;
    if (best === null || compareVersionsDesc(v, versionOf(best)) < 0) best = id;
  }
  return best;
}

export interface CopyPlan {
  /** Approvers for the form (source approvers still in the team, in order). */
  approvers: string[];
  /** Source approvers who are no longer team members — not copied. */
  droppedApprovers: string[];
  /** Grantors for the form — `'all'` carries over unchanged (nothing to
   *  filter); an explicit list drops departed members the same way approvers
   *  does. */
  grantors: string[] | 'all';
  /** Grantors (explicit list only) who are no longer team members. */
  droppedGrantors: string[];
  /** How many distinct approvals an above-cap proposal needs. Copied as-is. */
  approvals: number;
  /** Cap values for the form, keyed by the NEW version's field names. */
  caps: Record<string, CopyableCapConfig>;
  /** Source caps whose field is gone in the new version, or whose value type
   *  (number vs. enum string) no longer matches the new field. */
  droppedCaps: { field: string; value: number | string; reason: 'missing' | 'type_mismatch' }[];
  /** Fields the new version has that the source version did not — no cap
   *  opinion carried over, number or enum alike. */
  newFields: string[];
}

export interface FieldShape {
  type?: string;
}

/**
 * Map a source config onto the new version's bound fields.
 *
 * - approvers/grantors: copied as-is, except members who have left the team
 *   (the picker could not show them, so they would be saved invisibly).
 * - caps: copied only for fields that exist in the new version with a
 *   matching value type (number cap → number-typed field, string/enum cap →
 *   string-typed field); everything else is listed in `droppedCaps`.
 * - `newFields`: cap-able fields in the new version absent from the source
 *   version — new limits the admin has not decided on yet.
 */
export function planCopy(
  source: CopyableConfig,
  sourceFields: Readonly<Record<string, FieldShape>>,
  targetFields: Readonly<Record<string, FieldShape>>,
  memberIds: readonly string[],
): CopyPlan {
  const members = new Set(memberIds);
  const approvers: string[] = [];
  const droppedApprovers: string[] = [];
  for (const a of source.approvers) {
    (members.has(a) ? approvers : droppedApprovers).push(a);
  }

  const sourceGrantors = source.grantors ?? source.approvers;
  let grantors: string[] | 'all';
  const droppedGrantors: string[] = [];
  if (sourceGrantors === 'all') {
    grantors = 'all';
  } else {
    grantors = [];
    for (const g of sourceGrantors) {
      (members.has(g) ? grantors : droppedGrantors).push(g);
    }
  }

  const caps: Record<string, CopyableCapConfig> = {};
  const droppedCaps: CopyPlan['droppedCaps'] = [];
  for (const [field, cap] of Object.entries(source.caps ?? {})) {
    const target = targetFields[field];
    if (!target) {
      droppedCaps.push({ field, value: cap.value, reason: 'missing' });
    } else if (!valueMatchesFieldType(cap.value, target)) {
      droppedCaps.push({ field, value: cap.value, reason: 'type_mismatch' });
    } else {
      caps[field] = cap;
    }
  }

  const newFields = Object.entries(targetFields)
    .filter(([f, shape]) => isCappableField(shape) && !(f in sourceFields))
    .map(([f]) => f);

  return {
    approvers,
    droppedApprovers,
    grantors,
    droppedGrantors,
    approvals: source.approvals ?? 1,
    caps,
    droppedCaps,
    newFields,
  };
}

function isNumberField(shape: FieldShape): boolean {
  return shape.type === undefined || shape.type === 'number';
}

function isCappableField(shape: FieldShape): boolean {
  return shape.type === undefined || shape.type === 'number' || shape.type === 'string';
}

function valueMatchesFieldType(value: number | string, shape: FieldShape): boolean {
  return typeof value === 'number' ? isNumberField(shape) : shape.type === 'string';
}
