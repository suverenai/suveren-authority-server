/**
 * "Copy settings from version X" — pure helpers for the team Profiles tab.
 *
 * A new profile version is a new profile id, and team settings
 * (`profile-config-store`) are stored per EXACT id. These helpers compute the
 * PRE-FILL for the edit form, and (`carry`) whether the same settings may
 * stand for the new version without the admin (profile-config-inherit.ts).
 * Nothing here stores anything. Pure, safe in client components.
 */

import { profileAdditions, type ComparableProfile, type ProfileAddition } from './profile-additions';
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

/** Do these settings name anyone: an approver, or someone who may give (`grantors`, `'all'` included; absent grantors fall back
 *  to the approvers)? Settings that name nobody are the admin's word "off". */
export function namesSomeone(config: CopyableConfig | null | undefined): boolean {
  if (!config) return false;
  return config.approvers.length > 0 || config.grantors === 'all' || (config.grantors?.length ?? 0) > 0;
}

/** The nearest version older than `targetId` that has settings, whatever they say (0.10 is newer than 0.9); null when there is none. */
export function nearestOlder(targetId: string, configs: Readonly<Record<string, unknown>>): string | null {
  const key = profileKeyOf(targetId);
  const targetVersion = versionOf(targetId);
  if (!targetVersion) return null;
  let best: string | null = null;
  for (const [id, cfg] of Object.entries(configs)) {
    if (!cfg || id === targetId || profileKeyOf(id) !== key || !versionOf(id)) continue;
    // compareVersionsDesc(a, b) > 0 ⇔ a is older than b.
    if (compareVersionsDesc(versionOf(id), targetVersion) <= 0) continue;
    if (best === null || compareVersionsDesc(versionOf(id), versionOf(best)) < 0) best = id;
  }
  return best;
}

/**
 * The profile id to offer "Copy settings from" for `targetId`, or null.
 *
 * Null when the target already has settings, when no OLDER version of the same profile (same id up to the last `@`) has any, or
 * when the nearest older ones name nobody: these are the team's settings, and nothing older ever replaces them.
 */
export function pickCopySource(
  targetId: string,
  configs: Readonly<Record<string, CopyableConfig | null | undefined>>,
): string | null {
  if (namesSomeone(configs[targetId])) return null;
  const nearest = nearestOlder(targetId, configs);
  return nearest !== null && namesSomeone(configs[nearest]) ? nearest : null;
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

/** A profile's limits by field name, without the two bookkeeping fields. */
export function capFieldsOf(profile: ComparableProfile): Record<string, FieldShape> {
  const fields = (profile as { boundsSchema?: { fields?: Record<string, FieldShape> } }).boundsSchema?.fields ?? {};
  return Object.fromEntries(Object.entries(fields).filter(([k]) => k !== 'profile' && k !== 'path'));
}

/** Why settings are not carried over: see ProfileConfigGap (profile-config-inherit.ts). */
export interface CarryWaits {
  reason: 'no_older_config' | 'new_fields_need_values' | 'allows_more';
  newFields?: string[];
  newFieldLabels?: string[];
  additions?: ProfileAddition[];
}

/** The settings `source` gives for `target`, or why they wait for the admin. */
export function carry(
  config: CopyableConfig, source: ComparableProfile, target: ComparableProfile, memberIds: readonly string[],
): { config: CopyableConfig } | { waits: CarryWaits } {
  const sourceFields = capFieldsOf(source);
  const targetFields = capFieldsOf(target);
  const plan = planCopy(config, sourceFields, targetFields, memberIds);

  // Nobody they let give is still in the team: the same state as no settings at all.
  if (plan.grantors !== 'all' && plan.grantors.length === 0) return { waits: { reason: 'no_older_config' } };

  const label = (field: string): string => ((targetFields[field] ?? sourceFields[field]) as { displayName?: string } | undefined)?.displayName ?? field;
  const newFields = plan.newFields.length > 0 ? { newFields: plan.newFields, newFieldLabels: plan.newFields.map(label) } : {};
  const additions = profileAdditions(source, target);
  // A cap the team set on a limit the new version no longer has is a decision the carry-over would drop.
  for (const { field } of plan.droppedCaps) {
    if (!additions.some((a) => 'field' in a && a.field === field)) additions.push({ kind: 'limit_gone', field, label: label(field) });
  }
  if (additions.length > 0) return { waits: { reason: 'allows_more', additions, ...newFields } };
  if (plan.newFields.length > 0) return { waits: { reason: 'new_fields_need_values', ...newFields } };

  return {
    config: {
      approvers: plan.approvers,
      grantors: plan.grantors,
      approvals: plan.approvals,
      ...(Object.keys(plan.caps).length > 0 ? { caps: plan.caps } : {}),
    },
  };
}
