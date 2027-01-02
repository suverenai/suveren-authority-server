/**
 * Effective team profile config — carry-over across profile versions
 * ("Build C + B", 2026-10-10).
 *
 * `profile-config-store.ts` stores approvers/caps per EXACT profile version
 * id, so a brand-new version (e.g. `customers@0.10` after `customers@0.9`)
 * starts with no config at all — every profile release used to re-lock every
 * team until an admin re-saved it (see that file's header + the mandate
 * route's team gate). This module computes, at READ time, what the config
 * WOULD be if the admin had copied it forward from the nearest older
 * configured version — reusing the exact same plan the dashboard's "Copy
 * settings from X" button already computes (`profile-config-copy.ts`), so
 * there is only one place that decides what carries over and what doesn't.
 *
 * Read-time, not persisted — the choice the task asked to make explicit:
 *   - no migration, no new column, no extra write on the ticket-issuance hot
 *     path (that path already does real work inside a locked transaction;
 *     adding a write here would extend how long the budget lock is held for
 *     no benefit — the ticket route doesn't even persist the config, it just
 *     reads it);
 *   - always reflects the CURRENT team roster — a member who leaves drops
 *     out of an inherited approver list on the very next read, with no
 *     cleanup job and no stale copy to invalidate;
 *   - "an explicit config always wins" falls out for free: the inherited
 *     value is only ever computed when `getProfileConfig(groupId, exactId)`
 *     is null, so there is never a race between an explicit row and an
 *     inherited one, and nothing to reconcile if the admin saves later;
 *   - auditable: nothing is written as a side effect of a GET or a ticket
 *     request, so a `group_profile_configs` row existing for (group,
 *     profile) is still exactly "an admin saved this" — never "the system
 *     guessed". The dashboard still offers Save, which is what turns an
 *     inherited config into an explicit one.
 * The cost is recomputing the plan on every read that misses the exact
 * version — one extra indexed query for the group's configs, two profile
 * lookups, and pure in-memory diffing — which is cheap next to the Ed25519
 * signing and DB transaction this already sits beside.
 */

import { getProfileConfig, getProfileConfigsForGroup, type ProfileConfig } from './profile-config-store';
import { pickCopySource, planCopy, type FieldShape } from './profile-config-copy';
import { profileAdditions, type ProfileAddition } from './profile-additions';
import { resolveProfile } from './profiles-store';
import { getGroupMembers } from './groups-store';
import { profileKeyOf } from './profile-versions';

export interface ProfileConfigGap {
  /**
   * 'no_older_config' — no version of this profile has ever been configured
   * for this group (or nobody the newest settings let give is still in the
   * team) — the refusal is the same one the group has always gotten.
   * 'new_fields_need_values' — an older version IS configured, but the new
   * version adds number field(s) the admin has not put a value to; carrying
   * those over automatically would be guessing a limit nobody set.
   * 'allows_more' — an older version IS configured, but the new version
   * allows more than it did (profile-additions.ts). The admin decided the
   * settings without it, so the admin confirms them once for this version.
   */
  reason: 'no_older_config' | 'new_fields_need_values' | 'allows_more';
  /** The nearest older configured version, when one exists but could not be
   *  carried over automatically. Absent for 'no_older_config'. */
  sourceId?: string;
  /** The new version's number fields the carried-over config has no cap
   *  opinion on, when there are any. */
  newFields?: string[];
  /** What the new version allows beyond the source version. Present only for 'allows_more'. */
  additions?: ProfileAddition[];
}

export type ResolvedProfileConfig =
  | { config: ProfileConfig; inheritedFrom: string | null }
  | { config: null; gap: ProfileConfigGap };

function capFieldsOf(fields: Record<string, FieldShape> | undefined): Record<string, FieldShape> {
  const out: Record<string, FieldShape> = {};
  for (const [k, f] of Object.entries(fields ?? {})) {
    if (k !== 'profile' && k !== 'path') out[k] = f;
  }
  return out;
}

/**
 * The effective profile config for a group:
 *   1. an explicit, saved config for this exact profile id, if there is one;
 *   2. else a carried-over config computed from the nearest older configured
 *      version of the same profile, when carrying it over is safe;
 *   3. else `gap` describing why the profile is not enabled for this group.
 */
export async function resolveProfileConfig(
  groupId: string,
  profileId: string,
): Promise<ResolvedProfileConfig> {
  const exact = await getProfileConfig(groupId, profileId);
  if (exact) return { config: exact, inheritedFrom: null };

  const allConfigs = await getProfileConfigsForGroup(groupId);
  const sourceId = pickCopySource(profileId, allConfigs);
  if (!sourceId) return { config: null, gap: { reason: 'no_older_config' } };

  const sourceConfig = allConfigs[sourceId];
  const [sourceProfile, targetProfile, members] = await Promise.all([
    resolveProfile(sourceId),
    resolveProfile(profileId),
    getGroupMembers(groupId),
  ]);

  // Can't compare field shapes without both profile definitions resolved —
  // refuse to guess rather than carry over blind. Reported the same way as
  // "nothing to carry over from" rather than invented as a new gap reason:
  // a profile that can't be resolved is not a case the admin can act on by
  // naming fields, only by the profile existing again.
  if (!sourceProfile || !targetProfile) {
    return { config: null, gap: { reason: 'no_older_config' } };
  }

  const plan = planCopy(
    sourceConfig,
    capFieldsOf(sourceProfile.boundsSchema?.fields as Record<string, FieldShape> | undefined),
    capFieldsOf(targetProfile.boundsSchema?.fields as Record<string, FieldShape> | undefined),
    members.map((m) => m.userId),
  );

  // The new version allows more than the one the admin decided on: the admin confirms it with a save.
  const additions = profileAdditions(sourceProfile, targetProfile);
  if (additions.length > 0) {
    return { config: null, gap: { reason: 'allows_more', sourceId, additions, ...(plan.newFields.length > 0 ? { newFields: plan.newFields } : {}) } };
  }

  // Safety condition: a NEW bound field the source version never had an
  // opinion on blocks automatic carry-over. Stay not-enabled and name the
  // field(s) so the refusal is actionable.
  if (plan.newFields.length > 0) {
    return { config: null, gap: { reason: 'new_fields_need_values', sourceId, newFields: plan.newFields } };
  }

  // Availability now turns on GRANTORS (TR5), not approvers — a team can
  // have approvers with no grantors (nobody left to above-cap-approve is a
  // different, unrelated gap; nobody left to GRANT is "not available", the
  // same state a missing config produces). `'all'` is always available, by
  // construction (every current+future member).
  const grantorsEmpty = plan.grantors !== 'all' && plan.grantors.length === 0;
  if (grantorsEmpty) {
    // Every grantor on the source version has since left the team —
    // carrying over would produce the exact "not available" state a
    // missing config already produces, so report it as that, not as a
    // config with an empty grantor list (which profile-config-store's own
    // semantics treat as "not available" anyway, but this skips the
    // round-trip through that equivalence for callers inspecting `gap`).
    return { config: null, gap: { reason: 'no_older_config' } };
  }

  const config: ProfileConfig = {
    approvers: plan.approvers,
    grantors: plan.grantors,
    approvals: plan.approvals,
    ...(Object.keys(plan.caps).length > 0 ? { caps: plan.caps } : {}),
  };
  return { config, inheritedFrom: sourceId };
}

/**
 * No settings resolved for this profile, but the group has settings for ANOTHER version of the same area, and a profile that
 * the carry-over needs could not be loaded (the profile source is unreachable). Then "no settings" is not a verdict: callers
 * answer a retryable 503 and refuse nothing for good. Only meaningful after `resolveProfileConfig` returned no config.
 */
export async function carryOverUnreadable(groupId: string, profileId: string): Promise<boolean> {
  const area = profileKeyOf(profileId);
  const family = Object.keys(await getProfileConfigsForGroup(groupId)).filter((id) => id !== profileId && profileKeyOf(id) === area);
  if (family.length === 0) return false;
  const loaded = await Promise.all([profileId, ...family].map((id) => resolveProfile(id)));
  return loaded.some((p) => !p);
}
