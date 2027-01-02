/**
 * A team's settings for a profile version: for GIVING a mandate (`resolveProfileConfig`), and for a mandate IN USE (`settingsInUse`).
 *
 * `profile-config-store.ts` stores settings per EXACT profile version, so a brand-new version starts with none. For giving, the
 * settings of a version are worked out on every read:
 *   1. its own saved settings;
 *   2. else those of the nearest older version with settings, carried over with the plan the dashboard's "Copy settings from X" uses
 *      (`profile-config-copy.ts`), but only when the new version allows no more (`profile-additions.ts`), adds no limit, and drops
 *      no cap the team set. Otherwise the admin confirms the version with a save;
 *   3. and never more than the NEWEST saved settings of the area allow (`limitTo`): a person taken out there cannot give under an
 *      older version whose own settings still name them, and its approvers and caps count there too. A cap an older version
 *      cannot keep (it has no such limit, or counts it differently) means nothing is given under that version.
 * Settings that name nobody are the admin's word "off": nothing older comes back.
 *
 * A mandate in use is another question. A change of settings applies to mandates given from then on, so a ticket asks only whether
 * the area is on for its version. What waits for the admin above, waits for new mandates; none in use stops for it.
 *
 * Nothing is persisted: a row still means "an admin saved this", a member who left drops out on the next read, and there is nothing
 * to reconcile when the admin saves later.
 */

import {
  areaIsOn, effectiveApprovals, effectiveGrantors, getProfileConfig, getProfileConfigsForGroup,
  type CapConfig, type CapFieldShape, type ProfileConfig,
} from './profile-config-store';
import { capFieldsOf, carry, nearestOlder } from './profile-config-copy';
import type { ProfileAddition } from './profile-additions';
import { listAllProfiles, resolveProfile } from './profiles-store';
import { getGroupMembers } from './groups-store';
import { compareVersionsDesc, profileKeyOf, versionOf } from './profile-versions';

export interface ProfileConfigGap {
  /**
   * 'no_older_config' — no older version has settings, or the nearest ones are off (they name nobody, or nobody they let give is
   * still in the team).
   * 'new_fields_need_values' — the new version adds limits the admin has not put a value to; carrying the settings over would be
   * guessing a limit nobody set.
   * 'allows_more' — the new version allows more than the one the admin decided on, or drops a cap the team set.
   * 'cap_not_kept' — this is an older version, and the newest settings cap a limit it does not have, or counts differently. The cap
   * cannot be kept under it, so nothing is given under it.
   */
  reason: 'no_older_config' | 'new_fields_need_values' | 'allows_more' | 'cap_not_kept';
  /** The older version the settings would come from (`gapFromNewestEnabled`: the one to copy from). Absent for 'no_older_config'. */
  sourceId?: string;
  /** The new version's limits the source version does not have, when there are any. */
  newFields?: string[];
  /** Their names in words, same order. */
  newFieldLabels?: string[];
  /** What the new version allows beyond the source version. Present only for 'allows_more'. */
  additions?: ProfileAddition[];
  /** For 'cap_not_kept': the newest saved version, and its caps this version cannot keep, in words. */
  newestId?: string;
  capLabels?: string[];
}

export type ResolvedProfileConfig =
  /** `limitedBy`: the newest saved version, when it is newer than this one and limits it. */
  | { config: ProfileConfig; inheritedFrom: string | null; limitedBy?: string }
  | { config: null; gap: ProfileConfigGap };

/** The settings a new mandate for this profile version is given under, or why there are none (see the header). */
export async function resolveProfileConfig(groupId: string, profileId: string): Promise<ResolvedProfileConfig> {
  const own = await resolveUnlimited(groupId, profileId);
  if (own.config === null) return own;
  const rows = await getProfileConfigsForGroup(groupId);
  const newest = newestRow(profileId, rows);
  if (newest === null || !isOlder(profileId, newest)) return own;
  const limited = await limitTo(own.config, profileId, rows[newest], newest);
  if ('notKept' in limited) return { config: null, gap: { reason: 'cap_not_kept', newestId: newest, capLabels: limited.notKept } };
  return { ...own, config: limited.config, limitedBy: newest };
}

async function resolveUnlimited(groupId: string, profileId: string): Promise<ResolvedProfileConfig> {
  const exact = await getProfileConfig(groupId, profileId);
  if (exact) return { config: exact, inheritedFrom: null };

  const rows = await getProfileConfigsForGroup(groupId);
  const sourceId = nearestOlder(profileId, rows);
  if (!sourceId || !areaIsOn(rows[sourceId])) return { config: null, gap: { reason: 'no_older_config' } };

  const [source, target, members] = await Promise.all([resolveProfile(sourceId), resolveProfile(profileId), getGroupMembers(groupId)]);
  // Without both profiles nothing can be compared: refuse to guess. `carryOverUnreadable` tells this case apart.
  if (!source || !target) return { config: null, gap: { reason: 'no_older_config' } };

  const memberIds = members.map((m) => m.userId);
  const carried = carry(rows[sourceId], source, target, memberIds);
  if ('config' in carried) return { config: carried.config, inheritedFrom: sourceId };
  if (carried.waits.reason === 'no_older_config') return { config: null, gap: carried.waits };

  return { config: null, gap: { ...carried.waits, sourceId } };
}

/**
 * The same gap, naming the newest older version the team can give under, as the dashboard and the gateway do: the settings may
 * already carry over to a version between the saved one and this one. For the refusal a person reads.
 */
export async function gapFromNewestEnabled(groupId: string, profileId: string, gap: ProfileConfigGap): Promise<ProfileConfigGap> {
  const savedId = gap.sourceId;
  if (!savedId) return gap;
  const [rows, members, all] = await Promise.all([getProfileConfigsForGroup(groupId), getGroupMembers(groupId), listAllProfiles()]);
  const saved = all.find((p) => p.id === savedId);
  const target = all.find((p) => p.id === profileId);
  if (!saved || !target || !rows[savedId]) return gap;
  const memberIds = members.map((m) => m.userId);
  const between = all
    .filter((p) => profileKeyOf(p.id) === profileKeyOf(profileId) && isOlder(p.id, profileId) && isOlder(savedId, p.id))
    .sort((a, b) => compareVersionsDesc(versionOf(a.id), versionOf(b.id)));
  for (const p of between) {
    const step = carry(rows[savedId], saved, p, memberIds);
    if (!('config' in step)) continue;
    const last = carry(step.config, p, target, memberIds);
    if ('waits' in last) return { ...last.waits, sourceId: p.id };
  }
  return gap;
}

/** Is `a` an older version than `b`? (0.9 is older than 0.10.) */
const isOlder = (a: string, b: string): boolean => compareVersionsDesc(versionOf(a), versionOf(b)) > 0;

/** The newest version of this area with saved settings, whatever they say. */
function newestRow(profileId: string, rows: Readonly<Record<string, ProfileConfig>>): string | null {
  const ids = Object.keys(rows).filter((id) => profileKeyOf(id) === profileKeyOf(profileId) && versionOf(id));
  return ids.sort((a, b) => compareVersionsDesc(versionOf(a), versionOf(b)))[0] ?? null;
}

/**
 * Settings of an older version, never more than the newest saved ones allow:
 *   - who may give: only people both name;
 *   - who approves, and how many: the newest settings, so nobody taken out there approves here;
 *   - caps: the stricter of the two. A cap the older version cannot keep is reported (`notKept`).
 */
async function limitTo(older: ProfileConfig, olderId: string, newest: ProfileConfig, newestId: string): Promise<{ config: ProfileConfig } | { notKept: string[] }> {
  const mine = effectiveGrantors(older);
  const theirs = effectiveGrantors(newest);
  const grantors = mine === 'all' ? theirs : theirs === 'all' ? mine : mine.filter((id) => theirs.includes(id));
  const { caps, notKept } = await stricterCaps(older, olderId, newest, newestId);
  if (notKept.length > 0) return { notKept };
  return { config: { approvers: newest.approvers, grantors, approvals: effectiveApprovals(newest), ...(Object.keys(caps).length > 0 ? { caps } : {}) } };
}

async function stricterCaps(older: ProfileConfig, olderId: string, newest: ProfileConfig, newestId: string): Promise<{ caps: Record<string, CapConfig>; notKept: string[] }> {
  const caps: Record<string, CapConfig> = { ...older.caps };
  const notKept: string[] = [];
  if (Object.keys(newest.caps ?? {}).length === 0) return { caps, notKept };
  const [a, b] = (await Promise.all([resolveProfile(olderId), resolveProfile(newestId)])).map(
    (p) => p && (capFieldsOf(p) as Record<string, CapFieldShape & { displayName?: string }>),
  );
  for (const [field, cap] of Object.entries(newest.caps ?? {})) {
    // A profile that cannot be read right now: the newest cap counts as it stands (the stricter answer).
    const values = b?.[field]?.boundType?.values;
    if (b && (!b[field] || (values !== undefined && values[0] === cap.value))) continue; // no limit in its own version, or one that allows everything
    if (a && b && !sameLimit(a[field], b[field])) { notKept.push(b[field].displayName ?? field); continue; }
    const own = caps[field];
    caps[field] = own ? stricter(own, cap, a?.[field]?.boundType?.values) : cap;
  }
  return { caps, notKept };
}

const sameLimit = (a: (CapFieldShape & { unit?: string }) | undefined, b: CapFieldShape & { unit?: string }): boolean =>
  !!a && a.unit === b.unit && JSON.stringify(a.boundType) === JSON.stringify(b.boundType);

/** The lower number, or the choice further down its list (a switch is ordered from what it allows most to least). Hard if either is. */
function stricter(a: CapConfig, b: CapConfig, values: readonly string[] | undefined): CapConfig {
  const kind = a.kind === 'hard' || b.kind === 'hard' ? 'hard' : 'approval';
  if (typeof a.value === 'number' && typeof b.value === 'number') return { value: Math.min(a.value, b.value), kind };
  const rank = (v: number | string): number => values?.indexOf(String(v)) ?? -1;
  return { value: rank(a.value) > rank(b.value) ? a.value : b.value, kind };
}

/**
 * The team's settings behind a mandate in use: its version's own, else those of the nearest older version. Null: the team has none
 * there. Whether they are on is the caller's question (`areaIsOn`). Never for giving: what waits for the admin there is not asked here (see the header).
 */
export async function settingsInUse(groupId: string, profileId: string): Promise<Pick<ProfileConfig, 'approvers' | 'grantors' | 'approvals'> | null> {
  const exact = await getProfileConfig(groupId, profileId);
  if (exact) return exact;
  const rows = await getProfileConfigsForGroup(groupId);
  const sourceId = nearestOlder(profileId, rows);
  if (!sourceId) return null;
  const members = new Set((await getGroupMembers(groupId)).map((m) => m.userId));
  const { approvers, grantors, approvals } = rows[sourceId];
  return { approvers: approvers.filter((id) => members.has(id)), ...(grantors !== undefined ? { grantors } : {}), approvals };
}

/**
 * No settings resolved for this profile, but an older version of the area has settings that are on, and a profile the carry-over
 * needs could not be loaded (the profile source is unreachable). Then "no settings" is not a verdict: callers answer a retryable
 * 503 and refuse nothing for good. Only meaningful after `resolveProfileConfig` returned no config.
 */
export async function carryOverUnreadable(groupId: string, profileId: string): Promise<boolean> {
  const rows = await getProfileConfigsForGroup(groupId);
  const sourceId = nearestOlder(profileId, rows);
  if (!sourceId || !areaIsOn(rows[sourceId])) return false;
  const loaded = await Promise.all([profileId, sourceId].map((id) => resolveProfile(id)));
  return loaded.some((p) => !p);
}
