/**
 * Group Limits Store — organizational policy ceilings per profile.
 * Postgres (`group_limits` table). See docs/data-model.md.
 *
 * Group limits use the SAME field names as the profile's boundsSchema.
 * At receipt time, the effective limit for each field is:
 *   Math.min(authorizationBound, groupLimit)
 */

import { sql } from 'kysely';
import { getDb } from './db';

export type ProfileLimits = Record<string, number>;

export interface GroupLimits {
  [profileId: string]: ProfileLimits;
}

/**
 * @deprecated Use getProfileConfig from profile-config-store.ts instead.
 */
export async function getGroupLimits(groupId: string): Promise<GroupLimits> {
  const { rows } = await sql<{ limits: GroupLimits }>`select limits from group_limits where group_id = ${groupId}`.execute(getDb());
  return rows[0]?.limits ?? {};
}

/**
 * @deprecated Use setProfileConfig from profile-config-store.ts instead.
 */
export async function setGroupLimits(groupId: string, limits: GroupLimits): Promise<void> {
  await sql`
    insert into group_limits (group_id, limits) values (${groupId}, ${JSON.stringify(limits)}::jsonb)
    on conflict (group_id) do update set limits = excluded.limits
  `.execute(getDb());
}

/**
 * @deprecated Use deleteProfileConfig / deleteAllProfileConfigsForGroup from profile-config-store.ts instead.
 */
export async function deleteGroupLimits(groupId: string): Promise<void> {
  await sql`delete from group_limits where group_id = ${groupId}`.execute(getDb());
}

/**
 * @deprecated Use getProfileConfig from profile-config-store.ts instead.
 */
export async function getProfileLimits(groupId: string, profileId: string): Promise<ProfileLimits | null> {
  const limits = await getGroupLimits(groupId);
  return limits[profileId] ?? null;
}
