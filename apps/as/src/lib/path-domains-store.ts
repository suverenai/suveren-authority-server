/**
 * Group Path Domains Store — Postgres (`group_path_domains` table).
 * See docs/data-model.md.
 *
 * @deprecated P4.6 — The domains concept is removed for team groups. The only
 * remaining caller of the write path is the personal-group `'owner'` lazy-enable
 * in `src/app/api/as/attest/route.ts`. Team groups no longer use this store for
 * gating; their `requiredDomains` are derived at attest time from the caller's
 * userId and never written here.
 */

import { sql } from 'kysely';
import { getDb } from './db';

export interface GroupPathDomains {
  [profileId: string]: {
    [pathId: string]: string[];
  };
}

export async function getGroupPathDomains(groupId: string): Promise<GroupPathDomains> {
  const { rows } = await sql<{ domains: GroupPathDomains }>`select domains from group_path_domains where group_id = ${groupId}`.execute(getDb());
  return rows[0]?.domains ?? {};
}

export async function setGroupPathDomains(groupId: string, domains: GroupPathDomains): Promise<void> {
  await sql`
    insert into group_path_domains (group_id, domains) values (${groupId}, ${JSON.stringify(domains)}::jsonb)
    on conflict (group_id) do update set domains = excluded.domains
  `.execute(getDb());
}

export async function deleteGroupPathDomains(groupId: string): Promise<void> {
  await sql`delete from group_path_domains where group_id = ${groupId}`.execute(getDb());
}

/**
 * @deprecated Use getProfileDomains instead. Execution paths are no longer a concept.
 */
export async function getPathDomains(groupId: string, profileId: string, pathId: string): Promise<string[] | null> {
  const allDomains = await getGroupPathDomains(groupId);
  return allDomains[profileId]?.[pathId] ?? null;
}

/**
 * Get required domains for a specific profile in a group.
 * Returns null if the profile has no domain configuration.
 */
export async function getProfileDomains(groupId: string, profileId: string): Promise<string[] | null> {
  const allDomains = await getGroupPathDomains(groupId);
  const profileEntry = allDomains[profileId];
  if (!profileEntry) return null;

  if (Array.isArray(profileEntry)) {
    return (profileEntry as unknown as string[]).length > 0 ? (profileEntry as unknown as string[]) : null;
  }

  const domains = new Set<string>();
  for (const pathDomains of Object.values(profileEntry)) {
    for (const d of pathDomains) domains.add(d);
  }
  return domains.size > 0 ? Array.from(domains) : null;
}
