/**
 * Community Profiles Store — Postgres (`community_profiles` table).
 * See docs/data-model.md.
 */

import type { AgentProfile } from '@humanagencyp/hap-core';
import { getProfile as getCodeProfile, getAllProfiles, registerProfile, clearProfiles, validateProfile } from '@humanagencyp/hap-core';
import { sql } from 'kysely';
import { getDb } from './db';
import { loadAllProfiles, fetchProfile, getProfileSourceMode } from './profile-fetcher';

const MAX_COMMUNITY_TTL = 86400; // 24h hard cap

// ─── Git-hosted profile loading ───────────────────────────────────────────────

export async function initProfileSources(): Promise<void> {
  try {
    const profiles = await loadAllProfiles();
    for (const [id, profile] of Object.entries(profiles)) {
      registerProfile(id, profile);
    }
    const source = getProfileSourceMode() === 'bundled' ? 'bundle' : 'git';
    console.log(`[Profiles] Loaded ${Object.keys(profiles).length} profiles from ${source}`);
  } catch (err) {
    console.warn('[Profiles] Failed to load profiles, starting with 0 profiles:', err);
  }
}

// ─── Validation ───────────────────────────────────────────────────────────────

export function validateCommunityProfile(profile: AgentProfile, userId: string): string[] {
  const errors: string[] = [];

  if (!profile.id) errors.push('Missing id');
  if (!profile.version) errors.push('Missing version');
  if (!profile.description) errors.push('Missing description');
  // v0.3's frameSchema is retired (no field, no fallback) — only boundsSchema
  // (v0.4+) is a valid bounds declaration from here on.
  const hasBoundsSchema = profile.boundsSchema?.keyOrder && profile.boundsSchema?.fields;
  if (!hasBoundsSchema) errors.push('Missing boundsSchema');
  if (!profile.executionContextSchema?.fields) errors.push('Missing executionContextSchema');
  if (!profile.requiredGates || profile.requiredGates.length === 0) {
    errors.push('requiredGates must be non-empty');
  }
  if (!profile.ttl) {
    errors.push('Missing ttl');
  } else {
    if (profile.ttl.default > profile.ttl.max) {
      errors.push('ttl.default must be <= ttl.max');
    }
    if (profile.ttl.max > MAX_COMMUNITY_TTL) {
      errors.push(`ttl.max must be <= ${MAX_COMMUNITY_TTL} (24h) for community profiles`);
    }
  }

  const expectedPrefix = `community/${userId}/`;
  if (!profile.id.startsWith(expectedPrefix)) {
    errors.push(`Profile id must start with "${expectedPrefix}"`);
  }

  // v0.7 authoring-time structural rules (appliesTo membership, boundType
  // presence, commitment_modes shape, etc.) — PROFILE_INVALID is the
  // canonical code; community authors see the same checks the AS runs
  // before it will ever sign a mandate under this profile.
  for (const e of validateProfile(profile)) {
    errors.push(`${e.code}: ${e.field ? `${e.field} — ` : ''}${e.message}`);
  }

  return errors;
}

// ─── Public API ───────────────────────────────────────────────────────────────

export async function createCommunityProfile(
  profile: AgentProfile,
  userId: string,
): Promise<AgentProfile> {
  // Auto-prefix namespace if needed
  if (!profile.id.startsWith('community/')) {
    profile = { ...profile, id: `community/${userId}/${profile.id}` };
  }

  const errors = validateCommunityProfile(profile, userId);
  if (errors.length > 0) {
    throw new Error(`Invalid profile: ${errors.join('; ')}`);
  }

  const existing = await getCommunityProfile(profile.id);
  if (existing) {
    throw new Error(`Profile already exists: ${profile.id}`);
  }

  try {
    await sql`
      insert into community_profiles (id, author_id, profile, created_at)
      values (${profile.id}, ${userId}, ${JSON.stringify(profile)}::jsonb, ${Date.now()})
    `.execute(getDb());
  } catch (err) {
    if (typeof err === 'object' && err !== null && (err as { code?: string }).code === '23505') {
      throw new Error(`Profile already exists: ${profile.id}`);
    }
    throw err;
  }

  return profile;
}

export async function deleteAllCommunityProfiles(): Promise<number> {
  const { rows } = await sql<{ id: string }>`delete from community_profiles returning id`.execute(getDb());
  return rows.length;
}

export async function getCommunityProfile(profileId: string): Promise<AgentProfile | null> {
  const { rows } = await sql<{ profile: AgentProfile }>`select profile from community_profiles where id = ${profileId}`.execute(getDb());
  return rows[0]?.profile ?? null;
}

export async function resolveProfile(profileId: string): Promise<AgentProfile | undefined> {
  const fetched = await fetchProfile(profileId);
  if (fetched) {
    registerProfile(profileId, fetched);
    return fetched;
  }

  const community = await getCommunityProfile(profileId);
  return community ?? undefined;
}

export async function listAllProfiles(options?: {
  type?: 'protocol' | 'community';
  author?: string;
  q?: string;
}): Promise<AgentProfile[]> {
  const results: AgentProfile[] = [];

  if (!options?.type || options.type === 'protocol') {
    try {
      const freshProfiles = await loadAllProfiles();
      clearProfiles();
      for (const [id, profile] of Object.entries(freshProfiles)) {
        registerProfile(id, profile);
      }
    } catch {
      // Fall through to in-memory registry on fetch failure
    }
    const codeProfiles = getAllProfiles();
    results.push(...codeProfiles);
  }

  if (!options?.type || options.type === 'community') {
    if (options?.author) {
      const { rows } = await sql<{ profile: AgentProfile }>`
        select profile from community_profiles where author_id = ${options.author}
      `.execute(getDb());
      results.push(...rows.map((r) => r.profile));
    } else {
      const { rows } = await sql<{ profile: AgentProfile }>`select profile from community_profiles`.execute(getDb());
      results.push(...rows.map((r) => r.profile));
    }
  }

  if (options?.q) {
    const q = options.q.toLowerCase();
    return results.filter((p) => p.id.toLowerCase().includes(q) || p.description.toLowerCase().includes(q));
  }

  return results;
}
