/**
 * Profiles come only from the configured sources: the bundled folder
 * (`SUVEREN_PROFILE_SOURCE=bundled`) or the repositories in HAP_PROFILE_SOURCES
 * (`remote`) — see profile-fetcher.ts. Nothing here stores a profile.
 */

import type { AgentProfile } from '@humanagencyp/hap-core';
import { getAllProfiles, registerProfile, clearProfiles } from '@humanagencyp/hap-core';
import { loadAllProfiles, fetchProfile, getProfileSourceMode } from './profile-fetcher';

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

// ─── Public API ───────────────────────────────────────────────────────────────

export async function resolveProfile(profileId: string): Promise<AgentProfile | undefined> {
  const fetched = await fetchProfile(profileId);
  if (!fetched) return undefined;
  registerProfile(profileId, fetched);
  return fetched;
}

export async function listAllProfiles(options?: { q?: string }): Promise<AgentProfile[]> {
  try {
    const freshProfiles = await loadAllProfiles();
    clearProfiles();
    for (const [id, profile] of Object.entries(freshProfiles)) {
      registerProfile(id, profile);
    }
  } catch {
    // Fall through to in-memory registry on fetch failure
  }
  const results = [...getAllProfiles()];

  if (options?.q) {
    const q = options.q.toLowerCase();
    return results.filter((p) => p.id.toLowerCase().includes(q) || p.description.toLowerCase().includes(q));
  }

  return results;
}
