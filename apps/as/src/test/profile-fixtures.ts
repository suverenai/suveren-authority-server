/**
 * Fixture profiles for unit tests, served as a configured profile source would be.
 *
 * Profiles come only from the configured sources (lib/profile-fetcher.ts); there is no store a test can write one
 * into. A test that needs a profile of its own shape adds it here with `addFixtureProfile`: `fetchProfile` (what
 * `resolveProfile` reads) answers with it. Everything else (a profile in no source) is answered by the real fetcher,
 * so "not found" stays real. Loaded for every test file by vitest.config.ts (setupFiles).
 */
import { vi } from 'vitest';
import type { AgentProfile } from '@humanagencyp/hap-core';

const KEY = Symbol.for('suveren.test.fixtureProfiles');
type Holder = { [KEY]?: Map<string, AgentProfile> };

function fixtures(): Map<string, AgentProfile> {
  const g = globalThis as Holder;
  return (g[KEY] ??= new Map());
}

/** Serve `profile` from the test profile source, under its own id. */
export function addFixtureProfile(profile: AgentProfile): AgentProfile {
  fixtures().set(profile.id, profile);
  return profile;
}

/** Stop serving every fixture profile (a test of "no source holds this profile"). */
export function clearFixtureProfiles(): void {
  fixtures().clear();
}

vi.mock('../lib/profile-fetcher', async (importOriginal) => {
  const original = await importOriginal<typeof import('../lib/profile-fetcher')>();
  return {
    ...original,
    fetchProfile: async (profileId: string) => fixtures().get(profileId) ?? original.fetchProfile(profileId),
  };
});
