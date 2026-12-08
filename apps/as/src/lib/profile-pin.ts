/**
 * Profile bytes pinned by the mandate (security plan C2 + C10).
 *
 * A mandate carries `profile_hash`: the content address of the profile the Authority Server provisioned
 * when it signed. The ticket route used to read whatever the publisher serves for the profile id TODAY
 * (live from GitHub `main`), so an in-place edit of a published file changed the meaning of every live
 * mandate under it. Now the bounds are checked against the bytes the mandate names:
 *
 *   1. a stored snapshot under that hash;
 *   2. else the live file, when it still hashes to it (and it is stored for next time);
 *   3. else an earlier revision of the file in the publisher's history that hashes to it (stored);
 *   4. else nothing: PROFILE_HASH_MISMATCH. Never a guess, never today's file.
 *
 * Generic: nothing here names a profile, a bound or a field.
 */
import { sql } from 'kysely';
import { computeProfileHash, type AgentProfile } from '@humanagencyp/hap-core';
import { getDb } from './db';
import { resolveProfile } from './profiles-store';
import { fetchProfileRevisions } from './profile-fetcher';

const HASH = /^sha256:[0-9a-f]{64}$/;

/** Stored as TEXT (jsonb would reorder keys) and hashed again on read: a row that no longer hashes to its key is ignored. */
async function readSnapshot(hash: string): Promise<AgentProfile | null> {
  const { rows } = await sql<{ profile: string }>`select profile from profile_snapshots where profile_hash = ${hash}`.execute(getDb());
  if (!rows[0]) return null;
  try {
    const parsed = JSON.parse(rows[0].profile) as AgentProfile;
    return computeProfileHash(parsed) === hash ? parsed : null;
  } catch {
    return null;
  }
}

/** A hash whose history was read completely and held no matching revision: not looked up again for a few minutes. */
const MISS_TTL_MS = 5 * 60 * 1000;
const misses = new Map<string, number>();
/** Test hook. */
export function clearProfilePinMisses(): void { misses.clear(); }

/** Keep the bytes a mandate is about to be signed under (called by the mandate route once the hash agrees). */
export async function pinProfileSnapshot(hash: string, profile: AgentProfile): Promise<void> {
  await sql`
    insert into profile_snapshots (profile_hash, profile_id, profile, created_at)
    values (${hash}, ${profile.id}, ${JSON.stringify(profile)}, ${Math.floor(Date.now() / 1000)})
    on conflict (profile_hash) do nothing
  `.execute(getDb());
}

export type PinnedProfile =
  | { ok: true; profile: AgentProfile }
  /** `unreachable`: the live source could not be read and no snapshot exists. `history_unreadable`: the publisher's history could not be read (retry). */
  | { ok: false; reason: 'mismatch' | 'unreachable' | 'history_unreadable' };

/**
 * `mandateProfileHash` is the signed `profile_hash`. A mandate without one (it cannot be a v0.7+ mandate)
 * gets today's file, as before: there is nothing to pin it to.
 */
export async function resolvePinnedProfile(profileId: string, mandateProfileHash: string | undefined): Promise<PinnedProfile> {
  if (typeof mandateProfileHash !== 'string' || !HASH.test(mandateProfileHash)) {
    const live = await resolveProfile(profileId);
    return live ? { ok: true, profile: live } : { ok: false, reason: 'unreachable' };
  }
  const stored = await readSnapshot(mandateProfileHash);
  if (stored) return { ok: true, profile: stored };

  const live = await resolveProfile(profileId);
  if (live && computeProfileHash(live) === mandateProfileHash) {
    await pinProfileSnapshot(mandateProfileHash, live);
    return { ok: true, profile: live };
  }
  const missAt = misses.get(`${profileId}|${mandateProfileHash}`);
  if (missAt !== undefined && Date.now() - missAt < MISS_TTL_MS) return { ok: false, reason: live ? 'mismatch' : 'unreachable' };
  const history = await fetchProfileRevisions(profileId);
  for (const revision of history.revisions) {
    if (computeProfileHash(revision) === mandateProfileHash) {
      await pinProfileSnapshot(mandateProfileHash, revision);
      return { ok: true, profile: revision };
    }
  }
  // An incomplete history proves nothing: say "try again", and do not remember it as a miss.
  if (!history.readable) return { ok: false, reason: 'history_unreadable' };
  misses.set(`${profileId}|${mandateProfileHash}`, Date.now());
  return { ok: false, reason: live ? 'mismatch' : 'unreachable' };
}
