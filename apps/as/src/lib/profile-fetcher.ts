/**
 * Profile Fetcher — loads profiles from git-hosted profile repositories, or
 * from a bundled local copy (doc/self-hosted-as.md §7 — offline installs).
 *
 * Remote (default, unchanged): fetches index.json manifests and individual
 * .profile.json files via the GitHub raw content API, cached with a 5-minute
 * TTL so updates propagate without requiring a restart.
 *
 * Bundled (`SUVEREN_PROFILE_SOURCE=bundled`): reads the same manifest shape
 * from apps/as/bundled-profiles/ on disk — no network, works fully offline.
 * See scripts/sync-bundled-profiles.ts for how that directory is produced.
 */

import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import type { AgentProfile } from '@humanagencyp/hap-core';

export interface ProfileSource {
  name: string;
  url: string; // e.g. "https://github.com/humanagencyprotocol/hap-profiles"
}

interface ManifestEntry {
  repository: string;
  profiles: Record<string, string>; // profileId → relative path
}

interface CachedManifest {
  manifest: ManifestEntry;
  fetchedAt: number;
}

const MANIFEST_TTL_MS = 5 * 60 * 1000; // 5 minutes
const PROFILE_TTL_MS = 5 * 60 * 1000; // 5 minutes

// Caches
const manifestCache = new Map<string, CachedManifest>();
const profileCache = new Map<string, { profile: AgentProfile; fetchedAt: number }>();
const profilePathCache = new Map<string, string>(); // profileId → last known path

const DEFAULT_SOURCE: ProfileSource = {
  name: 'core',
  url: 'https://github.com/humanagencyprotocol/hap-profiles',
};

/**
 * Read profile sources from environment or use default.
 */
export function getProfileSources(): ProfileSource[] {
  const envVal = process.env.HAP_PROFILE_SOURCES;
  if (envVal) {
    try {
      return JSON.parse(envVal) as ProfileSource[];
    } catch {
      console.warn(
        process.env.SUVEREN_EDITION === 'self-hosted'
          ? '[ProfileFetcher] Failed to parse HAP_PROFILE_SOURCES, using no remote sources'
          : '[ProfileFetcher] Failed to parse HAP_PROFILE_SOURCES, using default',
      );
    }
  }
  // Self-hosted never defaults to GitHub: remote sources must be named by the operator.
  if (process.env.SUVEREN_EDITION === 'self-hosted') return [];
  return [DEFAULT_SOURCE];
}

/**
 * Self-hosted start check for HAP_PROFILE_SOURCES (when set): valid JSON, a list of {name, url}, and every
 * url a github.com repository, the only kind remote mode can read (it fetches raw.githubusercontent.com).
 * Anything else would silently serve zero profiles. Returns one message per problem.
 */
export function profileSourceProblems(): string[] {
  const raw = process.env.HAP_PROFILE_SOURCES;
  if (!raw) return [];
  let list: unknown;
  try {
    list = JSON.parse(raw);
  } catch {
    return ['HAP_PROFILE_SOURCES is not valid JSON (expected [{"name":"...","url":"https://github.com/<owner>/<repo>"}]).'];
  }
  if (!Array.isArray(list) || list.length === 0) {
    return ['HAP_PROFILE_SOURCES must be a non-empty JSON list of {"name","url"}.'];
  }
  const problems: string[] = [];
  list.forEach((item, i) => {
    const url = (item as { url?: unknown } | null)?.url;
    let ok = false;
    if (typeof url === 'string') {
      try {
        const u = new URL(/^[a-z]+:\/\//i.test(url) ? url : `https://${url}`);
        ok = u.protocol === 'https:' && u.hostname === 'github.com' && /^\/[^/]+\/[^/]+/.test(u.pathname);
      } catch { /* not a URL */ }
    }
    if (!ok) problems.push(`HAP_PROFILE_SOURCES entry ${i + 1}: remote profiles can only be read from https://github.com/<owner>/<repo>; got ${typeof url === 'string' ? `"${url}"` : 'no url'}. Use SUVEREN_PROFILE_SOURCE=bundled for other setups.`);
  });
  return problems;
}

export type ProfileSourceMode = 'remote' | 'bundled';

/**
 * `SUVEREN_PROFILE_SOURCE=bundled|remote`. Hosted default: remote (today's behaviour).
 * Self-hosted default: bundled — remote (GitHub) only when explicitly set.
 */
export function getProfileSourceMode(): ProfileSourceMode {
  const v = process.env.SUVEREN_PROFILE_SOURCE;
  if (v === 'bundled' || v === 'remote') return v;
  return process.env.SUVEREN_EDITION === 'self-hosted' ? 'bundled' : 'remote';
}

/**
 * apps/as/bundled-profiles — resolved from process.cwd(), which both
 * `next start` (run from this app's own directory) and the standalone
 * output's server.js (`process.chdir(__dirname)` to the app's own directory
 * within the standalone tree — verified against a real `next build` with
 * `output: 'standalone'`) always set to this app's root, the same place
 * scripts/sync-bundled-profiles.ts writes to.
 */
function bundledProfilesDir(): string {
  return join(process.cwd(), 'bundled-profiles');
}

function loadBundledManifest(): ManifestEntry | null {
  const indexPath = join(bundledProfilesDir(), 'index.json');
  if (!existsSync(indexPath)) return null;
  try {
    return JSON.parse(readFileSync(indexPath, 'utf8')) as ManifestEntry;
  } catch (err) {
    console.warn('[ProfileFetcher] Failed to parse bundled index.json:', err);
    return null;
  }
}

function loadBundledProfileFile(relPath: string): AgentProfile | null {
  const filePath = join(bundledProfilesDir(), relPath);
  if (!existsSync(filePath)) return null;
  try {
    const profile = JSON.parse(readFileSync(filePath, 'utf8')) as AgentProfile;
    // Structural sanity only — v0.3's frameSchema is retired (no field, no
    // fallback). Deeper authoring-time checks (hap-core's validateProfile,
    // PROFILE_INVALID) run at mandate-issuance time, not here: an old or
    // currently-invalid profile version must stay LISTABLE (history, D2
    // "old profile versions no longer used once mandates are re-issued") —
    // it just can no longer be issued a NEW mandate under.
    if (!profile.id || !profile.version || !profile.boundsSchema) {
      console.warn(`[ProfileFetcher] Invalid bundled profile structure at ${relPath}`);
      return null;
    }
    return profile;
  } catch (err) {
    console.warn(`[ProfileFetcher] Error reading bundled profile ${relPath}:`, err);
    return null;
  }
}

async function loadAllBundledProfiles(): Promise<Record<string, AgentProfile>> {
  const manifest = loadBundledManifest();
  if (!manifest) {
    console.warn(
      `[ProfileFetcher] SUVEREN_PROFILE_SOURCE=bundled but no bundled profiles found at ${bundledProfilesDir()}`
    );
    return {};
  }
  const result: Record<string, AgentProfile> = {};
  for (const [profileId, relPath] of Object.entries(manifest.profiles)) {
    const profile = loadBundledProfileFile(relPath);
    if (profile) result[profileId] = profile;
  }
  return result;
}

function fetchBundledProfile(profileId: string): AgentProfile | null {
  const manifest = loadBundledManifest();
  if (!manifest) return null;
  const relPath = manifest.profiles[profileId];
  if (!relPath) return null;
  return loadBundledProfileFile(relPath);
}

/**
 * Parse a GitHub URL into {owner, repo} for raw content API.
 * Accepts: https://github.com/owner/repo or github.com/owner/repo
 */
function parseGitHubUrl(url: string): { owner: string; repo: string } | null {
  const match = url.match(/(?:https?:\/\/)?github\.com\/([^/]+)\/([^/]+)/);
  if (!match) return null;
  return { owner: match[1], repo: match[2] };
}

function rawUrl(owner: string, repo: string, path: string): string {
  return `https://raw.githubusercontent.com/${owner}/${repo}/main/${path}`;
}

/**
 * Fetch the index.json manifest for a source. Uses cached version if within TTL.
 */
async function fetchManifest(source: ProfileSource): Promise<ManifestEntry | null> {
  const cached = manifestCache.get(source.url);
  if (cached && Date.now() - cached.fetchedAt < MANIFEST_TTL_MS) {
    return cached.manifest;
  }

  const gh = parseGitHubUrl(source.url);
  if (!gh) {
    console.warn(`[ProfileFetcher] Cannot parse GitHub URL: ${source.url}`);
    return null;
  }

  try {
    const url = rawUrl(gh.owner, gh.repo, 'index.json');
    const res = await fetch(url, { cache: 'no-store' });
    if (!res.ok) {
      console.warn(`[ProfileFetcher] Failed to fetch manifest from ${source.name}: ${res.status}`);
      return null;
    }
    const manifest = (await res.json()) as ManifestEntry;
    manifestCache.set(source.url, { manifest, fetchedAt: Date.now() });
    return manifest;
  } catch (err) {
    console.warn(`[ProfileFetcher] Error fetching manifest from ${source.name}:`, err);
    return null;
  }
}

/**
 * Fetch a single profile JSON file from a source.
 */
async function fetchProfileFile(
  source: ProfileSource,
  path: string,
): Promise<AgentProfile | null> {
  const gh = parseGitHubUrl(source.url);
  if (!gh) return null;

  try {
    const url = rawUrl(gh.owner, gh.repo, path);
    const res = await fetch(url, { cache: 'no-store' });
    if (!res.ok) {
      console.warn(`[ProfileFetcher] Failed to fetch profile ${path}: ${res.status}`);
      return null;
    }
    const profile = (await res.json()) as AgentProfile;

    // Basic validation — see the matching comment in loadBundledProfileFile.
    if (!profile.id || !profile.version || !profile.boundsSchema) {
      console.warn(`[ProfileFetcher] Invalid profile structure at ${path}`);
      return null;
    }

    return profile;
  } catch (err) {
    console.warn(`[ProfileFetcher] Error fetching profile ${path}:`, err);
    return null;
  }
}

/**
 * Load all profiles from all configured sources.
 * Returns a merged dict of profileId → AgentProfile.
 */
export async function loadAllProfiles(): Promise<Record<string, AgentProfile>> {
  if (getProfileSourceMode() === 'bundled') {
    return loadAllBundledProfiles();
  }

  const sources = getProfileSources();
  const result: Record<string, AgentProfile> = {};

  for (const source of sources) {
    const manifest = await fetchManifest(source);
    if (!manifest) continue;

    // Remove cached profiles no longer in the manifest
    const manifestIds = new Set(Object.keys(manifest.profiles));
    for (const cachedId of profileCache.keys()) {
      if (!manifestIds.has(cachedId)) {
        profileCache.delete(cachedId);
      }
    }

    const fetches = Object.entries(manifest.profiles).map(
      async ([profileId, path]) => {
        // Refetch if the file path changed (e.g., profile.json → 0.4.profile.json)
        const cachedPath = profilePathCache.get(profileId);
        const pathChanged = cachedPath !== undefined && cachedPath !== path;
        if (pathChanged) {
          profileCache.delete(profileId);
        }

        // Check profile cache (with TTL)
        const cached = profileCache.get(profileId);
        if (cached && Date.now() - cached.fetchedAt < PROFILE_TTL_MS) {
          result[profileId] = cached.profile;
          return;
        }

        const profile = await fetchProfileFile(source, path);
        if (profile) {
          profileCache.set(profileId, { profile, fetchedAt: Date.now() });
          profilePathCache.set(profileId, path);
          result[profileId] = profile;
        }
      },
    );

    await Promise.all(fetches);
  }

  return result;
}

/**
 * Clear all cached profiles and manifests, forcing a full refetch.
 */
export function clearProfileCache(clearCoreRegistry?: () => void): { profilesCleared: number; manifestsCleared: number } {
  const counts = { profilesCleared: profileCache.size, manifestsCleared: manifestCache.size };
  profileCache.clear();
  profilePathCache.clear();
  manifestCache.clear();
  if (clearCoreRegistry) clearCoreRegistry();
  return counts;
}

/**
 * Fetch a single profile by ID on demand (for cache misses).
 * Parses the profile ID to determine which source to query.
 */
export async function fetchProfile(profileId: string): Promise<AgentProfile | null> {
  if (getProfileSourceMode() === 'bundled') {
    return fetchBundledProfile(profileId);
  }

  // Check profile cache first (with TTL)
  const cached = profileCache.get(profileId);
  if (cached && Date.now() - cached.fetchedAt < PROFILE_TTL_MS) {
    return cached.profile;
  }

  const sources = getProfileSources();

  for (const source of sources) {
    const manifest = await fetchManifest(source);
    if (!manifest) continue;

    const path = manifest.profiles[profileId];
    if (!path) continue;

    const profile = await fetchProfileFile(source, path);
    if (profile) {
      profileCache.set(profileId, { profile, fetchedAt: Date.now() });
      return profile;
    }
  }

  return null;
}

/** One request of the history lookup. */
const HISTORY_TIMEOUT_MS = 8000;
/** All requests of one history lookup together (a lookup makes up to 31 per source). When it runs out, the history is unreadable. */
const HISTORY_BUDGET_MS = 15000;

/**
 * Earlier published revisions of one profile file, newest first (security plan C10). A profile version is
 * meant to be immutable, but a file on `main` has been edited in place before (protocol.md, deviation rule
 * D1), and a mandate pins the bytes it was signed under by `profile_hash`. When the live file no longer
 * hashes to a mandate's `profile_hash`, the caller looks here for the revision that does.
 *
 * `readable: false` means the history could not be read completely (rate limit, network error, timeout, a
 * revision that would not load): the caller must answer "try again", never "no such revision". A bundled install
 * has no history, which is a complete answer (`readable: true`, no revisions). Every request has a timeout, the
 * whole lookup has an overall time budget (`budgetMs`, 15 s) on top of it, and an exhausted budget counts as
 * unreadable, never as "no such revision". `GITHUB_TOKEN` is sent when the process has one.
 */
export async function fetchProfileRevisions(profileId: string, max = 30, budgetMs = HISTORY_BUDGET_MS): Promise<{ revisions: AgentProfile[]; readable: boolean }> {
  if (getProfileSourceMode() === 'bundled') return { revisions: [], readable: true };
  const out: AgentProfile[] = [];
  let readable = true;
  const deadline = Date.now() + budgetMs;
  /** The timeout of the next request: 8 s, or what is left of the budget; null when nothing is left. */
  const nextTimeout = (): number | null => {
    const left = deadline - Date.now();
    return left > 0 ? Math.min(HISTORY_TIMEOUT_MS, left) : null;
  };
  for (const source of getProfileSources()) {
    const manifest = await fetchManifest(source);
    if (!manifest) { readable = false; continue; }
    const path = manifest.profiles[profileId];
    const gh = parseGitHubUrl(source.url);
    if (!path || !gh) continue;
    const listTimeout = nextTimeout();
    if (listTimeout === null) { console.warn(`[ProfileFetcher] History of ${path}: time budget used up`); readable = false; break; }
    try {
      const headers: Record<string, string> = { Accept: 'application/vnd.github+json', 'User-Agent': 'suveren-as' };
      if (process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
      const listUrl = `https://api.github.com/repos/${gh.owner}/${gh.repo}/commits?path=${encodeURIComponent(path)}&per_page=${max}`;
      let res = await fetch(listUrl, { headers, cache: 'no-store', signal: AbortSignal.timeout(listTimeout) });
      if ((res.status === 401 || res.status === 403) && headers.Authorization) {
        // An expired or revoked token must never make the lookup worse than having none: ask once more without it.
        console.warn(`[ProfileFetcher] GitHub answered ${res.status} to GITHUB_TOKEN (invalid or expired?); retrying once without the token`);
        const { Authorization: _dropped, ...anonymous } = headers;
        const retryTimeout = nextTimeout();
        if (retryTimeout !== null) res = await fetch(listUrl, { headers: anonymous, cache: 'no-store', signal: AbortSignal.timeout(retryTimeout) });
      }
      if (!res.ok) {
        console.warn(`[ProfileFetcher] Cannot list history of ${path}: ${res.status}`);
        readable = false;
        continue;
      }
      const commits = (await res.json()) as Array<{ sha?: string }>;
      for (const c of commits) {
        if (typeof c.sha !== 'string' || !/^[0-9a-f]{40}$/.test(c.sha)) continue;
        const rawTimeout = nextTimeout();
        if (rawTimeout === null) { console.warn(`[ProfileFetcher] History of ${path}: time budget used up`); readable = false; break; }
        const raw = await fetch(`https://raw.githubusercontent.com/${gh.owner}/${gh.repo}/${c.sha}/${path}`, { cache: 'no-store', signal: AbortSignal.timeout(rawTimeout) });
        if (!raw.ok) { readable = false; continue; }
        // A revision that does not parse cannot be the bytes a mandate was signed under: skip it, keep reading the others.
        let profile: AgentProfile;
        try { profile = (await raw.json()) as AgentProfile; } catch { console.warn(`[ProfileFetcher] Skipping revision ${c.sha} of ${path}: not valid JSON`); continue; }
        if (profile?.id && profile.version && profile.boundsSchema) out.push(profile);
      }
    } catch (err) {
      console.warn(`[ProfileFetcher] Error reading history of ${path}:`, err);
      readable = false;
    }
  }
  return { revisions: out, readable };
}
