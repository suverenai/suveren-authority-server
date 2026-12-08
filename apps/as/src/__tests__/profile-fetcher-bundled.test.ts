/**
 * Bundled profile source (doc/self-hosted-as.md §7 — offline installs).
 * SUVEREN_PROFILE_SOURCE=bundled must load from disk with no network call —
 * the refusal case (missing/malformed bundle) matters as much as the happy
 * path, since a broken bundle should degrade to "no profiles", never throw
 * and take the process down.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

function makeBundle(dir: string, manifest: Record<string, string>, files: Record<string, object>) {
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'index.json'), JSON.stringify({ repository: 'test', profiles: manifest }));
  for (const [rel, content] of Object.entries(files)) {
    const full = join(dir, rel);
    mkdirSync(join(full, '..'), { recursive: true });
    writeFileSync(full, JSON.stringify(content));
  }
}

const VALID_PROFILE = {
  id: 'test/profile@0.1',
  version: '0.1',
  description: 'test',
  // v0.3's frameSchema is retired -- boundsSchema (v0.4+) is the only
  // accepted bounds declaration now (lib/profile-fetcher.ts).
  boundsSchema: { keyOrder: [], fields: {} },
  executionContextSchema: { fields: {} },
  requiredGates: ['approve'],
  ttl: { default: 3600, max: 86400 },
};

describe('profile-fetcher.ts — bundled source', () => {
  let cwdBefore: string;
  let tmp: string;

  beforeEach(() => {
    vi.resetModules();
    cwdBefore = process.cwd();
    tmp = mkdtempSync(join(tmpdir(), 'suveren-bundled-'));
    process.chdir(tmp);
  });

  afterEach(() => {
    process.chdir(cwdBefore);
    rmSync(tmp, { recursive: true, force: true });
    vi.unstubAllEnvs();
  });

  it('defaults to remote when SUVEREN_PROFILE_SOURCE is unset (today\'s behaviour)', async () => {
    vi.stubEnv('SUVEREN_PROFILE_SOURCE', '');
    const { getProfileSourceMode } = await import('../lib/profile-fetcher');
    expect(getProfileSourceMode()).toBe('remote');
  });

  it('loads every profile the bundled manifest points at', async () => {
    makeBundle(
      join(tmp, 'bundled-profiles'),
      { 'test/profile@0.1': 'test/0.1.profile.json' },
      { 'test/0.1.profile.json': VALID_PROFILE },
    );
    vi.stubEnv('SUVEREN_PROFILE_SOURCE', 'bundled');
    const { loadAllProfiles, fetchProfile } = await import('../lib/profile-fetcher');

    const all = await loadAllProfiles();
    expect(Object.keys(all)).toEqual(['test/profile@0.1']);
    expect(all['test/profile@0.1'].id).toBe('test/profile@0.1');

    const single = await fetchProfile('test/profile@0.1');
    expect(single?.id).toBe('test/profile@0.1');
  });

  it('returns empty (never throws) when no bundle exists at all', async () => {
    vi.stubEnv('SUVEREN_PROFILE_SOURCE', 'bundled');
    const { loadAllProfiles, fetchProfile } = await import('../lib/profile-fetcher');
    await expect(loadAllProfiles()).resolves.toEqual({});
    await expect(fetchProfile('anything@0.1')).resolves.toBeNull();
  });

  it('skips (never throws) a manifest entry whose file is missing on disk', async () => {
    makeBundle(join(tmp, 'bundled-profiles'), { 'ghost@0.1': 'ghost/0.1.profile.json' }, {});
    vi.stubEnv('SUVEREN_PROFILE_SOURCE', 'bundled');
    const { loadAllProfiles } = await import('../lib/profile-fetcher');
    await expect(loadAllProfiles()).resolves.toEqual({});
  });

  it('skips (never throws) a bundled profile missing required fields', async () => {
    makeBundle(
      join(tmp, 'bundled-profiles'),
      { 'bad@0.1': 'bad/0.1.profile.json' },
      { 'bad/0.1.profile.json': { id: 'bad@0.1' } }, // no version/boundsSchema
    );
    vi.stubEnv('SUVEREN_PROFILE_SOURCE', 'bundled');
    const { loadAllProfiles } = await import('../lib/profile-fetcher');
    await expect(loadAllProfiles()).resolves.toEqual({});
  });

  it('skips (never throws) malformed JSON in index.json', async () => {
    mkdirSync(join(tmp, 'bundled-profiles'), { recursive: true });
    writeFileSync(join(tmp, 'bundled-profiles', 'index.json'), '{ not json');
    vi.stubEnv('SUVEREN_PROFILE_SOURCE', 'bundled');
    const { loadAllProfiles } = await import('../lib/profile-fetcher');
    await expect(loadAllProfiles()).resolves.toEqual({});
  });
});
