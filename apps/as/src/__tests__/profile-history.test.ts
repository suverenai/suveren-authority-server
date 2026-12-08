/**
 * C10 (review round): reading the publisher's history of a profile file. fetch is stubbed (no network): the
 * manifest, the live file, the commit list and the file at each commit.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { computeProfileHash, type AgentProfile } from '@humanagencyp/hap-core';
import { fetchProfileRevisions, clearProfileCache } from '../lib/profile-fetcher';
import { resolvePinnedProfile, clearProfilePinMisses } from '../lib/profile-pin';

const ID = 'hist@0.1';
const PATH = 'hist/0.1.profile.json';
const SHA_A = 'a'.repeat(40);
const SHA_B = 'b'.repeat(40);
const mk = (description: string) => ({
  id: ID, version: '0.1', name: 'H', description, requiredGates: ['intent'],
  boundsSchema: { actionTypes: ['x'], fields: { profile: { type: 'string', required: true } }, keyOrder: ['profile'] },
  scopeSchema: { fields: {}, keyOrder: [] }, ttl: { default: 60, max: 120 },
}) as unknown as AgentProfile;
const OLD = mk('as signed');
const LIVE = mk('edited in place');

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
let calls: Array<{ url: string; init?: RequestInit }> = [];
let listStatus = 200;

beforeEach(() => {
  delete process.env.SUVEREN_PROFILE_SOURCE;
  clearProfileCache(); clearProfilePinMisses();
  calls = []; listStatus = 200;
  vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
    calls.push({ url, init });
    if (url.endsWith('/main/index.json')) return json({ repository: 'x', profiles: { [ID]: PATH } });
    if (url.endsWith(`/main/${PATH}`)) return json(LIVE);
    if (url.startsWith('https://api.github.com/')) return listStatus === 200 ? json([{ sha: SHA_A }, { sha: SHA_B }]) : json({ message: 'rate limit' }, listStatus);
    if (url.includes(`/${SHA_A}/`)) return json(LIVE);
    if (url.includes(`/${SHA_B}/`)) return json(OLD);
    return json({}, 404);
  });
});
afterEach(() => { vi.unstubAllGlobals(); delete process.env.GITHUB_TOKEN; });

describe('fetchProfileRevisions', () => {
  it('reads the revisions newest first, with a timeout on every request and the token when set', async () => {
    process.env.GITHUB_TOKEN = 'test-token';
    const r = await fetchProfileRevisions(ID);
    expect(r.readable).toBe(true);
    expect(r.revisions.map((p) => p.description)).toEqual(['edited in place', 'as signed']);
    const history = calls.filter((c) => c.url.includes('api.github.com') || c.url.includes(SHA_A));
    expect(history.every((c) => c.init?.signal instanceof AbortSignal)).toBe(true);
    expect((calls.find((c) => c.url.includes('api.github.com'))!.init!.headers as Record<string, string>).Authorization).toBe('Bearer test-token');
  });

  it('a rate limit or a network error is "unreadable", not "no revisions"', async () => {
    listStatus = 403;
    expect(await fetchProfileRevisions(ID)).toMatchObject({ revisions: [], readable: false });
    vi.stubGlobal('fetch', async (url: string) => { if (url.endsWith('/main/index.json')) return json({ repository: 'x', profiles: { [ID]: PATH } }); throw new Error('network down'); });
    clearProfileCache();
    expect((await fetchProfileRevisions(ID)).readable).toBe(false);
  });
});

describe('a revision that does not parse', () => {
  it('is skipped: the revisions after it are still read, and the history stays readable', async () => {
    vi.stubGlobal('fetch', async (url: string) => {
      if (url.endsWith('/main/index.json')) return json({ repository: 'x', profiles: { [ID]: PATH } });
      if (url.startsWith('https://api.github.com/')) return json([{ sha: SHA_A }, { sha: SHA_B }]);
      if (url.includes(`/${SHA_A}/`)) return new Response('<html>not json', { status: 200 });
      if (url.includes(`/${SHA_B}/`)) return json(OLD);
      return json({}, 404);
    });
    const r = await fetchProfileRevisions(ID);
    expect(r.readable).toBe(true);
    expect(r.revisions.map((p) => p.description)).toEqual(['as signed']);
  });
});

describe('an invalid GITHUB_TOKEN', () => {
  it('a 401 or 403 with the token is retried once without it, and the lookup then succeeds', async () => {
    process.env.GITHUB_TOKEN = 'expired-token';
    const base = (globalThis.fetch as unknown) as (u: string, i?: RequestInit) => Promise<Response>;
    vi.stubGlobal('fetch', async (url: string, init?: RequestInit) => {
      const auth = (init?.headers as Record<string, string> | undefined)?.Authorization;
      if (url.startsWith('https://api.github.com/') && auth) { calls.push({ url, init }); return json({ message: 'Bad credentials' }, 401); }
      return base(url, init);
    });
    const r = await fetchProfileRevisions(ID);
    expect(r.readable).toBe(true);
    expect(r.revisions.length).toBe(2);
    const lists = calls.filter((c) => c.url.includes('api.github.com'));
    expect(lists.length).toBe(2);
    expect((lists[0].init!.headers as Record<string, string>).Authorization).toBe('Bearer expired-token');
    expect((lists[1].init!.headers as Record<string, string>).Authorization).toBeUndefined();
  });

  it('when the retry without the token fails too, the history is unreadable', async () => {
    process.env.GITHUB_TOKEN = 'expired-token';
    listStatus = 403;
    expect((await fetchProfileRevisions(ID)).readable).toBe(false);
    expect(calls.filter((c) => c.url.includes('api.github.com')).length).toBe(2);
  });
});

describe('the overall time budget', () => {
  it('when the budget runs out the history is unreadable, never complete', async () => {
    const slow = async (url: string, init?: RequestInit) => {
      calls.push({ url, init });
      if (url.endsWith('/main/index.json')) return json({ repository: 'x', profiles: { [ID]: PATH } });
      await new Promise((r) => setTimeout(r, 30)); // each GitHub request takes 30 ms
      if (url.startsWith('https://api.github.com/')) return json([{ sha: SHA_A }, { sha: SHA_B }]);
      return json(url.includes(`/${SHA_A}/`) ? LIVE : OLD);
    };
    vi.stubGlobal('fetch', slow);
    const r = await fetchProfileRevisions(ID, 30, 50); // the list (30 ms) and one file (60 ms) fit; the second file does not
    expect(r.readable).toBe(false);
    expect(r.revisions.length).toBe(1);
    expect(calls.filter((c) => c.url.includes(SHA_B)).length).toBe(0);
  });

  it('the same lookup within the budget is readable', async () => {
    expect((await fetchProfileRevisions(ID, 30, 15000)).readable).toBe(true);
  });
});

describe('resolvePinnedProfile on the history', () => {
  it('finds the revision a mandate was signed under, and does not ask again once stored', async () => {
    const hash = computeProfileHash(OLD);
    const first = await resolvePinnedProfile(ID, hash);
    expect(first.ok && first.profile.description).toBe('as signed');
    const before = calls.length;
    expect((await resolvePinnedProfile(ID, hash)).ok).toBe(true);
    expect(calls.filter((c) => c.url.includes('api.github.com')).length).toBe(1);
    expect(calls.length).toBe(before);
  });

  it('an unreadable history answers history_unreadable (retry), never mismatch; a complete miss is remembered for a few minutes', async () => {
    const unknown = computeProfileHash(mk('never published'));
    listStatus = 403;
    expect(await resolvePinnedProfile(ID, unknown)).toEqual({ ok: false, reason: 'history_unreadable' });
    listStatus = 200;
    expect(await resolvePinnedProfile(ID, unknown)).toEqual({ ok: false, reason: 'mismatch' });
    const listed = calls.filter((c) => c.url.includes('api.github.com')).length;
    expect(await resolvePinnedProfile(ID, unknown)).toEqual({ ok: false, reason: 'mismatch' });
    expect(calls.filter((c) => c.url.includes('api.github.com')).length).toBe(listed);
  });
});
