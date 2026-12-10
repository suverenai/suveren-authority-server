/**
 * A NEW mandate is only issued under a profile version whose count bounds all
 * declare `appliesTo`.
 *
 * The ticket route still selects a count bound without `appliesTo` by its
 * field name (bound-selection.ts) so that mandates issued before the rule keep
 * working. That fallback must never gain new mandates: the mandate route runs
 * hap-core's `validateProfile`, which refuses such a profile with
 * PROFILE_INVALID (422, the code gateways already map to "move to the newest
 * version"). These tests pin that gate through the real route, so removing the
 * fallback later is safe once the last old mandate is gone.
 *
 * Generic: the fixtures differ only in their schema, never in a field or
 * profile name the code knows about.
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { NextRequest } from 'next/server';
import { POST as mandatePOST } from '../app/api/as/mandate/route';
import { computeProfileHash, computeBoundsHash, validateProfile } from '@humanagencyp/hap-core';
import { resetStore } from '../lib/store';
import { mintAuthorizationId, resetAuthzStore, getAuthorization } from '../lib/authz-store';

import * as authModule from '../lib/auth';
import * as groupsModule from '../lib/groups-store';
import * as profilesModule from '../lib/profiles-store';
import * as keysModule from '../lib/keys';
import * as pathDomainsModule from '../lib/path-domains-store';
import * as profileConfigModule from '../lib/profile-config-store';

type Field = Record<string, unknown>;

/** A test profile with one count bound (`fixture_daily_max`) shaped by `countBound`, and optionally a sum bound. */
function testProfile(id: string, countBound: Field, extra: Record<string, Field> = {}) {
  const fields: Record<string, Field> = {
    profile: { type: 'string', required: true },
    fixture_daily_max: {
      type: 'number',
      required: true,
      boundType: { kind: 'cumulative_count', window: 'daily' },
      ...countBound,
    },
    ...extra,
  };
  return {
    id,
    version: '0.1',
    name: 'Test profile',
    description: 'Unit-test fixture',
    requiredGates: ['intent'],
    boundsSchema: {
      // The action type deliberately differs from the bound's name prefix: the
      // case where a name-based guess would not match.
      actionTypes: ['write'],
      fields,
      keyOrder: Object.keys(fields),
    },
    scopeSchema: { fields: {}, keyOrder: [] },
    ttl: { default: 3600, max: 86400 },
  };
}

function bodyFor(profile: { id: string }, bounds: Record<string, unknown>) {
  return {
    authorization_id: mintAuthorizationId(),
    profile_id: profile.id,
    profile_hash: computeProfileHash(profile as never),
    supported_versions: ['0.7'],
    group_id: 'grp-personal',
    bounds: { profile: profile.id, ...bounds },
    scope_hash: 'sha256:ctx',
    domain: 'owner',
    did: 'did:test:alice',
    gate_content_hashes: { intent: 'sha256:intent' },
    execution_context_hash: 'sha256:ec',
    ttl: 3600,
    commitment_mode: 'automatic',
    title: 'Count bound appliesTo test',
  };
}

async function postMandate(profile: { id: string }, bounds: Record<string, unknown>) {
  vi.spyOn(profilesModule, 'resolveProfile').mockResolvedValue(profile as never);
  const req = new NextRequest('http://localhost/api/as/mandate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': 'test-api-key' },
    body: JSON.stringify(bodyFor(profile, bounds)),
  });
  return mandatePOST(req);
}

function mockInfra() {
  vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
    userId: 'alice',
    user: { id: 'alice', name: 'Alice', email: 'a@test.com', apiKeyHash: 'x', did: 'did:test:alice' },
    did: 'did:test:alice',
    authMode: 'apikey',
  });
  vi.spyOn(groupsModule, 'getGroup').mockResolvedValue({
    id: 'grp-personal',
    name: 'Personal',
    createdBy: 'alice',
    createdAt: 0,
    inviteCode: 'inv',
    inviteExpiresAt: null,
    isPersonal: true,
    allowLazyEnable: true,
  });
  vi.spyOn(groupsModule, 'getGroupMember').mockResolvedValue({
    groupId: 'grp-personal',
    userId: 'alice',
    domains: ['owner'],
    joinedAt: 0,
    status: 'active',
  });
  vi.spyOn(groupsModule, 'memberStatus').mockReturnValue('active');
  vi.spyOn(pathDomainsModule, 'getProfileDomains').mockResolvedValue(['owner']);
  vi.spyOn(pathDomainsModule, 'getGroupPathDomains').mockResolvedValue({});
  vi.spyOn(pathDomainsModule, 'setGroupPathDomains').mockResolvedValue(undefined);
  vi.spyOn(profileConfigModule, 'getProfileConfig').mockResolvedValue(null);
}

describe('POST /api/as/mandate — a count bound without appliesTo gets no new mandate', () => {
  beforeEach(async () => {
    await resetStore();
    await resetAuthzStore();
    vi.restoreAllMocks();
    mockInfra();
  });

  it('refuses a profile whose count bound declares no appliesTo (422 PROFILE_INVALID) and signs nothing', async () => {
    const profile = testProfile('test-count-no-applies@0.1', {});
    const signSpy = vi.spyOn(keysModule, 'getPrivateKeyBytes');
    const res = await postMandate(profile, { fixture_daily_max: 5 });
    expect(res.status).toBe(422);
    const body = await res.json();
    expect(body.approved).toBe(false);
    expect(body.errors[0].code).toBe('PROFILE_INVALID');
    expect(body.errors[0].message).toContain('fixture_daily_max');
    expect(body.errors[0].message).toContain('appliesTo');
    expect(body.errors[0].errors.map((e: { field: string }) => e.field)).toContain('fixture_daily_max');
    expect(signSpy).not.toHaveBeenCalled();
  });

  it('refuses a count bound whose appliesTo is empty', async () => {
    const profile = testProfile('test-count-empty-applies@0.1', { appliesTo: [] });
    const res = await postMandate(profile, { fixture_daily_max: 5 });
    expect(res.status).toBe(422);
    expect((await res.json()).errors[0].code).toBe('PROFILE_INVALID');
  });

  it('accepts the same profile once the count bound declares appliesTo', async () => {
    const profile = testProfile('test-count-applies@0.1', { appliesTo: ['write'] });
    const res = await postMandate(profile, { fixture_daily_max: 5 });
    expect(res.status).toBe(201);
    const { authorization_id } = await res.json();
    expect((await getAuthorization(authorization_id))?.bounds).toMatchObject({ fixture_daily_max: 5 });
  });

  it('does not reach sum bounds: a cumulative_sum bound without appliesTo is still accepted', async () => {
    // Sum bounds are selected by their `of` field, never by name, so the rule
    // is about count bounds only (purchase's current version relies on this).
    const profile = testProfile('test-sum-no-applies@0.1', { appliesTo: ['write'] }, {
      fixture_amount_daily_max: {
        type: 'number',
        required: true,
        boundType: { kind: 'cumulative_sum', of: 'amount', window: 'daily' },
      },
    });
    const res = await postMandate(profile, { fixture_daily_max: 5, fixture_amount_daily_max: 100 });
    expect(res.status).toBe(201);
  });

  it('hosted twin: a mandate on the current records profile (real bundled bytes) is issued exactly as before', async () => {
    const profile = JSON.parse(readFileSync(join(__dirname, '../../bundled-profiles/records/0.6.profile.json'), 'utf8'));
    const bounds = { read_access: 'unlimited', write_daily_max: 5, delete_access: 'none', archive_access: 'none' };
    const res = await postMandate(profile, bounds);
    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.bounds_hash).toBe(computeBoundsHash({ profile: profile.id, ...bounds } as never, profile));
  });
});

describe('bundled profiles — every version with a count bound lacking appliesTo is refused, every newest version is not', () => {
  const root = join(__dirname, '../../bundled-profiles');
  const byName = readdirSync(root)
    .filter((d) => statSync(join(root, d)).isDirectory())
    .map((d) => {
      const versions = readdirSync(join(root, d))
        .filter((f) => f.endsWith('.profile.json'))
        .map((f) => f.replace('.profile.json', ''))
        .sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
      return { name: d, versions, load: (v: string) => JSON.parse(readFileSync(join(root, d, `${v}.profile.json`), 'utf8')) };
    });

  const countBoundsWithoutAppliesTo = (p: { boundsSchema?: { fields?: Record<string, Field> } }) =>
    Object.entries(p.boundsSchema?.fields ?? {})
      .filter(([, f]) => (f.boundType as { kind?: string } | undefined)?.kind === 'cumulative_count')
      .filter(([, f]) => !Array.isArray(f.appliesTo) || (f.appliesTo as unknown[]).length === 0)
      .map(([n]) => n);

  for (const { name, versions, load } of byName) {
    for (const v of versions) {
      const missing = countBoundsWithoutAppliesTo(load(v));
      if (missing.length === 0) continue;
      it(`${name}@${v}: ${missing.join(', ')} → PROFILE_INVALID`, () => {
        const fields = validateProfile(load(v)).map((e) => e.field);
        for (const m of missing) expect(fields).toContain(m);
      });
    }
    it(`${name}@${versions.at(-1)} (newest bundled) has every count bound scoped`, () => {
      expect(countBoundsWithoutAppliesTo(load(versions.at(-1)!))).toEqual([]);
    });
  }
});
