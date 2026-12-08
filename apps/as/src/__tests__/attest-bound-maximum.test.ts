/**
 * A profile-declared `maximum` on a bound (reporting@0.2 read_max_age_days ≤
 * 366) is enforced by the AS at mandate issuance — the editor and the gateway
 * cap it too, but a crafted attest request must not get a mandate the profile
 * does not allow.
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { POST as mandatePOST } from '../app/api/as/mandate/route';
import { computeProfileHash } from '@humanagencyp/hap-core';
import { resetStore } from '../lib/store';
import { mintAuthorizationId, resetAuthzStore, getAuthorization } from '../lib/authz-store';
import { findBoundAboveMaximum } from '../lib/bound-maximum';

import * as authModule from '../lib/auth';
import * as groupsModule from '../lib/groups-store';
import * as profilesModule from '../lib/profiles-store';
import * as keysModule from '../lib/keys';
import * as pathDomainsModule from '../lib/path-domains-store';
import * as profileConfigModule from '../lib/profile-config-store';

const PROFILE = {
  id: 'reporting@0.2',
  version: '0.2',
  name: 'Reporting',
  description: 'Reporting profile with a declared maximum',
  requiredGates: ['intent'],
  boundsSchema: {
    fields: {
      profile: { type: 'string', required: true },
      read_max_age_days: { type: 'number', required: true, maximum: 366, boundType: { kind: 'per_transaction', of: 'read_age_days' } },
      report_daily_max: { type: 'number', required: true, boundType: { kind: 'per_transaction', of: 'report_daily_max' } },
    },
    keyOrder: ['profile', 'read_max_age_days', 'report_daily_max'],
  },
  scopeSchema: { fields: {}, keyOrder: [] },
  ttl: { default: 3600, max: 86400 },
};


/** Personal group — AS-3's approver rule does not apply here. */
const BASE_BODY = {
  profile_id: 'reporting@0.2',
  profile_hash: computeProfileHash(PROFILE),
  supported_versions: ['0.7'],
  group_id: 'grp-personal',
  scope_hash: 'sha256:ctx',
  domain: 'owner',
  did: 'did:test:alice',
  gate_content_hashes: { intent: 'sha256:intent' },
  execution_context_hash: 'sha256:ec',
  ttl: 3600,
  commitment_mode: 'automatic',
  title: 'Bound maximum test',
};

function attest(body: Record<string, unknown>) {
  const req = new NextRequest('http://localhost/api/as/mandate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': 'test-api-key' },
    body: JSON.stringify({ authorization_id: mintAuthorizationId(), ...body }),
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
  vi.spyOn(profilesModule, 'resolveProfile').mockResolvedValue(PROFILE as never);
  vi.spyOn(profileConfigModule, 'getProfileConfig').mockResolvedValue(null);
  // Mandates sign via hap-core's real signMandate now -- no signPayload mock.
}

describe('POST /api/as/mandate — a bound above the profile\'s maximum is refused', () => {
  beforeEach(async () => {
    await resetStore();
    await resetAuthzStore();
    vi.restoreAllMocks();
    mockInfra();
  });

  it('refuses 367 days (422 BOUNDS_INVALID_VALUE) and signs nothing', async () => {
    const signSpy = vi.spyOn(keysModule, 'getPrivateKeyBytes');
    const res = await attest({ ...BASE_BODY, bounds: { profile: 'reporting@0.2', read_max_age_days: 367, report_daily_max: 5 } });
    expect(res.status).toBe(422);
    const body = await res.json();
    expect(body.errors[0].code).toBe('BOUNDS_INVALID_VALUE');
    expect(body.errors[0].field).toBe('read_max_age_days');
    expect(body.errors[0].maximum).toBe(366);
    expect(signSpy).not.toHaveBeenCalled();
  });

  it('refuses a non-numeric value for a bound with a maximum', async () => {
    const res = await attest({ ...BASE_BODY, bounds: { profile: 'reporting@0.2', read_max_age_days: 'forever', report_daily_max: 5 } });
    expect(res.status).toBe(422);
  });

  it('accepts exactly the maximum', async () => {
    const res = await attest({ ...BASE_BODY, bounds: { profile: 'reporting@0.2', read_max_age_days: 366, report_daily_max: 5 } });
    expect(res.status).toBe(201);
    const { authorization_id } = await res.json();
    expect((await getAuthorization(authorization_id))?.bounds).toMatchObject({ read_max_age_days: 366 });
  });
});

describe('findBoundAboveMaximum', () => {
  it('only fields that declare a maximum are checked', () => {
    expect(findBoundAboveMaximum(PROFILE, { read_max_age_days: 30, report_daily_max: 10_000 })).toBeNull();
    expect(findBoundAboveMaximum(PROFILE, { read_max_age_days: 400 })).toEqual({ field: 'read_max_age_days', maximum: 366, requested: 400 });
    expect(findBoundAboveMaximum({ boundsSchema: { fields: { a: { type: 'number' } } } }, { a: 1e9 })).toBeNull();
  });
});
