/**
 * A profile can restrict the commitment modes its mandates are signed with
 * (`commitment_modes`, hap-core). The Authority Server is where that holds: a
 * direct API call must not get an `automatic` mandate for a review-only
 * profile, whatever a mandate screen offers. Profiles without the field are
 * unchanged.
 */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { POST as mandatePOST } from '../app/api/as/mandate/route';
import { computeProfileHash } from '@humanagencyp/hap-core';
import { resetStore } from '../lib/store';
import { mintAuthorizationId, resetAuthzStore } from '../lib/authz-store';
import * as authModule from '../lib/auth';
import * as groupsModule from '../lib/groups-store';
import * as profilesModule from '../lib/profiles-store';
import * as keysModule from '../lib/keys';
import * as pathDomainsModule from '../lib/path-domains-store';
import * as profileConfigModule from '../lib/profile-config-store';

const BODY = {
  profile_id: 'publish@0.4',
  supported_versions: ['0.7'],
  group_id: 'grp-test',
  bounds: { profile: 'publish@0.4', post_daily_max: 3 },
  scope_hash: 'sha256:bbbb',
  domain: 'owner',
  did: 'did:test:alice',
  gate_content_hashes: { intent: 'sha256:cccc' },
  execution_context_hash: 'sha256:dddd',
  ttl: 3600,
  title: 'Test auth',
};

// Set by setupMocks() to the hash of whatever profile it just mocked --
// commitment_modes varies per test, so profile_hash must track it.
let currentProfileHash: string;

function attest(commitment_mode: string) {
  // review_above_cap is only well-formed with its caps + approvers; supply
  // valid ones so the only question left is whether the profile admits it.
  const aboveCap = commitment_mode === 'review_above_cap'
    ? { above_cap_caps: { post_daily_max: 1 }, above_cap_approvers: ['alice'] }
    : {};
  return mandatePOST(new NextRequest('http://localhost/api/as/mandate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': 'test-api-key' },
    body: JSON.stringify({ authorization_id: mintAuthorizationId(), ...BODY, profile_hash: currentProfileHash, commitment_mode, ...aboveCap }),
  }));
}

function setupMocks(commitment_modes?: unknown) {
  const userId = 'alice';
  vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
    userId,
    user: { id: userId, name: 'Alice', email: 'a@test.com', apiKeyHash: 'x', did: 'did:test:' + userId },
    did: 'did:test:' + userId,
    authMode: 'apikey',
  });
  vi.spyOn(groupsModule, 'getGroup').mockResolvedValue({
    id: 'grp-test', name: 'Test Group', createdBy: userId, createdAt: 0,
    inviteCode: 'inv', inviteExpiresAt: null, isPersonal: true, allowLazyEnable: true,
  });
  vi.spyOn(groupsModule, 'getGroupMember').mockResolvedValue({
    groupId: 'grp-test', userId, domains: ['owner'], joinedAt: 0, status: 'active',
  });
  vi.spyOn(groupsModule, 'memberStatus').mockReturnValue('active');
  vi.spyOn(pathDomainsModule, 'getProfileDomains').mockResolvedValue(['owner']);
  vi.spyOn(pathDomainsModule, 'getGroupPathDomains').mockResolvedValue({});
  vi.spyOn(pathDomainsModule, 'setGroupPathDomains').mockResolvedValue(undefined);
  const profile = {
    id: 'publish@0.4', version: '0.4', name: 'Publish', description: 'Publishing profile',
    requiredGates: ['intent'],
    boundsSchema: {
      fields: {
        profile: { type: 'string', required: true },
        post_daily_max: { type: 'number', required: false, boundType: { kind: 'per_transaction', of: 'post_daily_max' } },
      },
      keyOrder: ['profile', 'post_daily_max'],
    },
    scopeSchema: { fields: {}, keyOrder: [] },
    ttl: { default: 3600, max: 86400 },
    ...(commitment_modes === undefined ? {} : { commitment_modes }),
  };
  currentProfileHash = computeProfileHash(profile);
  vi.spyOn(profilesModule, 'resolveProfile').mockResolvedValue(profile as never);
  vi.spyOn(profileConfigModule, 'getProfileConfig').mockResolvedValue(null);
  // Mandates sign via hap-core's real signMandate now -- no signPayload mock.
}

describe('POST /api/as/mandate — profile commitment_modes', () => {
  beforeEach(async () => {
    vi.restoreAllMocks();
    await resetStore();
    await resetAuthzStore();
  });

  it('a review-only profile: an automatic mandate is refused, nothing signed', async () => {
    setupMocks(['review']);
    const signSpy = vi.spyOn(keysModule, 'getPrivateKeyBytes');
    const res = await attest('automatic');
    expect(res.status).toBe(422);
    const body = await res.json();
    expect(body.errors[0].code).toBe('COMMITMENT_MODE_NOT_ALLOWED');
    expect(body.errors[0].allowed).toEqual(['review']);
    expect(signSpy).not.toHaveBeenCalled();
  });

  it('a review-only profile: a review mandate is signed', async () => {
    setupMocks(['review']);
    const res = await attest('review');
    expect(res.status).toBe(201);
  });

  // review_above_cap counts as its own mode (content/0.7/review.md, "A profile
  // can restrict the commitment modes of its mandates", rule 1): below the caps
  // it runs without approval, so a review-only profile must not admit it.
  it('a review-only profile: a review_above_cap mandate is refused, nothing signed', async () => {
    setupMocks(['review']);
    const signSpy = vi.spyOn(keysModule, 'getPrivateKeyBytes');
    const res = await attest('review_above_cap');
    expect(res.status).toBe(422);
    const body = await res.json();
    expect(body.errors[0].code).toBe('COMMITMENT_MODE_NOT_ALLOWED');
    expect(body.errors[0].allowed).toEqual(['review']);
    expect(signSpy).not.toHaveBeenCalled();
  });

  it('a profile that lists review and automatic: review_above_cap is not listed, so refused', async () => {
    setupMocks(['review', 'automatic']);
    expect((await attest('review_above_cap')).status).toBe(422);
  });

  it('a profile without the field: every mode is signed, as before', async () => {
    setupMocks();
    expect((await attest('automatic')).status).toBe(201);
    expect((await attest('review')).status).toBe(201);
    expect((await attest('review_above_cap')).status).toBe(201);
  });

  it('a malformed declaration allows nothing (fail-closed)', async () => {
    setupMocks([]);
    expect((await attest('review')).status).toBe(422);
    expect((await attest('automatic')).status).toBe(422);
    expect((await attest('review_above_cap')).status).toBe(422);
  });
});
