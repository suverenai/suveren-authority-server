/**
 * AS-3 — in a team, membership is not authority to grant.
 *
 * The route checked only that the caller was an active member of the claimed
 * group. Any member could therefore run any profile's authority ceremony —
 * including a profile the admin never enabled for that group — and the signed
 * grant was indistinguishable from an authorized one.
 *
 * The rule: the granting user must be a required approver for that profile in
 * that group (`profile-config-store`.`approvers`, which holds userIds), and a
 * profile with no approver configuration is not available to the group at all.
 * Personal groups are exempt — the sole member IS the authority.
 *
 * Refusals get the coverage here; the accepted case exists mainly to prove the
 * gate is not simply refusing everything.
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { POST as mandatePOST } from '../app/api/as/mandate/route';
import { computeProfileHash } from '@humanagencyp/hap-core';
import { resetStore } from '../lib/store';
import { mintAuthorizationId, resetAuthzStore } from '../lib/authz-store';
import type { ProfileConfig } from '../lib/profile-config-store';

import * as authModule from '../lib/auth';
import * as groupsModule from '../lib/groups-store';
import * as profilesModule from '../lib/profiles-store';
import * as keysModule from '../lib/keys';
import * as pathDomainsModule from '../lib/path-domains-store';
import * as profileConfigModule from '../lib/profile-config-store';

const TEAM_ID = 'grp-team';
const PROFILE_ID = 'publish@0.4';

const PROFILE = {
  id: PROFILE_ID,
  version: '0.4',
  name: 'Publish',
  description: 'Publishing profile',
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
};

const BODY = {
  profile_id: PROFILE_ID,
  profile_hash: computeProfileHash(PROFILE),
  supported_versions: ['0.7'],
  group_id: TEAM_ID,
  bounds: { profile: PROFILE_ID, post_daily_max: 3 },
  scope_hash: 'sha256:ctx',
  domain: 'ignored-for-teams',
  gate_content_hashes: { intent: 'sha256:intent' },
  execution_context_hash: 'sha256:ec',
  ttl: 3600,
  commitment_mode: 'automatic',
  title: 'Team approver gate test',
};

function attestAs(userId: string, overrides: Record<string, unknown> = {}) {
  const req = new NextRequest('http://localhost/api/as/mandate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': 'test-api-key' },
    body: JSON.stringify({
      authorization_id: mintAuthorizationId(),
      ...BODY,
      did: `did:test:${userId}`,
      ...overrides,
    }),
  });
  return mandatePOST(req);
}

/**
 * @param profileConfig what the admin configured for (team, profile) — null
 *        means "never configured".
 * @param isPersonal    personal workspace vs team.
 */
function mockInfra(
  userId: string,
  profileConfig: ProfileConfig | null,
  isPersonal = false,
) {
  vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
    userId,
    user: { id: userId, name: userId, email: `${userId}@test.com`, apiKeyHash: 'x', did: `did:test:${userId}` },
    did: `did:test:${userId}`,
    authMode: 'apikey',
  });
  vi.spyOn(groupsModule, 'getGroup').mockResolvedValue({
    id: TEAM_ID,
    name: 'Team',
    createdBy: 'admin',
    createdAt: 0,
    inviteCode: 'inv',
    inviteExpiresAt: null,
    isPersonal,
    allowLazyEnable: isPersonal,
  });
  // Membership is real and active in EVERY case here — that is the point: the
  // old code needed nothing more than this.
  vi.spyOn(groupsModule, 'getGroupMember').mockResolvedValue({
    groupId: TEAM_ID,
    userId,
    domains: [userId],
    joinedAt: 0,
    status: 'active',
  });
  vi.spyOn(groupsModule, 'memberStatus').mockReturnValue('active');
  vi.spyOn(pathDomainsModule, 'getProfileDomains').mockResolvedValue(isPersonal ? ['owner'] : null);
  vi.spyOn(pathDomainsModule, 'getGroupPathDomains').mockResolvedValue({});
  vi.spyOn(pathDomainsModule, 'setGroupPathDomains').mockResolvedValue(undefined);
  vi.spyOn(profilesModule, 'resolveProfile').mockResolvedValue(PROFILE as never);
  vi.spyOn(profileConfigModule, 'getProfileConfig').mockResolvedValue(profileConfig);
  // Mandates sign via hap-core's real signMandate now -- no signPayload mock.
}

describe('POST /api/as/mandate — team approver gate', () => {
  beforeEach(async () => {
    await resetStore();
    await resetAuthzStore();
    vi.restoreAllMocks();
  });

  it('refuses an active team member who is not a configured approver (403 OWNER_NOT_APPROVER)', async () => {
    mockInfra('mallory', { approvers: ['alice', 'bob'] });
    const signSpy = vi.spyOn(keysModule, 'getPrivateKeyBytes');

    const res = await attestAs('mallory');

    expect(res.status).toBe(403);
    expect((await res.json()).errors[0].code).toBe('OWNER_NOT_APPROVER');
    // Refused before the ceremony signs anything.
    expect(signSpy).not.toHaveBeenCalled();
  });

  it('refuses a profile with no config for the group (403 PROFILE_NOT_ENABLED_FOR_GROUP)', async () => {
    mockInfra('alice', null);
    const signSpy = vi.spyOn(keysModule, 'getPrivateKeyBytes');

    const res = await attestAs('alice');

    expect(res.status).toBe(403);
    expect((await res.json()).errors[0].code).toBe('PROFILE_NOT_ENABLED_FOR_GROUP');
    expect(signSpy).not.toHaveBeenCalled();
  });

  it('refuses a profile configured with an empty approver list (unconfigured is not unrestricted)', async () => {
    mockInfra('alice', { approvers: [] });

    const res = await attestAs('alice');

    expect(res.status).toBe(403);
    expect((await res.json()).errors[0].code).toBe('PROFILE_NOT_ENABLED_FOR_GROUP');
  });

  it('refuses when the approver list names a DID rather than the userId (identity must match)', async () => {
    // `approvers` holds userIds. A DID that looks like the caller must not
    // satisfy the gate — that would be a second, unvalidated identity space.
    mockInfra('alice', { approvers: ['did:test:alice'] });

    const res = await attestAs('alice');

    expect(res.status).toBe(403);
    expect((await res.json()).errors[0].code).toBe('OWNER_NOT_APPROVER');
  });

  it('accepts a configured approver in the team', async () => {
    mockInfra('alice', { approvers: ['alice', 'bob'] });

    const res = await attestAs('alice');

    expect(res.status).toBe(201);
    const body = await res.json();
    // Team ceremonies resolve the domain to the caller's userId.
    expect(body.domain).toBe('alice');
  });

  it('leaves personal groups unaffected: the sole member grants without any approver config', async () => {
    mockInfra('alice', null, true);

    const res = await attestAs('alice', { domain: 'owner' });

    expect(res.status).toBe(201);
    expect((await res.json()).domain).toBe('owner');
  });
});
