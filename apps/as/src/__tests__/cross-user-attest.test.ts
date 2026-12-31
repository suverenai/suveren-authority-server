/**
 * Cross-user + cross-ceremony attest isolation.
 *
 * Historical layer 1 (b228e58): FrameMetadata was keyed by boundsHash alone,
 * so two USERS with identical bounds merged into one record.
 *
 * Layer 2 (authorization identity, 2026-07-02): identity became the
 * per-ceremony `authz_<uuid>` — so two CEREMONIES with identical bounds are
 * distinct grants even for the SAME user, and revocation is permanent:
 * re-attesting a revoked id is rejected (AUTHZ_REVOKED) instead of silently
 * resurrecting it. This file pins both layers.
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { POST as mandatePOST } from '../app/api/as/mandate/route';
import { POST as revokeByIdPOST } from '../app/api/authorizations/[id]/revoke/route';
import { GET as listMineGET } from '../app/api/mandates/mine/route';
import { NextRequest } from 'next/server';
import { computeBoundsHash, computeProfileHash } from '@humanagencyp/hap-core';
import { resetStore } from '../lib/store';
import { mintAuthorizationId, resetAuthzStore } from '../lib/authz-store';

import * as authModule from '../lib/auth';
import * as groupsModule from '../lib/groups-store';
import * as profilesModule from '../lib/profiles-store';
import * as pathDomainsModule from '../lib/path-domains-store';
import * as profileConfigModule from '../lib/profile-config-store';

const TEAM_ID = 'grp-team';
const PROFILE_ID = 'publish@0.4';
const SHARED_BOUNDS = { profile: PROFILE_ID, post_daily_max: 3 };

/**
 * The profile the AS resolves. Its boundsSchema must really declare the bounds
 * fields used here: mandate now computes the bounds_hash itself and refuses
 * bounds the profile does not define (AS-2), so an empty schema would be a
 * fixture that no longer represents a real ceremony.
 */
const TEST_PROFILE = {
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

// The canonical hash of SHARED_BOUNDS — what the AS must compute and sign.
const SHARED_BOUNDS_HASH = computeBoundsHash(SHARED_BOUNDS, TEST_PROFILE as never);

const ATTEST_BODY = {
  profile_id: PROFILE_ID,
  profile_hash: computeProfileHash(TEST_PROFILE),
  supported_versions: ['0.7'],
  group_id: TEAM_ID,
  bounds: SHARED_BOUNDS,
  bounds_hash: SHARED_BOUNDS_HASH,
  scope_hash: 'sha256:ctx',
  domain: 'placeholder', // overwritten below per-user
  did: 'placeholder',
  gate_content_hashes: { intent: 'sha256:intent' },
  execution_context_hash: 'sha256:ec',
  ttl: 3600,
  commitment_mode: 'automatic',
};

function makeRequest(url: string, method: string, body?: unknown): NextRequest {
  // Fresh per-ceremony id per mandate call unless the test supplies its own
  // (mirrors real gateway behavior — one id per wizard run).
  if (url.includes('/api/as/mandate') && body && typeof body === 'object' && !('authorization_id' in (body as object))) {
    body = { authorization_id: mintAuthorizationId(), ...(body as object) };
  }
  return new NextRequest(url, {
    method,
    headers: { 'Content-Type': 'application/json', 'X-API-Key': 'test-api-key' },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
}

/** Configure all SP infra mocks for a given userId in the same team. */
function mockAsUser(userId: string) {
  vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
    userId,
    user: { id: userId, name: userId, email: `${userId}@test.com`, apiKeyHash: 'x', did: `did:test:${userId}` },
    did: `did:test:${userId}`,
    authMode: 'apikey',
  });

  vi.spyOn(groupsModule, 'getGroup').mockResolvedValue({
    id: TEAM_ID,
    name: 'Team',
    createdBy: 'team-admin',
    createdAt: 0,
    inviteCode: 'inv',
    inviteExpiresAt: null,
    isPersonal: false,
    allowLazyEnable: false,
  });

  vi.spyOn(groupsModule, 'getGroupMember').mockResolvedValue({
    groupId: TEAM_ID,
    userId,
    domains: [userId],
    joinedAt: 0,
    status: 'active',
  });

  vi.spyOn(groupsModule, 'memberStatus').mockReturnValue('active');
  // GET /api/mandates/mine now scopes to the caller's active
  // workspace (lib/active-workspace.ts) — this suite's ceremonies run under
  // a TEAM group, so the active workspace is that team, matching the
  // getGroup/getGroupMember fixtures above exactly.
  vi.spyOn(groupsModule, 'getActiveTeamMembership').mockResolvedValue({
    group: {
      id: TEAM_ID,
      name: 'Team',
      createdBy: 'team-admin',
      createdAt: 0,
      inviteCode: 'inv',
      inviteExpiresAt: null,
      isPersonal: false,
      allowLazyEnable: false,
    },
    member: { groupId: TEAM_ID, userId, domains: [userId], joinedAt: 0, status: 'active' },
  });
  vi.spyOn(pathDomainsModule, 'getProfileDomains').mockResolvedValue(null);
  vi.spyOn(pathDomainsModule, 'getGroupPathDomains').mockResolvedValue({});

  vi.spyOn(profilesModule, 'resolveProfile').mockResolvedValue(TEST_PROFILE as never);

  // Team group: the profile must be enabled for it and the caller must be a
  // configured approver, else no member can grant it at all (AS-3).
  vi.spyOn(profileConfigModule, 'getProfileConfig').mockResolvedValue({
    approvers: ['alice', 'bob'],
  });
  // Mandates sign via hap-core's real signMandate now -- no signPayload mock.
}

describe('Cross-user attest isolation (regression for b228e58)', () => {
  beforeEach(async () => {
    await resetStore();
    await resetAuthzStore();
    vi.restoreAllMocks();
  });

  // v0.6 Identity & Authorization, Normative Rules #6: the AS MUST NOT accept
  // a caller-supplied owner DID that differs from the authenticated identity.
  it('rejects a caller-supplied did that differs from the authenticated identity', async () => {
    mockAsUser('alice'); // authenticated did: 'did:test:alice'
    const res = await mandatePOST(
      makeRequest('http://localhost/api/as/mandate', 'POST', {
        ...ATTEST_BODY, domain: 'alice', did: 'did:test:mallory', title: 'Forged owner',
      }),
    );
    expect(res.status).toBe(403);
    expect((await res.json()).errors[0].code).toBe('DID_MISMATCH');
  });

  it('two users with identical bounds get independent authorizations', async () => {
    // Alice attests
    mockAsUser('alice');
    const aliceRes = await mandatePOST(
      makeRequest('http://localhost/api/as/mandate', 'POST', {
        ...ATTEST_BODY, domain: 'alice', did: 'did:test:alice', title: 'Alice auth',
      }),
    );
    const alice = await aliceRes.json();
    expect(aliceRes.status).toBe(201);
    expect(alice.authorization_id).toMatch(/^authz_/);
    expect(alice.bounds_hash).toBe(SHARED_BOUNDS_HASH);
    expect(alice.attested_domains).toEqual(['alice']);

    // Bob attests with the same bounds — his own ceremony, his own identity
    vi.restoreAllMocks();
    mockAsUser('bob');
    const bobRes = await mandatePOST(
      makeRequest('http://localhost/api/as/mandate', 'POST', {
        ...ATTEST_BODY, domain: 'bob', did: 'did:test:bob', title: 'Bob auth',
      }),
    );
    const bob = await bobRes.json();
    expect(bobRes.status).toBe(201);
    expect(bob.authorization_id).toMatch(/^authz_/);
    expect(bob.authorization_id).not.toBe(alice.authorization_id);
    expect(bob.bounds_hash).toBe(SHARED_BOUNDS_HASH);
    expect(bob.attested_domains).toEqual(['bob']); // not [alice, bob]
  });

  it("listing returns only the caller's own records, scoped by user", async () => {
    mockAsUser('alice');
    await mandatePOST(
      makeRequest('http://localhost/api/as/mandate', 'POST', {
        ...ATTEST_BODY, domain: 'alice', did: 'did:test:alice', title: 'Alice auth',
      }),
    );

    vi.restoreAllMocks();
    mockAsUser('bob');
    await mandatePOST(
      makeRequest('http://localhost/api/as/mandate', 'POST', {
        ...ATTEST_BODY, domain: 'bob', did: 'did:test:bob', title: 'Bob auth',
      }),
    );

    // Bob's listing should show only Bob's record
    const bobList = await listMineGET(makeRequest('http://localhost/api/mandates/mine', 'GET'));
    const bobItems = (await bobList.json()).mandates;
    expect(bobItems).toHaveLength(1);
    expect(bobItems[0].title).toBe('Bob auth');
    expect(bobItems[0].authorization_id).toMatch(/^authz_/);
    expect(bobItems[0].attestedDomains).toEqual(['bob']);

    // Alice's listing should show only Alice's record
    vi.restoreAllMocks();
    mockAsUser('alice');
    const aliceList = await listMineGET(makeRequest('http://localhost/api/mandates/mine', 'GET'));
    const aliceItems = (await aliceList.json()).mandates;
    expect(aliceItems).toHaveLength(1);
    expect(aliceItems[0].title).toBe('Alice auth');
    expect(aliceItems[0].attestedDomains).toEqual(['alice']);
  });

  it("revoking one user's authorization does not affect the other's", async () => {
    mockAsUser('alice');
    const aliceRes = await mandatePOST(
      makeRequest('http://localhost/api/as/mandate', 'POST', {
        ...ATTEST_BODY, domain: 'alice', did: 'did:test:alice', title: 'Alice auth',
      }),
    );
    const alice = await aliceRes.json();

    vi.restoreAllMocks();
    mockAsUser('bob');
    const bobRes = await mandatePOST(
      makeRequest('http://localhost/api/as/mandate', 'POST', {
        ...ATTEST_BODY, domain: 'bob', did: 'did:test:bob', title: 'Bob auth',
      }),
    );
    const bob = await bobRes.json();

    // Alice revokes her own authorization — by id, never by fingerprint
    vi.restoreAllMocks();
    mockAsUser('alice');
    const revokeRes = await revokeByIdPOST(
      makeRequest(`http://localhost/api/authorizations/${alice.authorization_id}/revoke`, 'POST', { reason: 'test' }),
      { params: Promise.resolve({ id: alice.authorization_id }) },
    );
    expect(revokeRes.status).toBe(201);

    // Alice's listing now shows revoked
    const aliceList = await listMineGET(makeRequest('http://localhost/api/mandates/mine', 'GET'));
    const aliceItems = (await aliceList.json()).mandates;
    expect(aliceItems[0].status).toBe('revoked');

    // Bob's listing is still active — unaffected
    vi.restoreAllMocks();
    mockAsUser('bob');
    const bobList = await listMineGET(makeRequest('http://localhost/api/mandates/mine', 'GET'));
    const bobItems = (await bobList.json()).mandates;
    expect(bobItems[0].authorization_id).toBe(bob.authorization_id);
    expect(bobItems[0].status).toBe('active');
  });

  it('RESURRECTION PIN: a revoked id stays revoked; a new ceremony gets a new id', async () => {
    mockAsUser('alice');

    // First ceremony, then revoke it.
    const firstRes = await mandatePOST(
      makeRequest('http://localhost/api/as/mandate', 'POST', {
        ...ATTEST_BODY, domain: 'alice', did: 'did:test:alice', title: 'first',
      }),
    );
    const first = await firstRes.json();
    expect(firstRes.status).toBe(201);

    const revokeRes = await revokeByIdPOST(
      makeRequest(`http://localhost/api/authorizations/${first.authorization_id}/revoke`, 'POST', { reason: 'done with it' }),
      { params: Promise.resolve({ id: first.authorization_id }) },
    );
    expect(revokeRes.status).toBe(201);

    // Re-attesting the SAME id is rejected — revocation is permanent.
    const resurrectRes = await mandatePOST(
      makeRequest('http://localhost/api/as/mandate', 'POST', {
        authorization_id: first.authorization_id,
        ...ATTEST_BODY, domain: 'alice', did: 'did:test:alice', title: 'first',
      }),
    );
    expect(resurrectRes.status).toBe(409);
    expect((await resurrectRes.json()).errors[0].code).toBe('AUTHZ_REVOKED');

    // A NEW ceremony with the SAME bounds is fine — new id, clean history.
    const secondRes = await mandatePOST(
      makeRequest('http://localhost/api/as/mandate', 'POST', {
        ...ATTEST_BODY, domain: 'alice', did: 'did:test:alice', title: 'second',
      }),
    );
    const second = await secondRes.json();
    expect(secondRes.status).toBe(201);
    expect(second.authorization_id).not.toBe(first.authorization_id);

    // Listing shows BOTH decisions truthfully: the revoked one and the new active one.
    const list = await listMineGET(makeRequest('http://localhost/api/mandates/mine', 'GET'));
    const items = (await list.json()).mandates;
    expect(items).toHaveLength(2);
    const byId = Object.fromEntries(items.map((i: { authorization_id: string; status: string }) => [i.authorization_id, i.status]));
    expect(byId[first.authorization_id]).toBe('revoked');
    expect(byId[second.authorization_id]).toBe('active');
  });
});
