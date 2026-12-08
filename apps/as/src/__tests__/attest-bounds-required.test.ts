/**
 * AS-2 — plaintext `bounds` is mandatory and the AS computes the hash itself.
 *
 * The route used to accept `bounds` OR `bounds_hash` and then sign
 * `providedBoundsHash ?? computeBoundsHash(bounds, profile)`. Two consequences:
 *   - a caller could send bounds AND a hash that described different limits;
 *     the signed fingerprint then did not match the bounds the AS stored and
 *     enforces, and nothing downstream could notice.
 *   - a caller could send only a hash; the record got a `{ _hash }` placeholder,
 *     which disables every cleartext bound check and every cap check.
 *
 * Most of these tests are refusals — that is the property being protected.
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { computeBoundsHash, computeProfileHash } from '@humanagencyp/hap-core';
import { POST as mandatePOST } from '../app/api/as/mandate/route';
import { resetStore } from '../lib/store';
import { mintAuthorizationId, resetAuthzStore, getAuthorization } from '../lib/authz-store';

import * as authModule from '../lib/auth';
import * as groupsModule from '../lib/groups-store';
import * as profilesModule from '../lib/profiles-store';
import * as keysModule from '../lib/keys';
import * as pathDomainsModule from '../lib/path-domains-store';
import * as profileConfigModule from '../lib/profile-config-store';

const PROFILE = {
  id: 'publish@0.4',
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

const BOUNDS = { profile: 'publish@0.4', post_daily_max: 3 };
const REAL_HASH = computeBoundsHash(BOUNDS, PROFILE as never);

/** Personal group — AS-3's approver rule does not apply here. */
const BASE_BODY = {
  profile_id: 'publish@0.4',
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
  title: 'Bounds binding test',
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

describe('POST /api/as/mandate — bounds are required and the AS owns the hash', () => {
  beforeEach(async () => {
    await resetStore();
    await resetAuthzStore();
    vi.restoreAllMocks();
    mockInfra();
  });

  it('refuses a hash-only request: bounds cannot be replaced by their fingerprint', async () => {
    const res = await attest({ ...BASE_BODY, bounds_hash: REAL_HASH });

    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.errors[0].code).toBe('MALFORMED_MANDATE');
    expect(body.errors[0].message).toContain('bounds');
  });

  it('refuses a bounds_hash that disagrees with bounds (409 BOUNDS_HASH_MISMATCH)', async () => {
    const signSpy = vi.spyOn(keysModule, 'getPrivateKeyBytes');
    const res = await attest({
      ...BASE_BODY,
      bounds: BOUNDS,
      bounds_hash: computeBoundsHash({ profile: 'publish@0.4', post_daily_max: 9999 }, PROFILE as never),
    });

    expect(res.status).toBe(409);
    const body = await res.json();
    expect(body.errors[0].code).toBe('BOUNDS_HASH_MISMATCH');
    expect(body.errors[0].expected).toBe(REAL_HASH);
    // Nothing was signed for a refused ceremony.
    expect(signSpy).not.toHaveBeenCalled();
  });

  it('refuses a fabricated bounds_hash even when it is well-formed', async () => {
    const res = await attest({
      ...BASE_BODY,
      bounds: BOUNDS,
      bounds_hash: 'sha256:' + 'a'.repeat(64),
    });

    expect(res.status).toBe(409);
    expect((await res.json()).errors[0].code).toBe('BOUNDS_HASH_MISMATCH');
  });

  it('refuses bounds the profile does not declare (400 MALFORMED_MANDATE, not a signed unknown field)', async () => {
    // A supplied hash previously skipped canonicalisation entirely, so an
    // undeclared bound could be stored and signed.
    const signSpy = vi.spyOn(keysModule, 'getPrivateKeyBytes');
    const res = await attest({
      ...BASE_BODY,
      bounds: { profile: 'publish@0.4', post_daily_max: 3, smuggled_max: 1000 },
    });

    expect(res.status).toBe(400);
    expect((await res.json()).errors[0].code).toBe('MALFORMED_MANDATE');
    expect(signSpy).not.toHaveBeenCalled();
  });

  it('refuses non-object bounds (400 MALFORMED_MANDATE)', async () => {
    const res = await attest({ ...BASE_BODY, bounds: [3] });
    expect(res.status).toBe(400);
    expect((await res.json()).errors[0].code).toBe('MALFORMED_MANDATE');
  });

  it('accepts bounds with a matching bounds_hash (cross-check passes)', async () => {
    const res = await attest({ ...BASE_BODY, bounds: BOUNDS, bounds_hash: REAL_HASH });

    expect(res.status).toBe(201);
    expect((await res.json()).bounds_hash).toBe(REAL_HASH);
  });

  it('accepts bounds with no bounds_hash and signs its own computation', async () => {
    const res = await attest({ ...BASE_BODY, bounds: BOUNDS });

    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.bounds_hash).toBe(REAL_HASH);

    // The record stores cleartext bounds — never a `{ _hash }` placeholder,
    // which is what disabled cleartext bound + cap enforcement downstream.
    const record = await getAuthorization(body.authorization_id);
    expect(record!.bounds).toEqual(BOUNDS);
    expect(record!.bounds).not.toHaveProperty('_hash');
    expect(record!.boundsHash).toBe(REAL_HASH);
  });
});
