/**
 * POST /api/as/verify — third-party attestation verification.
 *
 * protocol.md → "Verification API for Third Parties" requires the response
 * to carry the signed payload, the signature itself, and revocation status.
 * Uses REAL signing (no keysModule mock) so signature verification exercises
 * the actual Ed25519 path, not a stub.
 */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { POST as mandatePOST } from '../app/api/as/mandate/route';
import { POST as verifyPOST } from '../app/api/as/verify/route';
import { NextRequest } from 'next/server';
import { computeBoundsHash, computeProfileHash } from '@humanagencyp/hap-core';
import { resetStore } from '../lib/store';
import { mintAuthorizationId, resetAuthzStore, revokeAuthorization } from '../lib/authz-store';

import * as authModule from '../lib/auth';
import * as groupsModule from '../lib/groups-store';
import * as profilesModule from '../lib/profiles-store';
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

const BODY = {
  profile_id: 'publish@0.4',
  profile_hash: computeProfileHash(PROFILE),
  supported_versions: ['0.7'],
  group_id: 'grp-test',
  bounds: { profile: 'publish@0.4', post_daily_max: 3 },
  // No bounds_hash: the AS computes it from `bounds` (AS-2).
  scope_hash: 'sha256:ctx',
  domain: 'owner',
  did: 'did:test:alice',
  gate_content_hashes: { intent: 'sha256:intent' },
  execution_context_hash: 'sha256:ec',
  ttl: 3600,
  commitment_mode: 'automatic',
};

function makeRequest(url: string, body?: unknown): NextRequest {
  return new NextRequest(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': 'test-api-key' },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
}

function mockInfra() {
  vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
    userId: 'alice',
    user: { id: 'alice', name: 'alice', email: 'alice@test.com', apiKeyHash: 'x', did: 'did:test:alice' },
    did: 'did:test:alice',
    authMode: 'apikey',
  });
  vi.spyOn(groupsModule, 'getGroup').mockResolvedValue({
    id: 'grp-test',
    name: 'Test Group',
    createdBy: 'alice',
    createdAt: 0,
    inviteCode: 'inv',
    inviteExpiresAt: null,
    isPersonal: true,
    allowLazyEnable: true,
  });
  vi.spyOn(groupsModule, 'getGroupMember').mockResolvedValue({
    groupId: 'grp-test',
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
  // signPayload is intentionally NOT mocked — verify() must check a real signature.
}

async function attestAndGetBlob(): Promise<{ blob: string; authorizationId: string }> {
  const req = makeRequest('http://localhost/api/as/mandate', {
    authorization_id: mintAuthorizationId(),
    ...BODY,
  });
  const res = await mandatePOST(req);
  expect(res.status).toBe(201);
  const data = await res.json();
  return { blob: data.blob, authorizationId: data.authorization_id };
}

describe('POST /api/as/verify', () => {
  beforeEach(async () => {
    await resetStore();
    await resetAuthzStore();
    vi.restoreAllMocks();
    mockInfra();
  });

  it('returns the signed payload plus the signature for a valid blob', async () => {
    const { blob } = await attestAndGetBlob();
    const res = await verifyPOST(makeRequest('http://localhost/api/as/verify', { blob }));
    const data = await res.json();

    expect(data.valid).toBe(true);
    expect(data.payload).toBeDefined();
    // The signed hash is the AS's own computation over BODY.bounds.
    expect(data.payload.bounds_hash).toBe(computeBoundsHash(BODY.bounds, PROFILE as never));
    expect(typeof data.signature).toBe('string');
    expect(data.signature.length).toBeGreaterThan(0);
    // No AS-side metadata (title, groupId, createdBy, ...) leaks into the payload.
    expect(data.payload.title).toBeUndefined();
    expect(data.payload.groupId).toBeUndefined();
    expect(data.payload.createdBy).toBeUndefined();
  });

  it('reports revocation status as unknown (null) when no authorization_id is supplied', async () => {
    const { blob } = await attestAndGetBlob();
    const res = await verifyPOST(makeRequest('http://localhost/api/as/verify', { blob }));
    const data = await res.json();
    expect(data.revoked).toBeNull();
  });

  it('reports revoked:false for a live, non-revoked authorization when authorization_id is supplied', async () => {
    const { blob, authorizationId } = await attestAndGetBlob();
    const res = await verifyPOST(
      makeRequest('http://localhost/api/as/verify', { blob, authorization_id: authorizationId }),
    );
    const data = await res.json();
    expect(data.valid).toBe(true);
    expect(data.revoked).toBe(false);
  });

  it('reports revoked:true + revoked_at after the authorization is revoked', async () => {
    const { blob, authorizationId } = await attestAndGetBlob();
    await revokeAuthorization(authorizationId, 'alice', 'test revoke');

    const res = await verifyPOST(
      makeRequest('http://localhost/api/as/verify', { blob, authorization_id: authorizationId }),
    );
    const data = await res.json();
    // Revocation does not invalidate a previously-issued attestation's signature.
    expect(data.valid).toBe(true);
    expect(data.revoked).toBe(true);
    expect(typeof data.revoked_at).toBe('number');
  });

  it('rejects a tampered blob', async () => {
    const { blob } = await attestAndGetBlob();
    const tampered = blob.slice(0, -4) + 'XXXX';
    const res = await verifyPOST(makeRequest('http://localhost/api/as/verify', { blob: tampered }));
    const data = await res.json();
    expect(data.valid).toBe(false);
  });
});
