/**
 * A2 — Multi-Owner Coverage Rule at receipt time.
 *
 * protocol.md → Multi-Owner Coverage Rule: "Before issuing a receipt, the AS
 * MUST validate that the union of attesting owners covers the required
 * approver set… If any required owner's attestation is missing → the AS
 * refuses to issue receipts → the agent cannot act."
 *
 * WHY THIS IS A UNIT TEST AND NOT AN E2E (test-layer placement):
 * no live endpoint can currently mint an authorization with more than one
 * required domain — personal groups auto-provision `['owner']`, team groups
 * use `[callerUserId]`, and `PUT /api/groups/:id/path-domains` (the only
 * writer of a multi-domain profile config) returns 410 Gone. The wire
 * boundary therefore cannot reach the state under test; the store can.
 * That unreachability is exactly why the check was missing, and exactly why
 * it must exist before multi-owner ceremonies become reachable.
 *
 * Coverage is asserted at the AS because the gateway's client-side filter
 * (it only offers `complete` authorizations) is not an enforcement point.
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { POST as ticketPOST } from '../app/api/as/ticket/route';
import { resetStore } from '../lib/store';
import {
  mintAuthorizationId,
  resetAuthzStore,
  createAuthorization,
  addAttestedDomain,
  publishAuthzAttestation,
  getAttestedDomains,
} from '../lib/authz-store';
import {
  computeBoundsHash,
  type AgentProfile,
} from '@humanagencyp/hap-core';
import { buildVerifyingMandateBlob } from './helpers/mandate-blob';

import * as authModule from '../lib/auth';
import * as profilesModule from '../lib/profiles-store';
import * as limitsModule from '../lib/limits-store';
import * as receiptsModule from '../lib/receipts-store';

const PROFILE_ID = 'publish@0.4';
const TOOL = 'linkedin__create_post';

const PROFILE = {
  id: PROFILE_ID,
  version: '0.4',
  name: 'Publish',
  description: 'Publishing profile',
  requiredGates: ['intent'],
  boundsSchema: {
    actionTypes: ['post'],
    fields: { post_daily_max: { type: 'number', boundType: { kind: 'cumulative_count', window: 'daily' } } },
    keyOrder: ['post_daily_max'],
  },
  scopeSchema: { fields: {}, keyOrder: [] },
  ttl: { default: 3600, max: 86400 },
} as unknown as AgentProfile;

function makeRequest(body: unknown): NextRequest {
  return new NextRequest('http://localhost/api/as/ticket', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': 'test-api-key' },
    body: JSON.stringify(body),
  });
}

function mockAuth(userId: string) {
  vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
    userId,
    user: { id: userId, name: userId, email: `${userId}@test.com`, apiKeyHash: 'x', did: `did:test:${userId}` },
    did: `did:test:${userId}`,
    authMode: 'apikey',
  });
}

async function buildVerifyingBlob(boundsHash: string, scopeHash: string, expiresAt: number): Promise<string> {
  return buildVerifyingMandateBlob(PROFILE, boundsHash, scopeHash, expiresAt);
}

/**
 * Seed a two-owner ceremony: `requiredDomains: ['alice', 'bob']`, with only
 * the domains in `attestBy` having attested. alice always publishes the
 * signed blob so the authorization has live, verifiable authority — the only
 * thing under test is whether the missing owner blocks issuance.
 */
async function seedTwoOwner(attestBy: string[]): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const bounds = { post_daily_max: 100 };
  const contextHash = 'sha256:ctx';
  const boundsHash = computeBoundsHash(bounds, PROFILE);
  const authorizationId = mintAuthorizationId();

  await createAuthorization({
    authorizationId,
    boundsHash,
    contextHash,
    gateContentHashes: { intent: 'sha256:intent' },
    profileId: PROFILE_ID,
    bounds,
    requiredDomains: ['alice', 'bob'],
    deferredCommitmentDomains: [],
    createdAt: now,
    createdBy: 'alice',
    groupId: 'grp-shared',
    commitmentMode: 'automatic',
    version: 1,
  });
  for (const d of attestBy) await addAttestedDomain(authorizationId, d);
  await publishAuthzAttestation({
    authorizationId,
    domain: 'alice',
    blob: await buildVerifyingBlob(boundsHash, contextHash, now + 3600),
    expiresAt: now + 3600,
    publishedAt: now,
  });

  vi.spyOn(profilesModule, 'resolveProfile').mockResolvedValue(PROFILE);
  vi.spyOn(limitsModule, 'getProfileLimits').mockResolvedValue(null);
  vi.spyOn(receiptsModule, 'getWindowedConsumption').mockResolvedValue({
    daily: { count: 0, sums: {} },
    weekly: { count: 0, sums: {} },
    monthly: { count: 0, sums: {} },
  });
  return authorizationId;
}

function ticketBody(authorizationId: string) {
  return {
    authorizationId,
    profileId: PROFILE_ID,
    action: TOOL,
    actionType: 'post',
    executionContext: { action_type: 'post' },
    idempotencyKey: crypto.randomUUID(),
  };
}

beforeEach(async () => {
  vi.restoreAllMocks();
  await resetStore();
  await resetAuthzStore();
  mockAuth('alice');
});

describe('POST /api/as/ticket — multi-owner coverage', () => {
  it('REFUSES a receipt while a required owner has not attested (403 COVERAGE_INSUFFICIENT)', async () => {
    const id = await seedTwoOwner(['alice']); // bob missing

    const res = await ticketPOST(makeRequest(ticketBody(id)));

    expect(res.status).toBe(403);
    const json = await res.json();
    expect(json.approved).toBe(false);
    expect(json.errors?.[0]?.code).toBe('COVERAGE_INSUFFICIENT');
    expect(json.errors?.[0]?.message).toContain('bob');
    // No receipt was issued — the agent cannot act.
    expect(json.ticket).toBeUndefined();
  });

  it('ISSUES the receipt once BOTH required owners have attested', async () => {
    const id = await seedTwoOwner(['alice', 'bob']);

    const res = await ticketPOST(makeRequest(ticketBody(id)));

    expect(res.status).toBe(201);
    const json = await res.json();
    expect(json.approved).toBe(true);
    expect(json.ticket?.id).toBeTruthy();
  });

  it('the same authorization flips from refused to issued when the missing owner attests', async () => {
    // The two cases above share a seed helper; this one proves the coverage
    // check is what moves — same id, same request, one added attestation.
    const id = await seedTwoOwner(['alice']);
    const before = await ticketPOST(makeRequest(ticketBody(id)));
    expect(before.status).toBe(403);

    await addAttestedDomain(id, 'bob');
    expect(await getAttestedDomains(id)).toEqual(expect.arrayContaining(['alice', 'bob']));

    const after = await ticketPOST(makeRequest(ticketBody(id)));
    expect(after.status).toBe(201);
  });

  it('single-owner authorizations (every one this AS mints today) are unaffected', async () => {
    // Guards against the check over-firing: personal = ['owner'], team =
    // [userId]. A regression here would break every live grant.
    const now = Math.floor(Date.now() / 1000);
    const bounds = { post_daily_max: 100 };
    const boundsHash = computeBoundsHash(bounds, PROFILE);
    const id = mintAuthorizationId();
    await createAuthorization({
      authorizationId: id,
      boundsHash,
      contextHash: 'sha256:ctx',
      gateContentHashes: { intent: 'sha256:intent' },
      profileId: PROFILE_ID,
      bounds,
      requiredDomains: ['alice'],
      deferredCommitmentDomains: [],
      createdAt: now,
      createdBy: 'alice',
      groupId: 'grp-shared',
      commitmentMode: 'automatic',
      version: 1,
    });
    await addAttestedDomain(id, 'alice');
    await publishAuthzAttestation({
      authorizationId: id,
      domain: 'alice',
      blob: await buildVerifyingBlob(boundsHash, 'sha256:ctx', now + 3600),
      expiresAt: now + 3600,
      publishedAt: now,
    });
    vi.spyOn(profilesModule, 'resolveProfile').mockResolvedValue(PROFILE);
    vi.spyOn(limitsModule, 'getProfileLimits').mockResolvedValue(null);
    vi.spyOn(receiptsModule, 'getWindowedConsumption').mockResolvedValue({
      daily: { count: 0, sums: {} },
      weekly: { count: 0, sums: {} },
      monthly: { count: 0, sums: {} },
    });
  
    const res = await ticketPOST(makeRequest(ticketBody(id)));
    expect(res.status).toBe(201);
  });
});
