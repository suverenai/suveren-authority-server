/**
 * A1 — actionType discipline on the receipt route.
 *
 * The spec (protocol.md → Receipt Request, rules 3–4) makes `actionType` the
 * cumulative-bucket key and forbids deriving it from the tool name. This file
 * pins the route's contract:
 *
 *   1. A receipt request WITHOUT actionType is rejected (400 INVALID_ACTION_TYPE)
 *      — the old `action.split('__')` name-derivation fallback is deleted, so
 *      absence fails closed instead of guessing a bucket.
 *   2. When the profile declares an actionTypes registry, a non-member value
 *      is rejected (422 INVALID_ACTION_TYPE) before any cumulative state is read.
 *   3. A member value passes and produces a receipt.
 *   4. Profiles published before the registry existed declare none — a present
 *      actionType is accepted without a membership check (legacy tolerance).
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
} from '../lib/authz-store';
import {
  computeBoundsHash,
  computeProfileHash,
  encodeMandateBlob,
  signMandate,
  PROTOCOL_VERSION,
  type AgentProfile,
  type MandatePayload,
} from '@humanagencyp/hap-core';
import { getPrivateKeyBytes, getIssuerDid } from '../lib/keys';

import * as authModule from '../lib/auth';
import * as profilesModule from '../lib/profiles-store';
import * as limitsModule from '../lib/limits-store';
import * as receiptsModule from '../lib/receipts-store';

const PROFILE_ID = 'publish@0.4';
const TOOL = 'linkedin__create_post';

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

/** publish-like automatic-mode profile; registry injected per test. */
function makeProfile(actionTypes?: string[]): AgentProfile {
  return {
    id: PROFILE_ID,
    version: '0.4',
    name: 'Publish',
    description: 'Publishing profile',
    requiredGates: ['intent'],
    boundsSchema: {
      ...(actionTypes ? { actionTypes } : {}),
      fields: {
        post_daily_max: {
          type: 'number',
          boundType: { kind: 'cumulative_count', window: 'daily', ...(actionTypes ? { appliesTo: actionTypes } : {}) },
        },
      },
      keyOrder: ['post_daily_max'],
    },
    scopeSchema: { fields: {}, keyOrder: [] },
    ttl: { default: 3600, max: 86400 },
  } as unknown as AgentProfile;
}

async function buildVerifyingBlob(profile: AgentProfile, boundsHash: string, scopeHash: string, expiresAt: number): Promise<string> {
  const issuer = await getIssuerDid();
  const payload: MandatePayload = {
    mandate_id: crypto.randomUUID(),
    version: PROTOCOL_VERSION,
    profile_id: PROFILE_ID,
    bounds_hash: boundsHash,
    scope_hash: scopeHash,
    execution_context_hash: 'sha256:ec',
    profile_hash: computeProfileHash(profile),
    issuer,
    mandate_owners: [{ did: 'did:test:alice' }],
    gate_content_hashes: { intent: 'sha256:intent' },
    commitment_mode: 'automatic',
    issued_at: Math.floor(Date.now() / 1000),
    expires_at: expiresAt,
  };
  const mandate = await signMandate(payload, await getPrivateKeyBytes());
  return encodeMandateBlob(mandate);
}

let AUTHZ_ID: string;

/** Seed a real automatic-mode authz record and mock the stores around it. */
async function seed(profile: AgentProfile): Promise<void> {
  const now = Math.floor(Date.now() / 1000);
  const bounds = { post_daily_max: 100 };
  const scopeHash = 'sha256:ctx';
  const boundsHash = computeBoundsHash(bounds, profile);

  AUTHZ_ID = mintAuthorizationId();
  await createAuthorization({
    authorizationId: AUTHZ_ID,
    boundsHash,
    contextHash: scopeHash, // internal storage column kept; holds scope_hash from v0.7 on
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
  await addAttestedDomain(AUTHZ_ID, 'alice');
  await publishAuthzAttestation({
    authorizationId: AUTHZ_ID,
    domain: 'alice',
    blob: await buildVerifyingBlob(profile, boundsHash, scopeHash, now + 3600),
    expiresAt: now + 3600,
    publishedAt: now,
  });

  vi.spyOn(profilesModule, 'resolveProfile').mockResolvedValue(profile);
  vi.spyOn(limitsModule, 'getProfileLimits').mockResolvedValue(null);
  vi.spyOn(receiptsModule, 'getWindowedConsumption').mockResolvedValue({
    daily: { count: 0, sums: {} },
    weekly: { count: 0, sums: {} },
    monthly: { count: 0, sums: {} },
  });
  // Tickets are signed via hap-core's real signTicket (no signPayload call
  // to mock) -- the real test-env key signs and verifies in the same process.
}

function ticketBody(overrides: Record<string, unknown> = {}) {
  return {
    authorizationId: AUTHZ_ID,
    profileId: PROFILE_ID,
    action: TOOL,
    actionType: 'post',
    executionContext: { action_type: 'post' },
    idempotencyKey: crypto.randomUUID(),
    ...overrides,
  };
}

beforeEach(async () => {
  vi.restoreAllMocks();
  await resetStore();
  await resetAuthzStore();
  mockAuth('alice');
});

describe('POST /api/as/ticket — actionType required (no name-derived fallback)', () => {
  it('rejects a request with NO actionType: 400 INVALID_ACTION_TYPE', async () => {
    await seed(makeProfile());
    const res = await ticketPOST(makeRequest(ticketBody({ actionType: undefined })));
    expect(res.status).toBe(400);
    const json = await res.json();
    expect(json.errors?.[0]?.code).toBe('INVALID_ACTION_TYPE');
  });

  it('rejects an empty-string actionType: 400 INVALID_ACTION_TYPE', async () => {
    await seed(makeProfile());
    const res = await ticketPOST(makeRequest(ticketBody({ actionType: '' })));
    expect(res.status).toBe(400);
    const json = await res.json();
    expect(json.errors?.[0]?.code).toBe('INVALID_ACTION_TYPE');
  });
});

describe('POST /api/as/ticket — actionTypes registry membership (v0.5+ profiles)', () => {
  it('rejects a non-member actionType: 422 INVALID_ACTION_TYPE, no receipt issued', async () => {
    await seed(makeProfile(['post']));
    const res = await ticketPOST(makeRequest(ticketBody({ actionType: 'delete' })));
    expect(res.status).toBe(422);
    const json = await res.json();
    expect(json.errors?.[0]?.code).toBe('INVALID_ACTION_TYPE');
    expect(json.errors?.[0]?.message).toContain('delete');
  });

  it('accepts a member actionType: 201 receipt carrying that actionType', async () => {
    await seed(makeProfile(['post']));
    const res = await ticketPOST(makeRequest(ticketBody()));
    expect(res.status).toBe(201);
    const json = await res.json();
    expect(json.approved).toBe(true);
    expect(json.ticket?.actionType).toBe('post');
  });

  it('legacy profile with NO registry: a present actionType passes without membership check', async () => {
    await seed(makeProfile(undefined));
    const res = await ticketPOST(makeRequest(ticketBody({ actionType: 'anything-goes' })));
    expect(res.status).toBe(201);
    const json = await res.json();
    expect(json.ticket?.actionType).toBe('anything-goes');
  });
});
