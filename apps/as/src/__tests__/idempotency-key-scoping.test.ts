/**
 * Idempotency key scoping — receipts-store + POST /api/as/ticket.
 *
 * protocol.md → Cumulative State normative rule #5 ("Exactly-once") scopes
 * idempotency to "per attestation + the authenticated request context": an
 * authorization can be shared by a group, so a key must be per (authorizationId,
 * userId), not per authorizationId alone — two members reusing the same key
 * string must never collide.
 *
 * The Redis-era legacy (pre-user-scoped) key-format fallback is retired by
 * the Postgres move (store-contract/README.md, "Not testable here") — there
 * is no legacy key shape in the `receipt_idempotency` table, so there is
 * nothing to fall back to.
 */
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { POST as ticketPOST } from '../app/api/as/ticket/route';
import { resetStore } from '../lib/store';
import { resetProfileConfigStore } from '../lib/profile-config-store';
import {
  mintAuthorizationId,
  resetAuthzStore,
  createAuthorization,
  addAttestedDomain,
  publishAuthzAttestation,
} from '../lib/authz-store';
import {
  getReceiptByIdempotencyKey,
  recordIdempotencyKey,
  storeReceipt,
  resetReceiptsStore,
  type ExecutionReceipt,
} from '../lib/receipts-store';
import {
  computeBoundsHash,
  type AgentProfile,
} from '@humanagencyp/hap-core';
import { buildVerifyingMandateBlob } from './helpers/mandate-blob';

import * as authModule from '../lib/auth';
import * as groupsModule from '../lib/groups-store';
import * as profilesModule from '../lib/profiles-store';
import * as limitsModule from '../lib/limits-store';
import * as receiptsModule from '../lib/receipts-store';

// ─── Unit level: receipts-store idempotency key contract ────────────────────

function fakeReceipt(id: string): ExecutionReceipt {
  return {
    id,
    groupId: 'grp-1',
    userId: 'alice',
    authorizationId: 'authz_00000000-0000-4000-8000-0000000000aa',
    profileId: 'publish@0.4',
    path: 'publish@0.4',
    action: 'linkedin__create_post',
    actionType: 'post',
    executionContext: {},
    cumulativeState: { daily: { amount: 0, count: 1 }, monthly: { amount: 0, count: 1 } },
    limits: {},
    timestamp: Math.floor(Date.now() / 1000),
    signature: 'sig',
  };
}

describe('receipts-store — idempotency key scoping', () => {
  beforeEach(async () => {
    await resetReceiptsStore();
  });

  it('does not collide across different authenticated users for the same authorizationId + key', async () => {
    const authorizationId = 'authz_00000000-0000-4000-8000-0000000000aa';
    const receipt = fakeReceipt('rcpt-alice-1');
    await storeReceipt(receipt);
    await recordIdempotencyKey(authorizationId, 'alice', 'shared-key', receipt.id);

    const asAlice = await getReceiptByIdempotencyKey(authorizationId, 'alice', 'shared-key');
    const asBob = await getReceiptByIdempotencyKey(authorizationId, 'bob', 'shared-key');

    expect(asAlice?.id).toBe(receipt.id);
    expect(asBob).toBeNull();
  });
});

// ─── Route level: two group members reusing the same key string ─────────────

function makeRequest(url: string, body?: unknown, apiKey = 'test-api-key'): NextRequest {
  return new NextRequest(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
    body: body !== undefined ? JSON.stringify(body) : undefined,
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

const AUTHZ_ID = mintAuthorizationId();

/**
 * Build a real, signature-verifying mandate blob. The ticket route's
 * loadVerifiedMandate() does not fall back to the cached record when no
 * blob verifies, so tests need a real signed blob, not a sentinel.
 */
async function buildVerifyingBlob(profile: AgentProfile, boundsHash: string, scopeHash: string, expiresAt: number): Promise<string> {
  return buildVerifyingMandateBlob(profile, boundsHash, scopeHash, expiresAt);
}

async function seedGroupAuthorization() {
  const now = Math.floor(Date.now() / 1000);
  const bounds = { post_daily_max: 100 };
  const contextHash = 'sha256:ctx';
  const profile = {
    id: 'publish@0.4',
    version: '0.4',
    name: 'Publish',
    description: 'Publishing profile',
    requiredGates: ['intent'],
    boundsSchema: {
      actionTypes: ['post'],
      fields: { post_daily_max: { type: 'number', boundType: { kind: 'cumulative_count', window: 'daily' }, appliesTo: ['post'] } },
      keyOrder: ['post_daily_max'],
    },
    scopeSchema: { fields: {}, keyOrder: [] },
    ttl: { default: 3600, max: 86400 },
  } as unknown as AgentProfile;
  const boundsHash = computeBoundsHash(bounds, profile);

  await createAuthorization({
    authorizationId: AUTHZ_ID,
    boundsHash,
    contextHash,
    gateContentHashes: { intent: 'sha256:intent' },
    profileId: 'publish@0.4',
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
    blob: await buildVerifyingBlob(profile, boundsHash, contextHash, now + 3600),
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
  // Both alice (creator) and bob (group member) may post receipts against AUTHZ_ID.
  vi.spyOn(groupsModule, 'getGroupMember').mockResolvedValue({
    groupId: 'grp-shared',
    userId: 'bob',
    domains: ['bob'],
    joinedAt: 0,
    status: 'active',
  });
  vi.spyOn(groupsModule, 'memberStatus').mockReturnValue('active');
  // Tickets sign via hap-core's real signTicket now -- no signPayload mock.
}

const TICKET_BODY = {
  authorizationId: AUTHZ_ID,
  profileId: 'publish@0.4',
  action: 'linkedin__create_post',
  actionType: 'post',
  executionContext: { action_type: 'post' },
  idempotencyKey: 'client-generated-key',
};

describe('POST /api/as/ticket — idempotency key scoping across group members', () => {
  beforeEach(async () => {
    await resetStore();
    await resetAuthzStore();
    await resetProfileConfigStore();
    // A key reused across tests in this file (fixed AUTHZ_ID + fixed
    // idempotencyKey) would otherwise replay a PRIOR test's receipt instead
    // of exercising a fresh call.
    await resetReceiptsStore();
    vi.restoreAllMocks();
  });

  it('two different members reusing the same key string get independent receipts', async () => {
    await seedGroupAuthorization();

    mockAuth('alice');
    const aliceRes = await ticketPOST(makeRequest('http://localhost/api/as/ticket', TICKET_BODY));
    const alice = await aliceRes.json();
    expect(aliceRes.status).toBe(201);
    expect(alice.ticket.userId).toBe('alice');

    // Security review A3-1: a teammate gets no ticket on alice's mandate at all, so never a replay of hers either.
    mockAuth('bob');
    const bobRes = await ticketPOST(makeRequest('http://localhost/api/as/ticket', TICKET_BODY));
    const bob = await bobRes.json();
    expect(bobRes.status).toBe(403);
    expect(bob.errors[0].code).toBe('NOT_AUTHORIZED_FOR_MANDATE');
    // approved 2026-12-29 (text round item 31.1 A), verbatim
    expect(bob.errors[0].message).toBe('Only the person who gave this mandate can get a ticket under it.');
    expect(bob.ticket).toBeUndefined();
  });

  it('the same member replaying the same key gets the original receipt back (idempotent)', async () => {
    await seedGroupAuthorization();
    mockAuth('alice');

    const first = await ticketPOST(makeRequest('http://localhost/api/as/ticket', TICKET_BODY));
    const firstBody = await first.json();
    expect(first.status).toBe(201);

    const replay = await ticketPOST(makeRequest('http://localhost/api/as/ticket', TICKET_BODY));
    const replayBody = await replay.json();
    expect(replay.status).toBe(200);
    expect(replayBody.idempotent).toBe(true);
    expect(replayBody.ticket.id).toBe(firstBody.ticket.id);
  });
});
