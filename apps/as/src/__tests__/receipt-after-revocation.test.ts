/**
 * What revocation does and does not reach, plus content-binding shape checks.
 *
 * Three separate guarantees, all implemented and none previously tested:
 *
 * 1. **Revocation stops NEW receipts.** `MANDATE_REVOKED`.
 * 2. **Revocation does NOT rewrite history.** A replay of an already-issued
 *    receipt (same idempotencyKey) still returns the ORIGINAL receipt after
 *    the authorization is revoked — protocol.md → Receipt Issuance: "the
 *    replay succeeds even if the attestation has since been revoked or
 *    expired — the action already happened." A retry that lost its response
 *    must not be told the execution never happened.
 * 3. **Receipts outlive attestations.** They remain retrievable and
 *    signature-bearing after revocation; the receipt is a permanent record of
 *    what happened under an authority, not a view of that authority's
 *    current state.
 *
 * Also pins `MALFORMED_CONTENT_HASH` — the AS never sees content and cannot
 * check a hash against it, so the one thing it CAN check (the shape) must
 * fail closed rather than sign a garbage binding into a receipt.
 *
 * Note on supersession: protocol.md's v0.5 "Revocation Supersession" rule
 * (re-attesting the same bounds may supersede a prior revocation) has no
 * counterpart here by design — under per-ceremony identity a revocation is
 * permanent for its id (`rev:{id}`, never deleted) and "I want it back" is a
 * new ceremony with a new id. hap-e2e's authorization-identity suite covers
 * that; there is deliberately nothing to test here.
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
  revokeAuthorization,
} from '../lib/authz-store';
import { getAttestationReceipts } from '../lib/receipts-store';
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

// Real signing stays real here: the ticket route verifies the mandate blob
// before reading commitment_mode, so a stubbed signer makes every seeded
// blob unverifiable (see receipt-proposal-match.test.ts for the same note).
async function buildVerifyingBlob(boundsHash: string, scopeHash: string, expiresAt: number): Promise<string> {
  return buildVerifyingMandateBlob(PROFILE, boundsHash, scopeHash, expiresAt);
}

let AUTHZ_ID: string;

async function seed(): Promise<void> {
  const now = Math.floor(Date.now() / 1000);
  const bounds = { post_daily_max: 100 };
  const contextHash = 'sha256:ctx';
  const boundsHash = computeBoundsHash(bounds, PROFILE);
  AUTHZ_ID = mintAuthorizationId();

  await createAuthorization({
    authorizationId: AUTHZ_ID,
    boundsHash,
    contextHash,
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
  vi.spyOn(groupsModule, 'getGroupMember').mockResolvedValue({
    groupId: 'grp-shared',
    userId: 'alice',
    domains: ['alice'],
    joinedAt: 0,
    status: 'active',
  });
  vi.spyOn(groupsModule, 'memberStatus').mockReturnValue('active');
}

function ticketBody(idempotencyKey: string, overrides: Record<string, unknown> = {}) {
  return {
    authorizationId: AUTHZ_ID,
    profileId: PROFILE_ID,
    action: TOOL,
    actionType: 'post',
    executionContext: { action_type: 'post' },
    idempotencyKey,
    ...overrides,
  };
}

beforeEach(async () => {
  vi.restoreAllMocks();
  await resetStore();
  await resetAuthzStore();
  mockAuth('alice');
  await seed();
});

describe('POST /api/as/ticket — revocation stops the future, not the past', () => {
  it('refuses a NEW execution after revocation (MANDATE_REVOKED)', async () => {
    await revokeAuthorization(AUTHZ_ID, 'alice', 'test');

    const res = await ticketPOST(makeRequest(ticketBody(crypto.randomUUID())));

    expect(res.status).toBe(403);
    const json = await res.json();
    expect(json.errors?.[0]?.code).toBe('MANDATE_REVOKED');
  });

  it('a REPLAY after revocation still returns the ORIGINAL receipt', async () => {
    // The lost-response case: the AS issued and counted the receipt, the
    // caller never saw it, and the authority was revoked in between. Telling
    // the retry "revoked" would deny an execution that already happened.
    const key = crypto.randomUUID();
    const first = await ticketPOST(makeRequest(ticketBody(key)));
    expect(first.status).toBe(201);
    const original = (await first.json()).ticket;

    await revokeAuthorization(AUTHZ_ID, 'alice', 'revoked after the fact');

    // Proof the revocation is actually in force at this moment — without
    // this, the replay assertion below would also pass if revocation had
    // silently failed, and the test would prove nothing.
    const freshAttempt = await ticketPOST(makeRequest(ticketBody(crypto.randomUUID())));
    expect(freshAttempt.status).toBe(403);

    const replay = await ticketPOST(makeRequest(ticketBody(key)));
    expect(replay.status).toBe(200);
    const json = await replay.json();
    expect(json.idempotent).toBe(true);
    expect(json.ticket?.id).toBe(original.id);
    expect(json.ticket?.signature).toBe(original.signature);
  });

  it('receipts outlive the authority: still retrievable and signed after revocation', async () => {
    const issued = await ticketPOST(makeRequest(ticketBody(crypto.randomUUID())));
    expect(issued.status).toBe(201);
    const receipt = (await issued.json()).ticket;

    await revokeAuthorization(AUTHZ_ID, 'alice', 'test');

    const retained = await getAttestationReceipts(AUTHZ_ID);
    expect(retained.map(r => r.id)).toContain(receipt.id);
    // The signature is untouched by revocation — the record stays verifiable.
    expect(retained.find(r => r.id === receipt.id)?.signature).toBe(receipt.signature);
  });
});

describe('POST /api/as/ticket — content binding shape (the only thing the AS can check)', () => {
  it('rejects a contentHash that is not "sha256:<64 hex>" (MALFORMED_CONTENT_HASH)', async () => {
    const res = await ticketPOST(makeRequest(ticketBody(crypto.randomUUID(), {
      contentHash: 'sha256:not-a-real-hash',
      contentBinding: { version: '1', kind: 'text' },
    })));

    expect(res.status).toBe(400);
    const json = await res.json();
    expect(json.errors?.[0]?.code).toBe('MALFORMED_CONTENT_HASH');
  });

  it('rejects an uppercase hex contentHash — one spelling per identifier', async () => {
    const res = await ticketPOST(makeRequest(ticketBody(crypto.randomUUID(), {
      contentHash: `sha256:${'A'.repeat(64)}`,
      contentBinding: { version: '1', kind: 'text' },
    })));

    expect(res.status).toBe(400);
    const json = await res.json();
    expect(json.errors?.[0]?.code).toBe('MALFORMED_CONTENT_HASH');
  });

  it('rejects a contentHash with no contentBinding to say what it covers', async () => {
    // A hash whose scope is unrecorded cannot be checked by anyone who does
    // not already hold the profile — so it is refused rather than signed.
    const res = await ticketPOST(makeRequest(ticketBody(crypto.randomUUID(), {
      contentHash: `sha256:${'a'.repeat(64)}`,
    })));

    expect(res.status).toBe(400);
    const json = await res.json();
    expect(json.errors?.[0]?.code).toBe('MALFORMED_CONTENT_BINDING');
  });

  it('accepts a well-formed binding and copies it verbatim into the signed receipt', async () => {
    const contentHash = `sha256:${'a'.repeat(64)}`;
    const res = await ticketPOST(makeRequest(ticketBody(crypto.randomUUID(), {
      contentHash,
      contentBinding: { version: '1', kind: 'text' },
    })));

    expect(res.status).toBe(201);
    const receipt = (await res.json()).ticket;
    expect(receipt.contentHash).toBe(contentHash);
    expect(receipt.contentBinding).toEqual({ version: '1', kind: 'text' });
  });
});
