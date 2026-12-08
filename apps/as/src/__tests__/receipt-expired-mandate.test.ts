/**
 * AS-4 — an expired mandate must remain auditable, and "expired" must be read
 * from the signed payload rather than inferred from a missing row.
 *
 * Attestation blobs were written with a Redis TTL equal to the attestation's
 * expiry, so the signed artifact was evicted the instant it lapsed. The receipt
 * route then derived "expired" from "no live blobs". Two problems:
 *   - the profiles' `retention_minimum` (90 days past expiry) was violated, and
 *     receipts outlived the mandate they were issued under — a signed ticket
 *     whose authority could no longer be produced;
 *   - absence and expiry became indistinguishable, so a blob lost for any other
 *     reason was reported as a clean expiry.
 *
 * Blobs are now retained with no TTL; expiry comes from `payload.expires_at`.
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { POST as ticketPOST } from '../app/api/as/ticket/route';
import { POST as verifyPOST } from '../app/api/as/verify/route';
import { resetStore } from '../lib/store';
import { resetProfileConfigStore } from '../lib/profile-config-store';
import {
  resetAuthzStore,
  createAuthorization,
  addAttestedDomain,
  publishAuthzAttestation,
  getAuthzAttestations,
  getRetainedAuthzAttestations,
} from '../lib/authz-store';
import {
  computeBoundsHash,
  decodeMandateBlob,
  type AgentProfile,
} from '@humanagencyp/hap-core';
import { buildVerifyingMandateBlob } from './helpers/mandate-blob';

import * as authModule from '../lib/auth';
import * as profilesModule from '../lib/profiles-store';
import * as profileConfigModule from '../lib/profile-config-store';
import * as receiptsModule from '../lib/receipts-store';
import { resetReceiptsStore } from '../lib/receipts-store';
import * as limitsModule from '../lib/limits-store';

const AUTHZ_ID = 'authz_00000000-0000-4000-8000-0000000000e0';
const GROUP_ID = 'grp-team';
const PROFILE_ID = 'publish@0.4';
const CONTEXT_HASH = 'sha256:ctx';
const BOUNDS = { post_daily_max: 5 };

const PROFILE = {
  id: PROFILE_ID,
  version: '0.4',
  name: 'Publish',
  description: 'Publishing profile',
  requiredGates: ['intent'],
  boundsSchema: {
    fields: {
      post_daily_max: {
        type: 'number',
        boundType: { kind: 'cumulative_count', window: 'daily' },
      },
    },
    keyOrder: ['post_daily_max'],
  },
  scopeSchema: { fields: {}, keyOrder: [] },
  ttl: { default: 3600, max: 86400 },
} as unknown as AgentProfile;

const BOUNDS_HASH = computeBoundsHash(BOUNDS, PROFILE);

function makeRequest(url: string, body: unknown): NextRequest {
  return new NextRequest(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': 'test-api-key' },
    body: JSON.stringify(body),
  });
}

/** Real signature, so the ticket route's verification actually runs. */
async function buildVerifyingBlob(expiresAt: number): Promise<string> {
  return buildVerifyingMandateBlob(PROFILE, BOUNDS_HASH, CONTEXT_HASH, expiresAt);
}

/**
 * Seed the real authz store. `expiresAt: null` publishes NO blob at all —
 * the "no artifact" case, which must never be reported as an expiry.
 */
async function seed(expiresAt: number | null): Promise<string | null> {
  const now = Math.floor(Date.now() / 1000);

  vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
    userId: 'alice',
    user: { id: 'alice', name: 'alice', email: 'a@test.com', apiKeyHash: 'x', did: 'did:test:alice' },
    did: 'did:test:alice',
    authMode: 'apikey',
  });

  await createAuthorization({
    authorizationId: AUTHZ_ID,
    boundsHash: BOUNDS_HASH,
    contextHash: CONTEXT_HASH,
    gateContentHashes: { intent: 'sha256:intent' },
    profileId: PROFILE_ID,
    bounds: BOUNDS,
    requiredDomains: ['alice'],
    deferredCommitmentDomains: [],
    createdAt: now - 7200,
    createdBy: 'alice',
    groupId: GROUP_ID,
    commitmentMode: 'automatic',
    version: 1,
  });
  await addAttestedDomain(AUTHZ_ID, 'alice');

  let blob: string | null = null;
  if (expiresAt !== null) {
    blob = await buildVerifyingBlob(expiresAt);
    await publishAuthzAttestation({
      authorizationId: AUTHZ_ID,
      domain: 'alice',
      blob,
      expiresAt,
      publishedAt: expiresAt - 3600,
    });
  }

  vi.spyOn(profilesModule, 'resolveProfile').mockResolvedValue(PROFILE);
  vi.spyOn(profileConfigModule, 'getProfileConfig').mockResolvedValue(null);
  vi.spyOn(limitsModule, 'getProfileLimits').mockResolvedValue(null);
  vi.spyOn(receiptsModule, 'getWindowedConsumption').mockResolvedValue({
    daily: { count: 0, sums: {} },
    weekly: { count: 0, sums: {} },
    monthly: { count: 0, sums: {} },
  });
  vi.spyOn(receiptsModule, 'storeReceipt').mockResolvedValue(undefined);
  vi.spyOn(receiptsModule, 'createReceiptId').mockReturnValue('receipt-test-id');
  // Tickets are signed via hap-core's real signTicket now (no signPayload
  // call to mock) -- storeReceipt is already mocked to a no-op above, so
  // the real signature never needs asserting against here.

  return blob;
}

const TICKET_BODY = {
  authorizationId: AUTHZ_ID,
  profileId: PROFILE_ID,
  action: 'linkedin__create_post',
  actionType: 'post',
  executionContext: { action_type: 'post' },
  idempotencyKey: 'test-idem-key',
};

describe('expired mandates — retained, verifiable, and refused on their own terms', () => {
  beforeEach(async () => {
    await resetStore();
    await resetAuthzStore();
    await resetProfileConfigStore();
    await resetReceiptsStore();
    vi.restoreAllMocks();
  });

  it('keeps an expired mandate readable: the signed artifact survives expiry', async () => {
    const past = Math.floor(Date.now() / 1000) - 60;
    const blob = await seed(past);

    const retained = await getRetainedAuthzAttestations(AUTHZ_ID);
    expect(retained).toHaveLength(1);
    expect(retained[0].blob).toBe(blob);

    // The payload is intact and still says when authority ended.
    expect(decodeMandateBlob(retained[0].blob).payload.expires_at).toBe(past);

    // ...while liveness reads correctly report nothing live.
    expect(await getAuthzAttestations(AUTHZ_ID)).toHaveLength(0);
  });

  it('keeps an expired mandate verifiable through /api/as/verify (audit after the fact)', async () => {
    const past = Math.floor(Date.now() / 1000) - 60;
    const blob = await seed(past);

    const res = await verifyPOST(
      makeRequest('http://localhost/api/as/verify', { blob, authorization_id: AUTHZ_ID }),
    );
    const data = await res.json();

    // Expiry does not invalidate the signature — a lapsed mandate is still
    // provably the one the human granted.
    expect(data.valid).toBe(true);
    expect(data.payload.expires_at).toBe(past);
    expect(data.revoked).toBe(false);
  });

  it('refuses a receipt with MANDATE_EXPIRED read from the signed expires_at', async () => {
    const past = Math.floor(Date.now() / 1000) - 60;
    await seed(past);

    const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', TICKET_BODY));

    expect(res.status).toBe(403);
    const body = await res.json();
    expect(body.approved).toBe(false);
    expect(body.errors[0].code).toBe('MANDATE_EXPIRED');
    expect(body.errors[0].expected).toBe(past);
    // No ticket for a lapsed mandate.
    expect(receiptsModule.storeReceipt).not.toHaveBeenCalled();
  });

  it('reports a missing blob as MANDATE_NOT_FOUND, never as an expiry', async () => {
    await seed(null); // record exists, no artifact was ever stored

    const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', TICKET_BODY));

    expect(res.status).toBe(404);
    const body = await res.json();
    expect(body.errors[0].code).toBe('MANDATE_NOT_FOUND');
    expect(receiptsModule.storeReceipt).not.toHaveBeenCalled();
  });

  it('issues a receipt for an unexpired mandate (the gate is expiry, not retention)', async () => {
    await seed(Math.floor(Date.now() / 1000) + 3600);

    const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', TICKET_BODY));

    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.approved).toBe(true);
    expect(receiptsModule.storeReceipt).toHaveBeenCalledOnce();
  });
});
