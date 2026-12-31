/**
 * Per-action approval/rejection routes.
 *
 * Covers:
 *   - POST /api/proposals/[id]/approve — first approver records approval
 *   - POST /api/proposals/[id]/approve — second approver flips status to 'committed'
 *   - POST /api/proposals/[id]/approve — non-approver gets 403
 *   - POST /api/proposals/[id]/approve — duplicate approval gets 400
 *   - POST /api/proposals/[id]/reject  — approver rejects, voids prior approvals
 *   - POST /api/proposals/[id]/reject  — non-approver gets 403
 *   - POST /api/proposals/[id]/reject  — rejection of an already-committed proposal gets 400
 *   - getProposalsForApprover — returns only proposals awaiting this user
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { POST as approvePOST } from '../app/api/proposals/[id]/approve/route';
import { POST as rejectPOST } from '../app/api/proposals/[id]/reject/route';
import { POST as resolvePOST } from '../app/api/proposals/[id]/resolve/route';
import {
  createProposal,
  getProposal,
  getProposalsForApprover,
  resetProposalStore,
} from '../lib/proposal-store';
import { resetStore } from '../lib/store';
import {
  createAuthorization,
  addAttestedDomain,
  publishAuthzAttestation,
  revokeAuthorization,
  resetAuthzStore,
} from '../lib/authz-store';

// ─── Module mocks ─────────────────────────────────────────────────────────────

import * as authModule from '../lib/auth';
import * as keysModule from '../lib/keys';
import * as groupsModule from '../lib/groups-store';
import { setProfileConfig, resetProfileConfigStore } from '../lib/profile-config-store';

function mockAuth(userId: string) {
  vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
    userId,
    user: {
      id: userId,
      name: userId,
      email: `${userId}@test.com`,
      apiKeyHash: 'x',
      did: `did:test:${userId}`,
    },
    did: `did:test:${userId}`,
    authMode: 'apikey',
  });
}

/**
 * Seed a REAL authorization record + live attestation into the authz store.
 *
 * TR5: `approvals` defaults to 1 with no team config at all — this suite's
 * TWO-approver tests are written against the pre-TR5 "every pendingApprover
 * must sign" shape (pending until both). `approvals` here lets each test
 * say how many it actually needs: 2 for the two-approver tests (preserving
 * their original shape), 1 (the default — pass undefined) for the
 * single-approver ones. The dedicated TR5 tests (default-1, proposer
 * exclusion, impossible sets) live in proposal-transitions.test.ts and the
 * mandate/ticket route suites.
 */
async function mockValidAttestation(authorizationId: string, approvals?: number) {
  const now = Math.floor(Date.now() / 1000);
  if (approvals !== undefined) {
    await setProfileConfig('grp-test', 'publish@0.4', { approvers: ['approver-1', 'approver-2'], approvals });
  }
  await createAuthorization({
    authorizationId,
    boundsHash: 'sha256:bounds',
    contextHash: 'sha256:ctx',
    gateContentHashes: { intent: 'sha256:intent' },
    profileId: 'publish@0.4',
    bounds: { post_daily_max: 10 },
    requiredDomains: ['owner'],
    deferredCommitmentDomains: [],
    createdAt: now,
    createdBy: 'alice',
    groupId: 'grp-test',
    commitmentMode: 'automatic',
    aboveCap: true,
    approversFrozen: ['approver-1', 'approver-2'],
    version: 1,
  });
  await addAttestedDomain(authorizationId, 'owner');
  await publishAuthzAttestation({
    authorizationId,
    domain: 'owner',
    blob: 'test-blob',
    expiresAt: now + 3600,
    publishedAt: now,
  });
  vi.spyOn(keysModule, 'signPayload').mockResolvedValue('mock-receipt-sig');
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

const FRAME_HASH = 'authz_00000000-0000-4000-8000-00000000aabb';
const FUTURE_EXPIRY = Math.floor(Date.now() / 1000) + 3600;

async function makeAboveCapProposal(
  pendingApprovers = ['approver-1', 'approver-2'],
) {
  return createProposal({
    authorizationId: FRAME_HASH,
    profileId: 'publish@0.4',
    path: 'owner',
    pendingDomains: [],
    tool: 'publish__post',
    toolArgs: { content: 'Hello world' },
    executionContext: { domain: 'owner' },
    expiresAt: FUTURE_EXPIRY,
    pendingApprovers,
    createdBy: 'alice',
  });
}

function makeRequest(
  url: string,
  method: string,
  body?: unknown,
): NextRequest {
  return new NextRequest(url, {
    method,
    headers: {
      'Content-Type': 'application/json',
      'X-API-Key': 'test-api-key',
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
}

// ─── Tests ────────────────────────────────────────────────────────────────────

describe('POST /api/proposals/[id]/approve', () => {
  beforeEach(async () => {
    await resetStore();
    await resetAuthzStore();
    await resetProposalStore();
    await resetProfileConfigStore();
    vi.restoreAllMocks();
  });

  it('records first approver, status stays pending', async () => {
    const proposal = await makeAboveCapProposal();
    mockAuth('approver-1');
    await mockValidAttestation(FRAME_HASH, 2);

    const req = makeRequest(`http://localhost/api/proposals/${proposal.id}/approve`, 'POST');
    const res = await approvePOST(req, { params: Promise.resolve({ id: proposal.id }) });

    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.status).toBe('pending'); // approver-2 still hasn't signed
    expect(data.receipt.type).toBe('action-approval');
    expect(data.receipt.approver).toBe('approver-1');
    expect(data.approvedBy['approver-1']).toBeDefined();
    expect(data.remainingApprovers).toContain('approver-2');
  });

  it('flips status to committed when all approvers have signed', async () => {
    const proposal = await makeAboveCapProposal();

    // First approver
    mockAuth('approver-1');
    await mockValidAttestation(FRAME_HASH, 2);
    const req1 = makeRequest(`http://localhost/api/proposals/${proposal.id}/approve`, 'POST');
    await approvePOST(req1, { params: Promise.resolve({ id: proposal.id }) });

    // Second approver
    vi.restoreAllMocks();
    mockAuth('approver-2');
    await mockValidAttestation(FRAME_HASH, 2);
    const req2 = makeRequest(`http://localhost/api/proposals/${proposal.id}/approve`, 'POST');
    const res2 = await approvePOST(req2, { params: Promise.resolve({ id: proposal.id }) });

    expect(res2.status).toBe(200);
    const data = await res2.json();
    expect(data.status).toBe('committed');
    expect(data.remainingApprovers).toHaveLength(0);

    // Verify persisted state
    const stored = await getProposal(proposal.id);
    expect(stored?.status).toBe('committed');
    expect(stored?.approvedBy?.['approver-1']).toBeDefined();
    expect(stored?.approvedBy?.['approver-2']).toBeDefined();
  });

  it('returns 403 when caller is not in pendingApprovers', async () => {
    const proposal = await makeAboveCapProposal();
    mockAuth('mallory');
    await mockValidAttestation(FRAME_HASH, 2);

    const req = makeRequest(`http://localhost/api/proposals/${proposal.id}/approve`, 'POST');
    const res = await approvePOST(req, { params: Promise.resolve({ id: proposal.id }) });

    expect(res.status).toBe(403);
  });

  it('returns 400 when caller has already approved', async () => {
    const proposal = await makeAboveCapProposal();
    mockAuth('approver-1');
    await mockValidAttestation(FRAME_HASH, 2);

    // First approval
    const req1 = makeRequest(`http://localhost/api/proposals/${proposal.id}/approve`, 'POST');
    await approvePOST(req1, { params: Promise.resolve({ id: proposal.id }) });

    // Duplicate
    vi.restoreAllMocks();
    mockAuth('approver-1');
    await mockValidAttestation(FRAME_HASH, 2);
    const req2 = makeRequest(`http://localhost/api/proposals/${proposal.id}/approve`, 'POST');
    const res2 = await approvePOST(req2, { params: Promise.resolve({ id: proposal.id }) });

    expect(res2.status).toBe(400);
    const data = await res2.json();
    expect(data.error).toMatch(/already approved/i);
  });

  it('returns 404 when proposal does not exist', async () => {
    mockAuth('approver-1');

    const req = makeRequest('http://localhost/api/proposals/nonexistent/approve', 'POST');
    const res = await approvePOST(req, { params: Promise.resolve({ id: 'nonexistent' }) });

    expect(res.status).toBe(404);
  });

  it('returns 400 for proposal without pendingApprovers (legacy flow)', async () => {
    // Create a legacy domain-based proposal (no pendingApprovers)
    const legacy = await createProposal({
      authorizationId: FRAME_HASH,
      profileId: 'publish@0.4',
      path: 'owner',
      pendingDomains: ['owner'],
      tool: 'publish__post',
      toolArgs: {},
      executionContext: {},
      expiresAt: FUTURE_EXPIRY,
    });
    mockAuth('approver-1');

    const req = makeRequest(`http://localhost/api/proposals/${legacy.id}/approve`, 'POST');
    const res = await approvePOST(req, { params: Promise.resolve({ id: legacy.id }) });

    expect(res.status).toBe(400);
  });

  it('returns 400 when trying to approve an already-committed proposal', async () => {
    // Two-approver flow — approve both to reach committed
    const proposal = await makeAboveCapProposal();

    mockAuth('approver-1');
    await mockValidAttestation(FRAME_HASH, 2);
    await approvePOST(
      makeRequest(`http://localhost/api/proposals/${proposal.id}/approve`, 'POST'),
      { params: Promise.resolve({ id: proposal.id }) },
    );

    vi.restoreAllMocks();
    mockAuth('approver-2');
    await mockValidAttestation(FRAME_HASH, 2);
    await approvePOST(
      makeRequest(`http://localhost/api/proposals/${proposal.id}/approve`, 'POST'),
      { params: Promise.resolve({ id: proposal.id }) },
    );

    // Now try a third (non-approver) user — they'd get 403 anyway, but let's
    // also verify that a committed proposal returns 400 for any caller.
    vi.restoreAllMocks();
    mockAuth('approver-1');
    await mockValidAttestation(FRAME_HASH, 2);
    const res = await approvePOST(
      makeRequest(`http://localhost/api/proposals/${proposal.id}/approve`, 'POST'),
      { params: Promise.resolve({ id: proposal.id }) },
    );

    // Already committed → status guard fires first
    expect(res.status).toBe(400);
    const data = await res.json();
    expect(data.error).toMatch(/already committed/i);
  });
});

describe('POST /api/proposals/[id]/reject', () => {
  beforeEach(async () => {
    await resetStore();
    await resetAuthzStore();
    await resetProposalStore();
    await resetProfileConfigStore();
    vi.restoreAllMocks();
  });

  it('rejects cleanly, sets status to rejected', async () => {
    const proposal = await makeAboveCapProposal();
    mockAuth('approver-1');
    await mockValidAttestation(FRAME_HASH, 2);

    const req = makeRequest(
      `http://localhost/api/proposals/${proposal.id}/reject`,
      'POST',
      { reason: 'Not authorized' },
    );
    const res = await rejectPOST(req, { params: Promise.resolve({ id: proposal.id }) });

    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.status).toBe('rejected');
    expect(data.receipt.type).toBe('action-rejection');
    expect(data.receipt.rejectedBy).toBe('approver-1');
    expect(data.receipt.reason).toBe('Not authorized');
    expect(data.receipt.voidedReceiptIds).toHaveLength(0);

    const stored = await getProposal(proposal.id);
    expect(stored?.status).toBe('rejected');
    expect(stored?.approverRejectedBy?.userId).toBe('approver-1');
  });

  // Regression: a reject must succeed even when the parent attestation is
  // REVOKED — otherwise the proposal is permanently stuck (can't commit, can't
  // reject). Previously the reject route returned ATTESTATION_REVOKED here.
  it('still rejects when the parent attestation is revoked', async () => {
    const proposal = await makeAboveCapProposal();
    mockAuth('approver-1');
    await mockValidAttestation(FRAME_HASH, 2);
    await revokeAuthorization(FRAME_HASH, 'alice', 'test-revocation');

    const res = await rejectPOST(
      makeRequest(`http://localhost/api/proposals/${proposal.id}/reject`, 'POST', { reason: 'cleanup' }),
      { params: Promise.resolve({ id: proposal.id }) },
    );
    expect(res.status).toBe(200);
    expect((await res.json()).status).toBe('rejected');
  });

  // Same guarantee for the review-mode (commit/reject) flow — the route the
  // single-owner email proposal used. A reject via /resolve must work when revoked.
  it('review-mode: /resolve reject succeeds when the parent attestation is revoked', async () => {
    const proposal = await createProposal({
      authorizationId: FRAME_HASH,
      profileId: 'email@0.4',
      path: 'owner',
      pendingDomains: ['owner-user'],
      tool: 'gmail__send_message',
      toolArgs: { to: 'x@example.com' },
      executionContext: { domain: 'owner-user' },
      expiresAt: FUTURE_EXPIRY,
      createdBy: 'owner-user',
    });
    mockAuth('owner-user');
    await mockValidAttestation(FRAME_HASH, 2); // provides getFrameMetadata (groupId)
    await revokeAuthorization(FRAME_HASH, 'alice', 'test-revocation');
    vi.spyOn(groupsModule, 'getGroupMember').mockResolvedValue({ userId: 'owner-user', domains: [] } as never);

    const res = await resolvePOST(
      makeRequest(`http://localhost/api/proposals/${proposal.id}/resolve`, 'POST', { action: 'reject', domain: 'owner-user' }),
      { params: Promise.resolve({ id: proposal.id }) },
    );
    expect(res.status).toBe(200);
    expect((await res.json()).status).toBe('rejected');
  });

  it('voids prior approvals when rejecting after partial approval', async () => {
    const proposal = await makeAboveCapProposal();

    // approver-1 approves first
    mockAuth('approver-1');
    await mockValidAttestation(FRAME_HASH, 2);
    await approvePOST(
      makeRequest(`http://localhost/api/proposals/${proposal.id}/approve`, 'POST'),
      { params: Promise.resolve({ id: proposal.id }) },
    );

    // approver-2 rejects
    vi.restoreAllMocks();
    mockAuth('approver-2');
    await mockValidAttestation(FRAME_HASH, 2);
    const res = await rejectPOST(
      makeRequest(
        `http://localhost/api/proposals/${proposal.id}/reject`,
        'POST',
        { reason: 'Too risky' },
      ),
      { params: Promise.resolve({ id: proposal.id }) },
    );

    expect(res.status).toBe(200);
    const data = await res.json();
    expect(data.receipt.voidedReceiptIds).toHaveLength(1); // the approver-1 receipt
    const stored = await getProposal(proposal.id);
    expect(stored?.status).toBe('rejected');
  });

  it('returns 403 when caller is not in pendingApprovers', async () => {
    const proposal = await makeAboveCapProposal();
    mockAuth('mallory');
    await mockValidAttestation(FRAME_HASH, 2);

    const res = await rejectPOST(
      makeRequest(`http://localhost/api/proposals/${proposal.id}/reject`, 'POST'),
      { params: Promise.resolve({ id: proposal.id }) },
    );

    expect(res.status).toBe(403);
  });

  it('returns 400 when trying to reject an already-committed proposal', async () => {
    const proposal = await makeAboveCapProposal(['approver-1']); // single approver

    mockAuth('approver-1');
    await mockValidAttestation(FRAME_HASH);
    await approvePOST(
      makeRequest(`http://localhost/api/proposals/${proposal.id}/approve`, 'POST'),
      { params: Promise.resolve({ id: proposal.id }) },
    );

    // Now proposal is committed; try to reject
    vi.restoreAllMocks();
    mockAuth('approver-1');
    await mockValidAttestation(FRAME_HASH);
    const res = await rejectPOST(
      makeRequest(`http://localhost/api/proposals/${proposal.id}/reject`, 'POST'),
      { params: Promise.resolve({ id: proposal.id }) },
    );

    expect(res.status).toBe(400);
  });
});

describe('getProposalsForApprover', () => {
  beforeEach(async () => {
    await resetStore();
    await resetAuthzStore();
    await resetProposalStore();
    await resetProfileConfigStore();
    vi.restoreAllMocks();
  });

  it('returns proposals where caller is in pendingApprovers and has not yet approved', async () => {
    await makeAboveCapProposal(['approver-1', 'approver-2']);
    const results = await getProposalsForApprover('approver-1');
    expect(results).toHaveLength(1);
  });

  it('excludes proposals where caller has already approved', async () => {
    const proposal = await makeAboveCapProposal(['approver-1', 'approver-2']);
    mockAuth('approver-1');
    await mockValidAttestation(FRAME_HASH, 2);
    await approvePOST(
      makeRequest(`http://localhost/api/proposals/${proposal.id}/approve`, 'POST'),
      { params: Promise.resolve({ id: proposal.id }) },
    );

    vi.restoreAllMocks();
    const results = await getProposalsForApprover('approver-1');
    expect(results).toHaveLength(0);
  });

  it('does not return proposals where caller is not in pendingApprovers', async () => {
    await makeAboveCapProposal(['approver-1', 'approver-2']);
    const results = await getProposalsForApprover('mallory');
    expect(results).toHaveLength(0);
  });

  it('does not return rejected proposals', async () => {
    const proposal = await makeAboveCapProposal(['approver-1']);
    mockAuth('approver-1');
    await mockValidAttestation(FRAME_HASH);
    await rejectPOST(
      makeRequest(`http://localhost/api/proposals/${proposal.id}/reject`, 'POST'),
      { params: Promise.resolve({ id: proposal.id }) },
    );

    vi.restoreAllMocks();
    const results = await getProposalsForApprover('approver-1');
    expect(results).toHaveLength(0);
  });
});
