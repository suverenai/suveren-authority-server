/**
 * Review-path replay — POST /api/as/ticket with a `proposalId` whose
 * proposal is already `executed`.
 *
 * Mirrors the automatic-path idempotencyKey replay (see receipt/route.ts →
 * alreadyExecutedResponse): a Gatekeeper that lost the original response must
 * be able to recover the SAME receipt by replaying the same proposalId,
 * rather than the approved action being permanently stranded with no receipt
 * to show for it. A caller who never received that receipt — a different
 * requester — must NOT be handed someone else's receipt; they get
 * PROPOSAL_ALREADY_EXECUTED, same as before this fix.
 *
 * The replay applies ONLY to a proposal already executed at request entry.
 * LOSING the atomic committed→executed transition mid-flight means a
 * concurrent caller is executing right now — that branch stays a hard 409
 * even for the same requester, or both racers would run the action.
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
import { createProposal, updateProposal, resetProposalStore, type Proposal } from '../lib/proposal-store';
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

function makeRequest(url: string, body?: unknown): NextRequest {
  return new NextRequest(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': 'test-api-key' },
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
const TOOL = 'linkedin__create_post';
const TOOL_ARGS = { content: 'hello world' };
const EXEC_CTX = { action_type: 'post' };

/** Build a real, signature-verifying commitment_mode:"review" mandate blob. */
async function buildVerifyingBlob(profile: AgentProfile, boundsHash: string, scopeHash: string, expiresAt: number): Promise<string> {
  return buildVerifyingMandateBlob(profile, boundsHash, scopeHash, expiresAt, { commitmentMode: 'review' });
}

/** Seed a real authz record (review mode) + a COMMITTED proposal ready to execute. */
async function seedCommittedProposal(): Promise<Proposal> {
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
    deferredCommitmentDomains: ['alice'],
    createdAt: now,
    createdBy: 'alice',
    groupId: 'grp-shared',
    commitmentMode: 'review',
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
  // alice is the creator (H2 authorized via isCreator); bob is a separate,
  // active member of the SAME group — also authorized, but never issued a
  // receipt for this proposal.
  vi.spyOn(groupsModule, 'getGroupMember').mockResolvedValue({
    groupId: 'grp-shared',
    userId: 'bob',
    domains: ['bob'],
    joinedAt: 0,
    status: 'active',
  });
  vi.spyOn(groupsModule, 'memberStatus').mockReturnValue('active');
  // Tickets sign via hap-core's real signTicket now -- no signPayload mock.

  const proposal = await createProposal({
    authorizationId: AUTHZ_ID,
    profileId: 'publish@0.4',
    path: 'owner',
    pendingDomains: ['alice'],
    tool: TOOL,
    toolArgs: TOOL_ARGS,
    executionContext: EXEC_CTX,
    expiresAt: now + 3600,
    createdBy: 'alice',
  });
  // Fast-forward straight to 'committed' — the approval flow itself is
  // covered by proposal-approve-reject.test.ts; this file is about what the
  // receipt route does once a proposal is ready to execute.
  // committed as the resolve route commits it: the pending domain's decision is on file (the ticket refuses a row without it).
  const committedBy = { alice: { userId: 'alice', at: now } };
  await updateProposal({ ...proposal, status: 'committed', committedBy });
  return { ...proposal, status: 'committed', committedBy };
}

function ticketBody(proposalId: string) {
  return {
    authorizationId: AUTHZ_ID,
    profileId: 'publish@0.4',
    action: TOOL,
    actionType: 'post',
    executionContext: EXEC_CTX,
    toolArgs: TOOL_ARGS,
    proposalId,
  };
}

describe('POST /api/as/ticket — review-path replay of an already-executed proposal', () => {
  beforeEach(async () => {
    await resetStore();
    await resetAuthzStore();
    await resetProfileConfigStore();
    await resetProposalStore();
    vi.restoreAllMocks();
  });

  it('the SAME requester replaying proposalId gets the ORIGINAL receipt back, not PROPOSAL_ALREADY_EXECUTED', async () => {
    const proposal = await seedCommittedProposal();
    mockAuth('alice');

    const first = await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(proposal.id)));
    const firstBody = await first.json();
    expect(first.status).toBe(201);
    expect(firstBody.approved).toBe(true);
    expect(firstBody.ticket.proposalId).toBe(proposal.id);

    const replay = await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(proposal.id)));
    const replayBody = await replay.json();
    expect(replay.status).toBe(200);
    expect(replayBody.approved).toBe(true);
    expect(replayBody.idempotent).toBe(true);
    expect(replayBody.ticket.id).toBe(firstBody.ticket.id);
    expect(replayBody.error).toBeUndefined();
  });

  it('a DIFFERENT caller never gets the original receipt (A3-1: refused as not the owner)', async () => {
    const proposal = await seedCommittedProposal();
    mockAuth('alice');
    const first = await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(proposal.id)));
    expect(first.status).toBe(201);

    mockAuth('bob'); // active group member, but never issued a receipt for this proposal
    const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(proposal.id)));
    const body = await res.json();
    // Security review A3-1: not the mandate's owner, so refused before any proposal is looked at.
    expect(res.status).toBe(403);
    expect(body.approved).toBe(false);
    expect(body.errors[0].code).toBe('NOT_AUTHORIZED_FOR_MANDATE');
    expect(body.ticket).toBeUndefined();
  });

  it('losing the committed→executed race is a hard 409 for the SAME caller — a receipt here would double-execute', async () => {
    const proposal = await seedCommittedProposal();
    mockAuth('alice');

    // Simulate the CAS loss: entry sees status 'committed', but the atomic
    // transition reports another caller already flipped it to 'executed'.
    const store = await import('../lib/proposal-store');
    vi.spyOn(store, 'executeProposalAtomic').mockResolvedValue({
      ok: false,
      reason: 'not_committed',
      actualStatus: 'executed',
    });

    const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', ticketBody(proposal.id)));
    const body = await res.json();
    expect(res.status).toBe(409);
    expect(body.errors?.[0]?.code ?? body.error?.code ?? body.code).toBe('PROPOSAL_ALREADY_EXECUTED');
    expect(body.ticket).toBeUndefined();
  });
});
