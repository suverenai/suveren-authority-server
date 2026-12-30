/**
 * Review-mode proposal matching at receipt time.
 *
 * The security property: in `review` mode the human approves a *specific*
 * action. The receipt route therefore re-checks the request against the
 * stored proposal — tool, args and execution context — and refuses when they
 * differ (`PROPOSAL_MISMATCH`), or when the proposal belongs to a different
 * authorization (`PROPOSAL_MANDATE_MISMATCH`).
 *
 * the args check is now BY
 * FINGERPRINT (`CONTENT_MISMATCH`, never `PROPOSAL_MISMATCH`) — the AS
 * matches on `computeToolArgsContentHash(toolArgs)` rather than deep-equal,
 * since an encrypted proposal's `toolArgs` isn't readable here at all. This
 * test still sends plaintext `toolArgs` on the ticket request (the legacy
 * shape an older gateway still sends) and gets the same security property:
 * the "approve X, execute Y" attack is still refused, just under the new code
 * and with the differing content never echoed in the response.
 *
 * Without these checks an agent could have a benign action approved and then
 * execute a different one under the same approval: the receipt would be
 * genuine and the signature valid, while certifying something no human
 * agreed to. That is the "approve X, execute Y" attack, and it is exactly
 * what proposal matching exists to stop.
 *
 * The checks were implemented (route.ts → matchesProposal) but no test at any
 * layer exercised them. This file pins each branch, and pins that a matching
 * request still succeeds so the checks cannot be satisfied by refusing
 * everything.
 *
 * This complements proposal-approve-reject.test.ts (which covers the approval
 * lifecycle) and review-replay.test.ts (which covers what happens once a
 * proposal has already executed).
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
import { createProposal, getProposal, updateProposal, resetProposalStore, type Proposal } from '../lib/proposal-store';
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
const TOOL_ARGS = { content: 'the post the human approved' };
const EXEC_CTX = { action_type: 'post' };

const PROFILE = {
  id: PROFILE_ID,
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

async function buildVerifyingBlob(
  boundsHash: string,
  scopeHash: string,
  expiresAt: number,
): Promise<string> {
  return buildVerifyingMandateBlob(PROFILE, boundsHash, scopeHash, expiresAt, { commitmentMode: 'review' });
}

/** Seed a review-mode authorization with a COMMITTED (approved) proposal. */
async function seedCommittedProposal(authorizationId: string): Promise<Proposal> {
  const now = Math.floor(Date.now() / 1000);
  const bounds = { post_daily_max: 100 };
  const contextHash = 'sha256:ctx';
  const boundsHash = computeBoundsHash(bounds, PROFILE);

  await createAuthorization({
    authorizationId,
    boundsHash,
    contextHash,
    gateContentHashes: { intent: 'sha256:intent' },
    profileId: PROFILE_ID,
    bounds,
    requiredDomains: ['alice'],
    deferredCommitmentDomains: ['alice'],
    createdAt: now,
    createdBy: 'alice',
    groupId: 'grp-shared',
    commitmentMode: 'review',
    version: 1,
  });
  await addAttestedDomain(authorizationId, 'alice');
  await publishAuthzAttestation({
    authorizationId,
    domain: 'alice',
    blob: await buildVerifyingBlob(boundsHash, contextHash, now + 3600),
    expiresAt: now + 3600,
    publishedAt: now,
  });

  const proposal = await createProposal({
    authorizationId,
    profileId: PROFILE_ID,
    path: 'owner',
    pendingDomains: ['alice'],
    tool: TOOL,
    toolArgs: TOOL_ARGS,
    executionContext: EXEC_CTX,
    expiresAt: now + 3600,
    createdBy: 'alice',
  });
  // The approval flow itself is covered by proposal-approve-reject.test.ts;
  // this file starts from an already-approved proposal.
  // committed as the resolve route commits it: the pending domain's decision is on file (the ticket refuses a row without it).
  const committedBy = { alice: { userId: 'alice', at: now } };
  await updateProposal({ ...proposal, status: 'committed', committedBy });
  return { ...proposal, status: 'committed', committedBy };
}

function mockStores() {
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
  // NOTE: signing is deliberately real (no mock). The route verifies the
  // mandate blob's signature before reading commitment_mode, and these
  // tests seed blobs signed for real — stubbing the signer makes every blob
  // unverifiable and the route answers COMMITMENT_MODE_UNREADABLE long
  // before it reaches the proposal matching this file is about.
}

/** The receipt request that faithfully matches the approved proposal. */
function ticketBody(authorizationId: string, proposalId: string, overrides: Record<string, unknown> = {}) {
  return {
    authorizationId,
    profileId: PROFILE_ID,
    action: TOOL,
    actionType: 'post',
    executionContext: EXEC_CTX,
    toolArgs: TOOL_ARGS,
    proposalId,
    ...overrides,
  };
}

let AUTHZ_ID: string;

beforeEach(async () => {
  vi.restoreAllMocks();
  await resetStore();
  await resetAuthzStore();
  await resetProposalStore();
  mockAuth('alice');
  mockStores();
  AUTHZ_ID = mintAuthorizationId();
});

describe('POST /api/as/ticket — the approved proposal is what executes', () => {
  it('positive control: a request matching the proposal is issued a receipt', async () => {
    const proposal = await seedCommittedProposal(AUTHZ_ID);

    const res = await ticketPOST(makeRequest(ticketBody(AUTHZ_ID, proposal.id)));

    expect(res.status).toBe(201);
    const json = await res.json();
    expect(json.approved).toBe(true);
    expect(json.ticket?.id).toBeTruthy();
  });

  it('REFUSES a row that reads committed while the owner\'s domain never committed, and closes it (Group roles, rule 7)', async () => {
    const proposal = await seedCommittedProposal(AUTHZ_ID);
    // the state an approver's decision alone used to leave: committed, the owner's domain still open
    await updateProposal({ ...proposal, status: 'committed', committedBy: {} });
    const res = await ticketPOST(makeRequest(ticketBody(AUTHZ_ID, proposal.id)));
    expect(res.status).toBe(403);
    expect((await res.json()).errors[0].code).toBe('PROPOSAL_NOT_APPROVED');
    expect((await getProposal(proposal.id))?.status).toBe('refused');
  });

  it('REFUSES when the tool differs from the approved one (PROPOSAL_MISMATCH)', async () => {
    const proposal = await seedCommittedProposal(AUTHZ_ID);

    const res = await ticketPOST(makeRequest(
      ticketBody(AUTHZ_ID, proposal.id, { action: 'linkedin__delete_post' }),
    ));

    expect(res.status).not.toBe(201);
    const json = await res.json();
    expect(json.errors?.[0]?.code).toBe('PROPOSAL_MISMATCH');
    expect(json.ticket).toBeUndefined();
  });

  it('REFUSES when the tool ARGS differ — approve one post, publish another (PE1: CONTENT_MISMATCH, by fingerprint, content never echoed)', async () => {
    // The attack this check exists for: the human read and approved specific
    // content; the executed content is different.
    const proposal = await seedCommittedProposal(AUTHZ_ID);

    const res = await ticketPOST(makeRequest(
      ticketBody(AUTHZ_ID, proposal.id, { toolArgs: { content: 'something the human never saw' } }),
    ));

    expect(res.status).not.toBe(201);
    const json = await res.json();
    expect(json.errors?.[0]?.code).toBe('CONTENT_MISMATCH');
    expect(json.ticket).toBeUndefined();
    // Neither the rejected content nor the original approved content is
    // echoed back — only the fingerprint mismatch is reported.
    expect(JSON.stringify(json)).not.toContain('something the human never saw');
    expect(JSON.stringify(json)).not.toContain('the post the human approved');
  });

  it('REFUSES when the execution context differs from the approved one', async () => {
    const proposal = await seedCommittedProposal(AUTHZ_ID);

    const res = await ticketPOST(makeRequest(
      ticketBody(AUTHZ_ID, proposal.id, { executionContext: { action_type: 'post', extra: 'smuggled' } }),
    ));

    expect(res.status).not.toBe(201);
    const json = await res.json();
    expect(json.errors?.[0]?.code).toBe('PROPOSAL_MISMATCH');
  });

  it('REFUSES a proposal approved under a DIFFERENT authorization (PROPOSAL_MANDATE_MISMATCH)', async () => {
    // Approval is scoped to the authorization it was raised under; a proposal
    // cannot be redeemed against another grant's bounds.
    const proposal = await seedCommittedProposal(AUTHZ_ID);
    const otherAuthz = mintAuthorizationId();
    await seedCommittedProposal(otherAuthz);

    const res = await ticketPOST(makeRequest(ticketBody(otherAuthz, proposal.id)));

    expect(res.status).not.toBe(201);
    const json = await res.json();
    expect(json.errors?.[0]?.code).toBe('PROPOSAL_MANDATE_MISMATCH');
    expect(json.ticket).toBeUndefined();
  });

  it('a mismatched attempt consumes nothing: the honest request still succeeds afterwards', async () => {
    // A refusal must not burn the approval. The human approved an action; a
    // failed tampering attempt cannot be allowed to cost them that approval.
    const proposal = await seedCommittedProposal(AUTHZ_ID);

    const tampered = await ticketPOST(makeRequest(
      ticketBody(AUTHZ_ID, proposal.id, { toolArgs: { content: 'tampered' } }),
    ));
    expect(tampered.status).not.toBe(201);

    const honest = await ticketPOST(makeRequest(ticketBody(AUTHZ_ID, proposal.id)));
    expect(honest.status).toBe(201);
  });
});
