/**
 * Security fix (2026-10-15, production regression since #86/b4be240 —
 * found by a real-gateway e2e, hap-e2e's team-roles-caps.spec.ts).
 *
 * Two bugs, both in how a TEAM-promoted `review_above_cap` mandate (TR5/TR6,
 * team-roles-caps.test.ts) interacted with the pre-existing domain-review
 * proposal mechanism:
 *
 *   1. mandate/route.ts unconditionally set `deferredCommitmentDomains` for
 *      BOTH `review` and `review_above_cap` — so a team cap that promoted an
 *      'automatic' mandate to `review_above_cap` ALSO deferred every single
 *      call to a domain-commit proposal the mandate owner could commit to
 *      HIMSELF, instead of the automatic-ticket-per-call path protocol.md's
 *      Review-Above-Cap Mode (Normative Rule 6) requires.
 *   2. ticket/route.ts's own above_cap_caps check was skipped whenever ANY
 *      matched, `committed` proposal existed (`!reviewProposal`) — which
 *      also matches a plain domain-review proposal (no `pendingApprovers`
 *      at all), self-committed by the owner. Combined with (1), the team's
 *      cap was never actually enforced through a real gateway.
 *
 * Both are fixed at the root (see the "SECURITY FIX" comments at each call
 * site) rather than patched around. This file pins three behaviours,
 * end-to-end against the real route handlers:
 *
 *   A. A within-cap automatic request, promoted to review_above_cap by a
 *      team cap, signs with NO deferred domain and gets a ticket directly —
 *      no proposal of any kind is ever created.
 *   B. A domain-review proposal the mandate OWNER commits to himself does
 *      NOT bypass the mandate's own above_cap_caps check — still
 *      APPROVAL_REQUIRED (the exact bypass this file is named for).
 *   C. A genuine above-cap proposal, approved by the required number of
 *      DISTINCT approvers other than the proposer, DOES bypass the check —
 *      issues a ticket (the legitimate path must keep working).
 *
 * Same mocking convention as team-roles-caps.test.ts (auth/groups/profiles/
 * path-domains/keys mocked; proposal-store, authz-store, receipts-store
 * real/Postgres) — this file is a sibling of that one, not a replacement.
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { POST as mandatePOST } from '../app/api/as/mandate/route';
import { POST as ticketPOST } from '../app/api/as/ticket/route';
import { POST as proposalsPOST } from '../app/api/proposals/route';
import { POST as resolvePOST } from '../app/api/proposals/[id]/resolve/route';
import { POST as approvePOST } from '../app/api/proposals/[id]/approve/route';
import { resetStore } from '../lib/store';
import { setProfileConfig, resetProfileConfigStore } from '../lib/profile-config-store';
import {
  mintAuthorizationId,
  resetAuthzStore,
  createAuthorization,
  addAttestedDomain,
  publishAuthzAttestation,
} from '../lib/authz-store';
import { resetReceiptsStore } from '../lib/receipts-store';
import { computeBoundsHash, computeProfileHash, type AgentProfile } from '@humanagencyp/hap-core';
import { buildVerifyingMandateBlob } from './helpers/mandate-blob';
import { sql } from 'kysely';
import { getDb } from '../lib/db';

import * as authModule from '../lib/auth';
import * as groupsModule from '../lib/groups-store';
import * as profilesModule from '../lib/profiles-store';
import * as pathDomainsModule from '../lib/path-domains-store';

const GROUP_ID = 'grp-cap-bypass';

// Same shape team-roles-caps.test.ts uses: a cumulative_count cap
// (send_daily_max) that is "approval"-kind, so exceeding it promotes an
// automatic mandate to review_above_cap instead of refusing outright.
const PROFILE_ID = 'email@0.8';
const PROFILE = {
  id: PROFILE_ID,
  version: '0.8',
  name: 'Email',
  description: 'Email authority',
  requiredGates: ['intent'],
  boundsSchema: {
    actionTypes: ['send'],
    fields: {
      profile: { type: 'string', required: true },
      send_daily_max: {
        type: 'number',
        required: false,
        boundType: { kind: 'cumulative_count', window: 'daily' },
        appliesTo: ['send'],
      },
      read_access: {
        type: 'string',
        required: true,
        default: 'unlimited',
        boundType: { kind: 'enum', values: ['unlimited', 'none'] },
      },
    },
    keyOrder: ['profile', 'send_daily_max', 'read_access'],
  },
  scopeSchema: { fields: {}, keyOrder: [] },
  ttl: { default: 3600, max: 86400 },
} as unknown as AgentProfile;

function makeRequest(url: string, body?: unknown): NextRequest {
  if (url.includes('/api/as/mandate') && body && typeof body === 'object' && !('authorization_id' in (body as object))) {
    body = { authorization_id: mintAuthorizationId(), ...(body as object) };
  }
  return new NextRequest(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': 'test-api-key' },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
}

/** Switches which identity `requireAuth` resolves to — callable again
 *  mid-test to act as a different team member (e.g. an approver). */
function mockAuth(userId: string) {
  vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
    userId,
    user: { id: userId, name: userId, email: `${userId}@test.com`, apiKeyHash: 'x', did: `did:test:${userId}` },
    did: `did:test:${userId}`,
    authMode: 'apikey',
  });
}

function mockTeamInfra(userId: string) {
  mockAuth(userId);
  vi.spyOn(groupsModule, 'getGroup').mockResolvedValue({
    id: GROUP_ID,
    name: 'Team',
    createdBy: 'owner',
    createdAt: 0,
    inviteCode: 'inv',
    inviteExpiresAt: null,
    isPersonal: false,
    allowLazyEnable: false,
  });
  // Any team member may act as THEIR OWN domain/userId (the resolve route's
  // `domain === auth.userId` fallback) — keyed dynamically so this one spy
  // serves alice, bob and carol without re-mocking between identities.
  vi.spyOn(groupsModule, 'getGroupMember').mockImplementation(async (_groupId: string, uid: string) => ({
    groupId: GROUP_ID,
    userId: uid,
    domains: [uid],
    joinedAt: 0,
    status: 'active',
  }));
  vi.spyOn(groupsModule, 'memberStatus').mockReturnValue('active');
  vi.spyOn(pathDomainsModule, 'getProfileDomains').mockResolvedValue(null);
  vi.spyOn(pathDomainsModule, 'getGroupPathDomains').mockResolvedValue({});
  vi.spyOn(pathDomainsModule, 'setGroupPathDomains').mockResolvedValue(undefined);
  vi.spyOn(profilesModule, 'resolveProfile').mockResolvedValue(PROFILE);
}

const BASE_MANDATE_BODY = {
  profile_id: PROFILE_ID,
  profile_hash: computeProfileHash(PROFILE),
  supported_versions: ['0.7'],
  group_id: GROUP_ID,
  domain: 'ignored-for-teams',
  scope_hash: 'sha256:ctx',
  did: 'did:test:alice',
  gate_content_hashes: { intent: 'sha256:intent' },
  execution_context_hash: 'sha256:ec',
  ttl: 3600,
  commitment_mode: 'automatic',
  title: 'cap-bypass test',
};

/** Seeds a review_above_cap authorization directly — same convention as
 *  team-roles-caps.test.ts's own seedReviewAboveCap, parameterized by
 *  authorizationId so each test in this file gets a fresh one. */
async function seedReviewAboveCap(authorizationId: string, opts: {
  aboveCapCaps: Record<string, number>;
  aboveCapApprovers: string[];
  createdBy?: string;
  deferred?: string[];
}) {
  const now = Math.floor(Date.now() / 1000);
  const bounds = { profile: PROFILE_ID, send_daily_max: 1000, read_access: 'unlimited' }; // the mandate's OWN (inflated) bound
  const boundsHash = computeBoundsHash(bounds, PROFILE);

  await createAuthorization({
    authorizationId,
    boundsHash,
    contextHash: 'sha256:ctx',
    gateContentHashes: { intent: 'sha256:intent' },
    profileId: PROFILE_ID,
    bounds,
    requiredDomains: ['alice'],
    deferredCommitmentDomains: opts.deferred ?? [],
    createdAt: now,
    createdBy: opts.createdBy ?? 'alice',
    groupId: GROUP_ID,
    commitmentMode: 'review', // cached mapping for review_above_cap (see mandate route)
    version: 1,
  });
  await addAttestedDomain(authorizationId, 'alice');
  await publishAuthzAttestation({
    authorizationId,
    domain: 'alice',
    blob: await buildVerifyingMandateBlob(PROFILE, boundsHash, 'sha256:ctx', now + 3600, {
      commitmentMode: 'review_above_cap',
      aboveCapCaps: opts.aboveCapCaps,
      aboveCapApprovers: opts.aboveCapApprovers,
    }),
    expiresAt: now + 3600,
    publishedAt: now,
  });
}

const BASE_TICKET_BODY = {
  profileId: PROFILE_ID,
  action: 'gmail__send_message',
  actionType: 'send',
  executionContext: { action_type: 'send' },
};

describe('review_above_cap domain-commit bypass — regression fix', () => {
  beforeEach(async () => {
    await resetStore();
    await resetAuthzStore();
    await resetProfileConfigStore();
    await resetReceiptsStore();
    vi.restoreAllMocks();
  });

  it('A. within-cap automatic→review_above_cap: signs with NO deferred domain, tickets directly (bug #1 regression)', async () => {
    await setProfileConfig(GROUP_ID, PROFILE_ID, {
      approvers: ['bob', 'carol'],
      grantors: ['alice'],
      caps: { send_daily_max: { value: 50, kind: 'approval' } },
    });
    mockTeamInfra('alice');

    const mandateRes = await mandatePOST(makeRequest('http://localhost/api/as/mandate', {
      ...BASE_MANDATE_BODY,
      bounds: { profile: PROFILE_ID, send_daily_max: 75, read_access: 'unlimited' },
    }));
    expect(mandateRes.status).toBe(201);
    const mandateBody = await mandateRes.json();
    expect(mandateBody.above_cap).toBe(true);
    expect(mandateBody.commitment_mode).toBe('review_above_cap');
    // Bug #1: review_above_cap must NEVER defer commitment to a domain-review
    // proposal — only an actual cap EXCEEDANCE (APPROVAL_REQUIRED) creates one.
    expect(mandateBody.deferred_commitment_domains).toEqual([]);

    // Within the cap (0/50 consumed so far): the ticket route issues a
    // ticket DIRECTLY — no proposal of any kind is created or needed.
    const ticketRes = await ticketPOST(makeRequest('http://localhost/api/as/ticket', {
      authorizationId: mandateBody.authorization_id,
      ...BASE_TICKET_BODY,
      idempotencyKey: 'idem-within-cap',
    }));
    expect(ticketRes.status).toBe(201);
  });

  it('B. a domain-review proposal the mandate owner commits to HIMSELF does NOT bypass the above-cap check — still APPROVAL_REQUIRED', async () => {
    mockTeamInfra('alice');
    await setProfileConfig(GROUP_ID, PROFILE_ID, { approvers: ['bob', 'carol'], approvals: 1 });
    const authorizationId = mintAuthorizationId();
    // aboveCapCaps: 0 — the very first send already exceeds it, so no
    // windowed-consumption setup is needed to prove the bypass.
    await seedReviewAboveCap(authorizationId, {
      aboveCapCaps: { send_daily_max: 0 },
      aboveCapApprovers: ['alice', 'bob', 'carol'],
      createdBy: 'alice',
      // A record that still carries a deferred domain (written before the mandate route stopped deferring one for
      // review_above_cap). C1: the proposal's domains are the record's, never the caller's.
      deferred: ['alice'],
    });
    await sql`insert into authorization_deferred_domains (authorization_id, domain) values (${authorizationId}, 'alice') on conflict do nothing`.execute(getDb());

    const proposalRes = await proposalsPOST(makeRequest('http://localhost/api/proposals', {
      authorization_id: authorizationId,
      profile_id: PROFILE_ID,
      pending_domains: ['alice'],
      tool: BASE_TICKET_BODY.action,
      tool_args: {},
      execution_context: BASE_TICKET_BODY.executionContext,
    }));
    expect(proposalRes.status).toBe(201);
    const { proposal } = await proposalRes.json();

    const resolveRes = await resolvePOST(
      makeRequest(`http://localhost/api/proposals/${proposal.id}/resolve`, { action: 'commit', domain: 'alice' }),
      { params: Promise.resolve({ id: proposal.id }) },
    );
    expect(resolveRes.status).toBe(200);
    // The proposal names approvers too, so the owner's commit alone leaves it pending (Group roles, rule 7; before that fix it
    // read 'committed' here and only the ticket's cap check stood between it and a ticket).
    expect((await resolveRes.json()).status).toBe('pending');

    // Replay with the domain-committed proposalId, as a real gateway would
    // once its own (now-fixed) proposal submission path never produces this
    // shape for review_above_cap — but a stale/legacy/malicious caller might.
    const ticketRes = await ticketPOST(makeRequest('http://localhost/api/as/ticket', {
      authorizationId,
      ...BASE_TICKET_BODY,
      proposalId: proposal.id,
      toolArgs: {},
    }));
    // Still no ticket: it is not approved (the approvers have not decided).
    expect(ticketRes.status).toBe(403);
    const body = await ticketRes.json();
    expect(body.errors[0].code).toBe('PROPOSAL_NOT_APPROVED');
  });

  it('C. a genuine above-cap proposal, approved by the required DISTINCT non-proposer approvers, DOES bypass the check — issues a ticket', async () => {
    mockAuth('alice');
    await setProfileConfig(GROUP_ID, PROFILE_ID, { approvers: ['bob', 'carol'], approvals: 2 });
    const authorizationId = mintAuthorizationId();
    await seedReviewAboveCap(authorizationId, {
      aboveCapCaps: { send_daily_max: 0 },
      aboveCapApprovers: ['alice', 'bob', 'carol'],
      createdBy: 'alice',
    });

    mockTeamInfra('alice');
    const proposalRes = await proposalsPOST(makeRequest('http://localhost/api/proposals', {
      authorization_id: authorizationId,
      profile_id: PROFILE_ID,
      pending_domains: [],
      pending_approvers: ['alice', 'bob', 'carol'], // creator included, per the real gateway's own convention
      tool: BASE_TICKET_BODY.action,
      tool_args: {},
      execution_context: BASE_TICKET_BODY.executionContext,
    }));
    expect(proposalRes.status).toBe(201);
    const { proposal } = await proposalRes.json();
    expect(proposal.pendingApprovers).toEqual(['alice', 'bob', 'carol']);

    // First approval (bob) — only 1 of the required 2 distinct approvers;
    // must stay 'pending'.
    mockAuth('bob');
    const bobApprove = await approvePOST(
      makeRequest(`http://localhost/api/proposals/${proposal.id}/approve`, {}),
      { params: Promise.resolve({ id: proposal.id }) },
    );
    expect(bobApprove.status).toBe(200);
    expect((await bobApprove.json()).status).toBe('pending');

    // Second approval (carol) — reaches the required 2 distinct approvers
    // (neither is the proposer, alice) → flips to 'committed'.
    mockAuth('carol');
    const carolApprove = await approvePOST(
      makeRequest(`http://localhost/api/proposals/${proposal.id}/approve`, {}),
      { params: Promise.resolve({ id: proposal.id }) },
    );
    expect(carolApprove.status).toBe(200);
    expect((await carolApprove.json()).status).toBe('committed');

    // Replay as alice (the mandate owner) with the now-approved proposalId
    // — the above_cap_caps check is correctly bypassed (already cleared by
    // human approval) and the ticket issues.
    mockAuth('alice');
    const ticketRes = await ticketPOST(makeRequest('http://localhost/api/as/ticket', {
      authorizationId,
      ...BASE_TICKET_BODY,
      proposalId: proposal.id,
      toolArgs: {},
    }));
    expect(ticketRes.status).toBe(201);
  });

  it("C2. alice (the proposer) cannot approve her own above-cap proposal — APPROVER_IS_PROPOSER", async () => {
    mockAuth('alice');
    await setProfileConfig(GROUP_ID, PROFILE_ID, { approvers: ['bob', 'carol'], approvals: 1 });
    const authorizationId = mintAuthorizationId();
    await seedReviewAboveCap(authorizationId, {
      aboveCapCaps: { send_daily_max: 0 },
      aboveCapApprovers: ['alice', 'bob', 'carol'],
      createdBy: 'alice',
    });

    mockTeamInfra('alice');
    const proposalRes = await proposalsPOST(makeRequest('http://localhost/api/proposals', {
      authorization_id: authorizationId,
      profile_id: PROFILE_ID,
      pending_domains: [],
      pending_approvers: ['alice', 'bob', 'carol'],
      tool: BASE_TICKET_BODY.action,
      tool_args: {},
      execution_context: BASE_TICKET_BODY.executionContext,
    }));
    const { proposal } = await proposalRes.json();

    mockAuth('alice');
    const selfApprove = await approvePOST(
      makeRequest(`http://localhost/api/proposals/${proposal.id}/approve`, {}),
      { params: Promise.resolve({ id: proposal.id }) },
    );
    expect(selfApprove.status).toBe(403);
    expect((await selfApprove.json()).errors[0].code).toBe('APPROVER_IS_PROPOSER');
  });
});
