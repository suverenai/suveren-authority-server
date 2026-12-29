/**
 * P8.1 — Receipt-time per-action cap enforcement.
 *
 * Three branches under test:
 *   1. Above-cap authority + profileConfig has approvers → 409 approval_required
 *   2. Above-cap authority + NO approvers → legacy hard-rejection (403 LIMIT_EXCEEDED)
 *   3. Within-cap authority → 201 receipt issued normally
 *
 * Also covers the attest-time behavior:
 *   4. Above-cap with approvers → 201, creator's chosen commitment_mode preserved as-is
 *   5. Above-cap without approvers → 403 PROFILE_NOT_ENABLED_FOR_GROUP
 *      (AS-3: a team profile with no approvers is not grantable at all, so the
 *      old 422 hard-ceiling refusal is superseded by an earlier one)
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { POST as ticketPOST } from '../app/api/as/ticket/route';
import { POST as mandatePOST } from '../app/api/as/mandate/route';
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
  computeBoundsHash,
  computeProfileHash,
  type AgentProfile,
} from '@humanagencyp/hap-core';
import { buildVerifyingMandateBlob } from './helpers/mandate-blob';

// ─── Module mocks ──────────────────────────────────────────────────────────────

import * as authModule from '../lib/auth';
import * as keysModule from '../lib/keys';
import * as groupsModule from '../lib/groups-store';
import * as pathDomainsModule from '../lib/path-domains-store';
import * as profilesModule from '../lib/profiles-store';
import * as profileConfigModule from '../lib/profile-config-store';
import * as receiptsModule from '../lib/receipts-store';
import { resetReceiptsStore } from '../lib/receipts-store';
import * as limitsModule from '../lib/limits-store';

function makeRequest(url: string, method: string, body?: unknown, apiKey = 'test-api-key'): NextRequest {
  // Fresh per-ceremony id per mandate call unless the test supplies its own
  // (mirrors real gateway behavior — one id per wizard run).
  if (url.includes('/api/as/mandate') && body && typeof body === 'object' && !('authorization_id' in (body as object))) {
    body = { authorization_id: mintAuthorizationId(), ...(body as object) };
  }
  return new NextRequest(url, {
    method,
    headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
}

function mockAuth(userId = 'alice') {
  vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
    userId,
    user: { id: userId, name: userId, email: `${userId}@test.com`, apiKeyHash: 'x', did: `did:test:${userId}` },
    did: `did:test:${userId}`,
    authMode: 'apikey',
  });
}

const AUTHZ_ID = 'authz_00000000-0000-4000-8000-0000000000aa';

/**
 * Build a real, signature-verifying mandate blob (not a sentinel) so
 * loadVerifiedMandate's signature check actually runs. Signed with this
 * process's own real key via buildVerifyingMandateBlob -- the ticket route
 * verifies against the same key, so no mock is involved.
 */
async function buildVerifyingBlob(opts: {
  profile: AgentProfile;
  boundsHash: string;
  contextHash: string;
  commitmentMode: 'automatic' | 'review';
  expiresAt: number;
}): Promise<string> {
  return buildVerifyingMandateBlob(opts.profile, opts.boundsHash, opts.contextHash, opts.expiresAt, {
    commitmentMode: opts.commitmentMode,
  });
}

/**
 * Seed the REAL authz store with the record + live attestation the receipt
 * route reads, and mock the remaining SP infrastructure.
 */
async function mockReceiptInfra(opts: {
  aboveCap?: boolean;
  groupId?: string;
  bounds?: Record<string, number>;
  profileId?: string;
  cumState?: Partial<import('../lib/receipts-store').CumulativeState>;
}) {
  const groupId = opts.groupId ?? 'grp-team';
  const profileId = opts.profileId ?? 'publish@0.4';
  const bounds = opts.bounds ?? { post_daily_max: 5 };
  const now = Math.floor(Date.now() / 1000);
  const contextHash = 'sha256:ctx';

  // Minimal publish profile with a cumulative_count bound
  const profile = {
    id: profileId,
    version: '0.4',
    name: 'Publish',
    description: 'Publishing profile',
    requiredGates: ['intent'],
    boundsSchema: {
      actionTypes: ['post'],
      fields: {
        post_daily_max: {
          type: 'number',
          boundType: { kind: 'cumulative_count', window: 'daily' },
          appliesTo: ['post'],
        },
      },
      keyOrder: ['post_daily_max'],
    },
    scopeSchema: { fields: {}, keyOrder: [] },
    ttl: { default: 3600, max: 86400 },
  } as unknown as AgentProfile;

  // The real bounds_hash — H1 binding in the receipt route recomputes this
  // from (record.bounds, profile) and rejects a mismatch, so a placeholder
  // string no longer clears it now that a real attestation blob is verified.
  const boundsHash = computeBoundsHash(bounds, profile);

  await createAuthorization({
    authorizationId: AUTHZ_ID,
    boundsHash,
    contextHash,
    gateContentHashes: { intent: 'sha256:intent' },
    profileId,
    bounds,
    requiredDomains: ['alice'],
    deferredCommitmentDomains: [],
    createdAt: now,
    createdBy: 'alice',
    groupId,
    commitmentMode: 'automatic',
    aboveCap: opts.aboveCap ?? false,
    version: 1,
  });
  await addAttestedDomain(AUTHZ_ID, 'alice');
  await publishAuthzAttestation({
    authorizationId: AUTHZ_ID,
    domain: 'alice',
    blob: await buildVerifyingBlob({
      profile,
      boundsHash,
      contextHash,
      commitmentMode: 'automatic',
      expiresAt: now + 3600,
    }),
    expiresAt: now + 3600,
    publishedAt: now,
  });

  vi.spyOn(profilesModule, 'resolveProfile').mockResolvedValue(profile);

  vi.spyOn(limitsModule, 'getProfileLimits').mockResolvedValue(null);

  // M4: enforcement reads windowed consumption computed from receipt history
  // (rolling daily/weekly + calendar monthly), not a reset-counter.
  vi.spyOn(receiptsModule, 'getWindowedConsumption').mockResolvedValue({
    daily: {
      count: opts.cumState?.daily_count ?? 0,
      sums: { amount: opts.cumState?.daily_amount ?? 0 },
    },
    weekly: { count: 0, sums: {} },
    monthly: {
      count: opts.cumState?.monthly_count ?? 0,
      sums: { amount: opts.cumState?.monthly_amount ?? 0 },
    },
  });

  vi.spyOn(receiptsModule, 'storeReceipt').mockResolvedValue(undefined);
  vi.spyOn(receiptsModule, 'createReceiptId').mockReturnValue('receipt-test-id');
  // Tickets sign via hap-core's real signTicket now -- no signPayload mock.

  return { authorizationId: AUTHZ_ID, groupId, profileId, boundsHash };
}

const BASE_TICKET_BODY = {
  authorizationId: AUTHZ_ID,
  profileId: 'publish@0.4',
  action: 'linkedin__create_post',
  actionType: 'post',
  executionContext: { action_type: 'post' },
  // Automatic-mode synchronous tickets now REQUIRE an idempotencyKey.
  idempotencyKey: 'test-idem-key',
};

// ─── Ticket-time per-action cap enforcement ──────────────────────────────────

describe('POST /api/as/ticket — P8.1 per-action cap enforcement', () => {
  beforeEach(async () => {
    await resetStore();
    await resetAuthzStore();
    await resetProfileConfigStore();
    await resetReceiptsStore();
    vi.restoreAllMocks();
  });

  // Security review A3-7: the mandate's OWN bound (post_daily_max 8) is exhausted. No approval can lift it (an approved request was
  // refused again with the same 409), so it answers the bound's own refusal; APPROVAL_REQUIRED is for the team's caps only.
  it('answers the bound\'s own refusal (403 CUMULATIVE_LIMIT_EXCEEDED) when the mandate\'s own bound is exhausted, approvers or not', async () => {
    mockAuth('alice');
    await mockReceiptInfra({
      aboveCap: true,
      bounds: { post_daily_max: 8 },
      // daily_count = 8 → next action would be 9, exceeding post_daily_max: 8
      cumState: { daily_count: 8 },
    });

    vi.spyOn(profileConfigModule, 'getProfileConfig').mockResolvedValue({
      approvers: ['bob', 'carol'],
      caps: { post_daily_max: { value: 5, kind: 'approval' } },
    });

    const req = makeRequest('http://localhost/api/as/ticket', 'POST', BASE_TICKET_BODY);
    const res = await ticketPOST(req);

    expect(res.status).toBe(403);
    const body = await res.json();
    expect(body.approved).toBe(false);
    expect(body.errors[0].code).toBe('CUMULATIVE_LIMIT_EXCEEDED');
    expect(body.errors[0].field).toBe('post_daily_max');
    // Ticket must NOT have been stored
    expect(receiptsModule.storeReceipt).not.toHaveBeenCalled();
  });

  it('returns 403 CUMULATIVE_LIMIT_EXCEEDED (hard rejection) when above-cap authority has NO approvers', async () => {
    mockAuth('alice');
    await mockReceiptInfra({
      aboveCap: true,
      bounds: { post_daily_max: 8 },
      cumState: { daily_count: 8 },
    });

    // No approvers → hard ceiling at ticket time
    vi.spyOn(profileConfigModule, 'getProfileConfig').mockResolvedValue({
      approvers: [],
      caps: { post_daily_max: { value: 5, kind: 'approval' } },
    });

    const req = makeRequest('http://localhost/api/as/ticket', 'POST', BASE_TICKET_BODY);
    const res = await ticketPOST(req);

    expect(res.status).toBe(403);
    const body = await res.json();
    expect(body.approved).toBe(false);
    expect(body.errors[0].code).toBe('CUMULATIVE_LIMIT_EXCEEDED');
    expect(receiptsModule.storeReceipt).not.toHaveBeenCalled();
  });

  it('returns 201 ticket when within-cap authority executes normally', async () => {
    mockAuth('alice');
    await mockReceiptInfra({
      aboveCap: false,
      bounds: { post_daily_max: 8 },
      // 2 posts so far, within cap of 8
      cumState: { daily_count: 2 },
    });

    vi.spyOn(profileConfigModule, 'getProfileConfig').mockResolvedValue(null);

    const req = makeRequest('http://localhost/api/as/ticket', 'POST', BASE_TICKET_BODY);
    const res = await ticketPOST(req);

    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.approved).toBe(true);
    expect(body.ticket).toBeDefined();
    expect(receiptsModule.storeReceipt).toHaveBeenCalledOnce();
  });

  it('returns 409 only when bound is actually exceeded (within-cap action on above-cap authority succeeds)', async () => {
    mockAuth('alice');
    await mockReceiptInfra({
      aboveCap: true,
      bounds: { post_daily_max: 8 },
      // Only 2 posts so far; this action is post 3, still within the 8 bound
      cumState: { daily_count: 2 },
    });

    vi.spyOn(profileConfigModule, 'getProfileConfig').mockResolvedValue({
      approvers: ['bob'],
      caps: { post_daily_max: { value: 5, kind: 'approval' } },
    });

    const req = makeRequest('http://localhost/api/as/ticket', 'POST', BASE_TICKET_BODY);
    const res = await ticketPOST(req);

    // Even though the AUTHORITY is above-cap, this specific action is within
    // the authority's own bound (post_daily_max: 8, daily_count: 2) → ticket issued
    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.approved).toBe(true);
    expect(receiptsModule.storeReceipt).toHaveBeenCalledOnce();
  });
});

// ─── Mandate-time: commitment_mode preservation (P8.1 — verify no coercion) ──

const MANDATE_TEAM_PROFILE = {
  id: 'publish@0.4',
  version: '0.4',
  name: 'Publish',
  description: 'Publishing profile',
  requiredGates: ['intent'],
  boundsSchema: {
    actionTypes: ['post'],
    fields: {
      profile: { type: 'string', required: true },
      post_daily_max: { type: 'number', required: false, boundType: { kind: 'cumulative_count', window: 'daily' }, appliesTo: ['post'] },
    },
    keyOrder: ['profile', 'post_daily_max'],
  },
  scopeSchema: { fields: {}, keyOrder: [] },
  ttl: { default: 3600, max: 86400 },
} as unknown as AgentProfile;

describe('POST /api/as/mandate — P8.1 commitment_mode not coerced above cap', () => {
  beforeEach(async () => {
    await resetStore();
    await resetAuthzStore();
    await resetProfileConfigStore();
    await resetReceiptsStore();
    vi.restoreAllMocks();
  });

  const makeAttestRequest = (body: Record<string, unknown>) =>
    makeRequest('http://localhost/api/as/mandate', 'POST', body);

  const TEAM_BODY = {
    profile_id: 'publish@0.4',
    profile_hash: computeProfileHash(MANDATE_TEAM_PROFILE),
    supported_versions: ['0.7'],
    group_id: 'grp-team',
    bounds: { profile: 'publish@0.4', post_daily_max: 10 },
    // No bounds_hash: mandate computes it from `bounds` (AS-2).
    scope_hash: 'sha256:ctx',
    domain: 'alice',
    did: 'did:test:alice',
    gate_content_hashes: { intent: 'sha256:intent' },
    execution_context_hash: 'sha256:ec',
    ttl: 3600,
    commitment_mode: 'automatic',
    title: 'Test above-cap auth',
  };

  function setupAttestTeamMocks(userId = 'alice') {
    vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
      userId,
      user: { id: userId, name: userId, email: `${userId}@test.com`, apiKeyHash: 'x', did: `did:test:${userId}` },
      did: `did:test:${userId}`,
      authMode: 'apikey',
    });

    vi.spyOn(groupsModule, 'getGroup').mockResolvedValue({
      id: 'grp-team',
      name: 'Team',
      createdBy: userId,
      createdAt: 0,
      inviteCode: 'inv',
      inviteExpiresAt: null,
      isPersonal: false,
      allowLazyEnable: false,
    });
    vi.spyOn(groupsModule, 'getGroupMember').mockResolvedValue({
      groupId: 'grp-team',
      userId,
      domains: [userId],
      joinedAt: 0,
      status: 'active',
    });
    vi.spyOn(groupsModule, 'memberStatus').mockReturnValue('active');

    vi.spyOn(pathDomainsModule, 'getProfileDomains').mockResolvedValue(null);
    vi.spyOn(pathDomainsModule, 'getGroupPathDomains').mockResolvedValue({});
    vi.spyOn(pathDomainsModule, 'setGroupPathDomains').mockResolvedValue(undefined);

    vi.spyOn(profilesModule, 'resolveProfile').mockResolvedValue(MANDATE_TEAM_PROFILE);

    // Mandates sign via hap-core's real signMandate now -- no signPayload
    // mock; getPrivateKeyBytes is still part of lib/keys and still the
    // thing a real signing attempt calls, so it stands in for "was anything
    // signed" in the refusal test below.
  }

  /**
   * BEHAVIOUR CHANGE (team roles, content/0.7/review.md "Group roles…"). This
   * test used to assert commitment_mode stayed 'automatic' (the old
   * coercion was removed). Team roles are precisely a NEW, controlled promotion: an
   * 'automatic' request that exceeds an approval-kind team cap is now
   * signed as 'review_above_cap' (reusing hap-core's existing
   * above_cap_caps/above_cap_approvers fields — no hap-core change), so a
   * CALL that later exceeds the field at ticket time is routed to
   * approval instead of just being flagged aboveCap with nothing enforcing
   * it per-call.
   */
  it('promotes an automatic request to review_above_cap when it exceeds an approval-kind team cap', async () => {
    setupAttestTeamMocks();

    // alice must herself be a configured grantor to grant anything in a team
    // (AS-3); bob is the above-cap escalation approver.
    vi.spyOn(profileConfigModule, 'getProfileConfig').mockResolvedValue({
      approvers: ['alice', 'bob'],
      caps: { post_daily_max: { value: 5, kind: 'approval' } },
    });

    const req = makeAttestRequest({ ...TEAM_BODY, commitment_mode: 'automatic' });
    const res = await mandatePOST(req);
    expect(res.status).toBe(201);
    const body = await res.json();
    expect(body.above_cap).toBe(true);
    expect(body.commitment_mode).toBe('review_above_cap');
  });

  // Security review A6-2: a v0.7 review mandate above an approval-kind team cap is refused (it could not carry the rule).
  it('refuses a v0.7 review request above an approval-kind team cap (422 cap_exceeded)', async () => {
    setupAttestTeamMocks();

    vi.spyOn(profileConfigModule, 'getProfileConfig').mockResolvedValue({
      approvers: ['alice', 'bob'],
      caps: { post_daily_max: { value: 5, kind: 'approval' } },
    });

    const req = makeAttestRequest({ ...TEAM_BODY, commitment_mode: 'review' });
    const res = await mandatePOST(req);

    expect(res.status).toBe(422);
    const body = await res.json();
    expect(body.errors?.[0]?.code ?? body.error).toBe('cap_exceeded');
    // approved 2026-12-29 (text round item 32 B), verbatim
    expect(body.errors?.[0]?.message).toBe('Not issued: above 5, the team\'s approvers decide on "post_daily_max", and this mandate\'s version cannot carry that rule. Ask for "post_daily_max" of at most 5, or update the gateway.');
  });

  /**
   * BEHAVIOUR CHANGE (AS-3). This test asserted 422 cap_exceeded for the
   * "hard ceiling" configuration: caps set, approvers empty. A team profile
   * with an empty approver list is now not grantable AT ALL — nobody has been
   * named as able to hand out that authority — so the request is refused
   * earlier, with 403 PROFILE_NOT_ENABLED_FOR_GROUP, and the ceiling is
   * enforced a fortiori (nothing is signed, above cap or not).
   *
   * Consequence to know: 422 cap_exceeded is now only reachable if the config
   * gains/loses approvers between the gate's read and the cap check's read.
   */
  it('refuses above-cap authority with NO approvers — the profile is not grantable at all', async () => {
    setupAttestTeamMocks();
    const signSpy = vi.spyOn(keysModule, 'getPrivateKeyBytes');

    vi.spyOn(profileConfigModule, 'getProfileConfig').mockResolvedValue({
      approvers: [],
      caps: { post_daily_max: { value: 5, kind: 'approval' } },
    });

    const req = makeAttestRequest({ ...TEAM_BODY, commitment_mode: 'automatic' });
    const res = await mandatePOST(req);

    expect(res.status).toBe(403);
    const body = await res.json();
    expect(body.errors[0].code).toBe('PROFILE_NOT_ENABLED_FOR_GROUP');
    // Nothing above the cap was signed either way.
    expect(signSpy).not.toHaveBeenCalled();
  });
});
