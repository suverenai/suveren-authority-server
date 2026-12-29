/**
 * Team permissions, above-cap approval, read limits (direction: content/0.7/review.md "Group roles:
 * who may grant, who approves above the cap" and "A group can cap reads
 * and capability switches", hap-protocol #14).
 *
 * End-to-end route coverage for the rules not already exercised by
 * profile-config-store.test.ts (pure unit tests of checkCaps/
 * effectiveCapKind/enumExceedsCap/isGrantor/findOmittedHardCapField) or
 * the store-contract proposal suites (approvals N-of-M, proposer
 * exclusion, impossible-approver-set):
 *
 *   1. A grantor who is NOT an approver can sign a mandate.
 *   2. An approver who is NOT a grantor CANNOT sign one.
 *   3. A hard cap refuses signing above it (422 cap_exceeded).
 *   4. An omitted gatekeeper-enforced capped field refuses signing
 *      (422 cap_exceeded) rather than silently filling a value.
 *   5. An enum cap refuses signing a more permissive value (422
 *      cap_exceeded) — pinning the ACTUAL (permissive-first) `values`
 *      order every shipped profile uses, not review.md's literal text.
 *   6. An approval-kind cap promotes an 'automatic' request to signed
 *      'review_above_cap', reusing hap-core's existing above_cap_caps/
 *      above_cap_approvers fields.
 *   7. At ticket time, a CUMULATIVE team cap (not just per_transaction)
 *      now actually triggers APPROVAL_REQUIRED — the generalization via
 *      checkBound.
 *   8. The "impossible approver set" hard refusal does NOT engage for a
 *      pre-existing, owner-chosen review_above_cap outside any team
 *      config (content/0.7/vectors/required-refusals.json's "above-cap"
 *      row depends on this).
 */

import { describe, it, expect, beforeEach, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { POST as mandatePOST } from '../app/api/as/mandate/route';
import { POST as ticketPOST } from '../app/api/as/ticket/route';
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
import { computeBoundsHash, computeExecutionContextHash, computeProfileHash, type AgentProfile } from '@humanagencyp/hap-core';
import { buildVerifyingMandateBlob } from './helpers/mandate-blob';

import * as authModule from '../lib/auth';
import * as groupsModule from '../lib/groups-store';
import * as profilesModule from '../lib/profiles-store';
import * as pathDomainsModule from '../lib/path-domains-store';
import * as keysModule from '../lib/keys';
import * as usersModule from '../lib/users';
import * as approverConfirmationModule from '../lib/device-keys/approver-confirmation';
import * as receiptsModule from '../lib/receipts-store';
import * as limitsModule from '../lib/limits-store';

const GROUP_ID = 'grp-tr5';

// Mirrors email@0.8's shape closely enough for these rules: a
// cumulative_count cap (send_daily_max), a gatekeeper-enforced per_transaction
// field (read_max_age_days), and an enum capability switch whose `values`
// are ordered PERMISSIVE-first (the real, observed convention — see
// profile-config-store.ts's enumExceedsCap doc comment).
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
      send_amount_max: {
        type: 'number',
        required: false,
        boundType: { kind: 'per_transaction', of: 'send_amount' },
      },
      read_max_age_days: {
        type: 'number',
        required: false,
        enforcedBy: 'gatekeeper',
        boundType: { kind: 'per_transaction', of: 'read_age_days' },
      },
      read_access: {
        type: 'string',
        required: true,
        default: 'unlimited',
        boundType: { kind: 'enum', values: ['unlimited', 'none'] },
      },
    },
    keyOrder: ['profile', 'send_daily_max', 'send_amount_max', 'read_max_age_days', 'read_access'],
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
    createdBy: 'admin',
    createdAt: 0,
    inviteCode: 'inv',
    inviteExpiresAt: null,
    isPersonal: false,
    allowLazyEnable: false,
  });
  vi.spyOn(groupsModule, 'getGroupMember').mockResolvedValue({
    groupId: GROUP_ID,
    userId,
    domains: [userId],
    joinedAt: 0,
    status: 'active',
  });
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
  title: 'TR5 test',
};

describe('TR5/TR6 — team permissions, above-cap approval, read limits', () => {
  beforeEach(async () => {
    await resetStore();
    await resetAuthzStore();
    await resetProfileConfigStore();
    await resetReceiptsStore();
    vi.restoreAllMocks();
  });

  describe('mandate route — grantor vs approver', () => {
    it('a grantor who is NOT an approver can sign', async () => {
      await setProfileConfig(GROUP_ID, PROFILE_ID, { approvers: ['bob'], grantors: ['alice'] });
      mockTeamInfra('alice');
      const res = await mandatePOST(makeRequest('http://localhost/api/as/mandate', {
        ...BASE_MANDATE_BODY,
        bounds: { profile: PROFILE_ID, read_access: 'unlimited' },
      }));
      expect(res.status).toBe(201);
    });

    it('an approver who is NOT a grantor CANNOT sign (403 OWNER_NOT_APPROVER — wire code unchanged, see mandate/route.ts)', async () => {
      await setProfileConfig(GROUP_ID, PROFILE_ID, { approvers: ['alice'], grantors: ['bob'] });
      mockTeamInfra('alice');
      const res = await mandatePOST(makeRequest('http://localhost/api/as/mandate', {
        ...BASE_MANDATE_BODY,
        bounds: { profile: PROFILE_ID, read_access: 'unlimited' },
      }));
      expect(res.status).toBe(403);
      expect((await res.json()).errors[0].code).toBe('OWNER_NOT_APPROVER');
    });

    it('grantors: "all" admits any team member', async () => {
      await setProfileConfig(GROUP_ID, PROFILE_ID, { approvers: [], grantors: 'all' });
      mockTeamInfra('zoe');
      const res = await mandatePOST(makeRequest('http://localhost/api/as/mandate', {
        ...BASE_MANDATE_BODY,
        did: 'did:test:zoe',
        bounds: { profile: PROFILE_ID, read_access: 'unlimited' },
      }));
      expect(res.status).toBe(201);
    });
  });

  describe('mandate route — hard caps refuse signing', () => {
    it('a numeric hard cap refuses a request above it (422 cap_exceeded), signs nothing', async () => {
      await setProfileConfig(GROUP_ID, PROFILE_ID, {
        approvers: ['alice', 'bob'],
        caps: { send_daily_max: { value: 50, kind: 'hard' } },
      });
      mockTeamInfra('alice');
      const signSpy = vi.spyOn(keysModule, 'getPrivateKeyBytes');
      const res = await mandatePOST(makeRequest('http://localhost/api/as/mandate', {
        ...BASE_MANDATE_BODY,
        bounds: { profile: PROFILE_ID, send_daily_max: 75, read_access: 'unlimited' },
      }));
      expect(res.status).toBe(422);
      expect((await res.json()).errors[0].code).toBe('cap_exceeded');
      expect(signSpy).not.toHaveBeenCalled();
    });

    it('an omitted gatekeeper-enforced capped field refuses signing rather than filling a default', async () => {
      await setProfileConfig(GROUP_ID, PROFILE_ID, {
        approvers: ['alice', 'bob'],
        caps: { read_max_age_days: { value: 30, kind: 'approval' } }, // stored kind is irrelevant — always hard
      });
      mockTeamInfra('alice');
      const res = await mandatePOST(makeRequest('http://localhost/api/as/mandate', {
        ...BASE_MANDATE_BODY,
        bounds: { profile: PROFILE_ID, read_access: 'unlimited' }, // read_max_age_days omitted
      }));
      expect(res.status).toBe(422);
      const body = await res.json();
      expect(body.errors[0].code).toBe('cap_exceeded');
      expect(body.errors[0].field).toBe('read_max_age_days');
    });

    it('setting the omitted gatekeeper field at or below the cap signs normally', async () => {
      await setProfileConfig(GROUP_ID, PROFILE_ID, {
        approvers: ['alice', 'bob'],
        caps: { read_max_age_days: { value: 30, kind: 'approval' } },
      });
      mockTeamInfra('alice');
      const res = await mandatePOST(makeRequest('http://localhost/api/as/mandate', {
        ...BASE_MANDATE_BODY,
        bounds: { profile: PROFILE_ID, read_max_age_days: 30, read_access: 'unlimited' },
      }));
      expect(res.status).toBe(201);
    });

    it('an enum cap refuses a more permissive requested value — PINS the real (permissive-first) values order', async () => {
      // read_access values = ['unlimited', 'none'] in every shipped profile
      // checked (see enumExceedsCap's doc comment). Capped at 'none' (most
      // restrictive, listed LAST); requesting 'unlimited' (listed FIRST) is
      // the capability-switch violation this rule exists for.
      await setProfileConfig(GROUP_ID, PROFILE_ID, {
        approvers: ['alice', 'bob'],
        caps: { read_access: { value: 'none', kind: 'hard' } },
      });
      mockTeamInfra('alice');
      const res = await mandatePOST(makeRequest('http://localhost/api/as/mandate', {
        ...BASE_MANDATE_BODY,
        bounds: { profile: PROFILE_ID, read_access: 'unlimited' },
      }));
      expect(res.status).toBe(422);
      expect((await res.json()).errors[0].code).toBe('cap_exceeded');
    });

    it('an enum cap admits a value at or more restrictive than the cap', async () => {
      await setProfileConfig(GROUP_ID, PROFILE_ID, {
        approvers: ['alice', 'bob'],
        caps: { read_access: { value: 'unlimited', kind: 'hard' } }, // cap = least restrictive → nothing exceeds it
      });
      mockTeamInfra('alice');
      const res = await mandatePOST(makeRequest('http://localhost/api/as/mandate', {
        ...BASE_MANDATE_BODY,
        bounds: { profile: PROFILE_ID, read_access: 'none' },
      }));
      expect(res.status).toBe(201);
    });

    it('with no approvers, a numeric cap stored as "approval" is still enforced as hard', async () => {
      await setProfileConfig(GROUP_ID, PROFILE_ID, {
        approvers: [],
        grantors: ['alice'],
        caps: { send_daily_max: { value: 50, kind: 'approval' } },
      });
      mockTeamInfra('alice');
      const res = await mandatePOST(makeRequest('http://localhost/api/as/mandate', {
        ...BASE_MANDATE_BODY,
        bounds: { profile: PROFILE_ID, send_daily_max: 75, read_access: 'unlimited' },
      }));
      expect(res.status).toBe(422);
      expect((await res.json()).errors[0].code).toBe('cap_exceeded');
    });
  });

  describe('mandate route — approval-kind caps promote automatic → review_above_cap', () => {
    it('promotes and signs above_cap_caps/above_cap_approvers from the team config', async () => {
      await setProfileConfig(GROUP_ID, PROFILE_ID, {
        approvers: ['bob', 'carol'],
        grantors: ['alice'],
        caps: { send_daily_max: { value: 50, kind: 'approval' } },
      });
      mockTeamInfra('alice');
      const res = await mandatePOST(makeRequest('http://localhost/api/as/mandate', {
        ...BASE_MANDATE_BODY,
        bounds: { profile: PROFILE_ID, send_daily_max: 75, read_access: 'unlimited' },
      }));
      expect(res.status).toBe(201);
      const body = await res.json();
      expect(body.above_cap).toBe(true);
      expect(body.commitment_mode).toBe('review_above_cap');
    });

    // Security review A6-2: a v0.7 `review` mandate cannot carry the team's above-cap rule (hap-core: above-cap fields only under
    // review_above_cap), and the owner committing their own proposal cleared the cap alone. Above the team's approval cap it is refused.
    it('a v0.7 "review" request above an approval cap is refused (422 cap_exceeded), never signed without the team\'s rule', async () => {
      await setProfileConfig(GROUP_ID, PROFILE_ID, {
        approvers: ['bob', 'carol'],
        grantors: ['alice'],
        caps: { send_daily_max: { value: 50, kind: 'approval' } },
      });
      mockTeamInfra('alice');
      const res = await mandatePOST(makeRequest('http://localhost/api/as/mandate', {
        ...BASE_MANDATE_BODY,
        commitment_mode: 'review',
        bounds: { profile: PROFILE_ID, send_daily_max: 75, read_access: 'unlimited' },
      }));
      expect(res.status).toBe(422);
      const body = await res.json();
      expect(body.errors?.[0]?.code ?? body.error).toBe('cap_exceeded');
    });
  });

  // v0.8 (protocol.md, Commitment Modes rule 7): a cap on a cumulative bound is
  // a hard group cap, decided at signing. Before the fix an "approval" cap on
  // send_daily_max was kept as approval, the v0.8 signing step still refused
  // every mandate with a misleading GROUP_CAP_EXCEEDED, and nothing could sign.
  describe('mandate route — v0.8: a cap on a cumulative bound is hard', () => {
    const V08_BODY = {
      ...BASE_MANDATE_BODY,
      supported_versions: ['0.8', '0.7'],
      execution_context_hash: computeExecutionContextHash(PROFILE),
    };

    async function mockV08Approvers() {
      mockTeamInfra('alice');
      const mk = async (id: string) => ({ id, name: id, email: `${id}@t.com`, apiKeyHash: 'x', did: await usersModule.generateKeyBearingDid() });
      const users = [await mk('bob'), await mk('carol')];
      vi.spyOn(approverConfirmationModule, 'eligibleApproverIds').mockResolvedValue(['bob', 'carol']);
      vi.spyOn(usersModule, 'getUsersByIds').mockResolvedValue(users as never);
      vi.spyOn(usersModule, 'ensureKeyBearingDid').mockImplementation(async (u) => u);
    }

    it('a bound within the cap signs, and the cap is not turned into above-cap authority', async () => {
      await mockV08Approvers();
      await setProfileConfig(GROUP_ID, PROFILE_ID, {
        approvers: ['bob', 'carol'],
        grantors: ['alice'],
        caps: { send_daily_max: { value: 50, kind: 'approval' } }, // old stored entry: read as hard
      });
      const res = await mandatePOST(makeRequest('http://localhost/api/as/mandate', {
        ...V08_BODY,
        bounds: { profile: PROFILE_ID, send_daily_max: 40, read_access: 'unlimited' },
      }));
      expect(res.status).toBe(201);
      const body = await res.json();
      expect(body.above_cap).toBeFalsy();
      expect(body.commitment_mode).toBe('automatic');
    });

    it('a per_transaction approval cap still promotes automatic to review_above_cap', async () => {
      await mockV08Approvers();
      await setProfileConfig(GROUP_ID, PROFILE_ID, {
        approvers: ['bob', 'carol'],
        grantors: ['alice'],
        caps: { send_amount_max: { value: 50, kind: 'approval' } },
      });
      const res = await mandatePOST(makeRequest('http://localhost/api/as/mandate', {
        ...V08_BODY,
        bounds: { profile: PROFILE_ID, send_amount_max: 75, read_access: 'unlimited' },
      }));
      expect(res.status).toBe(201);
      const body = await res.json();
      expect(body.above_cap).toBe(true);
      expect(body.commitment_mode).toBe('review_above_cap');
    });

    it('a bound above the cap is refused as GROUP_CAP_EXCEEDED naming the field and the cap', async () => {
      await mockV08Approvers();
      await setProfileConfig(GROUP_ID, PROFILE_ID, {
        approvers: ['bob', 'carol'],
        grantors: ['alice'],
        caps: { send_daily_max: { value: 50, kind: 'approval' } },
      });
      const res = await mandatePOST(makeRequest('http://localhost/api/as/mandate', {
        ...V08_BODY,
        bounds: { profile: PROFILE_ID, send_daily_max: 75, read_access: 'unlimited' },
      }));
      expect(res.status).toBe(422);
      const err = (await res.json()).errors[0];
      expect(err.code).toBe('GROUP_CAP_EXCEEDED');
      expect(err.message).toContain('send_daily_max');
      expect(err.message).toContain('50');
    });
  });

  describe('ticket route — above-cap ceiling generalized to cumulative bounds', () => {
    const AUTHZ_ID = 'authz_00000000-0000-4000-8000-00000000f00d';

    async function seedReviewAboveCap(opts: {
      aboveCapCaps: Record<string, number>;
      aboveCapApprovers: string[];
      dailyCount: number;
      createdBy?: string;
    }) {
      const now = Math.floor(Date.now() / 1000);
      const bounds = { profile: PROFILE_ID, send_daily_max: 1000, read_access: 'unlimited' }; // the mandate's OWN (inflated) bound
      const boundsHash = computeBoundsHash(bounds, PROFILE);

      await createAuthorization({
        authorizationId: AUTHZ_ID,
        boundsHash,
        contextHash: 'sha256:ctx',
        gateContentHashes: { intent: 'sha256:intent' },
        profileId: PROFILE_ID,
        bounds,
        requiredDomains: ['alice'],
        deferredCommitmentDomains: [],
        createdAt: now,
        createdBy: opts.createdBy ?? 'alice',
        groupId: GROUP_ID,
        commitmentMode: 'review', // cached mapping for review_above_cap (see mandate route)
        version: 1,
      });
      await addAttestedDomain(AUTHZ_ID, 'alice');
      await publishAuthzAttestation({
        authorizationId: AUTHZ_ID,
        domain: 'alice',
        blob: await buildVerifyingMandateBlob(PROFILE, boundsHash, 'sha256:ctx', now + 3600, {
          commitmentMode: 'review_above_cap',
          aboveCapCaps: opts.aboveCapCaps,
          aboveCapApprovers: opts.aboveCapApprovers,
        }),
        expiresAt: now + 3600,
        publishedAt: now,
      });

      vi.spyOn(profilesModule, 'resolveProfile').mockResolvedValue(PROFILE);
      vi.spyOn(limitsModule, 'getProfileLimits').mockResolvedValue(null);
      vi.spyOn(receiptsModule, 'getWindowedConsumption').mockResolvedValue({
        daily: { count: opts.dailyCount, sums: {} },
        weekly: { count: 0, sums: {} },
        monthly: { count: 0, sums: {} },
      });
      vi.spyOn(receiptsModule, 'storeReceipt').mockResolvedValue(undefined);
      vi.spyOn(receiptsModule, 'createReceiptId').mockReturnValue('receipt-test-id');
    }

    const BASE_TICKET_BODY = {
      authorizationId: AUTHZ_ID,
      profileId: PROFILE_ID,
      action: 'gmail__send_message',
      actionType: 'send',
      executionContext: { action_type: 'send' },
      idempotencyKey: 'test-idem-key',
    };

    it('a cumulative_count team cap (e.g. "emails per day") now triggers APPROVAL_REQUIRED at ticket time', async () => {
      mockAuth('alice');
      await setProfileConfig(GROUP_ID, PROFILE_ID, { approvers: ['bob', 'carol'], approvals: 1 });
      await seedReviewAboveCap({
        aboveCapCaps: { send_daily_max: 50 },
        aboveCapApprovers: ['bob', 'carol'],
        dailyCount: 50, // next send would be #51, exceeding the cap of 50
      });

      const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', BASE_TICKET_BODY));
      expect(res.status).toBe(409);
      const body = await res.json();
      expect(body.errors[0].code).toBe('APPROVAL_REQUIRED');
      expect(body.errors[0].approvers).toEqual(['bob', 'carol']);
    });

    it('stays within the cumulative cap → 201, no approval needed', async () => {
      mockAuth('alice');
      await setProfileConfig(GROUP_ID, PROFILE_ID, { approvers: ['bob', 'carol'], approvals: 1 });
      await seedReviewAboveCap({
        aboveCapCaps: { send_daily_max: 50 },
        aboveCapApprovers: ['bob', 'carol'],
        dailyCount: 10,
      });

      const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', BASE_TICKET_BODY));
      expect(res.status).toBe(201);
    });

    it('TR5: an impossible approver set (only the proposer is listed) refuses the ticket hard — no dead proposal', async () => {
      mockAuth('alice');
      await setProfileConfig(GROUP_ID, PROFILE_ID, { approvers: ['alice'], approvals: 1 });
      await seedReviewAboveCap({
        aboveCapCaps: { send_daily_max: 50 },
        aboveCapApprovers: ['alice'], // alice is also the proposer (createdBy, default)
        dailyCount: 50,
      });

      const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', BASE_TICKET_BODY));
      expect(res.status).toBe(403);
      expect((await res.json()).errors[0].code).toBe('APPROVAL_IMPOSSIBLE');
    });

    it('the pre-existing OWNER-CHOSEN review_above_cap (no team config at all) is NOT subject to the impossible-set rule', async () => {
      mockAuth('alice');
      // Deliberately no setProfileConfig call — this group/profile has no
      // team governance at all, matching content/0.7/vectors/
      // required-refusals.json's "above-cap" row (owner names themself as
      // their own sole above_cap_approvers entry).
      await seedReviewAboveCap({
        aboveCapCaps: { send_daily_max: 50 },
        aboveCapApprovers: ['alice'],
        dailyCount: 50,
      });

      const res = await ticketPOST(makeRequest('http://localhost/api/as/ticket', BASE_TICKET_BODY));
      expect(res.status).toBe(409);
      expect((await res.json()).errors[0].code).toBe('APPROVAL_REQUIRED');
    });
  });
});
