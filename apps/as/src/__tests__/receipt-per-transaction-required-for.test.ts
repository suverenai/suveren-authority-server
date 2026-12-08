/**
 * Per-transaction bound requiredFor (v0.8+).
 *
 * A per_transaction bound was skipped whenever executionContext lacked its
 * `of` field: a 5,000 cap refused a declared 6,000 but admitted a call that
 * declared no amount at all. `requiredFor` makes that absence (or a
 * non-numeric value) a refusal for the listed action types, named in
 * content/0.7/review.md → "Per-transaction bounds must be able to require
 * their value" and suveren-as/docs/work-plan.md → "Missing value passes a
 * per-transaction bound".
 *
 * Mirrors the structure of receipt-action-type.test.ts (seed → ticketBody →
 * assert on the real route), not a reimplementation of checkBound.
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
  type AgentProfile,
} from '@humanagencyp/hap-core';
import { buildVerifyingMandateBlob } from './helpers/mandate-blob';

import * as authModule from '../lib/auth';
import * as profilesModule from '../lib/profiles-store';
import * as limitsModule from '../lib/limits-store';
import * as receiptsModule from '../lib/receipts-store';

const PROFILE_ID = 'charge@0.6';
const TOOL = 'erp__charge';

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

/**
 * A profile with ONE per_transaction bound (amount_max, of: amount).
 * `requiredFor` is injected per test — undefined reproduces a pre-v0.8
 * profile, [] / ['charge'] / etc. exercise the new behaviour.
 */
function makeProfile(requiredFor: string[] | undefined): AgentProfile {
  return {
    id: PROFILE_ID,
    version: '0.6',
    name: 'Charge',
    description: 'Charge profile',
    requiredGates: ['intent'],
    boundsSchema: {
      actionTypes: ['charge', 'refund'],
      fields: {
        amount_max: {
          type: 'number',
          boundType: { kind: 'per_transaction', of: 'amount', ...(requiredFor ? { requiredFor } : {}) },
        },
        // C0: a per-transaction bound alone governs no action type without requiredFor; this one counts every call.
        count_daily_max: { type: 'number', boundType: { kind: 'cumulative_count', window: 'daily' }, appliesTo: ['charge', 'refund'] },
      },
      keyOrder: ['amount_max', 'count_daily_max'],
    },
    scopeSchema: { fields: {}, keyOrder: [] },
    ttl: { default: 3600, max: 86400 },
  } as unknown as AgentProfile;
}

async function buildVerifyingBlob(profile: AgentProfile, boundsHash: string, scopeHash: string, expiresAt: number): Promise<string> {
  return buildVerifyingMandateBlob(profile, boundsHash, scopeHash, expiresAt);
}

let AUTHZ_ID: string;

/** Seed a real automatic-mode authz record with amount_max: 5000 and mock the stores around it. */
async function seed(profile: AgentProfile): Promise<void> {
  const now = Math.floor(Date.now() / 1000);
  const bounds = { amount_max: 5000 };
  const contextHash = 'sha256:ctx';
  const boundsHash = computeBoundsHash(bounds, profile);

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
  vi.spyOn(receiptsModule, 'storeReceipt');
}

function ticketBody(overrides: Record<string, unknown> = {}) {
  return {
    authorizationId: AUTHZ_ID,
    profileId: PROFILE_ID,
    action: TOOL,
    actionType: 'charge',
    executionContext: { action_type: 'charge' },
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

describe('POST /api/as/ticket — per_transaction requiredFor engaged (listed action type)', () => {
  it('REFUSES a charge that exposes no amount at all: 403 BOUND_EXCEEDED', async () => {
    await seed(makeProfile(['charge', 'refund']));
    const res = await ticketPOST(makeRequest(ticketBody({ executionContext: { action_type: 'charge' } })));
    expect(res.status).toBe(403);
    const json = await res.json();
    expect(json.approved).toBe(false);
    expect(json.errors[0].code).toBe('BOUND_EXCEEDED');
    expect(json.errors[0].field).toBe('amount');
    expect(json.errors[0].message).toMatch(/exposes no amount/i);
    expect(receiptsModule.storeReceipt).not.toHaveBeenCalled();
  });

  it('REFUSES a charge whose amount is not a number: 403 BOUND_EXCEEDED', async () => {
    await seed(makeProfile(['charge']));
    const res = await ticketPOST(
      makeRequest(ticketBody({ executionContext: { action_type: 'charge', amount: 'a lot of money' } })),
    );
    expect(res.status).toBe(403);
    const json = await res.json();
    expect(json.errors[0].code).toBe('BOUND_EXCEEDED');
    expect(json.errors[0].message).toMatch(/not a number/i);
  });

  it('REFUSES a charge whose amount is NaN', async () => {
    await seed(makeProfile(['charge']));
    const res = await ticketPOST(
      makeRequest(ticketBody({ executionContext: { action_type: 'charge', amount: NaN } })),
    );
    expect(res.status).toBe(403);
    const json = await res.json();
    expect(json.errors[0].code).toBe('BOUND_EXCEEDED');
  });

  it('REFUSES a charge whose amount is null — null is "missing", not zero', async () => {
    // JSON.stringify(NaN) === 'null', and Number(null) === 0: a value lost in
    // transit (an unmapped connector field, or a client that sent NaN) must
    // not silently read as "amount 0, within bound".
    await seed(makeProfile(['charge']));
    const res = await ticketPOST(
      makeRequest(ticketBody({ executionContext: { action_type: 'charge', amount: null } })),
    );
    expect(res.status).toBe(403);
    const json = await res.json();
    expect(json.errors[0].code).toBe('BOUND_EXCEEDED');
    expect(json.errors[0].message).toMatch(/exposes no amount/i);
  });

  it('approves a charge within the bound', async () => {
    await seed(makeProfile(['charge']));
    const res = await ticketPOST(
      makeRequest(ticketBody({ executionContext: { action_type: 'charge', amount: 4000 } })),
    );
    expect(res.status).toBe(201);
    const json = await res.json();
    expect(json.approved).toBe(true);
    expect(receiptsModule.storeReceipt).toHaveBeenCalledOnce();
  });

  it('still REFUSES a charge over the bound (control: ordinary enforcement unaffected)', async () => {
    await seed(makeProfile(['charge']));
    const res = await ticketPOST(
      makeRequest(ticketBody({ executionContext: { action_type: 'charge', amount: 6000 } })),
    );
    expect(res.status).toBe(403);
    const json = await res.json();
    expect(json.errors[0].code).toBe('BOUND_EXCEEDED');
  });
});

describe('POST /api/as/ticket — per_transaction requiredFor NOT engaged', () => {
  it('an unlisted action type with no value keeps passing (refund is not in requiredFor)', async () => {
    await seed(makeProfile(['charge']));
    const res = await ticketPOST(
      makeRequest(ticketBody({ actionType: 'refund', executionContext: { action_type: 'refund' } })),
    );
    expect(res.status).toBe(201);
    const json = await res.json();
    expect(json.approved).toBe(true);
  });

  it('a profile without requiredFor keeps its previous skip-on-absence behaviour', async () => {
    await seed(makeProfile(undefined));
    const res = await ticketPOST(makeRequest(ticketBody({ executionContext: { action_type: 'charge' } })));
    expect(res.status).toBe(201);
    const json = await res.json();
    expect(json.approved).toBe(true);
  });

  it('a profile without requiredFor still approves an in-bounds declared amount', async () => {
    await seed(makeProfile(undefined));
    const res = await ticketPOST(
      makeRequest(ticketBody({ executionContext: { action_type: 'charge', amount: 4000 } })),
    );
    expect(res.status).toBe(201);
    const json = await res.json();
    expect(json.approved).toBe(true);
  });
});
