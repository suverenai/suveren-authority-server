/**
 * GET /api/tickets/export — subject export of evidence.
 *
 * The export exists so the subject becomes a *holder*: someone who can verify
 * their own history offline, without this server's cooperation. The tests
 * that matter:
 *  - the bundle is complete (all the user's receipts, grants, blobs, revocation)
 *  - the bundle is self-contained (signatures verify against the included key)
 *  - it is scoped to the authenticated subject (no one else's receipts)
 *  - unauthenticated → 401, nothing leaks
 */
import { describe, it, expect, beforeAll, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { GET } from '../app/api/tickets/export/route';
import { signPayload, verifyPayload, getPublicKeyHex } from '../lib/keys';
import { storeReceipt, type ExecutionReceipt } from '../lib/receipts-store';
import {
  mintAuthorizationId,
  createAuthorization,
  indexUserAuthorization,
  publishAuthzAttestation,
  revokeAuthorization,
  type AuthorizationRecord,
} from '../lib/authz-store';
import { createProposal, updateProposal, shownHashKey } from '../lib/proposal-store';
import * as authModule from '../lib/auth';
import { AuthError } from '../lib/auth';

const USER = 'user-subject';
const OTHER = 'user-other';
const AUTHZ_ID = mintAuthorizationId();

const nowSec = Math.floor(Date.now() / 1000);

// AU10 phase B (doc/au10-request-context.md §8.4): the fixture decision's
// shown_hash — never content, only the fingerprint of what the approval
// card rendered. Keyed like any other decision on the `finance` domain the
// fixture proposal below is pending on.
const SHOWN_HASH = 'sha256:' + 'a'.repeat(64);
const SHOWN_HASH_KEY = shownHashKey('domain', 'finance');

function baseReceipt(id: string, userId: string, timestamp: number): Omit<ExecutionReceipt, 'signature'> {
  return {
    id,
    groupId: 'g1',
    userId,
    attestationHash: 'sha256:dead',
    authorizationId: AUTHZ_ID,
    profileId: 'github.com/humanagencyprotocol/hap-profiles/charge@0.5',
    path: 'charge',
    action: 'mollie__create_payment_link',
    actionType: 'charge',
    executionContext: { amount: 5, currency: 'EUR', action_type: 'charge' },
    cumulativeState: { daily: { amount: 5, count: 1 }, monthly: { amount: 5, count: 1 } },
    limits: {} as ExecutionReceipt['limits'],
    timestamp,
  };
}

function record(): AuthorizationRecord {
  return {
    authorizationId: AUTHZ_ID,
    boundsHash: 'sha256:' + 'b'.repeat(64),
    contextHash: 'sha256:' + 'c'.repeat(64),
    gateContentHashes: { intent: 'sha256:' + 'd'.repeat(64) },
    profileId: 'github.com/humanagencyprotocol/hap-profiles/charge@0.5',
    bounds: { amount_max: 100 },
    requiredDomains: ['finance'],
    deferredCommitmentDomains: [],
    createdAt: nowSec - 3600,
    createdBy: USER,
    groupId: 'g1',
    version: 1,
  };
}

function mockAuth(userId: string) {
  vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
    userId,
    user: { id: userId, name: userId, email: `${userId}@test.com`, apiKeyHash: 'x', did: `did:test:${userId}` },
    did: `did:test:${userId}`,
    authMode: 'apikey',
  } as never);
}

const call = async () => {
  const res = await GET(new NextRequest('http://localhost/api/tickets/export'));
  return { status: res.status, body: await res.json(), headers: res.headers };
};

beforeAll(async () => {
  // Two receipts for the subject (today and yesterday — exercises the day walk),
  // one for someone else that must never appear.
  // A review-path proposal referenced by one receipt — its approved toolArgs
  // and approval trail must travel with the export.
  const proposal = await createProposal({
    authorizationId: AUTHZ_ID,
    profileId: 'github.com/humanagencyprotocol/hap-profiles/charge@0.5',
    path: 'charge',
    pendingDomains: ['finance'],
    tool: 'mollie__create_payment_link',
    toolArgs: { amount: 5, description: 'Order #42' },
    executionContext: { amount: 5, action_type: 'charge' },
    expiresAt: nowSec + 3600,
  });
  // A decision's shown_hash travels with the proposal in this export.
  await updateProposal({
    ...proposal,
    shownHashes: { [SHOWN_HASH_KEY]: { hash: SHOWN_HASH, by: USER, at: nowSec } },
  });

  for (const [id, userId, ts] of [
    ['exp-r1', USER, nowSec],
    ['exp-r2', USER, nowSec - 86_400],
    ['exp-r3', OTHER, nowSec],
  ] as const) {
    const b = baseReceipt(id, userId, ts);
    if (id === 'exp-r1') (b as { proposalId?: string }).proposalId = proposal.id;
    await storeReceipt({ ...b, signature: await signPayload(b) });
  }

  await createAuthorization(record());
  await indexUserAuthorization(USER, AUTHZ_ID);
  await publishAuthzAttestation({
    authorizationId: AUTHZ_ID,
    domain: 'finance',
    blob: 'signed-attestation-blob',
    expiresAt: nowSec + 3600,
    publishedAt: nowSec - 3600,
  });
  await revokeAuthorization(AUTHZ_ID, USER, 'rotation');
});

describe('GET /api/tickets/export', () => {
  it('returns the complete, self-contained evidence bundle for the subject', async () => {
    mockAuth(USER);
    const { status, body, headers } = await call();

    expect(status).toBe(200);
    expect(body.format).toBe('hap-evidence-export/1');
    expect(headers.get('content-disposition')).toContain('attachment');

    // All of the subject's receipts, none of anyone else's.
    const ids = body.tickets.map((r: ExecutionReceipt) => r.id).sort();
    expect(ids).toEqual(['exp-r1', 'exp-r2']);

    // Self-contained: every receipt verifies against the key in the bundle —
    // no further request to this server needed.
    expect(body.issuer.publicKey).toBe(await getPublicKeyHex());
    for (const r of body.tickets as ExecutionReceipt[]) {
      const { signature, ...rest } = r;
      expect(await verifyPayload(rest, signature)).toBe(true);
    }

    // The grant behind the receipts: record + signed blobs + revocation.
    expect(body.authorizations).toHaveLength(1);
    const authz = body.authorizations[0];
    expect(authz.record.authorizationId).toBe(AUTHZ_ID);
    expect(authz.mandates).toEqual([
      expect.objectContaining({ domain: 'finance', blob: 'signed-attestation-blob' }),
    ]);
    expect(authz.revocation).toEqual(
      expect.objectContaining({ revokedBy: USER, reason: 'rotation' }),
    );

    // Review-path evidence: the proposal a receipt references travels along —
    // the exact approved toolArgs are part of the record.
    expect(body.proposals).toHaveLength(1);
    expect(body.proposals[0].toolArgs).toEqual({ amount: 5, description: 'Order #42' });
    expect(body.tickets.find((r: ExecutionReceipt) => r.id === 'exp-r1').proposalId)
      .toBe(body.proposals[0].id);
    // AU10 phase B: the decision's shown_hashes — hash only, never content.
    expect(body.proposals[0].shownHashes).toEqual({
      [SHOWN_HASH_KEY]: { hash: SHOWN_HASH, by: USER, at: nowSec },
    });

    // Coverage is stated, not silent.
    expect(body.coverageDays).toBeGreaterThan(0);
    expect(body.subject.userId).toBe(USER);
  });

  it('scopes to the authenticated subject — another user sees only their own', async () => {
    mockAuth(OTHER);
    const { status, body } = await call();
    expect(status).toBe(200);
    expect(body.tickets.map((r: ExecutionReceipt) => r.id)).toEqual(['exp-r3']);
    expect(body.authorizations).toEqual([]);
  });

  it('rate-limits per user — the walk is the most expensive receipt read', async () => {
    mockAuth('user-ratelimit');
    let last = 0;
    for (let i = 0; i < 6; i++) {
      last = (await call()).status;
      expect(last).toBe(200);
    }
    const { status, headers } = await call();
    expect(status).toBe(429);
    expect(Number(headers.get('retry-after'))).toBeGreaterThan(0);

    // Another user is not throttled by this one's exhaustion.
    mockAuth(USER);
    expect((await call()).status).toBe(200);
  });

  it('returns 401 without auth and leaks nothing', async () => {
    vi.spyOn(authModule, 'requireAuth').mockRejectedValue(new AuthError('Authentication required'));
    const { status, body } = await call();
    expect(status).toBe(401);
    expect(body.tickets).toBeUndefined();
  });
});
