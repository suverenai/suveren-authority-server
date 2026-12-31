/**
 * POST /api/proposals/:id/approve and POST /api/proposals/:id/resolve both
 * gate a `commit`/approval on the PARENT MANDATE still being live (not
 * revoked, not expired) before touching the proposal. Both checks used to
 * answer a bare `{ error, detail }` with no `approved` flag and no `errors`
 * array -- the gateway reads proposals too, so these two routes must use the
 * same standard refusal envelope as every /api/as/* route
 * (lib/error-envelope.ts).
 *
 * No existing test exercised MANDATE_REVOKED/MANDATE_EXPIRED on the COMMIT
 * path of either route (the existing revocation-adjacent tests in
 * proposal-approve-reject.test.ts only cover REJECT, which deliberately
 * bypasses this gate so a stuck proposal can always be dismissed).
 */
import { describe, it, expect } from 'vitest';
import { newActor, newProfile, grant, propose, resolve, nowSec } from './store-contract/harness';
import { POST as approvePOST } from '../app/api/proposals/[id]/approve/route';
import { NextRequest } from 'next/server';
import { revokeAuthorization, getRetainedAuthzAttestations, publishAuthzAttestation } from '../lib/authz-store';

function expectEnvelope(body: unknown, status: number, resStatus: number, code: string) {
  expect(resStatus).toBe(status);
  const b = body as { approved: boolean; errors: Array<{ code: string; message: string }> };
  expect(b.approved).toBe(false);
  expect(b.errors).toHaveLength(1);
  expect(b.errors[0].code).toBe(code);
  expect(typeof b.errors[0].message).toBe('string');
  expect(b.errors[0].message.length).toBeGreaterThan(0);
}

async function reviewGrant() {
  const alice = await newActor('alice-pmv');
  const profile = await newProfile(alice.user.id, {
    charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] },
  });
  const authorizationId = await grant(alice, profile, { bounds: { charge_daily_max: 10 }, commitmentMode: 'review' });
  return { alice, profile, authorizationId };
}

/** Overwrites the live attestation row with an already-expired one (same
 * blob -- liveness is the STORED row's expiresAt, not the blob's internal
 * payload; see authz-store.ts getAuthzAttestations). */
async function expireMandate(authorizationId: string) {
  const [retained] = await getRetainedAuthzAttestations(authorizationId);
  await publishAuthzAttestation({
    authorizationId,
    domain: retained.domain,
    blob: retained.blob,
    expiresAt: nowSec() - 10,
    publishedAt: retained.publishedAt,
  });
}

async function approveRequest(proposalId: string, apiKey: string) {
  const res = await approvePOST(
    new NextRequest(`http://localhost/api/proposals/${proposalId}/approve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
    }),
    { params: Promise.resolve({ id: proposalId }) },
  );
  return { status: res.status, body: await res.json() };
}

describe('POST /api/proposals/:id/resolve (commit) — parent mandate validity, standard envelope', () => {
  it('REFUSES a commit under a revoked mandate: 403 MANDATE_REVOKED', async () => {
    const { alice, profile, authorizationId } = await reviewGrant();
    const p = await propose(alice, authorizationId, profile);
    expect(p.status).toBe(201);
    await revokeAuthorization(authorizationId, alice.user.id);

    const r = await resolve(alice, p.body.proposal.id, 'commit');
    expectEnvelope(r.body, 403, r.status, 'MANDATE_REVOKED');
  });

  it('REFUSES a commit under an expired mandate: 403 MANDATE_EXPIRED', async () => {
    const { alice, profile, authorizationId } = await reviewGrant();
    const p = await propose(alice, authorizationId, profile);
    expect(p.status).toBe(201);
    await expireMandate(authorizationId);

    const r = await resolve(alice, p.body.proposal.id, 'commit');
    expectEnvelope(r.body, 403, r.status, 'MANDATE_EXPIRED');
  });
});

describe('POST /api/proposals/:id/approve — parent mandate validity, standard envelope', () => {
  it('REFUSES an approval under a revoked mandate: 403 MANDATE_REVOKED', async () => {
    const { alice, profile, authorizationId } = await reviewGrant();
    const p = await propose(alice, authorizationId, profile, { pending_approvers: [alice.user.id] });
    expect(p.status).toBe(201);
    await revokeAuthorization(authorizationId, alice.user.id);

    const r = await approveRequest(p.body.proposal.id, alice.apiKey);
    expectEnvelope(r.body, 403, r.status, 'MANDATE_REVOKED');
  });

  it('REFUSES an approval under an expired mandate: 403 MANDATE_EXPIRED', async () => {
    const { alice, profile, authorizationId } = await reviewGrant();
    const p = await propose(alice, authorizationId, profile, { pending_approvers: [alice.user.id] });
    expect(p.status).toBe(201);
    await expireMandate(authorizationId);

    const r = await approveRequest(p.body.proposal.id, alice.apiKey);
    expectEnvelope(r.body, 403, r.status, 'MANDATE_EXPIRED');
  });
});
