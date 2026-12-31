/**
 * A proposal whose mandate is dead (revoked or expired) can never be
 * approved or ticketed. It must not keep waiting:
 *   - the commit / approve that is refused for that reason closes it as
 *     `refused`, with the reason on the row;
 *   - before anyone presses Approve, readers see `mandateEnded` on it.
 * Real routes, real Postgres, no doubles.
 */
import { describe, it, expect } from 'vitest';
import { NextRequest } from 'next/server';
import { newActor, newProfile, grant, propose, resolve, nowSec } from './store-contract/harness';
import { POST as approvePOST } from '../app/api/proposals/[id]/approve/route';
import { GET as getOne } from '../app/api/proposals/[id]/route';
import { revokeAuthorization, getRetainedAuthzAttestations, publishAuthzAttestation } from '../lib/authz-store';
import { getProposal } from '../lib/proposal-store';

async function reviewGrant() {
  const alice = await newActor('alice-dead');
  const profile = await newProfile(alice.user.id, {
    charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] },
  });
  const authorizationId = await grant(alice, profile, { bounds: { charge_daily_max: 10 }, commitmentMode: 'review' });
  return { alice, profile, authorizationId };
}

async function expireMandate(authorizationId: string) {
  const [retained] = await getRetainedAuthzAttestations(authorizationId);
  await publishAuthzAttestation({ authorizationId, domain: retained.domain, blob: retained.blob, expiresAt: nowSec() - 10, publishedAt: retained.publishedAt });
}

async function approve(proposalId: string, apiKey: string) {
  const res = await approvePOST(
    new NextRequest(`http://localhost/api/proposals/${proposalId}/approve`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey } }),
    { params: Promise.resolve({ id: proposalId }) },
  );
  return { status: res.status, body: await res.json() };
}

async function read(proposalId: string, apiKey: string) {
  const res = await getOne(new NextRequest(`http://localhost/api/proposals/${proposalId}`, { headers: { 'X-API-Key': apiKey } }), { params: Promise.resolve({ id: proposalId }) });
  return { status: res.status, body: await res.json() };
}

describe('a commit refused for a dead mandate closes the proposal', () => {
  it('revoked: 403 as before, and the proposal is now refused with the reason', async () => {
    const { alice, profile, authorizationId } = await reviewGrant();
    const p = await propose(alice, authorizationId, profile);
    await revokeAuthorization(authorizationId, alice.user.id);

    const r = await resolve(alice, p.body.proposal.id, 'commit');
    expect(r.status).toBe(403);
    expect(r.body.errors[0].code).toBe('MANDATE_REVOKED');

    const row = await getProposal(p.body.proposal.id);
    expect(row?.status).toBe('refused');
    expect(row?.refusal?.code).toBe('MANDATE_REVOKED');
    expect(row?.refusal?.message).toBe('The parent mandate has been revoked');
    expect(typeof row?.refusal?.at).toBe('number');
  });

  it('expired: closed with MANDATE_EXPIRED', async () => {
    const { alice, profile, authorizationId } = await reviewGrant();
    const p = await propose(alice, authorizationId, profile);
    await expireMandate(authorizationId);

    const r = await resolve(alice, p.body.proposal.id, 'commit');
    expect(r.body.errors[0].code).toBe('MANDATE_EXPIRED');
    const row = await getProposal(p.body.proposal.id);
    expect(row?.status).toBe('refused');
    expect(row?.refusal?.code).toBe('MANDATE_EXPIRED');
  });

  it('a stranger who guesses the id gets the refusal but closes nothing', async () => {
    const { alice, profile, authorizationId } = await reviewGrant();
    const mallory = await newActor('mallory-dead');
    const p = await propose(alice, authorizationId, profile);
    await revokeAuthorization(authorizationId, alice.user.id);

    const r = await resolve(mallory, p.body.proposal.id, 'commit', 'owner');
    expect(r.status).toBe(403);
    expect((await getProposal(p.body.proposal.id))?.status).toBe('pending');
  });

  it('the above-cap approve route closes it too', async () => {
    const { alice, profile, authorizationId } = await reviewGrant();
    const p = await propose(alice, authorizationId, profile, { pending_approvers: [alice.user.id] });
    await revokeAuthorization(authorizationId, alice.user.id);

    const r = await approve(p.body.proposal.id, alice.apiKey);
    expect(r.status).toBe(403);
    const row = await getProposal(p.body.proposal.id);
    expect(row?.status).toBe('refused');
    expect(row?.refusal?.code).toBe('MANDATE_REVOKED');
  });

  it('reject of a proposal on a revoked mandate still works: it is not closed for you', async () => {
    const { alice, profile, authorizationId } = await reviewGrant();
    const p = await propose(alice, authorizationId, profile);
    await revokeAuthorization(authorizationId, alice.user.id);
    const r = await resolve(alice, p.body.proposal.id, 'reject');
    expect(r.status).toBe(200);
    expect((await getProposal(p.body.proposal.id))?.status).toBe('rejected');
  });
});

describe('a waiting proposal says when its mandate is dead', () => {
  it('no mandateEnded while the mandate is alive', async () => {
    const { alice, profile, authorizationId } = await reviewGrant();
    const p = await propose(alice, authorizationId, profile);
    const r = await read(p.body.proposal.id, alice.apiKey);
    expect(r.body.proposal.status).toBe('pending');
    expect(r.body.proposal.mandateEnded).toBeUndefined();
  });

  it('mandateEnded: revoked, before anyone presses Approve', async () => {
    const { alice, profile, authorizationId } = await reviewGrant();
    const p = await propose(alice, authorizationId, profile);
    await revokeAuthorization(authorizationId, alice.user.id);
    const r = await read(p.body.proposal.id, alice.apiKey);
    expect(r.body.proposal.status).toBe('pending');
    expect(r.body.proposal.mandateEnded).toBe('revoked');
  });

  it('mandateEnded: expired', async () => {
    const { alice, profile, authorizationId } = await reviewGrant();
    const p = await propose(alice, authorizationId, profile);
    await expireMandate(authorizationId);
    expect((await read(p.body.proposal.id, alice.apiKey)).body.proposal.mandateEnded).toBe('expired');
  });

  it('a closed proposal is not labelled: only a waiting one', async () => {
    const { alice, profile, authorizationId } = await reviewGrant();
    const p = await propose(alice, authorizationId, profile);
    await revokeAuthorization(authorizationId, alice.user.id);
    await resolve(alice, p.body.proposal.id, 'commit');
    const r = await read(p.body.proposal.id, alice.apiKey);
    expect(r.body.proposal.status).toBe('refused');
    expect(r.body.proposal.mandateEnded).toBeUndefined();
  });
});
