/**
 * suveren-gateway#119 — the gateway's team UI needs two things the AS did
 * not yet expose:
 *
 *   1. GET /api/proposals?creator=me — the caller's own still-pending
 *      proposals ("what did I propose that is still waiting"), scoped to
 *      the active workspace exactly like every other list mode (WS2).
 *   2. POST /api/proposals/:id/withdraw — the proposal's own creator ends
 *      their own still-pending proposal even when they are NOT in
 *      pendingApprovers — the gap TR5 opened: a team-governed above-cap
 *      proposal strips the proposer out of pendingApprovers entirely (see
 *      suveren-gateway's tool-proxy.ts, "Only a CONFIRMED team workspace
 *      excludes the creator"), so POST /api/proposals/:id/reject (which
 *      requires the caller to be a pendingApprovers entry) 403s them with
 *      no other route to fall back to.
 *
 * All route-level, against the real store (store-contract harness — no
 * mocks, no reset functions, isolated by random ids, real registered
 * actors throughout — a fake userId string in pendingApprovers would not
 * prove anything, since auth is resolved server-side from the real API key).
 */
import { describe, it, expect } from 'vitest';
import {
  newActor,
  newProfile,
  grant,
  propose,
  approve,
  reject,
  ticket,
  listProposals,
  withdraw,
  code,
  type Actor,
} from './harness';
import { getProposal } from '../../lib/proposal-store';

/**
 * A team-governed-shaped above-cap proposal: `pendingApprovers` is `[bob]`
 * — alice (the creator) is deliberately NOT in it, the exact shape the
 * gateway sends once `isTeamGroup` strips the proposer out (tool-proxy.ts,
 * "Only a CONFIRMED team workspace excludes the creator"). `pending_domains:
 * []` keeps this a pure above-cap proposal, uninvolved with the
 * domain-resolve flow.
 */
async function aboveCapProposalExcludingCreator(): Promise<{
  alice: Actor;
  bob: Actor;
  profile: Awaited<ReturnType<typeof newProfile>>;
  authorizationId: string;
  proposalId: string;
}> {
  const alice = await newActor('alice-mine');
  const bob = await newActor('bob-mine');
  const profile = await newProfile(alice.user.id, {});
  const authorizationId = await grant(alice, profile, { bounds: {}, commitmentMode: 'review' });
  const r = await propose(alice, authorizationId, profile, {
    pending_domains: [],
    pending_approvers: [bob.user.id],
    created_by: alice.user.id,
  });
  expect(r.status).toBe(201);
  return { alice, bob, profile, authorizationId, proposalId: r.body.proposal.id as string };
}

describe('GET /api/proposals?creator=me', () => {
  it("returns only the caller's OWN pending proposals, never another user's", async () => {
    const a = await aboveCapProposalExcludingCreator();

    const carol = await newActor('carol-mine');
    const carolProfile = await newProfile(carol.user.id, {});
    const carolAuthId = await grant(carol, carolProfile, { bounds: {}, commitmentMode: 'review' });
    const carolProp = await propose(carol, carolAuthId, carolProfile, {
      pending_domains: [],
      pending_approvers: [a.bob.user.id],
      created_by: carol.user.id,
    });
    expect(carolProp.status).toBe(201);

    const aliceList = await listProposals(a.alice, 'creator=me');
    expect(aliceList.status).toBe(200);
    const aliceIds = (aliceList.body.proposals as Array<{ id: string }>).map((p) => p.id);
    expect(aliceIds).toContain(a.proposalId);
    expect(aliceIds).not.toContain(carolProp.body.proposal.id);

    const carolList = await listProposals(carol, 'creator=me');
    expect(carolList.status).toBe(200);
    const carolIds = (carolList.body.proposals as Array<{ id: string }>).map((p) => p.id);
    expect(carolIds).toContain(carolProp.body.proposal.id);
    expect(carolIds).not.toContain(a.proposalId);

    // bob is a listed approver on BOTH, but creator=me is strictly
    // created_by — he created neither, so his own list is empty of both.
    const bobList = await listProposals(a.bob, 'creator=me');
    expect(bobList.status).toBe(200);
    const bobIds = (bobList.body.proposals as Array<{ id: string }>).map((p) => p.id);
    expect(bobIds).not.toContain(a.proposalId);
    expect(bobIds).not.toContain(carolProp.body.proposal.id);
  });

  it('a withdrawn proposal (no longer pending) drops out of the list', async () => {
    const a = await aboveCapProposalExcludingCreator();
    const before = await listProposals(a.alice, 'creator=me');
    expect((before.body.proposals as Array<{ id: string }>).map((p) => p.id)).toContain(a.proposalId);

    const w = await withdraw(a.alice, a.proposalId);
    expect(w.status).toBe(200);

    const after = await listProposals(a.alice, 'creator=me');
    expect((after.body.proposals as Array<{ id: string }>).map((p) => p.id)).not.toContain(a.proposalId);
  });
});

describe('POST /api/proposals/:id/withdraw', () => {
  it("the proposal's own creator can withdraw even though they are NOT in pendingApprovers", async () => {
    const a = await aboveCapProposalExcludingCreator();

    // The existing approver-only route refuses her — this is the gap being fixed.
    const viaReject = await reject(a.alice, a.proposalId, 'trying anyway');
    expect(viaReject.status).toBe(403);

    const w = await withdraw(a.alice, a.proposalId, { note: 'changed my mind' });
    expect(w.status).toBe(200);
    expect(w.body.status).toBe('rejected');
    expect(w.body.withdrawnBy.userId).toBe(a.alice.user.id);
    expect(typeof w.body.withdrawnBy.at).toBe('number');

    const stored = await getProposal(a.proposalId);
    expect(stored?.status).toBe('rejected');
    expect(stored?.withdrawnBy?.userId).toBe(a.alice.user.id);
    expect(stored?.withdrawnBy?.note).toBe('changed my mind');
    // Never counted as (or confused with) an approver's own decision.
    expect(stored?.approverRejectedBy).toBeUndefined();
    expect(stored?.approvedBy ?? {}).toEqual({});
  });

  it('a stranger (neither the creator nor an approver) gets 403', async () => {
    const a = await aboveCapProposalExcludingCreator();
    const mallory = await newActor('mallory-mine');

    const w = await withdraw(mallory, a.proposalId);
    expect(w.status).toBe(403);

    const stored = await getProposal(a.proposalId);
    expect(stored?.status).toBe('pending');
  });

  it('an approver (bob, listed in pendingApprovers) is NOT the creator and still cannot withdraw', async () => {
    const a = await aboveCapProposalExcludingCreator();

    const w = await withdraw(a.bob, a.proposalId);
    expect(w.status).toBe(403);

    const stored = await getProposal(a.proposalId);
    expect(stored?.status).toBe('pending');
  });

  it('withdrawing an already-withdrawn (rejected) proposal is refused, not a silent no-op', async () => {
    const a = await aboveCapProposalExcludingCreator();
    const first = await withdraw(a.alice, a.proposalId);
    expect(first.status).toBe(200);

    const second = await withdraw(a.alice, a.proposalId);
    expect(second.status).toBe(400);

    const stored = await getProposal(a.proposalId);
    expect(stored?.status).toBe('rejected');
  });

  it('after withdraw, an approve attempt by a listed approver is refused — a withdrawn proposal can never be approved', async () => {
    const a = await aboveCapProposalExcludingCreator();
    const w = await withdraw(a.alice, a.proposalId);
    expect(w.status).toBe(200);

    const res = await approve(a.bob, a.proposalId);
    expect(res.status).toBe(400);

    const stored = await getProposal(a.proposalId);
    expect(stored?.approvedBy ?? {}).toEqual({});
    expect(stored?.status).toBe('rejected');
  });

  it('ticket replay with a withdrawn proposalId is refused (PROPOSAL_REJECTED), never executes', async () => {
    const a = await aboveCapProposalExcludingCreator();
    const w = await withdraw(a.alice, a.proposalId);
    expect(w.status).toBe(200);

    const res = await ticket(a.alice, {
      authorizationId: a.authorizationId,
      profile: a.profile,
      proposalId: a.proposalId,
    });
    expect(res.status).toBe(403);
    expect(code(res)).toBe('PROPOSAL_REJECTED');

    const stored = await getProposal(a.proposalId);
    expect(stored?.status).toBe('rejected');
    expect(stored?.executionResult).toBeNull();
  });
});
