/**
 * Team approval S2: a person who left or was removed no longer counts. An approval they already gave to a proposal that is
 * still pending is withdrawn by the member side effects, so the next approver does not complete the count with it; an approval of
 * someone who is no longer a member stops counting at the ticket too (the check is `deciderLeftGroup`, tested in the e2e suite).
 */
import { describe, it, expect, beforeEach } from 'vitest';
import { createProposal, getProposal, casApprove, resetProposalStore } from '../lib/proposal-store';
import { resetStore } from '../lib/store';
import { createAuthorization, resetAuthzStore } from '../lib/authz-store';
import { applyMemberSideEffects } from '../lib/member-side-effects';

const AUTH = 'authz_00000000-0000-4000-8000-00000000cc01';
const OTHER = 'authz_00000000-0000-4000-8000-00000000cc02';

async function seed(id: string, groupId: string) {
  const now = Math.floor(Date.now() / 1000);
  await createAuthorization({
    authorizationId: id, boundsHash: 'sha256:b', contextHash: 'sha256:c', gateContentHashes: { intent: 'sha256:i' },
    profileId: 'publish@0.4', bounds: { post_daily_max: 10 }, requiredDomains: ['owner'], deferredCommitmentDomains: [],
    createdAt: now, createdBy: 'alice', groupId, commitmentMode: 'automatic', aboveCap: true, approversFrozen: ['ben', 'cora'], version: 1,
  });
}
const proposal = (authorizationId: string) => createProposal({
  authorizationId, profileId: 'publish@0.4', path: 'owner', pendingDomains: [], tool: 'publish__post', toolArgs: {},
  executionContext: { domain: 'owner' }, expiresAt: Math.floor(Date.now() / 1000) + 3600, pendingApprovers: ['ben', 'cora'], createdBy: 'alice',
});

describe('a member who leaves takes their pending approvals back', () => {
  beforeEach(async () => { await resetStore(); await resetAuthzStore(); await resetProposalStore(); });

  it('the second approver of two does not complete the count with a leaver\'s approval', async () => {
    await seed(AUTH, 'team-1');
    const p = await proposal(AUTH);
    expect((await casApprove(p.id, 'ben', 'r1', 2)).ok).toBe(true);
    const counts = await applyMemberSideEffects('team-1', 'ben');
    expect(counts.approvalsWithdrawn).toBe(1);
    expect(Object.keys((await getProposal(p.id))!.approvedBy ?? {})).toEqual([]);
    const second = await casApprove(p.id, 'cora', 'r2', 2);
    expect(second.ok && second.proposal.status, 'one real approval of two: still pending').toBe('pending');
  });

  it('another team\'s proposals and decided proposals are left alone', async () => {
    await seed(AUTH, 'team-1');
    await seed(OTHER, 'team-2');
    const mine = await proposal(AUTH);
    const theirs = await proposal(OTHER);
    await casApprove(theirs.id, 'ben', 'r3', 2);
    const done = await proposal(AUTH);
    await casApprove(done.id, 'ben', 'r4', 1); // committed at once
    const counts = await applyMemberSideEffects('team-1', 'ben');
    expect(counts.approvalsWithdrawn).toBe(0);
    expect(Object.keys((await getProposal(theirs.id))!.approvedBy ?? {})).toEqual(['ben']);
    expect((await getProposal(done.id))!.status).toBe('committed');
    expect(mine.id).toBeTruthy();
  });
});

describe('only a real loss of membership takes approvals back', () => {
  beforeEach(async () => { await resetStore(); await resetAuthzStore(); await resetProposalStore(); });

  it('a Personal workspace paused because the person joined a team (its own reason) takes nothing back', async () => {
    await seed(AUTH, 'team-1');
    const p = await proposal(AUTH);
    await casApprove(p.id, 'ben', 'r1', 2);
    const counts = await applyMemberSideEffects('team-1', 'ben', 'Personal paused: joined team "Acme"');
    expect(counts.approvalsWithdrawn).toBe(0);
    expect(Object.keys((await getProposal(p.id))!.approvedBy ?? {})).toEqual(['ben']);
  });
});
