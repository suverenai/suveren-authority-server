/**
 * Team approval S2: a person who left or was removed no longer counts. An approval they already gave to a proposal that is
 * still pending is withdrawn by the member side effects, so the next approver does not complete the count with it; an approval of
 * someone who is no longer a member stops counting at the ticket too (the check is `deciderLeftGroup`, tested in the e2e suite).
 */
import { describe, it, expect, beforeEach } from 'vitest';
import { createProposal, getProposal, casApprove, resetProposalStore } from '../lib/proposal-store';
import { resetStore } from '../lib/store';
import { createAuthorization, resetAuthzStore } from '../lib/authz-store';
import { applyMemberSideEffects, APPROVER_LEFT_MESSAGE, APPROVERS_TOO_FEW_MESSAGE } from '../lib/member-side-effects';
import { createGroup, joinGroup, disableMember, reactivateMember } from '../lib/groups-store';
import { setProfileConfig, resetProfileConfigStore } from '../lib/profile-config-store';
import { getDb } from '../lib/db';
import { sql } from 'kysely';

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

  it('another team\'s proposals, and an approved one that does not need the leaver\'s approval, are left alone', async () => {
    await seed(AUTH, 'team-1');
    await seed(OTHER, 'team-2');
    const mine = await proposal(AUTH);
    const theirs = await proposal(OTHER);
    await casApprove(theirs.id, 'ben', 'r3', 2);
    // Approved by Cora and Ben; one approval is needed (no team setting): without Ben it still has Cora's. (Before the 4b fix this case
    // was approved by Ben alone; that one is now closed, see "a removal closes" below.)
    const done = await proposal(AUTH);
    await casApprove(done.id, 'cora', 'r4', 2);
    expect((await casApprove(done.id, 'ben', 'r5', 2)).ok).toBe(true);
    expect((await getProposal(done.id))!.status).toBe('committed');
    const counts = await applyMemberSideEffects('team-1', 'ben');
    expect(counts.approvalsWithdrawn).toBe(0);
    expect(counts.approvalsClosed).toBe(0);
    expect(Object.keys((await getProposal(theirs.id))!.approvedBy ?? {})).toEqual(['ben']);
    expect((await getProposal(done.id))!.status).toBe('committed');
    expect(mine.id).toBeTruthy();
  });
});

/**
 * Security review 4b and walkthrough finding 7: a removal also settles what the removed person's approval no longer carries.
 * A real team (groups row, members), a team setting for the count, the removed member disabled as the signed removal leaves them.
 */
describe('a removal closes what can no longer reach its count', () => {
  let teamId = '';
  beforeEach(async () => {
    await resetStore(); await resetAuthzStore(); await resetProposalStore(); await resetProfileConfigStore();
    const { group, inviteCode } = await createGroup('Team 4b', 'alice');
    teamId = group.id;
    for (const u of ['ben', 'cora', 'dana']) await joinGroup(inviteCode, u);
  });
  const team = async (approvals: number, approvers = ['ben', 'cora']) => setProfileConfig(teamId, 'publish@0.4', { approvers, grantors: ['alice'], approvals });
  const removeBen = async () => { await disableMember(teamId, 'ben', 'alice'); return applyMemberSideEffects(teamId, 'ben'); };
  const proposalFor = (approvers: string[], submittedBy = 'alice') => createProposal({
    authorizationId: AUTH, profileId: 'publish@0.4', path: 'owner', pendingDomains: [], tool: 'publish__post', toolArgs: {},
    executionContext: { domain: 'owner' }, expiresAt: Math.floor(Date.now() / 1000) + 3600, pendingApprovers: approvers, createdBy: 'alice', submittedBy,
  });

  it('4b: an approved action whose count rested on the removed approver is closed with the approved sentence, and stays closed when they are added back', async () => {
    await seed(AUTH, teamId);
    await team(1);
    const p = await proposalFor(['ben', 'cora']);
    expect((await casApprove(p.id, 'ben', 'r1', 1)).ok).toBe(true);
    expect((await getProposal(p.id))!.status).toBe('committed');
    const counts = await removeBen();
    expect(counts.approvalsClosed).toBe(1);
    const closed = await getProposal(p.id);
    expect(closed!.status).toBe('refused');
    expect(closed!.refusal).toMatchObject({ code: 'APPROVAL_REQUIRED', field: 'approvers', message: APPROVER_LEFT_MESSAGE });
    expect(APPROVER_LEFT_MESSAGE).toBe('An approval on this action came from someone who is no longer in the team, so it no longer counts. Nothing ran.');
    // Added back (the same account, active again): the closed proposal does not come back.
    await reactivateMember(teamId, 'ben');
    expect((await getProposal(p.id))!.status).toBe('refused');
  });

  it('4b: the count is the ticket\'s: a filer\'s approval and an approval of someone who left earlier do not keep it', async () => {
    await seed(AUTH, teamId);
    await team(1, ['ben', 'cora', 'dana']);
    // Filed by Dana (a teammate), approved by Dana's account and by Ben; Dana is the filer, so only Ben's approval counted.
    const p = await proposalFor(['ben', 'cora', 'dana'], 'dana');
    await casApprove(p.id, 'dana', 'r1', 2);
    expect((await casApprove(p.id, 'ben', 'r2', 2)).ok).toBe(true);
    expect((await getProposal(p.id))!.status).toBe('committed');
    expect((await removeBen()).approvalsClosed).toBe(1);
    expect((await getProposal(p.id))!.status).toBe('refused');
  });

  it('finding 7: a waiting request loses the removed person as a possible approver, and stays open while enough remain', async () => {
    await seed(AUTH, teamId);
    await team(1);
    const p = await proposalFor(['ben', 'cora']);
    const counts = await removeBen();
    expect(counts.approvalsClosed).toBe(0);
    const after = await getProposal(p.id);
    expect(after!.status).toBe('pending');
    expect(after!.pendingApprovers, 'only Cora can decide it now').toEqual(['cora']);
    // An approve of Ben's that read the proposal before the removal cannot land after it (the write checks the list itself).
    expect((await casApprove(p.id, 'ben', 'late', 1)).ok).toBe(false);
    expect((await getProposal(p.id))!.status).toBe('pending');
  });

  it('finding 7: a waiting request with fewer possible approvers left than it needs is closed with its reason', async () => {
    await seed(AUTH, teamId);
    await team(2);
    const p = await proposalFor(['ben', 'cora']);
    await casApprove(p.id, 'cora', 'r1', 2);   // one of two done
    const counts = await removeBen();
    expect(counts.approvalsClosed).toBe(1);
    const closed = await getProposal(p.id);
    expect(closed!.status).toBe('refused');
    expect(closed!.refusal).toMatchObject({ code: 'APPROVAL_IMPOSSIBLE', field: 'pending_approvers', message: APPROVERS_TOO_FEW_MESSAGE });
    expect(APPROVERS_TOO_FEW_MESSAGE).toBe('Someone who could approve this has left the team. Too few people who may approve it are left, so it can no longer be approved. Nothing ran.');
    expect(closed!.pendingApprovers).toEqual(['cora']);
  });

  it('finding 7: the owner and the filer never count as the people left to decide', async () => {
    await seed(AUTH, teamId);
    await team(1, ['alice', 'ben', 'dana']);
    const p = await proposalFor(['alice', 'ben', 'dana'], 'dana');   // left after Ben: Alice (the owner) and Dana (the filer)
    expect((await removeBen()).approvalsClosed).toBe(1);
    expect((await getProposal(p.id))!.status).toBe('refused');
  });

  it('a Personal workspace\'s proposals are never touched', async () => {
    const { group } = await createGroup('Ben solo', 'ben');
    await sql`update groups set is_personal = true where id = ${group.id}`.execute(getDb());
    await seed(OTHER, group.id);
    const p = await createProposal({
      authorizationId: OTHER, profileId: 'publish@0.4', path: 'owner', pendingDomains: [], tool: 'publish__post', toolArgs: {},
      executionContext: { domain: 'owner' }, expiresAt: Math.floor(Date.now() / 1000) + 3600, pendingApprovers: ['ben'], createdBy: 'alice',
    });
    const counts = await applyMemberSideEffects(group.id, 'ben');
    expect(counts.approvalsClosed).toBe(0);
    expect((await getProposal(p.id))!.pendingApprovers).toEqual(['ben']);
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
