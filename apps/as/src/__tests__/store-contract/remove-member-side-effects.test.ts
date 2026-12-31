/**
 * DELETE /api/groups/:id/members/:userId (admin removes a member) runs the
 * same side effects as leave and disable: the member's mandates in that team
 * are revoked and their pending proposals rejected. Real routes, real Postgres.
 */
import { describe, it, expect } from 'vitest';
import { NextRequest } from 'next/server';
import { newActor, newProfile, grant, propose, leaveGroup, BASE } from './harness';
import { createGroup, joinGroup, getGroupMember } from '../../lib/groups-store';
import { getAuthzRevocation } from '../../lib/authz-store';
import { getProposal } from '../../lib/proposal-store';
import { setProfileConfig } from '../../lib/profile-config-store';
import { DELETE as memberDELETE } from '../../app/api/groups/[id]/members/[userId]/route';

async function teamWithMemberWork(name: string) {
  const admin = await newActor(`${name}-admin`);
  const member = await newActor(`${name}-member`);
  const { group: team, inviteCode } = await createGroup(`${name} Team`, admin.user.id);
  await joinGroup(inviteCode, member.user.id);

  const profile = await newProfile(admin.user.id, {});
  await setProfileConfig(team.id, profile.id, { grantors: 'all', approvers: [admin.user.id] });
  const mandateId = await grant(member, profile, { bounds: {}, groupId: team.id, commitmentMode: 'review' });
  const proposalId = (await propose(member, mandateId, profile)).body.proposal.id as string;
  expect((await getProposal(proposalId))?.status).toBe('pending');
  return { admin, member, team, mandateId, proposalId };
}

async function removeViaRoute(actor: { apiKey: string }, groupId: string, userId: string) {
  const res = await memberDELETE(
    new NextRequest(`${BASE}/api/groups/${groupId}/members/${userId}`, { method: 'DELETE', headers: { 'X-API-Key': actor.apiKey } }),
    { params: Promise.resolve({ id: groupId, userId }) },
  );
  return { status: res.status, body: await res.json() };
}

describe('DELETE /api/groups/:id/members/:userId has the side effects of leave', () => {
  it('revokes the member\'s mandate, rejects their pending proposal, removes the row', async () => {
    const { admin, member, team, mandateId, proposalId } = await teamWithMemberWork('rm-a');
    expect(await getAuthzRevocation(mandateId)).toBeNull();

    const r = await removeViaRoute(admin, team.id, member.user.id);
    expect(r.status).toBe(200);
    expect(r.body).toEqual({ ok: true });

    expect(await getGroupMember(team.id, member.user.id)).toBeNull();
    expect(await getAuthzRevocation(mandateId)).not.toBeNull();
    const p = await getProposal(proposalId);
    expect(p?.status).toBe('rejected');
    expect(p?.rejectedBy?.userId).toBe(member.user.id);
  });

  it('leaves exactly the same mandate and proposal state as leave does', async () => {
    const removed = await teamWithMemberWork('rm-b1');
    const left = await teamWithMemberWork('rm-b2');

    await removeViaRoute(removed.admin, removed.team.id, removed.member.user.id);
    expect((await leaveGroup(left.member, left.team.id)).status).toBe(200);

    const rev = async (id: string) => !!(await getAuthzRevocation(id));
    expect(await rev(removed.mandateId)).toBe(await rev(left.mandateId));
    expect((await getProposal(removed.proposalId))?.status).toBe((await getProposal(left.proposalId))?.status);
  });

  it('does not touch other members\' mandates or proposals', async () => {
    const a = await teamWithMemberWork('rm-c');
    const profile = await newProfile(a.admin.user.id, {});
    await setProfileConfig(a.team.id, profile.id, { grantors: 'all', approvers: [a.admin.user.id] });
    const adminMandate = await grant(a.admin, profile, { bounds: {}, groupId: a.team.id, commitmentMode: 'review' });
    const adminProposal = (await propose(a.admin, adminMandate, profile)).body.proposal.id as string;

    await removeViaRoute(a.admin, a.team.id, a.member.user.id);

    expect(await getAuthzRevocation(adminMandate)).toBeNull();
    expect((await getProposal(adminProposal))?.status).toBe('pending');
  });

  it('a non-admin still gets 403 and nothing changes', async () => {
    const { member, team, mandateId } = await teamWithMemberWork('rm-d');
    const r = await removeViaRoute(member, team.id, member.user.id);
    expect(r.status).toBe(403);
    expect(await getAuthzRevocation(mandateId)).toBeNull();
  });
});
