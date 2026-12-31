/**
 * A personal workspace has exactly one member, its owner (an account is
 * Personal OR in one team, work-plan "Added 2026-10-11"). Every personal
 * workspace still carries an invite code in its row; these tests pin that the
 * code never lets anyone in, through every path that creates membership.
 * Real users, real groups, real routes.
 */
import { describe, it, expect } from 'vitest';
import { NextRequest } from 'next/server';
import { newActor, requestJoin, joinPreview, decideJoinRequest, groupsMe, BASE, uid } from './harness';
import { POST as invitePOST } from '../../app/api/groups/[id]/invite/route';
import {
  addMemberDirect,
  createGroup,
  getGroupMember,
  getGroupMembers,
  joinGroup,
  resolveInviteCode,
} from '../../lib/groups-store';
import { createJoinRequest, getJoinRequestForUser } from '../../lib/group-join-requests-store';

describe('nobody joins a personal workspace', () => {
  it('POST /api/groups/join answers a personal code exactly like an unknown code', async () => {
    const owner = await newActor('owner-pj1');
    const eve = await newActor('eve-pj1');
    expect(owner.group.isPersonal).toBe(true);
    expect(owner.group.inviteCode).toMatch(/^[0-9a-f]{8}$/);

    const personal = await requestJoin(eve, owner.group.inviteCode);
    const unknown = await requestJoin(eve, uid('bad-code'));
    expect(personal.status).toBe(404);
    expect(personal).toEqual(unknown);

    expect(await getJoinRequestForUser(eve.user.id)).toBeNull();
    expect(await getGroupMember(owner.group.id, eve.user.id)).toBeNull();
    expect((await groupsMe(eve)).body.pendingRequest).toBeNull();
  });

  it('GET /api/groups/join/preview answers a personal code exactly like an unknown code', async () => {
    const owner = await newActor('owner-pj2');
    const eve = await newActor('eve-pj2');

    const personal = await joinPreview(eve, owner.group.inviteCode);
    const unknown = await joinPreview(eve, uid('bad-code'));
    expect(personal.status).toBe(404);
    expect(personal).toEqual(unknown);
  });

  it('twin: a team code still creates a pending request, and the admin can confirm it', async () => {
    const admin = await newActor('admin-pj3');
    const eve = await newActor('eve-pj3');
    const { group, inviteCode } = await createGroup('Team PJ3', admin.user.id);

    const r = await requestJoin(eve, inviteCode);
    expect(r.status).toBe(202);
    expect(r.body.request).toMatchObject({ groupId: group.id, groupName: 'Team PJ3', status: 'pending' });

    const preview = await joinPreview(eve, inviteCode);
    expect(preview.status).toBe(200);
    expect(preview.body.groupId).toBe(group.id);

    const c = await decideJoinRequest(admin, group.id, eve.user.id, 'confirm');
    expect(c.status).toBe(200);
    expect(await getGroupMember(group.id, eve.user.id)).not.toBeNull();
  });

  it('a leftover request into a personal workspace cannot be confirmed, only declined', async () => {
    const owner = await newActor('owner-pj4');
    const eve = await newActor('eve-pj4');
    // A request made before the join route refused personal codes.
    await createJoinRequest(owner.group.id, eve.user.id);

    const c = await decideJoinRequest(owner, owner.group.id, eve.user.id, 'confirm');
    expect(c.status).toBe(409);
    expect(c.body.code).toBe('PERSONAL_WORKSPACE');
    expect(await getGroupMember(owner.group.id, eve.user.id)).toBeNull();
    expect((await getGroupMembers(owner.group.id)).map((m) => m.userId)).toEqual([owner.user.id]);

    const d = await decideJoinRequest(owner, owner.group.id, eve.user.id, 'decline');
    expect(d.status).toBe(200);
    expect(d.body.declined).toBe(true);
    expect(await getJoinRequestForUser(eve.user.id)).toBeNull();
  });

  it('POST /api/groups/:id/invite makes no new code for a personal workspace', async () => {
    const owner = await newActor('owner-pj5');
    const res = await invitePOST(
      new NextRequest(`${BASE}/api/groups/${owner.group.id}/invite`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': owner.apiKey },
        body: '{}',
      }),
      { params: Promise.resolve({ id: owner.group.id }) },
    );
    expect(res.status).toBe(400);

    // A team still gets one.
    const { group } = await createGroup('Team PJ5', owner.user.id);
    const team = await invitePOST(
      new NextRequest(`${BASE}/api/groups/${group.id}/invite`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': owner.apiKey },
        body: '{}',
      }),
      { params: Promise.resolve({ id: group.id }) },
    );
    expect(team.status).toBe(200);
    expect((await team.json()).inviteCode).toMatch(/^[0-9a-f]{8}$/);
  });

  it('store: no personal code resolves, and addMemberDirect refuses a personal workspace', async () => {
    const owner = await newActor('owner-pj6');
    const eve = await newActor('eve-pj6');

    expect(await resolveInviteCode(owner.group.inviteCode)).toBeNull();
    expect(await joinGroup(owner.group.inviteCode, eve.user.id)).toBeNull();
    await expect(addMemberDirect(owner.group.id, eve.user.id)).rejects.toThrow(/exactly one member/);
    expect(await getGroupMember(owner.group.id, eve.user.id)).toBeNull();

    // The owner, already the member, still gets their membership back (idempotent).
    expect((await addMemberDirect(owner.group.id, owner.user.id)).userId).toBe(owner.user.id);
  });
});
