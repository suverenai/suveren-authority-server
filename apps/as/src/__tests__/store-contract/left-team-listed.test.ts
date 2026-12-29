/**
 * After "Leave team" the team is gone from the person's list (temp/1.0/sec-fix-as-report.md, "Observed, not fixed"):
 * the leave sets the membership to `disabled`, and GET /api/groups (and, before text round item 12, the dashboard's "My Teams", which read the same
 * store) still listed the team, after a reload too.
 *
 * GET /api/groups now lists only the groups the person is an ACTIVE member of. Same response shape: fewer entries.
 * Gateways read this list for the mandate workspace (mandate-ceremony.ts) and the team list to verify (team-trust.ts),
 * and both treat a team the person is not active in as not theirs already (the latter after a "no active member" answer
 * from /api/teams/:id/trust). /api/groups/me (managed-team check) is unchanged. Account deletion still finds every
 * membership (lib/users.ts reads getUserGroups, unchanged).
 *
 * Real routes against Postgres, a real team (createGroup/joinGroup), the real leave route.
 */
import { describe, it, expect } from 'vitest';
import { NextRequest } from 'next/server';
import { BASE, newActor, uid, type Actor } from './harness';
import { GET as groupsGET } from '../../app/api/groups/route';
import { POST as leavePOST } from '../../app/api/groups/[id]/leave/route';
import { createGroup, joinGroup, disableMember, reactivateMember, getUserGroups } from '../../lib/groups-store';

const get = (a: Actor, path: string) => new NextRequest(`${BASE}${path}`, { method: 'GET', headers: { 'X-API-Key': a.apiKey } });
const post = (a: Actor, path: string) => new NextRequest(`${BASE}${path}`, { method: 'POST', headers: { 'X-API-Key': a.apiKey, 'Content-Type': 'application/json' }, body: '{}' });

async function listed(a: Actor): Promise<Array<{ id: string; isPersonal: boolean; myDomains: string[]; isAdmin: boolean }>> {
  const res = await groupsGET(get(a, '/api/groups'));
  expect(res.status).toBe(200);
  return (await res.json()).groups;
}

async function teamOf(admin: Actor, members: Actor[]) {
  const { group, inviteCode } = await createGroup(uid('Team'), admin.user.id);
  for (const m of members) expect(await joinGroup(inviteCode, m.user.id)).toBeTruthy();
  return group.id;
}

describe('GET /api/groups after leaving a team', () => {
  it('a member who left: the team is no longer listed; the personal workspace still is, in the same shape', async () => {
    const admin = await newActor('lt-admin');
    const carl = await newActor('lt-carl');
    const teamId = await teamOf(admin, [carl]);
    const before = await listed(carl);
    expect(before.map((g) => g.id)).toContain(teamId);

    const left = await leavePOST(post(carl, `/api/groups/${teamId}/leave`), { params: { id: teamId } });
    expect(left.status, JSON.stringify(await left.clone().json())).toBe(200);

    const after = await listed(carl);
    expect(after.map((g) => g.id)).not.toContain(teamId);
    // The shape gateways read is unchanged: the personal entry is the same object, every key included.
    expect(after).toEqual(before.filter((g) => g.id !== teamId));
    expect(after.find((g) => g.id === carl.group.id)).toMatchObject({ isPersonal: true, name: expect.any(String) });
    // The team's admin and other members still see it.
    expect((await listed(admin)).map((g) => g.id)).toContain(teamId);
    // The store keeps the membership row: account deletion and the team's own history still find it.
    expect((await getUserGroups(carl.user.id)).map((g) => g.id)).toContain(teamId);
  });

  it('a member the admin disabled is not listed either, and is listed again once reactivated', async () => {
    const admin = await newActor('lt-admin2');
    const dora = await newActor('lt-dora');
    const teamId = await teamOf(admin, [dora]);
    await disableMember(teamId, dora.user.id, admin.user.id);
    expect((await listed(dora)).map((g) => g.id)).not.toContain(teamId);
    await reactivateMember(teamId, dora.user.id);
    expect((await listed(dora)).map((g) => g.id)).toContain(teamId);
  });
});
