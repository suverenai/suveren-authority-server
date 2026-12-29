/**
 * GET /api/groups is what gateways read, and its answer after leaving or removal MUST stay as it was before #58:
 * every membership row, a disabled one included, same shape and fields.
 *
 * Why: a removed (or departed) member's gateway finds the team in this list, asks /api/teams/:id/trust, and shows the
 * blocking warning `team_not_a_member` (gateway control-plane team-trust.ts refreshTeamTrust). A list without the team
 * makes the gateway answer `no_team` and the warning never shows (e2e phone/team-approval-leaving.spec.ts, run
 * 52609269926). The mandate workspace and renewal (mandate-ceremony.ts) and the UI read the same list.
 *
 * The dashboard's My Teams shows a left team marked; the team page and its data routes refuse a former member
 * (left-team-page.test.ts). Neither changes this list.
 *
 * Real routes against Postgres, a real team (createGroup/joinGroup), the real leave route.
 */
import { describe, it, expect } from 'vitest';
import { NextRequest } from 'next/server';
import { BASE, newActor, uid, type Actor } from './harness';
import { GET as groupsGET } from '../../app/api/groups/route';
import { POST as leavePOST } from '../../app/api/groups/[id]/leave/route';
import { createGroup, joinGroup, disableMember, reactivateMember } from '../../lib/groups-store';

const get = (a: Actor, path: string) => new NextRequest(`${BASE}${path}`, { method: 'GET', headers: { 'X-API-Key': a.apiKey } });
const post = (a: Actor, path: string) => new NextRequest(`${BASE}${path}`, { method: 'POST', headers: { 'X-API-Key': a.apiKey, 'Content-Type': 'application/json' }, body: '{}' });

type Listed = { id: string; isPersonal?: boolean; myDomains: string[]; isAdmin: boolean };

async function listed(a: Actor): Promise<Listed[]> {
  const res = await groupsGET(get(a, '/api/groups'));
  expect(res.status).toBe(200);
  return (await res.json()).groups;
}

const byId = (xs: Listed[]) => [...xs].sort((x, y) => x.id.localeCompare(y.id));

async function teamOf(admin: Actor, members: Actor[]) {
  const { group, inviteCode } = await createGroup(uid('Team'), admin.user.id);
  for (const m of members) expect(await joinGroup(inviteCode, m.user.id)).toBeTruthy();
  return group.id;
}

describe('GET /api/groups after leaving or removal: unchanged for gateways', () => {
  // The admin's signed removal (device-keys/team-trust.ts) sets the same `disabled` status, disabled_by = the admin, as disableMember.
  it('a member the admin removed (membership disabled) is still listed, every key unchanged', async () => {
    const admin = await newActor('lt-admin');
    const ben = await newActor('lt-ben');
    const teamId = await teamOf(admin, [ben]);
    const before = await listed(ben);
    expect(before.map((g) => g.id)).toContain(teamId);

    await disableMember(teamId, ben.user.id, admin.user.id);

    const after = await listed(ben);
    expect(byId(after)).toEqual(byId(before));
    // The fields as on main, absolute (not only relative to `before`): a dropped or renamed key fails here (optional ones unset here are left out of the JSON).
    const team = after.find((g) => g.id === teamId)!;
    expect(Object.keys(team).sort()).toEqual(['createdAt', 'createdBy', 'id', 'inviteCode', 'inviteExpiresAt', 'isAdmin', 'myDomains', 'name'].sort());
    expect(team).toMatchObject({ isAdmin: false, myDomains: expect.any(Array) });
    await reactivateMember(teamId, ben.user.id);
    expect(byId(await listed(ben))).toEqual(byId(before));
  });

  it('a member who left is still listed, every key unchanged; the admin still sees the team', async () => {
    const admin = await newActor('lt-admin2');
    const carl = await newActor('lt-carl');
    const teamId = await teamOf(admin, [carl]);
    const before = await listed(carl);

    const left = await leavePOST(post(carl, `/api/groups/${teamId}/leave`), { params: { id: teamId } });
    expect(left.status, JSON.stringify(await left.clone().json())).toBe(200);

    expect(byId(await listed(carl))).toEqual(byId(before));
    expect((await listed(admin)).map((g) => g.id)).toContain(teamId);
  });
});
