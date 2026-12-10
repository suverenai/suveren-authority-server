/**
 * Option B (owner decision 2026-12-10, lib/grow-personal.ts): "Create a team" turns the caller's own Personal
 * workspace into the team, in place. Behind SUVEREN_GROW_PERSONAL=on; off, every answer is as on main.
 * Store-contract style: real users, real groups, real routes, no mocks.
 */
import { describe, it, expect, afterEach } from 'vitest';
import { NextRequest } from 'next/server';
import {
  newActor, newProfile, grant, attest, ticket, revoke, createTeam, createPreview, groupsMe,
  requestJoin, decideJoinRequest, code, BASE, type Actor, type RouteResult,
} from './harness';
import { GET as earlierGET } from '../../app/api/groups/[id]/earlier-rules/route';
import { POST as dismissPOST } from '../../app/api/groups/[id]/earlier-rules/dismiss/route';
import { createGroup, getGroup, getPersonalGroup, getGroupMember, transferAdmin, addMemberDirect } from '../../lib/groups-store';
import { getAuthzRevocation } from '../../lib/authz-store';
import { setProfileConfig } from '../../lib/profile-config-store';
import { isSoleActiveMember } from '../../lib/grow-personal';
import { createJoinRequest, getJoinRequestForUser } from '../../lib/group-join-requests-store';

const on = () => { process.env.SUVEREN_GROW_PERSONAL = 'on'; };
afterEach(() => { delete process.env.SUVEREN_GROW_PERSONAL; });

async function call(p: Promise<Response>): Promise<RouteResult> {
  const res = await p;
  return { status: res.status, body: await res.json() };
}
const earlier = (a: Actor, groupId: string) =>
  call(earlierGET(new NextRequest(`${BASE}/api/groups/${groupId}/earlier-rules`, { headers: { 'X-API-Key': a.apiKey } }), { params: { id: groupId } }));
const dismiss = (a: Actor, groupId: string) =>
  call(dismissPOST(new NextRequest(`${BASE}/api/groups/${groupId}/earlier-rules/dismiss`, { method: 'POST', headers: { 'X-API-Key': a.apiKey } }), { params: { id: groupId } }));

describe('switch off: create is exactly as on main', () => {
  it('create makes a NEW team and ends the Personal mandates; earlier-rules answers 404', async () => {
    const ida = await newActor('ida-off');
    const profile = await newProfile(ida.user.id, {});
    const authzId = await grant(ida, profile, { bounds: {} });

    const preview = await createPreview(ida);
    expect(Object.keys(preview.body).sort()).toEqual(['pendingPersonalProposals', 'personalMandates']);
    expect(preview.body.personalMandates.map((m: { id: string }) => m.id)).toEqual([authzId]);

    const r = await createTeam(ida, 'Team Off');
    expect(r.status).toBe(201);
    expect(Object.keys(r.body).sort()).toEqual(['ended', 'group', 'inviteCode']);
    expect(r.body.group.id).not.toBe(ida.group.id);
    expect(r.body.ended).toEqual({ mandates: 1, proposals: 0 });
    expect(await getAuthzRevocation(authzId)).not.toBeNull();

    expect((await earlier(ida, r.body.group.id)).status).toBe(404);
    // Not switch-gated: GET /api/groups/me carries the additive `isAdmin` on every hosted answer.
    expect((await groupsMe(ida)).body.group).toMatchObject({ id: r.body.group.id, isAdmin: true });
  });
});

describe('switch on: grow in place', () => {
  it('the preview says nothing ends, lists what is kept and flags v0.7', async () => {
    on();
    const jo = await newActor('jo-prev');
    const profile = await newProfile(jo.user.id, {});
    const authzId = await grant(jo, profile, { bounds: {} });
    const p = await createPreview(jo);
    expect(p.status).toBe(200);
    expect(p.body.personalMandates).toEqual([]);
    expect(p.body.pendingPersonalProposals).toBe(0);
    expect(p.body.growsInPlace).toBe(true);
    expect(p.body.keptMandates.map((m: { id: string }) => m.id)).toEqual([authzId]);
    expect(p.body.keptMandates[0]).toMatchObject({ version: '0.7', signAgain: true });
    expect(p.body.signAgain).toBe(1);
  });

  it('create converts the Personal row: same id, admin, mandates kept, new paused Personal, new code, old requests gone', async () => {
    on();
    const kim = await newActor('kim-grow');
    const stranger = await newActor('stranger-grow');
    const profile = await newProfile(kim.user.id, {
      charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] },
    });
    const authzId = await grant(kim, profile, { bounds: { charge_daily_max: 10 } });
    await createJoinRequest(kim.group.id, stranger.user.id); // a leftover request against the old Personal code

    const r = await createTeam(kim, 'Kim Team');
    expect(r.status).toBe(201);
    expect(Object.keys(r.body).sort()).toEqual(['ended', 'group', 'grown', 'inviteCode']);
    expect(r.body.group.id).toBe(kim.group.id);
    expect(r.body.group.name).toBe('Kim Team');
    expect(r.body.group.isPersonal).toBeUndefined();
    expect(r.body.group.createdBy).toBe(kim.user.id);
    expect(r.body.ended).toEqual({ mandates: 0, proposals: 0 });
    expect(r.body.grown).toEqual({ keptMandates: 1 });
    expect(r.body.inviteCode).not.toBe(kim.group.inviteCode);

    const g = await getGroup(kim.group.id);
    expect(g).toMatchObject({ isPersonal: undefined, allowLazyEnable: undefined, ownerUserId: undefined });
    expect((await getGroupMember(kim.group.id, kim.user.id))!.domains).toEqual(['owner']);
    expect(await getJoinRequestForUser(stranger.user.id)).toBeNull();

    const me = await groupsMe(kim);
    expect(me.body.group.id).toBe(kim.group.id);
    const fresh = await getPersonalGroup(kim.user.id);
    expect(fresh).not.toBeNull();
    expect(fresh!.id).not.toBe(kim.group.id);

    // The kept mandate still gets tickets.
    expect(await getAuthzRevocation(authzId)).toBeNull();
    const t = await ticket(kim, { authorizationId: authzId, profile, executionContext: { amount: 1 } });
    expect(t.status, JSON.stringify(t.body)).toBe(201);

    // The new Personal row is paused like any admin's.
    const paused = await attest(kim, profile, { bounds: { charge_daily_max: 10 }, groupId: fresh!.id });
    expect(code(paused)).toBe('PERSONAL_PAUSED');

    // A second create is refused (already in a team).
    expect((await createTeam(kim, 'Again')).status).toBe(409);
  });

  it('a new mandate follows the team settings: refused until the admin switches the area on', async () => {
    on();
    const lu = await newActor('lu-new');
    const profile = await newProfile(lu.user.id, {});
    await grant(lu, profile, { bounds: {} });
    await createTeam(lu, 'Lu Team');

    const before = await attest(lu, profile, { bounds: {}, domain: lu.user.id });
    expect(before.status).toBe(403);
    expect(code(before)).toBe('PROFILE_NOT_ENABLED_FOR_GROUP');

    await setProfileConfig(lu.group.id, profile.id, { approvers: [], grantors: [lu.user.id] });
    const after = await attest(lu, profile, { bounds: {}, domain: lu.user.id });
    expect(after.status, JSON.stringify(after.body)).toBe(201);
  });

  it('the notice: admin sees the old mandates (v0.7 flagged), can hide it; the new mandate is not listed', async () => {
    on();
    const mo = await newActor('mo-notice');
    const profile = await newProfile(mo.user.id, {});
    const oldId = await grant(mo, profile, { bounds: {} });
    await createTeam(mo, 'Mo Team');
    await setProfileConfig(mo.group.id, profile.id, { approvers: [], grantors: 'all' });
    const newId = await grant(mo, profile, { bounds: {}, domain: mo.user.id });

    const e = await earlier(mo, mo.group.id);
    expect(e.status).toBe(200);
    expect(e.body.notice).toMatchObject({ kind: 'grown' });
    expect(e.body.mandates.map((m: { authorizationId: string }) => m.authorizationId)).toEqual([oldId]);
    expect(e.body.mandates[0]).toMatchObject({ version: '0.7', signAgain: true, owner: { userId: mo.user.id } });
    expect(e.body.mandates.map((m: { authorizationId: string }) => m.authorizationId)).not.toContain(newId);

    expect((await dismiss(mo, mo.group.id)).body).toEqual({ dismissed: true });
    const after = await earlier(mo, mo.group.id);
    expect(after.body.notice).toBeNull();
    expect(after.body.mandates).toHaveLength(1);
  });

  it('handover: the new admin sees the notice and ends an old mandate; the former owner sees only their own flag', async () => {
    on();
    const nia = await newActor('nia-hand');
    const omar = await newActor('omar-hand');
    const profile = await newProfile(nia.user.id, {});
    const oldId = await grant(nia, profile, { bounds: {} });
    const grown = await createTeam(nia, 'Nia Team');
    await requestJoin(omar, grown.body.inviteCode);
    expect((await decideJoinRequest(nia, nia.group.id, omar.user.id, 'confirm')).status).toBe(200);
    expect((await earlier(omar, nia.group.id)).body).toEqual({ role: 'member', notice: null, mandates: [] });

    expect((await groupsMe(nia)).body.group.isAdmin).toBe(true);
    expect((await groupsMe(omar)).body.group.isAdmin).toBe(false);
    await transferAdmin(nia.group.id, omar.user.id);
    expect((await groupsMe(nia)).body.group.isAdmin).toBe(false);
    expect((await groupsMe(omar)).body.group.isAdmin).toBe(true);
    const e = await earlier(omar, nia.group.id);
    expect(e.body.notice).toMatchObject({ kind: 'handover' });
    expect(e.body.mandates.map((m: { authorizationId: string }) => m.authorizationId)).toEqual([oldId]);
    expect(e.body.mandates[0].signAgain).toBe(true);

    const own = await earlier(nia, nia.group.id);
    expect(own.body.notice).toBeNull();
    expect(own.body.mandates.map((m: { authorizationId: string }) => m.authorizationId)).toEqual([oldId]);
    expect((await dismiss(nia, nia.group.id)).status).toBe(403);

    const r = await revoke(omar, oldId, "Ended in the admin's review");
    expect(r.status).toBe(201);
    expect((await earlier(omar, nia.group.id)).body.mandates).toEqual([]);
    const t = await ticket(nia, { authorizationId: oldId, profile });
    expect(t.status).toBe(403);
  });

  it('joining ANOTHER team still ends every Personal mandate', async () => {
    on();
    const pia = await newActor('pia-join');
    const admin = await newActor('admin-join');
    const profile = await newProfile(pia.user.id, {});
    const authzId = await grant(pia, profile, { bounds: {} });
    const { group, inviteCode } = await createGroup('Other Team', admin.user.id);
    await requestJoin(pia, inviteCode);
    const c = await decideJoinRequest(admin, group.id, pia.user.id, 'confirm');
    expect(c.body.ended).toEqual({ mandates: 1, proposals: 0 });
    expect(await getAuthzRevocation(authzId)).not.toBeNull();
  });

  it('R4: a team counts as sole-member only while one active member is in it', async () => {
    on();
    const q = await newActor('q-r4');
    const r = await newActor('r-r4');
    await createTeam(q, 'Q Team');
    expect(await isSoleActiveMember(q.group.id, q.user.id)).toBe(true);
    await addMemberDirect(q.group.id, r.user.id);
    expect(await isSoleActiveMember(q.group.id, q.user.id)).toBe(false);
  });
});
