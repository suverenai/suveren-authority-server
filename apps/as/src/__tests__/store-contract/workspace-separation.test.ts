/**
 * WS0–WS2 — work-plan "Added 2026-10-11 — an account is Personal OR in one
 * team". Decisions 1–7 (ws-brief.md), store-contract style: real users,
 * real groups, real routes.
 *
 * Decision 1: one team at a time (already covered by singleton-team.test.ts
 * — not re-pinned here).
 * Decision 2: join = request; the admin confirms/declines; withdraw.
 * Decision 3: confirm/create moves the account — Personal mandates revoked,
 * Personal pending proposals rejected.
 * Decision 4: Personal paused while in an active team — no new Personal
 * mandate/proposal/ticket.
 * Decision 5: leaving resumes Personal.
 * Decision 6 (WS2): a gateway only reaches the active workspace — listing
 * routes scoped, defence-in-depth against residue decision 3 doesn't erase
 * (a COMMITTED proposal, never auto-rejected).
 * Decision 7: an explicit group_id for another workspace is refused
 * (PERSONAL_PAUSED is the concrete shape that refusal takes here).
 */
import { describe, it, expect } from 'vitest';
import {
  newActor,
  newProfile,
  grant,
  attest,
  ticket,
  propose,
  resolve,
  listProposals,
  listMine,
  createTeam,
  requestJoin,
  withdrawJoin,
  groupsMe,
  leaveGroup,
  listJoinRequests,
  decideJoinRequest,
  joinPreview,
  createPreview,
  code,
  uid,
} from './harness';
import { createGroup, joinGroup, getGroupMember, disableMember } from '../../lib/groups-store';
import { getAuthzRevocation } from '../../lib/authz-store';
import { getProposal } from '../../lib/proposal-store';
import { getJoinRequestForUser } from '../../lib/group-join-requests-store';

// ─── Decision 2: join = request, not membership ───────────────────────────────

describe('decision 2 — POST /api/groups/join creates a request, never a member', () => {
  it('a valid invite code creates a 202 pending request; the caller is NOT a member', async () => {
    const admin = await newActor('admin-d2a');
    const eve = await newActor('eve-d2a');
    const { group, inviteCode } = await createGroup('Team D2A', admin.user.id);

    const r = await requestJoin(eve, inviteCode);
    expect(r.status).toBe(202);
    expect(r.body.request).toMatchObject({ groupId: group.id, groupName: 'Team D2A', status: 'pending' });

    expect(await getGroupMember(group.id, eve.user.id)).toBeNull();

    const me = await groupsMe(eve);
    expect(me.body.group).toBeNull(); // still Personal
    expect(me.body.pendingRequest).toMatchObject({ groupId: group.id, groupName: 'Team D2A' });
  });

  it('404 on an invalid/unknown invite code', async () => {
    const someone = await newActor('nobody-d2b');
    const r = await requestJoin(someone, uid('bad-code'));
    expect(r.status).toBe(404);
  });

  it('409 REQUEST_PENDING on a second request while one is already pending', async () => {
    const admin = await newActor('admin-d2c');
    const frank = await newActor('frank-d2c');
    const { inviteCode } = await createGroup('Team D2C', admin.user.id);

    expect((await requestJoin(frank, inviteCode)).status).toBe(202);
    const dup = await requestJoin(frank, inviteCode);
    expect(dup.status).toBe(409);
    expect(dup.body.code).toBe('REQUEST_PENDING');
  });

  it('409 when the caller already belongs to an active team', async () => {
    const admin1 = await newActor('admin-d2d-1');
    const admin2 = await newActor('admin-d2d-2');
    const member = await newActor('member-d2d');
    const { inviteCode: inv1 } = await createGroup('Team D2D-1', admin1.user.id);
    const { inviteCode: inv2 } = await createGroup('Team D2D-2', admin2.user.id);
    await joinGroup(inv1, member.user.id); // direct store join — already active elsewhere

    const r = await requestJoin(member, inv2);
    expect(r.status).toBe(409);
  });

  it('403 "previously disabled" — a disabled member cannot request to rejoin that team', async () => {
    const admin = await newActor('admin-d2e');
    const gina = await newActor('gina-d2e');
    const { group, inviteCode } = await createGroup('Team D2E', admin.user.id);
    await joinGroup(inviteCode, gina.user.id);
    await disableMember(group.id, gina.user.id, admin.user.id);

    const r = await requestJoin(gina, inviteCode);
    expect(r.status).toBe(403);
  });

  it('withdraw: 200 withdrawn, then 404 on a second withdraw; Personal untouched', async () => {
    const admin = await newActor('admin-d2f');
    const hank = await newActor('hank-d2f');
    const { inviteCode } = await createGroup('Team D2F', admin.user.id);
    await requestJoin(hank, inviteCode);

    const w1 = await withdrawJoin(hank);
    expect(w1.status).toBe(200);
    expect(w1.body.withdrawn).toBe(true);

    const w2 = await withdrawJoin(hank);
    expect(w2.status).toBe(404);

    const me = await groupsMe(hank);
    expect(me.body.pendingRequest).toBeNull();
    expect(me.body.group).toBeNull();
  });

  it('decline: 200 declined, request gone, requester stays Personal', async () => {
    const admin = await newActor('admin-d2g');
    const iris = await newActor('iris-d2g');
    const { group, inviteCode } = await createGroup('Team D2G', admin.user.id);
    await requestJoin(iris, inviteCode);

    const decl = await decideJoinRequest(admin, group.id, iris.user.id, 'decline');
    expect(decl.status).toBe(200);
    expect(decl.body.declined).toBe(true);

    const me = await groupsMe(iris);
    expect(me.body.pendingRequest).toBeNull();
    expect(me.body.group).toBeNull();
    expect(await getGroupMember(group.id, iris.user.id)).toBeNull();
  });

  it('GET /api/groups/:id/requests is admin-only, oldest first', async () => {
    const admin = await newActor('admin-d2h');
    const nonAdmin = await newActor('nonadmin-d2h');
    const jack = await newActor('jack-d2h');
    const kate = await newActor('kate-d2h');
    const { group, inviteCode } = await createGroup('Team D2H', admin.user.id);

    await requestJoin(jack, inviteCode);
    await requestJoin(kate, inviteCode);

    const forbidden = await listJoinRequests(nonAdmin, group.id);
    expect(forbidden.status).toBe(403);

    const list = await listJoinRequests(admin, group.id);
    expect(list.status).toBe(200);
    expect(list.body.requests.map((r: { userId: string }) => r.userId)).toEqual([jack.user.id, kate.user.id]);
  });
});

// ─── Decision 3: confirm/create moves the account ─────────────────────────────

describe('decision 3 — confirming a join request / creating a team moves the account', () => {
  it('confirm: joins the team, revokes the mandate owner\'s Personal mandates, rejects pending Personal proposals, and reports ended counts matching the preview', async () => {
    const henry = await newActor('henry-d3a');
    const profile = await newProfile(henry.user.id, {});
    const automaticId = await grant(henry, profile, { bounds: {} });
    const reviewId = await grant(henry, profile, { bounds: {}, commitmentMode: 'review' });
    const pendingProposalId = (await propose(henry, reviewId, profile)).body.proposal.id;

    const admin = await newActor('admin-d3a');
    const { group, inviteCode } = await createGroup('Team D3A', admin.user.id);

    const preview = await joinPreview(henry, inviteCode);
    expect(preview.status).toBe(200);
    expect(preview.body.groupName).toBe('Team D3A');
    expect(preview.body.admin.name).toBe('admin-d3a');
    expect(preview.body.personalMandates.map((m: { id: string }) => m.id).sort()).toEqual(
      [automaticId, reviewId].sort(),
    );
    expect(preview.body.pendingPersonalProposals).toBe(1);

    await requestJoin(henry, inviteCode);
    const confirmRes = await decideJoinRequest(admin, group.id, henry.user.id, 'confirm');
    expect(confirmRes.status).toBe(200);
    expect(confirmRes.body.ended).toEqual({ mandates: 2, proposals: 1 });
    expect(confirmRes.body.member.userId).toBe(henry.user.id);

    expect(await getAuthzRevocation(automaticId)).not.toBeNull();
    expect(await getAuthzRevocation(reviewId)).not.toBeNull();
    expect((await getProposal(pendingProposalId))!.status).toBe('rejected');

    const me = await groupsMe(henry);
    expect(me.body.group.id).toBe(group.id);
    expect(await getGroupMember(group.id, henry.user.id)).not.toBeNull();
  });

  it('create: moves the creator too — ended counts + preview agree, Personal mandate revoked', async () => {
    const ida = await newActor('ida-d3b');
    const profile = await newProfile(ida.user.id, {});
    const authzId = await grant(ida, profile, { bounds: {} });

    const preview = await createPreview(ida);
    expect(preview.body.personalMandates).toHaveLength(1);
    expect(preview.body.pendingPersonalProposals).toBe(0);

    const createRes = await createTeam(ida, 'Team D3B');
    expect(createRes.status).toBe(201);
    expect(createRes.body.ended).toEqual({ mandates: 1, proposals: 0 });

    expect(await getAuthzRevocation(authzId)).not.toBeNull();
  });
});

// ─── Decision 4: Personal paused while active in a team ───────────────────────

describe('decision 4 — Personal is paused while the account is active in a team', () => {
  /**
   * Builds the exact gap decision 4/WS2 defend against: an account active in
   * a team that STILL has a live (unrevoked) Personal mandate — bypassing
   * the join/create routes' decision-3 side effects on purpose, via a direct
   * store-level `joinGroup`, so the refusal under test is PERSONAL_PAUSED
   * itself, not MANDATE_REVOKED arriving first.
   */
  async function mixedAccount(name: string) {
    const actor = await newActor(name);
    const profile = await newProfile(actor.user.id, {});
    const automaticId = await grant(actor, profile, { bounds: {} });
    const reviewId = await grant(actor, profile, { bounds: {}, commitmentMode: 'review' });

    const teamAdmin = await newActor(`${name}-admin`);
    const { group: team, inviteCode } = await createGroup(`${name} Team`, teamAdmin.user.id);
    await joinGroup(inviteCode, actor.user.id); // bypasses decision 3's side effects

    return { actor, profile, automaticId, reviewId, team };
  }

  it('refuses a NEW Personal mandate with PERSONAL_PAUSED, naming the team', async () => {
    const { actor, profile } = await mixedAccount('lenny-d4a');
    const res = await attest(actor, profile, { bounds: {} }); // defaults to actor.group.id (Personal)
    expect(res.status).toBe(403);
    expect(code(res)).toBe('PERSONAL_PAUSED');
    expect(res.body.errors[0].message).toContain('Team');
  });

  it('refuses a NEW Personal proposal with PERSONAL_PAUSED (proposals route\'s own plain error shape)', async () => {
    const { actor, profile, reviewId } = await mixedAccount('lenny-d4b');
    const res = await propose(actor, reviewId, profile);
    expect(res.status).toBe(403);
    expect(res.body.code).toBe('PERSONAL_PAUSED');
  });

  it('refuses a NEW ticket on a Personal mandate with PERSONAL_PAUSED', async () => {
    const { actor, profile, automaticId } = await mixedAccount('lenny-d4c');
    const res = await ticket(actor, { authorizationId: automaticId, profile, idempotencyKey: uid('idem') });
    expect(res.status).toBe(403);
    expect(code(res)).toBe('PERSONAL_PAUSED');
  });

  it('does NOT refuse a mandate created under the active TEAM (only Personal is paused)', async () => {
    const { actor, team } = await mixedAccount('lenny-d4d');
    const profile = await newProfile(team.createdBy, {});
    const { setProfileConfig } = await import('../../lib/profile-config-store');
    await setProfileConfig(team.id, profile.id, { approvers: [actor.user.id] });
    const res = await attest(actor, profile, { bounds: {}, groupId: team.id });
    expect(res.status).toBe(201);
  });
});

// ─── Decision 5: leaving resumes Personal ──────────────────────────────────────

describe('decision 5 — leaving a team makes Personal usable again', () => {
  it('after leave, a new Personal mandate can be created again', async () => {
    const admin = await newActor('admin-d5a');
    const mia = await newActor('mia-d5a');
    const { group, inviteCode } = await createGroup('Team D5A', admin.user.id);
    await requestJoin(mia, inviteCode);
    await decideJoinRequest(admin, group.id, mia.user.id, 'confirm');

    const profile = await newProfile(mia.user.id, {});
    const pausedRes = await attest(mia, profile, { bounds: {} });
    expect(pausedRes.status).toBe(403);

    const leaveRes = await leaveGroup(mia, group.id);
    expect(leaveRes.status).toBe(200);

    const resumedRes = await attest(mia, profile, { bounds: {} });
    expect(resumedRes.status).toBe(201);
  });
});

// ─── Decision 6 (WS2) — gateway lists are scoped to the active workspace ──────

describe('decision 6 (WS2) — a gateway only lists/uses the active workspace', () => {
  it('GET /api/mandates/mine drops a Personal mandate from the list once active in a team', async () => {
    const admin = await newActor('admin-d6a');
    const nora = await newActor('nora-d6a');
    const profile = await newProfile(nora.user.id, {});
    const personalId = await grant(nora, profile, { bounds: {} });

    const before = await listMine(nora);
    expect(before.body.mandates.map((m: { authorization_id: string }) => m.authorization_id)).toContain(personalId);

    const { group, inviteCode } = await createGroup('Team D6A', admin.user.id);
    await requestJoin(nora, inviteCode);
    await decideJoinRequest(admin, group.id, nora.user.id, 'confirm');

    const after = await listMine(nora);
    expect(after.body.mandates.map((m: { authorization_id: string }) => m.authorization_id)).not.toContain(personalId);
  });

  it('GET /api/proposals?status=committed drops a Personal COMMITTED proposal once active in a team (decision 3 only rejects PENDING ones — this is the residue WS2 defends against)', async () => {
    const admin = await newActor('admin-d6b');
    const oscar = await newActor('oscar-d6b');
    const profile = await newProfile(oscar.user.id, {});
    const authzId = await grant(oscar, profile, { bounds: {}, commitmentMode: 'review' });
    const proposalId = (await propose(oscar, authzId, profile)).body.proposal.id;
    await resolve(oscar, proposalId, 'commit');

    const committedBefore = await listProposals(oscar, 'status=committed');
    expect(committedBefore.body.proposals.map((p: { id: string }) => p.id)).toContain(proposalId);

    const { group, inviteCode } = await createGroup('Team D6B', admin.user.id);
    await requestJoin(oscar, inviteCode);
    await decideJoinRequest(admin, group.id, oscar.user.id, 'confirm');

    // Decision 3 only rejects PENDING proposals — this one is already
    // 'committed' and is untouched by the move. WS2's active-workspace
    // filter is the only thing keeping it off the list now.
    const stillCommitted = await getProposal(proposalId);
    expect(stillCommitted!.status).toBe('committed');

    const committedAfter = await listProposals(oscar, 'status=committed');
    expect(committedAfter.body.proposals.map((p: { id: string }) => p.id)).not.toContain(proposalId);
  });
});

// ─── Follow-up 1 (coordinator review) — GET /api/proposals?approver=me ───────
// is scoped to the active workspace: leaving/removal hides a team's
// approver entries even though pending_approvers still names the caller.

describe('follow-up 1 — GET /api/proposals?approver=me is scoped to the active workspace', () => {
  async function teamApproverProposal(name: string) {
    const admin = await newActor(`${name}-admin`);
    const approver = await newActor(`${name}-approver`);
    const { group: team, inviteCode } = await createGroup(`${name} Team`, admin.user.id);
    await joinGroup(inviteCode, approver.user.id);

    const profile = await newProfile(admin.user.id, {});
    const { setProfileConfig } = await import('../../lib/profile-config-store');
    await setProfileConfig(team.id, profile.id, { approvers: [admin.user.id] });
    const authzId = await grant(admin, profile, { bounds: {}, groupId: team.id });
    const proposalId = (
      await propose(admin, authzId, profile, { pending_approvers: [approver.user.id] })
    ).body.proposal.id as string;

    return { admin, approver, team, proposalId };
  }

  it('leaving the team hides the approver entry, even though pending_approvers still names the caller', async () => {
    const { approver, team, proposalId } = await teamApproverProposal('f1a');

    const before = await listProposals(approver, 'approver=me');
    expect(before.body.proposals.map((p: { id: string }) => p.id)).toContain(proposalId);

    const leaveRes = await leaveGroup(approver, team.id);
    expect(leaveRes.status).toBe(200);

    const after = await listProposals(approver, 'approver=me');
    expect(after.body.proposals.map((p: { id: string }) => p.id)).not.toContain(proposalId);
  });

  it('being disabled (removed) by the admin hides it the same way', async () => {
    const { admin, approver, team, proposalId } = await teamApproverProposal('f1b');

    await disableMember(team.id, approver.user.id, admin.user.id);

    const after = await listProposals(approver, 'approver=me');
    expect(after.body.proposals.map((p: { id: string }) => p.id)).not.toContain(proposalId);
  });

  it('still sees it while an active member of the team that owns the mandate', async () => {
    const { approver, proposalId } = await teamApproverProposal('f1c');
    const r = await listProposals(approver, 'approver=me');
    expect(r.body.proposals.map((p: { id: string }) => p.id)).toContain(proposalId);
  });
});

// ─── Follow-up 2 (coordinator review) — a pending request does not outlive ───
// the account becoming active elsewhere.

describe('follow-up 2 — a pending join request is cleaned up once the account moves on', () => {
  it('creating a team deletes the caller\'s own pending request to join a DIFFERENT team', async () => {
    const xAdmin = await newActor('f2a-x-admin');
    const gus = await newActor('f2a-gus');
    const { inviteCode: invX } = await createGroup('Team F2A-X', xAdmin.user.id);

    const reqRes = await requestJoin(gus, invX);
    expect(reqRes.status).toBe(202);
    expect(await getJoinRequestForUser(gus.user.id)).not.toBeNull();

    const createRes = await createTeam(gus, 'Team F2A-Y');
    expect(createRes.status).toBe(201);

    expect(await getJoinRequestForUser(gus.user.id)).toBeNull();
    const me = await groupsMe(gus);
    expect(me.body.pendingRequest).toBeNull();
    expect(me.body.group.name).toBe('Team F2A-Y'); // moved to the team they created
  });

  it('confirm on a stale request (requester became active elsewhere since requesting) deletes it and refuses', async () => {
    const xAdmin = await newActor('f2b-x-admin');
    const zAdmin = await newActor('f2b-z-admin');
    const hana = await newActor('f2b-hana');
    const { group: teamX, inviteCode: invX } = await createGroup('Team F2B-X', xAdmin.user.id);
    const { inviteCode: invZ } = await createGroup('Team F2B-Z', zAdmin.user.id);

    const reqRes = await requestJoin(hana, invX);
    expect(reqRes.status).toBe(202);

    // Simulate the race this defends against: hana becomes active in a
    // DIFFERENT team via a path that doesn't go through this request (here,
    // a direct store join — the same bypass used elsewhere in this suite to
    // isolate one check at a time).
    await joinGroup(invZ, hana.user.id);

    const confirmRes = await decideJoinRequest(xAdmin, teamX.id, hana.user.id, 'confirm');
    expect(confirmRes.status).toBe(409);

    // The stale request must not stay listed for Team X's admin.
    expect(await getJoinRequestForUser(hana.user.id)).toBeNull();
    const requests = await listJoinRequests(xAdmin, teamX.id);
    expect(requests.body.requests).toEqual([]);
  });
});
