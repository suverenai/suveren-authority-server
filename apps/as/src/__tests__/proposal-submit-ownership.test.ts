/**
 * POST /api/proposals — only the mandate's owner files under it (security review A3-1; before: also any active member of
 * its group), and `created_by` may name only the caller or the mandate's owner.
 * Before: any signed-in account could file a proposal under another account's mandate.
 */
import { describe, it, expect } from 'vitest';
import { newActor, newProfile, grant, propose } from './store-contract/harness';
import { addMemberDirect, disableMember, createGroup } from '../lib/groups-store';
import { setProfileConfig } from '../lib/profile-config-store';
import { getProposal } from '../lib/proposal-store';

const BOUNDS = { charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] } } as never;

describe('POST /api/proposals — who may file under a mandate', () => {
  it('a stranger is refused, nothing is stored', async () => {
    const a = await newActor('owner');
    const b = await newActor('stranger');
    const profile = await newProfile(a.user.id, BOUNDS);
    const authId = await grant(a, profile, { bounds: { charge_daily_max: 50 }, commitmentMode: 'review' });
    const r = await propose(b, authId, profile, { pending_domains: ['owner'], created_by: a.user.id });
    expect(r.status).toBe(403);
    expect(r.body.code).toBe('NOT_AUTHORIZED_FOR_MANDATE');
    // approved 2026-12-29 (text round item 31.2 A), verbatim
    expect(r.body.error).toBe('Only the person who gave this mandate can ask for an action under it.');
  });

  it('the owner still files, and a named created_by that is someone else is replaced by the caller', async () => {
    const a = await newActor('owner');
    const b = await newActor('other');
    const profile = await newProfile(a.user.id, BOUNDS);
    const authId = await grant(a, profile, { bounds: { charge_daily_max: 50 }, commitmentMode: 'review' });
    const r = await propose(a, authId, profile, { pending_domains: ['owner'], created_by: b.user.id });
    expect(r.status).toBe(201);
    expect((await getProposal(r.body.proposal.id))!.createdBy).toBe(a.user.id);
    const none = await propose(a, authId, profile, { pending_domains: ['owner'] });
    expect(none.status).toBe(201);
    expect((await getProposal(none.body.proposal.id))!.createdBy).toBeUndefined();
  });

  // Security review A3-1: only the mandate's owner files under it. A teammate (active or not) is refused like an outsider.
  it('only the owner files under a team mandate; an active member, a disabled member and an outsider do not', async () => {
    const owner = await newActor('team-owner');
    const member = await newActor('team-member');
    const outsider = await newActor('team-outsider');
    const { group } = await createGroup('Team', owner.user.id);
    await addMemberDirect(group.id, member.user.id);
    const profile = await newProfile(owner.user.id, BOUNDS);
    await setProfileConfig(group.id, profile.id, { approvers: [owner.user.id], approvals: 1 });
    const authId = await grant(owner, profile, { bounds: { charge_daily_max: 50 }, commitmentMode: 'review', groupId: group.id });
    const ok = await propose(owner, authId, profile, { pending_domains: ['owner'], created_by: owner.user.id });
    expect(ok.status).toBe(201);
    expect((await getProposal(ok.body.proposal.id))!.createdBy).toBe(owner.user.id);
    // A third person in the body is replaced by the caller.
    const third = await propose(owner, authId, profile, { pending_domains: ['owner'], created_by: outsider.user.id });
    expect(third.status).toBe(201);
    expect((await getProposal(third.body.proposal.id))!.createdBy).toBe(owner.user.id);
    const byMember = await propose(member, authId, profile, { pending_domains: ['owner'], created_by: owner.user.id });
    expect(byMember.status).toBe(403);
    expect(byMember.body.code).toBe('NOT_AUTHORIZED_FOR_MANDATE');
    expect(byMember.body.error).toBe('Only the person who gave this mandate can ask for an action under it.');
    expect((await propose(outsider, authId, profile, { pending_domains: ['owner'] })).status).toBe(403);
    await disableMember(group.id, member.user.id, owner.user.id);
    expect((await propose(member, authId, profile, { pending_domains: ['owner'] })).status).toBe(403);
  });
});
