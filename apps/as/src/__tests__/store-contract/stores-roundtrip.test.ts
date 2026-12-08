/**
 * SEAM 6 — the smaller stores: round-trip + their main refusals.
 *
 * Breadth over depth: users, groups, community profiles, (deprecated) group
 * limits, path domains, profile config, registration (pending / waitlist /
 * invites / login tokens / resend cooldown), E2EE public keys, rate limit.
 * Each store is exercised only through its exports.
 */
import { describe, it, expect } from 'vitest';
import type { AgentProfile } from '@humanagencyp/hap-core';
import { newActor, newProfile, uid } from './harness';
import {
  registerUser,
  generateApiKey,
  getUserById,
  getUserByEmail,
  getUserByApiKey,
  renewApiKey,
  updateUser,
  deleteUser,
  getAllUsers,
} from '../../lib/users';
import {
  createGroup,
  createPersonalWorkspace,
  getPersonalGroup,
  getGroup,
  joinGroup,
  getGroupMember,
  getGroupMembers,
  resolveInviteCode,
  regenerateInviteCode,
  getActiveTeamMembership,
  disableMember,
  reactivateMember,
  transferAdmin,
  setMemberDomains,
  removeMember,
  deleteGroup,
  getUserGroups,
  getAllGroups,
} from '../../lib/groups-store';
import { createCommunityProfile, getCommunityProfile, listAllProfiles, resolveProfile } from '../../lib/profiles-store';
import { getGroupLimits, setGroupLimits, deleteGroupLimits, getProfileLimits } from '../../lib/limits-store';
import {
  getGroupPathDomains,
  setGroupPathDomains,
  deleteGroupPathDomains,
  getProfileDomains,
  getPathDomains,
  type GroupPathDomains,
} from '../../lib/path-domains-store';
import {
  getProfileConfig,
  setProfileConfig,
  deleteProfileConfig,
  deleteAllProfileConfigsForGroup,
} from '../../lib/profile-config-store';
import {
  createPendingRegistration,
  getPendingRegistration,
  getPendingTokenByEmail,
  hasPendingRegistration,
  deletePendingRegistration,
  deletePendingByEmail,
  getPendingRegistrations,
  addToWaitlist,
  getWaitlistEntry,
  getWaitlist,
  updateWaitlistEntry,
  removeWaitlistEntry,
  createInviteCode,
  validateInviteCode,
  consumeInviteCode,
  getAllInviteCodes,
  createLoginToken,
  consumeLoginToken,
  resendCooldownRemaining,
  startResendCooldown,
} from '../../lib/registration-store';
import { setPubkey, getPubkey, deletePubkey, getPubkeysForUsers } from '../../lib/pubkey-store';
import { rateLimit } from '../../lib/rate-limit';

const email = (p = 'u') => `${uid(p)}@contract.test`;

// ─── users ────────────────────────────────────────────────────────────────────

describe('users', () => {
  it('register → readable by id and email; no API key until generated', async () => {
    const e = email();
    const { user } = await registerUser('Ann', e);
    expect(await getUserById(user.id)).toEqual(user);
    expect(await getUserByEmail(e)).toEqual(user);
    expect(user).toMatchObject({ name: 'Ann', email: e, status: 'active', apiKeyHash: '' });
  });

  it('REFUSES a duplicate email', async () => {
    const e = email();
    await registerUser('Ann', e);
    await expect(registerUser('Other', e)).rejects.toThrow(/already registered/);
  });

  it('generateApiKey: key resolves to the user; a second generate is REFUSED', async () => {
    const { user } = await registerUser('Ann', email());
    const key = await generateApiKey(user.id);
    expect((await getUserByApiKey(key))?.id).toBe(user.id);
    await expect(generateApiKey(user.id)).rejects.toThrow(/already generated/);
    expect((await getUserByApiKey(key))?.id).toBe(user.id);
  });

  it('REFUSES generate / renew for an unknown user', async () => {
    await expect(generateApiKey(uid('nobody'))).rejects.toThrow(/not found/i);
    await expect(renewApiKey(uid('nobody'))).rejects.toThrow(/not found/i);
  });

  it('REFUSES a wrong API key, and the empty key of an account that never generated one', async () => {
    await registerUser('Ann', email());
    expect(await getUserByApiKey(uid('wrong'))).toBeUndefined();
    expect(await getUserByApiKey('')).toBeUndefined();
  });

  it('updateUser persists status and identity across every lookup', async () => {
    const a = await newActor();
    const identity = { verified_name: 'Ann Example', method: 'as_vouched' as const, trust_root: 'as' as const, verifier: 'suveren', verified_at: 1 };
    const u = await updateUser(a.user.id, { status: 'suspended', identity });
    expect(u).toMatchObject({ status: 'suspended', identity });
    expect((await getUserById(a.user.id))?.identity).toEqual(identity);
    expect((await getUserByEmail(a.user.email))?.status).toBe('suspended');
  });

  it('REFUSES update / delete of an unknown user', async () => {
    expect(await updateUser(uid('nobody'), { status: 'active' })).toBeNull();
    expect(await deleteUser(uid('nobody'))).toBe(false);
  });

  it('delete removes every lookup and all group memberships', async () => {
    const owner = await newActor('owner');
    const a = await newActor();
    const { group, inviteCode } = await createGroup('T', owner.user.id);
    await joinGroup(inviteCode, a.user.id);
    await deleteUser(a.user.id);
    expect(await getUserById(a.user.id)).toBeUndefined();
    expect(await getUserByEmail(a.user.email)).toBeUndefined();
    expect(await getGroupMember(group.id, a.user.id)).toBeNull();
    expect((await getGroupMembers(group.id)).map(m => m.userId)).not.toContain(a.user.id);
  });

  it('getAllUsers lists registered users', async () => {
    const a = await newActor();
    expect((await getAllUsers()).map(u => u.id)).toContain(a.user.id);
  });
});

// ─── groups ───────────────────────────────────────────────────────────────────

describe('groups', () => {
  it('createGroup: creator is a member, group readable, invite resolves', async () => {
    const a = await newActor();
    const { group, inviteCode } = await createGroup('Team', a.user.id);
    expect(await getGroup(group.id)).toEqual(group);
    expect(await getGroupMember(group.id, a.user.id)).toMatchObject({ groupId: group.id, userId: a.user.id });
    expect(await resolveInviteCode(inviteCode)).toBe(group.id);
    expect((await getUserGroups(a.user.id)).map(g => g.id)).toContain(group.id);
  });

  it('personal workspace is created once (idempotent) and found by owner', async () => {
    const { user } = await registerUser('P', email());
    const g1 = await createPersonalWorkspace(user.id, 'P');
    const g2 = await createPersonalWorkspace(user.id, 'P');
    expect(g2).toEqual(g1);
    expect(await getPersonalGroup(user.id)).toEqual(g1);
    expect(g1).toMatchObject({ isPersonal: true, ownerUserId: user.id, allowLazyEnable: true });
    expect((await getGroupMember(g1.id, user.id))?.domains).toEqual(['owner']);
    expect((await getUserGroups(user.id)).filter(g => g.isPersonal)).toHaveLength(1);
  });

  it('join via invite: member with domains [userId]; joining twice does not duplicate', async () => {
    const a = await newActor();
    const b = await newActor();
    const { group, inviteCode } = await createGroup('T', a.user.id);
    const j1 = await joinGroup(inviteCode, b.user.id);
    const j2 = await joinGroup(inviteCode, b.user.id);
    expect(j1?.member.domains).toEqual([b.user.id]);
    expect(j2?.member).toEqual(j1?.member);
    expect((await getGroupMembers(group.id)).filter(m => m.userId === b.user.id)).toHaveLength(1);
  });

  it('REFUSES an unknown invite code', async () => {
    const b = await newActor();
    expect(await joinGroup(uid('code'), b.user.id)).toBeNull();
    expect(await resolveInviteCode(uid('code'))).toBeNull();
  });

  it('REFUSES the old code after regeneration, and an expired new code', async () => {
    const a = await newActor();
    const b = await newActor();
    const { group, inviteCode } = await createGroup('T', a.user.id);
    const { inviteCode: fresh } = await regenerateInviteCode(group.id, -60);
    expect(await resolveInviteCode(inviteCode)).toBeNull();
    expect(await joinGroup(inviteCode, b.user.id)).toBeNull();
    expect(await joinGroup(fresh, b.user.id)).toBeNull(); // expired
    expect(await getGroupMember(group.id, b.user.id)).toBeNull();
  });

  it('REFUSES regenerating the invite of an unknown group', async () => {
    await expect(regenerateInviteCode(uid('grp'))).rejects.toThrow(/not found/i);
  });

  it('disable / reactivate / setMemberDomains / transferAdmin persist', async () => {
    const a = await newActor();
    const b = await newActor();
    const { group, inviteCode } = await createGroup('T', a.user.id);
    await joinGroup(inviteCode, b.user.id);
    await disableMember(group.id, b.user.id, a.user.id);
    expect(await getGroupMember(group.id, b.user.id)).toMatchObject({ status: 'disabled', disabledBy: a.user.id });
    expect(await getActiveTeamMembership(b.user.id)).toBeNull();
    await reactivateMember(group.id, b.user.id);
    const m = await getGroupMember(group.id, b.user.id);
    expect(m?.status).toBe('active');
    expect(m?.disabledBy).toBeUndefined();
    expect((await getActiveTeamMembership(b.user.id))?.group.id).toBe(group.id);
    await setMemberDomains(group.id, b.user.id, ['finance']);
    expect((await getGroupMember(group.id, b.user.id))?.domains).toEqual(['finance']);
    await transferAdmin(group.id, b.user.id);
    expect((await getGroup(group.id))?.createdBy).toBe(b.user.id);
  });

  it('REFUSES member / admin changes on unknown groups or members (null, nothing created)', async () => {
    const a = await newActor();
    const g = uid('grp');
    expect(await disableMember(g, a.user.id, 'x')).toBeNull();
    expect(await reactivateMember(g, a.user.id)).toBeNull();
    expect(await setMemberDomains(g, a.user.id, ['x'])).toBeNull();
    expect(await transferAdmin(g, a.user.id)).toBeNull();
    expect(await getGroupMember(g, a.user.id)).toBeNull();
    expect(await getGroup(g)).toBeNull();
  });

  it('removeMember removes membership both ways', async () => {
    const a = await newActor();
    const b = await newActor();
    const { group, inviteCode } = await createGroup('T', a.user.id);
    await joinGroup(inviteCode, b.user.id);
    await removeMember(group.id, b.user.id);
    expect(await getGroupMember(group.id, b.user.id)).toBeNull();
    expect((await getUserGroups(b.user.id)).map(g => g.id)).not.toContain(group.id);
  });

  it('REFUSES to delete a personal workspace or an unknown group', async () => {
    const a = await newActor();
    expect(await deleteGroup(a.group.id, a.user.id)).toBe(false);
    expect(await getGroup(a.group.id)).not.toBeNull();
    expect(await deleteGroup(uid('grp'), a.user.id)).toBe(false);
  });

  it('deleteGroup removes the group, memberships, invite and its profile configs', async () => {
    const a = await newActor();
    const b = await newActor();
    const { group, inviteCode } = await createGroup('T', a.user.id);
    await joinGroup(inviteCode, b.user.id);
    await setProfileConfig(group.id, 'p1', { approvers: [a.user.id] });
    expect(await deleteGroup(group.id, a.user.id)).toBe(true);
    expect(await getGroup(group.id)).toBeNull();
    expect(await getGroupMember(group.id, b.user.id)).toBeNull();
    expect((await getUserGroups(b.user.id)).map(g => g.id)).not.toContain(group.id);
    expect(await resolveInviteCode(inviteCode)).toBeNull();
    expect(await getProfileConfig(group.id, 'p1')).toBeNull();
  });

  it('getAllGroups includes personal and team groups', async () => {
    const a = await newActor();
    const { group } = await createGroup('T', a.user.id);
    const ids = (await getAllGroups()).map(g => g.id);
    expect(ids).toEqual(expect.arrayContaining([a.group.id, group.id]));
  });
});

// ─── community profiles ───────────────────────────────────────────────────────

describe('community profiles', () => {
  it('create → get → resolveProfile returns the same profile', async () => {
    const a = await newActor();
    const p = await newProfile(a.user.id, { x_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] } });
    expect(await getCommunityProfile(p.id)).toEqual(p);
    expect(await resolveProfile(p.id)).toEqual(p);
  });

  it('REFUSES a duplicate id', async () => {
    const a = await newActor();
    const p = await newProfile(a.user.id, { x_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] } });
    await expect(createCommunityProfile({ ...p }, a.user.id)).rejects.toThrow(/already exists/);
  });

  it('REFUSES an invalid profile (ttl.max above 24 h) and stores nothing', async () => {
    const a = await newActor();
    const id = `community/${a.user.id}/${uid('bad')}`;
    const bad = {
      id, version: '0.4', description: 'x', requiredGates: ['intent'],
      boundsSchema: { fields: {}, keyOrder: [] }, executionContextSchema: { fields: {} },
      ttl: { default: 60, max: 999_999 },
    } as unknown as AgentProfile;
    await expect(createCommunityProfile(bad, a.user.id)).rejects.toThrow(/Invalid profile/);
    expect(await getCommunityProfile(id)).toBeNull();
  });

  it('REFUSES a profile in another user\'s namespace', async () => {
    const a = await newActor();
    const b = await newActor();
    const p = {
      id: `community/${b.user.id}/${uid('p')}`, version: '0.4', description: 'x', requiredGates: ['intent'],
      boundsSchema: { fields: {}, keyOrder: [] }, executionContextSchema: { fields: {} },
      ttl: { default: 60, max: 600 },
    } as unknown as AgentProfile;
    await expect(createCommunityProfile(p, a.user.id)).rejects.toThrow(/must start with/);
  });

  it('listing by author returns only that author\'s profiles', async () => {
    const a = await newActor();
    const b = await newActor();
    const pa = await newProfile(a.user.id, { x_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] } });
    const pb = await newProfile(b.user.id, { x_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] } });
    const ids = (await listAllProfiles({ type: 'community', author: a.user.id })).map(p => p.id);
    expect(ids).toEqual([pa.id]);
    expect((await listAllProfiles({ type: 'community' })).map(p => p.id)).toEqual(expect.arrayContaining([pa.id, pb.id]));
  });

  it('unknown profile resolves to undefined', async () => {
    expect(await resolveProfile(`community/nobody/${uid('p')}`)).toBeUndefined();
  });
});

// ─── limits / path domains / profile config ───────────────────────────────────

describe('group limits (deprecated store, still read by the receipt route)', () => {
  it('round-trips; unset reads as {} / null', async () => {
    const g = uid('grp');
    expect(await getGroupLimits(g)).toEqual({});
    expect(await getProfileLimits(g, 'p')).toBeNull();
    await setGroupLimits(g, { p: { amount_daily_max: 100 } });
    expect(await getProfileLimits(g, 'p')).toEqual({ amount_daily_max: 100 });
    expect(await getProfileLimits(g, 'other')).toBeNull();
    await deleteGroupLimits(g);
    expect(await getGroupLimits(g)).toEqual({});
  });

  it('limits never leak across groups', async () => {
    const g1 = uid('grp');
    await setGroupLimits(g1, { p: { x: 1 } });
    expect(await getProfileLimits(uid('grp'), 'p')).toBeNull();
  });
});

describe('path domains', () => {
  it('flat profile-level entry round-trips', async () => {
    const g = uid('grp');
    const d = { p: ['owner'] } as unknown as GroupPathDomains;
    await setGroupPathDomains(g, d);
    expect(await getGroupPathDomains(g)).toEqual(d);
    expect(await getProfileDomains(g, 'p')).toEqual(['owner']);
  });

  it('legacy path-level entries aggregate to unique domains', async () => {
    const g = uid('grp');
    await setGroupPathDomains(g, { p: { routine: ['finance'], reviewed: ['finance', 'compliance'] } });
    expect((await getProfileDomains(g, 'p'))?.sort()).toEqual(['compliance', 'finance']);
    expect(await getPathDomains(g, 'p', 'routine')).toEqual(['finance']);
    expect(await getPathDomains(g, 'p', 'none')).toBeNull();
  });

  it('REFUSES (null) for an unconfigured profile, an empty list, or after delete', async () => {
    const g = uid('grp');
    expect(await getProfileDomains(g, 'p')).toBeNull();
    await setGroupPathDomains(g, { p: [] } as unknown as GroupPathDomains);
    expect(await getProfileDomains(g, 'p')).toBeNull();
    await deleteGroupPathDomains(g);
    expect(await getGroupPathDomains(g)).toEqual({});
  });
});

describe('profile config', () => {
  it('set / get / replace / delete — normalized (grantors defaults to approvers, approvals to 1, a bare cap number to kind "approval")', async () => {
    const g = uid('grp');
    expect(await getProfileConfig(g, 'p')).toBeNull();
    await setProfileConfig(g, 'p', { approvers: ['a'], caps: { x: 5 } });
    expect(await getProfileConfig(g, 'p')).toEqual({
      approvers: ['a'],
      approvals: 1,
      caps: { x: { value: 5, kind: 'approval' } },
    });
    await setProfileConfig(g, 'p', { approvers: ['b'] });
    expect(await getProfileConfig(g, 'p')).toEqual({ approvers: ['b'], approvals: 1 });
    await deleteProfileConfig(g, 'p');
    expect(await getProfileConfig(g, 'p')).toBeNull();
  });

  it('deleteAllProfileConfigsForGroup removes only that group\'s configs (prefix-safe)', async () => {
    const g = uid('grp');
    const neighbour = `${g}x`; // shares the prefix
    await setProfileConfig(g, 'p1', { approvers: ['a'] });
    await setProfileConfig(g, 'p2', { approvers: ['a'] });
    await setProfileConfig(neighbour, 'p1', { approvers: ['n'] });
    await deleteAllProfileConfigsForGroup(g);
    expect(await getProfileConfig(g, 'p1')).toBeNull();
    expect(await getProfileConfig(g, 'p2')).toBeNull();
    expect(await getProfileConfig(neighbour, 'p1')).toEqual({ approvers: ['n'], approvals: 1 });
  });

  it('profile ids containing ":" and "/" do not collide', async () => {
    const g = uid('grp');
    await setProfileConfig(g, 'community/u/a:b', { approvers: ['1'] });
    await setProfileConfig(g, 'community/u/a', { approvers: ['2'] });
    expect(await getProfileConfig(g, 'community/u/a:b')).toEqual({ approvers: ['1'], approvals: 1 });
    expect(await getProfileConfig(g, 'community/u/a')).toEqual({ approvers: ['2'], approvals: 1 });
  });
});

// ─── registration ─────────────────────────────────────────────────────────────

describe('registration: pending verifications', () => {
  it('create → by token, by email (case-insensitive), listed; delete clears both', async () => {
    const e = email('Reg').toUpperCase();
    const token = await createPendingRegistration(e, 'Reg', undefined, 'evaluating', 'note', { company: 'Acme', companySize: 'lt50' });
    const p = await getPendingRegistration(token);
    expect(p).toMatchObject({ token, email: e.toLowerCase(), name: 'Reg', purpose: 'evaluating', purposeNote: 'note', details: { company: 'Acme', companySize: 'lt50' } });
    expect(await getPendingTokenByEmail(e.toLowerCase())).toBe(token);
    expect(await hasPendingRegistration(e)).toBe(true);
    expect((await getPendingRegistrations()).map(x => x.token)).toContain(token);
    await deletePendingRegistration(token, e);
    expect(await getPendingRegistration(token)).toBeNull();
    expect(await hasPendingRegistration(e)).toBe(false);
  });

  it('deletePendingByEmail clears the record', async () => {
    const e = email();
    const token = await createPendingRegistration(e, 'X');
    await deletePendingByEmail(e);
    expect(await getPendingRegistration(token)).toBeNull();
  });

  it('REFUSES an unknown token / email', async () => {
    expect(await getPendingRegistration(uid('tok'))).toBeNull();
    expect(await getPendingTokenByEmail(email())).toBeNull();
    expect(await hasPendingRegistration(email())).toBe(false);
  });

  it('resend cooldown: 0 before, >0 after start, per email', async () => {
    const e = email();
    expect(await resendCooldownRemaining(e)).toBe(0);
    await startResendCooldown(e);
    const left = await resendCooldownRemaining(e);
    expect(left).toBeGreaterThan(0);
    expect(left).toBeLessThanOrEqual(300);
    expect(await resendCooldownRemaining(email())).toBe(0);
  });
});

describe('registration: waitlist', () => {
  it('add → get (case-insensitive) → update → remove', async () => {
    const e = email('W');
    const entry = await addToWaitlist(e.toUpperCase(), 'W', 'organization');
    expect(entry.status).toBe('pending');
    expect(await getWaitlistEntry(e)).toEqual(entry);
    await updateWaitlistEntry(e, { status: 'approved', approvedBy: 'admin', approvedAt: 5 });
    expect(await getWaitlistEntry(e)).toMatchObject({ status: 'approved', approvedBy: 'admin', approvedAt: 5, name: 'W' });
    expect((await getWaitlist()).map(x => x.email)).toContain(e.toLowerCase());
    await removeWaitlistEntry(e);
    expect(await getWaitlistEntry(e)).toBeNull();
    expect((await getWaitlist()).map(x => x.email)).not.toContain(e.toLowerCase());
  });

  it('REFUSES to create an entry by updating an unknown email', async () => {
    const e = email();
    await updateWaitlistEntry(e, { status: 'approved' });
    expect(await getWaitlistEntry(e)).toBeNull();
  });

  it('the list is ordered oldest verification first', async () => {
    const list = await getWaitlist();
    for (let i = 1; i < list.length; i++) expect(list[i].emailVerifiedAt).toBeGreaterThanOrEqual(list[i - 1].emailVerifiedAt);
  });
});

describe('registration: invite codes and login tokens', () => {
  it('invite validates (any case) until maxUses is reached, then is REFUSED', async () => {
    const inv = await createInviteCode('admin', { maxUses: 2 });
    expect((await validateInviteCode(inv.code.toLowerCase()))?.code).toBe(inv.code);
    await consumeInviteCode(inv.code, 'A@x.test');
    expect(await validateInviteCode(inv.code)).not.toBeNull();
    await consumeInviteCode(inv.code.toLowerCase(), 'b@x.test');
    expect(await validateInviteCode(inv.code)).toBeNull();
    const all = await getAllInviteCodes();
    expect(all.find(i => i.code === inv.code)).toMatchObject({ usedCount: 2, usedBy: ['a@x.test', 'b@x.test'] });
  });

  it('REFUSES an expired invite and an unknown code; consuming an unknown code creates nothing', async () => {
    const inv = await createInviteCode('admin', { expiresInHours: -1 });
    expect(await validateInviteCode(inv.code)).toBeNull();
    const ghost = uid('X').slice(0, 8).toUpperCase();
    await consumeInviteCode(ghost, 'a@x.test');
    expect(await validateInviteCode(ghost)).toBeNull();
    expect((await getAllInviteCodes()).map(i => i.code)).not.toContain(ghost);
  });

  it('a login token is consumed exactly once', async () => {
    const token = await createLoginToken('user-1');
    expect(await consumeLoginToken(token)).toBe('user-1');
    expect(await consumeLoginToken(token)).toBeNull();
    expect(await consumeLoginToken(uid('tok'))).toBeNull();
  });

  // In memory this is synchronous; against Postgres a consume must be a single
  // DELETE … RETURNING (or equivalent) so a token cannot log in twice.
  it('parallel consumes of one login token → exactly one gets the user', async () => {
    const token = await createLoginToken('user-2');
    const rs = await Promise.all(Array.from({ length: 5 }, () => consumeLoginToken(token)));
    expect(rs.filter(r => r === 'user-2')).toHaveLength(1);
  });
});

// ─── pubkeys / rate limit ─────────────────────────────────────────────────────

describe('E2EE public keys', () => {
  it('set / overwrite / get / delete; batch omits users without a key', async () => {
    const u1 = uid('u');
    const u2 = uid('u');
    await setPubkey(u1, 'k1');
    await setPubkey(u1, 'k1b');
    expect(await getPubkey(u1)).toBe('k1b');
    expect(await getPubkeysForUsers([u1, u2])).toEqual({ [u1]: 'k1b' });
    await deletePubkey(u1);
    expect(await getPubkey(u1)).toBeNull();
    expect(await getPubkeysForUsers([u1])).toEqual({});
  });
});

describe('rate limit', () => {
  it('allows `limit` hits per window, REFUSES the next, keys are independent', async () => {
    const k = uid('ip');
    const rs = [];
    for (let i = 0; i < 4; i++) rs.push(await rateLimit(k, 3, 60));
    expect(rs.map(r => r.ok)).toEqual([true, true, true, false]);
    expect(rs[3].retryAfter).toBeGreaterThan(0);
    expect((await rateLimit(uid('ip'), 3, 60)).ok).toBe(true);
  });
});
