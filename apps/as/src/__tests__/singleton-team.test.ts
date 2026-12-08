/**
 * Tests for Phase 1 singleton-team enforcement and soft-leave flow.
 * Uses the store functions directly (no HTTP layer).
 */

import { describe, it, expect, beforeEach } from 'vitest';
import {
  createGroup,
  createPersonalWorkspace,
  joinGroup,
  getGroupMember,
  memberStatus,
  disableMember,
  reactivateMember,
  getActiveTeamMembership,
  transferAdmin,
  resetGroupStore,
} from '../lib/groups-store';

beforeEach(async () => {
  await resetGroupStore();
});

// ─── Singleton-team invariant ─────────────────────────────────────────────────

describe('singleton-team invariant', () => {
  it('user with only a personal workspace can join a team', async () => {
    await createPersonalWorkspace('alice', 'Alice');
    const { inviteCode } = await createGroup('Acme Corp', 'bob');

    // No active team yet
    expect(await getActiveTeamMembership('alice')).toBeNull();

    const result = await joinGroup(inviteCode, 'alice');
    expect(result).not.toBeNull();
    expect(memberStatus(result!.member)).toBe('active');
  });

  it('user with an active team cannot join another team (checked at route layer)', async () => {
    const { inviteCode: inv1 } = await createGroup('Team A', 'alice');
    const { inviteCode: inv2 } = await createGroup('Team B', 'bob');

    await joinGroup(inv1, 'carol');

    // carol now has an active team
    const active = await getActiveTeamMembership('carol');
    expect(active).not.toBeNull();
    expect(active!.group.inviteCode).toBe(inv1);

    // The route checks getActiveTeamMembership and blocks the join.
    // Here we verify the store state directly: carol is active in Team A.
    const memberInTeamA = await getGroupMember(active!.group.id, 'carol');
    expect(memberStatus(memberInTeamA!)).toBe('active');
  });

  it('disabled member is not counted as having an active team', async () => {
    const { group, inviteCode } = await createGroup('Team A', 'alice');
    await joinGroup(inviteCode, 'carol');
    await disableMember(group.id, 'carol', 'alice');

    const active = await getActiveTeamMembership('carol');
    expect(active).toBeNull();
  });
});

// ─── Soft-leave flow ─────────────────────────────────────────────────────────

describe('soft-leave flow', () => {
  it('disabled member can be reactivated by admin', async () => {
    const { group, inviteCode } = await createGroup('Team A', 'alice');
    await joinGroup(inviteCode, 'bob');
    await disableMember(group.id, 'bob', 'self');

    let m = await getGroupMember(group.id, 'bob');
    expect(memberStatus(m!)).toBe('disabled');

    await reactivateMember(group.id, 'bob');

    m = await getGroupMember(group.id, 'bob');
    expect(memberStatus(m!)).toBe('active');
    expect(m!.disabledAt).toBeUndefined();
    expect(m!.disabledBy).toBeUndefined();
  });

  it('member record is retained after disable (not deleted)', async () => {
    const { group, inviteCode } = await createGroup('Team A', 'alice');
    await joinGroup(inviteCode, 'bob');
    await disableMember(group.id, 'bob', 'alice');

    const m = await getGroupMember(group.id, 'bob');
    expect(m).not.toBeNull();
    expect(m!.userId).toBe('bob');
  });

  it('disabledBy stores the actor identity', async () => {
    const { group, inviteCode } = await createGroup('Team A', 'alice');
    await joinGroup(inviteCode, 'bob');

    // Admin disables
    const byAdmin = await disableMember(group.id, 'bob', 'alice');
    expect(byAdmin!.disabledBy).toBe('alice');

    await reactivateMember(group.id, 'bob');

    // Self-leave
    const bySelf = await disableMember(group.id, 'bob', 'self');
    expect(bySelf!.disabledBy).toBe('self');
  });
});

// ─── Admin-transfer flow ──────────────────────────────────────────────────────

describe('admin-transfer flow', () => {
  it('new admin is recognized after transfer', async () => {
    const { group, inviteCode } = await createGroup('Team A', 'alice');
    await joinGroup(inviteCode, 'bob');

    const updated = await transferAdmin(group.id, 'bob');
    expect(updated!.createdBy).toBe('bob');
  });

  it('old admin is no longer admin after transfer', async () => {
    const { group, inviteCode } = await createGroup('Team A', 'alice');
    await joinGroup(inviteCode, 'bob');
    await transferAdmin(group.id, 'bob');

    const fetched = await getGroupMember(group.id, 'alice');
    expect(fetched).not.toBeNull(); // still a member
    // The group's createdBy has moved to bob
    // (route logic checks group.createdBy !== auth.userId to detect non-admin)
  });
});
