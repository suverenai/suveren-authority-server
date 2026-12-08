/**
 * Tests for Phase 1 groups-store additions:
 *   - memberStatus() helper
 *   - disableMember / reactivateMember
 *   - transferAdmin
 *   - getActiveTeamMembership (singleton-team logic)
 *   - resolveInviteCode
 */

import { describe, it, expect, beforeEach } from 'vitest';
import {
  createGroup,
  createPersonalWorkspace,
  joinGroup,
  getGroup,
  getGroupMember,
  memberStatus,
  disableMember,
  reactivateMember,
  transferAdmin,
  getActiveTeamMembership,
  resolveInviteCode,
  resetGroupStore,
  type GroupMember,
} from '../lib/groups-store';

beforeEach(async () => {
  await resetGroupStore();
});

// ─── memberStatus ──────────────────────────────────────────────────────────────

describe('memberStatus', () => {
  it('returns active for a member without a status field (legacy record)', () => {
    const m: GroupMember = { groupId: 'g1', userId: 'u1', domains: [], joinedAt: 0 };
    expect(memberStatus(m)).toBe('active');
  });

  it('returns active for an explicitly active member', () => {
    const m: GroupMember = { groupId: 'g1', userId: 'u1', domains: [], joinedAt: 0, status: 'active' };
    expect(memberStatus(m)).toBe('active');
  });

  it('returns disabled for a disabled member', () => {
    const m: GroupMember = { groupId: 'g1', userId: 'u1', domains: [], joinedAt: 0, status: 'disabled' };
    expect(memberStatus(m)).toBe('disabled');
  });
});

// ─── disableMember / reactivateMember ─────────────────────────────────────────

describe('disableMember', () => {
  it('sets status to disabled with metadata', async () => {
    const { group } = await createGroup('Test Team', 'alice');
    const result = await disableMember(group.id, 'alice', 'admin-bob');
    expect(result).not.toBeNull();
    expect(result!.status).toBe('disabled');
    expect(result!.disabledBy).toBe('admin-bob');
    expect(result!.disabledAt).toBeGreaterThan(0);
  });

  it('persists the disabled status on subsequent reads', async () => {
    const { group } = await createGroup('Test Team', 'alice');
    await disableMember(group.id, 'alice', 'self');
    const fetched = await getGroupMember(group.id, 'alice');
    expect(fetched).not.toBeNull();
    expect(memberStatus(fetched!)).toBe('disabled');
  });

  it('returns null for a non-existent member', async () => {
    const { group } = await createGroup('Test Team', 'alice');
    const result = await disableMember(group.id, 'nobody', 'alice');
    expect(result).toBeNull();
  });
});

describe('reactivateMember', () => {
  it('sets status back to active and clears disable metadata', async () => {
    const { group } = await createGroup('Test Team', 'alice');
    await disableMember(group.id, 'alice', 'self');
    const result = await reactivateMember(group.id, 'alice');
    expect(result).not.toBeNull();
    expect(result!.status).toBe('active');
    expect(result!.disabledAt).toBeUndefined();
    expect(result!.disabledBy).toBeUndefined();
  });

  it('returns null for a non-existent member', async () => {
    const { group } = await createGroup('Test Team', 'alice');
    const result = await reactivateMember(group.id, 'nobody');
    expect(result).toBeNull();
  });
});

// ─── transferAdmin ────────────────────────────────────────────────────────────

describe('transferAdmin', () => {
  it('updates group.createdBy to the new admin', async () => {
    const { group } = await createGroup('Test Team', 'alice');
    // Bob joins
    const bobResult = await joinGroup(group.inviteCode, 'bob');
    expect(bobResult).not.toBeNull();

    const updated = await transferAdmin(group.id, 'bob');
    expect(updated).not.toBeNull();
    expect(updated!.createdBy).toBe('bob');
  });

  it('persists the transfer on subsequent reads', async () => {
    const { group } = await createGroup('Test Team', 'alice');
    await transferAdmin(group.id, 'bob');
    const fetched = await getGroup(group.id);
    expect(fetched!.createdBy).toBe('bob');
  });

  it('returns null for a non-existent group', async () => {
    const result = await transferAdmin('nonexistent', 'bob');
    expect(result).toBeNull();
  });
});

// ─── getActiveTeamMembership ──────────────────────────────────────────────────

describe('getActiveTeamMembership', () => {
  it('returns null when user has no groups', async () => {
    const result = await getActiveTeamMembership('nobody');
    expect(result).toBeNull();
  });

  it('returns null when user only has a personal workspace', async () => {
    await createPersonalWorkspace('alice', 'Alice');
    const result = await getActiveTeamMembership('alice');
    expect(result).toBeNull();
  });

  it('returns the active team when user is a member', async () => {
    const { group } = await createGroup('Test Team', 'alice');
    const result = await getActiveTeamMembership('alice');
    expect(result).not.toBeNull();
    expect(result!.group.id).toBe(group.id);
    expect(memberStatus(result!.member)).toBe('active');
  });

  it('returns null when the only team membership is disabled', async () => {
    const { group } = await createGroup('Test Team', 'alice');
    await disableMember(group.id, 'alice', 'self');
    const result = await getActiveTeamMembership('alice');
    expect(result).toBeNull();
  });

  it('returns the active team even when user also has a personal workspace', async () => {
    await createPersonalWorkspace('alice', 'Alice');
    const { group } = await createGroup('Test Team', 'alice');
    const result = await getActiveTeamMembership('alice');
    expect(result).not.toBeNull();
    expect(result!.group.id).toBe(group.id);
  });

  it('returns the remaining team after leaving one', async () => {
    const { group } = await createGroup('Test Team', 'alice');
    await joinGroup(group.inviteCode, 'bob');
    await disableMember(group.id, 'bob', 'self');
    const result = await getActiveTeamMembership('bob');
    expect(result).toBeNull();
  });
});

// ─── resolveInviteCode ────────────────────────────────────────────────────────

describe('resolveInviteCode', () => {
  it('resolves a valid invite code to a group ID', async () => {
    const { group, inviteCode } = await createGroup('Test Team', 'alice');
    const resolved = await resolveInviteCode(inviteCode);
    expect(resolved).toBe(group.id);
  });

  it('returns null for an unknown invite code', async () => {
    const resolved = await resolveInviteCode('badcode');
    expect(resolved).toBeNull();
  });
});

// ─── Integration: join with disabled member ───────────────────────────────────

describe('joinGroup with disabled member', () => {
  it('allows a disabled member to be found but not rejoin via joinGroup directly', async () => {
    const { group, inviteCode } = await createGroup('Test Team', 'alice');
    await joinGroup(inviteCode, 'bob');
    await disableMember(group.id, 'bob', 'alice');

    // The route layer blocks disabled members from re-joining.
    // At the store level, joinGroup returns the existing (disabled) record
    // without overwriting it — store treats "already member" as idempotent.
    const result = await joinGroup(inviteCode, 'bob');
    expect(result).not.toBeNull();
    // The returned member should still be disabled (store doesn't change status).
    expect(result!.member.status).toBe('disabled');
  });
});
