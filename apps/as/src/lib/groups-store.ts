/**
 * Groups Store — Postgres (`groups`, `group_members`). See docs/data-model.md.
 *
 * Every attestation in v0.4 belongs to a group. Personal users have an
 * auto-provisioned personal group with a single member holding the `owner`
 * domain. Team groups have multiple members with per-profile domain config.
 * The code paths are uniform — there is no "personal mode" carve-out in
 * authorization checks.
 *
 * Additions:
 *   GroupMember.status — 'active' | 'disabled'; legacy records without the field default to 'active'.
 *   Singleton-team invariant — at most one non-personal group per user, enforced at create/join.
 */

import { randomUUID } from 'crypto';
import { sql } from 'kysely';
import { getDb, type Executor } from './db';

export interface Group {
  id: string;
  name: string;
  createdBy: string; // userId of the creator/admin
  inviteCode: string;
  inviteExpiresAt: number | null;
  createdAt: number;
  /**
   * true for auto-provisioned personal workspaces. Authorization code MUST
   * NOT branch on this flag: it always runs through group membership +
   * domain holding. The one exception is creating membership: a personal
   * workspace has exactly one member, so no invite code resolves to it and
   * addMemberDirect refuses it.
   */
  isPersonal?: boolean;
  /**
   * For personal groups, the userId of the owner. Immutable.
   * Undefined for team groups.
   */
  ownerUserId?: string;
  /**
   * If true, profiles are auto-enabled with the default domain on first
   * attestation against them. Personal groups are created with
   * `allowLazyEnable: true`. Team groups have this set to `false` at
   * creation or at upgrade time.
   */
  allowLazyEnable?: boolean;
}

export interface GroupMember {
  groupId: string;
  userId: string;
  domains: string[];
  joinedAt: number;
  /**
   * Soft-disable. Legacy records without this field are treated as 'active'.
   * 'disabled' members cannot use the group until reactivated by the admin.
   */
  status?: 'active' | 'disabled';
  /** Epoch seconds at which the member was disabled. */
  disabledAt?: number;
  /** 'self' when the member left voluntarily; userId of the admin who disabled them otherwise. */
  disabledBy?: string;
}

/**
 * Return the effective status of a GroupMember.
 * Legacy records without a `status` field are treated as 'active'.
 */
export function memberStatus(member: GroupMember): 'active' | 'disabled' {
  return member.status ?? 'active';
}

interface GroupRow {
  id: string;
  name: string;
  created_by: string;
  invite_code: string;
  invite_expires_at: number | null;
  created_at: number;
  is_personal: boolean;
  owner_user_id: string | null;
  allow_lazy_enable: boolean;
}

function groupFromRow(row: GroupRow): Group {
  return {
    id: row.id,
    name: row.name,
    createdBy: row.created_by,
    inviteCode: row.invite_code,
    inviteExpiresAt: row.invite_expires_at,
    createdAt: row.created_at,
    isPersonal: row.is_personal || undefined,
    ownerUserId: row.owner_user_id ?? undefined,
    allowLazyEnable: row.allow_lazy_enable || undefined,
  };
}

interface MemberRow {
  group_id: string;
  user_id: string;
  domains: string[];
  joined_at: number;
  status: string | null;
  disabled_at: number | null;
  disabled_by: string | null;
}

/**
 * A never-disabled/reactivated member has `status: null` in the row (see the
 * migration comment) — the returned GroupMember omits the key entirely, byte-
 * for-byte matching the Redis-era shape a fresh join produced (no status key
 * until disableMember/reactivateMember touches it).
 */
function memberFromRow(row: MemberRow): GroupMember {
  const member: GroupMember = {
    groupId: row.group_id,
    userId: row.user_id,
    domains: row.domains,
    joinedAt: row.joined_at,
  };
  if (row.status !== null) member.status = row.status as 'active' | 'disabled';
  if (row.disabled_at !== null) member.disabledAt = row.disabled_at;
  if (row.disabled_by !== null) member.disabledBy = row.disabled_by;
  return member;
}

function generateInviteCode(): string {
  return randomUUID().replace(/-/g, '').slice(0, 8);
}

// ─── Seed data ────────────────────────────────────────────────────────────────

export async function initGroups(): Promise<void> {
  // No seed data — all users and groups are created via registration.
}

// ─── Public API ───────────────────────────────────────────────────────────────

export async function createGroup(name: string, createdBy: string): Promise<{ group: Group; inviteCode: string }> {
  const id = randomUUID();
  const inviteCode = generateInviteCode();
  const now = Math.floor(Date.now() / 1000);

  await sql`
    insert into groups (id, name, created_by, invite_code, invite_expires_at, created_at, is_personal, owner_user_id, allow_lazy_enable)
    values (${id}, ${name}, ${createdBy}, ${inviteCode}, null, ${now}, false, null, false)
  `.execute(getDb());
  await sql`
    insert into group_members (group_id, user_id, domains, joined_at)
    values (${id}, ${createdBy}, ${JSON.stringify([])}::jsonb, ${now})
  `.execute(getDb());

  const group: Group = { id, name, createdBy, inviteCode, inviteExpiresAt: null, createdAt: now };
  return { group, inviteCode };
}

/**
 * Auto-provision a personal group for a new user.
 *
 * The personal group is a single-member group with an opaque UUID ID, the
 * user as its sole member holding the `owner` domain, and `allowLazyEnable`
 * set to true so profiles are auto-enabled on first attestation.
 *
 * This is called at user registration (and from the waitlist approval path).
 * Idempotent: if the user already has a personal group, it returns the
 * existing one instead of creating a duplicate.
 */
export async function createPersonalWorkspace(userId: string, userName: string, db: Executor = getDb()): Promise<Group> {
  const existing = await getPersonalGroup(userId, db);
  if (existing) return existing;

  const id = `grp_${randomUUID().replace(/-/g, '')}`;
  const inviteCode = generateInviteCode();
  const now = Math.floor(Date.now() / 1000);

  try {
    await sql`
      insert into groups (id, name, created_by, invite_code, invite_expires_at, created_at, is_personal, owner_user_id, allow_lazy_enable)
      values (${id}, ${`${userName}'s Workspace`}, ${userId}, ${inviteCode}, null, ${now}, true, ${userId}, true)
    `.execute(db);
    await sql`
      insert into group_members (group_id, user_id, domains, joined_at)
      values (${id}, ${userId}, ${JSON.stringify(['owner'])}::jsonb, ${now})
    `.execute(db);
  } catch (err) {
    // Idempotency race: another concurrent call already created it.
    const again = await getPersonalGroup(userId, db);
    if (again) return again;
    throw err;
  }

  return {
    id,
    name: `${userName}'s Workspace`,
    createdBy: userId,
    inviteCode,
    inviteExpiresAt: null,
    createdAt: now,
    isPersonal: true,
    ownerUserId: userId,
    allowLazyEnable: true,
  };
}

/**
 * Look up a user's personal group via owner_user_id.
 * Returns null if the user has no personal group (should not happen for
 * properly registered v0.4 users, but the caller should handle it).
 */
export async function getPersonalGroup(userId: string, db: Executor = getDb()): Promise<Group | null> {
  const { rows } = await sql<GroupRow>`
    select * from groups where owner_user_id = ${userId} and is_personal = true limit 1
  `.execute(db);
  return rows[0] ? groupFromRow(rows[0]) : null;
}

/**
 * True for a team (any group that is not a personal workspace). A team's row reads `isPersonal: undefined`
 * (groupFromRow maps the stored `false` to undefined), so never test `isPersonal === false`. No group → false.
 */
export function isTeamGroup(group: Group | null | undefined): boolean {
  return group != null && !group.isPersonal;
}

export async function getGroup(groupId: string): Promise<Group | null> {
  const { rows } = await sql<GroupRow>`select * from groups where id = ${groupId}`.execute(getDb());
  return rows[0] ? groupFromRow(rows[0]) : null;
}

export async function joinGroup(inviteCode: string, userId: string): Promise<{ group: Group; member: GroupMember } | null> {
  const groupId = await resolveInviteCode(inviteCode);
  if (!groupId) return null;

  const group = await getGroup(groupId);
  if (!group) return null;

  if (group.inviteExpiresAt && group.inviteExpiresAt < Math.floor(Date.now() / 1000)) {
    return null;
  }

  const member = await addMemberDirect(groupId, userId);
  return { group, member };
}

/**
 * Add `userId` to `groupId` directly (no invite-code resolution). Idempotent:
 * an existing member is returned unchanged.
 *
 * This is what actually creates
 * membership — `joinGroup` (above) still goes through an invite code, but
 * the confirm step of a join REQUEST (`POST /api/groups/:id/requests/:userId`)
 * already knows the group id and must not depend on the invite code the
 * request was made with still being valid (it may have been regenerated
 * since).
 */
export async function addMemberDirect(groupId: string, userId: string): Promise<GroupMember> {
  const existing = await getGroupMember(groupId, userId);
  if (existing) return existing;

  // A personal workspace has exactly one member, its owner (created with it in
  // createPersonalWorkspace). Nobody else is ever added.
  const { rows: personal } = await sql<{ is_personal: boolean }>`
    select is_personal from groups where id = ${groupId}
  `.execute(getDb());
  if (personal[0]?.is_personal) {
    throw new Error('addMemberDirect: a personal workspace has exactly one member');
  }

  const now = Math.floor(Date.now() / 1000);
  // P4.6: new team members default domains to [userId] so the field is non-empty.
  const member: GroupMember = { groupId, userId, domains: [userId], joinedAt: now };

  try {
    await sql`
      insert into group_members (group_id, user_id, domains, joined_at)
      values (${groupId}, ${userId}, ${JSON.stringify([userId])}::jsonb, ${now})
    `.execute(getDb());
  } catch {
    // Joined concurrently — re-read the winner.
    const winner = await getGroupMember(groupId, userId);
    if (winner) return winner;
    throw new Error('addMemberDirect: insert failed and no member found');
  }

  return member;
}

export async function getGroupMember(groupId: string, userId: string): Promise<GroupMember | null> {
  const { rows } = await sql<MemberRow>`
    select * from group_members where group_id = ${groupId} and user_id = ${userId}
  `.execute(getDb());
  return rows[0] ? memberFromRow(rows[0]) : null;
}

export async function getGroupMembers(groupId: string): Promise<GroupMember[]> {
  const { rows } = await sql<MemberRow>`select * from group_members where group_id = ${groupId}`.execute(getDb());
  return rows.map(memberFromRow);
}

/**
 * Resolve a group ID from an invite code without side effects.
 * Returns null if the code is not found. A personal workspace's code never
 * resolves: nobody joins a personal workspace, and the caller answers exactly
 * as for an unknown code, so a personal code's existence is not revealed.
 */
export async function resolveInviteCode(inviteCode: string): Promise<string | null> {
  const { rows } = await sql<{ id: string }>`
    select id from groups where invite_code = ${inviteCode} and is_personal = false
  `.execute(getDb());
  return rows[0]?.id ?? null;
}

/**
 * Return the single non-personal team the user currently has an ACTIVE
 * membership in, or null if none. Personal groups are excluded.
 */
export async function getActiveTeamMembership(
  userId: string,
): Promise<{ group: Group; member: GroupMember } | null> {
  const { rows } = await sql<GroupRow & { m_domains: string[]; m_joined_at: number; m_status: string | null; m_disabled_at: number | null; m_disabled_by: string | null }>`
    select g.*, m.domains as m_domains, m.joined_at as m_joined_at, m.status as m_status, m.disabled_at as m_disabled_at, m.disabled_by as m_disabled_by
    from group_members m
    join groups g on g.id = m.group_id
    where m.user_id = ${userId} and g.is_personal = false and coalesce(m.status, 'active') = 'active'
    limit 1
  `.execute(getDb());
  const row = rows[0];
  if (!row) return null;
  return {
    group: groupFromRow(row),
    member: memberFromRow({
      group_id: row.id,
      user_id: userId,
      domains: row.m_domains,
      joined_at: row.m_joined_at,
      status: row.m_status,
      disabled_at: row.m_disabled_at,
      disabled_by: row.m_disabled_by,
    }),
  };
}

/**
 * Soft-disable a member (set status → 'disabled').
 * Returns null if the member does not exist.
 */
export async function disableMember(groupId: string, userId: string, disabledBy: string): Promise<GroupMember | null> {
  const now = Math.floor(Date.now() / 1000);
  const { rows } = await sql<MemberRow>`
    update group_members set status = 'disabled', disabled_at = ${now}, disabled_by = ${disabledBy}
    where group_id = ${groupId} and user_id = ${userId}
    returning *
  `.execute(getDb());
  return rows[0] ? memberFromRow(rows[0]) : null;
}

/**
 * Reactivate a disabled member (set status → 'active').
 * Returns null if the member does not exist.
 */
export async function reactivateMember(groupId: string, userId: string): Promise<GroupMember | null> {
  const { rows } = await sql<MemberRow>`
    update group_members set status = 'active', disabled_at = null, disabled_by = null
    where group_id = ${groupId} and user_id = ${userId}
    returning *
  `.execute(getDb());
  return rows[0] ? memberFromRow(rows[0]) : null;
}

/**
 * Transfer admin ownership of a group.
 * Returns the updated group, or null if the group does not exist.
 */
export async function transferAdmin(groupId: string, newAdminUserId: string): Promise<Group | null> {
  const { rows } = await sql<GroupRow>`
    update groups set created_by = ${newAdminUserId} where id = ${groupId} returning *
  `.execute(getDb());
  return rows[0] ? groupFromRow(rows[0]) : null;
}

export async function setMemberDomains(groupId: string, userId: string, domains: string[]): Promise<GroupMember | null> {
  const { rows } = await sql<MemberRow>`
    update group_members set domains = ${JSON.stringify(domains)}::jsonb
    where group_id = ${groupId} and user_id = ${userId}
    returning *
  `.execute(getDb());
  return rows[0] ? memberFromRow(rows[0]) : null;
}

export async function removeMember(groupId: string, userId: string): Promise<boolean> {
  // Device keys: the sealed bodies of this person's mandates in this team go with the membership.
  await sql`
    delete from mandate_bodies where user_id = ${userId}
      and mandate_id in (select mandate_id from mandate_grants where user_id = ${userId} and group_id = ${groupId})
  `.execute(getDb());
  await sql`delete from group_members where group_id = ${groupId} and user_id = ${userId}`.execute(getDb());
  return true;
}

export async function regenerateInviteCode(groupId: string, expiresIn?: number): Promise<{ inviteCode: string; expiresAt: number | null }> {
  const group = await getGroup(groupId);
  if (!group) throw new Error('Group not found');

  const newCode = generateInviteCode();
  const expiresAt = expiresIn ? Math.floor(Date.now() / 1000) + expiresIn : null;

  await sql`
    update groups set invite_code = ${newCode}, invite_expires_at = ${expiresAt} where id = ${groupId}
  `.execute(getDb());

  return { inviteCode: newCode, expiresAt };
}

/**
 * Every group in the store, personal ones included.
 *
 * Maintenance/reporting use (admin views, one-time migrations). Not on any
 * authorization path: enumerating groups is never how membership is decided.
 */
export async function getAllGroups(): Promise<Group[]> {
  const { rows } = await sql<GroupRow>`select * from groups`.execute(getDb());
  return rows.map(groupFromRow);
}

const SEED_GROUP_IDS = new Set<string>();

/** Demo-mode nightly reset (lane A is removing demo mode; kept only so callers still compile). */
export async function deleteAllNonSeedGroups(): Promise<number> {
  const all = await getAllGroups();
  let deleted = 0;
  for (const group of all) {
    if (SEED_GROUP_IDS.has(group.id)) continue;
    await sql`delete from group_members where group_id = ${group.id}`.execute(getDb());
    await sql`delete from groups where id = ${group.id}`.execute(getDb());
    deleted++;
  }
  return deleted;
}

/** The reason written on every mandate a deleted team takes with it (C5). */
export const TEAM_DELETED_REASON = 'Revoked because the team was deleted by its admin.';

/**
 * Delete a team. C5 (security plan): every mandate granted in the team is revoked in the SAME transaction as the
 * group's removal, with the cause named, so no ticket can be drawn under a team that no longer exists. Before this
 * the mandates stayed live: their owner could still draw tickets and the team's limits were gone.
 * Already-revoked mandates keep their first revocation (first write wins).
 */
export async function deleteGroup(groupId: string, revokedBy: string): Promise<boolean> {
  const group = await getGroup(groupId);
  if (!group) return false;
  if (group.isPersonal) return false;

  const { deleteGroupPathDomains } = await import('./path-domains-store');
  const { deleteGroupLimits } = await import('./limits-store');
  const { deleteAllProfileConfigsForGroup } = await import('./profile-config-store');

  const { withTransaction } = await import('./db');
  await withTransaction(async (trx) => {
    const now = Math.floor(Date.now() / 1000);
    // Sealed bodies first (same order as revokeAuthorization), then the tombstones.
    await sql`
      delete from mandate_bodies where mandate_id in (
        select g.mandate_id from mandate_grants g join authorizations a on a.authorization_id = g.authorization_id where a.group_id = ${groupId}
        union select i.mandate_id from mandate_issuances i join authorizations a on a.authorization_id = i.authorization_id where a.group_id = ${groupId}
      )
    `.execute(trx);
    await sql`
      insert into authorization_revocations (authorization_id, revoked_by, revoked_at, reason)
      select a.authorization_id, ${revokedBy}, ${now}, ${TEAM_DELETED_REASON}
      from authorizations a where a.group_id = ${groupId}
      on conflict (authorization_id) do nothing
    `.execute(trx);
    // The team's signed lists, anchors and leaves go with it, and so do the retained chains of past admins that no
    // other team names (device keys: a chain is kept only while a team record needs it).
    const { didsNamedByTeam, purgeRetainedChains } = await import('./device-keys/chain-store');
    const named = await didsNamedByTeam(trx, groupId);
    await sql`delete from team_member_lists where team_id = ${groupId}`.execute(trx);
    await sql`delete from team_anchors where team_id = ${groupId}`.execute(trx);
    await sql`delete from team_leaves where team_id = ${groupId}`.execute(trx);
    await purgeRetainedChains(trx, named);
    await sql`delete from group_members where group_id = ${groupId}`.execute(trx);
    await sql`delete from groups where id = ${groupId}`.execute(trx);
  });
  await deleteGroupPathDomains(groupId);
  await deleteGroupLimits(groupId);
  await deleteAllProfileConfigsForGroup(groupId);

  return true;
}

// ─── Reset (for testing) ──────────────────────────────────────────────────────
//
// The store-contract suite never calls this (it isolates by random ids per
// store-contract/harness.ts) — but a number of older unit tests DO rely on a
// real between-test wipe, so this truncates for real rather than being a
// no-op. Test-only: no production code path calls it.

export async function resetGroupStore(): Promise<void> {
  await sql`truncate table group_members, groups`.execute(getDb());
}

/** The ids of the groups this user is an ACTIVE member of (a disabled member is left out), for live events. */
export async function getActiveMemberGroupIds(userId: string): Promise<string[]> {
  const { rows } = await sql<{ group_id: string }>`
    select m.group_id from group_members m
    where m.user_id = ${userId} and coalesce(m.status, 'active') <> 'disabled'
  `.execute(getDb());
  return rows.map((r) => r.group_id);
}

/**
 * The groups this user is an ACTIVE member of: what GET /api/groups lists (gateways read it). A membership set to
 * `disabled` (the person left, or the admin disabled them) is left out; it comes back when the admin reactivates it.
 * The dashboard's "My Teams" lists every membership, a left one marked (getUserGroups); so does account deletion.
 */
/**
 * The membership a team route may answer to: null when there is none, or when it is disabled (the person left, or the admin
 * disabled them; text round 2026-12-31, item 72). The team's admin always counts (a disabled admin row must never lock the
 * admin out of their own team).
 */
export async function getActiveGroupMember(groupId: string, userId: string): Promise<GroupMember | null> {
  const member = await getGroupMember(groupId, userId);
  if (!member) return null;
  if (memberStatus(member) !== 'disabled') return member;
  const group = await getGroup(groupId);
  return group?.createdBy === userId ? member : null;
}

export async function getActiveUserGroups(userId: string): Promise<Group[]> {
  const { rows } = await sql<GroupRow>`
    select g.* from group_members m join groups g on g.id = m.group_id
    where m.user_id = ${userId} and coalesce(m.status, 'active') <> 'disabled'
  `.execute(getDb());
  return rows.map(groupFromRow);
}

/** Every group this user has a membership row in, disabled ones included. */
export async function getUserGroups(userId: string): Promise<Group[]> {
  const { rows } = await sql<GroupRow>`
    select g.* from group_members m join groups g on g.id = m.group_id where m.user_id = ${userId}
  `.execute(getDb());
  return rows.map(groupFromRow);
}
