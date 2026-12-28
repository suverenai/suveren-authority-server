/**
 * After a new root DID a team
 * member enters no approver list until a team admin confirms them again.
 *
 * `group_members.reconfirm_required` is set when a request for a new root DID takes
 * effect (identity-reset.ts). While it is set, the member counts as no approver:
 * `eligibleApproverIds` drops them. Only `confirmMemberRootDid` clears it, and
 * only for the member's CURRENT root DID, so a later change needs a new confirmation.
 *
 * The team admin confirms from the dashboard (`POST /api/groups/:id/members/:userId/confirm-identity`, a
 * `browser` session, a team without a signed member list) by typing the member's identity code, compared here.
 * Planned: a signed confirmation object from hap-core replaces the typed code.
 */
import { sql } from 'kysely';
import { identityCode } from '@humanagencyp/hap-core/device-keys';
import { getDb } from '../db';
import { getGroup, getGroupMember, memberStatus } from '../groups-store';
import { refuse } from './errors';

/** Does this team have a signed member list (a row in `team_member_lists`)? */
async function teamListed(groupId: string): Promise<boolean> {
  const { rows } = await sql<{ n: number }>`select 1 as n from team_member_lists where team_id = ${groupId} limit 1`.execute(getDb());
  return rows.length > 0;
}

/** Of `userIds`, those that are NOT active members of a team that has a signed list (empty elsewhere). For the team settings: such a person cannot be named as an approver. */
export async function approversWithoutActiveMembership(groupId: string, userIds: readonly string[]): Promise<string[]> {
  if (userIds.length === 0 || !(await teamListed(groupId))) return [];
  const { rows } = await sql<{ user_id: string }>`
    select user_id from group_members where group_id = ${groupId} and user_id = any(${[...userIds]}) and coalesce(status, 'active') = 'active'
  `.execute(getDb());
  const active = new Set(rows.map((r) => r.user_id));
  return userIds.filter((id) => !active.has(id));
}

/** The subset of `userIds` that may sit in an approver list of `groupId`: members who have not left, been removed or disabled, none awaiting a re-confirmation (a person whose membership row is gone, or whose account is deleted, is dropped by the callers that read the account). Order is kept. */
export async function eligibleApproverIds(groupId: string, userIds: readonly string[]): Promise<string[]> {
  if (userIds.length === 0) return [];
  const { rows } = await sql<{ user_id: string }>`
    select m.user_id from group_members m
    left join users u on u.id = m.user_id
    where m.group_id = ${groupId} and m.user_id = any(${[...userIds]})
      and (
        (m.reconfirm_required = true and (u.root_did is null or m.confirmed_root_did is distinct from u.root_did))
        or coalesce(m.status, 'active') = 'disabled'
      )
  `.execute(getDb());
  const blocked = new Set(rows.map((r) => r.user_id));
  // A team that has a signed member list: only an ACTIVE member can decide, so an id without a membership row (a hard remove, a deleted
  // account) is no approver either. Teams without a list, and Personal workspaces, keep the old rule (many name approvers without a row).
  if (await teamListed(groupId)) {
    const { rows: act } = await sql<{ user_id: string }>`
      select user_id from group_members where group_id = ${groupId} and user_id = any(${[...userIds]}) and coalesce(status, 'active') = 'active'
    `.execute(getDb());
    const active = new Set(act.map((r) => r.user_id));
    return userIds.filter((id) => active.has(id) && !blocked.has(id));
  }
  return userIds.filter((id) => !blocked.has(id));
}

/** Set the confirmation for the member's CURRENT root DID, inside a transaction. Returns that DID. */
export async function applyConfirmation(trx: import('kysely').Transaction<import('../db').Database>, groupId: string, memberUserId: string): Promise<string> {
  const { rows } = await sql<{ root_did: string | null }>`select root_did from users where id = ${memberUserId} for update`.execute(trx);
  if (!rows[0]?.root_did) refuse(409, 'NO_ROOT_DID', 'the member has no root DID to confirm yet');
  const { rows: upd } = await sql<{ user_id: string }>`
    update group_members set confirmed_root_did = ${rows[0].root_did}, reconfirm_required = false
    where group_id = ${groupId} and user_id = ${memberUserId} returning user_id
  `.execute(trx);
  if (!upd[0]) refuse(404, 'NOT_FOUND', 'not a member of this team');
  return rows[0].root_did;
}

/**
 * Record that the team admin confirmed the member's current root DID. Strict:
 * the caller is the group's admin, not the member, and the member has a root DID.
 * `identityCodeSeen`, when given, is the identity code the admin compared out of band: it must be the
 * member's (24 digits, spaces ignored). The route always gives it; a signed confirmation
 * will replace it.
 */
export async function confirmMemberRootDid(groupId: string, memberUserId: string, adminUserId: string, identityCodeSeen?: string): Promise<void> {
  const group = await getGroup(groupId);
  if (!group || group.isPersonal) refuse(404, 'NOT_FOUND', 'no such team');
  if (group.createdBy !== adminUserId) refuse(403, 'ADMIN_REQUIRED', 'only the team admin can confirm a member');
  if (adminUserId === memberUserId) refuse(403, 'ADMIN_IS_MEMBER', 'an admin cannot confirm themselves');
  // An admin who took a new root DID and awaits a confirmation themselves confirms nobody.
  if (await awaitingReconfirmation(groupId, adminUserId)) refuse(403, 'APPROVER_RECONFIRMATION_REQUIRED', await reconfirmationMessage(groupId, adminUserId));
  await getDb().transaction().execute(async (trx) => {
    if (identityCodeSeen !== undefined) {
      const { rows } = await sql<{ root_did: string | null }>`select root_did from users where id = ${memberUserId}`.execute(trx);
      if (!rows[0]?.root_did) refuse(409, 'NO_ROOT_DID', 'the member has no root DID to confirm yet');
      const expected = (await identityCode(rows[0].root_did)).replace(/\D/g, '');
      if (identityCodeSeen.replace(/\D/g, '') !== expected) refuse(403, 'IDENTITY_CODE_MISMATCH', 'the identity code does not match this member');
    }
    await applyConfirmation(trx, groupId, memberUserId);
  });
}

/** True while the member is awaiting a team admin's confirmation: they may not decide or be an approver. */
export async function awaitingReconfirmation(groupId: string, userId: string): Promise<boolean> {
  return (await eligibleApproverIds(groupId, [userId])).length === 0;
}

/** True when the account awaits re-confirmation in ANY team group (for lookups that have no group, such as a key). */
export async function awaitingReconfirmationAnywhere(userId: string): Promise<boolean> {
  const { rows } = await sql<{ user_id: string }>`
    select m.user_id from group_members m
    join users u on u.id = m.user_id
    where m.user_id = ${userId} and m.reconfirm_required = true
      and (u.root_did is null or m.confirmed_root_did is distinct from u.root_did)
    limit 1
  `.execute(getDb());
  return rows.length > 0;
}

export const RECONFIRMATION_MESSAGE =
  'You took a new identity, and your team admin has not confirmed you again. Until then you cannot decide on proposals or be an approver.';

/** What a person who is no longer a member of the team is told: the sentence already on main for a decider who left (approve and reject routes, DECIDER_INVALID). The reconfirmation text above is for someone who took a new identity. */
export const NOT_A_MEMBER_MESSAGE =
  'You are no longer an active member of this group, so you can no longer decide on its proposals.';

/**
 * The sentence for a person `awaitingReconfirmation` turned away: someone who left the team or was removed or disabled is told that
 * (never "You took a new identity", which was not what happened to them); only a member awaiting a re-confirmation gets that one.
 */
export async function reconfirmationMessage(groupId: string, userId: string): Promise<string> {
  const group = await getGroup(groupId);
  if (group && !group.isPersonal) {
    const member = await getGroupMember(groupId, userId);
    if (!member || memberStatus(member) === 'disabled') return NOT_A_MEMBER_MESSAGE;
  }
  return RECONFIRMATION_MESSAGE;
}
