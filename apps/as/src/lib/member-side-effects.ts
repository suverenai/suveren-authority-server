/**
 * Member Side Effects — actions taken when a group member is disabled,
 * leaves, or the account's OWN Personal
 * workspace is paused because it moved into an active team.
 *
 * Called by:
 *   - POST /api/groups/:id/leave
 *   - POST /api/groups/:id/members/:userId/disable
 *   - POST /api/groups/:id/requests/:userId (confirm) — applied to the
 *     NEW member's own Personal group, not the team they just joined
 *   - POST /api/groups (create) — applied to the creator's own Personal
 *     group
 *
 * Side effects (also applied to the account's own Personal workspace when it joins a team):
 *   1. Revoke all active authorities created by this member in this group context.
 *   2. Auto-reject any pending action proposals they authored in this group.
 *   (Their E2EE reader key stays: leaving a team or being removed from one leaves the account in its
 *   Personal workspace, which still needs it for proposals, notes and the phone. Only deleting the
 *   account removes it — users.ts deleteUser. Before 2026-12-01 it was deleted here when no team was
 *   left, so a device-key account that left its last team could no longer read or send anything: a
 *   device-key gateway never registers the key again.)
 *
 * Returns how many of (1) and (2) actually fired — the API contract's
 * `ended: { mandates, proposals }` on confirm/create comes straight from this.
 */

import {
  getUserAuthorizationIds,
  getAuthorization,
  getAttestedDomains,
  getAuthzRevocation,
  revokeAuthorization,
} from './authz-store';
import { getProposalsByDomain, updateProposal } from './proposal-store';
import { getDb, withTransaction } from './db';
import { profileKeyOf } from './profile-versions';
import { deleteEndedContent } from './device-keys/proposal-retention';
import { sql } from 'kysely';

export interface SideEffectCounts {
  mandatesRevoked: number;
  proposalsRejected: number;
  /** Pending above-cap proposals of this group that lost this person's approval (it no longer counts). */
  approvalsWithdrawn?: number;
}

const DEFAULT_REASON = (groupId: string) => `Member left or was disabled from group ${groupId}`;

/**
 * Apply all side effects for a member who has been disabled, has left a
 * group, or whose Personal workspace is paused because the account
 * just moved into an active team.
 *
 * @param groupId   The group the authorities/proposals belong to (the
 *                  member's own Personal group, for the WS1 case).
 * @param userId    The user being disabled/leaving/moved.
 * @param reason    Revocation reason (defaults to the Phase-1 leave/disable
 *                  wording; WS1 call sites pass a workspace-move reason).
 */
export async function applyMemberSideEffects(
  groupId: string,
  userId: string,
  reason: string = DEFAULT_REASON(groupId),
): Promise<SideEffectCounts> {
  const [mandatesRevoked, proposalsRejected, approvalsWithdrawn] = await Promise.all([
    revokeGroupAuthorities(groupId, userId, reason),
    rejectGroupProposals(groupId, userId),
    // Only a real loss of membership in THAT team (leave, removal, disable, hard remove, account deletion: the default reason). The
    // other callers pass their own reason (a Personal workspace paused because the person joined or created a team): no approval is taken back.
    reason === DEFAULT_REASON(groupId) ? withdrawPendingApprovals(groupId, userId) : Promise.resolve(0),
  ]);
  return { mandatesRevoked, proposalsRejected, approvalsWithdrawn };
}

/**
 * Revoke all active authorizations created by userId within groupId.
 * Skips already-revoked ones (revocation is permanent and first-write-wins).
 * Returns the number actually revoked (not the number already revoked).
 */
async function revokeGroupAuthorities(groupId: string, userId: string, reason: string): Promise<number> {
  const ids = await getUserAuthorizationIds(userId);
  let count = 0;
  for (const id of ids) {
    const record = await getAuthorization(id);
    if (!record || record.groupId !== groupId) continue;
    const alreadyRevoked = await getAuthzRevocation(id);
    if (alreadyRevoked) continue;
    await revokeAuthorization(id, userId, reason);
    count++;
  }
  return count;
}

/**
 * Auto-reject any pending proposals in this group that were created by userId.
 *
 * Judgment call: proposal-store has no creator index, so we scan by the domains
 * recorded on the authorization and filter to proposals referencing it. For team
 * groups, attested domains contain the userId (set at attest time by P4.6). For
 * personal groups, they contain 'owner'. Either way the scan is correct.
 *
 * Returns the number of proposals actually rejected.
 */
async function rejectGroupProposals(groupId: string, userId: string): Promise<number> {
  const ids = await getUserAuthorizationIds(userId);
  let count = 0;

  for (const id of ids) {
    const record = await getAuthorization(id);
    if (!record || record.groupId !== groupId) continue;

    // Scan proposals for each domain recorded on this authorization.
    const domains = await getAttestedDomains(id);
    for (const d of domains) {
      const proposals = await getProposalsByDomain(d);
      for (const proposal of proposals) {
        if (proposal.status !== 'pending') continue;
        if (proposal.authorizationId !== id) continue;

        await updateProposal({
          ...proposal,
          status: 'rejected',
          rejectedBy: {
            domain: d,
            userId,
            at: Math.floor(Date.now() / 1000),
          },
        });
        count++;
      }
    }
  }
  return count;
}

/**
 * A person who left or was removed no longer decides: an approval they already gave to a proposal that is still PENDING
 * (two approvers needed, one had signed) stops counting, so the next approver does not complete the count with it.
 * Only the group's own proposals (by the mandate's group) and only pending ones: a proposal that already reached its
 * count is judged again at the ticket (it counts the approvers who are still members).
 * Returns the number of proposals changed.
 */
async function withdrawPendingApprovals(groupId: string, userId: string): Promise<number> {
  const { rows } = await sql<{ id: string }>`
    update proposals p set approved_by = p.approved_by - ${userId}::text
    from authorizations a
    where a.authorization_id = p.authorization_id and a.group_id = ${groupId}
      and not exists (select 1 from groups g where g.id = ${groupId} and g.is_personal)
      and p.status = 'pending' and p.approved_by ? ${userId}::text
    returning p.id
  `.execute(getDb());
  return rows.length;
}

export const AREA_SWITCHED_OFF_REASON = 'Revoked because the team switched this area off.';

/** One lock per (group, area): the switch-off and the re-check a new grant makes after it is stored (mandate route) never interleave. */
export async function withAreaLock<T>(groupId: string, profileId: string, fn: (trx: Parameters<Parameters<typeof withTransaction>[0]>[0]) => Promise<T>): Promise<T> {
  return withTransaction(async (trx) => {
    await sql`select pg_advisory_xact_lock(hashtextextended(${`area:${groupId}:${profileKeyOf(profileId)}`}, 0))`.execute(trx);
    return fn(trx);
  });
}

/**
 * A team admin switched an area off. In ONE transaction, all or nothing (like deleteGroup): delete the group's settings for
 * every version of the area, end for good every mandate of the area in the group (any creator, any version, expired ones
 * included), and refuse its open proposals (pending, or approved and not yet run). Nothing is left half done on a failure.
 * Set-based, so a team with many old mandates is a few statements, not a loop.
 */
export async function switchOffArea(groupId: string, profileId: string, adminUserId: string): Promise<SideEffectCounts> {
  const area = profileKeyOf(profileId);
  return withAreaLock(groupId, profileId, async (trx) => {
    const now = Math.floor(Date.now() / 1000);
    const inArea = sql`select a.authorization_id from authorizations a where a.group_id = ${groupId} and regexp_replace(a.profile_id, '@[^@]*$', '') = ${area}`;
    await sql`delete from group_profile_configs where group_id = ${groupId} and regexp_replace(profile_id, '@[^@]*$', '') = ${area}`.execute(trx);
    // Sealed bodies first (same order as revokeAuthorization), then the tombstones.
    await sql`
      delete from mandate_bodies where mandate_id in (
        select g.mandate_id from mandate_grants g where g.authorization_id in (${inArea})
        union select i.mandate_id from mandate_issuances i where i.authorization_id in (${inArea})
      )
    `.execute(trx);
    const revoked = await sql<{ authorization_id: string }>`
      insert into authorization_revocations (authorization_id, revoked_by, revoked_at, reason)
      select a.authorization_id, ${adminUserId}, ${now}, ${AREA_SWITCHED_OFF_REASON} from authorizations a
      where a.group_id = ${groupId} and regexp_replace(a.profile_id, '@[^@]*$', '') = ${area}
      on conflict (authorization_id) do nothing
      returning authorization_id
    `.execute(trx);
    const refusal = JSON.stringify({ code: 'MANDATE_REVOKED', message: 'The team switched this area off, so this request can no longer run.', at: now });
    const ended = await sql<{ id: string }>`
      update proposals set status = 'refused', refusal = ${refusal}::jsonb
      where status in ('pending', 'committed') and authorization_id in (${inArea})
      returning id
    `.execute(trx);
    await deleteEndedContent(ended.rows.map((r) => r.id), trx);
    return { mandatesRevoked: revoked.rows.length, proposalsRejected: ended.rows.length };
  });
}
