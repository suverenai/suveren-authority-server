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
 *   3. (Leave, removal, disable only) their approvals stop counting: see `settleApprovalsOfDeparted`.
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
import { getProposalsByDomain, updateProposal, refuseProposalAtomic, refusePendingProposalAtomic } from './proposal-store';
import { getDb, withTransaction } from './db';
import { getGroup } from './groups-store';
import { resolveProfileConfig } from './profile-config-inherit';
import { deciderLeftGroup, isV08, latestMandatePayloadFor } from './hap-version';
import { profileKeyOf } from './profile-versions';
import { deleteEndedContent } from './device-keys/proposal-retention';
import { sql } from 'kysely';

export interface SideEffectCounts {
  mandatesRevoked: number;
  proposalsRejected: number;
  /** Pending above-cap proposals of this group that lost this person's approval (it no longer counts). */
  approvalsWithdrawn?: number;
  /**
   * Above-cap proposals of this group closed because, without this person, they can no longer reach their count: approved ones
   * (committed, no ticket yet) whose count rested on this person's approval, and waiting ones with fewer people left who may decide
   * than they need.
   */
  approvalsClosed?: number;
}

/**
 * Approved by the owner (2026-12-23): the reason on an approved action that lost an approval because its approver left or was
 * removed. The ticket route closes it with this when it is asked; the member side effects close it with this at the removal.
 */
export const APPROVER_LEFT_MESSAGE = 'An approval on this action came from someone who is no longer in the team, so it no longer counts. Nothing ran.';

/**
 * DRAFT, wording not approved (owner to choose; options in temp/1.0/as-sec-report.md): the reason on a WAITING request closed because,
 * after someone left or was removed, fewer people who may approve it remain than it needs.
 */
export const APPROVERS_TOO_FEW_MESSAGE = 'DRAFT: Someone who could approve this has left the team. Too few people who may approve it are left, so it can no longer be approved. Nothing ran.';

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
  const [mandatesRevoked, proposalsRejected] = await Promise.all([
    revokeGroupAuthorities(groupId, userId, reason),
    rejectGroupProposals(groupId, userId),
  ]);
  // Only a real loss of membership in THAT team (leave, removal, disable, hard remove, account deletion: the default reason). The
  // other callers pass their own reason (a Personal workspace paused because the person joined or created a team): no approval is taken
  // back. After the two above, never beside them: `rejectGroupProposals` writes whole rows and would undo a change made at the same time.
  const { withdrawn: approvalsWithdrawn, closed: approvalsClosed } = reason === DEFAULT_REASON(groupId)
    ? await settleApprovalsOfDeparted(groupId, userId)
    : { withdrawn: 0, closed: 0 };
  return { mandatesRevoked, proposalsRejected, approvalsWithdrawn, approvalsClosed };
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
 * A person who left or was removed no longer decides. For the team's above-cap proposals (by the mandate's group; never a Personal
 * workspace's), in this order:
 *   1. WAITING (pending): an approval they gave is taken back, so the next approver does not complete the count with it; and they are
 *      taken off the people who may decide (`pending_approvers`), so the AI is told how many really can. If fewer people who may decide
 *      remain than the proposal needs (never counting the mandate's owner or the one who filed it, as at filing), nobody can finish it:
 *      it is closed as refused (APPROVAL_IMPOSSIBLE) with its reason, instead of waiting until it expires.
 *   2. APPROVED, no ticket yet (committed): if its count rested on their approval, it is closed as refused, with the same reason and by the
 *      same count the ticket route uses when it is asked (approvals of people still in the team, never the owner's in a team nor the
 *      filer's). Closed now, not at the ticket: a person added back to the team before the owner's gateway asks would count again there.
 *      An approved proposal that still has enough approvals without them is left as it is.
 * Returns how many waiting proposals lost their approval (`withdrawn`) and how many proposals were closed (`closed`).
 */
async function settleApprovalsOfDeparted(groupId: string, userId: string): Promise<{ withdrawn: number; closed: number }> {
  const db = getDb();
  // 1a. The approval on waiting proposals is taken back (as before).
  const { rows: withdrawnRows } = await sql<{ id: string }>`
    update proposals p set approved_by = p.approved_by - ${userId}::text
    from authorizations a
    where a.authorization_id = p.authorization_id and a.group_id = ${groupId}
      and not exists (select 1 from groups g where g.id = ${groupId} and g.is_personal)
      and p.status = 'pending' and p.approved_by ? ${userId}::text
    returning p.id
  `.execute(db);
  // 1b. They are no longer one of the people who may decide a waiting proposal.
  const { rows: shrunk } = await sql<{ id: string; authorization_id: string; profile_id: string; owner: string; submitted_by: string | null; pending_approvers: string[] }>`
    update proposals p set pending_approvers = p.pending_approvers - ${userId}::text
    from authorizations a
    where a.authorization_id = p.authorization_id and a.group_id = ${groupId}
      and not exists (select 1 from groups g where g.id = ${groupId} and g.is_personal)
      and p.status = 'pending' and p.expires_at > ${Math.floor(Date.now() / 1000)}
      and jsonb_typeof(p.pending_approvers) = 'array' and p.pending_approvers ? ${userId}::text
    returning p.id, p.authorization_id, a.profile_id, a.created_by as owner, p.submitted_by, p.pending_approvers
  `.execute(db);
  // 2. Approved proposals that carry their approval and have no ticket yet.
  const { rows: approved } = await sql<{ id: string; authorization_id: string; profile_id: string; owner: string; submitted_by: string | null; approved_by: Record<string, unknown> }>`
    select p.id, p.authorization_id, a.profile_id, a.created_by as owner, p.submitted_by, p.approved_by
    from proposals p join authorizations a on a.authorization_id = p.authorization_id
    where a.group_id = ${groupId}
      and not exists (select 1 from groups g where g.id = ${groupId} and g.is_personal)
      and p.status = 'committed' and p.approved_by ? ${userId}::text
      and jsonb_typeof(p.pending_approvers) = 'array' and jsonb_array_length(p.pending_approvers) > 0
  `.execute(db);
  if (shrunk.length === 0 && approved.length === 0) return { withdrawn: withdrawnRows.length, closed: 0 };

  const group = await getGroup(groupId);
  // Not `isPersonal === false`: a team's row reads `isPersonal: undefined` (groupFromRow maps false to undefined).
  const inTeam = group !== null && !group.isPersonal;
  const counts = new Map<string, boolean>();
  const stillDecides = async (uid: string): Promise<boolean> => {
    if (uid === userId) return false;
    let v = counts.get(uid);
    if (v === undefined) { v = !(await deciderLeftGroup(groupId, uid)); counts.set(uid, v); }
    return v;
  };
  let closed = 0;

  // 1c. A waiting proposal with fewer people left who may decide than it needs. Only in a team: the count at filing is a team's rule too.
  if (inTeam) {
    for (const p of shrunk) {
      const { needed } = await approvalsNeeded(groupId, p.profile_id, p.authorization_id);
      let counting = 0;
      for (const uid of p.pending_approvers ?? []) {
        if (uid === p.owner || uid === p.submitted_by) continue;
        if (await stillDecides(uid)) counting++;
      }
      if (counting >= needed) continue;
      // One proposal that fails does not leave the others open: the removal is already stored and is not run again.
      try {
        const r = await refusePendingProposalAtomic(p.id, { code: 'APPROVAL_IMPOSSIBLE', message: APPROVERS_TOO_FEW_MESSAGE, field: 'pending_approvers' });
        if (r.ok) closed++;
      } catch (e) {
        console.error(`[AS] closing proposal ${p.id} after a departure failed:`, e);
      }
    }
  }

  // 2. An approved proposal whose count rested on their approval: the ticket route's count, applied now.
  for (const p of approved) {
    const { needed, governed } = await approvalsNeeded(groupId, p.profile_id, p.authorization_id);
    const filer = inTeam ? p.submitted_by : null;
    let counted = 0;
    for (const uid of Object.keys(p.approved_by ?? {})) {
      if ((governed && uid === p.owner) || uid === filer) continue;
      if (await stillDecides(uid)) counted++;
    }
    if (counted >= needed) continue;
    try {
      const r = await refuseProposalAtomic(p.id, { code: 'APPROVAL_REQUIRED', message: APPROVER_LEFT_MESSAGE, field: 'approvers' });
      if (r.ok) closed++;
    } catch (e) {
      console.error(`[AS] closing proposal ${p.id} after a departure failed:`, e);
    }
  }
  return { withdrawn: withdrawnRows.length, closed };
}

/**
 * How many different approvals an above-cap proposal of this mandate needs: the count a v0.8 mandate signs, else the team's setting
 * (or 1). The approve route commits on this count and the ticket route checks it (`approvalsRequiredForTeam` + the signed number).
 */
async function approvalsNeeded(groupId: string, profileId: string, authorizationId: string): Promise<{ needed: number; governed: boolean }> {
  const resolved = await resolveProfileConfig(groupId, profileId);
  const mandate = await latestMandatePayloadFor(authorizationId);
  const signed = isV08(mandate?.version) ? mandate?.above_cap_approvals : undefined;
  const needed = typeof signed === 'number' && signed >= 1 ? signed : (resolved.config?.approvals ?? 1);
  return { needed: Math.max(1, needed), governed: resolved.config !== null };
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
