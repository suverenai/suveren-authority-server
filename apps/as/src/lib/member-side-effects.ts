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

export interface SideEffectCounts {
  mandatesRevoked: number;
  proposalsRejected: number;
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
  const [mandatesRevoked, proposalsRejected] = await Promise.all([
    revokeGroupAuthorities(groupId, userId, reason),
    rejectGroupProposals(groupId, userId),
  ]);
  return { mandatesRevoked, proposalsRejected };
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
